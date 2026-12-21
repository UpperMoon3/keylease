"""Client side of the networked testbed (experiment E12).

`RemoteCustodian` stands in for an in-process `Custodian`: `handle()` sends
the request to a `lease.server` over HTTPS (pinned self-signed certificate)
or over HTTPS with the system trust store (behind a tunnel), and
`enroll()` / `slot()` use the server's localhost-only admin port, reached
either directly (custodian on this host) or by running curl over SSH.
With these, the unmodified `LeaseClient` and `Network` run the full
protocol (PUT with challenges, RENEW, GET) over the Internet.
"""
import hashlib
import http.client
import json
import ssl
import subprocess
import time
from urllib.parse import urlparse

from .net import Unreachable


class RemoteCustodian:
    def __init__(self, cid, url, pin=None, ssh=None, admin_port=9100,
                 keepalive=True, timeout=10.0):
        self.cid, self.url, self.pin = cid, url, pin
        self.ssh, self.admin_port = ssh, admin_port
        self.keepalive, self.timeout = keepalive, timeout
        u = urlparse(url)
        self.host, self.port = u.hostname, u.port or 443
        self.conn = None
        self.last_proc_us = None
        self._pk = None

    # ------------------------------------------------------------ admin
    def admin(self, path, obj=None):
        url = "http://127.0.0.1:%d%s" % (self.admin_port, path)
        data = json.dumps(obj) if obj is not None else None
        if self.ssh:
            cmd = ["ssh", "-o", "BatchMode=yes", self.ssh, "curl", "-sf"]
            if data is not None:
                cmd += ["-H", "Content-Type:application/json",
                        "--data-binary", "@-"]
            out = subprocess.run(cmd + [url], input=(data or "").encode(),
                                 capture_output=True, timeout=30, check=True)
            return json.loads(out.stdout)
        import urllib.request
        req = urllib.request.Request(url, data=data.encode() if data else None)
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())

    @property
    def pk(self):
        if self._pk is None:
            self._pk = bytes.fromhex(self.admin("/admin/info")["pk"])
        return self._pk

    def enroll(self, dev_id, pk_auth, pk_presence, pk_owner, now_lease=True):
        self.admin("/admin/enroll", {
            "dev": dev_id.hex(), "pk_auth": pk_auth.hex(),
            "pk_presence": pk_presence.hex(), "pk_owner": pk_owner.hex()})

    # ------------------------------------------------------------ data
    def _connect(self):
        if self.pin:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE        # checked by pin below
        else:
            ctx = ssl.create_default_context()
        c = http.client.HTTPSConnection(self.host, self.port, context=ctx,
                                        timeout=self.timeout)
        c.connect()
        if self.pin:
            der = c.sock.getpeercert(binary_form=True)
            if hashlib.sha256(der).hexdigest() != self.pin:
                c.close()
                raise Unreachable("%d: certificate pin mismatch" % self.cid)
        return c

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    def handle(self, req: bytes) -> bytes:
        try:
            if self.conn is None or not self.keepalive:
                self.close()
                self.conn = self._connect()
            self.conn.request("POST", "/rpc", body=req, headers={
                "Content-Type": "application/octet-stream",
                "Connection": "keep-alive" if self.keepalive else "close"})
            r = self.conn.getresponse()
            body = r.read()
            self.last_proc_us = int(r.headers.get("X-Proc-Us", "0") or 0)
            if r.status != 200:
                raise Unreachable("%d: HTTP %d" % (self.cid, r.status))
            if not self.keepalive:
                self.close()
            return body
        except (OSError, http.client.HTTPException) as e:
            self.close()
            raise Unreachable("%d: %s" % (self.cid, e))


def load(path, keepalive=True):
    """Read a testbed description: {"custodians": [{"cid", "url", "pin",
    "ssh"}...]} and return RemoteCustodian objects."""
    with open(path) as f:
        cfg = json.load(f)
    return [RemoteCustodian(c["cid"], c["url"], c.get("pin"), c.get("ssh"),
                            c.get("admin_port", 9100), keepalive)
            for c in cfg["custodians"]], cfg


def ping(c, n=5):
    """Median time of n GET /health round trips on a warm connection."""
    conn = c._connect()
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        conn.request("GET", "/health")
        conn.getresponse().read()
        ts.append((time.perf_counter() - t0) * 1e3)
    conn.close()
    return sorted(ts)[len(ts) // 2]
