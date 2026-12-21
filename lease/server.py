"""Networked lease custodian (experiment E12).

Wraps one `Custodian` in an HTTP(S) server so that devices reach it over a
real network:

  POST /rpc          a protocol request (the bytes of `enc(body, sig)`);
                     the reply is the custodian's answer, and the header
                     X-Proc-Us carries the custodian's processing time.
  GET  /health       liveness.

Administrative endpoints listen on a separate port bound to 127.0.0.1 only,
so that they are reachable from the host itself or through SSH:

  GET  /admin/info   {"cid", "pk"}: the custodian's receipt key
  POST /admin/enroll {"dev", "pk_auth", "pk_presence", "pk_owner"} (hex)
  POST /admin/slot   {"dev", "epoch", "rec", "rsig"}: store a share record
                     produced on the device (testbed provisioning in place
                     of PUT for devices whose client implements only GET);
                     the record must name this custodian, the device and
                     the epoch, and carry the device's presence signature.
  GET  /admin/log?dev=<hex>  the custodian's audit log for the device

The public listener uses TLS with a self-signed certificate that is created
on first start and kept in --state; clients pin its SHA-256 fingerprint,
which the server prints. With --plain the public listener speaks HTTP (for
use behind a TLS-terminating tunnel). State is kept in memory only.

Usage: python -m lease.server --cid 1 [--port 8443] [--admin 9100]
                              [--state DIR] [--plain]
"""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .custodian import Custodian, Policy
from .prims import dec, verify

MAX_BODY = 64 * 1024


class WallClock:
    def now(self):
        return time.time()


def ensure_cert(state, cid):
    crt, key = os.path.join(state, "cert.pem"), os.path.join(state, "key.pem")
    if not os.path.exists(crt):
        os.makedirs(state, exist_ok=True)
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(
            NameOID.COMMON_NAME, "keylease-custodian-%d" % cid)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name)
                .issuer_name(name).public_key(k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName("keylease-custodian"),
                     x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                    critical=False)
                .sign(k, hashes.SHA256()))
        with open(key, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
        os.chmod(key, 0o600)
        with open(crt, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(crt, "rb") as f:
        der = x509.load_pem_x509_certificate(f.read()).public_bytes(
            serialization.Encoding.DER)
    return crt, key, hashlib.sha256(der).hexdigest()


class State:
    def __init__(self, cid, policy):
        self.lock = threading.Lock()
        self.c = Custodian(cid, WallClock(), policy)


def make_handler(st, admin):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/octet-stream",
                  extra=()):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _body(self):
            n = int(self.headers.get("Content-Length", "0"))
            if n > MAX_BODY:
                raise ValueError("body too large")
            return self.rfile.read(n)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/health":
                return self._send(200, b"ok %d\n" % st.c.cid, "text/plain")
            if admin and u.path == "/admin/info":
                return self._json({"cid": st.c.cid, "pk": st.c.pk.hex()})
            if admin and u.path == "/admin/log":
                dev = bytes.fromhex(parse_qs(u.query).get("dev", [""])[0])
                with st.lock:
                    r = st.c.dev.get(dev)
                    log = [list(e[:2]) + [e[3]] for e in r.log] if r else []
                return self._json(log)
            self._send(404, b"")

        def do_POST(self):
            u = urlparse(self.path)
            try:
                body = self._body()
            except ValueError:
                return self._send(413, b"")
            if u.path == "/rpc" and not admin:
                t0 = time.perf_counter()
                with st.lock:
                    resp = st.c.handle(body)
                us = int((time.perf_counter() - t0) * 1e6)
                return self._send(200, resp, extra=[("X-Proc-Us", str(us))])
            if admin and u.path == "/admin/enroll":
                j = json.loads(body)
                with st.lock:
                    st.c.enroll(bytes.fromhex(j["dev"]),
                                bytes.fromhex(j["pk_auth"]),
                                bytes.fromhex(j["pk_presence"]),
                                bytes.fromhex(j["pk_owner"]))
                return self._json({"ok": True})
            if admin and u.path == "/admin/slot":
                j = json.loads(body)
                return self._json(*store_slot(st, j))
            self._send(404, b"")
    return H


def store_slot(st, j):
    dev, epoch = bytes.fromhex(j["dev"]), int(j["epoch"])
    rec, rsig = bytes.fromhex(j["rec"]), bytes.fromhex(j["rsig"])
    with st.lock:
        r = st.c.dev.get(dev)
        if r is None:
            return {"ok": False, "why": "not enrolled"}, 400
        try:
            x, y, e, d, i = dec(rec)
        except ValueError:
            return {"ok": False, "why": "malformed record"}, 400
        if (int.from_bytes(e, "big") != epoch or d != dev
                or int.from_bytes(i, "big") != st.c.cid):
            return {"ok": False, "why": "inconsistent record"}, 400
        if not verify(r.pk["presence"], rsig, b"share" + rec):
            return {"ok": False, "why": "bad device signature"}, 400
        r.slots = {epoch: (rec, rsig)}
        r.max_epoch = max(r.max_epoch, epoch)
        r.committed = epoch
        r.lease_until = st.c.clock.now() + st.c.policy.lease
        st.c._log(r, dev, "SLOT e=%d (provisioned)" % epoch)
    return {"ok": True}, 200


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cid", type=int, required=True)
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--admin", type=int, default=9100)
    ap.add_argument("--state", default=os.path.expanduser("~/.keylease"))
    ap.add_argument("--plain", action="store_true")
    a = ap.parse_args(argv)
    st = State(a.cid, Policy())
    pub = ThreadingHTTPServer((a.bind, a.port), make_handler(st, False))
    pub.daemon_threads = True
    pin = None
    if not a.plain:
        crt, key, pin = ensure_cert(a.state, a.cid)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key)
        pub.socket = ctx.wrap_socket(pub.socket, server_side=True)
    adm = ThreadingHTTPServer(("127.0.0.1", a.admin), make_handler(st, True))
    adm.daemon_threads = True
    threading.Thread(target=adm.serve_forever, daemon=True).start()
    print(json.dumps({"cid": a.cid, "port": a.port, "tls": not a.plain,
                      "pin": pin, "pk": st.c.pk.hex()}), flush=True)
    pub.serve_forever()


if __name__ == "__main__":
    main()
