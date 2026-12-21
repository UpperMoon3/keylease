"""E12 (Mac side): the full protocol of lease.client (rotation with
challenged PUTs and RENEW, then a cold unlock) against the networked
custodians, with the simulated key store. Requests go one custodian at a
time, as in the prototype client.

usage: python e12_rotate.py TESTBED.json T TRIALS OUT.json
"""
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from lease.remote import load, ping      # noqa: E402
from lease.net import Network            # noqa: E402
from lease.keystore import KeyStore      # noqa: E402
from lease.client import LeaseClient     # noqa: E402
from lease.prims import SigKey, rand     # noqa: E402


def main(testbed, t, trials, out):
    cs, cfg = load(testbed, keepalive=False)
    rtt = {c.cid: ping(c) for c in cs}
    net = Network(cs)
    cl = LeaseClient.setup(b"mac-" + rand(8), KeyStore(), net, SigKey().pk,
                           t, len(cs))
    for i in range(20):
        cl.put_record("r%d" % i, rand(1000))
    rows = []
    for _ in range(trials):
        net.reset_counters()
        a = time.perf_counter()
        acks = cl.rotate()
        b = time.perf_counter()
        up, down, msgs = net.bytes_up, net.bytes_down, net.msgs
        cl.lock()
        net.reset_counters()
        c = time.perf_counter()
        cl.unlock()
        d = time.perf_counter()
        rows.append({"rotate_ms": (b - a) * 1e3, "acks": acks,
                     "rotate_msgs": msgs, "rotate_bytes": up + down,
                     "unlock_ms": (d - c) * 1e3, "unlock_msgs": net.msgs})
    med = {k: statistics.median(r[k] for r in rows) for k in rows[0]}
    res = {"t": t, "n": len(cs), "rtt_ms": rtt, "median": med, "rows": rows}
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    print(json.dumps({"rtt_ms": rtt, "median": med}))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
