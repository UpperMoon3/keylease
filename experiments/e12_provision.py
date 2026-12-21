"""E12: deliver a device's enrollment bundle (written by the phone app or by
android/desktop/DesktopTest) to the networked custodians: enroll the
device's public keys and store each custodian's signed share record.

usage: python e12_provision.py BUNDLE.json TESTBED.json
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from lease.remote import load            # noqa: E402
from lease.prims import SigKey           # noqa: E402


def provision(bundle, testbed):
    cs, _ = load(testbed)
    by = {c.cid: c for c in cs}
    with open(bundle) as f:
        bs = json.load(f)
    for b in (bs if isinstance(bs, list) else [bs]):
        dev = bytes.fromhex(b["dev"])
        owner = SigKey().pk                 # the owner key is not exercised
        for s in b["shares"]:
            c = by[s["cid"]]
            c.enroll(dev, bytes.fromhex(b["pk_auth"]),
                     bytes.fromhex(b["pk_presence"]), owner)
            r = c.admin("/admin/slot", {"dev": b["dev"], "epoch": b["epoch"],
                                        "rec": s["rec"], "rsig": s["rsig"]})
            if not r.get("ok"):
                raise SystemExit("custodian %d refused %s: %s" %
                                 (c.cid, b["name"], r))
        print("provisioned %s (t=%d, n=%d)" % (b["name"], b["t"],
                                               len(b["shares"])))


if __name__ == "__main__":
    provision(sys.argv[1], sys.argv[2])
