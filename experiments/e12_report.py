"""E12 summary: cold opens measured on the phone (Wi-Fi and cellular) and
the Mac-side full-protocol run. Trials that started before the phone had
switched networks are excluded (`skip` per file).

usage: python e12_report.py   (reads ../results/e12_*.json)
"""
import json
import os
import statistics as S

R = os.path.join(os.path.dirname(__file__), "..", "results")
SKIP = {"cellular": 2}      # trial 0 ran on Wi-Fi, trial 1 hit the switch


def q(xs, p):
    xs = sorted(xs)
    i = p * (len(xs) - 1)
    lo = int(i)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def summary():
    out = {}
    for net in ("wifi", "cellular"):
        d = json.load(open(os.path.join(R, "e12_phone_%s.json" % net)))
        trials = d["trials"][SKIP.get(net, 0):]
        o = {"device": d["device"], "android": d["android"], "per_profile": {}}
        for prof in ("t2n3", "t2n4", "t3n4"):
            ts = [t for t in trials if t["profile"] == prof]
            ok = [t for t in ts if t["ok"]]
            op = [t["open_ms"] for t in ok]
            per = {}
            for t in ok:
                for p in t["per"]:
                    if p["ok"]:
                        per.setdefault(p["cid"], {"rtt": [], "connect": [],
                                                  "sign": [], "proc": []})
                        c = per[p["cid"]]
                        c["rtt"].append(p["rtt_ms"])
                        c["connect"].append(p["connect_ms"])
                        c["sign"].append(p["sign_ms"])
                        c["proc"].append(p["proc_us"] / 1000)
            o["per_profile"][prof] = {
                "ok": len(ok), "n": len(ts),
                "open_median": S.median(op), "open_q1": q(op, .25),
                "open_q3": q(op, .75), "open_p95": q(op, .95),
                "post_median": S.median(t["post_ms"] for t in ok),
                "eph_median": S.median(t["eph_ms"] for t in ok),
                "custodians": {cid: {k: S.median(v) for k, v in c.items()}
                               for cid, c in sorted(per.items())},
                "failures": [t["err"] for t in ts if not t["ok"]]}
        out[net] = o
    m = json.load(open(os.path.join(R, "e12_mac_rotate_t2n3.json")))
    out["mac_full_protocol_t2n3"] = m["median"]
    return out


if __name__ == "__main__":
    s = summary()
    json.dump(s, open(os.path.join(R, "e12_summary.json"), "w"), indent=1)
    for net in ("wifi", "cellular"):
        print(net)
        for prof, v in s[net]["per_profile"].items():
            print("  %s %d/%d open median %.0f ms (IQR %.0f-%.0f, p95 %.0f), "
                  "post %.2f ms" % (prof, v["ok"], v["n"], v["open_median"],
                                    v["open_q1"], v["open_q3"], v["open_p95"],
                                    v["post_median"]))
        for cid, c in s[net]["per_profile"]["t2n4"]["custodians"].items():
            print("    c%d rtt %.0f connect %.0f sign %.1f proc %.2f" % (
                cid, c["rtt"], c["connect"], c["sign"], c["proc"]))
    print("mac", s["mac_full_protocol_t2n3"])
