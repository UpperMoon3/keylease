"""LaTeX tables of the paper, generated from the JSON results."""
import json
import os

from common import OUT

TAB = os.path.join(os.path.dirname(__file__), "..", "..", "paper", "tables")
os.makedirs(TAB, exist_ok=True)


def w(name, s):
    open(os.path.join(TAB, name), "w").write(s)


# ------------------------------------------------------------- E1 matrix
e1 = json.load(open(OUT + "/e1_matrix.json"))
cols = ["B0", "B1", "B2", "B3", "B4", "L-bg", "L-strict"]
lines = []
for r in e1["rows"]:
    cells = []
    for c in cols:
        x = r[c]
        if x["recovered"]:
            cell = r"\textcolor{red!70!black}{\ding{55}}"
        else:
            cell = r"\textcolor{green!45!black}{\ding{51}}"
        if x["audit_entries"]:
            cell += r"\,$^{\ell}$"
        cells.append(cell)
    lines.append("%s & %s & %s\\\\" % (r["id"], r["scenario"].replace(
        "(t-1)", "($t{-}1$)").replace("(t)", "($t$)"), " & ".join(cells)))
w("matrix.tex", "\n".join(lines) + "\n")

# ------------------------------------------------------------- E2 crash
e2 = json.load(open(OUT + "/e2_crash.json"))
lines = []
for r in e2["two_phase"]:
    lines.append("(%d,%d,%d) & %s & %d & %d & %d & %d & %d & %d\\\\" % (
        r["t"], r["n"], r["w"], "all $n$" if r["prior"] == "all" else "$w$ only",
        r["cases"], r["pre"], r["post"], r["fail"], r["mismatch"],
        r["guarantee_violations"]))
tot = sum(r["cases"] for r in e2["two_phase"])
lines.append(r"\midrule")
lines.append(r"\multicolumn{2}{@{}l}{Total} & %d & %d & %d & %d & %d & %d\\" % (
    tot, sum(r["pre"] for r in e2["two_phase"]),
    sum(r["post"] for r in e2["two_phase"]),
    sum(r["fail"] for r in e2["two_phase"]),
    sum(r["mismatch"] for r in e2["two_phase"]),
    sum(r["guarantee_violations"] for r in e2["two_phase"])))
w("crash.tex", "\n".join(lines) + "\n")
naive = {}
for r in e2["naive"]:
    naive.setdefault((r["t"], r["n"], r["w"]), {})[r["order"]] = (
        len(r["lost_with_all_custodians_up"]), r["crash_points"])
lines = []
for (t, n, wq), d in naive.items():
    lines.append("(%d,%d,%d) & %d of %d & %d of %d\\\\" % (
        t, n, wq, d["mask-first"][0], d["mask-first"][1],
        d["quorum-first"][0], d["quorum-first"][1]))
w("naive.tex", "\n".join(lines) + "\n")

# ------------------------------------------------------------- E4 bench
e4 = json.load(open(OUT + "/e4_bench.json"))
p = e4["primitives_ms"]
order = ["Ed25519 sign", "Ed25519 verify", "X25519 exchange",
         "ML-KEM-768 keygen (OpenSSL)", "ML-KEM-768 encaps (OpenSSL)",
         "ML-KEM-768 decaps (OpenSSL)", "ML-DSA-65 sign (OpenSSL)",
         "ML-DSA-65 verify (OpenSSL)", "AES-256-GCM seal 1 KiB",
         "Shamir split 32 B (3,5)", "Shamir combine 32 B (3,5)",
         "Shamir split 32 B (7,11)", "Shamir combine 32 B (7,11)"]
w("prims.tex", "\n".join("%s & %.3f & %.3f--%.3f\\\\" % (
    k.replace("(OpenSSL)", "").strip(), p[k], p[k + "_q1"], p[k + "_q3"])
    for k in order) + "\n")
lines = []
for r in e4["operations"]:
    if r["history"] != 100:
        continue
    iq = lambda k: "%.2f {\\scriptsize[%.2f--%.2f]}" % (r[k], r[k + "_q1"],
                                                       r[k + "_q3"])
    lines.append("(%d,%d) & %s & %s & %s & %s & %s & %s & %s\\\\" % (
        r["t"], r["n"], "hybrid" if r["pq"] else "X25519",
        iq("unlock_ms"), "{:,}".format(r["unlock_bytes_up"] +
                                       r["unlock_bytes_down"]),
        iq("renew_ms"), "{:,}".format(r["renew_bytes"]), iq("rotate_ms"),
        "{:,}".format(r["rotate_bytes"])))
w("ops.tex", "\n".join(lines) + "\n")

# ------------------------------------------------------------- E6
e6 = json.load(open(OUT + "/e6_models.json"))
lines = []
for r in e6["placements"]:
    short = {"AWS Frankfurt": "AWS-FRA", "AWS Stockholm": "AWS-ARN",
             "AWS UAE": "AWS-UAE", "AWS Mumbai": "AWS-BOM",
             "AWS Virginia": "AWS-IAD", "AWS Tokyo": "AWS-NRT",
             "Hetzner Falkenstein": "Hz-FSN", "Hetzner Helsinki": "Hz-HEL",
             "Yandex Moscow": "Ya-MOW"}
    lines.append("%s & %s & %.0f & %.0f & %d / %d / %d & \\textbf{%d} & "
                 "\\textbf{%d}\\\\" % (
                     r["placement"].split(" ", 2)[0] + " " +
                     r["placement"].split(" ", 2)[1],
                     ", ".join(short[e] for e in r["endpoints"]),
                     r["net_median_ms"], r["net_p95_ms"],
                     r["jur_to_bypass_expiry"], r["prov_to_bypass_expiry"],
                     r["home_to_bypass_expiry"], r["effective_bypass"],
                     r["effective_deny"]))
w("placement.tex", "\n".join(lines) + "\n")
lines = []
for k, v in sorted(e6["rtt_summary"].items(), key=lambda kv: kv[1]["median"]):
    lines.append("%s & %s & %.1f & %.1f\\\\" % (k, v["jurisdiction"],
                                               v["median"], v["p95"]))
w("rtt.tex", "\n".join(lines) + "\n")
lk = {}
for r in e6["lockout_model"]:
    lk.setdefault(r["q_no_unlock_day"], {})[r["lease_h"]] = \
        r["expected_lockouts_per_year"]


def fmt(v):
    if v >= 0.1:
        return "%.1f" % v
    if v < 1e-6:
        return "$<10^{-6}$"
    e = int(f"{v:e}".split("e")[1])
    return "$%.1f\\times10^{%d}$" % (v / 10 ** e, e)


w("lockout.tex", "\n".join("%.1f\\%% & %s & %s & %s\\\\" % (
    q * 100, fmt(d[24]), fmt(d[72]), fmt(d[168])) for q, d in lk.items()) + "\n")
lines = []
for r in e6["daily_traffic"]:
    lines.append("(%d,%d) & %s & %s & %.0f\\\\" % (
        r["t"], r["n"], "hybrid" if r["pq"] else "X25519", r["mode"],
        r["daily_kib"]))
w("traffic.tex", "\n".join(lines) + "\n")
# ------------------------------------------------------------- E8
e8 = json.load(open(OUT + "/e8_exposure.json"))
by = {}
for r in e8["rows"]:
    by.setdefault(r["placement"], {})[(r["f"], r["terminal"])] = r


def sci(v):
    if v >= 0.01:
        return "%.3f" % v
    e = int(f"{v:e}".split("e")[1])
    return "$%.1f\\times10^{%d}$" % (v / 10 ** e, e)


lines = []
for name, d in by.items():
    a = d[(0, "no revocation")]
    lo, hi = a["wilson95"]
    lines.append("%s & %s & %s & %s & %s & %s\\\\" % (
        name.replace("B4 single custodian", "B4 (1,1)"),
        sci(a["bound"]), sci(a["simulated"]),
        "[%s, %s]" % (sci(lo), sci(hi)),
        sci(d[(0, "revoked at 6 h")]["bound"]),
        sci(d[(1, "no revocation")]["bound"])))
w("exposure.tex", "\n".join(lines) + "\n")
rows = [l for l in open(os.path.join(TAB, "prims.tex")).read().splitlines()
        if l.strip()]
half = (len(rows) + 1) // 2
right = rows[half:] + [" & & \\\\"]
w("prims2.tex", "\n".join(l.rstrip("\\").rstrip() + " & " +
                          r.rstrip("\\").rstrip() + "\\\\"
                          for l, r in zip(rows[:half], right)) + "\n")
print("tables written to", TAB)

# ------------------------------------------------------------- E9 (device)
k = {x["op"]: x for x in json.load(open(OUT + "/e9_keystore_run2.json"))
     if "op" in x}
ops9 = [("ECDSA P-256 sign, AFU key", "sign (AFU class)"),
        ("ECDSA P-256 sign, presence key", "sign (presence class)"),
        ("AES-256-GCM open $K_{\\mathsf{dev}}$", "AES-256-GCM open K_dev (32 B)"),
        ("AES-256-GCM seal $K_{\\mathsf{dev}}$", "AES-256-GCM seal K_dev (32 B)"),
        ("ECDSA P-256 key generation", "ECDSA P-256 keygen"),
        ("Key generation with attestation", "ECDSA P-256 keygen with attestation")]


def cell(b, suffix):
    for name, x in k.items():
        if name.startswith(b + " ") and (name.endswith(suffix) or
                                         name == b + " " + suffix):
            return "%.1f {\\scriptsize[%.1f--%.1f]}" % (
                x["median_ms"], x["q1_ms"], x["q3_ms"])
    return "---"


lines = ["%s & %s & %s\\\\" % (lab, cell("TEE", s), cell("StrongBox", s))
         for lab, s in ops9]
w("keystore.tex", "\n".join(lines) + "\n")


def med(b, s):
    return [x["median_ms"] for n_, x in k.items()
            if n_.startswith(b + " ") and n_.endswith(s)][0]


derived = []
for b in ("TEE", "StrongBox"):
    open_ = med(b, "open K_dev (32 B)")
    afu, pres = med(b, "sign (AFU class)"), med(b, "sign (presence class)")
    derived.append("%s & %.0f & %.0f & %.0f & %.0f & %.0f\\\\" % (
        b, open_ + 5 * afu, open_ + 5 * pres, open_ + afu, 5 * pres,
        15 * pres))
w("keystore_derived.tex", "\n".join(derived) + "\n")
print("E9 tables written")


# ---------------------------------------------------------------- E10
def simc(x, ci):
    if x == 0:
        return r"0 ($<%s$)" % sci(ci[1]).replace("$", "")
    return sci(x)


def sci(x):
    if x >= 0.01 or x == 0:
        return "%.3f" % x
    m, e = ("%.1e" % x).split("e")
    return r"$%s{\times}10^{%d}$" % (m, int(e))


e10 = json.load(open(OUT + "/e10_legal_reach.json"))
short = lambda s: s.split(" ")[0]
rows = []
exp = {(r["placement"], r["level"]): r for r in e10["exposure"]}
for r in e10["thresholds"]:
    p = r["placement"]
    l0, l1 = exp[(p, "L0-provider")], exp[(p, "L1")]
    by = ", ".join(r["L1_bypass_by"])
    rows.append(r"%s & (%d,%d) & %d / %d / %d & %s & %s & %s & %s \\" % (
        short(p), r["t"], r["n"], r["L0_bypass"], r["L1_bypass"],
        r["L2_bypass"], by, sci(l0["bound"]), sci(l1["bound"]),
        simc(l1["simulated"], l1["wilson95"])))
open(os.path.join(TAB, "legal.tex"), "w").write("\n".join(rows) + "\n")

rows = []
for r in e10["dwell"]:
    if r["dwell_days"] not in (0, 7, 21, 60):
        continue
    s0 = simc(r["simulated_L0"], r["wilson95_L0"]) if "simulated" in r else "---"
    s1 = simc(r["simulated"], r["wilson95"]) if "simulated" in r else "---"
    rows.append(r"%s & %d & %s & %s & %s & %s \\" % (
        short(r["placement"]), r["dwell_days"], sci(min(1.0, r["bound_L0"])),
        s0, sci(min(1.0, r["bound_L1"])), s1))
open(os.path.join(TAB, "dwell.tex"), "w").write("\n".join(rows) + "\n")

rows = []
for r in e10["sweep"]:
    if r["lambda"] in (0.05, 0.2, 0.8) and r["Lambda"] in (0.0125, 0.05, 0.2):
        g = lambda k: r[k]
        rows.append(r"%g & %g & %s & %s & %.0f & %s & %s \\" % (
            r["lambda"], r["Lambda"],
            sci(g("P2 (3,5) one provider|L0-provider")),
            sci(g("P3 (3,5) balanced|L0-provider")),
            r["ratio_P2_P3_L0"],
            sci(g("P3 (3,5) balanced|L1")),
            sci(g("P8 (3,5) authority-disjoint|L1"))))
open(os.path.join(TAB, "sweep.tex"), "w").write("\n".join(rows) + "\n")

rows = []
rot = {}
for r in e10["rotation"]:
    rot.setdefault(r["period_h"], {})[short(r["placement"])] = r
lab = {1: "1 h", 6: "6 h", 24: "1 day", 168: "7 days", 720: "30 days"}
for per in (1, 6, 24, 168, 720):
    d = rot[per]
    rows.append(r"%s & %s & %s & %s & %s & %s \\" % (
        lab[per], sci(d["P2"]["L0-provider"]), sci(d["P3"]["L0-provider"]),
        sci(d["P8"]["L0-provider"]), sci(d["P8"]["L1"]),
        sci(d["B4"]["L0-provider"])))
open(os.path.join(TAB, "rotation.tex"), "w").write("\n".join(rows) + "\n")

# E12: cold opens on the phone against networked custodians
p12 = OUT + "/e12_summary.json"
if os.path.exists(p12):
    e12 = json.load(open(p12))
    names = {"t2n3": r"$(2,3)$: AMS, NSK, MSK",
             "t2n4": r"$(2,4)$: + home", "t3n4": r"$(3,4)$: + home"}
    rows = []
    for prof in ("t2n3", "t2n4", "t3n4"):
        cells = []
        for net in ("wifi", "cellular"):
            v = e12[net]["per_profile"][prof]
            cells.append(r"%.0f (%.0f--%.0f) & %.0f & %d/%d" % (
                v["open_median"], v["open_q1"], v["open_q3"], v["open_p95"],
                v["ok"], v["n"]))
        rows.append(names[prof] + " & " + " & ".join(cells) + r" \\")
    w("e12.tex", "\n".join(rows) + "\n")
    rows = []
    lab = {1: "Amsterdam", 2: "Novosibirsk", 3: "Moscow",
           4: "Home (tunnel)"}
    for cid in ("1", "2", "3", "4"):
        a = e12["wifi"]["per_profile"]["t2n4"]["custodians"][cid]
        b = e12["cellular"]["per_profile"]["t2n4"]["custodians"][cid]
        rows.append(r"%s & %.0f & %.0f & %.0f & %.0f & %.1f \\" % (
            lab[int(cid)], a["connect"], a["rtt"], b["connect"], b["rtt"],
            a["proc"]))
    w("e12_custodians.tex", "\n".join(rows) + "\n")
