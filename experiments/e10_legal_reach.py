"""E10: effective threshold and exposure under overlapping legal reach.

E6 and E8 score a placement under one grouping at a time (hosting country,
provider, provider's home jurisdiction), and E8's generating function needs
disjoint domains. A real adversary can combine instruments, and some
instruments are supranational. Here every legal process is an *authority*
that reaches a set of custodians:

  L0  the three separate groupings of E6 (minimum over groupings);
  L1  the union of all attributes: each state reaches custodians hosted on
      its territory and custodians of providers headquartered there
      (e.g. the US CLOUD Act reaches every AWS node wherever it is hosted);
      the EU reaches custodians hosted in a member state and, through
      European Production Orders under Regulation (EU) 2023/1543, providers
      that offer services in the Union, wherever the data is stored;
  L2  L1 with authorities merged into illustrative cooperation blocs
      (mutual legal assistance, intelligence sharing).

The effective threshold is the size of a minimum set of authorities whose
reach covers at least t custodians (bypass expiry) or n-t+1 (deny unlock),
computed exactly by enumeration. Exposure (Theorem 3 extended to overlapping
domains) is computed exactly by conditioning on the set of authorities that
act inside an acquisition window; the custodians they do not reach are
independent. Breaches persist for a dwell time D, which widens every
acquisition window from ell to ell + D. Rates are declared inputs, not
measurements; the rate sweep shows how every ratio depends on them.
"""
import itertools
import json
import math

import numpy as np

from common import OUT, HOUR, DAY

YEAR = 365 * DAY
rng = np.random.default_rng(20261218)
EPOCH = 1 * DAY
OVER = 1 * HOUR + 2 + 1
LEASE, HORIZON_H = 72 * HOUR, 30 * DAY
TERMINAL = LEASE + HORIZON_H

# endpoint attributes: hosting country, operator, operator's home state,
# whether the operator offers services in the EU (e-Evidence reach)
EP = {
    "AWS Frankfurt": ("DE", "AWS", "US", True),
    "AWS Stockholm": ("SE", "AWS", "US", True),
    "AWS UAE": ("AE", "AWS", "US", True),
    "AWS Mumbai": ("IN", "AWS", "US", True),
    "AWS Virginia": ("US", "AWS", "US", True),
    "AWS Tokyo": ("JP", "AWS", "US", True),
    "Hetzner Falkenstein": ("DE", "Hetzner", "DE", True),
    "Hetzner Helsinki": ("FI", "Hetzner", "DE", True),
    "Yandex Moscow": ("RU", "Yandex", "RU", False),
    # operators not measured in E5, used only to score placements
    "Org-run KZ": ("KZ", "Org", "KZ", False),
    "Partner KZ": ("KZ", "Partner", "KZ", False),
    "Local operator AE": ("AE", "LocalAE", "AE", False),
    "Local operator IN": ("IN", "LocalIN", "IN", False),
}
EU = {"DE", "SE", "FI", "FR", "NL", "IE"}
BLOCS = {"West": {"US", "EU", "JP"}, "CIS": {"RU", "KZ"}}

PLACEMENTS = {
    "P1 (2,3) three providers": (2, ["AWS Frankfurt", "Hetzner Helsinki",
                                     "Yandex Moscow"]),
    "P2 (3,5) one provider": (3, ["AWS Frankfurt", "AWS Stockholm", "AWS UAE",
                                  "AWS Mumbai", "AWS Virginia"]),
    "P3 (3,5) balanced": (3, ["AWS Frankfurt", "AWS Stockholm",
                              "Hetzner Helsinki", "Hetzner Falkenstein",
                              "Yandex Moscow"]),
    "P4 (3,5) AWS-heavy": (3, ["AWS Frankfurt", "AWS UAE", "AWS Mumbai",
                               "Hetzner Helsinki", "Yandex Moscow"]),
    "P5 (4,7) balanced": (4, ["AWS Frankfurt", "AWS Stockholm", "AWS UAE",
                              "Hetzner Helsinki", "Hetzner Falkenstein",
                              "Yandex Moscow", "AWS Mumbai"]),
    "P6 (5,9) global": (5, ["AWS Frankfurt", "AWS Stockholm", "AWS UAE",
                            "AWS Mumbai", "AWS Tokyo", "AWS Virginia",
                            "Hetzner Helsinki", "Hetzner Falkenstein",
                            "Yandex Moscow"]),
    "P7 (2,3) bloc-diverse": (2, ["Org-run KZ", "Hetzner Helsinki",
                                  "AWS Virginia"]),
    "P8 (3,5) authority-disjoint": (3, ["Org-run KZ", "Hetzner Helsinki",
                                        "Yandex Moscow", "Local operator AE",
                                        "Local operator IN"]),
    "B4 single custodian": (1, ["Hetzner Helsinki"]),
}


def authorities(eps, level):
    """Map authority name -> frozenset of custodian indices it reaches."""
    reach = {}

    def add(a, i):
        reach.setdefault(a, set()).add(i)

    for i, e in enumerate(eps):
        host, prov, home, eu = EP[e]
        if level == "L0-country":
            add(host, i)
        elif level == "L0-provider":
            add(prov, i)
        elif level == "L0-home":
            add(home, i)
        else:
            add(host, i)                      # territorial reach
            add(home, i)                      # provider headquartered there
            if host in EU or eu:
                add("EU", i)                  # European Production Order
    if level == "L1":
        # an EU member state's own reach is contained in the EU authority
        # for scoring; keep it, since it can act alone with its own rate
        pass
    if level == "L2":
        merged = {}
        for a, s in reach.items():
            name = a
            for b, members in BLOCS.items():
                if a in members or (a in EU and "EU" in members):
                    name = b
            merged.setdefault(name, set()).update(s)
        reach = merged
    return {a: frozenset(s) for a, s in reach.items()}


def min_cover(reach, k):
    """Smallest number of authorities whose reach covers >= k custodians."""
    names = list(reach)
    for r in range(1, len(names) + 1):
        for combo in itertools.combinations(names, r):
            if len(frozenset().union(*(reach[a] for a in combo))) >= k:
                return r, list(combo)
    return math.inf, []


def effective(eps, t, level):
    n = len(eps)
    if level == "L0":
        out = [effective(eps, t, lv) for lv in
               ("L0-country", "L0-provider", "L0-home")]
        return min(o[0] for o in out), min(o[1] for o in out), None
    reach = authorities(eps, level)
    b, who = min_cover(reach, t)
    d, _ = min_cover(reach, n - t + 1)
    return b, d, who


def p_of(rate, ell):
    return 1 - math.exp(-rate * ell / YEAR)


def tail_exact(n, reach, ell_node, ell_auth, k, lam, LAM):
    """P[at least k custodians read inside one window], overlapping reach.

    Conditions on the set S of authorities that act; the custodians outside
    their union are read independently with probability p."""
    if k <= 0:
        return 1.0
    p, q = p_of(lam, ell_node), p_of(LAM, ell_auth)
    names = list(reach)
    tot = 0.0
    for bits in itertools.product((0, 1), repeat=len(names)):
        w = math.prod(q if b else 1 - q for b in bits)
        cov = frozenset().union(*(reach[a] for a, b in zip(names, bits) if b))
        need = k - len(cov)
        m = n - len(cov)
        if need <= 0:
            tot += w
        elif need <= m:
            tot += w * sum(math.comb(m, j) * p ** j * (1 - p) ** (m - j)
                           for j in range(need, m + 1))
    return tot


def certificate(eps, t, level, lam, LAM, dwell=0.0, f=0, terminal=TERMINAL,
                epoch=EPOCH):
    n = len(eps)
    reach = authorities(eps, level)
    k = t - f
    r_e = tail_exact(n, reach, epoch + OVER + dwell, epoch + OVER, k, lam, LAM)
    r_f = tail_exact(n, reach, terminal + dwell, terminal, k, lam, LAM)
    return min(1.0, (365 * DAY / epoch) * r_e + r_f), r_e, r_f


def simulate(eps, t, level, lam, LAM, dwell, trials):
    """Shared-history Monte Carlo with persistent node breaches."""
    n = len(eps)
    reach = authorities(eps, level)
    T = 365 * EPOCH + TERMINAL
    windows = [(s, s + EPOCH + OVER) for s in np.arange(365) * EPOCH]
    windows.append((365 * EPOCH, 365 * EPOCH + TERMINAL))
    hits = 0
    for _ in range(trials):
        ev = []                               # (start, end, custodian set)
        for i in range(n):
            for x in rng.uniform(-dwell, T, rng.poisson(lam * (T + dwell) / YEAR)):
                ev.append((x, x + dwell, {i}))
        for a, s in reach.items():
            for x in rng.uniform(0, T, rng.poisson(LAM * T / YEAR)):
                ev.append((x, x, set(s)))
        for a, b in windows:
            got = set()
            for x, y, s in ev:
                if x < b and y >= a:
                    got |= s
            if len(got) >= t:
                hits += 1
                break
    pe = hits / trials
    z = 1.96
    den = 1 + z * z / trials
    c = (pe + z * z / (2 * trials)) / den
    h = z * math.sqrt(pe * (1 - pe) / trials + z * z / (4 * trials ** 2)) / den
    return pe, (max(0.0, c - h), c + h)


LAM_NODE, LAM_DOM = 0.2, 0.05
res = {"assumptions": {"node_breach_rate_per_year": LAM_NODE,
                       "authority_rate_per_year": LAM_DOM,
                       "epoch_s": EPOCH, "overhead_s": OVER,
                       "terminal_window_s": TERMINAL, "EU": sorted(EU),
                       "blocs": {k: sorted(v) for k, v in BLOCS.items()},
                       "endpoints": EP},
       "thresholds": [], "exposure": [], "dwell": [], "sweep": [],
       "validation": []}

# --- (a) effective thresholds at L0, L1, L2
for name, (t, eps) in PLACEMENTS.items():
    row = {"placement": name, "t": t, "n": len(eps)}
    for lv in ("L0", "L1", "L2"):
        b, d, who = effective(eps, t, lv)
        row[lv + "_bypass"], row[lv + "_deny"] = b, d
        if who:
            row[lv + "_bypass_by"] = who
    res["thresholds"].append(row)
    print(row)

# --- (b) validation: with disjoint domains the exact formula equals the PGF
#     of E8 (provider grouping), and Monte Carlo agrees at L1


def pgf_disjoint(doms, ell):
    """E8's generating function for disjoint domains (copied, not imported,
    because importing e8_exposure would rerun that experiment)."""
    p, q = p_of(LAM_NODE, ell), p_of(LAM_DOM, ell)
    total = np.array([1.0])
    for d in sorted(set(doms)):
        h = doms.count(d)
        node = np.array([1.0])
        for _ in range(h):
            node = np.convolve(node, [1 - p, p])
        dom = (1 - q) * node
        dom[h] += q
        total = np.convolve(total, dom)
    return total


for name in ("P1 (2,3) three providers", "P3 (3,5) balanced",
             "P2 (3,5) one provider"):
    t, eps = PLACEMENTS[name]
    doms = [EP[e][1] for e in eps]
    reach = authorities(eps, "L0-provider")
    for ell in (EPOCH + OVER, TERMINAL):
        for k in range(1, len(eps) + 1):
            a = float(pgf_disjoint(doms, ell)[k:].sum())
            b = tail_exact(len(eps), reach, ell, ell, k, LAM_NODE, LAM_DOM)
            res["validation"].append({"placement": name, "ell": ell, "k": k,
                                      "pgf": a, "exact": b,
                                      "abs_diff": abs(a - b)})
print("max |pgf - exact| =", max(v["abs_diff"] for v in res["validation"]))

# --- (c) exposure at L0 (provider), L1 and L2, with simulation at L1
for name, (t, eps) in PLACEMENTS.items():
    for lv in ("L0-provider", "L1", "L2"):
        U, r_e, r_f = certificate(eps, t, lv, LAM_NODE, LAM_DOM)
        row = {"placement": name, "level": lv, "bound": U,
               "per_epoch": r_e, "terminal": r_f}
        if lv == "L1":
            row["simulated"], row["wilson95"] = simulate(
                eps, t, lv, LAM_NODE, LAM_DOM, 0.0, 4000)
        res["exposure"].append(row)
        print(row)

# --- (d) dwell time of node breaches
for name in ("P3 (3,5) balanced", "P2 (3,5) one provider",
             "P8 (3,5) authority-disjoint", "B4 single custodian"):
    t, eps = PLACEMENTS[name]
    for dwell_d in (0, 1, 7, 21, 60):
        U, r_e, r_f = certificate(eps, t, "L1", LAM_NODE, LAM_DOM,
                                  dwell=dwell_d * DAY)
        row = {"placement": name, "dwell_days": dwell_d, "bound_L1": U,
               "per_epoch": r_e,
               "bound_L0": certificate(eps, t, "L0-provider", LAM_NODE,
                                       LAM_DOM, dwell=dwell_d * DAY)[0]}
        if dwell_d in (7, 21):
            row["simulated"], row["wilson95"] = simulate(
                eps, t, "L1", LAM_NODE, LAM_DOM, dwell_d * DAY, 20000)
            row["simulated_L0"], row["wilson95_L0"] = simulate(
                eps, t, "L0-provider", LAM_NODE, LAM_DOM, dwell_d * DAY, 20000)
        res["dwell"].append(row)
        print(row)

# --- (e) rate sweep: bounds and concentrated/diverse ratios
LAMS = (0.05, 0.1, 0.2, 0.4, 0.8)
LAMD = (0.0125, 0.025, 0.05, 0.1, 0.2)
for lam in LAMS:
    for LAM in LAMD:
        row = {"lambda": lam, "Lambda": LAM}
        for name in ("P2 (3,5) one provider", "P3 (3,5) balanced",
                     "P8 (3,5) authority-disjoint"):
            t, eps = PLACEMENTS[name]
            for lv in ("L0-provider", "L1"):
                row["%s|%s" % (name, lv)] = certificate(eps, t, lv, lam, LAM)[0]
        row["ratio_P2_P3_L0"] = (row["P2 (3,5) one provider|L0-provider"] /
                                 row["P3 (3,5) balanced|L0-provider"])
        row["ratio_P2_P3_L1"] = (row["P2 (3,5) one provider|L1"] /
                                 row["P3 (3,5) balanced|L1"])
        row["ratio_P2_P8_L1"] = (row["P2 (3,5) one provider|L1"] /
                                 row["P8 (3,5) authority-disjoint|L1"])
        res["sweep"].append(row)
# --- (f) rotation period: one year of use plus the terminal epoch
res["rotation"] = []
for name in ("P2 (3,5) one provider", "P3 (3,5) balanced",
             "P8 (3,5) authority-disjoint", "B4 single custodian"):
    t, eps = PLACEMENTS[name]
    for per_h in (1, 6, 24, 168, 720):
        row = {"placement": name, "period_h": per_h}
        for lv in ("L0-provider", "L1"):
            U, r_e, r_f = certificate(eps, t, lv, LAM_NODE, LAM_DOM,
                                      epoch=per_h * HOUR)
            row[lv] = U
            row[lv + "_terminal"] = r_f
        res["rotation"].append(row)
        print(row)

r0 = [r["ratio_P2_P3_L0"] for r in res["sweep"]]
r1 = [r["ratio_P2_P3_L1"] for r in res["sweep"]]
r2 = [r["ratio_P2_P8_L1"] for r in res["sweep"]]
print("P2/P8 ratio L1: %.0f..%.0f" % (min(r2), max(r2)))
print("P2/P3 ratio L0: %.1f..%.1f   L1: %.2f..%.2f" % (min(r0), max(r0),
                                                       min(r1), max(r1)))

with open(OUT + "/e10_legal_reach.json", "w") as fh:
    json.dump(res, fh, indent=1, default=list)
