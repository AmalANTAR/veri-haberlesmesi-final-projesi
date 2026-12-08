"""
paired_stats.py - paired analysis of results/trials_all.csv (written by build_dataset.py).

Plan (the tests were chosen before sessions S1-S3 were recorded):
  * unit = one cold/warm pair; delta = D_cold - D_warm (first-packet delay from capture timestamps)
  * latency analysis: pairs where both trials have outcome OK and the intended cache state; failures are reported separately
  * Wilcoxon signed-rank (two-sided, normal approximation with tie correction); delta is skewed, so the exact sign test is reported too
  * effect size: matched-pairs rank-biserial correlation; median delta with a paired bootstrap 95 % CI, resampled inside each session
  * loss: exact McNemar test on discordant pairs, Clopper-Pearson 95 % CI for the loss rate
  * main data: sessions S2, S3, S4 (randomised order). S0 (5 Dec, fixed order) is reported on its own.
    S1 is reported only as a sensitivity check: a ping scan of the LAN ran during its first half (data/wifi_sessions/NOTES.txt);
    S4 was recorded the same evening to replace it
  * neighbouring pairs may be similar, so the CI is also computed with a bootstrap of blocks of 10 consecutive pairs
Only numpy and pandas are needed.
"""
import json
from math import comb, erfc, exp, lgamma, log, log1p, sqrt
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
BOOT = 10000
MAIN = ["S2", "S3", "S4"]
UBUNTU = ["S11", "S12", "S13"]


def wilcoxon(d):
    d = d[d != 0]
    n = len(d)
    r = pd.Series(np.abs(d)).rank().to_numpy()
    wp, wm = r[d > 0].sum(), r[d < 0].sum()
    ties = pd.Series(np.abs(d)).value_counts().to_numpy()
    sd = sqrt(n * (n + 1) * (2 * n + 1) / 24 - (ties ** 3 - ties).sum() / 48)
    z = (wp - n * (n + 1) / 4) / sd
    return {"n": n, "W_plus": float(wp), "W_minus": float(wm), "z": float(z), "p": erfc(abs(z) / sqrt(2)),
            "rank_biserial": float((wp - wm) / (wp + wm))}


def log_binom_tail_half(k, n):
    """log10 of the two-sided exact binomial p-value for k successes of n at 0.5"""
    k = max(k, n - k)
    lg = [lgamma(n + 1) - lgamma(i + 1) - lgamma(n - i + 1) - n * log(2) for i in range(k, n + 1)]
    m = max(lg)
    return min(0.0, (m + log(sum(exp(x - m) for x in lg)) + log(2)) / log(10))


def mcnemar(b, c):
    n = b + c
    return 1.0 if n == 0 else min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def clopper_pearson(k, n, a=0.05):
    def tail(p, lo, hi):
        if p in (0, 1):
            return float(lo == 0) if p == 0 else float(hi == n)
        return sum(exp(lgamma(n + 1) - lgamma(i + 1) - lgamma(n - i + 1) + i * log(p) + (n - i) * log1p(-p)) for i in range(lo, hi + 1))

    def solve(f):
        x, y = 0.0, 1.0
        for _ in range(60):
            m = (x + y) / 2
            x, y = (m, y) if f(m) else (x, m)
        return (x + y) / 2
    low = 0.0 if k == 0 else solve(lambda p: tail(p, k, n) < a / 2)
    high = 1.0 if k == n else solve(lambda p: tail(p, 0, k) > a / 2)
    return [low, high]


def desc(x):
    x = np.asarray(x, float)
    q = np.percentile(x, [5, 25, 50, 75, 95, 99])
    return {"n": len(x), "median": q[2], "q1": q[1], "q3": q[3], "p5": q[0], "p95": q[4], "p99": q[5], "max": float(x.max()), "mean": float(x.mean())}


def boot_median(d, groups, seed=1, f=np.median):
    rng = np.random.default_rng(seed)
    parts = [d[groups == g] for g in np.unique(groups)]
    b = [f(np.concatenate([rng.choice(p, len(p)) for p in parts])) for _ in range(BOOT)]
    return [float(v) for v in np.percentile(b, [2.5, 97.5])]


def boot_blocks(d, groups, size=10, seed=1):
    """median with a bootstrap of blocks of consecutive pairs inside each session"""
    rng = np.random.default_rng(seed)
    parts = [d[groups == g] for g in np.unique(groups)]
    def draw(p):
        i = rng.integers(0, len(p) - size + 1, -(-len(p) // size))
        return np.concatenate([p[k:k + size] for k in i])[:len(p)]
    b = [np.median(np.concatenate([draw(p) for p in parts])) for _ in range(BOOT)]
    return [float(v) for v in np.percentile(b, [2.5, 97.5])]


def rank_biserial(d):
    r = pd.Series(np.abs(d)).rank().to_numpy()
    return float((np.sign(d) * r).sum() / r.sum())


def analyse(t):
    out = {}
    w = t.pivot(index="pair_id", columns="cache")
    sess = t.drop_duplicates("pair_id").set_index("pair_id").session_id.reindex(w.index).to_numpy()
    out["pairs"] = len(w)
    out["outcomes"] = {f"{c}:{o}": int(n) for (c, o), n in t.groupby(["cache", "outcome"]).size().items()}
    out["invalid_condition"] = {c: int(n) for c, n in t[t.valid_condition == 0].groupby("cache").size().items()}
    fail = w["outcome"] != "OK"
    b, c = int((fail.cold & ~fail.warm).sum()), int((~fail.cold & fail.warm).sum())
    out["loss"] = {k: {"failed": int(fail[k].sum()), "n": len(fail), "rate": float(fail[k].mean()), "ci95": clopper_pearson(int(fail[k].sum()), len(fail))} for k in ("cold", "warm")}
    out["mcnemar"] = {"cold_only": b, "warm_only": c, "both": int((fail.cold & fail.warm).sum()), "p": mcnemar(b, c)}
    valid = (w["valid_condition"] == 1).all(axis=1)
    use = ((~fail).all(axis=1) & valid).to_numpy()
    out["pairs_used_for_latency"] = int(use.sum())
    for col in ("first_packet_ms", "app_ms"):
        x = w[col][use]
        d = (x.cold - x.warm).to_numpy()
        g = sess[use]
        s = wilcoxon(d)
        s["sign_test"] = {"positive": int((d > 0).sum()), "negative": int((d < 0).sum()), "log10_p": log_binom_tail_half(int((d > 0).sum()), int((d != 0).sum()))}
        s["delta"] = desc(d)
        s["delta_ci95"] = boot_median(d, g)
        s["delta_ci95_blocks"] = boot_blocks(d, g)
        s["rank_biserial_ci95"] = boot_median(d, g, f=rank_biserial) if col == "first_packet_ms" else None
        s["delta_lag1_rank_autocorr"] = {k: float(pd.Series(d[g == k]).rank().autocorr(1)) for k in np.unique(g)}
        s["delta_skewness"] = float(((d - d.mean()) ** 3).mean() / d.std() ** 3)
        s["median_ratio"] = float(np.median(x.cold) / np.median(x.warm))
        s["cold"], s["warm"] = desc(x.cold), desc(x.warm)
        s["cold_ci95"], s["warm_ci95"] = boot_median(x.cold.to_numpy(), g), boot_median(x.warm.to_numpy(), g)
        out[col] = s
    ids = w.index[use]
    cold = t[(t.cache == "cold") & t.pair_id.isin(ids)]
    out["components"] = {k: desc(cold[k].dropna()) for k in ("arp_ms", "arp_to_icmp_gap_ms", "icmp_rtt_ms", "first_packet_ms")}
    out["components"]["sum_of_medians"] = sum(out["components"][k]["median"] for k in ("arp_ms", "arp_to_icmp_gap_ms", "icmp_rtt_ms"))
    out["arp_share"] = desc(cold.arp_share.dropna())
    if set(t.session_id) != {"S0"}:          # S0 was captured with an 'arp or icmp' filter, so other traffic is unknown there
        a = t[(t.cache == "cold") & t.first_sent_after_arp.notna()]
        out["first_frame_after_arp_reply"] = {f"{o}|{f}": int(n) for (o, f), n in a.groupby(["outcome", "first_sent_after_arp"]).size().items()}
    return out


def compare_os(t):
    """Windows 11 against Ubuntu on the same laptop. The sessions were not recorded at the same time, so this is descriptive."""
    part = {}
    for name, ids in (("windows", MAIN), ("ubuntu", UBUNTU)):
        x = t[t.session_id.isin(ids)]
        w = x.pivot(index="pair_id", columns="cache")
        use = ((w["outcome"] == "OK") & (w["valid_condition"] == 1)).all(axis=1)
        v = w["first_packet_ms"][use]
        cold = x[(x.cache == "cold") & x.pair_id.isin(w.index[use])].set_index("pair_id").reindex(w.index[use])
        part[name] = {"session": x.drop_duplicates("pair_id").set_index("pair_id").session_id.reindex(w.index[use]).to_numpy(),
                      "cold": v.cold.to_numpy(), "warm": v.warm.to_numpy(), "delta": (v.cold - v.warm).to_numpy(), "arp_ms": cold.arp_ms.to_numpy(),
                      "arp_to_icmp_gap_ms": cold.arp_to_icmp_gap_ms.to_numpy()}
    rng, out = np.random.default_rng(1), {}

    def draw(name, k):
        d = part[name]
        return np.median(np.concatenate([rng.choice(d[k][d["session"] == s], (d["session"] == s).sum()) for s in np.unique(d["session"])]))
    for k in ("cold", "warm", "delta", "arp_ms", "arp_to_icmp_gap_ms"):
        b = [draw("ubuntu", k) - draw("windows", k) for _ in range(BOOT // 5)]
        out[k] = {"windows": float(np.median(part["windows"][k])), "ubuntu": float(np.median(part["ubuntu"][k])),
                  "difference": float(np.median(part["ubuntu"][k]) - np.median(part["windows"][k])), "ci95": [float(v) for v in np.percentile(b, [2.5, 97.5])]}
    return out


def exp2():
    """RTT against frame size: the 9 sizes of one round share the same moment, so whole rounds are resampled"""
    d = pd.read_csv(RES / "exp2_per_ping.csv")
    m = d.pivot(index="round", columns="req_frame_len", values="icmp_rtt_ms")
    x = m.columns.to_numpy(float)
    fit = lambda a: np.polyfit(x, np.median(a, axis=0), 1)
    b1, b0 = fit(m.to_numpy())
    rng = np.random.default_rng(1)
    s = np.array([fit(m.to_numpy()[rng.integers(0, len(m), len(m))])[0] for _ in range(BOOT)]) * 1000
    ci = np.percentile(s, [2.5, 97.5])
    return {"rounds": len(m), "sizes": len(x), "slope_us_per_byte": b1 * 1000, "slope_ci95": ci.tolist(), "intercept_ms": b0,
            "model_rate_mbps": 16 / (b1 * 1000), "model_rate_ci95": [16 / ci[1], 16 / ci[0] if ci[0] > 0 else None]}


def main():
    t = pd.read_csv(RES / "trials_all.csv")
    full = t.groupby("pair_id").cache.transform("nunique") == 2
    t = t[full]
    out = {s: analyse(t[t.session_id == s]) for s in sorted(t.session_id.unique())}
    out["main"] = analyse(t[t.session_id.isin(MAIN)])
    out["main_plus_S1"] = analyse(t[t.session_id.isin(MAIN + ["S1"])])
    if t.session_id.isin(UBUNTU).any():
        out["ubuntu"] = analyse(t[t.session_id.isin(UBUNTU)])
        out["os_comparison"] = compare_os(t)
    out["exp2"] = exp2()
    json.dump(out, open(RES / "paired_stats.json", "w", encoding="utf-8"), indent=1, default=float)
    for k, v in out.items():
        if k == "os_comparison":
            print("ubuntu - windows", {a: (round(b["windows"], 3), round(b["ubuntu"], 3), np.round(b["ci95"], 3).tolist()) for a, b in v.items()})
            continue
        if k == "exp2":
            print("exp2", {a: (np.round(b, 3).tolist() if isinstance(b, list) else round(float(b), 3)) for a, b in v.items()})
            continue
        f = v["first_packet_ms"]
        print(f"{k}: pairs {v['pairs']} used {v['pairs_used_for_latency']} | cold {f['cold']['median']:.2f} warm {f['warm']['median']:.2f} | delta {f['delta']['median']:.2f} "
              f"CI {f['delta_ci95'][0]:.2f}-{f['delta_ci95'][1]:.2f} | z {f['z']:.2f} p {f['p']:.1e} r_rb {f['rank_biserial']:.3f} | sign {f['sign_test']['positive']}/{f['sign_test']['negative']} (10^{f['sign_test']['log10_p']:.1f}) "
              f"skew {f['delta_skewness']:.1f} | ARP share {v['arp_share']['median']:.3f} ({v['arp_share']['q1']:.2f}-{v['arp_share']['q3']:.2f}) | sum of medians {v['components']['sum_of_medians']:.2f}")
        print(f"   loss cold {v['loss']['cold']['failed']}/{v['loss']['cold']['n']} CI {100*v['loss']['cold']['ci95'][0]:.1f}-{100*v['loss']['cold']['ci95'][1]:.1f}% warm {v['loss']['warm']['failed']} McNemar {v['mcnemar']} | invalid {v['invalid_condition']} | {v['outcomes']} | after ARP: {v.get('first_frame_after_arp_reply')}")


if __name__ == "__main__":
    main()
