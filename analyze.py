"""
analyze.py - turns the captures in ../data into tables (../results) and figures (../figures).

Run:  python scripts/analyze.py
Needs: tshark (Wireshark) on the default path, pandas, numpy, matplotlib.
"""
import json
import subprocess
from io import StringIO
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent   # all files sit in this one folder
import os
DATA = RES = ROOT
FIG = Path(os.environ.get("FIG_DIR", ROOT))  # FIG_DIR/FIG_DPI: high-res copies for the poster
RES.mkdir(exist_ok=True)
FIG.mkdir(exist_ok=True)
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"

TARGET_IP = "192.168.1.1"
MY_IP = "192.168.1.246"
MY_WIFI_MAC = "80:a5:89:00:00:01"
MY_ETH_MAC = "38:d5:47:00:00:08"

# chart styling (reference palette, light mode, print)
C1, C2, C3 = "#257de0", "#f47230", "#00b894"
TXT, TXT2, GRID = "#191919", "#666666", "#e4e4e4"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": TXT2,
    "axes.labelcolor": TXT, "xtick.color": TXT2, "ytick.color": TXT2,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.axisbelow": True, "figure.dpi": int(os.environ.get("FIG_DPI", 200)), "savefig.bbox": "tight",
    "legend.frameon": False,
})


def tshark_fields(pcap, fields, display_filter=None):
    cmd = [TSHARK, "-r", str(pcap), "-T", "fields", "-E", "header=y", "-E", "separator=\t",
           "-E", "occurrence=f"]
    if display_filter:
        cmd += ["-Y", display_filter]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    return pd.read_csv(StringIO(out), sep="\t", dtype=str, keep_default_na=False)


def utc_to_epoch(s):
    return pd.to_datetime(s, utc=True).astype("int64") / 1e9


def describe(x):
    x = np.asarray(x, dtype=float)
    x = x[~np.isnan(x)]
    if len(x) == 0:
        return {}
    return {"n": int(len(x)), "mean": float(x.mean()), "std": float(x.std(ddof=1)) if len(x) > 1 else 0.0,
            "median": float(np.median(x)), "p5": float(np.percentile(x, 5)),
            "p95": float(np.percentile(x, 95)), "min": float(x.min()), "max": float(x.max())}


def boot_ci_diff_median(a, b, n=5000, seed=1):
    rng = np.random.default_rng(seed)
    a, b = np.asarray(a), np.asarray(b)
    d = [np.median(rng.choice(a, len(a))) - np.median(rng.choice(b, len(b))) for _ in range(n)]
    return float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))


def mann_whitney_p(a, b):
    """two-sided Mann-Whitney U, normal approximation (no scipy needed)"""
    a, b = np.asarray(a), np.asarray(b)
    n1, n2 = len(a), len(b)
    ranks = pd.Series(np.concatenate([a, b])).rank().values
    u1 = ranks[:n1].sum() - n1 * (n1 + 1) / 2
    mu, sigma = n1 * n2 / 2, np.sqrt(n1 * n2 * (n1 + n2 + 1) / 12)
    z = (u1 - mu) / sigma
    from math import erfc, sqrt
    return float(u1), float(z), float(erfc(abs(z) / sqrt(2)))


summary = {}

# ------------------------------------------------------------------ Exp 1
def exp1():
    pk = tshark_fields(DATA / "exp1_arp.pcapng",
                       ["frame.number", "frame.time_epoch", "frame.len", "eth.src", "eth.dst", "eth.type",
                        "arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
                        "ip.src", "ip.dst", "icmp.type", "icmp.seq"])
    pk["t"] = pk["frame.time_epoch"].astype(float)
    arp_req = pk[(pk["arp.opcode"] == "1") & (pk["eth.src"] == MY_WIFI_MAC) & (pk["arp.dst.proto_ipv4"] == TARGET_IP)]
    arp_rep = pk[(pk["arp.opcode"] == "2") & (pk["arp.src.proto_ipv4"] == TARGET_IP)]
    icmp_req = pk[(pk["icmp.type"] == "8") & (pk["ip.dst"] == TARGET_IP)]
    icmp_rep = pk[(pk["icmp.type"] == "0") & (pk["ip.src"] == TARGET_IP)]

    tr = pd.read_csv(DATA / "exp1_trials.csv")
    tr["t0"] = utc_to_epoch(tr["utc"])
    rows = []
    for _, r in tr.iterrows():
        t0 = r["t0"]
        t_end = t0 + r["app_ms"] / 1000 + 0.02   # only packets sent while this ping call was active
        q = icmp_req[(icmp_req.t >= t0 - 0.05) & (icmp_req.t <= t_end)]
        if q.empty:
            a = arp_req[(arp_req.t >= t0 - 0.05) & (arp_req.t <= t_end)]
            ar = arp_rep[(arp_rep.t >= t0 - 0.05) & (arp_rep.t <= t_end)]
            rows.append({"trial": r["trial"], "cond": r["cond"], "app_ms": r["app_ms"], "status": r["status"],
                         "arp_seen": not a.empty, "arp_req_dst": a.iloc[0]["eth.dst"] if not a.empty else "",
                         "arp_ms": (ar.iloc[0].t - a.iloc[0].t) * 1000 if (not a.empty and not ar.empty) else np.nan,
                         "host_gap_ms": np.nan, "icmp_rtt_ms": np.nan, "first_packet_ms": np.nan,
                         "icmp_frame_len": np.nan, "icmp_sent": False})
            continue
        q = q.iloc[0]
        rep = icmp_rep[(icmp_rep["icmp.seq"] == q["icmp.seq"]) & (icmp_rep.t >= q.t)]
        rtt = (rep.iloc[0].t - q.t) * 1000 if not rep.empty else np.nan
        a = arp_req[(arp_req.t >= t0 - 0.05) & (arp_req.t <= q.t)]
        arp_ms = gap_ms = first_ms = np.nan
        arp_dst = ""
        if not a.empty:
            a0 = a.iloc[0]
            arp_dst = a0["eth.dst"]
            ar = arp_rep[(arp_rep.t >= a0.t) & (arp_rep.t <= q.t + 0.001)]
            if not ar.empty:
                arp_ms = (ar.iloc[0].t - a0.t) * 1000
                gap_ms = (q.t - ar.iloc[0].t) * 1000
            if not rep.empty:
                first_ms = (rep.iloc[0].t - a0.t) * 1000
        if np.isnan(first_ms):
            first_ms = rtt
        rows.append({"trial": r["trial"], "cond": r["cond"], "app_ms": r["app_ms"], "status": r["status"],
                     "arp_seen": not a.empty, "arp_req_dst": arp_dst, "arp_ms": arp_ms,
                     "host_gap_ms": gap_ms, "icmp_rtt_ms": rtt, "first_packet_ms": first_ms,
                     "icmp_frame_len": int(q["frame.len"]), "icmp_sent": True})
    df = pd.DataFrame(rows)
    df.to_csv(RES / "exp1_per_trial.csv", index=False)

    cold = df[df.cond == "cold"]
    warm = df[df.cond == "warm"]
    cold_ok = cold[cold.arp_seen & cold.arp_ms.notna() & (cold.status == "Success")]
    # failed cold trials: how many ARP requests/replies were seen around them?
    fails = cold[cold.status != "Success"][["trial", "app_ms", "arp_seen", "arp_ms", "icmp_sent"]] \
        .to_dict(orient="records")
    s = {
        "failed_cold_trials": fails,
        "trials_cold": int(len(cold)), "trials_warm": int(len(warm)),
        "cold_with_arp": int(len(cold_ok)),
        "warm_with_arp": int(warm.arp_seen.sum()),
        "cold_lost": int((cold.status != "Success").sum()), "warm_lost": int((warm.status != "Success").sum()),
        "arp_req_broadcast_share": float((cold_ok.arp_req_dst == "ff:ff:ff:ff:ff:ff").mean()) if len(cold_ok) else None,
        "arp_ms": describe(cold_ok.arp_ms),
        "host_gap_ms": describe(cold_ok.host_gap_ms),
        "cold_icmp_rtt_ms": describe(cold_ok.icmp_rtt_ms),
        "warm_icmp_rtt_ms": describe(warm.icmp_rtt_ms),
        "cold_first_packet_ms": describe(cold_ok.first_packet_ms),
        "warm_first_packet_ms": describe(warm.first_packet_ms),
        "cold_app_ms": describe(cold_ok.app_ms),
        "warm_app_ms": describe(warm.app_ms),
    }
    a, b = cold_ok.first_packet_ms.dropna().values, warm.first_packet_ms.dropna().values
    s["first_packet_diff_median_ms"] = float(np.median(a) - np.median(b))
    s["first_packet_diff_ci95"] = boot_ci_diff_median(a, b)
    s["first_packet_ratio_median"] = float(np.median(a) / np.median(b))
    s["mannwhitney_first_packet"] = dict(zip(["U", "z", "p"], mann_whitney_p(a, b)))
    warm_ok = warm[warm.status == "Success"]
    a2, b2 = cold_ok.app_ms.values, warm_ok.app_ms.values
    s["app_diff_median_ms"] = float(np.median(a2) - np.median(b2))
    s["app_diff_ci95"] = boot_ci_diff_median(a2, b2)
    s["mannwhitney_app"] = dict(zip(["U", "z", "p"], mann_whitney_p(a2, b2)))
    s["arp_share_of_first_packet_median"] = float(np.median(cold_ok.arp_ms / cold_ok.first_packet_ms))
    summary["exp1"] = s

    # Fig 1: first-packet delay, cold vs warm (wire level), box + jittered dots
    fig, ax = plt.subplots(figsize=(3.4, 2.6))
    data = [b, a]
    bp = ax.boxplot(data, widths=0.45, showfliers=False, patch_artist=True,
                    medianprops=dict(color=TXT, linewidth=1.5), whiskerprops=dict(color=TXT2),
                    capprops=dict(color=TXT2), boxprops=dict(linewidth=0.8, edgecolor=TXT2))
    for patch, c in zip(bp["boxes"], [C1, C2]):
        patch.set_facecolor(c)
        patch.set_alpha(0.25)
    rng = np.random.default_rng(0)
    for i, (d, c) in enumerate(zip(data, [C1, C2]), start=1):
        ax.scatter(i + rng.uniform(-0.15, 0.15, len(d)), d, s=8, color=c, alpha=0.7, linewidths=0)
        ax.annotate(f"medyan {np.median(d):.2f} ms", (i + 0.27, np.median(d)), fontsize=7.5, color=TXT, va="center")
    ax.set_xticks([1, 2], ["Sıcak önbellek\n(ARP kaydı var)", "Soğuk önbellek\n(ARP kaydı silindi)"])
    ax.set_ylabel("İlk paket gecikmesi (ms)")
    ax.set_xlim(0.5, 2.9)
    ycap = 20
    ax.set_ylim(0, ycap)
    for i, d in enumerate(data, start=1):  # values above the axis are counted, not hidden
        n_over = int((np.asarray(d) > ycap).sum())
        if n_over:
            ax.annotate(f"{n_over} değer > {ycap} ms (en çok {np.max(d):.0f})", (i, ycap), xytext=(0, -9),
                        textcoords="offset points", ha="center", fontsize=6.5, color=TXT2)
    pass  # ax.set_title("İlk paket gecikmesi (Wireshark zaman damgası)", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig1_cold_vs_warm.png")
    plt.close(fig)

    # Fig 2: ECDF of ARP resolution time
    fig, ax = plt.subplots(figsize=(3.4, 2.4))
    x = np.sort(cold_ok.arp_ms.values)
    ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=C2, linewidth=2)
    med = np.median(x)
    ax.axvline(med, color=TXT2, linewidth=0.8, linestyle="--")
    ax.annotate(f"medyan {med:.2f} ms", (med, 0.08), xytext=(5, 0), textcoords="offset points", fontsize=7.5, color=TXT)
    ax.set_xlabel("ARP çözümleme süresi: istek → yanıt (ms)")
    ax.set_ylabel("Kümülatif oran")
    ax.set_ylim(0, 1.02)
    pass  # ax.set_title("ARP çözümleme süresinin dağılımı (ECDF)", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig2_arp_ecdf.png")
    plt.close(fig)

    # Fig 3: decomposition (median components), horizontal stacked bars
    comp_cold = [np.median(cold_ok.arp_ms), np.median(cold_ok.host_gap_ms), np.median(cold_ok.icmp_rtt_ms)]
    comp_warm = [0, 0, np.median(warm.icmp_rtt_ms)]
    labels = ["ARP istek→yanıt", "Host kuyruğu (ARP yanıtı→ICMP)", "ICMP gidiş-dönüş"]
    colors = [C2, C3, C1]
    fig, ax = plt.subplots(figsize=(3.4, 1.9))
    for yi, comps in zip([1, 0], [comp_cold, comp_warm]):
        left = 0
        for v, c, lab in zip(comps, colors, labels):
            if v > 0:
                ax.barh(yi, v, left=left, color=c, height=0.5, edgecolor="white", linewidth=2,
                        label=lab if yi == 1 else None)
                left += v
        ax.annotate(f"{left:.2f} ms", (left, yi), xytext=(4, 0), textcoords="offset points", va="center",
                    fontsize=7.5, color=TXT)
    ax.set_yticks([0, 1], ["Sıcak", "Soğuk"])
    ax.set_xlabel("Medyan süre (ms)")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.38), ncol=2, fontsize=7)
    ax.set_xlim(0, max(sum(comp_cold), sum(comp_warm)) * 1.3)
    pass  # ax.set_title("Soğuk önbellekte gecikmenin bileşenleri", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig3_decomposition.png")
    plt.close(fig)


# ------------------------------------------------------------------ Exp 2
def wire_efficiency(icmp_payload):
    """Ethernet II, IPv4 + ICMP echo. Returns (frame bytes incl. FCS, on-wire bytes, efficiency)"""
    frame = max(14 + 20 + 8 + icmp_payload + 4, 64)
    wire = frame + 8 + 12  # preamble+SFD, inter-frame gap
    return frame, wire, icmp_payload / wire


def exp2():
    pk = tshark_fields(DATA / "exp2_size.pcapng",
                       ["frame.time_epoch", "frame.len", "ip.src", "ip.dst", "icmp.type", "icmp.seq", "eth.padding"])
    pk["t"] = pk["frame.time_epoch"].astype(float)
    req = pk[(pk["icmp.type"] == "8") & (pk["ip.dst"] == TARGET_IP)]
    rep = pk[(pk["icmp.type"] == "0") & (pk["ip.src"] == TARGET_IP)]
    tr = pd.read_csv(DATA / "exp2_trials.csv")
    tr["t0"] = utc_to_epoch(tr["utc"])
    rows = []
    for _, r in tr.iterrows():
        q = req[(req.t >= r.t0 - 0.05) & (req.t <= r.t0 + 1.0)]
        if q.empty:
            continue
        q = q.iloc[0]
        p = rep[(rep["icmp.seq"] == q["icmp.seq"]) & (rep.t >= q.t)]
        rtt = (p.iloc[0].t - q.t) * 1000 if not p.empty else np.nan
        rep_len = int(p.iloc[0]["frame.len"]) if not p.empty else np.nan
        rows.append({"payload": int(r.payload), "round": int(r["round"]), "req_frame_len": int(q["frame.len"]),
                     "rep_frame_len": rep_len, "icmp_rtt_ms": rtt, "app_ms": r.app_ms, "status": r.status})
    df = pd.DataFrame(rows)
    df.to_csv(RES / "exp2_per_ping.csv", index=False)

    g = df.groupby("payload").agg(n=("icmp_rtt_ms", "count"), req_frame_len=("req_frame_len", "first"),
                                  rep_frame_len=("rep_frame_len", "first"),
                                  rtt_median=("icmp_rtt_ms", "median"),
                                  rtt_q1=("icmp_rtt_ms", lambda x: x.quantile(0.25)),
                                  rtt_q3=("icmp_rtt_ms", lambda x: x.quantile(0.75)),
                                  rtt_mean=("icmp_rtt_ms", "mean"), rtt_std=("icmp_rtt_ms", "std"),
                                  lost=("status", lambda x: int((x != "Success").sum()))).reset_index()
    eff = g.payload.apply(wire_efficiency)
    g["eth_frame_bytes_with_fcs"] = [e[0] for e in eff]
    g["on_wire_bytes"] = [e[1] for e in eff]
    g["theoretical_efficiency"] = [e[2] for e in eff]
    g.to_csv(RES / "exp2_by_size.csv", index=False)

    # linear fit RTT = a + b*frame_bytes (median per size), slope -> effective rate
    fit = np.polyfit(g.req_frame_len, g.rtt_median, 1)
    eff_rate_mbps = (2 * 8) / (fit[0] / 1000) / 1e6 if fit[0] > 0 else None  # bytes cross twice
    resid = g.rtt_median - np.polyval(fit, g.req_frame_len)
    r2 = 1 - (resid ** 2).sum() / ((g.rtt_median - g.rtt_median.mean()) ** 2).sum()
    summary["exp2"] = {"by_size": g.round(4).to_dict(orient="records"),
                       "fit_intercept_ms": float(fit[1]), "fit_slope_us_per_byte": float(fit[0] * 1000),
                       "fit_r2": float(r2), "effective_rate_mbps": eff_rate_mbps,
                       "total_pings": int(len(df)), "lost": int((df.status != "Success").sum())}

    # Fig 4: RTT vs frame size
    fig, ax = plt.subplots(figsize=(3.4, 2.5))
    ax.vlines(g.req_frame_len, g.rtt_q1, g.rtt_q3, color=C1, linewidth=2, alpha=0.45, label="Çeyrekler arası (IQR)")
    ax.plot(g.req_frame_len, g.rtt_median, "o", color=C1, markersize=5, label="Medyan RTT")
    xs = np.linspace(g.req_frame_len.min(), g.req_frame_len.max(), 50)
    ax.plot(xs, np.polyval(fit, xs), color=C2, linewidth=1.5, linestyle="--",
            label=f"Doğrusal uyum (R²={r2:.2f})")
    ax.set_xlabel("Yakalanan çerçeve boyutu (bayt, FCS hariç)")
    ax.set_ylabel("ICMP RTT (ms)")
    ax.legend(fontsize=7, loc="upper left")
    pass  # ax.set_title("Çerçeve boyutu ve gidiş-dönüş süresi", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig4_rtt_vs_size.png")
    plt.close(fig)

    # Fig 5: theoretical efficiency
    fig, ax = plt.subplots(figsize=(3.4, 2.4))
    pl = np.arange(0, 1473)
    e = np.array([wire_efficiency(p)[2] for p in pl]) * 100
    fr = np.array([wire_efficiency(p)[0] for p in pl])
    ax.plot(fr, e, color=C1, linewidth=2)
    ax.plot(g.eth_frame_bytes_with_fcs, g.theoretical_efficiency * 100, "o", color=C2, markersize=5,
            label="Deneyde kullanılan boyutlar")
    for _, row in g.iloc[[0, -1]].iterrows():
        ax.annotate(f"{row.theoretical_efficiency * 100:.1f}%", (row.eth_frame_bytes_with_fcs, row.theoretical_efficiency * 100),
                    xytext=(5, -10), textcoords="offset points", fontsize=7.5, color=TXT)
    ax.set_xlabel("Ethernet çerçeve boyutu (bayt, FCS dahil)")
    ax.set_ylabel("Kullanıcı verisi oranı (%)")
    ax.set_ylim(0, 100)
    ax.legend(fontsize=7, loc="lower right")
    pass  # ax.set_title("Çerçeve boyutuna göre kuramsal verim", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig5_efficiency.png")
    plt.close(fig)


# ------------------------------------------------------------------ Exp 3/4 passive census
CENSUS_FIELDS = ["frame.len", "eth.src", "eth.dst", "eth.type", "eth.len", "eth.dst.ig", "eth.src.lg",
                 "eth.padding", "llc.dsap", "eth.src.oui_resolved", "_ws.col.Protocol", "arp.opcode",
                 "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "dhcp.option.dhcp", "ip.src",
                 "vlan.id", "vlan.priority", "vlan.etype"]

ETYPE_NAMES = {"0x0800": "IPv4", "0x86dd": "IPv6", "0x0806": "ARP", "0x888e": "EAPOL", "0x8100": "802.1Q",
               "0x88cc": "LLDP", "0x893a": "IEEE 1905.1"}


def census(pcap, my_mac):
    pk = tshark_fields(pcap, CENSUS_FIELDS)
    pk["len"] = pk["frame.len"].astype(int)
    pk["ftype"] = np.where(pk["eth.type"] != "", "Ethernet II", np.where(pk["eth.len"] != "", "IEEE 802.3 (LLC)", "?"))
    pk["vlan_tagged"] = pk["eth.type"] == "0x8100"
    inner = np.where(pk["vlan_tagged"], pk["vlan.etype"], pk["eth.type"])  # protocol behind an 802.1Q tag
    pk["etype"] = pd.Series(inner, index=pk.index).map(lambda t: ETYPE_NAMES.get(t, t if t else "uzunluk alanı (802.3)"))
    pk["dclass"] = np.where(pk["eth.dst"] == "ff:ff:ff:ff:ff:ff", "Broadcast",
                            np.where(pk["eth.dst.ig"].isin(["1", "True"]), "Multicast", "Unicast"))
    pk["direction"] = np.where(pk["eth.src"] == my_mac, "giden", "gelen")
    bins = [0, 64, 127, 255, 511, 1023, 1518, 100000]
    labels = ["≤64", "65–127", "128–255", "256–511", "512–1023", "1024–1518", ">1518"]
    pk["size_bin"] = pd.cut(pk["len"], bins=bins, labels=labels)
    srcs = pk.drop_duplicates("eth.src")
    res = {
        "frames": int(len(pk)), "bytes": int(pk.len.sum()),
        "frame_type": pk.ftype.value_counts().to_dict(),
        "ethertype": pk.etype.value_counts().to_dict(),
        "dst_class": pk.dclass.value_counts().to_dict(),
        "size_bins": pk.size_bin.value_counts().reindex(labels).fillna(0).astype(int).to_dict(),
        "len_stats": describe(pk.len),
        "padded_frames": int((pk["eth.padding"] != "").sum()),
        "short_frames_lt60": int((pk.len < 60).sum()),
        "unique_src_macs": int(len(srcs)),
        "locally_administered_src_macs": int(srcs["eth.src.lg"].isin(["1", "True"]).sum()),
        "src_vendors": srcs["eth.src.oui_resolved"].replace("", "(bilinmiyor/yerel)").value_counts().to_dict(),
        "llc_dsap": pk.loc[pk.ftype == "IEEE 802.3 (LLC)", "llc.dsap"].value_counts().to_dict(),
        "direction": pk.direction.value_counts().to_dict(),
        "incoming_unicast_to_me": int(((pk.direction == "gelen") & (pk["eth.dst"] == my_mac)).sum()),
        "arp_requests": int((pk["arp.opcode"] == "1").sum()), "arp_replies": int((pk["arp.opcode"] == "2").sum()),
        "dhcp_msg_types": pk["dhcp.option.dhcp"].replace("", np.nan).dropna().value_counts().to_dict(),
        "protocols_top": pk["_ws.col.protocol"].value_counts().head(12).to_dict(),
        "vlan_tagged": int(pk.vlan_tagged.sum()),
        "vlan_tagged_incoming": int((pk.vlan_tagged & (pk.direction == "gelen")).sum()),
        "vlan_tagged_outgoing": int((pk.vlan_tagged & (pk.direction == "giden")).sum()),
        "vlan_ids": pk.loc[pk.vlan_tagged, "vlan.id"].value_counts().to_dict(),
        "vlan_priorities": pk.loc[pk.vlan_tagged, "vlan.priority"].value_counts().to_dict(),
        "short_frames_lt60_outgoing": int(((pk.len < 60) & (pk.direction == "giden")).sum()),
        "llc_sources": int(pk.loc[pk.ftype == "IEEE 802.3 (LLC)", "eth.src"].nunique()),
        "llc_protocols": pk.loc[pk.ftype == "IEEE 802.3 (LLC)", "_ws.col.protocol"].value_counts().to_dict(),
    }
    return pk, res


def exp34():
    pk3, r3 = census(DATA / "exp3_passive.pcapng", MY_WIFI_MAC)
    summary["exp3_wifi_passive"] = r3
    pk3.drop(columns=["size_bin"]).to_csv(RES / "exp3_frames.csv", index=False)
    eth_file = DATA / "exp4_ethernet_passive.pcapng"
    pk4 = None
    if eth_file.exists():
        pk4, r4 = census(eth_file, MY_ETH_MAC)
        # what did our wired host send, and did anybody answer it?
        mine = pk4[pk4.direction == "giden"]
        r4["sent_by_me_protocols"] = mine["_ws.col.protocol"].value_counts().to_dict()
        r4["dhcp_discover_sent"] = int((mine["dhcp.option.dhcp"] == "1").sum())
        r4["dhcp_offer_received"] = int(((pk4.direction == "gelen") & (pk4["dhcp.option.dhcp"] == "2")).sum())
        summary["exp4_ethernet_passive"] = r4
        pk4.drop(columns=["size_bin"]).to_csv(RES / "exp4_frames.csv", index=False)

    # Fig 6: destination class + frame type, both captures, 100% horizontal bars
    groups = [("Wi-Fi (Deney 3)", pk3)] + ([("Kablolu Ethernet (Deney 4)", pk4)] if pk4 is not None else [])
    fig, ax = plt.subplots(figsize=(3.4, 1.3 + 0.45 * len(groups)))
    cats = ["Unicast", "Multicast", "Broadcast"]
    for yi, (name, d) in enumerate(groups[::-1]):
        share = d.dclass.value_counts(normalize=True).reindex(cats).fillna(0) * 100
        left = 0
        for c, col in zip(cats, [C1, C3, C2]):
            ax.barh(yi, share[c], left=left, color=col, height=0.5, edgecolor="white", linewidth=2,
                    label=c if yi == 0 else None)
            if share[c] >= 7:
                ax.text(left + share[c] / 2, yi, f"{share[c]:.0f}%", ha="center", va="center", fontsize=7, color="white")
            left += share[c]
    ax.set_yticks(range(len(groups)), [g[0] for g in groups[::-1]])
    ax.set_xlim(0, 100)
    ax.set_xlabel("Çerçeve payı (%)")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.45, -0.45), ncol=3, fontsize=7)
    pass  # ax.set_title("Hedef MAC adresi türüne göre çerçeveler", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig6_dst_class.png")
    plt.close(fig)

    # Fig 7: frame size distribution (Wi-Fi passive)
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    sb = pk3.size_bin.value_counts(normalize=True).reindex(pk3.size_bin.cat.categories).fillna(0) * 100
    sb = sb[sb.index != ">1518"] if sb.get(">1518", 0) == 0 else sb
    ax.bar(range(len(sb)), sb.values, color=C1, width=0.7)
    for i, v in enumerate(sb.values):
        ax.text(i, v + 1, f"{v:.0f}%", ha="center", fontsize=7, color=TXT)
    ax.set_xticks(range(len(sb)), [s.replace("–", "–\n") for s in sb.index], rotation=0, fontsize=6.5)
    ax.set_xlabel("Çerçeve boyutu aralığı (bayt)")
    ax.set_ylabel("Çerçeve payı (%)")
    ax.set_ylim(0, sb.max() * 1.18)
    ax.grid(axis="x", visible=False)
    pass  # ax.set_title("Pasif yakalamada çerçeve boyutu dağılımı", fontsize=8.5, color=TXT, loc="left")
    fig.savefig(FIG / "fig7_size_hist.png")
    plt.close(fig)


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    exp1()
    exp2()
    exp34()
    (RES / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    print(json.dumps(summary, indent=1, ensure_ascii=False, default=str)[:12000])
