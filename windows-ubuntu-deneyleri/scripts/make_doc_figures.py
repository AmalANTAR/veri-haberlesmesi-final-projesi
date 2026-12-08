"""Extra figures for the paper, the slides and the poster (figures/belge/*.png). The article's own figures are in make_figures.py."""
import json

import numpy as np
import pandas as pd

import make_figures as M
from make_figures import COLD, GRID, INK, INK2, RES, ROOT, WARM, FuncFormatter, plt

OUT = M.OUT = ROOT / "figures" / "belge"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams["savefig.dpi"] = 600
W = 3.4


def tr(v, n=2):
    return f"{v:.{n}f}".replace(".", ",")


def latency(s):
    """median first-packet delay in the four conditions, whiskers: quartiles"""
    fig, ax = plt.subplots(figsize=(W, 2.0))
    rows = [("main", "warm", 0), ("main", "cold", 1), ("ubuntu", "warm", 2.6), ("ubuntu", "cold", 3.6)]
    for os_, c, y in rows:
        d = s[os_]["first_packet_ms"][c]
        ax.barh(y, d["median"], height=0.72, color=COLD if c == "cold" else WARM)
        ax.plot([d["q1"], d["q3"]], [y, y], color=INK, lw=0.9, solid_capstyle="butt")
        for q in ("q1", "q3"):
            ax.plot([d[q], d[q]], [y - 0.14, y + 0.14], color=INK, lw=0.9)
        ax.text(d["q3"] + 0.15, y, f"{tr(d['median'])} ms", va="center", fontsize=9, weight="bold")
    ax.set_yticks([r[2] for r in rows], ["Sıcak", "Soğuk"] * 2, fontsize=8.5, color=INK)
    for y, name in ((0.5, "Windows\n11"), (3.1, "Ubuntu\n24.04")):
        ax.text(-1.15, y, name, ha="right", va="center", fontsize=9, weight="bold")
    ax.invert_yaxis()
    ax.set_xlim(0, 7.6)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_color(INK2)
    ax.grid(axis="x", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.set_xlabel("İlk paket gecikmesi (ms)")
    M.save(fig, "gecikme.png")


def rtt_size(g, fit):
    fig, ax = plt.subplots(figsize=(W, 2.2))
    ax.vlines(g.req_frame_len, g.rtt_q1, g.rtt_q3, color=WARM, lw=2, alpha=0.4, label="Ölçümlerin ortadaki yarısı")
    ax.plot(g.req_frame_len, g.rtt_median, "o", color=WARM, ms=4.5, label="Medyan", mec="white", mew=0.6)
    x = np.array([g.req_frame_len.min(), g.req_frame_len.max()])
    ax.plot(x, np.polyval(fit, x), color=COLD, lw=1.5, ls="--", label="Doğrusal uyum")
    ax.set_xlabel("Çerçeve boyutu (bayt, FCS hariç)")
    ax.set_ylabel("Gidiş-dönüş süresi (ms)")
    ax.set_ylim(0, 5.2)
    ax.grid(color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.legend(fontsize=7.5, loc="upper left", frameon=False, labelspacing=0.25, borderpad=0.1)
    M.save(fig, "cerceve_rtt.png")


def efficiency(g):
    fig, ax = plt.subplots(figsize=(W, 2.2))
    p = np.arange(0, 1473)
    frame = np.maximum(p + 46, 64)
    ax.plot(frame, 100 * p / (frame + 20), color=WARM, lw=1.8)
    ax.plot(g.eth_frame_bytes_with_fcs, g.theoretical_efficiency * 100, "o", color=COLD, ms=4.5, mec="white", mew=0.6)
    a, b = g.iloc[0], g.iloc[-1]
    ax.text(a.eth_frame_bytes_with_fcs + 45, 100 * a.theoretical_efficiency - 1, "64 bayt: %" + tr(100 * a.theoretical_efficiency, 0), va="center", fontsize=8.5, weight="bold")
    ax.text(b.eth_frame_bytes_with_fcs, 100 * b.theoretical_efficiency - 6, "1518 bayt: %" + tr(100 * b.theoretical_efficiency, 0), va="top", ha="right", fontsize=8.5, weight="bold")
    ax.set_xlabel("Ethernet çerçeve boyutu (bayt, FCS dâhil)")
    ax.set_ylabel("Kullanıcı verisinin oranı")
    ax.set_ylim(0, 101)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"%{v:.0f}"))
    ax.grid(color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    M.save(fig, "verim.png")


def sizes(bins, n):
    fig, ax = plt.subplots(figsize=(W, 2.0))
    keys = [k for k in bins if bins[k]]
    v = [100 * bins[k] / n for k in keys]
    ax.bar(range(len(v)), v, width=0.66, color=WARM)
    for i, x in enumerate(v):
        ax.text(i, x + 1, f"%{x:.0f}", ha="center", fontsize=8.5)
    ax.set_xticks(range(len(v)), [k.replace("–", "–\n") for k in keys], fontsize=8)
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, max(v) * 1.15)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda x, _: f"%{x:.0f}"))
    ax.grid(axis="y", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.set_xlabel("Çerçeve boyutu (bayt)")
    ax.set_ylabel("Çerçevelerin oranı")
    M.save(fig, "boyut.png")


if __name__ == "__main__":
    s = json.load(open(RES / "paired_stats.json", encoding="utf-8"))
    old = json.load(open(RES / "summary.json", encoding="utf-8"))
    t = pd.read_csv(RES / "trials_all.csv")
    latency(s)
    g = pd.DataFrame(old["exp2"]["by_size"])
    rtt_size(g, np.polyfit(g.req_frame_len, g.rtt_median, 1))
    efficiency(g)
    sizes(old["exp3_wifi_passive"]["size_bins"], old["exp3_wifi_passive"]["frames"])
    M.timeline()
    M.ecdf(t)
    M.deltas(s)
    M.share(t)
    M.queue(json.load(open(RES / "queue_test.json", encoding="utf-8")))
