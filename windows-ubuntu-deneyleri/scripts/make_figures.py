"""
make_figures.py - draws the five figures of the article from results/trials_all.csv, paired_stats.json and queue_test.json.
Output: figures/josat/*.png (one text column wide, 7.4 cm)
"""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import FuncFormatter, NullFormatter, NullLocator

from paired_stats import MAIN, RES, ROOT, UBUNTU

OUT = ROOT / "figures" / "josat"
OUT.mkdir(parents=True, exist_ok=True)
INK, INK2, GRID = "#191919", "#666666", "#e4e4e4"
COLD, WARM = "#f47230", "#257de0"          # cache state
WIN, UBU = "#6a4ce2", "#00a888"            # operating system
W = 2.91
LABEL = {"S4": "W1", "S2": "W2", "S3": "W3", "S11": "U1", "S12": "U2", "S13": "U3"}
plt.rcParams.update({"font.family": ["Calibri", "Carlito", "DejaVu Sans"], "font.size": 8, "axes.edgecolor": "#9c9c9c", "axes.linewidth": 0.6,
                     "axes.spines.top": False, "axes.spines.right": False, "xtick.color": INK2, "ytick.color": INK2, "axes.labelcolor": INK,
                     "xtick.major.width": 0.6, "ytick.major.width": 0.6, "xtick.major.size": 2.5, "ytick.major.size": 2.5, "text.color": INK,
                     "savefig.dpi": 400, "mathtext.default": "regular", "axes.titlesize": 8.5, "axes.titleweight": "bold"})
comma = FuncFormatter(lambda v, _: f"{v:g}".replace(".", ","))


def save(fig, name):
    fig.savefig(OUT / name, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


def timeline():
    """what is measured in a cold and in a warm trial"""
    fig, ax = plt.subplots(figsize=(W, 2.75))
    ax.set_xlim(0, 10)
    ax.set_ylim(0.2, 10)
    ax.axis("off")

    def lane(x, top, bottom, name):
        ax.plot([x, x], [bottom, top], color=INK2, lw=0.8)
        ax.text(x, top + 0.2, name, ha="center", va="bottom", fontsize=7, color=INK)

    def arrow(x0, y0, x1, y1, text, col):
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle="-|>", color=col, lw=1.1, shrinkA=0, shrinkB=0, mutation_scale=7))
        ax.text((x0 + x1) / 2, max(y0, y1) + 0.04, text, ha="center", va="bottom", fontsize=6.5, color=INK)

    def span(x, y0, y1, text):
        ax.annotate("", xy=(x, y0), xytext=(x, y1), arrowprops=dict(arrowstyle="<->", color=INK2, lw=0.7, shrinkA=0, shrinkB=0, mutation_scale=5))
        ax.text(x - 0.14, (y0 + y1) / 2, text, ha="right", va="center", fontsize=6.8, color=INK)

    ax.text(3.1, 9.75, "Soğuk deneme", ha="center", fontsize=8, weight="bold")
    ax.text(8.3, 9.75, "Sıcak deneme", ha="center", fontsize=8, weight="bold")
    for a, b, bottom in ((1.75, 4.9, 0.5), (7.0, 9.7, 0.5)):
        lane(a, 8.75, bottom, "Bilgisayar")
        lane(b, 8.75, bottom, "Modem")
    arrow(1.75, 8.1, 4.9, 7.3, "ARP isteği (yayın)", COLD)
    arrow(4.9, 6.5, 1.75, 5.2, "ARP yanıtı", COLD)
    arrow(1.75, 4.35, 4.9, 3.6, "ICMP isteği", WARM)
    arrow(4.9, 3.0, 1.75, 1.6, "ICMP yanıtı", WARM)
    span(1.5, 5.2, 8.1, "$T_{ARP}$")
    span(1.5, 4.35, 5.2, "$T_{ara}$")
    span(1.5, 1.6, 4.35, "$T_{ICMP}$")
    ax.annotate("", xy=(0.12, 1.6), xytext=(0.12, 8.1), arrowprops=dict(arrowstyle="<->", color=INK, lw=0.9, shrinkA=0, shrinkB=0, mutation_scale=6))
    ax.text(0.0, 1.05, "$D_{soğuk}$", ha="left", va="center", fontsize=7.5)
    arrow(7.0, 4.35, 9.7, 3.6, "ICMP isteği", WARM)
    arrow(9.7, 3.0, 7.0, 1.6, "ICMP yanıtı", WARM)
    span(6.75, 1.6, 4.35, "$D_{sıcak}$")
    save(fig, "sekil1_zaman.png")


def ecdf(t):
    fig, axes = plt.subplots(2, 1, figsize=(W, 3.5), sharex=True, gridspec_kw={"hspace": 0.45})
    for ax, ids, name in zip(axes, (MAIN, UBUNTU), ("Windows 11", "Ubuntu 24.04")):
        x = t[t.session_id.isin(ids) & (t.outcome == "OK")]
        for c, col, lab, lx, ly in (("warm", WARM, "Sıcak", 1.2, 62), ("cold", COLD, "Soğuk", 5.2, 47)):
            v = np.sort(x[x.cache == c].first_packet_ms.to_numpy())
            ax.plot(v, np.arange(1, len(v) + 1) / len(v) * 100, color=col, lw=1.6)
            ax.text(lx, ly, lab, ha="right" if c == "warm" else "left", fontsize=8, color=INK, weight="bold")
        ax.axhline(50, color=GRID, lw=0.8, zorder=0)
        ax.set_xscale("log")
        ax.set_xlim(0.5, 150)
        ax.set_ylim(0, 101)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"%{v:.0f}"))
        ax.xaxis.set_major_formatter(comma)
        ax.xaxis.set_minor_formatter(NullFormatter())
        ax.set_title(name, loc="left")
        ax.set_ylabel("Denemelerin oranı")
        ax.set_xticks([1, 2, 5, 10, 20, 50, 100])
        ax.xaxis.set_minor_locator(NullLocator())
        ax.tick_params(labelbottom=True)
    axes[1].set_xlabel("İlk paket gecikmesi (ms, logaritmik ölçek)")
    save(fig, "sekil2_dagilim.png")


def deltas(s):
    fig, ax = plt.subplots(figsize=(W - 0.75, 2.25))
    rows = [("Windows 11 (W1–W3)", s["main"], WIN, True)] + [(LABEL[k], s[k], WIN, False) for k in ("S4", "S2", "S3")] + \
           [("Ubuntu 24.04 (U1–U3)", s["ubuntu"], UBU, True)] + [(LABEL[k], s[k], UBU, False) for k in UBUNTU]
    y = [0, 1, 2, 3, 4.6, 5.6, 6.6, 7.6]
    for (name, r, col, pooled), yy in zip(rows, y):
        f = r["first_packet_ms"]
        ax.plot(f["delta_ci95"], [yy, yy], color=col, lw=2.4 if pooled else 1.3, solid_capstyle="butt")
        ax.plot(f["delta"]["median"], yy, "D" if pooled else "o", color=col, ms=4.5 if pooled else 4, mec="white", mew=0.7)
    ax.set_yticks(y)
    ax.set_yticklabels([r[0] for r in rows], fontsize=7.5)
    for lab, r in zip(ax.get_yticklabels(), rows):
        lab.set_color(INK)
        lab.set_weight("bold" if r[3] else "normal")
    ax.invert_yaxis()
    ax.set_xlim(2.4, 3.0)
    ax.set_xticks([2.4, 2.6, 2.8, 3.0])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.1f}".replace(".", ",")))
    ax.grid(axis="x", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("Soğuk ve sıcak arasındaki medyan fark (ms)")
    save(fig, "sekil3_fark.png")


def share(t):
    fig, ax = plt.subplots(figsize=(W, 2.0))
    edges = np.arange(0, 101, 2.5)
    for ids, col, name, lx, ly, ha, ls in ((MAIN, WIN, "Windows 11", 54, 12.5, "right", "-"), (UBUNTU, UBU, "Ubuntu 24.04", 73, 30, "left", "-")):
        v = t[t.session_id.isin(ids) & (t.cache == "cold") & (t.outcome == "OK")].arp_share.dropna().to_numpy() * 100
        h, _ = np.histogram(v, edges)
        ax.stairs(h / len(v) * 100, edges, color=col, lw=1.6, ls=ls)
        ax.text(lx, ly, name, ha=ha, fontsize=8, weight="bold")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, None)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"%{v:.0f}"))
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"%{v:.0f}"))
    ax.grid(axis="y", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.set_xlabel("Tek bir soğuk denemede ARP'nin payı")
    ax.set_ylabel("Denemelerin oranı")
    save(fig, "sekil4_arp_payi.png")


def queue(q):
    fig, axes = plt.subplots(1, 2, figsize=(W, 1.95), sharey=True, gridspec_kw={"wspace": 0.12})
    for ax, name, col in zip(axes, ("Windows 11", "Ubuntu 24.04"), (WIN, UBU)):
        n = sum(q[name]["burst"].values())
        share_ = [100 * sum(c for k, c in q[name]["burst"].items() if str(i) in k.split(",")) / n for i in range(1, 6)]
        ax.bar(range(1, 6), share_, width=0.62, color=col)
        for i, v in enumerate(share_, 1):
            ax.text(i, v + 2, f"{v:.0f}", ha="center", va="bottom", fontsize=7.5)
        ax.set_title(name, loc="left")
        ax.set_ylim(0, 112)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"%{v:.0f}"))
        ax.set_xticks(range(1, 6))
        ax.tick_params(axis="x", length=0)
        ax.grid(axis="y", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
    axes[0].set_ylabel("Ağa çıkma oranı")
    fig.supxlabel("Art arda gönderilen UDP paketinin sırası", fontsize=8, y=-0.07)
    save(fig, "sekil5_kuyruk.png")


def main():
    t = pd.read_csv(RES / "trials_all.csv")
    s = json.load(open(RES / "paired_stats.json", encoding="utf-8"))
    q = json.load(open(RES / "queue_test.json", encoding="utf-8"))
    timeline()
    ecdf(t)
    deltas(s)
    share(t)
    queue(q)
    print(sorted(p.name for p in OUT.glob("*.png")))


if __name__ == "__main__":
    main()
