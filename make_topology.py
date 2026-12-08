"""Draws the test topology figure (fig0_topology.png)."""
import os
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent
FIG = Path(os.environ.get("FIG_DIR", HERE))
FIG.mkdir(parents=True, exist_ok=True)
INK, INK2, BLUE, ORANGE = "#191919", "#666666", "#257de0", "#f47230"
plt.rcParams["font.family"] = ["Calibri", "Carlito", "DejaVu Sans"]

fig, ax = plt.subplots(figsize=(3.4, 1.15))
ax.set_xlim(0, 13)
ax.set_ylim(0.8, 4.8)
ax.axis("off")


def box(x, title, lines, col):
    ax.add_patch(FancyBboxPatch((x, 1.0), 4.5, 3.6, boxstyle="round,pad=0.05,rounding_size=0.25", linewidth=1.3, edgecolor=col, facecolor="white"))
    ax.text(x + 2.25, 3.95, title, ha="center", va="center", fontsize=8.5, color=INK, weight="bold")
    ax.text(x + 2.25, 2.3, lines, ha="center", va="center", fontsize=7.5, color=INK, linespacing=1.35)


box(0.15, "Dizüstü bilgisayar", "Windows 11\nveya Ubuntu 24.04\nPaket kaydı burada", BLUE)
box(8.3, "Zyxel modem", "192.168.1.1\n5c:64:8e:xx:xx:xx", ORANGE)
ax.annotate("", xy=(8.15, 2.8), xytext=(4.8, 2.8), arrowprops=dict(arrowstyle="<->", color=BLUE, lw=1.5))
ax.text(6.48, 3.0, "Wi-Fi", ha="center", va="bottom", fontsize=8.5, color=INK, weight="bold")
ax.text(6.48, 2.55, "802.11n\n2,4 GHz", ha="center", va="top", fontsize=7, color=INK2)
fig.savefig(FIG / "fig0_topology.png", bbox_inches="tight", pad_inches=0.03, dpi=int(os.environ.get("FIG_DPI", 400)))
