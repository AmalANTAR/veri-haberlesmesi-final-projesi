"""Draws the test topology figure (fig0_topology.png)."""
from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

import os
FIG = Path(os.environ.get("FIG_DIR", Path(__file__).resolve().parent))
FIG.mkdir(exist_ok=True)
TXT, TXT2, C1, C2, C3 = "#191919", "#666666", "#257de0", "#f47230", "#00b894"

fig, ax = plt.subplots(figsize=(3.5, 2.3), dpi=int(os.environ.get("FIG_DPI", 220)))
ax.set_xlim(-0.2, 13.2)
ax.set_ylim(-0.2, 6.4)
ax.axis("off")


def box(x, y, w, h, title, sub, col):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05,rounding_size=0.25",
                                linewidth=1.2, edgecolor=col, facecolor="white"))
    ax.text(x + w / 2, y + h * 0.66, title, ha="center", va="center", fontsize=5.8, color=TXT, weight="bold")
    ax.text(x + w / 2, y + h * 0.28, sub, ha="center", va="center", fontsize=4.7, color=TXT2)


box(0.0, 2.2, 4.4, 2.2, "Dizüstü bilgisayar", "Windows 11, Wireshark 4.6\nWi-Fi 192.168.1.246\nEthernet 169.254.x.x", C1)
box(8.6, 2.2, 4.4, 2.2, "Zyxel modem / AP", "192.168.1.1\nMAC 5c:64:8e:xx:xx:xx\n4×LAN + DSL", C2)
box(8.6, 0.0, 4.4, 1.5, "Diğer ev cihazları", "telefon, TV, yazıcı …\n(yayın trafiği)", C3)
# Wi-Fi link
ax.annotate("", xy=(8.5, 3.75), xytext=(4.5, 3.75), arrowprops=dict(arrowstyle="<->", color=C1, lw=1.4))
ax.text(6.55, 3.95, "Wi-Fi 802.11n\n(Deney 1–3)", ha="center", va="bottom", fontsize=5.4, color=TXT)
# Wired link
ax.annotate("", xy=(8.5, 2.75), xytext=(4.5, 2.75), arrowprops=dict(arrowstyle="<->", color=TXT2, lw=1.4, ls="--"))
ax.text(6.55, 2.55, "Kablo → LAN1, 1 Gbps\n(Deney 4,\nyalnızca gözlem)", ha="center", va="top", fontsize=5.4, color=TXT)
ax.annotate("", xy=(10.8, 1.5), xytext=(10.8, 2.2), arrowprops=dict(arrowstyle="<->", color=C3, lw=1.2))
ax.text(6.5, 5.6, "Ölçüm noktası: dizüstünde Npcap/tshark", ha="center", fontsize=6, color=TXT2)
fig.savefig(FIG / "fig0_topology.png", bbox_inches="tight")
print("ok")
