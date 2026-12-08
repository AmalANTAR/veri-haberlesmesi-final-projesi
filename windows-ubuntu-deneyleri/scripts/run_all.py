"""Runs the whole analysis: raw captures -> results/ and figures/"""
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
for name in ("build_dataset", "paired_stats", "queue_analysis", "session_info", "make_figures"):
    print("==", name, flush=True)
    subprocess.run([sys.executable, "-X", "utf8", str(here / f"{name}.py")], check=True)
