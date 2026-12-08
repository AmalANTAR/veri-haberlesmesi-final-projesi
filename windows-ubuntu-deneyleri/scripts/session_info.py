"""
session_info.py - describes the conditions of every session: time, Wi-Fi signal, background traffic, time between deleting the
entry and sending the ping. Writes results/session_info.json and results/session_info.csv.

Background traffic = every captured frame that does not belong to the experiment (ARP with the target, echo request/reply).
"""
import csv
import json
import re
import statistics as st

from build_dataset import DATA, HOST_MAC, NS, RES, classify, load_csv, read_pcap, read_pcapng, utc_ns

LABEL = {"S1": "W0", "S4": "W1", "S2": "W2", "S3": "W3", "S11": "U1", "S12": "U2", "S13": "U3"}


def one(n, d, ext):
    rows = load_csv(d / f"s{n}_main_trials.csv")
    frames = (read_pcap if ext == ".pcap" else read_pcapng)(d / f"s{n}_main{ext}")
    t0, t1 = utc_ns(rows[0]["utc"]), utc_ns(rows[-1]["utc"]) + NS
    inside = [f for f in frames if t0 <= f[0] <= t1]
    areq, arep, ireq, irep, sent = classify(inside, rows[0]["target"])
    used = len(areq) + len(arep) + len(ireq) + len(irep)
    sec = (t1 - t0) / NS
    gap = [float(r["delete_to_ping_ms"]) for r in rows if r["condition"] == "cold"]
    wl = load_csv(d / f"s{n}_wlan.csv")
    if ext == ".pcap":
        sig = [int(re.search(r"Signal level=(-?\d+)", r["iwconfig"]).group(1)) for r in wl]
        rate = [float(re.search(r"Bit Rate=([\d.]+)", r["iwconfig"]).group(1)) for r in wl]
        ch, unit = re.search(r"Frequency:([\d.]+)", wl[0]["iwconfig"]).group(1) + " GHz", "dBm"
    else:
        sig = [int(r["signal"].rstrip("%")) for r in wl if r["signal"]]
        rate = [float(r["tx_mbps"]) for r in wl if r["tx_mbps"]]
        ch, unit = "channel " + wl[0]["channel"], "%"
    mine = sum(1 for f in inside if f[2][6:12] == HOST_MAC)
    return {"label": LABEL[f"S{n}"], "start_utc": rows[0]["utc"], "minutes": round(sec / 60, 2), "frames": len(inside), "experiment_frames": used,
            "background_frames": len(inside) - used, "background_fps": round((len(inside) - used) / sec, 2),
            "background_sent_unicast": len(sent), "sent_by_host": mine, "delete_to_ping_ms_median": round(st.median(gap), 3), "delete_to_ping_ms_max": round(max(gap), 3),
            "signal": [min(sig), st.median(sig), max(sig)], "signal_unit": unit, "tx_rate": [min(rate), max(rate)], "channel": ch}


def main():
    out = {}
    for n in (1, 4, 2, 3):
        out[f"S{n}"] = one(n, DATA / "wifi_sessions", ".pcapng")
    for n in (11, 12, 13):
        out[f"S{n}"] = one(n, DATA / "ubuntu_sessions", ".pcap")
    json.dump(out, open(RES / "session_info.json", "w", encoding="utf-8"), indent=1)
    with open(RES / "session_info.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        keys = list(next(iter(out.values())))
        w.writerow(["session_id"] + keys)
        w.writerows([s] + [v[k] for k in keys] for s, v in out.items())
    for s, v in out.items():
        print(s, v)


if __name__ == "__main__":
    main()
