"""
queue_analysis.py - which packets were really sent after the ARP reply in the queue test (run_queue_test.ps1 / olcum.py)?
  burst   : 5 UDP datagrams numbered 1..5 were handed to the stack while the target's MAC was unknown
  pingudp : one echo request, then one UDP datagram right behind it
Writes results/queue_test.json.
"""
import csv
import json
from collections import Counter

from build_dataset import DATA, HOST_MAC, RES, between, read_pcap, read_pcapng, utc_ns


def main(trials, capture):
    target = None
    udp, echo, areq, arep = {}, {}, [], []
    rows = list(csv.DictReader(open(trials, encoding="utf-8-sig")))
    target = bytes(int(x) for x in rows[0]["target"].split("."))
    tid = int(rows[0]["test_id"])
    for t, ln, f in (read_pcap if str(capture).endswith(".pcap") else read_pcapng)(capture):
        et, o = int.from_bytes(f[12:14], "big"), 14
        if et == 0x8100:
            et, o = int.from_bytes(f[16:18], "big"), 18
        mine = f[6:12] == HOST_MAC
        if et == 0x0806:
            if f[o + 7] == 1 and mine and f[o + 24:o + 28] == target:
                areq.append((t,))
            elif f[o + 7] == 2 and f[o + 14:o + 18] == target:
                arep.append((t,))
        elif et == 0x0800 and mine and f[o + 16:o + 20] == target:
            h = o + (f[o] & 15) * 4
            d = f[h + 8:h + 14]
            if len(d) == 6 and d[0] == 0xA7 and d[1] == tid:
                n = d[3] << 8 | d[4]
                if f[o + 9] == 17:
                    udp.setdefault(n, []).append((t, d[5]))
                elif f[o + 9] == 1 and f[h] == 8 and d[2] == 5:
                    echo[n] = t
    res, skipped = {"burst": Counter(), "pingudp": Counter()}, Counter()
    for r in rows:
        n, t0 = int(r["trial_id"]), utc_ns(r["utc"])
        a = between(areq, t0 - 1_000_000, t0 + 900_000_000)
        ar = between(arep, a[0][0], a[0][0] + 900_000_000) if a else []
        if not a or not ar:
            skipped["no ARP request" if not a else "no ARP reply"] += 1
            continue
        # everything must have been handed to the stack before the reply came back, otherwise the trial says nothing
        if t0 + float(r["send_ms"]) * 1e6 > ar[0][0]:
            skipped["sending took longer than ARP"] += 1
            continue
        u = sorted(k for _, k in udp.get(n, []))
        if r["kind"] == "burst":
            res["burst"][",".join(map(str, u)) or "none"] += 1
        else:
            res["pingudp"][("echo" if n in echo else "-") + " + " + ("udp" if u else "-") + " / ping " + r["ping_status"]] += 1
    print(rows[0]["os"], "trials", len(rows), "| skipped:", dict(skipped))
    print("  burst, datagrams that were sent (of 1-5):", res["burst"].most_common())
    print("  ping then UDP:", res["pingudp"].most_common())
    print("  delete_rc", Counter(r["delete_rc"] for r in rows), "state_before", Counter(r["state_before"] for r in rows))
    return res, skipped


if __name__ == "__main__":
    out = {}
    for name, stem, ext in (("Windows 11", DATA / "wifi_sessions" / "q21_queue", ".pcapng"), ("Ubuntu 24.04", DATA / "ubuntu_sessions" / "q22_queue", ".pcap")):
        res, skipped = main(f"{stem}_trials.csv", f"{stem}{ext}")
        out[name] = {**{k: dict(v) for k, v in res.items()}, "skipped": dict(skipped)}
    json.dump(out, open(RES / "queue_test.json", "w", encoding="utf-8"), indent=1)
