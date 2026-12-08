"""
build_dataset.py - joins the captures with the trial logs and writes one row per trial.

  data/exp1_arp.pcapng + exp1_trials.csv              -> session "S0" (5 Dec 2026, fixed order cold -> warm)
  data/wifi_sessions/s<N>_main.pcapng + *_trials.csv  -> sessions "S1".."S4" (Windows 11, randomised blocks)
  data/ubuntu_sessions/s<N>_main.pcap + *_trials.csv  -> sessions "S11".."S13" (Ubuntu on the same laptop)

Output: results/trials_all.csv. Timestamps are nanoseconds since the Unix epoch, as stored in the capture.
No trial is dropped: failed trials stay in the table with their own outcome code.

outcome codes
  OK               echo reply captured and reported as Success by the application
  NO_ARP_REPLY     ARP request captured, no ARP reply
  NO_ICMP_REQUEST  ARP resolved (or not needed) but the echo request never appeared in the capture
  NO_ICMP_REPLY    echo request captured, no echo reply
  APP_TIMEOUT      echo reply captured but the application reported a timeout
"""
import csv
import struct
from bisect import bisect_left, bisect_right
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA, RES = ROOT / "data", ROOT / "results"
HOST_MAC = bytes.fromhex("80a589000001")
NS = 10 ** 9


def read_pcapng(path):
    """yields (time_ns, original_length, captured bytes)"""
    d = Path(path).read_bytes()
    i, scale, out = 0, [], []
    while i + 12 <= len(d):
        kind, size = struct.unpack_from("<II", d, i)
        if size < 12 or i + size > len(d):
            break
        b = d[i:i + size]
        i += size
        if kind == 0x0A0D0D0A:
            scale = []
        elif kind == 1:
            exp, o = 6, 16
            while o + 4 <= size - 4:
                code, ln = struct.unpack_from("<HH", b, o)
                if code == 0:
                    break
                if code == 9:
                    exp = b[o + 4]
                o += 4 + (ln + 3) // 4 * 4
            scale.append(10 ** (9 - exp))
        elif kind == 6:
            ifc, hi, lo, cap, orig = struct.unpack_from("<IIIII", b, 8)
            out.append((((hi << 32) | lo) * scale[ifc], orig, b[28:28 + cap]))
    out.sort(key=lambda p: p[0])
    return out


def read_pcap(path):
    """classic pcap written by tcpdump (nanosecond or microsecond timestamps)"""
    d = Path(path).read_bytes()
    unit = {0xA1B23C4D: 1, 0xA1B2C3D4: 1000}[struct.unpack_from("<I", d)[0]]
    i, out = 24, []
    while i + 16 <= len(d):
        sec, frac, cap, orig = struct.unpack_from("<IIII", d, i)
        if i + 16 + cap > len(d):
            break
        out.append((sec * NS + frac * unit, orig, d[i + 16:i + 16 + cap]))
        i += 16 + cap
    out.sort(key=lambda p: p[0])
    return out


def utc_ns(s):
    """ISO time with up to 7 decimals -> integer nanoseconds"""
    base, frac = s.rstrip("Z").split(".")
    t = datetime.fromisoformat(base).replace(tzinfo=timezone.utc)
    return int(t.timestamp()) * NS + int(frac.ljust(9, "0")[:9])


def classify(frames, target):
    """splits a capture into ARP / ICMP events for the target and 'other' frames sent by this host via the target's MAC"""
    tip = bytes(int(x) for x in target.split("."))
    areq, arep, ireq, irep, sent = [], [], [], [], []
    for t, ln, f in frames:
        if len(f) < 34:
            continue
        et, o = int.from_bytes(f[12:14], "big"), 14
        if et == 0x8100:
            et, o = int.from_bytes(f[16:18], "big"), 18
        mine = f[6:12] == HOST_MAC
        if et == 0x0806 and len(f) >= o + 28:
            op, spa, tpa = f[o + 7], f[o + 14:o + 18], f[o + 24:o + 28]
            if op == 1 and mine and tpa == tip:
                areq.append((t, "broadcast" if f[:6] == b"\xff" * 6 else "unicast"))
            elif op == 2 and not mine and spa == tip:
                arep.append((t, f[:6] == HOST_MAC))
            continue
        if et == 0x0800 and f[o + 9] == 1:
            ic = o + (f[o] & 15) * 4
            ident, data = f[ic + 4:ic + 8], f[ic + 8:ic + 13]
            if f[ic] == 8 and mine and f[o + 16:o + 20] == tip:
                ireq.append((t, ident, data, ln))
                continue
            if f[ic] == 0 and f[o + 12:o + 16] == tip:
                irep.append((t, ident, data, ln))
                continue
        if mine and not f[0] & 1:
            proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(f[o + 9], str(f[o + 9])) if et == 0x0800 else ("ipv6" if et == 0x86DD else hex(et))
            local = et == 0x0800 and f[o + 16:o + 20] == tip
            sent.append((t, proto + ("-to-target" if local else ""), ln))
    return areq, arep, ireq, irep, sent


def between(ev, a, b):
    k = [e[0] for e in ev]
    return ev[bisect_left(k, a):bisect_right(k, b)]


def ms(a, b):
    return "" if a is None or b is None else f"{(b - a) / 1e6:.6f}"


FIELDS = ["session_id", "pair_id", "trial_id", "order_in_pair", "os", "link", "cache", "target", "payload_bytes",
          "app_start_utc", "arp_request_ns", "arp_reply_ns", "icmp_request_ns", "icmp_reply_ns", "arp_requests", "arp_kind",
          "neighbour_state_before", "app_ms", "app_status", "outcome", "valid_condition",
          "arp_ms", "arp_to_icmp_gap_ms", "icmp_rtt_ms", "first_packet_ms", "arp_share",
          "other_sent_while_unresolved", "first_sent_after_arp", "first_sent_after_arp_ms"]


def join(session, trials, frames, target, tagged, system="Windows 11"):
    areq, arep, ireq, irep, sent = classify(frames, target)
    by_tag = {e[2]: e for e in ireq} if tagged else {}
    used, rows = set(), []
    for n, r in enumerate(trials):
        t0 = utc_ns(r["utc"])
        end = t0 + int(float(r["app_ms"]) * 1e6) + 20_000_000
        cold = r["cond"] == "cold"
        if tagged:
            tag = bytes([0xA7, session, {"cold": 1, "warm": 2, "stale": 3}[r["cond"]]]) + int(r["trial_id"]).to_bytes(2, "big")
            q = by_tag.get(tag)
        else:
            c = [e for e in between(ireq, t0 - 1_000_000, end) if e[1] not in used]
            q = c[0] if c else None
            if q:
                used.add(q[1])
        stop = q[0] if q else end
        a = between(areq, t0 - 1_000_000, stop)
        a0 = a[0] if a else None
        ar = between(arep, a0[0], stop + 1_000_000) if a0 else []
        ar0 = ar[0] if ar else None
        rep = next((e for e in irep if q and e[1] == q[1] and e[2] == q[2] and 0 < e[0] - q[0] < 4 * NS), None)
        ok = r["status"] == "Success"
        outcome = ("OK" if ok and rep else "APP_TIMEOUT" if rep else "NO_ICMP_REPLY" if q
                   else "NO_ARP_REPLY" if a0 and not ar0 else "NO_ICMP_REQUEST")
        valid = bool(a0) if cold else not a0
        first = a0 if cold and a0 else q
        other = between(sent, a0[0], ar0[0]) if a0 and ar0 else []
        # first unicast frame the host sends once the target's MAC is known (echo request or anything else)
        after = sorted([(e[0], e[1]) for e in between(sent, ar0[0], ar0[0] + 50_000_000)] +
                       ([(q[0], "echo-request")] if q else [])) if ar0 else []
        rows.append({
            "session_id": f"S{session}", "pair_id": f"S{session}-{int(r['pair_id']):04d}", "trial_id": f"S{session}-T{int(r['trial_id']):04d}",
            "order_in_pair": r["order"], "os": system, "link": "Wi-Fi", "cache": r["cond"], "target": target,
            "payload_bytes": 32, "app_start_utc": r["utc"], "arp_request_ns": a0[0] if a0 else "", "arp_reply_ns": ar0[0] if ar0 else "",
            "icmp_request_ns": q[0] if q else "", "icmp_reply_ns": rep[0] if rep else "", "arp_requests": len(a), "arp_kind": a0[1] if a0 else "",
            "neighbour_state_before": r.get("state", ""), "app_ms": r["app_ms"], "app_status": r["status"], "outcome": outcome,
            "valid_condition": int(valid), "arp_ms": ms(a0[0], ar0[0]) if a0 and ar0 else "",
            "arp_to_icmp_gap_ms": ms(ar0[0], q[0]) if ar0 and q else "", "icmp_rtt_ms": ms(q[0], rep[0]) if rep else "",
            "first_packet_ms": ms(first[0], rep[0]) if rep and first else "",
            "arp_share": f"{(ar0[0] - a0[0]) / (rep[0] - a0[0]):.6f}" if cold and a0 and ar0 and rep else "",
            "other_sent_while_unresolved": len(other), "first_sent_after_arp": after[0][1] if after else "",
            "first_sent_after_arp_ms": ms(ar0[0], after[0][0]) if after else ""})
    return rows


def load_csv(p):
    return list(csv.DictReader(open(p, encoding="utf-8-sig")))


def main():
    RES.mkdir(exist_ok=True)
    rows = []
    old = [{"pair_id": r["trial"], "trial_id": (int(r["trial"]) - 1) * 2 + (1 if r["cond"] == "cold" else 2), "order": 1 if r["cond"] == "cold" else 2,
            "cond": r["cond"], "utc": r["utc"], "app_ms": r["app_ms"], "status": r["status"]} for r in load_csv(DATA / "exp1_trials.csv")]
    rows += join(0, old, read_pcapng(DATA / "exp1_arp.pcapng"), "192.168.1.1", tagged=False)
    files = [p for d in ("wifi_sessions", "ubuntu_sessions") for p in (DATA / d).glob("s*_main_trials.csv")]
    for p in sorted(files, key=lambda p: int(p.name[1:].split("_")[0])):
        n, sdir = int(p.name[1:].split("_")[0]), p.parent
        ubuntu = sdir.name == "ubuntu_sessions"
        new = [{"pair_id": r["pair_id"], "trial_id": r["trial_id"], "order": r["order_in_pair"], "cond": r["condition"], "utc": r["utc"],
                "app_ms": r["app_ms"], "status": r["status"], "state": r["state_before"]} for r in load_csv(p)]
        frames = read_pcap(sdir / f"s{n}_main.pcap") if ubuntu else read_pcapng(sdir / f"s{n}_main.pcapng")
        rows += join(n, new, frames, load_csv(p)[0]["target"], tagged=True, system="Ubuntu 24.04" if ubuntu else "Windows 11")
    with open(RES / "trials_all.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, FIELDS)
        w.writeheader()
        w.writerows(rows)
    from collections import Counter
    for s in sorted({r["session_id"] for r in rows}):
        x = [r for r in rows if r["session_id"] == s]
        print(s, len(x), "trials", dict(Counter((r["cache"], r["outcome"], "valid" if r["valid_condition"] else "INVALID") for r in x)))


if __name__ == "__main__":
    main()
