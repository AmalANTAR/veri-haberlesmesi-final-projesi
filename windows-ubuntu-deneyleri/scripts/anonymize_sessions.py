"""Anonymize the data of the second study (data/wifi_sessions, data/ubuntu_sessions, exp1) with the rules of anonymize.py.

Usage: python anonymize_sessions.py <data_dir> <output_dir>

Differences from anonymize.py: tcpdump's classic pcap files are supported as well, and the numbered test
datagrams of the queue test (UDP port 9, first byte 0xA7) keep their data, because the analysis reads it.
"""
import struct
import sys
from pathlib import Path

import anonymize as A

plain_l4 = A.anon_l4


def anon_l4(p, s, e, proto):
    test = proto == 17 and p[s + 2:s + 4] == b"\x00\x09" and p[s + 8:s + 9] == b"\xa7"
    keep = bytes(p[s + 8:e])
    plain_l4(p, s, e, proto)
    if test:
        p[s + 8:e] = keep


def anon_pcap(src, dst):
    d, i, n = bytearray(src.read_bytes()), 24, 0
    if struct.unpack_from("<I", d)[0] not in (0xA1B23C4D, 0xA1B2C3D4) or struct.unpack_from("<I", d, 20)[0] != 1:
        sys.exit(f"{src.name}: only little-endian Ethernet captures are supported")
    while i + 16 <= len(d):
        cap = struct.unpack_from("<I", d, i + 8)[0]
        pkt = bytearray(d[i + 16:i + 16 + cap])
        A.anon_frame(pkt)
        d[i + 16:i + 16 + cap] = pkt
        i, n = i + 16 + cap, n + 1
    dst.write_bytes(bytes(d))
    return n


def leaks(folder):
    """how often an original MAC address or global IPv6 prefix is still found under the folder"""
    hits = 0
    for f in Path(folder).rglob("*"):
        if f.is_file() and ".git" not in f.parts:
            raw = f.read_bytes()
            low = raw.lower()
            for b in A.mac_map:
                if A.mac_map[b] != b:
                    hits += raw.count(b) + sum(low.count(b.hex(x).encode()) for x in ":-") + low.count(b.hex().encode())
            for b in A.v6_prefix_map:
                hits += raw.count(b)
    return hits


def main(src, dst):
    A.anon_l4 = anon_l4
    for d in (".", "wifi_sessions", "ubuntu_sessions"):
        (dst / d).mkdir(parents=True, exist_ok=True)
        for f in sorted((src / d).iterdir()):
            out = dst / d / f.name
            if not f.is_file() or f.suffix == ".flag" or (d == "." and f.name not in ("exp1_arp.pcapng", "exp1_trials.csv")):
                continue
            if f.suffix == ".pcapng":
                print(f.name, A.anon_pcapng(f, out), "paket")
            elif f.suffix == ".pcap":
                print(f.name, anon_pcap(f, out), "paket")
            else:
                out.write_text(A.anon_text(f.read_text(encoding="utf-8-sig")), encoding="utf-8", newline="\n")
    print(f"{len(A.mac_map)} MAC, {len(A.v4_map)} genel IPv4, {len(A.v6_prefix_map)} genel IPv6 öneki değiştirildi")
    if len(A.v4_map) > 500:
        sys.exit("too many public addresses for the documentation ranges")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
    print("Sızıntı kontrolü:", leaks(sys.argv[2]), "özgün adres kaldı")
