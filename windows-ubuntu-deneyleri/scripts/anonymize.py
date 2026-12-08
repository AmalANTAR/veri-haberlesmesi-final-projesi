"""Anonymize the Wireshark captures (and environment.txt) before sharing them.

Frame lengths, Ethernet/802.1Q/LLC/ARP/IP/TCP/UDP headers and timestamps are kept, so every
number in the paper is reproduced from the anonymized files. What changes:
  * MAC addresses: the vendor part (OUI, first 3 bytes, including the I/G and U/L bits) is kept;
    the device-specific last 3 bytes are replaced by a counter. Random (locally administered)
    MACs become 02:00:00:00:00:NN. Broadcast and multicast addresses are not changed.
    The same mapping is applied inside ARP, DHCP and EUI-64 based IPv6 addresses.
  * Public IPv4 addresses -> 203.0.113.N (documentation range, RFC 5737). Private ones are kept.
  * Global IPv6 addresses -> 2001:db8:0:N::M (documentation range, RFC 3849).
  * Application data (DNS, mDNS, SSDP, HTTP, TLS, QUIC, ...) is overwritten with zero bytes
    (Ethernet padding after the IP packet is left as captured);
    only the DHCP message type is kept. ICMPv4 echo data is kept (it only holds 'a' bytes).
  * Name-resolution blocks are dropped and the capture interface GUID is zeroed.
  * environment.txt: MAC and IPv6 addresses are mapped the same way, the Wi-Fi network name is hidden.

Usage: python anonymize.py <input_dir> <output_dir>
If <output_dir>/analyze.py exists, its MY_WIFI_MAC / MY_ETH_MAC constants are updated to the new MACs.
"""
import ipaddress
import re
import struct
import sys
from pathlib import Path

PCAPS = ["exp1_arp.pcapng", "exp2_size.pcapng", "exp3_passive.pcapng", "exp4_ethernet_passive.pcapng"]

mac_map, v4_map, v6_prefix_map, v6_iid_map = {}, {}, {}, {}


# ---------- address mapping ----------
def map_mac(b):
    b = bytes(b)
    if len(b) != 6 or b[0] & 1 or b == bytes(6):      # multicast/broadcast or empty: keep
        return b
    if b not in mac_map:
        n = len(mac_map) + 1
        if b[0] & 2:                                   # locally administered (random) MAC
            mac_map[b] = b"\x02\x00" + n.to_bytes(4, "big")
        else:                                          # keep the vendor OUI
            mac_map[b] = b[:3] + n.to_bytes(3, "big")
    return mac_map[b]


def map_v4(b):
    b = bytes(b)
    a = ipaddress.IPv4Address(b)
    if not a.is_global or a.is_multicast:
        return b
    if b not in v4_map:
        n = len(v4_map) + 1
        base = "203.0.113.0" if n < 255 else "198.51.100.0"
        v4_map[b] = (ipaddress.IPv4Address(base) + (n if n < 255 else n - 254)).packed
    return v4_map[b]


def map_v6(b):
    b = bytes(b)
    a = ipaddress.IPv6Address(b)
    if a.is_multicast or a.is_unspecified or a.is_loopback:
        return b
    prefix, iid = b[:8], b[8:]
    if iid[3:5] == b"\xff\xfe":                        # EUI-64 interface id built from a MAC
        m = map_mac(bytes([iid[0] ^ 2]) + iid[1:3] + iid[5:8])
        iid = bytes([m[0] ^ 2]) + m[1:3] + b"\xff\xfe" + m[3:6]
    if (b[0] & 0xE0) == 0x20:                          # global unicast 2000::/3
        if prefix not in v6_prefix_map:
            v6_prefix_map[prefix] = bytes.fromhex("20010db80000") + (len(v6_prefix_map) + 1).to_bytes(2, "big")
        prefix = v6_prefix_map[prefix]
        if iid[3:5] != b"\xff\xfe":                    # other interface ids may embed an IPv4 address
            if b not in v6_iid_map:
                v6_iid_map[b] = (len(v6_iid_map) + 1).to_bytes(8, "big")
            iid = v6_iid_map[b]
    return prefix + iid


# ---------- frame rewriting (lengths never change) ----------
def zero(p, start, end=None):
    end = len(p) if end is None else min(end, len(p))
    if start < end:
        p[start:end] = bytes(end - start)


def anon_dhcp(p, s, e):
    if e - s < 240:
        zero(p, s, e)
        return
    for o in (12, 16, 20, 24):                         # ciaddr, yiaddr, siaddr, giaddr
        p[s + o:s + o + 4] = map_v4(p[s + o:s + o + 4])
    p[s + 28:s + 34] = map_mac(p[s + 28:s + 34])       # client MAC
    zero(p, s + 34, s + 236)                           # rest of chaddr, sname, file
    i = s + 240
    while i < e:
        code = p[i]
        if code == 0:
            i += 1
            continue
        if code == 255 or i + 1 >= e:
            zero(p, i + 1, e)
            break
        ln = p[i + 1]
        if code != 53:                                 # keep only the DHCP message type
            zero(p, i + 2, min(i + 2 + ln, e))
        i += 2 + ln


def anon_l4(p, s, e, proto):
    if proto == 6 and e - s >= 20:                     # TCP: keep header, zero data
        zero(p, s + (p[s + 12] >> 4) * 4, e)
    elif proto == 17 and e - s >= 8:                   # UDP
        ports = {int.from_bytes(p[s:s + 2], "big"), int.from_bytes(p[s + 2:s + 4], "big")}
        if ports & {67, 68}:
            anon_dhcp(p, s + 8, e)
        else:
            zero(p, s + 8, e)
    elif proto == 1 and e - s >= 8:                    # ICMPv4: echo data is only 'a' bytes
        if p[s] not in (0, 8):
            zero(p, s + 8, e)
    elif proto == 58:                                  # ICMPv6: keep type/code/checksum
        zero(p, s + 4, e)
    elif proto == 2:                                   # IGMP: only multicast group addresses
        pass
    else:
        zero(p, s, e)


def anon_ipv4(p, o):
    if len(p) < o + 20:
        zero(p, o)
        return
    ihl, total, proto = (p[o] & 0x0F) * 4, int.from_bytes(p[o + 2:o + 4], "big"), p[o + 9]
    p[o + 12:o + 16] = map_v4(p[o + 12:o + 16])
    p[o + 16:o + 20] = map_v4(p[o + 16:o + 20])
    e = min(len(p), o + total) if total else len(p)
    if int.from_bytes(p[o + 6:o + 8], "big") & 0x1FFF:  # non-first fragment
        zero(p, o + ihl, e)
    else:
        anon_l4(p, o + ihl, e, proto)
    # bytes after the IP datagram (Ethernet padding/trailer) are left as captured,
    # so Wireshark detects padding exactly as in the original file


def anon_ipv6(p, o):
    if len(p) < o + 40:
        zero(p, o)
        return
    plen, nh = int.from_bytes(p[o + 4:o + 6], "big"), p[o + 6]
    p[o + 8:o + 24] = map_v6(p[o + 8:o + 24])
    p[o + 24:o + 40] = map_v6(p[o + 24:o + 40])
    s, e = o + 40, min(len(p), o + 40 + plen)
    while nh in (0, 60) and e - s >= 8:                # hop-by-hop / destination options
        nh, s = p[s], s + (p[s + 1] + 1) * 8
    if nh in (0, 60, 43, 44):                          # routing header or fragment: drop the rest
        zero(p, s, e)
    else:
        anon_l4(p, s, e, nh)


def anon_arp(p, o):
    if len(p) < o + 28 or p[o + 4] != 6 or p[o + 5] != 4:
        zero(p, o)
        return
    p[o + 8:o + 14] = map_mac(p[o + 8:o + 14])
    p[o + 14:o + 18] = map_v4(p[o + 14:o + 18])
    p[o + 18:o + 24] = map_mac(p[o + 18:o + 24])
    p[o + 24:o + 28] = map_v4(p[o + 24:o + 28])


def anon_frame(p):
    if len(p) < 14:
        zero(p, 0)
        return
    p[0:6] = map_mac(p[0:6])
    p[6:12] = map_mac(p[6:12])
    off = 12
    etype = int.from_bytes(p[off:off + 2], "big")
    while etype in (0x8100, 0x88A8) and len(p) >= off + 6:   # 802.1Q tag
        off += 4
        etype = int.from_bytes(p[off:off + 2], "big")
    off += 2
    if etype <= 1500:                                  # IEEE 802.3 + LLC: keep LLC header and XID info
        zero(p, off + 6, off + etype)
    elif etype == 0x0806:
        anon_arp(p, off)
    elif etype == 0x0800:
        anon_ipv4(p, off)
    elif etype == 0x86DD:
        anon_ipv6(p, off)
    else:
        zero(p, off)


# ---------- pcapng ----------
def anon_pcapng(src, dst):
    data, out, i, en = src.read_bytes(), bytearray(), 0, "<"
    packets = 0
    while i + 12 <= len(data):
        btype = struct.unpack_from(en + "I", data, i)[0]
        if btype == 0x0A0D0D0A:                        # Section Header Block: read byte order
            en = "<" if data[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack_from(en + "I", data, i + 4)[0]
        block = bytearray(data[i:i + blen])
        i += blen
        if btype == 0x0A0D0D0A:
            block[16:24] = b"\xff" * 8                 # section length: unspecified (blocks may be dropped)
        elif btype == 1:                               # Interface Description Block
            if struct.unpack_from(en + "H", block, 8)[0] != 1:
                sys.exit(f"{src.name}: only Ethernet captures are supported")
            block = bytearray(re.sub(rb"\{[0-9A-Fa-f-]{36}\}", b"{00000000-0000-0000-0000-000000000000}", bytes(block)))
        elif btype == 6:                               # Enhanced Packet Block
            caplen = struct.unpack_from(en + "I", block, 20)[0]
            pkt = bytearray(block[28:28 + caplen])
            anon_frame(pkt)
            block[28:28 + caplen] = pkt
            packets += 1
        elif btype in (2, 3):
            sys.exit(f"{src.name}: unsupported packet block type {btype}")
        elif btype != 5:                               # keep statistics, drop name resolution etc.
            continue
        out += block
    dst.write_bytes(bytes(out))
    return packets


# ---------- text files ----------
MAC_RE = re.compile(r"\b[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}\b")
V6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?=%\d+|[^\w:.]|$)")


def anon_text(t):
    def mac_sub(m):
        s = m.group(0)
        n = map_mac(bytes.fromhex(s.replace(m.group(1), ""))).hex(m.group(1))
        return n.upper() if s != s.lower() else n

    def v6_sub(m):
        try:
            return str(ipaddress.IPv6Address(map_v6(ipaddress.IPv6Address(m.group(0)).packed)))
        except ValueError:                             # e.g. a clock time, not an address
            return m.group(0)

    t = MAC_RE.sub(mac_sub, t)
    t = V6_RE.sub(v6_sub, t)
    return re.sub(r"(NetProfile\.Name\s*:\s*).*", r"\1(gizlendi)", t)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dst.mkdir(exist_ok=True)
    for name in PCAPS:
        if (src / name).exists():
            n = anon_pcapng(src / name, dst / name)
            print(f"{name}: {n} paket anonimleştirildi")
    env = src / "environment.txt"
    if env.exists():
        raw = env.read_bytes()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:                     # Windows PowerShell 5.1 writes ANSI
            text = raw.decode("cp1254")
        (dst / "environment.txt").write_text(anon_text(text), encoding="utf-8")
        print("environment.txt: anonimleştirildi")
    ana = dst / "analyze.py"
    if ana.exists():
        t = ana.read_text(encoding="utf-8")

        def const_sub(m):
            b = bytes.fromhex(m.group(2).replace(":", ""))
            return m.group(1) + (mac_map[b].hex(":") if b in mac_map else m.group(2)) + m.group(3)

        ana.write_text(re.sub(r'(MY_(?:WIFI|ETH)_MAC = ")([0-9a-f:]{17})(")', const_sub, t), encoding="utf-8")
        print("analyze.py: MAC sabitleri güncellendi")
    print(f"{len(mac_map)} MAC, {len(v4_map)} genel IPv4, {len(v6_prefix_map)} genel IPv6 öneki değiştirildi")

    # leak check: none of the original addresses may remain in the output folder
    hits = 0
    for f in dst.iterdir():
        if f.suffix not in (".pcapng", ".txt", ".csv", ".json", ".py", ".ps1", ".md"):
            continue
        raw = f.read_bytes()
        low = raw.lower()
        for b in mac_map:
            hits += raw.count(b) + low.count(b.hex(":").encode()) + low.count(b.hex("-").encode())
        for b in v6_prefix_map:
            text_prefix = ":".join(format(int.from_bytes(b[k:k + 2], "big"), "x") for k in (0, 2, 4, 6))
            hits += raw.count(b) + low.count(text_prefix.encode())
    print(f"Sızıntı kontrolü: çıktı klasöründe {hits} özgün MAC/IPv6 adresi kaldı")


if __name__ == "__main__":
    main()
