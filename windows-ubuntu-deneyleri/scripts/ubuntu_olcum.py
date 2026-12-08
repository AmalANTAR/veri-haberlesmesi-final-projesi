#!/usr/bin/env python3
"""
olcum.py - the same ARP cache experiment as scripts/run_wifi_sessions.ps1 and run_queue_test.ps1, for Ubuntu (live USB is fine).

    sudo python3 olcum.py            short check, then the full run: 3 sessions of 350 cold/warm pairs and the queue test (about 1 hour)
    sudo python3 olcum.py --test     only the short check (about 1 min)

Only the Python standard library, "ip" and tcpdump are used. Results go to the folder "sonuc" next to this file.
"""
import argparse
import csv
import os
import random
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def wifi_info(iface):
    """iwconfig output without the network name and the access point's MAC address"""
    x = re.sub(r'ESSID:(".*?"|\S+)', "", sh("iwconfig", iface))
    return " | ".join(" ".join(y.split()) for y in re.sub(r"Access Point: \S+", "", x).splitlines() if y.strip())


def utc_now():
    ns = time.time_ns()
    return datetime.fromtimestamp(ns // 10 ** 9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ns % 10 ** 9 // 100:07d}Z"


def checksum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


class Lab:
    def __init__(self, iface, target):
        self.iface, self.target, self.seq, self.ident = iface, target, 0, os.getpid() & 0xFFFF
        self.icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        self.icmp.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
        self.icmp.setsockopt(socket.IPPROTO_IP, 10, 2)          # IP_MTU_DISCOVER = IP_PMTUDISC_DO (sets DF)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    @staticmethod
    def payload(sid, kind, trial, k=0x61):
        return bytes([0xA7, sid, kind, trial >> 8, trial & 255, k]) + b"a" * 26

    def state(self):
        w = sh("ip", "-4", "neigh", "show", "to", self.target, "dev", self.iface).split()
        return w[-1] if w else "NONE"

    def delete(self):
        return subprocess.run(["ip", "neigh", "del", self.target, "dev", self.iface], capture_output=True).returncode

    def send_echo(self, data):
        self.seq = (self.seq + 1) & 0xFFFF
        h = struct.pack("!BBHHH", 8, 0, 0, self.ident, self.seq)
        h = struct.pack("!BBHHH", 8, 0, checksum(h + data), self.ident, self.seq)
        while select.select([self.icmp], [], [], 0)[0]:         # drop old packets
            self.icmp.recv(2048)
        self.icmp.sendto(h + data, (self.target, 0))
        return struct.pack("!HH", self.ident, self.seq) + data

    def wait_reply(self, want, t0, timeout=1.0):
        while True:
            left = timeout - (time.perf_counter() - t0)
            if left <= 0 or not select.select([self.icmp], [], [], left)[0]:
                return "TimedOut"
            p = self.icmp.recv(2048)
            o = (p[0] & 15) * 4
            if p[o] == 0 and p[o + 4:] == want and p[12:16] == socket.inet_aton(self.target):
                return "Success"

    def ping(self, data):
        t0 = time.perf_counter()
        try:
            status = self.wait_reply(self.send_echo(data), t0)
        except OSError as e:
            status = f"Error:{e.errno}"
        return status, round((time.perf_counter() - t0) * 1000, 4)

    def prime(self, sid, trial):
        s = ""
        for _ in range(3):
            s, _ms = self.ping(self.payload(sid, 0, trial))
            if s == "Success":
                break
            time.sleep(0.2)
        return s


def start_capture(iface, path):
    p = subprocess.Popen(["tcpdump", "-i", iface, "-s", "54", "-w", str(path), "--time-stamp-precision=nano", "-Z", "root", "-U"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    time.sleep(4)
    if p.poll() is not None:
        sys.exit("HATA: tcpdump calismadi: " + p.stderr.read().decode(errors="replace"))
    return p


def stop_capture(p, tmp, final):
    time.sleep(2)
    p.send_signal(signal.SIGINT)
    p.wait(20)
    shutil.copyfile(tmp, final)
    if final.stat().st_size < 100:
        print("UYARI: kayit dosyasi bos gorunuyor:", final)


def save_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
        f.flush()
        os.fsync(f.fileno())


def save_env(path, lab, sid, pairs):
    i = lab.iface
    drv = os.path.basename(os.path.realpath(f"/sys/class/net/{i}/device/driver"))
    nm = "\n".join(x for x in sh("nmcli", "-f", "IN-USE,CHAN,RATE,SIGNAL", "dev", "wifi", "list", "--rescan", "no").splitlines() if x.startswith("*"))
    neigh = "\n".join(f"{n}: {Path(f'/proc/sys/net/ipv4/neigh/{i}/{n}').read_text().strip()}" for n in
                      ("unres_qlen", "unres_qlen_bytes", "base_reachable_time_ms", "gc_stale_time", "delay_first_probe_time", "retrans_time_ms")
                      if Path(f"/proc/sys/net/ipv4/neigh/{i}/{n}").exists())
    path.write_text(f"session: {sid}\nstart: {utc_now()}\nos: {sh('lsb_release', '-ds')}\nkernel: {sh('uname', '-r')}\ninterface: {i}\n"
                    f"host_mac: {Path(f'/sys/class/net/{i}/address').read_text().strip()}\ndriver: {drv}\ntarget: {lab.target}\npairs: {pairs}\n"
                    f"tcpdump: {sh('tcpdump', '--version')}\npython: {sys.version.split()[0]}\npower_save_at_start: {lab.power_before}\n"
                    f"--- link (power saving switched off, as in the Windows sessions)\n{wifi_info(i)}\n{nm}\n--- neighbour parameters\n{neigh}\n", encoding="utf-8")


def session(lab, out, sid, pairs):
    rng, rows, wlan, trial = random.Random(sid * 1000 + 7), [], [], 0
    save_env(out / f"s{sid}_environment.txt", lab, sid, pairs)
    tmp = Path(f"/tmp/s{sid}_main.pcap")
    cap = start_capture(lab.iface, tmp)
    for i in range(1, pairs + 1):
        order = ["cold", "warm"]
        rng.shuffle(order)
        for pos, cond in enumerate(order, 1):
            trial += 1
            prime = lab.prime(sid, trial)
            time.sleep(0.3)
            data = lab.payload(sid, 1 if cond == "cold" else 2, trial)
            d0, rc = time.perf_counter(), -1
            if cond == "cold":
                rc = lab.delete()
            before = lab.state()
            utc, gap = utc_now(), round((time.perf_counter() - d0) * 1000, 4)
            status, app = lab.ping(data)
            rows.append({"session_id": sid, "pair_id": i, "trial_id": trial, "order_in_pair": pos, "condition": cond, "os": "Ubuntu", "link": "Wi-Fi",
                         "target": lab.target, "payload_bytes": 32, "utc": utc, "prime_status": prime, "delete_rc": rc, "delete_to_ping_ms": gap,
                         "state_before": before, "app_ms": app, "status": status, "state_after": lab.state(), "stale_wait_s": ""})
            time.sleep(0.3 + rng.random() * 0.2)
        if i % 25 == 0 or i == pairs:
            save_csv(out / f"s{sid}_main_trials.csv", rows)
            wlan.append({"time": utc_now(), "iwconfig": wifi_info(lab.iface)})
            save_csv(out / f"s{sid}_wlan.csv", wlan)
            print(f"  oturum {sid - 10}: {i}/{pairs}", flush=True)
    stop_capture(cap, tmp, out / f"s{sid}_main.pcap")


def queue_test(lab, out, qid, burst, pingudp):
    rows, tmp = [], Path(f"/tmp/q{qid}_queue.pcap")
    cap = start_capture(lab.iface, tmp)
    kinds = [4] * burst + [5] * pingudp
    random.shuffle(kinds)
    for n, kind in enumerate(kinds, 1):
        prime = lab.prime(qid, n)
        time.sleep(0.3)
        d = [lab.payload(qid, kind, n, k) for k in range(6)]
        rc, before, utc, status = lab.delete(), lab.state(), utc_now(), ""
        t0 = time.perf_counter()
        if kind == 4:
            for k in range(1, 6):
                lab.udp.sendto(d[k], (lab.target, 9))
            sent = time.perf_counter() - t0
        else:
            want = lab.send_echo(d[0])
            lab.udp.sendto(d[1], (lab.target, 9))
            sent = time.perf_counter() - t0
            status = lab.wait_reply(want, t0)
        rows.append({"test_id": qid, "trial_id": n, "kind": "burst" if kind == 4 else "pingudp", "os": "Ubuntu", "link": "Wi-Fi", "target": lab.target,
                     "utc": utc, "prime_status": prime, "delete_rc": rc, "state_before": before, "send_ms": round(sent * 1000, 4), "ping_status": status})
        if n % 25 == 0:
            print(f"  kuyruk testi: {n}/{len(kinds)}", flush=True)
        time.sleep(0.5)
    save_csv(out / f"q{qid}_queue_trials.csv", rows)
    stop_capture(cap, tmp, out / f"q{qid}_queue.pcap")


def writable(d):
    try:
        d.mkdir(exist_ok=True)
        (d / "yazma").write_text("ok")
        (d / "yazma").unlink()
        return True
    except OSError:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    here = Path(__file__).resolve()
    if os.geteuid() != 0:
        sys.exit("Bu komutu basina sudo yazarak calistir:  sudo python3 olcum.py")
    if shutil.which("systemd-inhibit") and not os.environ.get("OLCUM_INHIBIT"):
        os.environ["OLCUM_INHIBIT"] = "1"                        # keep the computer awake during the run
        os.execvp("systemd-inhibit", ["systemd-inhibit", "--what=idle:sleep:handle-lid-switch", "--why=olcum", sys.executable, str(here)] + sys.argv[1:])
    if not shutil.which("tcpdump"):
        sys.exit("HATA: tcpdump yok. Once su komutu calistir:  sudo apt install -y tcpdump")
    r = sh("ip", "-4", "route", "show", "default").split()
    if "via" not in r:
        sys.exit("HATA: Internet baglantisi yok. Sag ustten Wi-Fi agina baglanip tekrar dene.")
    target, iface = r[r.index("via") + 1], r[r.index("dev") + 1]
    if not iface.startswith("wl"):
        sys.exit(f"HATA: Baglanti Wi-Fi degil ({iface}). Kabloyu cikarip Wi-Fi'a baglan.")
    name = "sonuc_test" if a.test else "sonuc"
    out = here.parent / name
    if not writable(out):
        # the live system mounts the USB stick read-only; allow writing so that the results survive a restart
        mnt = sh("findmnt", "-n", "-o", "TARGET", "-T", str(here.parent))
        if mnt:
            sh("mount", "-o", "remount,rw", mnt)
    if not writable(out):
        sys.exit(f"HATA: {out} klasorune yazilamiyor. Olcum baslamadi, bu ekranin fotografini cek.")
    lab = Lab(iface, target)
    m = re.search(r"Power Management:\s*(\S+)", wifi_info(iface))
    lab.power_before = m.group(1) if m else "unknown"
    sh("iwconfig", iface, "power", "off")
    status, t = lab.ping(lab.payload(0, 0, 0))
    print(f"Arayuz {iface}, hedef {target}, deneme pingi: {status} {t} ms", flush=True)
    if status != "Success":
        sys.exit("HATA: Modem ping'e cevap vermedi.")
    check = here.parent / "sonuc_test"
    check.mkdir(exist_ok=True)
    print("Kisa deneme basladi (yaklasik 1 dakika)", flush=True)
    session(lab, check, 19, 5)
    queue_test(lab, check, 29, 3, 3)
    for f in ("s19_main.pcap", "q29_queue.pcap"):
        if (check / f).stat().st_size < 1000:
            sys.exit(f"HATA: {f} kaydi bos. Bu ekranin fotografini cek.")
    print("Kisa deneme TAMAM", flush=True)
    if not a.test:
        print("\nAsil olcum basliyor, yaklasik 1 saat surecek. Bilgisayara dokunma, bekle.\n", flush=True)
        for j, sid in enumerate((11, 12, 13)):
            if (out / f"s{sid}_main.pcap").exists():
                print(f"oturum {j + 1} zaten yapilmis, atlandi")
                continue
            print(f"Oturum {j + 1}/3 basladi", flush=True)
            session(lab, out, sid, 350)
            if j < 2:
                print("Sonraki oturum 10 dakika sonra", flush=True)
                time.sleep(600)
        print("Kuyruk testi basladi", flush=True)
        queue_test(lab, out, 22, 100, 100)
    os.sync()
    print("\nBITTI. Artik Windows'a donebilirsin.")


if __name__ == "__main__":
    main()
