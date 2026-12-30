#!/usr/bin/env python3
"""camhunter: passively find Wi-Fi cameras and walk toward them by signal strength."""
import argparse
import curses
import math
import os
import re
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import wave
from collections import defaultdict, deque

OUI_FILES = ("/usr/share/hwdata/oui.txt", "/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.txt")

CAMERA_VENDORS = re.compile(
    r"hikvision|dahua|ezviz|reolink|wyze|amcrest|axis communications|foscam|arlo tech|imou|"
    r"uniview|vivotek|hanwha (vision|techwin)|xiongmai|lorex|swann|blink by amazon|\bring llc|"
    r"nest labs|dropcam|macro-?video|gwell|verkada|mobotix|avigilon|geovision|tiandy|"
    r"shenzhen tvt|\btvt\b|anyka|ingenic semi|\byi technology|xiaoyi|hichip|vstarcam|wansview|zmodo|"
    r"huacheng network|jovision", re.I)
MODULE_VENDORS = re.compile(
    r"espressif|tuya|altobeam|bilian|fn-link|ai-link|bouffalo|beken|hi-flying|ogemray|ampak|"
    r"realtek semi|cheerzing|longsys|smart innovation|mercury|\bicomm|"
    r"china dragon|sigmastar|gaoshengda", re.I)
MIXED_VENDORS = re.compile(r"tp-link|xiaomi|anker|d-link|ubiquiti", re.I)
CAMERA_SSID = re.compile(
    r"ip-?cam|ipc[-_ ]|cam(era)?([-_ \d]|$)|wificam|v380|^mv\d{6,}|care-ap|^gw_ap|hdwifi|ezviz_|"
    r"^dap-|reolink|imou|^ycc365|lookcam|^hidvcam|esp32-?cam|spy", re.I)

UPLOAD_KBPS = 80
LIKELY, MAYBE = 50, 25


def run(*cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {(p.stderr or p.stdout).strip()}")
    return p.stdout


def load_oui():
    path = next((p for p in OUI_FILES if os.path.exists(p)), None)
    if not path:
        raise RuntimeError("no vendor list found, install the 'hwdata' or 'ieee-data' package")
    table = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "(hex)" in line:
                prefix, name = line.split("(hex)", 1)
                table[prefix.strip().replace("-", ":").lower()] = name.strip()
    return table


def set_managed(iface, value):
    if shutil.which("nmcli"):
        run("nmcli", "dev", "set", iface, "managed", value, check=False)


def fmt_mac(b):
    return ":".join(f"{x:02x}" for x in b)


def chan_to_freq(ch):
    if ch == 14:
        return 2484
    return 2407 + 5 * ch if ch < 14 else 5000 + 5 * ch


def parse_radiotap(pkt):
    """Return (802.11 frame, dBm or None, freq or None), or None if unusable."""
    if len(pkt) < 8 or pkt[0] != 0:
        return None
    rt_len, present = struct.unpack_from("<HI", pkt, 2)
    if rt_len > len(pkt):
        return None
    off, word = 8, present
    while word & 0x80000000:
        if off + 4 > rt_len:
            return None
        word, = struct.unpack_from("<I", pkt, off)
        off += 4
    flags, freq, dbm = 0, None, None
    for bit, align, size in ((0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 2, 4), (4, 1, 2), (5, 1, 1)):
        if not present & (1 << bit):
            continue
        off = (off + align - 1) & ~(align - 1)
        if off + size > rt_len:
            return None
        if bit == 1:
            flags = pkt[off]
        elif bit == 3:
            freq, = struct.unpack_from("<H", pkt, off)
        elif bit == 5:
            dbm, = struct.unpack_from("<b", pkt, off)
        off += size
    if flags & 0x40:
        return None
    frame = pkt[rt_len:-4] if flags & 0x10 else pkt[rt_len:]
    return frame, dbm if dbm is not None and -110 < dbm < 0 else None, freq


def parse_tags(body):
    """Return (ssid, primary channel, (width MHz, centre channel) or None)."""
    ssid = channel = wide = None
    i = 0
    while i + 2 <= len(body):
        tag, length = body[i], body[i + 1]
        val = body[i + 2:i + 2 + length]
        if len(val) < length:
            break
        if tag == 0 and ssid is None:
            text = val.decode("utf-8", "replace").strip("\0")
            ssid = "".join(c if " " <= c <= "~" else "?" for c in text)
        elif tag == 3 and length == 1:
            channel = val[0]
        elif tag == 61 and length >= 2:
            channel = val[0]
            shift = {1: 2, 3: -2}.get(val[1] & 3)
            if shift:
                wide = (40, channel + shift)
        elif tag == 192 and length >= 2 and val[0] and val[1]:
            wide = (80, val[1])
        i += 2 + length
    return ssid, channel, wide


def short_vendor(name):
    name = re.sub(r"^(hangzhou|zhejiang|shenzhen|beijing|shanghai|sichuan|hunan|guangzhou)\s+", "", name, flags=re.I)
    name = re.sub(r"[\s,.]+(co|ltd|inc|llc|corp|corporation|limited|company|technology|technologies|"
                  r"digital|communications|electronics?|software)\b.*", "", name, flags=re.I)
    return "".join(c if " " <= c <= "~" else "?" for c in name) or "unknown"


class Device:
    def __init__(self, mac, vendor):
        self.mac, self.vendor = mac, vendor
        self.is_ap = False
        self.direct = False
        self.ssid = ""
        self.bssid = None
        self.channel = None
        self.wide = None
        self.heard_freq = None
        self.up = self.down = self.packets = 0
        self.up_on = defaultdict(int)
        self.first_on = {}
        self.last = 0.0
        self.samples = deque(maxlen=4000)
        self.bins = {}
        self.acked = self.ba_sent = 0
        self.acked_on = defaultdict(int)
        self.reactions = []

    def add(self, now, size=0, acked=0):
        """Per-second activity: bytes sent, and frames others acknowledged from it."""
        sec = int(now)
        if sec not in self.bins:
            self.bins[sec] = [0, 0]
            if len(self.bins) > 240:
                for old in [k for k in self.bins if k < sec - 150]:
                    del self.bins[old]
        self.bins[sec][0] += size
        self.bins[sec][1] += acked

    def rssi(self, now, window=8.0):
        vals = []
        for t, s in reversed(self.samples):
            if now - t > window:
                break
            vals.append(s)
        return statistics.median(vals) if vals else None


class Tracker:
    def __init__(self, oui):
        self.oui = oui
        self.devices = {}
        self.dwell = defaultdict(float)
        self.freq = None
        self.freq_since = self.last_frame = time.monotonic()
        self.active = set()
        self.lock = threading.RLock()
        self.total = 0

    def set_freq(self, freq):
        with self.lock:
            now = time.monotonic()
            if self.freq:
                self.dwell[self.freq] += now - self.freq_since
            self.freq, self.freq_since = freq, now

    def listened(self, freq):
        extra = time.monotonic() - self.freq_since if freq == self.freq else 0
        return self.dwell[freq] + extra

    def get(self, raw):
        mac = fmt_mac(raw)
        if mac not in self.devices:
            private = raw[0] & 2
            vendor = "(randomized MAC)" if private else self.oui.get(mac[:8], "(unknown vendor)")
            self.devices[mac] = Device(mac, vendor)
        return self.devices[mac]

    def heard(self, raw, dbm, freq, now):
        d = self.get(raw)
        d.direct = True
        d.packets += 1
        d.last = now
        if d.heard_freq is None:
            d.heard_freq = freq
        d.first_on.setdefault(freq, self.listened(freq))
        if dbm is not None:
            d.samples.append((now, dbm))
        return d

    def feed(self, pkt, now=None):
        parsed = parse_radiotap(pkt)
        if not parsed:
            return
        f, dbm, freq = parsed
        if len(f) < 10:
            return
        now = time.monotonic() if now is None else now
        with self.lock:
            freq = self.freq or freq
            self.total += 1
            self.last_frame = now
            self.active.add(freq)
            ftype, sub, ds = (f[0] >> 2) & 3, f[0] >> 4, f[1] & 3
            ta = f[10:16]
            if ftype == 1:
                self.feed_control(f, sub, dbm, freq, now)
                return
            if ftype > 2 or len(f) < 24 or ta[0] & 1 or not any(ta):
                return
            d = self.heard(ta, dbm, freq, now)
            if ftype == 0:
                if sub in (5, 8):
                    d.is_ap = True
                    ssid, channel, wide = parse_tags(f[36:])
                    d.ssid = ssid or d.ssid
                    d.channel = channel or d.channel
                    d.wide = wide
                elif f[16:22] != b"\xff" * 6 and f[16:22] != ta:
                    d.bssid = fmt_mac(f[16:22])
                return
            size = len(f) - 24
            if ds == 1:
                d.bssid = fmt_mac(f[4:10])
                d.up += size
                d.up_on[freq] += size
                d.add(now, size)
            elif ds == 2:
                d.is_ap = True
                d.add(now, size)
                if not f[4] & 1:
                    self.get(f[4:10]).down += size
                src = f[16:22]
                if not src[0] & 1 and src != ta and CAMERA_VENDORS.search(self.oui.get(fmt_mac(src)[:8], "")):
                    s = self.get(src)
                    s.last = now
                    s.packets += 1
                    s.bssid = s.bssid or d.mac

    def feed_control(self, f, sub, dbm, freq, now):
        """Control frames stay readable even when the data frames are too fast for the adapter."""
        ra = self.devices.get(fmt_mac(f[4:10]))
        if sub in (9, 13) and ra:
            ra.acked += 1
            ra.acked_on[freq] += 1
            ra.first_on.setdefault(freq, self.listened(freq))
            ra.add(now, acked=1)
        if sub not in (8, 9, 10, 11) or len(f) < 16:
            return
        ta = bytes([f[10] & 0xFE]) + f[11:16]
        if fmt_mac(ta) in self.devices or (sub == 11 and ra and ra.is_ap):
            d = self.heard(ta, dbm, freq, now)
            d.ba_sent += sub == 9
            if ra and ra.is_ap and not d.is_ap:
                d.bssid = ra.mac

    def lock_freq(self, d):
        ap = self.devices.get(d.bssid)
        channel = d.channel or (ap.channel if ap else None)
        return chan_to_freq(channel) if channel else (ap.heard_freq if ap else None) or d.heard_freq

    def lock_target(self, d):
        """Arguments for `iw set freq`, as wide as the network so data frames decode."""
        freq = self.lock_freq(d)
        ap = d if d.is_ap else self.devices.get(d.bssid)
        if ap and ap.wide and ap.channel and chan_to_freq(ap.channel) == freq:
            width, centre = ap.wide
            return freq, width, 5000 + 5 * centre if freq > 5000 else chan_to_freq(centre)
        return (freq,)

    def network(self, d):
        if d.is_ap:
            return d.ssid or "(hidden)"
        ap = self.devices.get(d.bssid)
        return (ap.ssid or d.bssid) if ap else ""

    def up_kbps(self, d):
        """Average upload on the device's own channel, or 0 until 2 s have been heard there."""
        freq = self.lock_freq(d)
        if freq not in d.first_on:
            return 0.0
        secs = self.listened(freq) - d.first_on[freq]
        return d.up_on[freq] * 8 / 1000 / secs if secs >= 2 else 0.0

    def acks_per_second(self, d):
        freq = self.lock_freq(d)
        if freq not in d.first_on:
            return 0.0
        secs = self.listened(freq) - d.first_on[freq]
        return d.acked_on[freq] / secs if secs >= 2 else 0.0

    def level(self, d):
        points, why = self.score(d)
        if points >= MAYBE and not d.direct:
            return "WIRED?", why
        return ("LIKELY" if points >= LIKELY else "MAYBE" if points >= MAYBE else ""), why

    def score(self, d):
        points, why = 0, []
        if CAMERA_VENDORS.search(d.vendor):
            points += 60
            why.append("camera brand")
        elif MODULE_VENDORS.search(d.vendor):
            points += 25
            why.append("IoT chip")
        elif MIXED_VENDORS.search(d.vendor) and not d.is_ap:
            points += 25
            why.append("brand also makes cameras")
        if d.is_ap and CAMERA_SSID.search(d.ssid):
            points += 50
            why.append("camera-like network name")
        if self.up_kbps(d) >= UPLOAD_KBPS and d.up > 3 * d.down and d.up > 60_000:
            points += 30
            why.append(f"steady upload {self.up_kbps(d):.0f}k")
        elif not d.is_ap and self.acks_per_second(d) >= 25 and d.acked > 3 * d.ba_sent:
            points += 25
            why.append("busy sender, unreadable data")
        hits = sum(d.reactions)
        if hits:
            points += 40 if hits == len(d.reactions) else 25
            why.insert(0, f"REACTS TO YOU {hits}/{len(d.reactions)}")
        return points, why


PHASE, PHASES, SETTLE = 10, 8, 2


def reaction(series):
    """Does activity follow the still/move/still/move... phases? Returns (reacts, move/still ratio).

    Video is compressed as differences between frames, so a camera watching you
    sends more while you move (SnoopDog 2021, SCamF 2022, CamLoPA 2024).
    """
    phases = [series[i * PHASE + SETTLE:(i + 1) * PHASE] for i in range(PHASES)]
    still = [v for p in phases[0::2] for v in p]
    move = [v for p in phases[1::2] for v in p]
    ratio = (sum(move) + 1) / (sum(still) + 1)
    means = [statistics.mean(p) for p in phases]
    follows = sum((b > a) == (i % 2 == 0) for i, (a, b) in enumerate(zip(means, means[1:])))
    wins = sum((m > s) + 0.5 * (m == s) for m in move for s in still) / (len(move) * len(still))
    return follows >= PHASES - 2 and wins >= 0.75 and ratio >= 1.3, ratio


class Radio:
    def __init__(self, iface):
        self.iface = iface
        phy = re.search(r"wiphy (\d+)", run("iw", "dev", iface, "info")).group(1)
        self.was_monitor = "type monitor" in run("iw", "dev", iface, "info")
        info = run("iw", "phy", f"phy{phy}", "info")
        if not re.search(r"^\s+\* monitor$", info, re.M):
            raise RuntimeError(f"{iface} does not support monitor mode")
        self.freqs = [int(m[1]) for m in re.finditer(r"\* (\d{4})(?:\.\d)? MHz \[\d+\](.*)", info)
                      if "disabled" not in m[2] and int(m[1]) < 5900]

    def start(self):
        if self.was_monitor:
            run("ip", "link", "set", self.iface, "up")
            return
        set_managed(self.iface, "no")
        run("ip", "link", "set", self.iface, "down")
        run("iw", "dev", self.iface, "set", "type", "monitor")
        run("ip", "link", "set", self.iface, "up")

    def stop(self):
        if self.was_monitor:
            return
        run("ip", "link", "set", self.iface, "down", check=False)
        run("iw", "dev", self.iface, "set", "type", "managed", check=False)
        run("ip", "link", "set", self.iface, "up", check=False)
        set_managed(self.iface, "yes")

    def tune(self, target):
        for args in (target, target[:1]):
            if subprocess.run(["iw", "dev", self.iface, "set", "freq", *map(str, args)],
                              capture_output=True).returncode == 0:
                return True
        return False


def pick_iface():
    names = re.findall(r"Interface (\S+)", run("iw", "dev"))
    usb = [n for n in names if "/usb" in os.path.realpath(f"/sys/class/net/{n}/device")]
    if len(usb) == 1:
        return usb[0]
    if usb:
        sys.exit(f"Several USB adapters found, pick one with -i: {', '.join(usb)}")
    sys.exit(f"No USB Wi-Fi adapter found. Available: {', '.join(names) or 'none'}.\n"
             "You can use the built-in card with -i, but it disconnects your Wi-Fi while running.")


class Capture:
    def __init__(self, radio, tracker, freqs):
        self.radio, self.tracker, self.freqs = radio, tracker, freqs
        self.locked = None
        self.sweep, self.position, self.plan = 1, 0, list(freqs)
        self.sniff_error = self.tune_error = None
        self.stopping = threading.Event()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.sock.bind((radio.iface, 0))
        if self.sock.getsockname()[3] != 803:
            raise RuntimeError(f"{radio.iface} is not delivering radiotap monitor frames")
        self.sock.settimeout(0.5)
        threading.Thread(target=self.sniff, daemon=True).start()
        threading.Thread(target=self.hopper, daemon=True).start()

    @property
    def error(self):
        if not os.path.exists(f"/sys/class/net/{self.radio.iface}"):
            return "ADAPTER UNPLUGGED: plug it back in, press q and restart"
        if self.sniff_error or self.tune_error:
            return self.sniff_error or self.tune_error
        quiet = time.monotonic() - self.tracker.last_frame
        if quiet > 10 and not self.locked:
            return f"NO FRAMES for {quiet:.0f}s: the adapter is not capturing, results are not valid"
        return None

    def sniff(self):
        while not self.stopping.is_set():
            try:
                pkt = self.sock.recv(65535)
            except TimeoutError:
                continue
            except OSError as e:
                self.sniff_error = f"capture interrupted, retrying: {e.strerror}"
                time.sleep(0.5)
                continue
            self.sniff_error = None
            self.tracker.feed(pkt)

    def next_channel(self):
        if self.position >= len(self.plan):
            self.sweep, self.position = self.sweep + 1, 0
            busy = [f for f in self.freqs if f in self.tracker.active]
            # Every fourth sweep covers quiet channels again, in case something wakes up.
            self.plan = list(self.freqs) if self.sweep % 4 == 1 or not busy else busy
        self.position += 1
        return (self.plan[self.position - 1],)

    def hopper(self):
        current, failures = None, 0
        while not self.stopping.is_set():
            locked = self.locked
            target = locked or self.next_channel()
            if target != current:
                if self.radio.tune(target):
                    self.tracker.set_freq(target[0])
                    current, failures, self.tune_error = target, 0, None
                else:
                    failures += 1
                    if locked or failures >= len(self.freqs):
                        self.tune_error = f"cannot tune to {target[0]} MHz"
                    time.sleep(0.05)
                    continue
            time.sleep(0.1 if locked else 0.3)


class Beeper:
    """Plays tones as the desktop user, since root has no audio session."""

    def __init__(self):
        self.on, self.next = True, 0.0
        self.proc = None
        self.uid = int(os.environ.get("SUDO_UID", os.getuid()))
        self.dir = tempfile.mkdtemp(prefix="camhunter-")
        os.chmod(self.dir, 0o755)
        for name, hz, length in (("click", 1100, 2200), ("move", 1500, 22000), ("still", 400, 22000)):
            path = os.path.join(self.dir, name + ".wav")
            with wave.open(path, "wb") as w:
                w.setnchannels(1)
                w.setsampwidth(2)
                w.setframerate(44100)
                w.writeframes(b"".join(
                    struct.pack("<h", int(14000 * math.sin(2 * math.pi * hz * n / 44100) * (1 - n / length)))
                    for n in range(length)))
            os.chmod(path, 0o644)

    def play(self, name):
        if not self.on or (self.proc and self.proc.poll() is None):
            return
        env = {**os.environ, "XDG_RUNTIME_DIR": f"/run/user/{self.uid}"}
        kw = {"user": self.uid} if os.getuid() == 0 and self.uid else {}
        try:
            self.proc = subprocess.Popen(["pw-play", os.path.join(self.dir, name + ".wav")], env=env,
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, **kw)
        except OSError:
            self.on = False

    def tick(self, now, dbm):
        if dbm is None or now < self.next:
            return
        closeness = min(max((dbm + 90) / 60, 0), 1)
        self.next = now + 1.5 - 1.35 * closeness
        self.play("click")

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


FOOTER = "No hit does not mean no camera. Sweep with a torch too."

GUIDE = """\
THE ROUTINE (about 15 minutes)
 1 Turn off Wi-Fi on your own phone and watch first.
 2 Scan 3 minutes. Walk around: some cameras sleep until you move.
 3 Room test (t) on each busy channel. Repeat any hit: 2 of 2 matters,
   1 of 1 can be luck. Do the bathroom separately.
 4 Hunt suspects (ENTER). Walk the edges of the room, press SPACE at
   each spot, then search around the strongest one.
 5 For direction: hug the laptop, turn slowly, SPACE at each quarter
   turn. Weakest means your body is blocking it: it is BEHIND you.

LENS SWEEP (the only check that finds SD-card and wired cameras)
 - Lights off, torch held next to your eye, look for a steady pinpoint.
 - A lens only glints back within a narrow cone (about 20 degrees), so
   sweep every spot slowly from several angles and heights.
 - Aim at whatever faces the bed, shower and toilet: vents, under the
   TV, smoke detectors, clocks, sockets, chargers, mirrors, odd screws.
 - Nothing found but still uneasy? Tape over any hole or gadget you
   don't trust.

IF YOU FIND ONE
 - Don't unplug or handle it. Photograph it, leave the room, call the
   police, then the hotel or booking site.""".splitlines()

FONT = {
    "A": "01110 10001 11111 10001 10001", "C": "01111 10000 10000 10000 01111",
    "D": "11110 10001 10001 10001 11110", "E": "11111 10000 11110 10000 11111",
    "I": "11111 00100 00100 00100 11111", "L": "10000 10000 10000 10000 11111",
    "V": "10001 10001 10001 01010 00100", "M": "10001 11011 10101 10001 10001", "N": "10001 11001 10101 10011 10001",
    "O": "01110 10001 10001 10001 01110", "R": "11110 10001 11110 10010 10001",
    "S": "01111 10000 01110 00001 11110", "T": "11111 00100 00100 00100 00100",
    "W": "10001 10001 10101 11011 10001", "Y": "10001 01010 00100 00100 00100",
    "-": "000 000 111 000 000", "0": "111 101 101 101 111", "1": "010 110 010 010 111",
    "2": "111 001 111 100 111", "3": "111 001 111 001 111", "4": "101 101 111 001 001",
    "5": "111 100 111 001 111", "6": "111 100 111 101 111", "7": "111 001 010 010 010",
    "8": "111 101 111 101 111", "9": "111 101 111 001 111",
}
RED, YELLOW, GREEN, CYAN, VIOLET, GREY = range(1, 7)
BADGE = 10  # pair offset for dark text on a solid colour
PALETTE = {RED: (204, curses.COLOR_RED), YELLOW: (221, curses.COLOR_YELLOW), GREEN: (114, curses.COLOR_GREEN),
           CYAN: (80, curses.COLOR_CYAN), VIOLET: (141, curses.COLOR_MAGENTA), GREY: (244, curses.COLOR_WHITE)}


def big(text):
    glyphs = [FONT[ch].split() for ch in text]
    return ["  ".join(g[row].replace("1", "█").replace("0", " ") for g in glyphs) for row in range(5)]


def heat(dbm):
    for limit, word, color in ((-45, "HOT", RED), (-58, "WARM", YELLOW), (-72, "COOL", CYAN)):
        if dbm >= limit:
            return word, color
    return "COLD", CYAN


def bars(dbm):
    return 0 if dbm is None else max(1, min(5, int((dbm + 95) / 10)))


def trend(samples, now):
    """1 warmer, -1 colder, 0 steady, None when there is too little to compare."""
    recent, before = [], []
    for t, s in reversed(samples):
        age = now - t
        if age > 6:
            break
        if age <= 1.5:
            recent.append(s)
        elif age > 2.5:
            before.append(s)
    if len(recent) < 3 or len(before) < 3:
        return None
    delta = statistics.median(recent) - statistics.median(before)
    return 1 if delta >= 4 else -1 if delta <= -4 else 0


class UI:
    def __init__(self, scr, tracker, capture, beeper):
        self.scr, self.tracker, self.capture, self.beeper = scr, tracker, capture, beeper
        self.started = time.monotonic()
        self.show_all = False
        self.selected = None
        self.target = None
        self.message, self.message_until = "", 0.0
        self.guide = False
        self.test = None
        self.tested = set()
        curses.curs_set(0)
        curses.use_default_colors()
        rich = curses.COLORS >= 256
        for i, (full, basic) in PALETTE.items():
            curses.init_pair(i, full if rich else basic, -1)
            curses.init_pair(BADGE + i, 234 if rich else curses.COLOR_BLACK, full if rich else basic)
        scr.timeout(150)

    def put(self, y, x, text, attr=0):
        h, w = self.scr.getmaxyx()
        if 0 <= y < h and 0 <= x < w - 1:
            self.scr.addnstr(y, x, text, w - x - 1, attr)

    def title(self, name, info=""):
        self.put(0, 0, f" {name} ", curses.color_pair(BADGE + VIOLET) | curses.A_BOLD)
        self.put(0, len(name) + 3, info, curses.color_pair(VIOLET))

    def keys(self, y, *pairs):
        x = 0
        for key, action in pairs:
            self.put(y, x, key, curses.color_pair(VIOLET) | curses.A_BOLD)
            self.put(y, x + len(key) + 1, action, curses.color_pair(GREY))
            x += len(key) + len(action) + 3

    def loop(self):
        while True:
            key = self.scr.getch()
            now = time.monotonic()
            self.scr.erase()
            with self.tracker.lock:
                back = key in (ord("q"), ord("b"), 27, curses.KEY_BACKSPACE, 127)
                if back and (self.guide or self.test or self.target):
                    self.guide, self.test, self.target = False, None, None
                    self.capture.locked = None
                    key = -1
                elif key == ord("q"):
                    return
                if self.guide:
                    self.draw_guide(key)
                elif self.test:
                    self.draw_test(now, key)
                elif self.target:
                    self.draw_hunt(now, key)
                else:
                    self.draw_list(now, key)
            error = self.capture.error
            if error:
                self.put(1, 0, f" {error} ".ljust(self.scr.getmaxyx()[1]), curses.A_REVERSE | curses.A_BOLD | curses.color_pair(RED))
            self.scr.refresh()

    def rows(self, now):
        order = {"LIKELY": 0, "MAYBE": 1, "WIRED?": 2, "": 3}
        out = []
        for d in self.tracker.devices.values():
            if d.packets < 2:
                continue
            level, why = self.tracker.level(d)
            if level or self.show_all:
                out.append((d, level, why, d.rssi(now, 30)))
        out.sort(key=lambda r: (order[r[1]], -bars(r[3]), r[0].mac))
        return out

    def name(self, d):
        if d.is_ap and d.ssid:
            return f'"{d.ssid}"'
        if d.vendor.startswith("(random"):
            return "phone/laptop?"
        if d.vendor.startswith("(unknown"):
            return "unknown maker"
        return short_vendor(d.vendor)

    def draw_list(self, now, key):
        t, cap = self.tracker, self.capture
        h, w = self.scr.getmaxyx()
        if key == ord("a"):
            self.show_all = not self.show_all
        rows = self.rows(now)
        macs = [r[0].mac for r in rows]
        idx = macs.index(self.selected) if self.selected in macs else 0
        step = {curses.KEY_DOWN: 1, ord("j"): 1, curses.KEY_UP: -1, ord("k"): -1}.get(key, 0)
        idx = max(0, min(idx + step, len(rows) - 1))
        # Until an arrow is pressed the cursor stays on the top suspect as rows re-sort.
        if step and macs:
            self.selected = macs[idx]

        if key in (10, 13, curses.KEY_ENTER) and rows:
            d = rows[idx][0]
            if d.direct:
                self.selected = d.mac
                self.target = d
                self.peak = self.shown = None
                self.spots = []
                cap.locked = t.lock_target(d)
                return self.draw_hunt(now, -1)
            self.message = "Can't hunt this one: only seen through the router, never over the air."
            self.message_until = now + 5

        if key == ord("g"):
            self.guide, self.scroll = True, 0
            return self.draw_guide(-1)
        if key == ord("t"):
            return self.start_test(now, rows[idx][0] if rows else None)

        mins, secs = divmod(int(now - self.started), 60)
        self.title("CAMHUNTER", f"{mins}:{secs:02}  sweep {cap.sweep} ({cap.position}/{len(cap.plan)})  "
                        f"{t.total} frames  {len(t.devices)} devices")
        self.put(2, 2, f"{'LEVEL':8} {'SIGNAL':9} {'WHO':20} {'ID':5}  WHY", curses.color_pair(GREY))

        if not rows:
            self.put(4, 2, "Listening. No suspects so far.", curses.A_BOLD)
            if now - self.started < 150:
                self.put(5, 2, "Give it 2 to 3 minutes before trusting this.", curses.color_pair(GREY))
        visible = max(1, h - 8)
        first = max(0, idx - visible + 1)
        colors = {"LIKELY": RED, "MAYBE": YELLOW, "WIRED?": CYAN, "": GREY}
        for line, (d, level, why, dbm) in enumerate(rows[first:first + visible]):
            y, here = 3 + line, first + line == idx
            color = curses.color_pair(colors[level])
            n = bars(dbm)
            self.put(y, 0, ">" if here else " ", curses.color_pair(VIOLET) | curses.A_BOLD)
            if level:
                self.put(y, 2, f"{level:^8}", curses.color_pair(BADGE + colors[level]) | curses.A_BOLD)
            meter = curses.color_pair(heat(dbm)[1] if dbm is not None else GREY)
            self.put(y, 11, "■" * n, meter)
            self.put(y, 11 + n, "□" * (5 - n), curses.color_pair(GREY) | curses.A_DIM)
            self.put(y, 17, f"{dbm:.0f}" if dbm is not None else "--", meter)
            self.put(y, 21, f"{self.name(d):20.20}",
                     curses.color_pair(BADGE + VIOLET) | curses.A_BOLD if here else curses.A_BOLD if level else 0)
            self.put(y, 42, d.mac[-5:], curses.color_pair(GREY))
            self.put(y, 49, ", ".join(why), color)

        self.put(h - 5, 0, "─" * (w - 1), curses.color_pair(GREY))
        if now < self.message_until:
            self.put(h - 4, 0, self.message, curses.color_pair(YELLOW) | curses.A_BOLD)
        elif rows:
            d, _, why, _ = rows[idx]
            net = t.network(d)
            self.put(h - 4, 0, ", ".join(why) or "nothing suspicious",
                     curses.color_pair(colors[rows[idx][1]]) | curses.A_BOLD)
            self.put(h - 3, 0, f"{d.mac}" + (f" on {net}" if net and not d.is_ap else "") + f", seen {now - d.last:.0f}s ago")
        self.keys(h - 2, ("ENTER", "hunt"), ("t", "room test"), ("g", "guide"),
                  ("a", "suspects" if self.show_all else "show all"), ("q", "quit"))
        self.put(h - 1, 0, FOOTER, curses.color_pair(GREY))

    def draw_guide(self, key):
        h, w = self.scr.getmaxyx()
        lines = []
        for text in "\n".join(GUIDE).replace("\n   ", " ").split("\n"):
            head = text[:1].isupper()
            lines += [(part, head) for part in textwrap.wrap(
                text, max(20, w - 2), subsequent_indent="" if head else "   ", drop_whitespace=True) or [""]]
        step = {curses.KEY_DOWN: 1, ord("j"): 1, ord(" "): h - 3, curses.KEY_UP: -1, ord("k"): -1}.get(key, 0)
        self.scroll = max(0, min(self.scroll + step, len(lines) - (h - 2)))
        for y, (line, head) in enumerate(lines[self.scroll:self.scroll + h - 2]):
            self.put(y, 0, line, curses.A_BOLD | curses.color_pair(VIOLET) if head else 0)
        self.keys(h - 1, ("up/down/SPACE", "scroll"), ("b", "back"))

    def busy_channels(self):
        """Channels carrying client traffic, busiest first, with a device to tune by."""
        load, best = defaultdict(int), {}
        for d in self.tracker.devices.values():
            freq = self.tracker.lock_freq(d)
            if d.direct and not d.is_ap and d.packets >= 5 and freq:
                load[freq] += d.packets
                if freq not in best or d.packets > best[freq].packets:
                    best[freq] = d
        return [(f, best[f]) for f in sorted(load, key=load.get, reverse=True)]

    def start_test(self, now, d):
        """Test the selected device's channel, or the next untested busy one."""
        if not d or not d.direct or self.tracker.lock_freq(d) in self.tested:
            d = next((dev for f, dev in self.busy_channels() if f not in self.tested), d)
        if not d or not d.direct:
            self.message, self.message_until = "Nothing to test yet, keep scanning.", now + 4
            return
        self.begin_test(now, d)

    def begin_test(self, now, d):
        self.capture.locked = self.tracker.lock_target(d)
        self.test = {"device": d, "freq": self.capture.locked[0], "start": int(now) + 8, "phase": -1, "results": None}

    def finish_test(self):
        test, results = self.test, []
        for d in self.tracker.devices.values():
            if not d.direct or self.tracker.lock_freq(d) != test["freq"]:
                continue
            secs = range(test["start"], test["start"] + PHASE * PHASES)
            rows = [d.bins.get(sec, (0, 0)) for sec in secs]
            sent, acks = [r[0] for r in rows], [r[1] for r in rows]
            series = sent if sum(sent) >= 40_000 else acks if sum(acks) >= 200 else None
            if series is None:
                continue
            reacts, ratio = reaction(series)
            d.reactions.append(reacts)
            results.append((d, reacts, ratio))
        results.sort(key=lambda r: (-r[1], -r[2]))
        test["results"] = results
        self.tested.add(test["freq"])

    def draw_test(self, now, key):
        test = self.test
        h, w = self.scr.getmaxyx()
        elapsed = now - test["start"]
        net = self.tracker.network(test["device"])
        self.title("ROOM TEST", f"{test['freq']} MHz  {net}")
        if test["results"] is not None:
            return self.draw_results(now, key)
        self.keys(h - 1, ("b", "cancel"))
        if elapsed < 0:
            for y, line in enumerate((f"Starting in {-elapsed:.0f}s. Put the laptop down where it is.", "",
                                      "HIGH tone: MOVE. Walk, wave your arms, flick the lights.",
                                      "LOW tone:  FREEZE. Stand completely still.", "",
                                      "A camera watching you sends more data while you move.",
                                      "Your own phone's Wi-Fi should be off.")):
                color = {0: YELLOW, 2: RED, 3: CYAN}.get(y)
                self.put(2 + y, 1, line, curses.color_pair(color) | curses.A_BOLD if color else 0)
            return
        if elapsed >= PHASE * PHASES + 1:
            self.finish_test()
            return self.draw_results(now, -1)
        phase = min(int(elapsed // PHASE), PHASES - 1)
        moving = phase % 2 == 1
        if phase != test["phase"]:
            test["phase"] = phase
            self.beeper.play("move" if moving else "still")
        color = curses.color_pair(RED if moving else CYAN) | curses.A_BOLD
        for y, row in enumerate(big("MOVE" if moving else "STILL")):
            self.put(2 + y, 1, row, color)
        self.put(8, 1, f"{max(0, (phase + 1) * PHASE - elapsed):.0f}s   " +
                 ("walk, wave, flick the lights" if moving else "freeze"), color)
        cell = max(2, (w - 2) // PHASES)
        for i in range(PHASES):
            done = min(max(elapsed / PHASE - i, 0), 1)
            x, fill = 1 + i * cell, int((cell - 1) * done)
            self.put(10, x, "█" * fill, curses.color_pair(RED if i % 2 else CYAN))
            self.put(10, x + fill, "░" * (cell - 1 - fill), curses.color_pair(RED if i % 2 else CYAN) | curses.A_DIM)
            self.put(11, x, ("move" if i % 2 else "still")[:cell - 1], curses.color_pair(GREY))

    def draw_results(self, now, key):
        h, _ = self.scr.getmaxyx()
        if key == ord("r"):
            return self.begin_test(now, self.test["device"])
        results = self.test["results"]
        hits = sum(r[1] for r in results)
        if hits:
            head, attr = f"{hits} sent more whenever you moved. Press r to repeat and confirm.", curses.color_pair(RED)
        elif results:
            head, attr = f"None of the {len(results)} active devices here reacted to you.", curses.color_pair(GREEN)
        else:
            head, attr = "Nothing here sent enough to judge.", curses.color_pair(YELLOW)
        self.put(2, 1, head, attr | curses.A_BOLD)
        for y, (d, reacts, ratio) in enumerate(results[:max(0, h - 8)]):
            self.put(4 + y, 1, f"{'REACTS' if reacts else 'no':^8}",
                     curses.color_pair(BADGE + RED) | curses.A_BOLD if reacts else curses.color_pair(GREY))
            self.put(4 + y, 10, f"{sum(d.reactions)}/{len(d.reactions)}  x{min(ratio, 99):<5.1f} "
                                f"{self.name(d):20.20} {d.mac}",
                     curses.color_pair(RED) | curses.A_BOLD if reacts else 0)
        left = [f for f, _ in self.busy_channels() if f not in self.tested]
        self.put(h - 2, 0, f"{len(left)} busy channels still untested." if left else "All busy channels tested.")
        self.keys(h - 1, ("r", "repeat"), ("b", "back, then t for the next channel"))

    def draw_hunt(self, now, key):
        d = self.target
        h, w = self.scr.getmaxyx()
        if key == ord("s"):
            self.beeper.on = not self.beeper.on
        elif key == ord("r"):
            self.peak, self.spots = None, []
        raw = d.rssi(now, 1.5)
        if raw is not None:
            self.shown = raw if self.shown is None else 0.6 * self.shown + 0.4 * raw
            self.peak = self.shown if self.peak is None else max(self.peak, self.shown)
        if key == ord(" ") and raw is not None:
            self.spots.append(d.rssi(now, 3))
        self.beeper.tick(now, self.shown if raw is not None else None)

        self.title("HUNT", f"{self.name(d)}  {d.mac}")
        self.keys(h - 1, ("SPACE", "mark spot"), ("s", f"sound: {'ON' if self.beeper.on else 'OFF'}"),
                  ("r", "reset"), ("b", "back"))

        if raw is None:
            word, color, hint = "SILENT", YELLOW, f"Nothing for {now - d.last:.0f}s. Stand still until it transmits."
            if not d.samples and now - d.last < 2:
                hint = "This adapter reports no signal strength, so it can't guide you."
        else:
            word, color, hint = {
                1: ("WARMER", RED, "Keep going this way."),
                -1: ("COLDER", CYAN, "Turn back."),
                0: ("STEADY", GREEN, "Walk slowly, pause 3s at each spot."),
                None: ("WAIT", YELLOW, "Not enough signal to compare yet. Hold still."),
            }[trend(d.samples, now)]
        stale = curses.A_DIM if raw is None else curses.A_BOLD
        for i, row in enumerate(big(word)):
            self.put(2 + i, 1, row, curses.color_pair(color) | curses.A_BOLD)
        if self.shown is None:
            self.put(8, 1, hint)
            return
        label, hot = heat(self.shown)
        number = big(f"{self.shown:.0f}")
        if w >= 46 + len(number[0]):
            for i, row in enumerate(number):
                self.put(2 + i, 44, row, curses.color_pair(hot) | stale)

        width = max(10, w - 3)
        fill = int(width * min(max((self.shown + 90) / 60, 0), 1))
        thick = 1 if h < 15 else 2 if h < 18 else 4
        for y in range(8, 8 + thick):
            self.put(y, 1, "█" * fill, curses.color_pair(hot) | stale)
            self.put(y, 1 + fill, "░" * (width - fill), curses.color_pair(GREY))
        y = 8 + thick
        self.put(y, 1, f"{label:^6}", curses.color_pair(GREY if raw is None else BADGE + hot) | stale)
        self.put(y, 8, f"{self.shown:.0f} dBm" + ("  (old reading)" if raw is None else ""), curses.color_pair(hot) | stale)
        self.put(y, 34, f"best {self.peak:.0f}", curses.color_pair(heat(self.peak)[1]))
        self.put(y + 1, 1, hint)
        sent = sum(d.bins.get(int(now) - k, (0, 0))[0] for k in (1, 2, 3))
        if y + 2 < h - 1:
            self.put(y + 2, 1, f"sending {sent * 8 / 3000:.0f} kbps  (wave at a lens: does it jump?)", curses.color_pair(GREY))
        if self.spots:
            top = max(self.spots)
            row = min(y + 3, h - 2)
            self.put(row, 0, " " * w)
            self.put(row, 1, "spots", curses.color_pair(VIOLET) | curses.A_BOLD)
            for i, (n, v) in enumerate(list(enumerate(self.spots, 1))[-max(1, (w - 9) // 9):]):
                pair = heat(v)[1]
                self.put(row, 8 + 9 * i, f" {n}:{v:.0f} ",
                         curses.color_pair(BADGE + pair if v == top else pair) | curses.A_BOLD)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-i", "--iface", help="Wi-Fi interface (default: the USB adapter)")
    ap.add_argument("-b", "--band", choices=("2", "5", "all"), default="all", help="band to scan")
    args = ap.parse_args()
    if os.geteuid():
        sys.exit("Needs root: run it with sudo")
    os.environ.setdefault("ESCDELAY", "25")

    for tool in ("iw", "ip"):
        if not shutil.which(tool):
            sys.exit(f"camhunter needs the '{tool}' command")
    iface = args.iface or pick_iface()
    tracker = Tracker(load_oui())
    radio = Radio(iface)
    freqs = [f for f in radio.freqs if args.band == "all" or (f < 3000) == (args.band == "2")]
    if not freqs:
        sys.exit("The adapter has no usable channels on that band")
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, lambda *_: sys.exit(1))

    beeper, capture = Beeper(), None
    try:
        radio.start()
        capture = Capture(radio, tracker, freqs)
        curses.wrapper(lambda scr: UI(scr, tracker, capture, beeper).loop())
    except KeyboardInterrupt:
        pass
    finally:
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN)
        if capture:
            capture.stopping.set()
            time.sleep(0.6)
        radio.stop()
        beeper.close()

    print(f"{tracker.total} frames, {len(tracker.devices)} devices. Suspects:")
    found = False
    for d in tracker.devices.values():
        level, why = tracker.level(d)
        if level and d.packets >= 2:
            found = True
            print(f"  {level:7} {d.mac}  {d.vendor}  {tracker.network(d)}  ({', '.join(why)})")
    print("" if found else "  none\n", FOOTER, sep="")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as e:
        sys.exit(f"camhunter: {e}")
