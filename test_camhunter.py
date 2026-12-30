import random
import struct
import unittest

import camhunter as c

HIK = bytes.fromhex("aabbcc000001")
ESP = bytes.fromhex("ddeeff000001")
AP = bytes.fromhex("102030000001")
PHONE = bytes.fromhex("da1122334455")
OUI = {"a8:bb:cc": "Hangzhou Hikvision Digital Technology Co.,Ltd.", "dc:ee:ff": "Espressif Inc.", "10:20:30": "Router Co"}
HIK = b"\xa8" + HIK[1:]
ESP = b"\xdc" + ESP[1:]


def rt(frame, dbm=-50, freq=2437, flags=0):
    # TSFT, flags, rate, channel, signal, plus a second present word as mt76/ath send
    body = struct.pack("<QBBHHb", 1, flags, 2, freq, 0, dbm)
    return struct.pack("<BBHII", 0, 0, 12 + 4 + len(body), 0x8000002F, 0) + b"\0" * 4 + body + frame


def data(ds, a1, a2, a3, n=1000):
    return bytes([0x88, ds, 0, 0]) + a1 + a2 + a3 + b"\0\0" + b"x" * n


def beacon(mac, ssid, ch=6):
    return b"\x80\0\0\0" + b"\xff" * 6 + mac + mac + b"\0\0" + b"\0" * 12 + bytes([0, len(ssid)]) + ssid + bytes([3, 1, ch])


class Tests(unittest.TestCase):
    def setUp(self):
        self.t = c.Tracker(OUI)

    def dev(self, raw):
        return self.t.devices[c.fmt_mac(raw)]

    def test_radiotap(self):
        frame, dbm, freq = c.parse_radiotap(rt(b"abcdFCS!", -61, 5180, flags=0x10))
        self.assertEqual((frame, dbm, freq), (b"abcd", -61, 5180))
        self.assertIsNone(c.parse_radiotap(rt(b"abcd", flags=0x40)))
        good = rt(beacon(AP, b"Hotel"))
        for n in range(len(good)):
            self.t.feed(good[:n])

    def test_camera_brand_and_channel(self):
        self.t.feed(rt(beacon(AP, b"Hotel", 11)))
        self.t.feed(rt(data(1, AP, HIK, AP)))
        d = self.dev(HIK)
        self.assertGreaterEqual(self.t.score(d)[0], c.LIKELY)
        self.assertEqual(self.t.lock_freq(d), 2462)
        self.assertEqual(self.t.network(d), "Hotel")
        self.assertEqual(self.t.score(self.dev(AP))[0], 0)

    def test_streaming_iot_chip_is_likely_idle_is_maybe(self):
        self.t.feed(rt(data(1, AP, ESP, AP, 60)))
        self.assertEqual(self.t.score(self.dev(ESP))[0], 25)
        for _ in range(100):
            self.t.feed(rt(data(1, AP, ESP, AP, 1400)))
        self.assertEqual(self.t.score(self.dev(ESP))[0], 25)
        self.t.dwell[2437] += 5
        self.assertGreaterEqual(self.t.score(self.dev(ESP))[0], c.LIKELY)

    def test_downloading_phone_is_clean(self):
        for _ in range(200):
            self.t.feed(rt(data(2, PHONE, AP, AP, 1400)))
        self.t.feed(rt(data(1, AP, PHONE, AP, 60)))
        self.assertEqual(self.t.score(self.dev(PHONE))[0], 0)

    def test_wired_camera_seen_behind_ap(self):
        self.t.feed(rt(data(2, b"\xff" * 6, AP, HIK)))
        d = self.dev(HIK)
        self.assertFalse(d.direct)
        self.assertEqual(self.t.level(d)[0], "WIRED?")

    def test_ssids(self):
        for s in ("IPCAM-1234", "IPC-AB12", "Lobby Camera", "MV12345678", "V380_99", "cam 2"):
            self.assertTrue(c.CAMERA_SSID.search(s), s)
        for s in ("Hotel Guest", "Cambridge", "Camel Inn", "Marriott_GUEST", "Home_5G", "Campus"):
            self.assertFalse(c.CAMERA_SSID.search(s), s)

    def test_vendor_names(self):
        for v in ("Ring LLC", "Blink by Amazon", "Reolink Innovation Limited"):
            self.assertTrue(c.CAMERA_VENDORS.search(v), v)
        for v in ("Align Engineering LLC", "Shenzhen Hengyi Technology Co., LTD"):
            self.assertFalse(c.CAMERA_VENDORS.search(v), v)

    def test_rate_ignores_time_on_adjacent_channel(self):
        self.t.feed(rt(beacon(AP, b"Hotel", 6)))
        self.t.dwell.update({2432: 10, 2437: 10})
        self.t.set_freq(2432)
        self.t.feed(rt(data(1, AP, ESP, AP, 1000)))
        self.t.set_freq(2437)
        self.t.feed(rt(data(1, AP, ESP, AP, 1000)))
        self.t.dwell[2437] += 10
        self.assertAlmostEqual(self.t.up_kbps(self.dev(ESP)), 0.8, delta=0.05)

    def test_lock_width(self):
        ht = beacon(AP, b"H", 36) + bytes([61, 2, 36, 1])
        self.t.feed(rt(ht))
        self.assertEqual(self.t.lock_target(self.dev(AP)), (5180, 40, 5190))
        self.t.feed(rt(ht + bytes([192, 3, 1, 42, 0])))
        self.assertEqual(self.t.lock_target(self.dev(AP)), (5180, 80, 5210))
        self.t.feed(rt(beacon(AP, b"H", 11) + bytes([61, 2, 11, 3])))
        self.assertEqual(self.t.lock_target(self.dev(AP)), (2462, 40, 2452))

    def test_capture_survives_network_down(self):
        cap = c.Capture.__new__(c.Capture)
        cap.tracker, cap.stopping = self.t, c.threading.Event()
        cap.sniff_error = None
        errors = []

        class Sock:
            calls = 0

            def recv(self, _):
                self.calls += 1
                if self.calls == 1:
                    raise OSError(100, "Network is down")
                errors.append(cap.sniff_error)
                cap.stopping.set()
                return rt(beacon(AP, b"Hotel"))

        cap.sock = Sock()
        cap.sniff()
        self.assertIn("Network is down", errors[0])
        self.assertIsNone(cap.sniff_error)
        self.assertEqual(self.t.total, 1)

    def test_unreadable_camera_found_by_acks(self):
        self.t.feed(rt(beacon(AP, b"Hotel", 6)))
        self.t.feed(rt(b"\xb4\0\0\0" + AP + ESP[:3] + b"\x09\x09\x09"))
        d = self.t.devices[c.fmt_mac(ESP[:3] + b"\x09\x09\x09")]
        self.assertEqual(d.bssid, c.fmt_mac(AP))
        for _ in range(200):
            self.t.feed(rt(b"\x94\0\0\0" + ESP[:3] + b"\x09\x09\x09" + AP + b"\0" * 12))
            self.t.feed(rt(b"\xd4\0\0\0" + ESP[:3] + b"\x09\x09\x09"))
        self.t.dwell[2437] += 5
        self.assertIn("busy sender, unreadable data", self.t.score(d)[1])

    def simulate(self, rng, gain, noise):
        out = []
        for sec in range(c.PHASE * c.PHASES):
            moving = (sec // c.PHASE) % 2 and sec % c.PHASE >= 1
            out.append(60_000 * (gain if moving else 1) * rng.lognormvariate(0, noise))
        return out

    def test_reaction_rates(self):
        rng = random.Random(1)
        hits = sum(c.reaction(self.simulate(rng, 1.8, 0.35))[0] for _ in range(500))
        false = sum(c.reaction(self.simulate(rng, 1.0, 0.35))[0] for _ in range(2000))
        self.assertGreater(hits, 475)
        self.assertLess(false, 10)
        bursty = 0
        for _ in range(2000):
            level, series = 1.0, []
            for _ in range(c.PHASE * c.PHASES):
                if rng.random() < 0.12:
                    level = rng.choice((0.02, 0.3, 1, 5))
                series.append(50_000 * level * rng.lognormvariate(0, 0.5))
            bursty += c.reaction(series)[0]
        print(f"\nreaction(): camera {hits}/500, steady upload {false}/2000, bursty phone {bursty}/2000")
        self.assertLess(bursty, 60)

    def test_trend(self):
        rising = [(i / 10, -80 + i / 2) for i in range(100)]
        self.assertEqual(c.trend(rising, 10), 1)
        self.assertIsNone(c.trend(rising[-5:], 10))
        self.assertEqual(c.trend([(t, -s - 100) for t, s in rising], 10), -1)


if __name__ == "__main__":
    unittest.main()
