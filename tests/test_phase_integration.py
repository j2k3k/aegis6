"""Aegis-6 Phase 1-4 Integration Tests — ruthlessly compact."""

import time, struct, unittest
from collections import deque
from config import CONFIG, DEFAULTS
from state import state
from models import DeviceState, MACFingerprint, TransmitEvent


class MockDot11Elt:
    def __init__(self, ie_id, info, next_elt=None):
        self.ID = ie_id
        self.info = info
        self._next = next_elt
        self.payload = self

    def getlayer(self, cls=None, ID=None, **kwargs):
        if self._next is None:
            return None
        if ID is not None and hasattr(self._next, 'ID') and self._next.ID == ID:
            return self._next
        return self._next.getlayer(cls, ID=ID) if hasattr(self._next, 'getlayer') else None


class MockPacket:
    def __init__(self, elts=None, addr1=None, addr2=None, addr3=None,
                 signal=-50, channel=6, pkt_time=None, raw_bytes=None):
        self._elts, self.addr1, self.addr2, self.addr3 = elts or [], addr1, addr2, addr3
        self.dBm_AntSignal = signal
        self.time = pkt_time or time.time()
        self._raw = raw_bytes or b'\x00' * 64
        self.type = self.subtype = self.FCfield = self.SC = self.ID = 0

    def __getitem__(self, cls):
        return self

    def getlayer(self, cls=None, ID=None, **kwargs):
        for elt in self._elts:
            if ID is None or (hasattr(elt, 'ID') and elt.ID == ID):
                return elt
        return None

    def haslayer(self, cls):
        return not isinstance(cls, str)

    def __len__(self):
        return len(self._raw)

    def __bytes__(self):
        return self._raw


def build_he_cap_ie(mac_bytes=None, phy_bytes=None, mcs_bytes=None):
    m, p, mc = mac_bytes or b'\x02\x04\x08\x10\x00\x00', phy_bytes or b'\x7f\x00\x10\x00\x40\x00\x80\x00\x00\x00\x00', mcs_bytes or b'\xff\xff\xff\xff'
    return MockDot11Elt(255, bytes([35]) + m + p + mc)


def build_rsn_ie(group_cipher=b'\x00\x0f\xac\x04', pairwise=[b'\x00\x0f\xac\x04'],
                 akm=[b'\x00\x0f\xac\x02'], rsn_caps=0x00C0):
    info = struct.pack("<H", 1) + group_cipher + struct.pack("<H", len(pairwise)) + b''.join(pairwise)
    info += struct.pack("<H", len(akm)) + b''.join(akm) + struct.pack("<H", rsn_caps)
    return MockDot11Elt(48, info)


def build_wps_ie(uuid_bytes=None):
    u = uuid_bytes or b'\xaa' * 16
    return MockDot11Elt(221, b'\x00\x50\xf2\x04' + struct.pack(">HH", 0x1047, 16) + u)


class TestHECapabilities(unittest.TestCase):
    def setUp(self):
        from analysis import parse_he_capabilities_full
        self.parse = parse_he_capabilities_full

    def test_he_extraction(self):
        he_ie = build_he_cap_ie(mac_bytes=b'\x02\x00\x00\x00\x00\x00')
        result = self.parse(MockPacket(elts=[he_ie]))
        self.assertIn("mac_cap_hash", result)

    def test_no_he_ie(self):
        self.assertEqual(self.parse(MockPacket(elts=[MockDot11Elt(0, b"SSID")])), {})

    def test_short_ie(self):
        he_ie = MockDot11Elt(255, bytes([35]) + b'\x00' * 6)
        result = self.parse(MockPacket(elts=[he_ie]))
        self.assertIn("mac_cap_raw", result)
        self.assertNotIn("phy_cap_raw", result)

    def test_mcs_extraction(self):
        result = self.parse(MockPacket(elts=[build_he_cap_ie(mcs_bytes=b'\xfa\xfb\xfc\xfd')]))
        self.assertEqual(result.get("rx_mcs_map"), 0xFBFA)
        self.assertEqual(result.get("tx_mcs_map"), 0xFDFC)

    def test_hash_deterministic(self):
        mac = b'\x01\x02\x03\x04\x05\x06'
        r1 = self.parse(MockPacket(elts=[build_he_cap_ie(mac_bytes=mac)]))
        r2 = self.parse(MockPacket(elts=[build_he_cap_ie(mac_bytes=mac)]))
        self.assertEqual(r1.get("mac_cap_hash"), r2.get("mac_cap_hash"))


class TestClockSkew(unittest.TestCase):
    def setUp(self):
        from analysis import record_tsf, compute_clock_skew, compare_clock_skew
        self.record_tsf, self.compute_skew, self.compare_skew = record_tsf, compute_clock_skew, compare_clock_skew
        with state.lock:
            state.tsf_tracker.clear()
            state.clock_skew_cache.clear()

    def test_insufficient_samples(self):
        for i in range(10):
            self.record_tsf("aa:bb:cc:dd:ee:01", 1000.0 + i * 0.1, 1000000 + i * 100000)
        self.assertEqual(self.compute_skew("aa:bb:cc:dd:ee:01"), {})

    def test_perfect_clock(self):
        bssid = "aa:bb:cc:dd:ee:02"
        for i in range(100):
            self.record_tsf(bssid, 1000.0 + i * 0.1, 1_000_000_000 + int(i * 100000))
        result = self.compute_skew(bssid)
        self.assertAlmostEqual(result.get("skew_ppm", 1.0), 0.0, delta=1.0)
        self.assertGreater(result.get("r_squared", 0), 0.99)

    def test_drifted_clock(self):
        bssid = "aa:bb:cc:dd:ee:03"
        for i in range(100):
            self.record_tsf(bssid, 1000.0 + i * 0.1, 1_000_000_000 + int(i * 100000 * 1.00001))
        result = self.compute_skew(bssid)
        self.assertAlmostEqual(result.get("skew_ppm", 100), 10.0, delta=2.0)

    def test_compare_clocks(self):
        for bssid in ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]:
            for i in range(100):
                self.record_tsf(bssid, 1000.0 + i * 0.1, 1_000_000_000 + int(i * 100000 * 1.000005))
        sim = self.compare_skew("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02")
        self.assertGreater(sim, 0.5)


class TestSNContinuity(unittest.TestCase):
    def setUp(self):
        from analysis import check_sn_continuity, ie_fingerprint_hash
        self.check_sn, self.ie_hash = check_sn_continuity, ie_fingerprint_hash
        with state.lock:
            state.ie_fingerprint_to_macs.clear()
            state.sn_continuity_candidates.clear()

    def test_sequential_sn_links(self):
        self.assertIsNone(self.check_sn("aa:11:22:33:44:55", 100, 1000.0, 12345))
        self.assertEqual(self.check_sn("bb:11:22:33:44:55", 110, 1001.0, 12345), "aa:11:22:33:44:55")

    def test_large_sn_gap(self):
        self.check_sn("aa:00:00:00:00:01", 100, 1000.0, 23456)
        self.assertIsNone(self.check_sn("bb:00:00:00:00:02", 500, 1001.0, 23456))

    def test_sn_wraparound(self):
        self.check_sn("aa:00:00:00:00:03", 4090, 1000.0, 34567)
        self.assertEqual(self.check_sn("bb:00:00:00:00:04", 10, 1001.0, 34567), "aa:00:00:00:00:03")

    def test_time_gap(self):
        self.check_sn("aa:00:00:00:00:05", 100, 1000.0, 45678)
        self.assertIsNone(self.check_sn("bb:00:00:00:00:06", 105, 2000.0, 45678))

    def test_different_fp(self):
        self.check_sn("aa:00:00:00:00:07", 100, 1000.0, 111)
        self.assertIsNone(self.check_sn("bb:00:00:00:00:08", 101, 1001.0, 222))

    def test_ie_hash_deterministic(self):
        ie = MockDot11Elt(1, b'\x82\x84\x8b\x96')
        self.assertEqual(self.ie_hash(MockPacket(elts=[ie])), self.ie_hash(MockPacket(elts=[MockDot11Elt(1, b'\x82\x84\x8b\x96')])))


class TestMACRandomization(unittest.TestCase):
    def setUp(self):
        from analysis import is_mac_randomized
        self.is_rand = is_mac_randomized

    def test_randomized_macs(self):
        self.assertTrue(self.is_rand("da:a1:19:00:00:00"))
        self.assertTrue(self.is_rand("02:00:00:00:00:00"))

    def test_vendor_macs(self):
        self.assertFalse(self.is_rand("00:11:22:33:44:55"))


class TestWPSUUID(unittest.TestCase):
    def setUp(self):
        from analysis import extract_wps_uuid
        self.extract = extract_wps_uuid

    def test_valid_uuid(self):
        expected = b'\xde\xad\xbe\xef' * 4
        result = self.extract(MockPacket(elts=[build_wps_ie(uuid_bytes=expected)]))
        self.assertEqual(result, expected)

    def test_no_wps_ie(self):
        self.assertIsNone(self.extract(MockPacket(elts=[MockDot11Elt(0, b"SSID")])))

    def test_malformed_wps(self):
        result = self.extract(MockPacket(elts=[MockDot11Elt(221, b'\x00\x50\xf2\x04\x10\x47\x00\x20')]))
        self.assertIsNone(result)


class TestTriggerFrame(unittest.TestCase):
    def setUp(self):
        from analysis import parse_trigger_frame
        self.parse = parse_trigger_frame

    def test_basic_trigger(self):
        raw = b'\x00' * 16 + bytes([0x00]) + b'\x00' * 7 + b'\xff\x0f\x00\x00\x00'
        result = self.parse(MockPacket(raw_bytes=raw))
        self.assertEqual(result.get("trigger_type"), 0)
        self.assertEqual(result.get("trigger_name"), "Basic")

    def test_user_count(self):
        raw = b'\x00' * 16 + bytes([0x04]) + b'\x00' * 7 + b'\x01\x00\x00\x00\x00\x02\x00\x00\x00\x00\xff\x0f\x00\x00\x00'
        result = self.parse(MockPacket(raw_bytes=raw))
        self.assertEqual(result.get("trigger_name"), "BSRP")
        self.assertEqual(result.get("user_count"), 2)

    def test_short_packet(self):
        self.assertEqual(self.parse(MockPacket(raw_bytes=b'\x00' * 10)), {})


class TestCovertChannel(unittest.TestCase):
    def setUp(self):
        from analysis import check_beacon_timing_anomaly, check_sn_gap_pattern, check_duration_nav_anomaly
        self.check_timing, self.check_sn_gap, self.check_nav = check_beacon_timing_anomaly, check_sn_gap_pattern, check_duration_nav_anomaly
        with state.lock:
            state.device_history.clear()
            state.mac_seq_tracker.clear()

    def test_beacon_timing(self):
        bssid = "normal:ap:00:00:00:01"
        dev = DeviceState(first_seen=1000.0, last_seen=1005.0)
        for i in range(50):
            dev.times.append(1000.0 + i * 0.1024)
        with state.lock:
            state.device_history[bssid] = dev
        self.assertIsNone(self.check_timing(bssid))

    def test_nav_anomaly(self):
        pkt = MockPacket()
        pkt.ID = 40000
        result = self.check_nav(pkt)
        self.assertIsNotNone(result)
        self.assertIn("Reserved", result)

    def test_sn_gaps(self):
        bssid = "sngap:00:00:00:00:01"
        tracker = {"last_seq": 100, "last_rssi": -50, "last_time": 1000.0, "anomalies": 10, "rssi_jumps": 0,
                   "sn_anomaly_times": deque(maxlen=200), "rssi_jump_times": deque(maxlen=200)}
        for i in range(10):
            tracker["sn_anomaly_times"].append(1000.0 + i * 1.0)
        with state.lock:
            state.mac_seq_tracker[bssid] = tracker
        result = self.check_sn_gap(bssid)
        self.assertIsNotNone(result)
        self.assertIn("Structured", result)


class TestBeaconHash(unittest.TestCase):
    def setUp(self):
        from analysis import beacon_element_hash
        self.hash_fn = beacon_element_hash

    def test_hash_deterministic(self):
        pkt1 = MockPacket(elts=[MockDot11Elt(0, b"SSID")])
        pkt2 = MockPacket(elts=[MockDot11Elt(0, b"SSID")])
        self.assertEqual(self.hash_fn(pkt1), self.hash_fn(pkt2))

    def test_different_ies(self):
        pkt1 = MockPacket(elts=[MockDot11Elt(0, b"A")])
        pkt2 = MockPacket(elts=[MockDot11Elt(0, b"B")])
        self.assertNotEqual(self.hash_fn(pkt1), self.hash_fn(pkt2))

    def test_empty_packet(self):
        self.assertEqual(self.hash_fn(MockPacket(elts=[])), "")

    def test_hash_length(self):
        h = self.hash_fn(MockPacket(elts=[MockDot11Elt(0, b"Test")]))
        self.assertEqual(len(h), 64)


class TestRSN(unittest.TestCase):
    def setUp(self):
        from analysis import parse_rsn_details
        self.parse = parse_rsn_details

    def test_wpa2_psk(self):
        result = self.parse(MockPacket(elts=[build_rsn_ie()]))
        self.assertEqual(result.get("version"), 1)
        self.assertEqual(result.get("group_cipher"), "CCMP-128")
        self.assertIn("CCMP-128", result.get("pairwise_ciphers", []))
        self.assertIn("PSK", result.get("akm_suites", []))

    def test_wpa3_sae(self):
        result = self.parse(MockPacket(elts=[build_rsn_ie(akm=[b'\x00\x0f\xac\x08'])]))
        self.assertIn("SAE", result.get("akm_suites", []))

    def test_no_rsn_ie(self):
        self.assertEqual(self.parse(MockPacket(elts=[MockDot11Elt(0, b"OpenNet")])), {})

    def test_mfp(self):
        result = self.parse(MockPacket(elts=[build_rsn_ie(rsn_caps=0x00C0)]))
        self.assertTrue(result.get("rsn_capabilities", {}).get("mfp_capable"))


class TestMACFingerprint(unittest.TestCase):
    def test_matching_he_hashes(self):
        fp1 = MACFingerprint(supported_rates=(0x82, 0x84), he_mac_cap_hash="abc", he_phy_cap_hash="def")
        fp2 = MACFingerprint(supported_rates=(0x82, 0x84), he_mac_cap_hash="abc", he_phy_cap_hash="def")
        self.assertEqual(fp1.similarity(fp2), 1.0)

    def test_different_he_hashes(self):
        fp1 = MACFingerprint(supported_rates=(0x82, 0x84), he_mac_cap_hash="a", he_phy_cap_hash="b")
        fp2 = MACFingerprint(supported_rates=(0x82, 0x84), he_mac_cap_hash="c", he_phy_cap_hash="d")
        self.assertLess(fp1.similarity(fp2), 1.0)

    def test_device_state_he_fingerprint(self):
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.he_fingerprint = {"mac_cap_hash": "test", "su_beamformer": True}
        self.assertEqual(dev.he_fingerprint["su_beamformer"], True)


class TestState(unittest.TestCase):
    def test_tsf_tracker(self):
        state.tsf_tracker["new_bssid"].append((1.0, 1000))
        self.assertEqual(len(state.tsf_tracker["new_bssid"]), 1)

    def test_beacon_hash_baseline(self):
        state.beacon_hash_baseline["test:bssid"] = "abc123"
        self.assertEqual(state.beacon_hash_baseline["test:bssid"], "abc123")

    def test_trigger_frame_stats(self):
        state.trigger_frame_stats["ap:test"].append({"trigger_type": 0})
        self.assertEqual(len(state.trigger_frame_stats["ap:test"]), 1)


class TestConfig(unittest.TestCase):
    def test_clock_skew_config(self):
        self.assertEqual(CONFIG["clock_skew_min_samples"], 50)
        self.assertEqual(CONFIG["clock_skew_similarity_ppm"], 0.5)

    def test_psc_channels(self):
        psc = CONFIG["psc_channels_6g"]
        self.assertEqual(len(psc), 15)
        self.assertIn(5, psc)
        self.assertIn(229, psc)

    def test_scan_dwell(self):
        self.assertEqual(CONFIG["scan_phase1_dwell"], 200)
        self.assertEqual(CONFIG["scan_phase2_dwell"], 100)
        self.assertEqual(CONFIG["scan_phase3_dwell"], 400)

    def test_covert_defaults(self):
        self.assertEqual(DEFAULTS["covert_beacon_jitter_threshold"], 500.0)
        self.assertIn("covert_sn_gap_min_pattern", CONFIG)


class TestRelayScore(unittest.TestCase):
    def test_method_exists(self):
        from engines.correlation import CorrelationEngine
        self.assertTrue(hasattr(CorrelationEngine(), '_compute_relay_score'))

    def test_score_computation(self):
        from engines.correlation import CorrelationEngine
        engine = CorrelationEngine()
        now = time.time()
        for i in range(20):
            engine.add_event(TransmitEvent(timestamp=now - 60 + i, bssid="dev_a", frame_size=100, channel=6, signal_dbm=-50))
            engine.add_event(TransmitEvent(timestamp=now - 60 + i + 0.01, bssid="dev_b", frame_size=100, channel=36, signal_dbm=-60))
        score = engine._compute_relay_score("dev_a", "dev_b", 0.8)
        self.assertGreater(score, 0.0)
        self.assertLessEqual(score, 1.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
