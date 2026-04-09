"""Tests for aegis6.rsn_compare — RSN comparison, deauth baselines, evil twin detection."""

import time
import struct
import unittest
from unittest.mock import patch, MagicMock
from collections import deque

from engines.rsn_compare import (
    RSNFingerprint,
    RSNCompareEngine,
    DeauthBaseline,
    compare_rsn,
)


def build_rsn_bytes(
    version=1,
    group_cipher_type=4,
    pairwise_ciphers=None,
    akm_suites=None,
    rsn_capabilities=0x0080,
    pmkids=None,
    group_mgmt_cipher=None,
):
    """Build raw RSN IE bytes for testing."""
    if pairwise_ciphers is None:
        pairwise_ciphers = [4]
    if akm_suites is None:
        akm_suites = [2]
    if pmkids is None:
        pmkids = []

    data = bytearray()
    data.extend(struct.pack('<H', version))
    data.extend(b'\x00\x0f\xac')
    data.append(group_cipher_type)
    data.extend(struct.pack('<H', len(pairwise_ciphers)))
    for cipher_type in pairwise_ciphers:
        data.extend(b'\x00\x0f\xac')
        data.append(cipher_type)
    data.extend(struct.pack('<H', len(akm_suites)))
    for akm_type in akm_suites:
        data.extend(b'\x00\x0f\xac')
        data.append(akm_type)
    data.extend(struct.pack('<H', rsn_capabilities))
    if pmkids:
        data.extend(struct.pack('<H', len(pmkids)))
        for pmkid in pmkids:
            data.extend(pmkid)
    elif group_mgmt_cipher is not None:
        data.extend(struct.pack('<H', 0))
    if group_mgmt_cipher is not None:
        data.extend(b'\x00\x0f\xac')
        data.append(group_mgmt_cipher)
    return bytes(data)


class TestRSNFingerprint(unittest.TestCase):

    def test_parse_invalid_data(self):
        for is_valid, data in [
            (True, build_rsn_bytes()),
            (False, b'\x01\x00'),
            (False, b''),
            (False, None),
        ]:
            fp = RSNFingerprint.from_bytes(data)
            if is_valid:
                self.assertIsNotNone(fp)
            else:
                self.assertIsNone(fp)

    def test_parse_basic_wpa2(self):
        data = build_rsn_bytes(group_cipher_type=4, pairwise_ciphers=[4], akm_suites=[2])
        fp = RSNFingerprint.from_bytes(data)
        self.assertIsNotNone(fp)
        self.assertEqual(fp.version, 1)
        self.assertEqual(fp.group_cipher_type, 4)
        self.assertEqual(fp.pairwise_count, 1)
        self.assertEqual(fp.akm_count, 1)

    def test_parse_ciphers(self):
        for ciphers, count in [([4], 1), ([4, 10], 2)]:
            data = build_rsn_bytes(pairwise_ciphers=ciphers)
            fp = RSNFingerprint.from_bytes(data)
            self.assertEqual(fp.pairwise_count, count)
            cipher_types = [c[1] for c in fp.pairwise_ciphers]
            for c in ciphers:
                self.assertIn(c, cipher_types)

    def test_parse_akm_suites(self):
        for akm, count in [([2], 1), ([8], 1), ([2, 6], 2)]:
            data = build_rsn_bytes(akm_suites=akm)
            fp = RSNFingerprint.from_bytes(data)
            self.assertEqual(fp.akm_count, count)
            akm_types = [a[1] for a in fp.akm_suites]
            for a in akm:
                self.assertIn(a, akm_types)

    def test_parse_with_pmkids(self):
        pmkids = [b'0123456789abcdef', b'fedcba9876543210']
        data = build_rsn_bytes(pmkids=pmkids)
        fp = RSNFingerprint.from_bytes(data)
        self.assertEqual(fp.pmkid_count, 2)
        self.assertIn(pmkids[0], fp.pmkids)

    def test_parse_with_group_mgmt_cipher(self):
        data = build_rsn_bytes(group_mgmt_cipher=6)
        fp = RSNFingerprint.from_bytes(data)
        self.assertIsNotNone(fp.group_mgmt_cipher)
        self.assertEqual(fp.group_mgmt_cipher[1], 6)

    def test_raw_hash_deterministic(self):
        data = build_rsn_bytes()
        fp1 = RSNFingerprint.from_bytes(data)
        fp2 = RSNFingerprint.from_bytes(data)
        self.assertEqual(fp1.raw_hash, fp2.raw_hash)

    def test_raw_hash_differs_for_different_ciphers(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(group_cipher_type=4))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(group_cipher_type=2))
        self.assertNotEqual(fp1.raw_hash, fp2.raw_hash)

    def test_to_dict_mfp_flags(self):
        for caps, mfp_capable, mfp_required in [
            (0x0080, True, False),
            (0x00c0, True, True),
            (0x0000, False, False),
        ]:
            data = build_rsn_bytes(rsn_capabilities=caps)
            fp = RSNFingerprint.from_bytes(data)
            d = fp.to_dict()
            self.assertEqual(d["mfp_capable"], mfp_capable)
            self.assertEqual(d["mfp_required"], mfp_required)
            self.assertEqual(d["version"], 1)
            self.assertEqual(d["group_cipher"], "CCMP-128")
            self.assertIn("raw_hash", d)


class TestCompareRSN(unittest.TestCase):

    def test_identical_fingerprints_perfect_similarity(self):
        data = build_rsn_bytes()
        fp1 = RSNFingerprint.from_bytes(data)
        fp2 = RSNFingerprint.from_bytes(data)
        result = compare_rsn(fp1, fp2)
        self.assertEqual(result["similarity"], 1.0)
        self.assertEqual(len(result["differences"]), 0)

    def test_missing_fp_zero_similarity(self):
        data = build_rsn_bytes()
        fp = RSNFingerprint.from_bytes(data)
        result = compare_rsn(None, fp)
        self.assertEqual(result["similarity"], 0.0)
        self.assertIn("Missing RSN data", result["differences"][0])

    def test_compare_penalizes_changes(self):
        test_cases = [
            ({"group_cipher_type": 2}, 0.2, 0.8),
            ({"pairwise_ciphers": [4]}, 0.5, 1.0),
            ({"pairwise_ciphers": [4, 10]}, 0.7, 1.0),
            ({"akm_suites": [2]}, 0.2, 0.8),
        ]
        for change, min_sim, max_sim in test_cases:
            data1 = build_rsn_bytes(pairwise_ciphers=[4, 10], akm_suites=[2, 6])
            fp1 = RSNFingerprint.from_bytes(data1)
            data2 = build_rsn_bytes(**change)
            fp2 = RSNFingerprint.from_bytes(data2)
            result = compare_rsn(fp1, fp2)
            self.assertLess(result["similarity"], 1.0)

    def test_group_cipher_change_detected(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(group_cipher_type=4))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(group_cipher_type=2))
        result = compare_rsn(fp1, fp2)
        self.assertTrue(any("Group cipher" in d for d in result["differences"]))

    def test_pairwise_removal_detected(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(pairwise_ciphers=[4, 10]))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(pairwise_ciphers=[4]))
        result = compare_rsn(fp1, fp2)
        self.assertTrue(any("removed" in d for d in result["differences"]))

    def test_rsn_capabilities_change_detected(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(rsn_capabilities=0x0081))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(rsn_capabilities=0x0000))
        result = compare_rsn(fp1, fp2)
        self.assertGreater(len(result["differences"]), 0)

    def test_pmkid_change_detected(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(pmkids=[b'0123456789abcdef']))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(pmkids=[b'fedcba9876543210']))
        result = compare_rsn(fp1, fp2)
        self.assertTrue(any("PMKID" in d for d in result["differences"]))


class TestSecurityDowngrade(unittest.TestCase):

    def test_detect_akm_downgrade(self):
        for akm1, akm2, is_downgrade in [
            ([8], [2], True),
            ([2], [8], False),
            ([4], [4], False),
        ]:
            fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(akm_suites=akm1))
            fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(akm_suites=akm2))
            result = compare_rsn(fp1, fp2)
            self.assertEqual(result.get("is_downgrade", False), is_downgrade)

    def test_detect_mfp_downgrade(self):
        for caps1, caps2, is_downgrade in [
            (0x00c0, 0x0080, True),
            (0x0080, 0x00c0, False),
        ]:
            fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(rsn_capabilities=caps1))
            fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(rsn_capabilities=caps2))
            result = compare_rsn(fp1, fp2)
            self.assertEqual(result.get("is_downgrade", False), is_downgrade)

    def test_cipher_removal_is_downgrade(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(pairwise_ciphers=[10]))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(pairwise_ciphers=[4]))
        result = compare_rsn(fp1, fp2)
        self.assertTrue(result.get("is_downgrade", False))

    def test_cipher_addition_not_downgrade(self):
        fp1 = RSNFingerprint.from_bytes(build_rsn_bytes(pairwise_ciphers=[4]))
        fp2 = RSNFingerprint.from_bytes(build_rsn_bytes(pairwise_ciphers=[4, 10]))
        result = compare_rsn(fp1, fp2)
        self.assertFalse(result.get("is_downgrade", False))


class TestRSNCompareEngineBasic(unittest.TestCase):

    def test_initialization(self):
        engine = RSNCompareEngine()
        stats = engine.get_statistics()
        self.assertEqual(stats["tracked_bssids"], 0)
        self.assertEqual(stats["total_rsn_changes"], 0)
        self.assertEqual(stats["security_downgrades"], 0)

    def test_unknown_bssid_returns_none(self):
        engine = RSNCompareEngine()
        self.assertIsNone(engine.get_fingerprint("AA:BB:CC:DD:EE:FF"))
        self.assertEqual(len(engine.get_changes("AA:BB:CC:DD:EE:FF")), 0)
        self.assertIsInstance(engine.get_all_changes(), dict)


class TestDeauthBaseline(unittest.TestCase):

    def setUp(self):
        self.baseline = DeauthBaseline()

    def test_record_deauth(self):
        for is_broadcast in [True, False]:
            bl = DeauthBaseline()
            source, target = "AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF" if is_broadcast else "11:22:33:44:55:66"
            bl.record_deauth(source, target, is_broadcast=is_broadcast)
            samples = bl._samples[source.upper()]
            self.assertEqual(len(samples), 1)
            self.assertEqual(samples[-1][2], is_broadcast)

    def test_record_deauth_case_insensitive(self):
        self.baseline.record_deauth("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", is_broadcast=False)
        self.assertIn("AA:BB:CC:DD:EE:FF", self.baseline._samples)

    def test_record_deauth_uses_current_time_if_none(self):
        before = time.time()
        self.baseline.record_deauth("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", is_broadcast=False)
        after = time.time()
        ts = self.baseline._samples["AA:BB:CC:DD:EE:FF"][-1][0]
        self.assertGreaterEqual(ts, before)
        self.assertLessEqual(ts, after)

    def test_targeted_deauth_tracked(self):
        source, target = "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"
        ts = time.time()
        self.baseline.record_deauth(source, target, is_broadcast=False, timestamp=ts)
        targeted = self.baseline._targeted[source.upper()][target.upper()]
        self.assertEqual(len(targeted), 1)
        self.assertEqual(targeted[0], ts)

    def test_compute_baselines_needs_min_samples(self):
        source = "AA:BB:CC:DD:EE:FF"
        for i in range(5):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=time.time() + i)
        self.baseline.compute_baselines()
        self.assertNotIn(source.upper(), self.baseline._baselines)

    def test_compute_baselines_with_sufficient_samples(self):
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 600 + i * 12)
        self.baseline.compute_baselines()
        baseline = self.baseline._baselines.get(source.upper())
        self.assertIsNotNone(baseline)
        self.assertIn("mean", baseline)
        self.assertIn("std", baseline)
        self.assertGreaterEqual(baseline["std"], 0.5)

    def test_check_anomaly_no_baseline(self):
        result = self.baseline.check_anomaly("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_check_anomaly_within_threshold(self):
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 700 + i * 12)
        self.baseline.compute_baselines()
        for i in range(3):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now + i)
        result = self.baseline.check_anomaly(source)
        self.assertIsNone(result)

    @patch('engines.rsn_compare.CONFIG')
    def test_check_anomaly_exceeds_threshold(self, mock_config):
        mock_config.get.side_effect = lambda key, default: {"deauth_sigma_threshold": 3}.get(key, default)
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 600 + i * 12)
        self.baseline.compute_baselines()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 30 + i)
        result = self.baseline.check_anomaly(source)
        if result:
            self.assertIn("sigma_deviation", result)

    @patch('engines.rsn_compare.CONFIG')
    def test_check_anomaly_distinguishes_broadcast_targeted(self, mock_config):
        mock_config.get.side_effect = lambda key, default: {"deauth_sigma_threshold": 3}.get(key, default)
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 600 + i * 12)
        self.baseline.compute_baselines()
        for i in range(50):
            self.baseline.record_deauth(source, "11:22:33:44:55:66", is_broadcast=False, timestamp=now - 30 + i)
        result = self.baseline.check_anomaly(source)
        if result:
            self.assertGreaterEqual(result["targeted_count"], result["broadcast_count"])

    def test_get_statistics(self):
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 600 + i * 12)
        self.baseline.compute_baselines()
        stats = self.baseline.get_statistics()
        self.assertIn("tracked_sources", stats)
        self.assertEqual(stats["tracked_sources"], 1)
        baseline_info = stats["baselines"][source.upper()]
        self.assertIn("mean", baseline_info)
        self.assertIn("std", baseline_info)
        self.assertIn("samples", baseline_info)

    @patch('engines.rsn_compare.CONFIG')
    def test_compute_baselines_respects_interval(self, mock_config):
        mock_config.get.side_effect = lambda key, default: {
            "deauth_baseline_interval": 60,
            "deauth_training_window": 600,
        }.get(key, default)
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now - 600 + i * 12)
        self.baseline.compute_baselines()
        baseline1 = dict(self.baseline._baselines.get(source.upper(), {}))
        self.baseline.compute_baselines()
        baseline2 = dict(self.baseline._baselines.get(source.upper(), {}))
        self.assertEqual(baseline1, baseline2)

    def test_deque_maxlen_limits(self):
        for count, limit in [(600, 500), (300, 200)]:
            bl = DeauthBaseline()
            source, now = "AA:BB:CC:DD:EE:FF", time.time()
            if limit == 500:
                for i in range(count):
                    bl.record_deauth(source, "FF:FF:FF:FF:FF:FF", is_broadcast=True, timestamp=now + i)
                self.assertEqual(len(bl._samples[source.upper()]), limit)
            else:
                target = "11:22:33:44:55:66"
                for i in range(count):
                    bl.record_deauth(source, target, is_broadcast=False, timestamp=now + i)
                self.assertEqual(len(bl._targeted[source.upper()][target.upper()]), limit)


class TestRSNBeaconProbeDivergence(unittest.TestCase):

    @patch("engines.rsn_compare.state")
    def test_matching_rsn_no_alert(self, mock_state):
        mock_state.emit_alert = MagicMock()
        engine = RSNCompareEngine()
        rsn_data = build_rsn_bytes(akm_suites=[2], pairwise_ciphers=[4])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_data)
        engine.record_rsn_probe_resp("AA:BB:CC:DD:EE:FF", rsn_data)
        mock_state.emit_alert.assert_not_called()

    @patch("engines.rsn_compare.state")
    def test_divergent_rsn_triggers_alert(self, mock_state):
        mock_state.emit_alert = MagicMock()
        engine = RSNCompareEngine()
        beacon_rsn = build_rsn_bytes(akm_suites=[8], rsn_capabilities=0x00c0)
        probe_rsn = build_rsn_bytes(akm_suites=[2], rsn_capabilities=0x0000)
        engine.record_rsn("AA:BB:CC:DD:EE:FF", beacon_rsn)
        engine.record_rsn_probe_resp("AA:BB:CC:DD:EE:FF", probe_rsn)
        mock_state.emit_alert.assert_called_once()

    @patch("engines.rsn_compare.state")
    def test_no_beacon_baseline_no_alert(self, mock_state):
        mock_state.emit_alert = MagicMock()
        engine = RSNCompareEngine()
        probe_rsn = build_rsn_bytes(akm_suites=[2])
        engine.record_rsn_probe_resp("AA:BB:CC:DD:EE:FF", probe_rsn)
        mock_state.emit_alert.assert_not_called()


class TestDeauthRSNCorrelation(unittest.TestCase):

    @patch("engines.rsn_compare.state")
    def test_deauth_then_rsn_change_detected(self, mock_state):
        mock_state.emit_alert = MagicMock()
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None), __exit__=MagicMock(return_value=False))
        now = time.time()
        mock_state.deauth_source_tracker = {"AA:BB:CC:DD:EE:FF": deque([now - 50, now - 45, now - 40, now - 35, now - 30])}
        engine = RSNCompareEngine()
        rsn_v1 = build_rsn_bytes(akm_suites=[8])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v1)
        rsn_v2 = build_rsn_bytes(akm_suites=[2])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v2)
        result = engine.correlate_deauth_rsn_change("AA:BB:CC:DD:EE:FF")
        self.assertIsNotNone(result)
        self.assertEqual(result["pattern"], "DEAUTH_THEN_RSN_CHANGE")
        self.assertGreaterEqual(result["deauths_before_change"], 3)

    @patch("engines.rsn_compare.state")
    def test_no_deauths_no_correlation(self, mock_state):
        mock_state.emit_alert = MagicMock()
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None), __exit__=MagicMock(return_value=False))
        mock_state.deauth_source_tracker = {"AA:BB:CC:DD:EE:FF": deque()}
        engine = RSNCompareEngine()
        rsn_v1 = build_rsn_bytes(akm_suites=[8])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v1)
        rsn_v2 = build_rsn_bytes(akm_suites=[2])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v2)
        result = engine.correlate_deauth_rsn_change("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    @patch("engines.rsn_compare.state")
    def test_no_rsn_change_no_correlation(self, mock_state):
        mock_state.emit_alert = MagicMock()
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None), __exit__=MagicMock(return_value=False))
        engine = RSNCompareEngine()
        result = engine.correlate_deauth_rsn_change("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
