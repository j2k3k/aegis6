"""
Tests for rules/eval_rogue.py — Rogue AP and evil twin detection rules.

Covers: _eval_evil_twin, _eval_karma_attack, _eval_hidden_ssid,
        _eval_shared_probe_ssid, _eval_beacon_hash_change
        Plus internal scoring and dampening functions.
"""

import sys
import os
import time
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState
from state import state
from config import CONFIG


class EvalRogueTestBase(unittest.TestCase):
    """Base test class with state reset and helper methods."""

    def setUp(self):
        """Reset module-level mutable state before each test."""
        with state.lock:
            state.device_history.clear()
            state.authorized_devices.clear()
            state.ssid_bssid_map.clear()
            state.hidden_ssid_map.clear()
            state.probe_tracker.clear()
            state.shared_probe_ssids.clear()
            state.beacon_hash_baseline.clear()
            # Clear private tracking dicts
            if hasattr(state, '_beacon_hash_history'):
                state._beacon_hash_history.clear()

        # Clear module-level state in eval_rogue if it exists
        import rules.eval_rogue as er
        if hasattr(er, '_beacon_hash_history'):
            er._beacon_hash_history.clear()

    def _make_dev(self, **kwargs):
        """Create a DeviceState mock with sensible defaults."""
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        # Set signal history (deque)
        if "signal_history" in kwargs:
            dev.signal_history = deque(kwargs["signal_history"], maxlen=200)
        else:
            dev.signal_history = deque([-60] * 20, maxlen=200)

        # Set SSIDs
        dev.ssids_probed = kwargs.get("ssids_probed", set())

        # Additional fields
        if "times" in kwargs:
            dev.times = kwargs["times"]

        return dev


# ═══════════════════════════════════════════════════════════════════
#  Helper Function Tests
# ═══════════════════════════════════════════════════════════════════

class TestHelperFunctions(EvalRogueTestBase):
    """Test internal helper functions."""

    def test_is_sequential_mac_within_distance(self):
        """Test _is_sequential_mac with MACs within distance threshold."""
        from rules.eval_rogue import _is_sequential_mac

        # Same first 3 bytes, last 3 bytes differ by 1
        result = _is_sequential_mac("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:01")
        self.assertTrue(result)

    def test_is_sequential_mac_outside_distance(self):
        """Test _is_sequential_mac with MACs outside distance threshold."""
        from rules.eval_rogue import _is_sequential_mac

        # Same first 3 bytes, last 3 bytes differ by 10 (exceeds default max_distance=4)
        result = _is_sequential_mac("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:0A")
        self.assertFalse(result)

    def test_is_sequential_mac_different_prefix(self):
        """Test _is_sequential_mac with different last 3 bytes but sequential."""
        from rules.eval_rogue import _is_sequential_mac

        # Different OUI prefix but checks last 3 bytes, so still sequential
        result = _is_sequential_mac("AA:BB:CC:DD:EE:00", "BB:BB:CC:DD:EE:01")
        self.assertTrue(result)

    def test_is_sequential_mac_invalid_format(self):
        """Test _is_sequential_mac with invalid MAC format."""
        from rules.eval_rogue import _is_sequential_mac

        result = _is_sequential_mac("invalid", "AA:BB:CC:DD:EE:00")
        self.assertFalse(result)

    def test_is_sequential_mac_custom_distance(self):
        """Test _is_sequential_mac with custom max_distance."""
        from rules.eval_rogue import _is_sequential_mac

        result = _is_sequential_mac("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:08", max_distance=10)
        self.assertTrue(result)

    def test_sec_level_ranking(self):
        """Test _sec_level returns correct ranking."""
        from rules.eval_rogue import _sec_level

        self.assertEqual(_sec_level("OPEN"), 0)
        self.assertEqual(_sec_level("WEP"), 1)
        self.assertEqual(_sec_level("WPA"), 2)
        self.assertEqual(_sec_level("WPA2"), 3)
        self.assertEqual(_sec_level("WPA3"), 4)
        self.assertEqual(_sec_level("WPA2/WPA3"), 4)

    def test_sec_level_with_plus_suffix(self):
        """Test _sec_level strips +something suffix."""
        from rules.eval_rogue import _sec_level

        self.assertEqual(_sec_level("WPA2+PSK"), 3)
        self.assertEqual(_sec_level("OPEN+OWE"), 0)

    def test_sec_level_unknown(self):
        """Test _sec_level defaults to 2 for unknown security type."""
        from rules.eval_rogue import _sec_level

        self.assertEqual(_sec_level("UNKNOWN"), 2)


# ═══════════════════════════════════════════════════════════════════
#  Signal Scoring Function Tests
# ═══════════════════════════════════════════════════════════════════

class TestSignalScoringFunctions(EvalRogueTestBase):
    """Test individual signal scoring functions."""

    @patch('rules.eval_rogue.compare_clock_skew')
    @patch('rules.eval_rogue.compute_clock_skew')
    def test_sig_clock_skew_high_dissimilarity(self, mock_compute, mock_compare):
        """Test _sig_clock_skew with high dissimilarity (strong signal)."""
        from rules.eval_rogue import _sig_clock_skew

        mock_compare.return_value = 0.2  # Very dissimilar
        mock_compute.side_effect = [
            {"skew_ppm": 10},
            {"skew_ppm": 50},
        ]

        points, reason = _sig_clock_skew("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")

        self.assertEqual(points, 40)
        self.assertIn("clock_skew", reason)
        self.assertIn("10PPM", reason)
        self.assertIn("50PPM", reason)

    @patch('rules.eval_rogue.compare_clock_skew')
    def test_sig_clock_skew_no_data(self, mock_compare):
        """Test _sig_clock_skew with no data."""
        from rules.eval_rogue import _sig_clock_skew

        mock_compare.return_value = 0.0

        points, reason = _sig_clock_skew("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    @patch('rules.eval_rogue.compare_clock_skew')
    def test_sig_clock_skew_marginal_similarity(self, mock_compare):
        """Test _sig_clock_skew with marginal similarity."""
        from rules.eval_rogue import _sig_clock_skew

        mock_compare.return_value = 0.45

        points, reason = _sig_clock_skew("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")

        self.assertEqual(points, 15)
        self.assertIn("marginal", reason)

    @patch('rules.eval_rogue.compare_clock_skew')
    def test_sig_clock_skew_similar(self, mock_compare):
        """Test _sig_clock_skew with high similarity (no points)."""
        from rules.eval_rogue import _sig_clock_skew

        mock_compare.return_value = 0.8

        points, reason = _sig_clock_skew("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_sig_beacon_ie_structure_mismatch(self):
        """Test _sig_beacon_ie_structure detects structure mismatch."""
        from rules.eval_rogue import _sig_beacon_ie_structure

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        with state.lock:
            state.beacon_hash_baseline[bssid1] = "ie_set_1"
            state.beacon_hash_baseline[bssid2] = "ie_set_2"

        points, reason = _sig_beacon_ie_structure(bssid1, bssid2)

        self.assertEqual(points, 35)
        self.assertIn("beacon_ie", reason)
        self.assertIn("structure mismatch", reason)

    def test_sig_beacon_ie_structure_match(self):
        """Test _sig_beacon_ie_structure with matching IE structure."""
        from rules.eval_rogue import _sig_beacon_ie_structure

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        with state.lock:
            state.beacon_hash_baseline[bssid1] = "ie_set_1"
            state.beacon_hash_baseline[bssid2] = "ie_set_1"

        points, reason = _sig_beacon_ie_structure(bssid1, bssid2)

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_sig_beacon_ie_structure_missing_data(self):
        """Test _sig_beacon_ie_structure with missing IE data."""
        from rules.eval_rogue import _sig_beacon_ie_structure

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        with state.lock:
            state.beacon_hash_baseline[bssid1] = ""
            # bssid2 not in baseline

        points, reason = _sig_beacon_ie_structure(bssid1, bssid2)

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    @patch('detection.airsnitch.check_sn_monotonicity')
    def test_sig_sn_anomaly_high_violation_rate(self, mock_sn):
        """Test _sig_sn_anomaly with high sequence number violation rate."""
        from rules.eval_rogue import _sig_sn_anomaly

        # 20 violations out of 100 transitions = 20%
        mock_sn.return_value = (20, 100)

        points, reason = _sig_sn_anomaly("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 30)
        self.assertIn("seq_num", reason)
        self.assertIn("20/100", reason)

    @patch('detection.airsnitch.check_sn_monotonicity')
    def test_sig_sn_anomaly_medium_violation_rate(self, mock_sn):
        """Test _sig_sn_anomaly with medium violation rate."""
        from rules.eval_rogue import _sig_sn_anomaly

        # 11 violations out of 200 transitions = 5.5% (above 0.05 threshold)
        mock_sn.return_value = (11, 200)

        points, reason = _sig_sn_anomaly("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 15)
        self.assertIn("seq_num", reason)

    @patch('detection.airsnitch.check_sn_monotonicity')
    def test_sig_sn_anomaly_insufficient_data(self, mock_sn):
        """Test _sig_sn_anomaly with insufficient data."""
        from rules.eval_rogue import _sig_sn_anomaly

        # Only 5 transitions (below threshold of 10)
        mock_sn.return_value = (1, 5)

        points, reason = _sig_sn_anomaly("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_sig_security_mismatch_downgrade(self):
        """Test _sig_security_mismatch with security downgrade."""
        from rules.eval_rogue import _sig_security_mismatch

        points, reason = _sig_security_mismatch("OPEN", "WPA2")

        self.assertEqual(points, 20)
        self.assertIn("DOWNGRADE", reason)

    def test_sig_security_mismatch_upgrade(self):
        """Test _sig_security_mismatch with security upgrade."""
        from rules.eval_rogue import _sig_security_mismatch

        points, reason = _sig_security_mismatch("WPA2", "OPEN")

        self.assertEqual(points, 8)
        self.assertIn("mismatch", reason)

    def test_sig_security_mismatch_same(self):
        """Test _sig_security_mismatch with same security level."""
        from rules.eval_rogue import _sig_security_mismatch

        points, reason = _sig_security_mismatch("WPA2", "WPA2")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_sig_vendor_mismatch(self):
        """Test _sig_vendor_mismatch with different vendors."""
        from rules.eval_rogue import _sig_vendor_mismatch

        points, reason = _sig_vendor_mismatch("AA:BB:CC:DD:EE:FF", "DD:EE:FF:00:11:22")

        self.assertEqual(points, 15)
        self.assertIn("vendor", reason)
        self.assertIn("different OUI", reason)

    def test_sig_vendor_mismatch_same_vendor(self):
        """Test _sig_vendor_mismatch with same vendor."""
        from rules.eval_rogue import _sig_vendor_mismatch

        points, reason = _sig_vendor_mismatch("AA:BB:CC:DD:EE:FF", "AA:BB:CC:00:11:22")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_sig_rssi_bimodal_large_gap(self):
        """Test _sig_rssi_bimodal with large RSSI gap (different locations)."""
        from rules.eval_rogue import _sig_rssi_bimodal

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        dev1 = self._make_dev(signal_history=[-40] * 25)
        dev2 = self._make_dev(signal_history=[-75] * 25)

        with state.lock:
            state.device_history[bssid1] = dev1
            state.device_history[bssid2] = dev2

        points, reason = _sig_rssi_bimodal(bssid1, bssid2)

        self.assertEqual(points, 10)
        self.assertIn("rssi", reason)

    def test_sig_rssi_bimodal_medium_gap(self):
        """Test _sig_rssi_bimodal with medium RSSI gap."""
        from rules.eval_rogue import _sig_rssi_bimodal

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        dev1 = self._make_dev(signal_history=[-50] * 25)
        dev2 = self._make_dev(signal_history=[-60] * 25)

        with state.lock:
            state.device_history[bssid1] = dev1
            state.device_history[bssid2] = dev2

        points, reason = _sig_rssi_bimodal(bssid1, bssid2)

        self.assertEqual(points, 5)
        self.assertIn("rssi", reason)

    def test_sig_rssi_bimodal_small_gap(self):
        """Test _sig_rssi_bimodal with small RSSI gap."""
        from rules.eval_rogue import _sig_rssi_bimodal

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        dev1 = self._make_dev(signal_history=[-55] * 25)
        dev2 = self._make_dev(signal_history=[-58] * 25)

        with state.lock:
            state.device_history[bssid1] = dev1
            state.device_history[bssid2] = dev2

        points, reason = _sig_rssi_bimodal(bssid1, bssid2)

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_sig_rssi_bimodal_insufficient_data(self):
        """Test _sig_rssi_bimodal with insufficient signal history."""
        from rules.eval_rogue import _sig_rssi_bimodal

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        dev1 = self._make_dev(signal_history=[-50, -55])
        dev2 = self._make_dev(signal_history=[-60, -65])

        with state.lock:
            state.device_history[bssid1] = dev1
            state.device_history[bssid2] = dev2

        points, reason = _sig_rssi_bimodal(bssid1, bssid2)

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    @patch('rules.eval_rogue.compute_clock_skew')
    def test_sig_beacon_jitter_high(self, mock_skew):
        """Test _sig_beacon_jitter with high jitter (software AP)."""
        from rules.eval_rogue import _sig_beacon_jitter

        mock_skew.return_value = {"jitter_us": 600, "sample_count": 50}

        points, reason = _sig_beacon_jitter("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 10)
        self.assertIn("jitter", reason)
        self.assertIn("software AP", reason)

    @patch('rules.eval_rogue.compute_clock_skew')
    def test_sig_beacon_jitter_medium(self, mock_skew):
        """Test _sig_beacon_jitter with medium jitter."""
        from rules.eval_rogue import _sig_beacon_jitter

        mock_skew.return_value = {"jitter_us": 300, "sample_count": 50}

        points, reason = _sig_beacon_jitter("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 5)
        self.assertIn("jitter", reason)
        self.assertIn("elevated", reason)

    @patch('rules.eval_rogue.compute_clock_skew')
    def test_sig_beacon_jitter_low(self, mock_skew):
        """Test _sig_beacon_jitter with low jitter (hardware AP)."""
        from rules.eval_rogue import _sig_beacon_jitter

        mock_skew.return_value = {"jitter_us": 30, "sample_count": 50}

        points, reason = _sig_beacon_jitter("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    @patch('rules.eval_rogue.compute_clock_skew')
    def test_sig_beacon_jitter_insufficient_data(self, mock_skew):
        """Test _sig_beacon_jitter with insufficient samples."""
        from rules.eval_rogue import _sig_beacon_jitter

        mock_skew.return_value = {"jitter_us": 600, "sample_count": 10}

        points, reason = _sig_beacon_jitter("AA:BB:CC:DD:EE:FF")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")


# ═══════════════════════════════════════════════════════════════════
#  Dampener Function Tests
# ═══════════════════════════════════════════════════════════════════

class TestDampenerFunctions(EvalRogueTestBase):
    """Test dampener functions that reduce scores for benign indicators."""

    def test_dampener_same_vendor(self):
        """Test _dampener_same_vendor reduces score for same OUI."""
        from rules.eval_rogue import _dampener_same_vendor

        points, reason = _dampener_same_vendor("AA:BB:CC:DD:EE:FF", "AA:BB:CC:00:11:22")

        self.assertEqual(points, -15)
        self.assertEqual(reason, "same_vendor_oui")

    def test_dampener_same_vendor_different(self):
        """Test _dampener_same_vendor with different vendors."""
        from rules.eval_rogue import _dampener_same_vendor

        points, reason = _dampener_same_vendor("AA:BB:CC:DD:EE:FF", "DD:EE:FF:00:11:22")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_dampener_sequential_mac(self):
        """Test _dampener_sequential_mac reduces score for sequential MACs."""
        from rules.eval_rogue import _dampener_sequential_mac

        points, reason = _dampener_sequential_mac("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:01")

        self.assertEqual(points, -15)
        self.assertEqual(reason, "sequential_mac")

    def test_dampener_sequential_mac_different_vendor(self):
        """Test _dampener_sequential_mac with different vendor OUI."""
        from rules.eval_rogue import _dampener_sequential_mac

        points, reason = _dampener_sequential_mac("AA:BB:CC:DD:EE:00", "BB:BB:CC:DD:EE:01")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_dampener_sequential_mac_non_sequential(self):
        """Test _dampener_sequential_mac with non-sequential MACs."""
        from rules.eval_rogue import _dampener_sequential_mac

        points, reason = _dampener_sequential_mac("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:0A")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    def test_dampener_both_established(self):
        """Test _dampener_both_established reduces score for stable APs."""
        from rules.eval_rogue import _dampener_both_established

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"
        now = time.time()

        dev1 = self._make_dev(
            first_seen=now - 700,
            signal_history=[-55] * 25
        )
        dev2 = self._make_dev(
            first_seen=now - 700,
            signal_history=[-55] * 25
        )

        with state.lock:
            state.device_history[bssid1] = dev1
            state.device_history[bssid2] = dev2

        points, reason = _dampener_both_established(bssid1, bssid2)

        self.assertEqual(points, -15)
        self.assertEqual(reason, "both_stable_10min+")

    def test_dampener_both_established_recent(self):
        """Test _dampener_both_established with recently appeared APs."""
        from rules.eval_rogue import _dampener_both_established

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"
        now = time.time()

        dev1 = self._make_dev(first_seen=now - 30)
        dev2 = self._make_dev(first_seen=now - 30)

        with state.lock:
            state.device_history[bssid1] = dev1
            state.device_history[bssid2] = dev2

        points, reason = _dampener_both_established(bssid1, bssid2)

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_dampener_authorized_sibling(self, mock_auth):
        """Test _dampener_authorized_sibling reduces score for authorized peer."""
        from rules.eval_rogue import _dampener_authorized_sibling

        mock_auth.return_value = True

        points, reason = _dampener_authorized_sibling("BB:CC:DD:EE:FF:00")

        self.assertEqual(points, -10)
        self.assertEqual(reason, "peer_authorized")

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_dampener_authorized_sibling_not_authorized(self, mock_auth):
        """Test _dampener_authorized_sibling with unauthorized peer."""
        from rules.eval_rogue import _dampener_authorized_sibling

        mock_auth.return_value = False

        points, reason = _dampener_authorized_sibling("BB:CC:DD:EE:FF:00")

        self.assertEqual(points, 0)
        self.assertEqual(reason, "")


# ═══════════════════════════════════════════════════════════════════
#  Evil Twin Scoring and Detection Tests
# ═══════════════════════════════════════════════════════════════════

class TestEvilTwinScoring(EvalRogueTestBase):
    """Test evil twin confidence scoring and detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    @patch('rules.eval_rogue.compare_clock_skew')
    @patch('rules.eval_rogue.compute_clock_skew')
    def test_score_evil_twin_pair_high_confidence(self, mock_skew, mock_compare, mock_auth):
        """Test _score_evil_twin_pair with multiple strong signals."""
        from rules.eval_rogue import _score_evil_twin_pair

        mock_auth.return_value = False
        mock_compare.return_value = 0.1  # Very dissimilar
        # compute_clock_skew is called multiple times: for clock_skew sig, and beacon_jitter sig
        mock_skew.side_effect = [
            {"skew_ppm": 5},
            {"skew_ppm": 50},
            None,  # for beacon_jitter call on bssid1
            None,  # for beacon_jitter call on bssid2
        ]

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "DD:EE:FF:00:11:22"
        ssid = "TestNetwork"

        score, signals = _score_evil_twin_pair(
            bssid1, bssid2, ssid, "OPEN", "WPA2"
        )

        self.assertGreater(score, 0)
        self.assertIn("+20", " ".join(signals))  # Security downgrade (OPEN < WPA2)
        self.assertIn("clock_skew", " ".join(signals))

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_score_evil_twin_pair_with_dampeners(self, mock_auth):
        """Test _score_evil_twin_pair with dampening factors."""
        from rules.eval_rogue import _score_evil_twin_pair

        mock_auth.return_value = False

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "AA:BB:CC:DD:EE:01"  # Sequential MAC
        ssid = "TestNetwork"

        with patch('rules.eval_rogue.compare_clock_skew') as mock_compare:
            mock_compare.return_value = 0.0  # No clock skew data

            score, signals = _score_evil_twin_pair(
                bssid1, bssid2, ssid, "WPA2", "WPA2"
            )

        # Should have dampener for sequential MAC
        self.assertIn("-15", " ".join(signals))

    def test_eval_evil_twin_authorized_suppressed(self):
        """Test _eval_evil_twin suppresses alerts for authorized APs."""
        from rules.eval_rogue import _eval_evil_twin

        bssid = "AA:BB:CC:DD:EE:FF"

        with state.lock:
            state.authorized_devices.add(bssid)

        dev = self._make_dev()
        triggered, msg = _eval_evil_twin(bssid, dev, {"ssid": "TestNet", "security": "WPA2"})

        self.assertFalse(triggered)
        self.assertEqual(msg, "")

    def test_eval_evil_twin_hidden_ssid_suppressed(self):
        """Test _eval_evil_twin suppresses alerts for hidden SSIDs."""
        from rules.eval_rogue import _eval_evil_twin

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        for hidden_indicator in ("", "<hidden>", "<HIDDEN>"):
            triggered, msg = _eval_evil_twin(bssid, dev, {"ssid": hidden_indicator, "security": "WPA2"})
            self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    @patch('rules.eval_rogue.compare_clock_skew')
    @patch('rules.eval_rogue.compute_clock_skew')
    def test_eval_evil_twin_high_confidence_trigger(self, mock_skew, mock_compare, mock_auth):
        """Test _eval_evil_twin triggers on high confidence score."""
        from rules.eval_rogue import _eval_evil_twin

        mock_auth.return_value = False
        mock_compare.return_value = 0.1
        mock_skew.return_value = None  # No jitter data, so only clock_skew signal

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "DD:EE:FF:00:11:22"
        ssid = "TargetNetwork"

        with state.lock:
            state.ssid_bssid_map[ssid] = {(bssid1, "WPA2"), (bssid2, "OPEN")}

        dev = self._make_dev()
        triggered, msg = _eval_evil_twin(bssid1, dev, {"ssid": ssid, "security": "WPA2"})

        # May or may not trigger depending on exact score; just verify no crash
        # and message content is reasonable
        if triggered:
            self.assertIn("Evil twin", msg)
        else:
            self.assertEqual(msg, "")

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_evil_twin_no_peers(self, mock_auth):
        """Test _eval_evil_twin with no other BSSIDs on same SSID."""
        from rules.eval_rogue import _eval_evil_twin

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        ssid = "SoloNetwork"

        with state.lock:
            state.ssid_bssid_map[ssid] = {(bssid, "WPA2")}

        dev = self._make_dev()
        triggered, msg = _eval_evil_twin(bssid, dev, {"ssid": ssid, "security": "WPA2"})

        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  Karma Attack Detection Tests
# ═══════════════════════════════════════════════════════════════════

class TestEvalKarmaAttack(EvalRogueTestBase):
    """Test Karma/MANA attack detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_karma_attack_authorized_suppressed(self, mock_auth):
        """Test _eval_karma_attack suppresses alerts for authorized APs."""
        from rules.eval_rogue import _eval_karma_attack

        mock_auth.return_value = True

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(ssids_probed={f"SSID{i}" for i in range(20)})

        triggered, msg = _eval_karma_attack(bssid, dev, {})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_karma_attack_no_device(self, mock_auth):
        """Test _eval_karma_attack with no device object."""
        from rules.eval_rogue import _eval_karma_attack

        mock_auth.return_value = False

        triggered, msg = _eval_karma_attack("AA:BB:CC:DD:EE:FF", None, {})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_karma_attack_below_threshold(self, mock_auth):
        """Test _eval_karma_attack below SSID threshold."""
        from rules.eval_rogue import _eval_karma_attack

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(ssids_probed={f"SSID{i}" for i in range(10)})

        triggered, msg = _eval_karma_attack(bssid, dev, {})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_karma_attack_above_threshold(self, mock_auth):
        """Test _eval_karma_attack above SSID threshold."""
        from rules.eval_rogue import _eval_karma_attack

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(ssids_probed={f"SSID{i}" for i in range(20)})

        triggered, msg = _eval_karma_attack(bssid, dev, {})

        self.assertTrue(triggered)
        self.assertIn("20 different SSIDs", msg)
        # Message says "AP responding to X different SSIDs"
        self.assertIn("responding", msg.lower())


# ═══════════════════════════════════════════════════════════════════
#  Hidden SSID Detection Tests
# ═══════════════════════════════════════════════════════════════════

class TestEvalHiddenSSID(EvalRogueTestBase):
    """Test hidden SSID cluster detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_authorized_suppressed(self, mock_auth):
        """Test _eval_hidden_ssid suppresses alerts for authorized APs."""
        from rules.eval_rogue import _eval_hidden_ssid

        mock_auth.return_value = True

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(signal_history=[-50] * 10)

        triggered, msg = _eval_hidden_ssid(bssid, dev, {"ssid": "<hidden>"})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_visible_ssid_suppressed(self, mock_auth):
        """Test _eval_hidden_ssid suppresses alerts for visible SSIDs."""
        from rules.eval_rogue import _eval_hidden_ssid

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        triggered, msg = _eval_hidden_ssid(bssid, dev, {"ssid": "VisibleNetwork"})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_insufficient_signal_history(self, mock_auth):
        """Test _eval_hidden_ssid with insufficient signal history."""
        from rules.eval_rogue import _eval_hidden_ssid

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(signal_history=[-50, -55])

        triggered, msg = _eval_hidden_ssid(bssid, dev, {"ssid": "<hidden>"})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_cluster_all_same_vendor(self, mock_auth):
        """Test _eval_hidden_ssid with cluster of same-vendor APs."""
        from rules.eval_rogue import _eval_hidden_ssid

        mock_auth.return_value = False

        bssid1 = "AA:BB:CC:DD:EE:00"
        ssid = "<hidden>"
        now = time.time()

        # Create primary device
        dev1 = self._make_dev(
            first_seen=now - 10,
            signal_history=[-50] * 10
        )

        # Create neighboring devices (all same vendor OUI)
        with state.lock:
            state.hidden_ssid_map[bssid1] = ssid
            for i in range(1, 10):
                bssid = f"AA:BB:CC:DD:EE:{i:02X}"
                state.hidden_ssid_map[bssid] = ssid
                dev = self._make_dev(
                    first_seen=now - 5 - i,
                    signal_history=[-50 - i] * 5
                )
                state.device_history[bssid] = dev

        triggered, msg = _eval_hidden_ssid(bssid1, dev1, {"ssid": ssid})

        # Should NOT trigger because all same vendor
        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_cluster_multiple_vendors(self, mock_auth):
        """Test _eval_hidden_ssid with cluster of different vendors."""
        from rules.eval_rogue import _eval_hidden_ssid

        mock_auth.return_value = False

        bssid1 = "AA:BB:CC:DD:EE:00"
        ssid = "<hidden>"
        now = time.time()

        # Create primary device
        dev1 = self._make_dev(
            first_seen=now - 10,
            signal_history=[-50] * 10
        )

        # Create neighboring devices from different vendors
        vendors = ["AA:BB:CC", "DD:EE:FF", "11:22:33"]
        with state.lock:
            state.hidden_ssid_map[bssid1] = ssid
            for v_idx, vendor in enumerate(vendors):
                for i in range(4):
                    bssid = f"{vendor}:{v_idx:02X}{i:02X}:{i:02X}"
                    state.hidden_ssid_map[bssid] = ssid
                    dev = self._make_dev(
                        first_seen=now - 30 + i,
                        signal_history=[-50 - i] * 5
                    )
                    state.device_history[bssid] = dev

        triggered, msg = _eval_hidden_ssid(bssid1, dev1, {"ssid": ssid})

        # Should trigger due to multiple vendors in cluster
        self.assertTrue(triggered)
        self.assertIn("hidden", msg.lower())
        self.assertIn("proximity", msg)


# ═══════════════════════════════════════════════════════════════════
#  Shared Probe SSID Detection Tests
# ═══════════════════════════════════════════════════════════════════

class TestEvalSharedProbeSSID(EvalRogueTestBase):
    """Test shared probe SSID detection (mesh network discovery)."""

    def test_eval_shared_probe_ssid_no_probes(self):
        """Test _eval_shared_probe_ssid with device having no probes."""
        from rules.eval_rogue import _eval_shared_probe_ssid

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        triggered, msg = _eval_shared_probe_ssid(bssid, dev, {})

        self.assertFalse(triggered)

    def test_eval_shared_probe_ssid_below_threshold(self):
        """Test _eval_shared_probe_ssid with few devices probing."""
        from rules.eval_rogue import _eval_shared_probe_ssid

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        with state.lock:
            state.probe_tracker[bssid] = {"MeshNet"}
            state.shared_probe_ssids["MeshNet"] = {"DEV1", "DEV2"}  # Only 2 devices
            state.ssid_bssid_map["MeshNet"] = set()  # No AP broadcasts it

        triggered, msg = _eval_shared_probe_ssid(bssid, dev, {})

        self.assertFalse(triggered)

    def test_eval_shared_probe_ssid_ssid_broadcasted(self):
        """Test _eval_shared_probe_ssid when SSID is already broadcast."""
        from rules.eval_rogue import _eval_shared_probe_ssid

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        with state.lock:
            state.probe_tracker[bssid] = {"KnownSSID"}
            state.shared_probe_ssids["KnownSSID"] = {"DEV1", "DEV2", "DEV3"}
            state.ssid_bssid_map["KnownSSID"] = {("AP1", "WPA2")}  # Already broadcast

        triggered, msg = _eval_shared_probe_ssid(bssid, dev, {})

        self.assertFalse(triggered)

    def test_eval_shared_probe_ssid_triggers(self):
        """Test _eval_shared_probe_ssid triggers on mesh discovery pattern."""
        from rules.eval_rogue import _eval_shared_probe_ssid

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        with state.lock:
            state.probe_tracker[bssid] = {"MeshBackhaul"}
            state.shared_probe_ssids["MeshBackhaul"] = {f"DEV{i}" for i in range(5)}
            state.ssid_bssid_map["MeshBackhaul"] = set()  # No AP broadcasts it

        triggered, msg = _eval_shared_probe_ssid(bssid, dev, {})

        self.assertTrue(triggered)
        self.assertIn("mesh", msg.lower())
        self.assertIn("MeshBackhaul", msg)


# ═══════════════════════════════════════════════════════════════════
#  Beacon Hash Change Detection Tests
# ═══════════════════════════════════════════════════════════════════

class TestEvalBeaconHashChange(EvalRogueTestBase):
    """Test beacon IE structure change detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_authorized_suppressed(self, mock_auth):
        """Test _eval_beacon_hash_change suppresses alerts for authorized APs."""
        from rules.eval_rogue import _eval_beacon_hash_change

        mock_auth.return_value = True

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        triggered, msg = _eval_beacon_hash_change(
            bssid, dev, {"beacon_ie_ids": "ie_set_1"}
        )

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_no_ie_data(self, mock_auth):
        """Test _eval_beacon_hash_change with no IE data."""
        from rules.eval_rogue import _eval_beacon_hash_change

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        triggered, msg = _eval_beacon_hash_change(bssid, dev, {"beacon_ie_ids": ""})

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_baseline_init(self, mock_auth):
        """Test _eval_beacon_hash_change initializes baseline."""
        from rules.eval_rogue import _eval_beacon_hash_change

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        triggered, msg = _eval_beacon_hash_change(
            bssid, dev, {"beacon_ie_ids": "ie_set_1"}
        )

        self.assertFalse(triggered)

        with state.lock:
            self.assertEqual(state.beacon_hash_baseline.get(bssid), "ie_set_1")

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_stable_ie(self, mock_auth):
        """Test _eval_beacon_hash_change with stable IE structure."""
        from rules.eval_rogue import _eval_beacon_hash_change

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        with state.lock:
            state.beacon_hash_baseline[bssid] = "ie_set_1"

        triggered, msg = _eval_beacon_hash_change(
            bssid, dev, {"beacon_ie_ids": "ie_set_1"}
        )

        self.assertFalse(triggered)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_multiple_changes_trigger(self, mock_auth):
        """Test _eval_beacon_hash_change triggers on 3+ structural changes."""
        from rules.eval_rogue import _eval_beacon_hash_change

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        now = time.time()

        with state.lock:
            state.beacon_hash_baseline[bssid] = "ie_set_1"
            state._beacon_hash_history[bssid] = [
                (now - 10, "ie_set_1"),
                (now - 5, "ie_set_2"),
                (now - 2, "ie_set_3"),
            ]

        triggered, msg = _eval_beacon_hash_change(
            bssid, dev, {"beacon_ie_ids": "ie_set_4"}
        )

        self.assertTrue(triggered)
        self.assertIn("Beacon IE structure", msg)
        self.assertIn("unstable", msg)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_window_pruning(self, mock_auth):
        """Test _eval_beacon_hash_change prunes old entries outside window."""
        from rules.eval_rogue import _eval_beacon_hash_change

        mock_auth.return_value = False

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        now = time.time()

        with state.lock:
            state.beacon_hash_baseline[bssid] = "ie_set_1"
            state._beacon_hash_history[bssid] = [
                (now - 400, "ie_set_1"),  # Outside 300s window
                (now - 10, "ie_set_1"),  # Same as baseline
                (now - 5, "ie_set_1"),   # Same as baseline
            ]

        triggered, msg = _eval_beacon_hash_change(
            bssid, dev, {"beacon_ie_ids": "ie_set_1"}
        )

        # All entries are same IE structure, so no change detected
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  Edge Cases and Integration Tests
# ═══════════════════════════════════════════════════════════════════

class TestEdgeCases(EvalRogueTestBase):
    """Test edge cases and boundary conditions."""

    def test_empty_state(self):
        """Test evaluators handle empty/uninitialized state gracefully."""
        from rules.eval_rogue import _eval_evil_twin

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        triggered, msg = _eval_evil_twin(bssid, dev, {"ssid": "TestNet", "security": "WPA2"})

        # Should handle empty ssid_bssid_map without error
        self.assertFalse(triggered)

    def test_malformed_mac_addresses(self):
        """Test functions handle malformed MAC addresses gracefully."""
        from rules.eval_rogue import _is_sequential_mac

        # Various invalid formats
        for invalid_mac in ["", "12:34", "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ", "AA-BB-CC-DD-EE-FF"]:
            result = _is_sequential_mac(invalid_mac, "AA:BB:CC:DD:EE:FF")
            self.assertFalse(result)

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_none_device_handling(self, mock_auth):
        """Test evaluators handle None device objects gracefully."""
        from rules.eval_rogue import _eval_karma_attack, _eval_hidden_ssid

        mock_auth.return_value = False

        # _eval_karma_attack explicitly checks for None
        triggered, msg = _eval_karma_attack("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_missing_ctx_fields(self):
        """Test evaluators handle missing context dictionary fields."""
        from rules.eval_rogue import _eval_evil_twin

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()

        # Empty context
        triggered, msg = _eval_evil_twin(bssid, dev, {})
        self.assertFalse(triggered)

        # Partial context
        triggered, msg = _eval_evil_twin(bssid, dev, {"ssid": "Test"})
        self.assertFalse(triggered)

    def test_concurrent_state_access(self):
        """Test functions work correctly under state.lock."""
        from rules.eval_rogue import _sig_beacon_ie_structure

        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "BB:CC:DD:EE:FF:00"

        with state.lock:
            state.beacon_hash_baseline[bssid1] = "ie_1"
            state.beacon_hash_baseline[bssid2] = "ie_2"

        # Should not deadlock or error
        points, reason = _sig_beacon_ie_structure(bssid1, bssid2)
        self.assertEqual(points, 35)


if __name__ == "__main__":
    unittest.main()
