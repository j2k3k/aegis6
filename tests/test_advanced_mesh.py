"""
Tests for advanced mesh detection features (1-7).

1. IE fingerprint clustering (MAC randomization evasion)
2. Multi-channel mesh detection
3. Frame size entropy / bimodal distribution
4. Adaptive thresholds / slow-burn accumulator
5. Suspicion sticky bit
6. Cross-detection alert correlation
7. Baseline learning / auto-whitelist
"""
import sys
import os
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from analysis import (
    check_ie_fingerprint_mesh,
    track_new_ap, check_multi_channel_mesh,
    track_frame_size, check_frame_size_bimodal,
    record_near_miss, check_slow_burn,
    flag_suspicion, get_suspicion_bonus,
    record_detection_hit, check_cross_detection,
    start_learning_mode, learn_device, finish_learning, is_learned_device,
)


class AdvancedMeshTestBase(unittest.TestCase):
    """Save/restore state for all advanced mesh tests."""

    def setUp(self):
        with state.lock:
            self._saved = {
                "mac_clusters": dict(state.mac_clusters),
                "hidden_ssid_map": dict(state.hidden_ssid_map),
                "broadcast_relay_tracker": dict(state.broadcast_relay_tracker),
                "dual_role_tracker": dict(state.dual_role_tracker),
                "new_ap_tracker": dict(state.new_ap_tracker),
                "frame_size_tracker": dict(state.frame_size_tracker),
                "near_miss_tracker": dict(state.near_miss_tracker),
                "suspicion_tracker": dict(state.suspicion_tracker),
                "detection_hits": dict(state.detection_hits),
                "learned_devices": dict(state.learned_devices),
            }
            state.mac_clusters.clear()
            state.hidden_ssid_map.clear()
            state.new_ap_tracker.clear()
            state.frame_size_tracker.clear()
            state.near_miss_tracker.clear()
            state.suspicion_tracker.clear()
            state.detection_hits.clear()
            state.learned_devices.clear()
            state._operator.learning_mode = False

    def tearDown(self):
        with state.lock:
            for key, val in self._saved.items():
                attr = getattr(state, key)
                attr.clear()
                attr.update(val)
            state._operator.learning_mode = False


# ═══════════════════════════════════════════════════════════════════
#  Feature 1: IE Fingerprint Clustering
# ═══════════════════════════════════════════════════════════════════

class TestIEFingerprintMesh(AdvancedMeshTestBase):
    def test_cluster_with_hidden_ssids_triggers(self):
        """2+ hidden SSIDs in same fingerprint cluster = mesh."""
        with state.lock:
            state.mac_clusters["cluster_1"] = {
                "AA:BB:CC:11:11:11", "AA:BB:CC:22:22:22", "AA:BB:CC:33:33:33"
            }
            state.hidden_ssid_map["AA:BB:CC:11:11:11"] = ""
            state.hidden_ssid_map["AA:BB:CC:22:22:22"] = ""
        result = check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", time.time())
        self.assertIsNotNone(result)
        self.assertIn("IE fingerprint cluster", result)

    def test_cluster_no_hidden_no_trigger(self):
        """Cluster without hidden SSIDs shouldn't trigger."""
        with state.lock:
            state.mac_clusters["cluster_1"] = {
                "AA:BB:CC:11:11:11", "AA:BB:CC:22:22:22"
            }
        result = check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", time.time())
        self.assertIsNone(result)

    def test_single_device_cluster_no_trigger(self):
        with state.lock:
            state.mac_clusters["cluster_1"] = {"AA:BB:CC:11:11:11"}
            state.hidden_ssid_map["AA:BB:CC:11:11:11"] = ""
        result = check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", time.time())
        self.assertIsNone(result)

    def test_authorized_devices_excluded(self):
        with state.lock:
            state.mac_clusters["cluster_1"] = {
                "AA:BB:CC:11:11:11", "AA:BB:CC:22:22:22"
            }
            state.hidden_ssid_map["AA:BB:CC:11:11:11"] = ""
            state.hidden_ssid_map["AA:BB:CC:22:22:22"] = ""
            state.authorized_devices.add("AA:BB:CC:11:11:11")
            state.authorized_devices.add("AA:BB:CC:22:22:22")
        result = check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", time.time())
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard("AA:BB:CC:11:11:11")
            state.authorized_devices.discard("AA:BB:CC:22:22:22")


# ═══════════════════════════════════════════════════════════════════
#  Feature 2: Multi-Channel Mesh Detection
# ═══════════════════════════════════════════════════════════════════

class TestMultiChannelMesh(AdvancedMeshTestBase):
    def test_three_aps_different_channels_triggers(self):
        now = time.time()
        track_new_ap("AP:01:01:01:01:01", 1, now, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
        track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
        result = check_multi_channel_mesh("AP:01:01:01:01:01", now)
        self.assertIsNotNone(result)
        self.assertIn("Multi-channel", result)

    def test_single_channel_no_trigger(self):
        now = time.time()
        track_new_ap("AP:01:01:01:01:01", 6, now, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
        track_new_ap("AP:03:03:03:03:03", 6, now, True, False)
        result = check_multi_channel_mesh("AP:01:01:01:01:01", now)
        self.assertIsNone(result)

    def test_two_aps_not_enough(self):
        now = time.time()
        track_new_ap("AP:01:01:01:01:01", 1, now, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
        result = check_multi_channel_mesh("AP:01:01:01:01:01", now)
        self.assertIsNone(result)

    def test_authorized_aps_excluded(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("AP:02:02:02:02:02")
            state.authorized_devices.add("AP:03:03:03:03:03")
        track_new_ap("AP:01:01:01:01:01", 1, now, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
        track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
        result = check_multi_channel_mesh("AP:01:01:01:01:01", now)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard("AP:02:02:02:02:02")
            state.authorized_devices.discard("AP:03:03:03:03:03")

    def test_old_aps_outside_window_no_trigger(self):
        old = time.time() - 600
        now = time.time()
        track_new_ap("AP:01:01:01:01:01", 1, old, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, old, True, False)
        track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
        result = check_multi_channel_mesh("AP:03:03:03:03:03", now)
        self.assertIsNone(result)


# ═══════════════════════════════════════════════════════════════════
#  Feature 3: Frame Size Bimodal Distribution
# ═══════════════════════════════════════════════════════════════════

class TestFrameSizeBimodal(AdvancedMeshTestBase):
    def test_bimodal_triggers(self):
        mac = "AA:BB:CC:DD:EE:01"
        # Small control frames + large data frames, sparse middle
        for _ in range(25):
            track_frame_size(mac, 48)   # small
        for _ in range(25):
            track_frame_size(mac, 1400)  # large
        for _ in range(3):
            track_frame_size(mac, 300)   # sparse middle
        result = check_frame_size_bimodal(mac)
        self.assertIsNotNone(result)
        self.assertIn("Bimodal", result)

    def test_unimodal_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:02"
        for _ in range(60):
            track_frame_size(mac, 1200)  # all large
        result = check_frame_size_bimodal(mac)
        self.assertIsNone(result)

    def test_too_few_frames_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:03"
        for _ in range(10):
            track_frame_size(mac, 48)
        result = check_frame_size_bimodal(mac)
        self.assertIsNone(result)

    def test_authorized_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:04"
        with state.lock:
            state.authorized_devices.add(mac)
        for _ in range(25):
            track_frame_size(mac, 48)
        for _ in range(25):
            track_frame_size(mac, 1400)
        result = check_frame_size_bimodal(mac)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard(mac)


# ═══════════════════════════════════════════════════════════════════
#  Feature 4: Slow-Burn Accumulator
# ═══════════════════════════════════════════════════════════════════

class TestSlowBurn(AdvancedMeshTestBase):
    def test_repeated_near_misses_triggers(self):
        mac = "AA:BB:CC:DD:EE:01"
        now = time.time()
        # Record 5 near-misses (score 35 out of threshold 50)
        for i in range(5):
            record_near_miss(mac, 35, 50, now + i * 10)
        result = check_slow_burn(mac, now + 50)
        self.assertIsNotNone(result)
        self.assertIn("Slow-burn", result)

    def test_single_near_miss_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:02"
        now = time.time()
        record_near_miss(mac, 35, 50, now)
        result = check_slow_burn(mac, now + 10)
        self.assertIsNone(result)

    def test_low_scores_ignored(self):
        """Scores below 40% threshold are not recorded."""
        mac = "AA:BB:CC:DD:EE:03"
        now = time.time()
        for i in range(10):
            record_near_miss(mac, 10, 50, now + i)  # 10 < 50*0.4=20
        result = check_slow_burn(mac, now + 10)
        self.assertIsNone(result)

    def test_old_misses_outside_window_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:04"
        old = time.time() - 700
        mock_config = {"slow_burn_window": 600, "slow_burn_min_hits": 3}
        with patch('detection.anomaly.CONFIG', mock_config):
            for i in range(5):
                record_near_miss(mac, 35, 50, old + i)
            result = check_slow_burn(mac, time.time())
            self.assertIsNone(result)


# ═══════════════════════════════════════════════════════════════════
#  Feature 5: Suspicion Sticky Bit
# ═══════════════════════════════════════════════════════════════════

class TestSuspicionStickyBit(AdvancedMeshTestBase):
    def test_flag_suspicion_creates_entry(self):
        now = time.time()
        flag_suspicion("AA:BB:CC:DD:EE:01", "vendor_cluster", 45, now)
        with state.lock:
            entry = state.suspicion_tracker.get("AA:BB:CC:DD:EE:01")
        self.assertIsNotNone(entry)
        self.assertIn("vendor_cluster", entry["reasons"])

    def test_multiple_reasons_accumulate(self):
        now = time.time()
        flag_suspicion("AA:BB:CC:DD:EE:01", "vendor_cluster", 30, now)
        flag_suspicion("AA:BB:CC:DD:EE:01", "broadcast_relay", 35, now)
        flag_suspicion("AA:BB:CC:DD:EE:01", "heartbeat", 25, now)
        with state.lock:
            entry = state.suspicion_tracker["AA:BB:CC:DD:EE:01"]
        self.assertEqual(len(entry["reasons"]), 3)
        self.assertEqual(entry["score"], 35)  # max of all scores

    def test_get_suspicion_bonus_scales(self):
        now = time.time()
        flag_suspicion("AA:BB:CC:DD:EE:01", "r1", 30, now)
        flag_suspicion("AA:BB:CC:DD:EE:01", "r2", 30, now)
        bonus = get_suspicion_bonus("AA:BB:CC:DD:EE:01")
        self.assertEqual(bonus, 10)  # 2 reasons * 5 = 10

    def test_bonus_capped_at_20(self):
        now = time.time()
        for i in range(10):
            flag_suspicion("AA:BB:CC:DD:EE:01", f"reason_{i}", 30, now)
        bonus = get_suspicion_bonus("AA:BB:CC:DD:EE:01")
        self.assertEqual(bonus, 20)

    def test_no_suspicion_zero_bonus(self):
        bonus = get_suspicion_bonus("FF:FF:FF:FF:FF:FF")
        self.assertEqual(bonus, 0)

    def test_authorized_device_not_flagged(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:01")
        flag_suspicion("AA:BB:CC:DD:EE:01", "test", 30, now)
        with state.lock:
            self.assertNotIn("AA:BB:CC:DD:EE:01", state.suspicion_tracker)
            state.authorized_devices.discard("AA:BB:CC:DD:EE:01")


# ═══════════════════════════════════════════════════════════════════
#  Feature 6: Cross-Detection Correlation
# ═══════════════════════════════════════════════════════════════════

class TestCrossDetection(AdvancedMeshTestBase):
    def test_three_detection_types_triggers(self):
        mac = "AA:BB:CC:DD:EE:01"
        now = time.time()
        record_detection_hit(mac, "vendor_ie", now)
        record_detection_hit(mac, "broadcast_relay", now)
        record_detection_hit(mac, "dual_role", now)
        result = check_cross_detection(mac, now)
        self.assertIsNotNone(result)
        self.assertIn("Cross-detection compound", result)
        self.assertIn("3 independent detectors", result)

    def test_one_detection_type_no_trigger(self):
        """Single detection type should never trigger cross-detection."""
        mac = "AA:BB:CC:DD:EE:02"
        now = time.time()
        record_detection_hit(mac, "vendor_ie", now)
        result = check_cross_detection(mac, now)
        self.assertIsNone(result)

    def test_old_detections_outside_window_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:03"
        old = time.time() - 600
        now = time.time()
        record_detection_hit(mac, "vendor_ie", old)
        record_detection_hit(mac, "broadcast_relay", old)
        record_detection_hit(mac, "dual_role", now)
        result = check_cross_detection(mac, now)
        self.assertIsNone(result)

    def test_authorized_no_trigger(self):
        mac = "AA:BB:CC:DD:EE:04"
        now = time.time()
        with state.lock:
            state.authorized_devices.add(mac)
        record_detection_hit(mac, "vendor_ie", now)
        record_detection_hit(mac, "broadcast_relay", now)
        record_detection_hit(mac, "dual_role", now)
        result = check_cross_detection(mac, now)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard(mac)


# ═══════════════════════════════════════════════════════════════════
#  Feature 7: Baseline Learning
# ═══════════════════════════════════════════════════════════════════

class TestBaselineLearning(AdvancedMeshTestBase):
    def test_learning_mode_records_devices(self):
        start_learning_mode(300)
        now = time.time()
        learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                     True, 6, now)
        self.assertTrue(is_learned_device("AP:01:01:01:01:01"))

    def test_learning_off_doesnt_record(self):
        now = time.time()
        learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                     True, 6, now)
        self.assertFalse(is_learned_device("AP:01:01:01:01:01"))

    def test_finish_learning_recommends_stable(self):
        start_learning_mode(300)
        now = time.time()
        # Simulate stable device: 15 beacons
        for i in range(15):
            learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                         True, 6, now + i)
        # Simulate unstable device: only 3 beacons
        for i in range(3):
            learn_device("AP:02:02:02:02:02", "Rogue", "Unknown", "OPEN",
                         False, 1, now + i)

        recs = finish_learning()
        self.assertIn("AP:01:01:01:01:01", recs)
        self.assertNotIn("AP:02:02:02:02:02", recs)

    def test_already_authorized_not_recommended(self):
        with state.lock:
            state.authorized_devices.add("AP:01:01:01:01:01")
        start_learning_mode(300)
        now = time.time()
        for i in range(15):
            learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                         True, 6, now + i)
        recs = finish_learning()
        self.assertNotIn("AP:01:01:01:01:01", recs)
        with state.lock:
            state.authorized_devices.discard("AP:01:01:01:01:01")

    def test_finish_disables_learning(self):
        start_learning_mode(300)
        self.assertTrue(state._operator.learning_mode)
        finish_learning()
        self.assertFalse(state._operator.learning_mode)

    def test_channel_tracking_during_learning(self):
        start_learning_mode(300)
        now = time.time()
        learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                     True, 1, now)
        learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                     True, 6, now + 1)
        with state.lock:
            dev = state.learned_devices["AP:01:01:01:01:01"]
        self.assertEqual(dev["channels"], {1, 6})


# ═══════════════════════════════════════════════════════════════════
#  Integration: Rules engine uses all features
# ═══════════════════════════════════════════════════════════════════

class TestRulesEngineIntegration(AdvancedMeshTestBase):
    def setUp(self):
        super().setUp()
        with state.lock:
            state.vendor_cluster_tracker.clear()
            state.esp_vendor_ies.clear()
            state.broadcast_relay_tracker.clear()
            state.periodic_frame_tracker.clear()
            state.dual_role_tracker.clear()
            state.sustained_flow_tracker.clear()

    def tearDown(self):
        with state.lock:
            state.vendor_cluster_tracker.clear()
            state.esp_vendor_ies.clear()
            state.broadcast_relay_tracker.clear()
            state.periodic_frame_tracker.clear()
            state.dual_role_tracker.clear()
            state.sustained_flow_tracker.clear()
            state.device_history.pop("AA:BB:CC:DD:EE:01", None)
        super().tearDown()

    def test_suspicion_bonus_lowers_effective_threshold(self):
        """Previously-suspicious device should trigger more easily."""
        from rules_engine import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:01"
        now = time.time()

        # Give it suspicion from prior encounters (+10 bonus from 2 reasons)
        flag_suspicion(bssid, "old_vendor_cluster", 35, now - 1000)
        flag_suspicion(bssid, "old_relay", 30, now - 1000)

        # Now give it hidden SSID (25) + WiFi 6 (20) = 45
        # Without suspicion bonus: 45 < 50, no trigger
        # With +10 bonus: 55 >= 50, triggers
        dev = MagicMock()
        dev.he_capable = True
        dev.wds_peers = set()
        ctx = {"ssid": "", "he_capable": True}

        triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertTrue(triggered)
        self.assertIn("prior suspicion", details)

    def test_near_miss_recorded_on_sub_threshold(self):
        """Sub-threshold evaluation should record a near-miss."""
        from rules_engine import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:01"

        # Hidden SSID = 25 points (above 50*0.4=20, should record)
        dev = MagicMock()
        dev.he_capable = False
        dev.wds_peers = set()
        ctx = {"ssid": "", "he_capable": False}

        _eval_rogue_mesh(bssid, dev, ctx)
        with state.lock:
            misses = state.near_miss_tracker.get(bssid)
        self.assertIsNotNone(misses)
        self.assertGreater(len(misses), 0)

    def test_cross_detection_bonus_in_rules(self):
        """Cross-detection hits should add score in rules engine."""
        from rules_engine import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:01"
        now = time.time()

        # Record 3 detection hits
        record_detection_hit(bssid, "vendor_ie", now)
        record_detection_hit(bssid, "broadcast_relay", now)
        record_detection_hit(bssid, "dual_role", now)

        # hidden SSID (25) + cross-detect 3*5=15 = 40, not enough alone
        # But combined with WiFi 6 (20) = 60, triggers
        dev = MagicMock()
        dev.he_capable = True
        dev.wds_peers = set()
        ctx = {"ssid": "", "he_capable": True}

        triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertTrue(triggered)
        self.assertIn("cross-detection", details)


if __name__ == "__main__":
    unittest.main()
