"""
Tests for aegis6.auto_quarantine — Auto-quarantine watch list.
"""

import time
import unittest
from unittest.mock import patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from auto_quarantine import AutoQuarantine, QuarantineEntry


class TestQuarantineEntry(unittest.TestCase):
    def test_create(self):
        e = QuarantineEntry("AA:BB", "test", 5, {"EVIL_TWIN"}, 3600)
        self.assertEqual(e.bssid, "AA:BB")
        self.assertFalse(e.expired)
        self.assertGreater(e.remaining_sec, 3500)

    def test_expired_after_duration(self):
        # Mock time.time to simulate expiry without sleeping
        with patch("auto_quarantine.time.time") as mock_time:
            # First call: creation time (0.0)
            # Second call: check time after duration (0.1)
            mock_time.side_effect = [0.0, 0.1]
            e = QuarantineEntry("AA:BB", "test", 5, set(), 0.01)
            self.assertTrue(e.expired)

    def test_manual_never_expires(self):
        e = QuarantineEntry("AA:BB", "manual", 0, set(), 0, manual=True)
        self.assertFalse(e.expired)
        self.assertEqual(e.remaining_sec, float("inf"))

    def test_to_dict(self):
        e = QuarantineEntry("AA:BB", "test", 3, {"X", "Y"}, 3600)
        d = e.to_dict()
        self.assertEqual(d["bssid"], "AA:BB")
        self.assertEqual(d["alert_count"], 3)
        self.assertFalse(d["manual"])
        self.assertIn("X", d["alert_types"])

    def test_manual_to_dict_no_expiry(self):
        e = QuarantineEntry("AA:BB", "manual", 0, set(), 0, manual=True)
        d = e.to_dict()
        self.assertIsNone(d["expires_at"])
        self.assertIsNone(d["remaining_sec"])


class TestAutoQuarantine(unittest.TestCase):
    def setUp(self):
        self.q = AutoQuarantine()
        with state.lock:
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()
        # Move start_time to the past so startup grace period is expired
        state.start_time = time.time() - 200

    def test_single_alert_no_quarantine(self):
        self.q.on_alert("EVIL_TWIN", "AA:BB", "HIGH")
        self.assertFalse(self.q.is_quarantined("AA:BB"))

    def test_threshold_triggers_quarantine(self):
        bssid = "AA:BB:CC:DD:EE:01"
        with patch.dict("config.CONFIG", {
            "quarantine_threshold": 3,
            "quarantine_window": 60,
            "quarantine_duration": 3600,
        }):
            for i in range(4):
                self.q.on_alert("EVIL_TWIN", bssid, "HIGH")

        self.assertTrue(self.q.is_quarantined(bssid))

    def test_quarantine_emits_alert(self):
        bssid = "AA:BB:CC:DD:EE:02"
        with patch.dict("config.CONFIG", {
            "quarantine_threshold": 3,
            "quarantine_window": 60,
            "quarantine_duration": 3600,
        }):
            for i in range(4):
                self.q.on_alert("DEAUTH", bssid, "HIGH")

        alerts = list(state.recent_alerts)
        q_alerts = [a for a in alerts if a.anomaly_type == "DEVICE_QUARANTINED"]
        self.assertGreater(len(q_alerts), 0)

    def test_low_severity_not_counted(self):
        bssid = "AA:BB:CC:DD:EE:03"
        with patch.dict("config.CONFIG", {
            "quarantine_threshold": 3,
            "quarantine_window": 60,
            "quarantine_duration": 3600,
        }):
            for i in range(10):
                self.q.on_alert("INFO", bssid, "LOW")

        self.assertFalse(self.q.is_quarantined(bssid))

    def test_broadcast_ignored(self):
        self.q.on_alert("X", "ff:ff:ff:ff:ff:ff", "HIGH")
        self.assertEqual(len(self.q._alert_history), 0)

    def test_manual_quarantine(self):
        self.q.quarantine_manual("AA:BB", "Suspicious device")
        self.assertTrue(self.q.is_quarantined("AA:BB"))

    def test_unquarantine(self):
        self.q.quarantine_manual("AA:BB")
        self.assertTrue(self.q.unquarantine("AA:BB"))
        self.assertFalse(self.q.is_quarantined("AA:BB"))

    def test_unquarantine_nonexistent(self):
        self.assertFalse(self.q.unquarantine("NOPE"))

    def test_is_quarantined_prunes_expired(self):
        bssid = "AA:BB:CC:DD:EE:04"
        # Mock time.time to simulate expiry without sleeping
        with patch("auto_quarantine.time.time") as mock_time:
            # First call: creation time (0.0)
            # Second call: check time after duration (0.1)
            mock_time.side_effect = [0.0, 0.1]
            self.q._quarantined[bssid] = QuarantineEntry(
                bssid, "test", 5, set(), 0.01)
            self.assertFalse(self.q.is_quarantined(bssid))

    def test_threshold_multiplier_normal(self):
        self.assertEqual(self.q.get_threshold_multiplier("NORMAL"), 1.0)

    def test_threshold_multiplier_quarantined(self):
        self.q.quarantine_manual("AA:BB")
        mult = self.q.get_threshold_multiplier("AA:BB")
        self.assertLess(mult, 1.0)

    def test_get_quarantined_list(self):
        self.q.quarantine_manual("AA:BB", "test1")
        self.q.quarantine_manual("CC:DD", "test2")
        result = self.q.get_quarantined()
        self.assertEqual(len(result), 2)
        bssids = {r["bssid"] for r in result}
        self.assertIn("AA:BB", bssids)
        self.assertIn("CC:DD", bssids)

    def test_continued_alerts_extend_quarantine(self):
        bssid = "AA:BB:CC:DD:EE:05"
        with patch.dict("config.CONFIG", {
            "quarantine_threshold": 2,
            "quarantine_window": 60,
            "quarantine_duration": 100,
        }):
            self.q.on_alert("X", bssid, "HIGH")
            self.q.on_alert("X", bssid, "HIGH")
            self.assertTrue(self.q.is_quarantined(bssid))

            # Another alert should extend expiry
            original_expiry = self.q._quarantined[bssid].expires_at
            # Mock time to simulate time passing without sleeping
            future_time = time.time() + 5.0
            with patch("auto_quarantine.time.time", return_value=future_time):
                self.q.on_alert("Y", bssid, "HIGH")
            new_expiry = self.q._quarantined[bssid].expires_at
            self.assertGreaterEqual(new_expiry, original_expiry)

    def test_prune_history(self):
        from collections import deque
        self.q._alert_history["OLD"] = deque([(time.time() - 10000, "X")], maxlen=200)
        self.q._alert_history["NEW"] = deque([(time.time(), "Y")], maxlen=200)
        self.q.prune_history(max_age=5000)
        self.assertNotIn("OLD", self.q._alert_history)
        self.assertIn("NEW", self.q._alert_history)

    def test_get_stats(self):
        self.q.quarantine_manual("AA:BB")
        self.q.on_alert("X", "CC:DD", "HIGH")
        stats = self.q.get_stats()
        self.assertEqual(stats["quarantined_count"], 1)
        self.assertEqual(stats["tracked_devices"], 1)
        self.assertEqual(stats["total_manual_quarantined"], 1)

    def test_clear(self):
        self.q.quarantine_manual("AA:BB")
        self.q.on_alert("X", "CC:DD", "HIGH")
        self.q.clear()
        self.assertEqual(self.q.get_stats()["quarantined_count"], 0)
        self.assertEqual(self.q.get_stats()["tracked_devices"], 0)


if __name__ == "__main__":
    unittest.main()
