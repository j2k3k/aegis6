"""
Tests for aegis6.alert_escalation — Rate-limited alert escalation.
"""

import time
import unittest
from unittest.mock import patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from alert_escalation import AlertEscalator


class TestAlertEscalator(unittest.TestCase):
    def setUp(self):
        self.esc = AlertEscalator()
        with state.lock:
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

    def test_single_alert_no_escalation(self):
        self.esc.on_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:01", "HIGH")
        alerts = list(state.recent_alerts)
        sustained = [a for a in alerts if a.anomaly_type == "SUSTAINED_ATTACK"]
        self.assertEqual(len(sustained), 0)

    def test_threshold_triggers_escalation(self):
        bssid = "AA:BB:CC:DD:EE:01"
        with patch.dict("config.CONFIG", {
            "escalation_threshold": 3,
            "escalation_window": 60,
            "escalation_cooldown": 10,
        }):
            for i in range(4):
                self.esc.on_alert("EVIL_TWIN", bssid, "HIGH")

        alerts = list(state.recent_alerts)
        sustained = [a for a in alerts if a.anomaly_type == "SUSTAINED_ATTACK"]
        self.assertGreater(len(sustained), 0)
        self.assertEqual(sustained[0].severity, "CRITICAL")

    def test_escalation_cooldown(self):
        bssid = "AA:BB:CC:DD:EE:02"
        with patch.dict("config.CONFIG", {
            "escalation_threshold": 3,
            "escalation_window": 60,
            "escalation_cooldown": 300,
        }):
            for i in range(5):
                self.esc.on_alert("DEAUTH", bssid, "HIGH")
            # Second wave should be suppressed by cooldown
            for i in range(5):
                self.esc.on_alert("DEAUTH", bssid, "HIGH")

        alerts = list(state.recent_alerts)
        sustained = [a for a in alerts if a.anomaly_type == "SUSTAINED_ATTACK"]
        # Only one escalation (second suppressed by cooldown)
        self.assertEqual(len(sustained), 1)

    def test_low_severity_ignored(self):
        bssid = "AA:BB:CC:DD:EE:03"
        with patch.dict("config.CONFIG", {
            "escalation_threshold": 3,
            "escalation_window": 60,
            "escalation_cooldown": 10,
        }):
            for i in range(10):
                self.esc.on_alert("INFO", bssid, "LOW")

        alerts = list(state.recent_alerts)
        sustained = [a for a in alerts if a.anomaly_type == "SUSTAINED_ATTACK"]
        self.assertEqual(len(sustained), 0)

    def test_broadcast_ignored(self):
        self.esc.on_alert("EVIL_TWIN", "ff:ff:ff:ff:ff:ff", "HIGH")
        self.assertEqual(len(self.esc._history), 0)

    def test_multiple_types_in_escalation(self):
        bssid = "AA:BB:CC:DD:EE:04"
        with patch.dict("config.CONFIG", {
            "escalation_threshold": 3,
            "escalation_window": 60,
            "escalation_cooldown": 10,
        }):
            self.esc.on_alert("EVIL_TWIN", bssid, "HIGH")
            self.esc.on_alert("DEAUTH_FLOOD", bssid, "CRITICAL")
            self.esc.on_alert("KARMA_ATTACK", bssid, "HIGH")

        alerts = list(state.recent_alerts)
        sustained = [a for a in alerts if a.anomaly_type == "SUSTAINED_ATTACK"]
        if sustained:
            self.assertIn("EVIL_TWIN", sustained[0].details)
            self.assertIn("DEAUTH_FLOOD", sustained[0].details)

    def test_get_hot_devices(self):
        bssid = "AA:BB:CC:DD:EE:05"
        for i in range(5):
            self.esc.on_alert("EVIL_TWIN", bssid, "HIGH")

        hot = self.esc.get_hot_devices(min_alerts=3)
        self.assertEqual(len(hot), 1)
        self.assertEqual(hot[0]["bssid"], bssid)
        self.assertEqual(hot[0]["alert_count"], 5)

    def test_get_hot_devices_empty(self):
        hot = self.esc.get_hot_devices()
        self.assertEqual(len(hot), 0)

    def test_prune_removes_old(self):
        now = time.time()
        from collections import deque
        self.esc._history["OLD"] = deque([(now - 1000, "X", "HIGH")], maxlen=100)
        self.esc._history["NEW"] = deque([(now, "Y", "HIGH")], maxlen=100)

        self.esc.prune(max_age=500)
        self.assertNotIn("OLD", self.esc._history)
        self.assertIn("NEW", self.esc._history)

    def test_get_stats(self):
        self.esc.on_alert("X", "AA:BB", "HIGH")
        stats = self.esc.get_stats()
        self.assertIn("tracked_devices", stats)
        self.assertIn("total_escalations", stats)
        self.assertEqual(stats["tracked_devices"], 1)

    def test_clear(self):
        self.esc.on_alert("X", "AA:BB", "HIGH")
        self.esc.clear()
        self.assertEqual(self.esc.get_stats()["tracked_devices"], 0)


if __name__ == "__main__":
    unittest.main()
