"""Tests for probe burst profiling detection."""

import time
import unittest
from unittest.mock import patch

from engines.probe_intel import ProbeIntelEngine
from state import state


class TestProbeBurstDetection(unittest.TestCase):
    """Test ProbeIntelEngine burst detection."""

    def setUp(self):
        self.engine = ProbeIntelEngine()

    def test_no_burst_on_normal_traffic(self):
        """Normal device probing 2-3 SSIDs slowly should not trigger."""
        mac = "aa:bb:cc:dd:ee:01"
        now = time.time()
        for i in range(5):
            self.engine.record_probe(mac, f"MyHome_{i % 2}", now + i * 5)
        result = self.engine.check_probe_burst(mac)
        self.assertIsNone(result)

    def test_burst_on_recon_pattern(self):
        """Rapid probing of many SSIDs in short window should trigger."""
        mac = "aa:bb:cc:dd:ee:02"
        now = time.time()
        # 20 probes for 10 different SSIDs in 5 seconds
        for i in range(20):
            ssid = f"Network_{i % 10}"
            self.engine.record_probe(mac, ssid, now + i * 0.25)

        result = self.engine.check_probe_burst(mac)
        self.assertIsNotNone(result)
        self.assertEqual(result["mac"], mac)
        self.assertGreaterEqual(result["probe_count"], 15)
        self.assertGreaterEqual(result["unique_ssids"], 5)

    def test_burst_requires_min_ssids(self):
        """Many probes for the same SSID should not trigger (not recon)."""
        mac = "aa:bb:cc:dd:ee:03"
        now = time.time()
        # 20 probes but only 2 SSIDs
        for i in range(20):
            ssid = f"Net_{i % 2}"
            self.engine.record_probe(mac, ssid, now + i * 0.1)

        result = self.engine.check_probe_burst(mac)
        self.assertIsNone(result)

    def test_burst_cooldown(self):
        """Same MAC should not be re-flagged within cooldown period."""
        mac = "aa:bb:cc:dd:ee:04"
        now = time.time()
        # First burst
        for i in range(20):
            self.engine.record_probe(mac, f"Net_{i}", now + i * 0.2)
        result1 = self.engine.check_probe_burst(mac)
        self.assertIsNotNone(result1)
        self.assertEqual(result1["burst_flags"], 1)

        # Second burst immediately after — should be suppressed by cooldown
        for i in range(20):
            self.engine.record_probe(mac, f"Net2_{i}", now + 15 + i * 0.2)
        result2 = self.engine.check_probe_burst(mac)
        self.assertIsNone(result2)

    def test_burst_after_cooldown(self):
        """After cooldown expires, a new burst should be flagged again."""
        mac = "aa:bb:cc:dd:ee:05"
        now = time.time()
        # First burst
        for i in range(20):
            self.engine.record_probe(mac, f"Net_{i}", now + i * 0.2)
        result1 = self.engine.check_probe_burst(mac)
        self.assertIsNotNone(result1)

        # New burst well after cooldown (130s later)
        later = now + 130
        for i in range(20):
            self.engine.record_probe(mac, f"NewNet_{i}", later + i * 0.2)
        result2 = self.engine.check_probe_burst(mac)
        self.assertIsNotNone(result2)
        self.assertEqual(result2["burst_flags"], 2)

    def test_burst_statistics(self):
        mac = "aa:bb:cc:dd:ee:06"
        now = time.time()
        for i in range(20):
            self.engine.record_probe(mac, f"Net_{i}", now + i * 0.2)
        self.engine.check_probe_burst(mac)

        stats = self.engine.get_burst_statistics()
        self.assertEqual(stats["total_burst_flagged"], 1)
        self.assertEqual(stats["flagged_macs"][0]["mac"], mac)

    def test_no_profile_returns_none(self):
        result = self.engine.check_probe_burst("ff:ff:ff:ff:ff:ff")
        self.assertIsNone(result)


class TestEvalProbeBurstRule(unittest.TestCase):
    """Test the _eval_probe_burst rule function."""

    def setUp(self):
        self.engine = ProbeIntelEngine()
        with state.lock:
            state.device_history.clear()
            state.authorized_devices.clear()

    def test_rule_triggers(self):
        from rules.eval_anomaly import _eval_probe_burst
        from models import DeviceState

        mac = "aa:bb:cc:dd:ee:07"
        now = time.time()
        for i in range(20):
            self.engine.record_probe(mac, f"Net_{i}", now + i * 0.2)

        dev = DeviceState(first_seen=now, last_seen=now + 4)
        ctx = {}

        with patch.object(state, "probe_intel_engine", self.engine):
            triggered, reason = _eval_probe_burst(mac, dev, ctx)

        self.assertTrue(triggered)
        self.assertIn("Probe burst", reason)
        self.assertIn("20 probes", reason)

    def test_rule_skips_authorized(self):
        from rules.eval_anomaly import _eval_probe_burst
        from models import DeviceState

        mac = "aa:bb:cc:dd:ee:08"
        with state.lock:
            state.authorized_devices.add(mac)

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        with patch.object(state, "probe_intel_engine", self.engine):
            triggered, _ = _eval_probe_burst(mac, dev, {})

        self.assertFalse(triggered)


if __name__ == "__main__":
    unittest.main()
