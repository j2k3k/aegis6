"""
Tests for aegis6.alert_dedup — Alert deduplication & grouping.
"""

import time
import unittest
from unittest.mock import patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from alert_dedup import AlertDeduplicator, AlertGroup


class TestAlertGroup(unittest.TestCase):
    def test_create(self):
        g = AlertGroup("EVIL_TWIN", "AA:BB:CC:DD:EE:01", "HIGH", "details", time.time())
        self.assertEqual(g.count, 1)
        self.assertEqual(g.anomaly_type, "EVIL_TWIN")
        self.assertEqual(g.max_severity, "HIGH")

    def test_add_increments_count(self):
        g = AlertGroup("EVIL_TWIN", "AA:BB:CC:DD:EE:01", "HIGH", "d1", time.time())
        g.add("HIGH", "d2", time.time() + 1)
        self.assertEqual(g.count, 2)

    def test_add_escalates_severity(self):
        g = AlertGroup("EVIL_TWIN", "AA:BB:CC:DD:EE:01", "MEDIUM", "d", time.time())
        g.add("CRITICAL", "d", time.time() + 1)
        self.assertEqual(g.max_severity, "CRITICAL")

    def test_add_no_downgrade_severity(self):
        g = AlertGroup("EVIL_TWIN", "AA:BB:CC:DD:EE:01", "CRITICAL", "d", time.time())
        g.add("LOW", "d", time.time() + 1)
        self.assertEqual(g.max_severity, "CRITICAL")

    def test_details_samples_capped(self):
        g = AlertGroup("X", "Y", "HIGH", "d0", time.time())
        for i in range(10):
            g.add("HIGH", f"detail_{i}", time.time() + i)
        self.assertLessEqual(len(g.details_samples), 5)

    def test_duration(self):
        now = time.time()
        g = AlertGroup("X", "Y", "HIGH", "d", now)
        g.add("HIGH", "d", now + 30)
        self.assertAlmostEqual(g.duration_sec, 30.0, places=1)

    def test_to_dict(self):
        g = AlertGroup("DEAUTH", "AA:BB", "HIGH", "flood", time.time())
        d = g.to_dict()
        self.assertIn("anomaly_type", d)
        self.assertIn("summary", d)
        self.assertIn("count", d)
        self.assertEqual(d["count"], 1)

    def test_summary_format(self):
        now = time.time()
        g = AlertGroup("EVIL_TWIN", "AA:BB", "HIGH", "d", now)
        for i in range(5):
            g.add("HIGH", "d", now + i + 1)
        summary = g._summary()
        self.assertIn("EVIL_TWIN", summary)
        self.assertIn("AA:BB", summary)
        self.assertIn("6 times", summary)


class TestAlertDeduplicator(unittest.TestCase):
    def setUp(self):
        self.dedup = AlertDeduplicator()

    def test_first_alert_is_new(self):
        result = self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH")
        self.assertTrue(result)

    def test_second_alert_is_grouped(self):
        self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH")
        result = self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH")
        self.assertFalse(result)

    def test_different_type_is_new(self):
        self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH")
        result = self.dedup.record("DEAUTH_FLOOD", "AA:BB", "HIGH")
        self.assertTrue(result)

    def test_different_bssid_is_new(self):
        self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH")
        result = self.dedup.record("EVIL_TWIN", "CC:DD", "HIGH")
        self.assertTrue(result)

    def test_flush_returns_groups(self):
        now = time.time()
        for i in range(5):
            self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH",
                              timestamp=now + i)
        groups = self.dedup.flush(min_count=3)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 5)

    def test_flush_clears_groups(self):
        for i in range(5):
            self.dedup.record("EVIL_TWIN", "AA:BB", "HIGH")
        self.dedup.flush(min_count=1)
        self.assertEqual(len(self.dedup.flush(min_count=1)), 0)

    def test_flush_keeps_small_groups(self):
        self.dedup.record("X", "Y", "HIGH")
        groups = self.dedup.flush(min_count=5)
        # Group of 1 doesn't meet min_count=5, but gets cleaned as stale
        # on subsequent flush — first flush with fresh group keeps it
        # Actually, single alerts aren't flushed (count < 2)
        self.assertEqual(len(groups), 0)

    def test_stale_group_resets(self):
        """After group_window expires, a new group starts."""
        now = time.time()
        self.dedup.record("X", "Y", "HIGH", timestamp=now)
        # Record again way past the window
        with patch("alerts.dedup.CONFIG", {"alert_group_window": 10}):
            result = self.dedup.record("X", "Y", "HIGH", timestamp=now + 20)
        self.assertTrue(result)  # Should start fresh

    def test_get_active_groups(self):
        for i in range(3):
            self.dedup.record("X", "Y", "HIGH")
        groups = self.dedup.get_active_groups()
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 3)

    def test_get_active_groups_filters_singles(self):
        self.dedup.record("X", "Y", "HIGH")
        groups = self.dedup.get_active_groups()
        self.assertEqual(len(groups), 0)

    def test_get_stats(self):
        self.dedup.record("X", "Y", "HIGH")
        self.dedup.record("X", "Y", "HIGH")
        stats = self.dedup.get_stats()
        self.assertEqual(stats["total_recorded"], 2)
        self.assertEqual(stats["total_grouped"], 1)
        self.assertEqual(stats["active_groups"], 1)
        self.assertGreater(stats["dedup_ratio"], 0)

    def test_clear(self):
        self.dedup.record("X", "Y", "HIGH")
        self.dedup.clear()
        self.assertEqual(self.dedup.get_stats()["active_groups"], 0)


if __name__ == "__main__":
    unittest.main()
