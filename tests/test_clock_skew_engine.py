"""Tests for clock_skew.py — device swap detection + cache warming."""

import time
import unittest
from unittest.mock import patch
from collections import deque

from state import state


class TestDeviceSwapDetection(unittest.TestCase):
    """Test _analyze_all device swap detection."""

    def setUp(self):
        import clock_skew
        self.mod = clock_skew
        self.mod._previous_skew.clear()
        with state.lock:
            state.tsf_tracker.clear()
            state.clock_skew_cache.clear()

    def _set_skew(self, bssid, ppm, r_sq=0.99):
        with state.lock:
            state.tsf_tracker[bssid] = deque()
            state.clock_skew_cache[bssid] = {
                "skew_ppm": ppm, "r_squared": r_sq, "sample_count": 100,
                "computed_at": time.time(),
            }

    def test_first_observation_seeds_only(self):
        """First observation seeds _previous_skew, no alert."""
        self._set_skew("aa:bb:cc:dd:ee:01", 5.0)

        with patch.object(state, "emit_alert") as mock:
            self.mod._analyze_all()
            mock.assert_not_called()
        self.assertEqual(self.mod._previous_skew["aa:bb:cc:dd:ee:01"], 5.0)

    def test_swap_detected_on_large_delta(self):
        """Skew shift > threshold triggers DEVICE_SWAP alert."""
        bssid = "aa:bb:cc:dd:ee:02"
        self.mod._previous_skew[bssid] = 5.0
        self._set_skew(bssid, 20.0)

        with patch.object(state, "emit_alert") as mock:
            self.mod._analyze_all()
            mock.assert_called_once()
            self.assertEqual(mock.call_args[0][0], "DEVICE_SWAP")
            self.assertEqual(mock.call_args[0][1], bssid)
            self.assertEqual(mock.call_args[0][2], "HIGH")

    def test_no_swap_on_small_delta(self):
        """Skew change within threshold should not alert."""
        bssid = "aa:bb:cc:dd:ee:03"
        self.mod._previous_skew[bssid] = 5.0
        self._set_skew(bssid, 5.5)

        with patch.object(state, "emit_alert") as mock:
            self.mod._analyze_all()
            mock.assert_not_called()

    def test_low_r_squared_ignored(self):
        """Low confidence skew should not trigger swap detection."""
        bssid = "aa:bb:cc:dd:ee:04"
        self.mod._previous_skew[bssid] = 5.0
        self._set_skew(bssid, 50.0, r_sq=0.5)

        with patch.object(state, "emit_alert") as mock:
            self.mod._analyze_all()
            mock.assert_not_called()


class TestWarmSkewCache(unittest.TestCase):
    """Test that _analyze_all calls compute_clock_skew for all tracked BSSIDs."""

    def setUp(self):
        with state.lock:
            state.tsf_tracker.clear()
            state.clock_skew_cache.clear()

    def test_computes_for_all_bssids(self):
        with state.lock:
            state.tsf_tracker["aa:bb:cc:00:00:01"] = deque()
            state.tsf_tracker["aa:bb:cc:00:00:02"] = deque()

        with patch("clock_skew.compute_clock_skew", return_value={}) as mock:
            import clock_skew
            clock_skew._previous_skew.clear()
            clock_skew._analyze_all()
            self.assertEqual(mock.call_count, 2)


class TestPrune(unittest.TestCase):
    """Test prune() removes stale entries."""

    def test_prune_stale_bssids(self):
        import clock_skew
        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["stale:00:00:00:00:01"] = 5.0
        clock_skew._previous_skew["active:00:00:00:00:02"] = 3.0

        with state.lock:
            state.tsf_tracker.clear()
            state.tsf_tracker["active:00:00:00:00:02"] = deque()

        clock_skew.prune()
        self.assertNotIn("stale:00:00:00:00:01", clock_skew._previous_skew)
        self.assertIn("active:00:00:00:00:02", clock_skew._previous_skew)


if __name__ == "__main__":
    unittest.main()
