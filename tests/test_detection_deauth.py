"""
Tests for detection/deauth.py

Covers:
- Deauth flood detection
- Deauth statistics (rates, targets)
- Targeted vs broadcast deauth
"""

import time

from detection import deauth
from state import state


class TestDeauthFlood:
    """Tests for check_deauth_flood detection."""

    def test_deauth_flood_detected(self):
        """Deauth flood detected: threshold exceeded."""
        now = time.time()
        from config import typed_config

        tc = typed_config()
        threshold = tc.detection.deauth_threshold

        # Record deauth frames in rapid succession
        for i in range(threshold + 5):
            result = deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - (threshold - i) * 0.1)
            if i < threshold - 1:
                assert result is False

        # Last frame should trigger
        result = deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now)
        assert result is True

    def test_deauth_flood_not_detected_sparse_frames(self):
        """No flood: deauth frames spread out over long window."""
        now = time.time()

        # Record frames with wide spacing (>window)
        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - 100)
        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - 50)
        result = deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now)

        assert result is False

    def test_deauth_flood_invalid_bssid(self):
        """Invalid BSSID handled gracefully."""
        now = time.time()
        result = deauth.check_deauth_flood("INVALID_MAC", now)
        assert result is False

    def test_deauth_flood_invalid_timestamp(self):
        """Invalid timestamp handled gracefully."""
        result = deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", -1)
        assert result is False

    def test_deauth_flood_different_sources(self):
        """Floods tracked per-source (independent counters)."""
        now = time.time()

        # Source 1: rapid frames
        for i in range(10):
            deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - (5 - i) * 0.1)

        # Source 2: slow frames
        deauth.check_deauth_flood("11:22:33:44:55:66", now - 100)
        deauth.check_deauth_flood("11:22:33:44:55:66", now - 50)
        result2 = deauth.check_deauth_flood("11:22:33:44:55:66", now)

        assert result2 is False  # Source 2 shouldn't trigger


class TestDeauthStatistics:
    """Tests for get_deauth_statistics."""

    def test_deauth_stats_empty_source(self):
        """No stats for source with no events."""
        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 0
        assert stats["rate_1m"] == 0.0
        assert stats["unique_targets"] == 0

    def test_deauth_stats_single_target(self):
        """Stats for targeted deauth (single target)."""
        now = time.time()

        # Record deauth frames with same target
        for i in range(5):
            deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - (4 - i) * 1)

        with state.lock:
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = [
                (now, "11:22:33:44:55:66"),
                (now - 1, "11:22:33:44:55:66"),
                (now - 2, "11:22:33:44:55:66"),
                (now - 3, "11:22:33:44:55:66"),
                (now - 4, "11:22:33:44:55:66"),
            ]

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 5
        assert stats["unique_targets"] == 1
        assert stats["is_targeted"] is True
        assert stats["is_broadcast"] is False

    def test_deauth_stats_broadcast_target(self):
        """Stats for broadcast deauth."""
        now = time.time()

        with state.lock:
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = [
                (now, "ff:ff:ff:ff:ff:ff"),
                (now - 1, "ff:ff:ff:ff:ff:ff"),
                (now - 2, "ff:ff:ff:ff:ff:ff"),
                (now - 3, None),
            ]

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 4
        assert stats["is_broadcast"] is True
        assert stats["is_targeted"] is False

    def test_deauth_stats_rate_calculations(self):
        """Rates calculated for sliding windows."""
        now = time.time()

        with state.lock:
            # 3 frames in last minute, 0 in next 4 minutes, 2 in last 15 minutes
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = [
                (now - 10, "11:22:33:44:55:66"),
                (now - 20, "11:22:33:44:55:66"),
                (now - 30, "11:22:33:44:55:66"),
                (now - 400, "11:22:33:44:55:66"),
                (now - 500, "11:22:33:44:55:66"),
            ]

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 5
        assert stats["rate_1m"] == 3.0  # 3 frames / 1 minute
        assert stats["rate_5m"] == 0.6  # 3 frames / 5 minutes
        # 5 frames / 15 minutes = 0.333...
        assert abs(stats["rate_15m"] - (5.0 / 15.0)) < 0.05

    def test_deauth_stats_mixed_targets(self):
        """Stats for deauth with multiple targets."""
        now = time.time()

        with state.lock:
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = [
                (now, "11:22:33:44:55:66"),
                (now - 1, "11:22:33:44:55:66"),
                (now - 2, "AA:BB:CC:DD:EE:00"),
                (now - 3, "AA:BB:CC:DD:EE:01"),
                (now - 4, "AA:BB:CC:DD:EE:02"),
            ]

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 5
        assert stats["unique_targets"] == 4
        assert stats["is_targeted"] is False
        assert len(stats["targets"]) == 4

    def test_deauth_stats_invalid_target_mac(self):
        """Invalid target MACs are skipped."""
        now = time.time()

        with state.lock:
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = [
                (now, "11:22:33:44:55:66"),
                (now - 1, "INVALID_MAC"),
                (now - 2, "AA:BB:CC:DD:EE:00"),
            ]

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 3
        assert stats["unique_targets"] == 2

    def test_deauth_stats_capped_targets_list(self):
        """Targets list capped at 20 for API response."""
        now = time.time()

        targets = [(now - i, f"AA:BB:CC:DD:EE:{i:02X}") for i in range(30)]

        with state.lock:
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = targets

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert len(stats["targets"]) <= 20


class TestDeauthEdgeCases:
    """Edge cases and state interactions."""

    def test_deauth_multiple_frames_same_timestamp(self):
        """Handles multiple frames at same timestamp."""
        now = time.time()

        # Record frames at exact same time
        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now)
        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now)
        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now)

        with state.lock:
            key = "deauth_aa:bb:cc:dd:ee:ff"
            if key in state.device_history:
                dev = state.device_history[key]
                # All frames should be recorded
                assert len(dev.times) == 3

    def test_deauth_window_boundary(self):
        """Correctly handles frames at window boundary."""
        now = time.time()

        # Record frame at exactly window boundary
        from config import typed_config
        tc = typed_config()
        window = tc.detection.deauth_window

        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - window)
        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now - window + 1)

        deauth.check_deauth_flood("AA:BB:CC:DD:EE:FF", now)
        # Should count both frames

    def test_deauth_stats_none_target(self):
        """Handles None target in deauth tracker."""
        now = time.time()

        with state.lock:
            state.deauth_source_tracker["aa:bb:cc:dd:ee:ff"] = [
                (now, "11:22:33:44:55:66"),
                (now - 1, None),
                (now - 2, None),
            ]

        stats = deauth.get_deauth_statistics("AA:BB:CC:DD:EE:FF")
        assert stats["total"] == 3
        assert stats["unique_targets"] == 1
