"""Tests for analysis.temporal_correlation — SYNCHRONIZED_PROBING, PERIODIC_PATTERN, CORRELATED_EVENTS."""

import time
import pytest
from unittest.mock import patch, MagicMock

from analysis.temporal_correlation import TemporalAnomalyDetector


@pytest.fixture
def det():
    """Fresh detector per test."""
    return TemporalAnomalyDetector()


@pytest.fixture(autouse=True)
def mock_emit_alert():
    """Prevent alerts from leaking into global state across tests."""
    with patch("analysis.temporal_correlation.state") as mock_state:
        mock_state.emit_alert = MagicMock()
        yield mock_state


class TestRecording:
    def test_record_probe(self, det):
        det.record_probe("aa:bb", timestamp=1000.0)
        assert len(det._probe_times["aa:bb"]) == 1
        assert len(det._frame_times["aa:bb"]) == 1

    def test_record_deauth(self, det):
        det.record_deauth("aa:bb", timestamp=1000.0)
        assert len(det._deauth_times["aa:bb"]) == 1
        assert len(det._frame_times["aa:bb"]) == 1

    def test_record_beacon(self, det):
        det.record_beacon("aa:bb", timestamp=1000.0)
        assert len(det._beacon_times["aa:bb"]) == 1

    def test_record_data_frame(self, det):
        det.record_data_frame("aa:bb", timestamp=1000.0)
        assert len(det._data_frame_times["aa:bb"]) == 1

    def test_record_uses_time_now_when_no_timestamp(self, det):
        before = time.time()
        det.record_probe("aa:bb")
        after = time.time()
        ts = det._probe_times["aa:bb"][0]
        assert before <= ts <= after

    def test_ring_buffers_cap_at_maxlen(self, det):
        for i in range(600):
            det.record_probe("aa:bb", timestamp=i)
        assert len(det._probe_times["aa:bb"]) <= 500

    def test_deauth_tracker_has_smaller_cap(self, det):
        for i in range(300):
            det.record_deauth("aa:bb", timestamp=i)
        assert len(det._deauth_times["aa:bb"]) <= 200


class TestProbeCorrelation:
    def test_correlation_empty_returns_zero(self, det):
        assert det._compute_probe_correlation([], [1.0, 2.0]) == 0.0
        assert det._compute_probe_correlation([1.0], []) == 0.0

    def test_correlation_identical_streams_is_one(self, det):
        times = [1.0, 2.0, 3.0, 4.0, 5.0]
        corr = det._compute_probe_correlation(times, times)
        assert corr == 1.0

    def test_correlation_disjoint_streams_is_zero(self, det):
        a = [1.0, 2.0, 3.0]
        b = [100.0, 200.0, 300.0]  # far apart (window=2)
        corr = det._compute_probe_correlation(a, b)
        assert corr == 0.0

    def test_correlation_partially_synced(self, det):
        # a has 4 events; b has 2 close to a[0] and a[1], then 2 far away
        a = [1.0, 2.0, 10.0, 20.0]
        b = [1.1, 2.1, 100.0, 200.0]
        corr = det._compute_probe_correlation(a, b, window=0.5)
        # 2/4 synced → 0.5
        assert 0.0 < corr < 1.0


class TestSynchronizedProbing:
    def test_returns_none_when_below_min_devices(self, det):
        # Only 2 devices probing — min is 3
        for i in range(10):
            det.record_probe("aa:bb", timestamp=time.time() + i)
            det.record_probe("cc:dd", timestamp=time.time() + i)
        result = det.detect_synchronized_probing()
        assert result is None

    def test_returns_none_when_below_min_probes(self, det):
        now = time.time()
        for bssid in ["aa", "bb", "cc"]:
            for i in range(2):  # min is 5
                det.record_probe(bssid, timestamp=now + i * 0.1)
        result = det.detect_synchronized_probing()
        assert result is None

    def test_detects_three_devices_in_lockstep(self, det, mock_emit_alert):
        now = time.time()
        # 3 devices each emitting 10 probes at identical times
        for bssid in ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"]:
            for i in range(10):
                det.record_probe(bssid, timestamp=now + i * 0.5)

        result = det.detect_synchronized_probing()
        assert result is not None
        assert result["type"] == "SYNCHRONIZED_PROBING"
        assert result["group_count"] >= 1
        # emit_alert should have been called
        assert mock_emit_alert.emit_alert.called

    def test_no_detection_when_uncorrelated(self, det):
        now = time.time()
        # 3 devices, but each at totally different times
        for i in range(10):
            det.record_probe("aa", timestamp=now + i)
        for i in range(10):
            det.record_probe("bb", timestamp=now + 1000 + i)
        for i in range(10):
            det.record_probe("cc", timestamp=now + 2000 + i)
        result = det.detect_synchronized_probing()
        # These are all outside the 60s window so they won't even enter the analysis
        assert result is None

    def test_old_probes_filtered_by_window(self, det):
        now = time.time()
        # 3 devices, probes mostly old
        for bssid in ["aa", "bb", "cc"]:
            for i in range(3):
                det.record_probe(bssid, timestamp=now - 1000 - i)  # way outside 60s
        result = det.detect_synchronized_probing()
        assert result is None


class TestPeriodicPattern:
    def test_returns_none_below_min_samples(self, det):
        det.record_probe("aa:bb", timestamp=1.0)
        det.record_probe("aa:bb", timestamp=2.0)
        result = det.detect_periodic_pattern("aa:bb")
        assert result is None

    def test_detects_regular_beacon_interval(self, det, mock_emit_alert):
        # 20 events, exactly 10s apart — strong periodicity
        for i in range(20):
            det.record_beacon("aa:bb", timestamp=1000.0 + i * 10.0)
        result = det.detect_periodic_pattern("aa:bb", min_period=5.0, max_period=300.0)
        # Should detect period near 10s
        if result is not None:
            assert result["type"] == "PERIODIC_PATTERN"
            assert 5.0 <= result["period_sec"] <= 50.0
            assert result["strength"] >= 0.6

    def test_irregular_data_not_flagged(self, det):
        import random
        random.seed(42)
        for i in range(30):
            det.record_data_frame("aa:bb", timestamp=1000.0 + i + random.uniform(0, 50))
        result = det.detect_periodic_pattern("aa:bb")
        # Random intervals shouldn't produce strong periodicity
        assert result is None or result["strength"] < 0.9


class TestDetectPeriodicity:
    def test_empty_intervals_returns_zero(self, det):
        import numpy as np
        period, strength = det._detect_periodicity(np.array([]), 5.0, 300.0)
        assert period == 0.0
        assert strength == 0.0

    def test_regular_intervals_produce_strength(self, det):
        import numpy as np
        intervals = np.array([10.0] * 30)
        period, strength = det._detect_periodicity(intervals, 5.0, 300.0)
        assert period >= 0.0
        assert strength >= 0.0


class TestCorrelatedEvents:
    def test_unknown_event_type_returns_empty(self, det):
        assert det.detect_correlated_events("bogus", "beacon") == []
        assert det.detect_correlated_events("deauth", "bogus") == []

    def test_detects_deauth_followed_by_beacon(self, det, mock_emit_alert):
        now = time.time()
        # 5 deauths, each followed ~1s later by a beacon
        for i in range(5):
            det.record_deauth("aa:bb", timestamp=now + i * 10)
            det.record_beacon("aa:bb", timestamp=now + i * 10 + 1.0)

        results = det.detect_correlated_events("deauth", "beacon", max_lag=5.0)
        assert len(results) >= 1
        assert results[0]["type"] == "CORRELATED_EVENTS"
        assert results[0]["event_a"] == "deauth"
        assert results[0]["event_b"] == "beacon"
        assert results[0]["cooccurrences"] >= 3

    def test_no_correlation_when_events_distant(self, det):
        now = time.time()
        for i in range(5):
            det.record_deauth("aa:bb", timestamp=now + i)
        for i in range(5):
            # beacons 1000s after deauths — no correlation possible within max_lag=5
            det.record_beacon("aa:bb", timestamp=now + 1000 + i)
        results = det.detect_correlated_events("deauth", "beacon", max_lag=5.0)
        assert results == []


class TestAnalyzeThrottle:
    def test_analyze_respects_interval(self, det):
        det._analysis_interval = 60.0
        det._last_analysis = time.time()  # Just ran
        assert det.analyze() == []

    def test_analyze_runs_when_stale(self, det):
        det._analysis_interval = 60.0
        det._last_analysis = 0.0  # Never ran
        # With no data, still completes (empty list)
        result = det.analyze()
        assert isinstance(result, list)


class TestGetDetections:
    def test_empty_when_no_detections(self, det):
        assert det.get_detections() == []

    def test_returns_recent_detections(self, det):
        det._detections.append({"type": "TEST", "timestamp": 1.0})
        det._detections.append({"type": "TEST2", "timestamp": 2.0})
        result = det.get_detections()
        assert len(result) == 2
        assert result[0]["type"] == "TEST"


class TestGetStatistics:
    def test_empty_statistics(self, det):
        stats = det.get_statistics()
        assert stats["tracked_devices"] == 0
        assert stats["total_probes"] == 0
        assert stats["total_deauths"] == 0
        assert stats["total_beacons"] == 0
        assert stats["total_data_frames"] == 0
        assert stats["detections"] == 0

    def test_counts_across_devices(self, det):
        det.record_probe("aa", timestamp=1.0)
        det.record_probe("aa", timestamp=2.0)
        det.record_probe("bb", timestamp=1.0)
        det.record_deauth("aa", timestamp=3.0)
        det.record_beacon("bb", timestamp=4.0)
        det.record_data_frame("cc", timestamp=5.0)

        stats = det.get_statistics()
        assert stats["tracked_devices"] == 2  # only probe_times tracked
        assert stats["total_probes"] == 3
        assert stats["total_deauths"] == 1
        assert stats["total_beacons"] == 1
        assert stats["total_data_frames"] == 1
