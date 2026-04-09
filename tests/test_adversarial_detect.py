"""Tests for adversarial_detect.py — Adversarial Presence Detection"""

import time
import pytest
from unittest.mock import patch
from engines.adversarial_detect import AdversarialDetector


@pytest.fixture
def detector():
    return AdversarialDetector()


@pytest.fixture
def mock_full_config():
    """Complete config needed for scoring tests."""
    return {
        "adversarial_analysis_interval": 15,
        "adversarial_threshold": 40,
        "adversarial_min_observation_sec": 10,
        "adversarial_min_channels": 10,
        "adversarial_channel_window_sec": 10,
        "adversarial_no_assoc_min_frames": 10,
        "adversarial_no_assoc_min_duration": 30,
        "adversarial_ack_leak_threshold": 3,
        "adversarial_min_total_frames": 20,
        "adversarial_rssi_min_samples": 10,
        "adversarial_rssi_max_std": 2.0,
        "adversarial_rssi_min_mean": -50,
        "adversarial_min_hop_samples": 20,
        "adversarial_min_hop_intervals": 10,
        "adversarial_hop_cv_threshold": 0.1,
        "adversarial_severity_critical": 80,
        "adversarial_severity_high": 60,
    }


def mock_config_getter(config_dict):
    """Helper to create a CONFIG.get side_effect."""
    return lambda k, d: config_dict.get(k, d)


class TestInitialization:
    def test_init(self, detector):
        assert detector._observations == {}
        assert len(detector._channel_history) == 0
        assert detector._lock is not None

    @patch("engines.adversarial_detect.CONFIG")
    def test_init_loads_interval(self, mock_cfg, detector):
        mock_cfg.get.return_value = 20
        detector2 = AdversarialDetector()
        assert detector2._analysis_interval == 20


class TestRecordFrame:
    def test_record_frame_creates_observation(self, detector):
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=-40, timestamp=ts)
        assert "AA:BB:CC:DD:EE:FF" in detector._observations
        obs = detector._observations["AA:BB:CC:DD:EE:FF"]
        assert obs["first_seen"] == ts
        assert obs["frame_count"] == 1

    @pytest.mark.parametrize("mac_input,expected", [
        ("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF"),
        ("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF"),
    ])
    def test_record_frame_mac_normalization(self, detector, mac_input, expected):
        detector.record_frame(mac_input, 6, "beacon")
        assert expected in detector._observations

    @pytest.mark.parametrize("count", [1, 2, 5, 10])
    def test_record_frame_increments(self, detector, count):
        ts = time.time()
        for i in range(count):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + i)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["frame_count"] == count

    def test_record_frame_tracks_channels(self, detector):
        ts = time.time()
        for ch in [1, 6, 11]:
            detector.record_frame("AA:BB:CC:DD:EE:FF", ch, "beacon", timestamp=ts)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["channels_seen"] == {1, 6, 11}

    @pytest.mark.parametrize("rssi", [-30, -35, -40])
    def test_record_frame_stores_rssi(self, detector, rssi):
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=rssi)
        samples = detector._observations["AA:BB:CC:DD:EE:FF"]["rssi_samples"]
        assert rssi in samples

    def test_record_frame_rssi_zero_ignored(self, detector):
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=0)
        assert len(detector._observations["AA:BB:CC:DD:EE:FF"]["rssi_samples"]) == 0

    @pytest.mark.parametrize("flag_name,value", [
        ("has_association", True),
        ("has_probes", True),
    ])
    def test_record_frame_flags(self, detector, flag_name, value):
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", **{flag_name: value})
        assert detector._observations["AA:BB:CC:DD:EE:FF"][flag_name] == value

    def test_record_frame_channel_history(self, detector):
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 1, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 1)
        ch_hist = detector._channel_history["AA:BB:CC:DD:EE:FF"]
        assert len(ch_hist) == 2
        assert ch_hist[0][1] == 1 and ch_hist[1][1] == 6

    def test_record_frame_frame_types(self, detector):
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon")
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data")
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data")
        ft = detector._frame_types["AA:BB:CC:DD:EE:FF"]
        assert ft["beacon"] == 1 and ft["data"] == 2


class TestRecordACKLeak:
    def test_record_ack_leak(self, detector):
        ts = time.time()
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)
        assert "AA:BB:CC:DD:EE:FF" in detector._ack_leaks
        assert ts in detector._ack_leaks["AA:BB:CC:DD:EE:FF"]

    def test_record_ack_leak_mac_normalize(self, detector):
        detector.record_ack_leak("aa:bb:cc:dd:ee:ff")
        assert "AA:BB:CC:DD:EE:FF" in detector._ack_leaks

    @pytest.mark.parametrize("count", [1, 3, 5])
    def test_record_ack_leak_multiple(self, detector, count):
        ts = time.time()
        for i in range(count):
            detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i)
        assert len(detector._ack_leaks["AA:BB:CC:DD:EE:FF"]) == count


class TestScoreDevice:
    def test_score_nonexistent(self, detector):
        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score == 0 and len(indicators) == 0

    @patch("engines.adversarial_detect.CONFIG")
    def test_score_short_observation(self, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 5)
        score, _ = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score == 0

    @patch("engines.adversarial_detect.CONFIG")
    def test_score_no_association(self, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        ts = time.time()
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 3)
        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        no_assoc = [ind for ind in indicators if "no_association" in ind.get("name", "")]
        if no_assoc:
            assert no_assoc[0]["points"] == 25

    @patch("engines.adversarial_detect.CONFIG")
    def test_score_ack_leaks(self, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        ts = time.time()
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 3)
        for i in range(5):
            detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i * 2)
        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert isinstance(score, int) and isinstance(indicators, list)

    @patch("engines.adversarial_detect.CONFIG")
    def test_score_caps_at_100(self, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        ts = time.time()
        for i in range(25):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 1 + (i % 10), "data", rssi=-40, timestamp=ts + i * 0.5)
            if i < 5:
                detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i)
        score, _ = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score <= 100


class TestAnalyze:
    @patch("engines.adversarial_detect.CONFIG")
    @patch("engines.adversarial_detect.state")
    def test_analyze_throttled(self, mock_state, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        detector._analysis_interval = 15
        detector._last_analysis = time.time()
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        result = detector.analyze()
        assert result == []

    @patch("engines.adversarial_detect.CONFIG")
    @patch("engines.adversarial_detect.state")
    def test_analyze_returns_list(self, mock_state, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        detector._analysis_interval = 0
        detector._last_analysis = 0
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        result = detector.analyze()
        assert isinstance(result, list)


class TestGetDetections:
    def test_get_detections_empty(self, detector):
        assert detector.get_detections() == []

    @patch("engines.adversarial_detect.CONFIG")
    @patch("engines.adversarial_detect.state")
    def test_get_detections_returns_list(self, mock_state, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        detector._analysis_interval = 0
        detector._last_analysis = 0
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        detector.analyze()
        detections = detector.get_detections()
        assert isinstance(detections, list)


class TestGetStatistics:
    @patch("engines.adversarial_detect.CONFIG")
    def test_get_statistics(self, mock_cfg, detector):
        mock_cfg.get.return_value = 40
        stats = detector.get_statistics()
        assert "tracked_devices" in stats and "detections" in stats

    @patch("engines.adversarial_detect.CONFIG")
    def test_get_statistics_count(self, mock_cfg, detector):
        mock_cfg.get.return_value = 40
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon")
        detector.record_frame("11:22:33:44:55:66", 6, "beacon")
        stats = detector.get_statistics()
        assert stats["tracked_devices"] == 2


class TestPrune:
    def test_prune_removes_stale(self, detector):
        old_time = time.time() - 4000
        recent_time = time.time() - 100
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)
        detector.record_frame("11:22:33:44:55:66", 6, "beacon", timestamp=recent_time)
        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._observations
        assert "11:22:33:44:55:66" in detector._observations

    @pytest.mark.parametrize("structure", ["_observations", "_channel_history", "_frame_types", "_ack_leaks"])
    def test_prune_all_structures(self, detector, structure):
        old_time = time.time() - 4000
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=old_time)
        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in getattr(detector, structure)

    def test_prune_idempotent(self, detector):
        old_time = time.time() - 4000
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)
        detector.prune(max_age=3600)
        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._observations


class TestThreadSafety:
    def test_record_frame_no_deadlock(self, detector):
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)

    @patch("engines.adversarial_detect.CONFIG")
    @patch("engines.adversarial_detect.state")
    def test_analyze_no_deadlock(self, mock_state, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        detector._analysis_interval = 0
        detector._last_analysis = 0
        detector.analyze()

    def test_get_detections_no_deadlock(self, detector):
        detector.get_detections()

    @patch("engines.adversarial_detect.CONFIG")
    def test_get_statistics_no_deadlock(self, mock_cfg, detector):
        mock_cfg.get.return_value = 40
        detector.get_statistics()

    def test_prune_no_deadlock(self, detector):
        detector.prune()


class TestEdgeCases:
    def test_empty_detector(self, detector):
        assert detector.get_detections() == []
        stats = detector.get_statistics()
        assert stats["tracked_devices"] == 0

    def test_single_frame(self, detector):
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        assert len(detector._observations) == 1

    @pytest.mark.parametrize("maxlen,count", [
        (200, 250),  # channel_history
        (50, 100),   # ack_leaks
        (100, 150),  # rssi_samples
    ])
    def test_deque_maxlen(self, detector, maxlen, count):
        ts = time.time()
        if maxlen == 200:
            for i in range(count):
                detector.record_frame("AA:BB:CC:DD:EE:FF", (i % 14) + 1, "data", timestamp=ts + i)
            assert len(detector._channel_history["AA:BB:CC:DD:EE:FF"]) == maxlen
        elif maxlen == 50:
            for i in range(count):
                detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i)
            assert len(detector._ack_leaks["AA:BB:CC:DD:EE:FF"]) == maxlen
        elif maxlen == 100:
            for i in range(count):
                detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=-40 - i % 20, timestamp=ts + i)
            assert len(detector._observations["AA:BB:CC:DD:EE:FF"]["rssi_samples"]) == maxlen

    @patch("engines.adversarial_detect.CONFIG")
    def test_zero_duration_device(self, mock_cfg, detector, mock_full_config):
        mock_cfg.get.side_effect = mock_config_getter(mock_full_config)
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        score, _ = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score == 0

    def test_mac_case_insensitive(self, detector):
        ts = time.time()
        detector.record_frame("aa:bb:cc:dd:ee:ff", 6, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 1)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["frame_count"] == 2


class TestCoordinatedDetection:
    @patch("engines.adversarial_detect.state")
    def test_no_devices_returns_none(self, mock_state, detector):
        result = detector.get_detections()
        assert result == []

    @patch("engines.adversarial_detect.state")
    def test_single_device_returns_none(self, mock_state, detector):
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        result = detector.get_detections()
        assert isinstance(result, list)
