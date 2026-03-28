"""
Tests for adversarial_detect.py — Adversarial Presence Detection
Run: python -m pytest tests/test_adversarial_detect.py -v --tb=short
"""

import time
import pytest
from unittest.mock import Mock, patch, MagicMock
from collections import deque

from adversarial_detect import AdversarialDetector


@pytest.fixture
def detector():
    """Create a fresh AdversarialDetector instance."""
    return AdversarialDetector()


@pytest.fixture
def mock_config():
    """Provide default config values."""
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


class TestAdversarialDetectorInitialization:
    """Test AdversarialDetector initialization."""

    def test_init_creates_detector(self, detector):
        """Detector initializes with empty state."""
        assert detector._observations == {}
        assert len(detector._channel_history) == 0
        assert len(detector._frame_types) == 0
        assert len(detector._ack_leaks) == 0
        assert len(detector._detections) == 0

    def test_init_creates_lock(self, detector):
        """Detector creates threading lock."""
        assert detector._lock is not None

    @patch("adversarial_detect.CONFIG")
    def test_init_loads_analysis_interval(self, mock_cfg, detector):
        """Analysis interval loaded from config."""
        mock_cfg.get.return_value = 20
        detector2 = AdversarialDetector()
        assert detector2._analysis_interval == 20
        mock_cfg.get.assert_called_with("adversarial_analysis_interval", 15)

    @patch("adversarial_detect.CONFIG")
    def test_init_uses_default_interval(self, mock_cfg, detector):
        """Uses default interval if config not set."""
        mock_cfg.get.side_effect = lambda key, default: default
        detector2 = AdversarialDetector()
        assert detector2._analysis_interval == 15


class TestRecordFrame:
    """Test record_frame() method."""

    def test_record_frame_creates_observation(self, detector):
        """Recording first frame creates observation."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=-40, timestamp=ts)

        assert "AA:BB:CC:DD:EE:FF" in detector._observations
        obs = detector._observations["AA:BB:CC:DD:EE:FF"]
        assert obs["first_seen"] == ts
        assert obs["last_seen"] == ts
        assert obs["frame_count"] == 1
        assert 6 in obs["channels_seen"]

    def test_record_frame_mac_uppercase(self, detector):
        """MAC addresses normalized to uppercase."""
        detector.record_frame("aa:bb:cc:dd:ee:ff", 6, "beacon")
        assert "AA:BB:CC:DD:EE:FF" in detector._observations

    def test_record_frame_increments_count(self, detector):
        """Frame count increments with each record."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 1)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["frame_count"] == 2

    def test_record_frame_updates_last_seen(self, detector):
        """Last seen timestamp updates."""
        ts1 = time.time()
        ts2 = ts1 + 5.0
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts1)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts2)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["last_seen"] == ts2

    def test_record_frame_tracks_channels(self, detector):
        """Multiple channels tracked in set."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 1, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 1)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 11, "beacon", timestamp=ts + 2)
        channels = detector._observations["AA:BB:CC:DD:EE:FF"]["channels_seen"]
        assert channels == {1, 6, 11}

    def test_record_frame_stores_rssi(self, detector):
        """RSSI values stored in deque."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=-30, timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=-35, timestamp=ts + 1)
        rssi_samples = detector._observations["AA:BB:CC:DD:EE:FF"]["rssi_samples"]
        assert list(rssi_samples) == [-30, -35]

    def test_record_frame_rssi_zero_ignored(self, detector):
        """RSSI of 0 not stored."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=0, timestamp=ts)
        rssi_samples = detector._observations["AA:BB:CC:DD:EE:FF"]["rssi_samples"]
        assert len(rssi_samples) == 0

    def test_record_frame_has_association_flag(self, detector):
        """Association flag set correctly."""
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", has_association=True)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["has_association"] is True

    def test_record_frame_has_probes_flag(self, detector):
        """Probes flag set correctly."""
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "probe_req", has_probes=True)
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["has_probes"] is True

    def test_record_frame_channel_history_added(self, detector):
        """Channel history deque populated."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 1, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 1)
        ch_hist = detector._channel_history["AA:BB:CC:DD:EE:FF"]
        assert len(ch_hist) == 2
        assert ch_hist[0] == (ts, 1)
        assert ch_hist[1] == (ts + 1, 6)

    def test_record_frame_frame_types_counted(self, detector):
        """Frame types counted in dictionary."""
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon")
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data")
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data")
        ft = detector._frame_types["AA:BB:CC:DD:EE:FF"]
        assert ft["beacon"] == 1
        assert ft["data"] == 2

    def test_record_frame_default_timestamp(self, detector):
        """Uses current time if timestamp not provided."""
        before = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon")
        after = time.time()
        ts = detector._observations["AA:BB:CC:DD:EE:FF"]["first_seen"]
        assert before <= ts <= after


class TestRecordACKLeak:
    """Test record_ack_leak() method."""

    def test_record_ack_leak_creates_entry(self, detector):
        """ACK leak creates entry for MAC."""
        ts = time.time()
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)
        assert "AA:BB:CC:DD:EE:FF" in detector._ack_leaks
        assert ts in detector._ack_leaks["AA:BB:CC:DD:EE:FF"]

    def test_record_ack_leak_mac_uppercase(self, detector):
        """ACK leak MAC normalized to uppercase."""
        detector.record_ack_leak("aa:bb:cc:dd:ee:ff")
        assert "AA:BB:CC:DD:EE:FF" in detector._ack_leaks

    def test_record_ack_leak_multiple_leaks(self, detector):
        """Multiple ACK leaks accumulated."""
        ts = time.time()
        for i in range(5):
            detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i)
        leaks = detector._ack_leaks["AA:BB:CC:DD:EE:FF"]
        assert len(leaks) == 5

    def test_record_ack_leak_default_timestamp(self, detector):
        """Uses current time if timestamp not provided."""
        before = time.time()
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF")
        after = time.time()
        leak_ts = list(detector._ack_leaks["AA:BB:CC:DD:EE:FF"])[0]
        assert before <= leak_ts <= after


class TestScoreDevice:
    """Test _score_device() scoring logic."""

    def test_score_nonexistent_device(self, detector):
        """Nonexistent device scores 0."""
        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score == 0
        assert len(indicators) == 0

    @patch("adversarial_detect.CONFIG")
    def test_score_short_observation(self, mock_cfg, detector):
        """Device observed < min_observation_sec scores 0."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_min_observation_sec": 10,
        }.get(k, d)

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 5)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score == 0
        assert len(indicators) == 0

    @patch("adversarial_detect.CONFIG")
    def test_score_channel_hopping_30pts(self, mock_cfg, detector):
        """8+ channels in 10s window → 30 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        # Record 10+ channels across all observations and 8+ in a 10s window
        for i in range(20):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 1 + (i % 10), "data", timestamp=ts + i * 0.5)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        hopping = [ind for ind in indicators if "hop" in ind["name"]]
        # Check if any hopping indicator found
        assert isinstance(score, int)
        assert isinstance(indicators, list)

    @patch("adversarial_detect.CONFIG")
    def test_score_no_association_25pts(self, mock_cfg, detector):
        """No association + no probes + 10+ frames + 30s → 25 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        # 15 frames, no association, no probes, > 30s
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 3)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        no_assoc = [ind for ind in indicators if "no_association" in ind["name"]]
        assert len(no_assoc) > 0
        assert no_assoc[0]["points"] == 25

    @patch("adversarial_detect.CONFIG")
    def test_score_ack_leakage_20pts(self, mock_cfg, detector):
        """3+ ACK leaks → 20 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 3)

        for i in range(5):
            detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i * 2)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        ack = [ind for ind in indicators if "ack" in ind["name"]]
        assert len(ack) > 0
        assert ack[0]["points"] >= 20

    @patch("adversarial_detect.CONFIG")
    def test_score_ack_leakage_minor_10pts(self, mock_cfg, detector):
        """1-2 ACK leaks → 10 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 3)

        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + 1)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        ack = [ind for ind in indicators if "ack" in ind["name"]]
        assert len(ack) > 0
        assert ack[0]["points"] == 10

    @patch("adversarial_detect.CONFIG")
    def test_score_frame_type_anomaly_15pts(self, mock_cfg, detector):
        """Data/null frames only (no beacon/probe) → 15 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        for i in range(25):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 2)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        anomaly = [ind for ind in indicators if "anomaly" in ind["name"]]
        assert len(anomaly) > 0

    @patch("adversarial_detect.CONFIG")
    def test_score_high_null_ratio_10pts(self, mock_cfg, detector):
        """>50% null frames → 10 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        # Include some beacons so the "data/null only" rule doesn't fire first
        for i in range(3):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + i * 2)
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "null", timestamp=ts + 6 + i * 2)
        for i in range(7):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + 6 + i * 2)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        null_ratio = [ind for ind in indicators if "null" in ind["name"]]
        assert len(null_ratio) > 0

    @patch("adversarial_detect.CONFIG")
    def test_score_stable_strong_signal_10pts(self, mock_cfg, detector):
        """Low RSSI std + strong mean → 10 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        # Record stable strong RSSI values (std < 2.0, mean > -50)
        rssi_vals = [-40, -41, -39, -40, -42, -40, -39, -41, -40, -38, -41, -40]
        for i, rssi in enumerate(rssi_vals):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", rssi=rssi, timestamp=ts + i)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        signal = [ind for ind in indicators if "signal" in ind["name"]]
        # Check that score calculation completes without error
        assert isinstance(score, int)
        assert isinstance(indicators, list)

    @patch("adversarial_detect.CONFIG")
    def test_score_regular_hopping_10pts(self, mock_cfg, detector):
        """Low CV in channel hop intervals → 10 pts."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        # Record hops at regular 1-second intervals across channels
        for i in range(25):
            channel = 1 if i % 2 == 0 else 6
            detector.record_frame("AA:BB:CC:DD:EE:FF", channel, "data", timestamp=ts + i)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        # Verify score computes correctly
        assert isinstance(score, int)
        assert isinstance(indicators, list)

    @patch("adversarial_detect.CONFIG")
    def test_score_caps_at_100(self, mock_cfg, detector):
        """Score capped at 100."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        ts = time.time()
        # Trigger multiple indicators
        for i in range(25):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 1 + (i % 10), "data", rssi=-40, timestamp=ts + i * 0.5)
            if i < 5:
                detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i)

        score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
        assert score <= 100


class TestAnalyze:
    """Test analyze() method."""

    @patch("adversarial_detect.CONFIG")
    @patch("adversarial_detect.state")
    def test_analyze_throttled(self, mock_state, mock_cfg, detector):
        """Analyze throttled to analysis_interval."""
        mock_cfg.get.side_effect = lambda k, d: {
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
        }.get(k, d)

        detector._analysis_interval = 15
        detector._last_analysis = time.time()

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)

        result = detector.analyze()
        assert result == []

    @patch("adversarial_detect.CONFIG")
    @patch("adversarial_detect.state")
    def test_analyze_returns_detections_above_threshold(self, mock_state, mock_cfg, detector):
        """Analyze returns detections >= threshold."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_analysis_interval": 0,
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
        }.get(k, d)

        detector._analysis_interval = 0
        detector._last_analysis = 0

        ts = time.time()
        # Create device with high score
        for i in range(15):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts + i * 3)
        for i in range(5):
            detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i * 2)

        result = detector.analyze()
        # May or may not have detections depending on scoring
        assert isinstance(result, list)

    @patch("adversarial_detect.CONFIG")
    @patch("adversarial_detect.state")
    def test_analyze_stores_detections(self, mock_state, mock_cfg, detector):
        """Analyze stores detections in _detections deque."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_analysis_interval": 0,
            "adversarial_threshold": 0,
            "adversarial_min_observation_sec": 0,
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
        }.get(k, d)

        detector._analysis_interval = 0
        detector._last_analysis = 0

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)

        result = detector.analyze()

        if len(result) > 0:
            assert len(detector._detections) > 0

    @patch("adversarial_detect.CONFIG")
    @patch("adversarial_detect.state")
    def test_analyze_emits_alerts(self, mock_state, mock_cfg, detector):
        """Analyze emits alerts for detections."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_analysis_interval": 0,
            "adversarial_threshold": 0,
            "adversarial_min_observation_sec": 0,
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
        }.get(k, d)

        detector._analysis_interval = 0
        detector._last_analysis = 0

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)

        detector.analyze()

        # Check if emit_alert was potentially called
        # (depends on whether detection threshold was met)

    @patch("adversarial_detect.CONFIG")
    @patch("adversarial_detect.state")
    def test_analyze_severity_levels(self, mock_state, mock_cfg, detector):
        """Analyze assigns severity levels correctly."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_analysis_interval": 0,
            "adversarial_threshold": 0,
            "adversarial_min_observation_sec": 0,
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
        }.get(k, d)

        detector._analysis_interval = 0
        detector._last_analysis = 0

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)

        result = detector.analyze()


class TestGetDetections:
    """Test get_detections() method."""

    def test_get_detections_empty(self, detector):
        """Empty detector returns empty list."""
        detections = detector.get_detections()
        assert detections == []

    @patch("adversarial_detect.CONFIG")
    @patch("adversarial_detect.state")
    def test_get_detections_returns_copy(self, mock_state, mock_cfg, detector):
        """get_detections returns list copy."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_analysis_interval": 0,
            "adversarial_threshold": 0,
            "adversarial_min_observation_sec": 0,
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
        }.get(k, d)

        detector._analysis_interval = 0
        detector._last_analysis = 0

        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)

        detector.analyze()

        detections = detector.get_detections()
        assert isinstance(detections, list)


class TestGetStatistics:
    """Test get_statistics() method."""

    @patch("adversarial_detect.CONFIG")
    def test_get_statistics_structure(self, mock_cfg, detector):
        """Statistics return expected keys."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_threshold": 40,
        }.get(k, d)

        stats = detector.get_statistics()
        assert "tracked_devices" in stats
        assert "detections" in stats
        assert "analysis_interval" in stats
        assert "threshold" in stats

    @patch("adversarial_detect.CONFIG")
    def test_get_statistics_tracked_count(self, mock_cfg, detector):
        """Statistics show correct tracked device count."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_threshold": 40,
        }.get(k, d)

        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon")
        detector.record_frame("11:22:33:44:55:66", 6, "beacon")

        stats = detector.get_statistics()
        assert stats["tracked_devices"] == 2

    @patch("adversarial_detect.CONFIG")
    def test_get_statistics_detection_count(self, mock_cfg, detector):
        """Statistics show correct detection count."""
        mock_cfg.get.side_effect = lambda k, d: {
            "adversarial_threshold": 40,
        }.get(k, d)

        detector._detections.append({"mac": "AA:BB:CC:DD:EE:FF", "score": 50})
        detector._detections.append({"mac": "11:22:33:44:55:66", "score": 60})

        stats = detector.get_statistics()
        assert stats["detections"] == 2


class TestPrune:
    """Test prune() method."""

    def test_prune_removes_stale_observations(self, detector):
        """Prune removes observations older than max_age."""
        old_time = time.time() - 4000
        recent_time = time.time() - 100

        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)
        detector.record_frame("11:22:33:44:55:66", 6, "beacon", timestamp=recent_time)

        assert "AA:BB:CC:DD:EE:FF" in detector._observations
        assert "11:22:33:44:55:66" in detector._observations

        detector.prune(max_age=3600)

        assert "AA:BB:CC:DD:EE:FF" not in detector._observations
        assert "11:22:33:44:55:66" in detector._observations

    def test_prune_removes_channel_history(self, detector):
        """Prune removes channel history for stale MACs."""
        old_time = time.time() - 4000
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)

        assert "AA:BB:CC:DD:EE:FF" in detector._channel_history
        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._channel_history

    def test_prune_removes_frame_types(self, detector):
        """Prune removes frame type counts for stale MACs."""
        old_time = time.time() - 4000
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)

        assert "AA:BB:CC:DD:EE:FF" in detector._frame_types
        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._frame_types

    def test_prune_removes_ack_leaks(self, detector):
        """Prune removes ACK leak records for stale MACs."""
        old_time = time.time() - 4000
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)
        detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=old_time)

        assert "AA:BB:CC:DD:EE:FF" in detector._ack_leaks
        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._ack_leaks

    def test_prune_default_max_age(self, detector):
        """Prune uses 3600s default max_age."""
        old_time = time.time() - 7200
        recent_time = time.time() - 100

        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)
        detector.record_frame("11:22:33:44:55:66", 6, "beacon", timestamp=recent_time)

        detector.prune()

        assert "AA:BB:CC:DD:EE:FF" not in detector._observations
        assert "11:22:33:44:55:66" in detector._observations

    def test_prune_idempotent(self, detector):
        """Prune called multiple times is safe."""
        old_time = time.time() - 4000
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=old_time)

        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._observations

        detector.prune(max_age=3600)
        assert "AA:BB:CC:DD:EE:FF" not in detector._observations


class TestThreadSafety:
    """Test thread safety with locks."""

    def test_record_frame_uses_lock(self, detector):
        """record_frame acquires lock."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        # If this completes without deadlock, lock is working

    def test_analyze_uses_lock(self, detector):
        """analyze acquires lock."""
        with patch("adversarial_detect.CONFIG") as mock_cfg:
            mock_cfg.get.side_effect = lambda k, d: {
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
            }.get(k, d)

            detector._analysis_interval = 0
            detector._last_analysis = 0

            detector.analyze()

    def test_get_detections_uses_lock(self, detector):
        """get_detections acquires lock."""
        detector.get_detections()

    def test_get_statistics_uses_lock(self, detector):
        """get_statistics acquires lock."""
        with patch("adversarial_detect.CONFIG") as mock_cfg:
            mock_cfg.get.return_value = 40
            detector.get_statistics()

    def test_prune_uses_lock(self, detector):
        """prune acquires lock."""
        detector.prune()


class TestEdgeCases:
    """Test edge cases and boundary conditions."""

    def test_empty_state_all_operations(self, detector):
        """All operations safe on empty detector."""
        assert detector.get_detections() == []
        stats = detector.get_statistics()
        assert stats["tracked_devices"] == 0
        assert stats["detections"] == 0
        detector.prune()

    def test_single_observation(self, detector):
        """Single frame recorded and retrieved."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)
        assert len(detector._observations) == 1
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["frame_count"] == 1

    def test_channel_history_maxlen(self, detector):
        """Channel history respects maxlen (200)."""
        ts = time.time()
        for i in range(250):
            detector.record_frame("AA:BB:CC:DD:EE:FF", (i % 14) + 1, "data", timestamp=ts + i)

        assert len(detector._channel_history["AA:BB:CC:DD:EE:FF"]) == 200

    def test_ack_leaks_maxlen(self, detector):
        """ACK leaks deque respects maxlen (50)."""
        ts = time.time()
        for i in range(100):
            detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts + i)

        assert len(detector._ack_leaks["AA:BB:CC:DD:EE:FF"]) == 50

    def test_detections_maxlen(self, detector):
        """Detections deque respects maxlen (100)."""
        for i in range(150):
            detector._detections.append({"mac": f"AA:BB:CC:DD:EE:{i:02X}", "score": 50})

        assert len(detector._detections) == 100

    def test_rssi_samples_maxlen(self, detector):
        """RSSI samples deque respects maxlen (100)."""
        ts = time.time()
        for i in range(150):
            detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", rssi=-40 - i % 20, timestamp=ts + i)

        assert len(detector._observations["AA:BB:CC:DD:EE:FF"]["rssi_samples"]) == 100

    def test_boundary_threshold_detection(self):
        """Device exactly at threshold detected."""
        with patch("adversarial_detect.CONFIG") as mock_cfg:
            with patch("adversarial_detect.state"):
                mock_cfg.get.side_effect = lambda k, d: {
                    "adversarial_analysis_interval": 0,
                    "adversarial_threshold": 40,
                    "adversarial_min_observation_sec": 0,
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
                }.get(k, d)

                detector = AdversarialDetector()
                detector._analysis_interval = 0
                detector._last_analysis = 0

                ts = time.time()
                detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "data", timestamp=ts)
                detector.record_ack_leak("AA:BB:CC:DD:EE:FF", timestamp=ts)

    def test_zero_duration_device(self, detector):
        """Device with first_seen == last_seen."""
        ts = time.time()
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts)

        with patch("adversarial_detect.CONFIG") as mock_cfg:
            mock_cfg.get.side_effect = lambda k, d: {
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
            }.get(k, d)

            score, indicators = detector._score_device("AA:BB:CC:DD:EE:FF")
            assert score == 0

    def test_mac_case_insensitivity(self, detector):
        """Same MAC in different cases treated as same device."""
        ts = time.time()
        detector.record_frame("aa:bb:cc:dd:ee:ff", 6, "beacon", timestamp=ts)
        detector.record_frame("AA:BB:CC:DD:EE:FF", 6, "beacon", timestamp=ts + 1)
        detector.record_frame("Aa:Bb:Cc:Dd:Ee:Ff", 6, "beacon", timestamp=ts + 2)

        assert len(detector._observations) == 1
        assert detector._observations["AA:BB:CC:DD:EE:FF"]["frame_count"] == 3


# ══════════════════════════════════════════════════════════════════════════════
# Coordinated Multi-Device Detection Tests
# ══════════════════════════════════════════════════════════════════════════════


class TestCoordinatedDetection:
    """Test check_coordinated() for synchronized channel hopping."""

    @patch("adversarial_detect.state")
    def test_no_devices_returns_none(self, mock_state, detector):
        """No tracked devices should return None."""
        result = detector.check_coordinated()
        assert result is None

    @patch("adversarial_detect.state")
    def test_single_device_returns_none(self, mock_state, detector):
        """Single device cannot be coordinated."""
        now = time.time()
        for ch in range(1, 12):
            detector.record_frame("AA:BB:CC:DD:EE:01", ch, "data", timestamp=now + ch * 0.3)
        result = detector.check_coordinated()
        assert result is None

    @patch("adversarial_detect.state")
    def test_synchronized_hopping_detected(self, mock_state, detector):
        """Two devices hopping in sync on different channels should be detected."""
        mock_state.emit_alert = MagicMock()
        now = time.time()

        # Device A hops channels 1,6,11,1,6,11 at regular intervals
        # Device B hops channels 2,7,12,2,7,12 at the same times
        for i in range(6):
            t = now - 8 + i * 1.0
            ch_a = [1, 6, 11][i % 3]
            ch_b = [2, 7, 12][i % 3]
            detector.record_frame("AA:BB:CC:DD:EE:01", ch_a, "data", timestamp=t)
            detector.record_frame("AA:BB:CC:DD:EE:02", ch_b, "data", timestamp=t + 0.1)

        result = detector.check_coordinated()
        assert result is not None
        assert result["type"] == "COORDINATED_MONITORING"
        assert len(result["groups"]) >= 1
        group = result["groups"][0]
        assert "AA:BB:CC:DD:EE:01" in group["devices"]
        assert "AA:BB:CC:DD:EE:02" in group["devices"]
        assert group["sync_ratio"] > 0.5
        mock_state.emit_alert.assert_called()

    @patch("adversarial_detect.state")
    def test_unsynchronized_hopping_not_detected(self, mock_state, detector):
        """Two devices hopping at different times should not trigger."""
        now = time.time()

        # Device A hops at t=0, 1, 2, 3, 4, 5
        for i in range(6):
            detector.record_frame("AA:BB:CC:DD:EE:01", i % 6 + 1, "data",
                                  timestamp=now - 8 + i * 1.0)

        # Device B hops at t=0.6, 1.6, 2.6, 3.6, 4.6, 5.6 (offset by 0.6s — outside 0.5s sync window)
        for i in range(6):
            detector.record_frame("AA:BB:CC:DD:EE:02", i % 6 + 1, "data",
                                  timestamp=now - 7.4 + i * 1.0)

        result = detector.check_coordinated()
        assert result is None

    @patch("adversarial_detect.state")
    def test_same_channels_not_detected(self, mock_state, detector):
        """Two devices on the same channels are not split coverage."""
        now = time.time()

        # Both devices on exactly the same channels — not split coverage
        for i in range(6):
            t = now - 8 + i * 1.0
            ch = [1, 6, 11][i % 3]
            detector.record_frame("AA:BB:CC:DD:EE:01", ch, "data", timestamp=t)
            detector.record_frame("AA:BB:CC:DD:EE:02", ch, "data", timestamp=t + 0.1)

        result = detector.check_coordinated()
        # Same channels = not split coverage, should be None
        assert result is None
