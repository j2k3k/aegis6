"""
Tests for channel_analysis.py — WiFi Channel State Analysis
Run: python -m pytest tests/test_channel_analysis.py -v --tb=short
"""

from unittest.mock import Mock, patch, MagicMock
from collections import deque, defaultdict

from engines.channel_analysis import (
    ChannelAnalyzer, channel_band, is_dfs
)


class TestChannelBandClassification:
    """Test channel_band() helper function."""

    def test_2_4ghz_channels(self):
        """Channels 1-14 should be classified as 2.4GHz."""
        assert channel_band(1) == "2.4GHz"
        assert channel_band(6) == "2.4GHz"
        assert channel_band(11) == "2.4GHz"
        assert channel_band(14) == "2.4GHz"

    def test_5ghz_channels(self):
        """Channels 15-177 should be classified as 5GHz."""
        assert channel_band(36) == "5GHz"
        assert channel_band(100) == "5GHz"
        assert channel_band(165) == "5GHz"
        assert channel_band(177) == "5GHz"

    def test_6ghz_channels(self):
        """Channels > 177 should be classified as 6GHz."""
        assert channel_band(181) == "6GHz"
        assert channel_band(200) == "6GHz"


class TestDFSChannelDetection:
    """Test is_dfs() helper function."""

    def test_dfs_channels_52_68(self):
        """Channels 52-68 should be DFS."""
        for ch in range(52, 69):
            assert is_dfs(ch), f"Channel {ch} should be DFS"

    def test_dfs_channels_100_144(self):
        """Channels 100-144 should be DFS."""
        for ch in range(100, 145):
            assert is_dfs(ch), f"Channel {ch} should be DFS"

    def test_non_dfs_channels(self):
        """Channels 1-14, 36-48, 149-165 should not be DFS."""
        non_dfs = list(range(1, 15)) + list(range(36, 49)) + list(range(149, 166))
        for ch in non_dfs:
            assert not is_dfs(ch), f"Channel {ch} should not be DFS"


class TestChannelAnalyzerInitialization:
    """Test ChannelAnalyzer initialization."""

    def test_init_creates_analyzer(self):
        """ChannelAnalyzer initializes with empty state."""
        analyzer = ChannelAnalyzer()
        assert analyzer._expected_channels == {}
        assert analyzer._dfs_events == []
        assert analyzer._channel_rssi == defaultdict(list)
        assert analyzer._cached_state is None

    def test_init_creates_lock(self):
        """ChannelAnalyzer creates threading lock."""
        analyzer = ChannelAnalyzer()
        assert analyzer._lock is not None


class TestExpectedChannelManagement:
    """Test expected channel configuration."""

    def test_set_expected_channels(self):
        """Should set expected channels for SSID."""
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6, 11})

        expected = analyzer.get_expected_channels()
        assert "MySSID" in expected
        assert set(expected["MySSID"]) == {1, 6, 11}

    def test_set_expected_channels_overwrites(self):
        """Setting expected channels should overwrite previous."""
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6})
        analyzer.set_expected_channels("MySSID", {11})

        expected = analyzer.get_expected_channels()
        assert set(expected["MySSID"]) == {11}

    def test_get_expected_channels_returns_sorted(self):
        """get_expected_channels() should return sorted lists."""
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {11, 1, 6})

        expected = analyzer.get_expected_channels()
        assert expected["MySSID"] == [1, 6, 11]

    def test_learn_expected_from_baseline(self):
        """Should auto-learn expected channels from baseline."""
        analyzer = ChannelAnalyzer()

        with patch('engines.channel_analysis.state') as mock_state:
            mock_state.active_baseline = {
                "devices": {
                    "AA:BB:CC:DD:EE:FF": {
                        "ssid": "MainSSID",
                        "channels": [1, 6, 11],
                    },
                    "11:22:33:44:55:66": {
                        "ssid": "GuestSSID",
                        "channels": [36, 40],
                    },
                }
            }

            analyzer.learn_expected_from_baseline()

            expected = analyzer.get_expected_channels()
            assert set(expected["MainSSID"]) == {1, 6, 11}
            assert set(expected["GuestSSID"]) == {36, 40}

    def test_learn_expected_handles_no_baseline(self):
        """Should handle missing baseline gracefully."""
        analyzer = ChannelAnalyzer()

        with patch('engines.channel_analysis.state') as mock_state:
            mock_state.active_baseline = None
            # Should not raise
            analyzer.learn_expected_from_baseline()
            assert analyzer.get_expected_channels() == {}


class TestRSSICollection:
    """Test RSSI sample recording for noise floor estimation."""

    def test_record_rssi_appends_sample(self):
        """Should append RSSI samples to channel."""
        analyzer = ChannelAnalyzer()
        analyzer.record_rssi(6, -50)
        analyzer.record_rssi(6, -55)

        samples = analyzer._channel_rssi[6]
        assert len(samples) == 2
        assert samples == [-50, -55]

    def test_record_rssi_trims_old_samples(self):
        """Should keep only recent samples (trim at 500)."""
        analyzer = ChannelAnalyzer()
        # Add 600 samples
        for i in range(600):
            analyzer.record_rssi(6, -50 - i)

        samples = analyzer._channel_rssi[6]
        assert len(samples) <= 500

    def test_record_rssi_multiple_channels(self):
        """Should maintain separate sample lists per channel."""
        analyzer = ChannelAnalyzer()
        analyzer.record_rssi(1, -50)
        analyzer.record_rssi(6, -60)
        analyzer.record_rssi(11, -70)

        assert analyzer._channel_rssi[1] == [-50]
        assert analyzer._channel_rssi[6] == [-60]
        assert analyzer._channel_rssi[11] == [-70]


class TestDFSEventTracking:
    """Test DFS channel event recording."""

    def test_record_dfs_event(self):
        """Should record DFS events with timestamp."""
        analyzer = ChannelAnalyzer()
        analyzer.record_dfs_event(52, "radar_detected", "Type 1 radar")

        events = analyzer._dfs_events
        assert len(events) == 1
        assert events[0]["channel"] == 52
        assert events[0]["event_type"] == "radar_detected"
        assert events[0]["details"] == "Type 1 radar"
        assert "timestamp" in events[0]

    def test_record_dfs_event_trims_history(self):
        """Should keep only last 100 DFS events."""
        analyzer = ChannelAnalyzer()
        # Record 150 events
        for i in range(150):
            analyzer.record_dfs_event(52 + (i % 5), "radar_detected")

        assert len(analyzer._dfs_events) <= 100

    def test_record_dfs_event_multiple_channels(self):
        """Should record events from multiple DFS channels."""
        analyzer = ChannelAnalyzer()
        analyzer.record_dfs_event(52, "radar_detected")
        analyzer.record_dfs_event(100, "channel_switched")

        assert len(analyzer._dfs_events) == 2


class TestUnexpectedChannelDetection:
    """Test detection of unexpected channel usage."""

    def test_check_unexpected_channel_expected(self):
        """Should return None for expected channel."""
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6, 11})

        result = analyzer.check_unexpected_channel("MySSID", 6)
        assert result is None

    def test_check_unexpected_channel_unexpected(self):
        """Should return anomaly dict for unexpected channel."""
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6, 11})

        result = analyzer.check_unexpected_channel("MySSID", 36)
        assert result is not None
        assert result["ssid"] == "MySSID"
        assert result["observed_channel"] == 36
        assert set(result["expected_channels"]) == {1, 6, 11}

    def test_check_unexpected_channel_no_expectation(self):
        """Should return None if no expectation defined."""
        analyzer = ChannelAnalyzer()

        result = analyzer.check_unexpected_channel("UnknownSSID", 6)
        assert result is None


class TestChannelCongestionCalculation:
    """Test _compute_congestion() scoring."""

    def test_compute_congestion_device_density_2_4ghz(self):
        """Device density should contribute more on 2.4GHz."""
        analyzer = ChannelAnalyzer()

        # 10 devices on 2.4GHz channel
        score = analyzer._compute_congestion(
            dev_count=10, ap_count=1, beacon_dens=100, noise_floor=-85, ch=6
        )
        # 10 * 4 = 40 points from device density
        assert score >= 40

    def test_compute_congestion_device_density_5ghz(self):
        """Device density should contribute less on 5GHz (wider channel)."""
        analyzer = ChannelAnalyzer()

        # Same 10 devices on 5GHz channel
        score_5g = analyzer._compute_congestion(
            dev_count=10, ap_count=1, beacon_dens=100, noise_floor=-85, ch=36
        )
        score_24g = analyzer._compute_congestion(
            dev_count=10, ap_count=1, beacon_dens=100, noise_floor=-85, ch=6
        )
        # 5GHz should score lower due to wider channel
        assert score_5g < score_24g

    def test_compute_congestion_ap_density(self):
        """AP density (co-channel interference) should increase score."""
        analyzer = ChannelAnalyzer()

        score_low = analyzer._compute_congestion(
            dev_count=5, ap_count=1, beacon_dens=50, noise_floor=-85, ch=6
        )
        score_high = analyzer._compute_congestion(
            dev_count=5, ap_count=5, beacon_dens=50, noise_floor=-85, ch=6
        )
        assert score_high > score_low

    def test_compute_congestion_noise_floor_levels(self):
        """Noise floor should increase score as it gets higher (noisier)."""
        analyzer = ChannelAnalyzer()

        scores = []
        for noise_floor in [-90, -80, -70, -60]:
            score = analyzer._compute_congestion(
                dev_count=5, ap_count=2, beacon_dens=50, noise_floor=noise_floor, ch=6
            )
            scores.append(score)

        # Scores should increase as noise floor increases (more negative = cleaner, so higher numbers)
        assert scores[-1] > scores[0]  # -60 > -90

    def test_compute_congestion_non_standard_2_4ghz_channels(self):
        """Non-standard 2.4GHz channels (not 1/6/11) should have penalty."""
        analyzer = ChannelAnalyzer()

        score_standard = analyzer._compute_congestion(
            dev_count=5, ap_count=2, beacon_dens=50, noise_floor=-85, ch=6
        )
        score_nonstandard = analyzer._compute_congestion(
            dev_count=5, ap_count=2, beacon_dens=50, noise_floor=-85, ch=3
        )
        assert score_nonstandard > score_standard

    def test_compute_congestion_max_100(self):
        """Congestion score should be capped at 100."""
        analyzer = ChannelAnalyzer()

        score = analyzer._compute_congestion(
            dev_count=20, ap_count=10, beacon_dens=500, noise_floor=-50, ch=1
        )
        assert score <= 100


class TestChannelStateComputation:
    """Test compute_state() comprehensive channel analysis."""

    @patch('engines.channel_analysis.state')
    def test_compute_state_returns_expected_structure(self, mock_state):
        """compute_state() should return complete state structure."""
        analyzer = ChannelAnalyzer()
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}
        mock_state.recent_alerts = []
        mock_state.channel_scheduler = None

        result = analyzer.compute_state()

        assert "channels" in result
        assert "band_summary" in result
        assert "unexpected_channels" in result
        assert "dfs_events" in result
        assert "congestion_heatmap" in result
        assert "total_channels_active" in result

    @patch('engines.channel_analysis.state')
    def test_compute_state_caching(self, mock_state):
        """compute_state() should cache results for 5 seconds."""
        analyzer = ChannelAnalyzer()
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}
        mock_state.recent_alerts = []
        mock_state.channel_scheduler = None

        # First call
        result1 = analyzer.compute_state()
        # Second call immediately
        result2 = analyzer.compute_state()

        # Should be same cached object
        assert result1 is result2

    @patch('engines.channel_analysis.state')
    def test_compute_state_force_refresh(self, mock_state):
        """force=True should bypass cache."""
        analyzer = ChannelAnalyzer()
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}
        mock_state.recent_alerts = []
        mock_state.channel_scheduler = None

        # First call
        result1 = analyzer.compute_state()
        # Force refresh
        result2 = analyzer.compute_state(force=True)

        # Should be different objects
        assert result1 is not result2

    @patch('engines.channel_analysis.state')
    def test_compute_state_band_summary(self, mock_state):
        """Band summary should aggregate channel statistics."""
        analyzer = ChannelAnalyzer()

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()

        # Create fake devices on different bands
        dev1 = MagicMock()
        dev1.channels_seen = deque([6])
        dev1.channel_history = []
        dev1.beacon_seen = True
        dev1.frame_count = 10
        dev1.signal_history = deque([-50])
        dev1.last_ssid = ""

        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev1}
        mock_state.recent_alerts = []
        mock_state.channel_scheduler = None

        result = analyzer.compute_state()
        band_summary = result["band_summary"]

        assert "2.4GHz" in band_summary
        assert band_summary["2.4GHz"]["channels_active"] >= 1

    @patch('engines.channel_analysis.state')
    def test_compute_state_detects_unexpected_channels(self, mock_state):
        """compute_state() should detect and report unexpected channels."""
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {6, 11})

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()

        dev = MagicMock()
        dev.channels_seen = deque([36])  # Unexpected 5GHz channel
        dev.channel_history = []
        dev.beacon_seen = False
        dev.signal_history = deque([-50])
        dev.last_ssid = "MySSID"

        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.recent_alerts = []
        mock_state.channel_scheduler = None

        result = analyzer.compute_state()

        # Should have unexpected channel entry
        unexpected = result["unexpected_channels"]
        assert len(unexpected) > 0


class TestDeviceChannelTimeline:
    """Test channel hopping timeline retrieval."""

    @patch('engines.channel_analysis.state')
    def test_get_device_channel_timeline(self, mock_state):
        """Should return chronological channel history for device."""
        analyzer = ChannelAnalyzer()

        dev = MagicMock()
        dev.channel_history = [
            (1000.0, 6),
            (1001.0, 6),
            (1002.0, 11),
        ]

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        result = analyzer.get_device_channel_timeline("AA:BB:CC:DD:EE:FF")

        assert len(result) == 3
        assert result[0]["channel"] == 6
        assert result[1]["channel"] == 6
        assert result[2]["channel"] == 11
        assert "band" in result[0]

    @patch('engines.channel_analysis.state')
    def test_get_device_channel_timeline_max_entries(self, mock_state):
        """Should respect max_entries parameter."""
        analyzer = ChannelAnalyzer()

        dev = MagicMock()
        dev.channel_history = [(i * 1.0, 6) for i in range(100)]

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        result = analyzer.get_device_channel_timeline("AA:BB:CC:DD:EE:FF", max_entries=10)

        assert len(result) == 10

    @patch('engines.channel_analysis.state')
    def test_get_device_channel_timeline_missing_device(self, mock_state):
        """Should return empty list for missing device."""
        analyzer = ChannelAnalyzer()

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        result = analyzer.get_device_channel_timeline("AA:BB:CC:DD:EE:FF")

        assert result == []
