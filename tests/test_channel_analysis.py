"""Tests for channel_analysis.py — WiFi Channel State Analysis"""

from unittest.mock import Mock, patch, MagicMock
from collections import deque, defaultdict
import pytest

from engines.channel_analysis import (
    ChannelAnalyzer, channel_band, is_dfs
)


class TestChannelBandClassification:
    @pytest.mark.parametrize("ch,expected", [
        (1, "2.4GHz"), (6, "2.4GHz"), (11, "2.4GHz"), (14, "2.4GHz"),
        (36, "5GHz"), (100, "5GHz"), (165, "5GHz"), (177, "5GHz"),
        (181, "6GHz"), (200, "6GHz"),
    ])
    def test_channel_band(self, ch, expected):
        assert channel_band(ch) == expected


class TestDFSChannelDetection:
    @pytest.mark.parametrize("ch_range,dfs", [
        (list(range(52, 69)), True),
        (list(range(100, 145)), True),
        (list(range(1, 15)) + list(range(36, 49)) + list(range(149, 166)), False),
    ])
    def test_dfs_channels(self, ch_range, dfs):
        for ch in ch_range:
            assert is_dfs(ch) == dfs, f"Channel {ch} DFS mismatch"


class TestChannelAnalyzerInitialization:
    def test_init(self):
        analyzer = ChannelAnalyzer()
        assert analyzer._expected_channels == {}
        assert analyzer._dfs_events == []
        assert isinstance(analyzer._channel_rssi, defaultdict)
        assert analyzer._cached_state is None
        assert analyzer._lock is not None


class TestExpectedChannelManagement:
    def test_set_and_get_expected_channels(self):
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6, 11})
        expected = analyzer.get_expected_channels()
        assert set(expected["MySSID"]) == {1, 6, 11}

    def test_set_expected_channels_overwrites(self):
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6})
        analyzer.set_expected_channels("MySSID", {11})
        assert set(analyzer.get_expected_channels()["MySSID"]) == {11}

    def test_get_expected_channels_returns_sorted(self):
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {11, 1, 6})
        assert analyzer.get_expected_channels()["MySSID"] == [1, 6, 11]

    @patch('engines.channel_analysis.state')
    def test_learn_expected_from_baseline(self, mock_state):
        analyzer = ChannelAnalyzer()
        mock_state.active_baseline = {
            "devices": {
                "AA:BB:CC:DD:EE:FF": {"ssid": "MainSSID", "channels": [1, 6, 11]},
                "11:22:33:44:55:66": {"ssid": "GuestSSID", "channels": [36, 40]},
            }
        }
        analyzer.learn_expected_from_baseline()
        expected = analyzer.get_expected_channels()
        assert set(expected["MainSSID"]) == {1, 6, 11}
        assert set(expected["GuestSSID"]) == {36, 40}

    @patch('engines.channel_analysis.state')
    def test_learn_expected_handles_no_baseline(self, mock_state):
        analyzer = ChannelAnalyzer()
        mock_state.active_baseline = None
        analyzer.learn_expected_from_baseline()
        assert analyzer.get_expected_channels() == {}


class TestRSSICollection:
    def test_record_rssi_appends(self):
        analyzer = ChannelAnalyzer()
        analyzer.record_rssi(6, -50)
        analyzer.record_rssi(6, -55)
        assert analyzer._channel_rssi[6] == [-50, -55]

    def test_record_rssi_trims_old_samples(self):
        analyzer = ChannelAnalyzer()
        for i in range(600):
            analyzer.record_rssi(6, -50 - i)
        assert len(analyzer._channel_rssi[6]) <= 500

    def test_record_rssi_multiple_channels(self):
        analyzer = ChannelAnalyzer()
        analyzer.record_rssi(1, -50)
        analyzer.record_rssi(6, -60)
        analyzer.record_rssi(11, -70)
        assert analyzer._channel_rssi[1] == [-50]
        assert analyzer._channel_rssi[6] == [-60]
        assert analyzer._channel_rssi[11] == [-70]


class TestDFSEventTracking:
    def test_record_dfs_event(self):
        analyzer = ChannelAnalyzer()
        analyzer.record_dfs_event(52, "radar_detected", "Type 1 radar")
        events = analyzer._dfs_events
        assert len(events) == 1
        assert events[0]["channel"] == 52
        assert events[0]["event_type"] == "radar_detected"
        assert events[0]["details"] == "Type 1 radar"
        assert "timestamp" in events[0]

    def test_record_dfs_event_trims_history(self):
        analyzer = ChannelAnalyzer()
        for i in range(150):
            analyzer.record_dfs_event(52 + (i % 5), "radar_detected")
        assert len(analyzer._dfs_events) <= 100


class TestUnexpectedChannelDetection:
    def test_check_unexpected_channel_expected(self):
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6, 11})
        assert analyzer.check_unexpected_channel("MySSID", 6) is None

    def test_check_unexpected_channel_unexpected(self):
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {1, 6, 11})
        result = analyzer.check_unexpected_channel("MySSID", 36)
        assert result is not None
        assert result["ssid"] == "MySSID"
        assert result["observed_channel"] == 36
        assert set(result["expected_channels"]) == {1, 6, 11}

    def test_check_unexpected_channel_no_expectation(self):
        analyzer = ChannelAnalyzer()
        assert analyzer.check_unexpected_channel("UnknownSSID", 6) is None


class TestChannelCongestionCalculation:
    @pytest.mark.parametrize("dev_count,ap_count,noise_floor,ch", [
        (10, 1, -85, 6),
        (20, 10, -50, 1),
    ])
    def test_compute_congestion(self, dev_count, ap_count, noise_floor, ch):
        analyzer = ChannelAnalyzer()
        score = analyzer._compute_congestion(
            dev_count=dev_count, ap_count=ap_count, beacon_dens=100,
            noise_floor=noise_floor, ch=ch
        )
        assert 0 <= score <= 100

    def test_compute_congestion_device_density_2_4ghz_vs_5ghz(self):
        analyzer = ChannelAnalyzer()
        score_5g = analyzer._compute_congestion(
            dev_count=10, ap_count=1, beacon_dens=100, noise_floor=-85, ch=36
        )
        score_24g = analyzer._compute_congestion(
            dev_count=10, ap_count=1, beacon_dens=100, noise_floor=-85, ch=6
        )
        assert score_5g < score_24g

    def test_compute_congestion_ap_density_increases_score(self):
        analyzer = ChannelAnalyzer()
        score_low = analyzer._compute_congestion(
            dev_count=5, ap_count=1, beacon_dens=50, noise_floor=-85, ch=6
        )
        score_high = analyzer._compute_congestion(
            dev_count=5, ap_count=5, beacon_dens=50, noise_floor=-85, ch=6
        )
        assert score_high > score_low

    def test_compute_congestion_noise_floor_increases_score(self):
        analyzer = ChannelAnalyzer()
        score_90 = analyzer._compute_congestion(
            dev_count=5, ap_count=2, beacon_dens=50, noise_floor=-90, ch=6
        )
        score_60 = analyzer._compute_congestion(
            dev_count=5, ap_count=2, beacon_dens=50, noise_floor=-60, ch=6
        )
        assert score_60 > score_90

    def test_compute_congestion_non_standard_2_4ghz_penalty(self):
        analyzer = ChannelAnalyzer()
        score_standard = analyzer._compute_congestion(
            dev_count=5, ap_count=2, beacon_dens=50, noise_floor=-85, ch=6
        )
        score_nonstandard = analyzer._compute_congestion(
            dev_count=5, ap_count=2, beacon_dens=50, noise_floor=-85, ch=3
        )
        assert score_nonstandard > score_standard


class TestChannelStateComputation:
    def _setup_mock_state(self, mock_state, device_history=None):
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = device_history or {}
        mock_state.recent_alerts = []
        mock_state.channel_scheduler = None

    @patch('engines.channel_analysis.state')
    def test_compute_state_structure_and_caching(self, mock_state):
        analyzer = ChannelAnalyzer()
        self._setup_mock_state(mock_state)

        result1 = analyzer.compute_state()
        for key in ["channels", "band_summary", "unexpected_channels",
                    "dfs_events", "congestion_heatmap", "total_channels_active"]:
            assert key in result1

        result2 = analyzer.compute_state()
        assert result1 is result2

        result3 = analyzer.compute_state(force=True)
        assert result1 is not result3

    @patch('engines.channel_analysis.state')
    def test_compute_state_band_summary_and_unexpected(self, mock_state):
        analyzer = ChannelAnalyzer()
        analyzer.set_expected_channels("MySSID", {6, 11})

        dev = MagicMock()
        dev.channels_seen = deque([6, 36])
        dev.channel_history = []
        dev.beacon_seen = True
        dev.frame_count = 10
        dev.signal_history = deque([-50])
        dev.last_ssid = "MySSID"

        self._setup_mock_state(mock_state, {"AA:BB:CC:DD:EE:FF": dev})
        result = analyzer.compute_state()
        assert result["band_summary"]  # Has bands
        assert len(result["unexpected_channels"]) > 0  # Channel 36 is unexpected


class TestDeviceChannelTimeline:
    @patch('engines.channel_analysis.state')
    def test_get_device_channel_timeline(self, mock_state):
        analyzer = ChannelAnalyzer()
        dev = MagicMock()
        dev.channel_history = [(1000.0, 6), (1001.0, 6), (1002.0, 11)]

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        result = analyzer.get_device_channel_timeline("AA:BB:CC:DD:EE:FF")
        assert len(result) == 3
        assert result[0]["channel"] == 6

        result_max = analyzer.get_device_channel_timeline("AA:BB:CC:DD:EE:FF", max_entries=2)
        assert len(result_max) == 2

    @patch('engines.channel_analysis.state')
    def test_get_device_channel_timeline_empty(self, mock_state):
        analyzer = ChannelAnalyzer()
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        result = analyzer.get_device_channel_timeline("AA:BB:CC:DD:EE:FF")
        assert result == []
