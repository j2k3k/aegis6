"""Tests for handlers/common.py — validate_mac, emit_signal, RateLimiter."""

import time
import pytest
from unittest.mock import patch, MagicMock

from handlers.common import validate_mac, emit_signal, RateLimiter


class TestValidateMac:
    def test_valid_unicast_mac(self):
        assert validate_mac("aa:bb:cc:dd:ee:ff") is True

    def test_none_rejected(self):
        assert validate_mac(None) is False

    def test_empty_string_rejected(self):
        assert validate_mac("") is False

    def test_broadcast_rejected(self):
        assert validate_mac("ff:ff:ff:ff:ff:ff") is False

    def test_zero_mac_rejected(self):
        assert validate_mac("00:00:00:00:00:00") is False

    def test_uppercase_broadcast_rejected(self):
        assert validate_mac("FF:FF:FF:FF:FF:FF") is False

    def test_mixed_case_broadcast_rejected(self):
        assert validate_mac("Ff:Ff:Ff:Ff:Ff:Ff") is False


class TestEmitSignal:
    @patch("handlers.common.state")
    @patch("handlers.common.get_gps", return_value={"lat": 37.0, "lon": -122.0})
    @patch("handlers.common.get_frequency_from_channel", return_value=2437)
    def test_creates_and_queues_signal_record(self, mock_freq, mock_gps, mock_state):
        mock_state.signal_queue = MagicMock()

        emit_signal(
            bssid="aa:bb:cc:dd:ee:ff", ssid="TestNet", signal_dbm=-65,
            channel=6, frame_type="BEACON", timestamp=1000.0,
            vendor="Intel", he_capable=True, security="WPA3",
        )

        mock_state.signal_queue.put.assert_called_once()
        record = mock_state.signal_queue.put.call_args[0][0]
        assert record.bssid == "aa:bb:cc:dd:ee:ff"
        assert record.ssid == "TestNet"
        assert record.signal_dbm == -65
        assert record.channel == 6
        assert record.frame_type == "BEACON"
        assert record.vendor == "Intel"
        assert record.he_capable is True
        assert record.security == "WPA3"
        assert record.lat == 37.0
        assert record.lon == -122.0
        assert record.frequency == 2437

    @patch("handlers.common.state")
    @patch("handlers.common.get_gps", return_value={"lat": None, "lon": None})
    @patch("handlers.common.get_frequency_from_channel", return_value=2412)
    def test_anomaly_type_defaults_to_frame_type(self, mock_freq, mock_gps, mock_state):
        mock_state.signal_queue = MagicMock()

        emit_signal(
            bssid="aa:bb:cc:dd:ee:ff", ssid="", signal_dbm=-80,
            channel=1, frame_type="PROBE_REQ", timestamp=1000.0,
        )

        record = mock_state.signal_queue.put.call_args[0][0]
        assert record.anomaly_type == "PROBE_REQ"

    @patch("handlers.common.state")
    @patch("handlers.common.get_gps", return_value={"lat": None, "lon": None})
    @patch("handlers.common.get_frequency_from_channel", return_value=2412)
    def test_explicit_anomaly_type_overrides(self, mock_freq, mock_gps, mock_state):
        mock_state.signal_queue = MagicMock()

        emit_signal(
            bssid="aa:bb:cc:dd:ee:ff", ssid="", signal_dbm=-80,
            channel=1, frame_type="BEACON", timestamp=1000.0,
            anomaly_type="EVIL_TWIN",
        )

        record = mock_state.signal_queue.put.call_args[0][0]
        assert record.anomaly_type == "EVIL_TWIN"

    @patch("handlers.common.state")
    @patch("handlers.common.get_gps", return_value={"lat": None, "lon": None})
    @patch("handlers.common.get_frequency_from_channel", return_value=2412)
    def test_randomized_mac_flag(self, mock_freq, mock_gps, mock_state):
        mock_state.signal_queue = MagicMock()

        emit_signal(
            bssid="aa:bb:cc:dd:ee:ff", ssid="", signal_dbm=-80,
            channel=1, frame_type="PROBE_REQ", timestamp=1000.0,
            is_randomized_mac=True,
        )

        record = mock_state.signal_queue.put.call_args[0][0]
        assert record.is_randomized_mac is True


class TestRateLimiter:
    def test_first_call_allowed(self):
        rl = RateLimiter(interval=5.0)
        assert rl.allow("key1") is True

    def test_rapid_second_call_denied(self):
        rl = RateLimiter(interval=5.0)
        rl.allow("key1")
        assert rl.allow("key1") is False

    def test_different_keys_independent(self):
        rl = RateLimiter(interval=5.0)
        assert rl.allow("key1") is True
        assert rl.allow("key2") is True

    def test_allows_after_interval(self):
        rl = RateLimiter(interval=0.01)
        rl.allow("key1")
        time.sleep(0.02)
        assert rl.allow("key1") is True

    def test_prune_removes_stale(self):
        rl = RateLimiter(interval=5.0)
        rl._last["old_key"] = time.time() - 600
        rl._last["fresh_key"] = time.time()
        removed = rl.prune(max_age=300.0)
        assert removed == 1
        assert "old_key" not in rl._last
        assert "fresh_key" in rl._last

    def test_prune_empty(self):
        rl = RateLimiter(interval=5.0)
        assert rl.prune() == 0
