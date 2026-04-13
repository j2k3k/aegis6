"""Tests for analysis/channels.py — channel tables and frequency mapping."""

import pytest

from analysis.channels import (
    CHANNELS_2G, CHANNELS_5GHZ, CHANNELS_6GHZ, ALL_CHANNELS,
    get_discovery_channels, get_frequency_from_channel,
)


class TestChannelTables:
    def test_2g_channels(self):
        assert CHANNELS_2G == list(range(1, 14))
        assert len(CHANNELS_2G) == 13

    def test_5ghz_has_common_channels(self):
        assert 36 in CHANNELS_5GHZ
        assert 149 in CHANNELS_5GHZ
        assert 165 in CHANNELS_5GHZ

    def test_6ghz_not_empty(self):
        assert len(CHANNELS_6GHZ) > 0
        assert 1 in CHANNELS_6GHZ

    def test_all_channels_is_union(self):
        assert len(ALL_CHANNELS) == len(CHANNELS_2G) + len(CHANNELS_5GHZ) + len(CHANNELS_6GHZ)


class TestGetDiscoveryChannels:
    def test_all_band(self):
        assert get_discovery_channels("all") == ALL_CHANNELS

    def test_2ghz_band(self):
        assert get_discovery_channels("2ghz") == CHANNELS_2G

    def test_5ghz_band(self):
        assert get_discovery_channels("5ghz") == CHANNELS_5GHZ

    def test_6ghz_band(self):
        assert get_discovery_channels("6ghz") == CHANNELS_6GHZ

    def test_default_returns_all(self):
        assert get_discovery_channels() == ALL_CHANNELS


class TestGetFrequencyFromChannel:
    @pytest.mark.parametrize("channel,expected", [
        (1, 2412),
        (6, 2437),
        (11, 2462),
        (13, 2472),
    ])
    def test_2g_frequencies(self, channel, expected):
        assert get_frequency_from_channel(channel) == expected

    def test_5ghz_channel_36(self):
        assert get_frequency_from_channel(36) == 5180

    def test_5ghz_channel_149(self):
        assert get_frequency_from_channel(149) == 5745

    def test_5ghz_channel_165(self):
        assert get_frequency_from_channel(165) == 5825

    def test_6ghz_channel(self):
        # 6 GHz: channels > 177
        freq = get_frequency_from_channel(197)
        assert freq == 5950 + 197 * 5

    def test_unknown_2g_channel_defaults(self):
        # Channel 0 not in FREQ_MAP_2G
        freq = get_frequency_from_channel(0)
        assert freq == 2412  # default
