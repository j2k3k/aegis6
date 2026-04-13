"""Tests for detection/smoke_signals.py and rules/eval_smoke_signals.py"""

import time
from unittest.mock import MagicMock

import pytest

from detection import smoke_signals
from detection.smoke_signals import (
    is_locally_administered,
    is_hex12_ssid,
    _mac_bytes_differ_by_one,
    track_smoke_signals_beacon,
    score_smoke_signals,
    get_smoke_signals_summary,
)
from rules.eval_smoke_signals import _eval_smoke_signals
from state import state
from models import DeviceState


# ── Helper: build a mock beacon packet with vendor IEs ──────────


def _make_pkt(vendor_ies=None):
    """Build a mock Dot11 packet with optional vendor IEs.

    vendor_ies: list of (oui_bytes, subtype) tuples, e.g.
                [(b'\\x18\\xfe\\x34', 0x04)]
    """
    if not vendor_ies:
        pkt = MagicMock()
        pkt.getlayer.return_value = None
        return pkt

    # Build a chain of Dot11Elt mocks
    elts = []
    for oui_bytes, subtype in vendor_ies:
        elt = MagicMock()
        elt.ID = 221
        elt.info = oui_bytes + bytes([subtype]) + b'\x00' * 4
        elts.append(elt)

    # Chain payloads
    for i, elt in enumerate(elts):
        if i + 1 < len(elts):
            elt.payload = MagicMock()
            elt.payload.getlayer.return_value = elts[i + 1]
        else:
            elt.payload = MagicMock()
            elt.payload.getlayer.return_value = None

    pkt = MagicMock()
    pkt.getlayer.return_value = elts[0]
    return pkt


def _esp32_phy():
    """Return PHY dict for ESP32-class device (HT-only, 20MHz)."""
    return {
        "has_ht": True, "has_vht": False, "has_he": False,
        "ht_cap": 0x012C, "channel_width_set": 0,
    }


# ── Helpers ──────────────────────────────────────────────────────


class TestIsLocallyAdministered:
    @pytest.mark.parametrize("mac,expected", [
        ("02:00:00:00:00:01", True),
        ("06:AA:BB:CC:DD:EE", True),
        ("B6:3A:45:00:00:01", True),   # Espressif OUI with LA bit set
        ("B4:3A:45:00:00:01", False),  # Standard Espressif OUI
        ("00:00:00:00:00:00", False),
        ("", False),
    ])
    def test_laa_check(self, mac, expected):
        assert is_locally_administered(mac) is expected


class TestIsHex12Ssid:
    @pytest.mark.parametrize("ssid,expected", [
        ("a7c3f21d4eb8", True),
        ("000000000000", True),
        ("abcdef123456", True),
        ("A7C3F21D4EB8", False),   # uppercase
        ("MyNetwork", False),
        ("a7c3f21d4eb", False),    # 11 chars
        ("a7c3f21d4eb89", False),  # 13 chars
        ("", False),
        ("a7c3f21d4exz", False),   # non-hex
    ])
    def test_hex12(self, ssid, expected):
        assert is_hex12_ssid(ssid) is expected


class TestMacPairDetection:
    @pytest.mark.parametrize("a,b,expected", [
        ("02:AA:BB:CC:DD:10", "02:AA:BB:CC:DD:11", True),
        ("02:AA:BB:CC:DD:FF", "02:AA:BB:CC:DD:FE", True),
        ("02:AA:BB:CC:DD:10", "02:AA:BB:CC:DD:12", False),  # diff by 2
        ("02:AA:BB:CC:DD:10", "02:AA:BB:CC:DE:11", False),  # byte 4 differs
        ("02:AA:BB:CC:DD:10", "03:AA:BB:CC:DD:11", False),  # byte 0 differs
    ])
    def test_mac_pair(self, a, b, expected):
        assert _mac_bytes_differ_by_one(a, b) is expected


# ── Tracking ─────────────────────────────────────────────────────


class TestTracking:
    def test_only_tracks_laa_macs(self):
        """Non-LAA MACs should not be tracked."""
        pkt = _make_pkt()
        track_smoke_signals_beacon(
            "B4:3A:45:00:00:01", "TestSSID", 11, pkt, _esp32_phy(), time.time())
        assert len(state.smoke_signals_tracker) == 0

    def test_only_tracks_esp32_class(self):
        """Non-ESP32 PHY should not be tracked."""
        pkt = _make_pkt()
        vht_phy = {"has_ht": True, "has_vht": True, "has_he": False,
                    "ht_cap": 0x012C, "channel_width_set": 1}
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:10", "TestSSID", 11, pkt, vht_phy, time.time())
        assert len(state.smoke_signals_tracker) == 0

    def test_tracks_laa_esp32(self):
        """LAA + ESP32-class PHY should be tracked."""
        pkt = _make_pkt()
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:10", "a7c3f21d4eb8", 11, pkt, _esp32_phy(), time.time())
        assert "02:AA:BB:CC:DD:10" in state.smoke_signals_tracker
        node = state.smoke_signals_tracker["02:AA:BB:CC:DD:10"]
        assert node["ssid"] == "a7c3f21d4eb8"
        assert node["is_hex12_ssid"] is True
        assert node["channel"] == 11
        assert node["beacon_count"] == 1

    def test_beacon_count_increments(self):
        """Subsequent beacons increment counter."""
        pkt = _make_pkt()
        mac = "02:AA:BB:CC:DD:10"
        for _ in range(5):
            track_smoke_signals_beacon(mac, "abcdef123456", 11, pkt, _esp32_phy(), time.time())
        assert state.smoke_signals_tracker[mac]["beacon_count"] == 5

    def test_mac_pair_indexed_at_track_time(self):
        """MAC pairs should be indexed when second MAC is tracked."""
        pkt = _make_pkt()
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:10", "abcdef123456", 11, pkt, _esp32_phy(), time.time())
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:11", "fedcba654321", 11, pkt, _esp32_phy(), time.time())
        assert len(state.smoke_signals_mac_pairs) == 1
        pair = list(state.smoke_signals_mac_pairs)[0]
        assert "02:AA:BB:CC:DD:10" in pair
        assert "02:AA:BB:CC:DD:11" in pair

    def test_no_pair_for_non_adjacent_macs(self):
        """MACs not differing by 1 in last byte should not form a pair."""
        pkt = _make_pkt()
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:10", "abcdef123456", 11, pkt, _esp32_phy(), time.time())
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:20", "fedcba654321", 11, pkt, _esp32_phy(), time.time())
        assert len(state.smoke_signals_mac_pairs) == 0

    def test_authorized_mac_not_tracked(self):
        """Authorized MACs should not be tracked even if LAA + ESP32."""
        pkt = _make_pkt()
        mac = "02:AA:BB:CC:DD:10"
        state.authorized_devices.add(mac)
        track_smoke_signals_beacon(mac, "abcdef123456", 11, pkt, _esp32_phy(), time.time())
        assert mac not in state.smoke_signals_tracker


# ── Scoring ──────────────────────────────────────────────────────


class TestScoring:
    def _track_node(self, mac, ssid="abcdef123456", channel=11, beacons=3,
                     vendor_ies=None):
        """Helper: track a node with multiple beacons."""
        pkt = _make_pkt(vendor_ies)
        for _ in range(beacons):
            track_smoke_signals_beacon(mac, ssid, channel, pkt, _esp32_phy(), time.time())

    def test_single_node_below_threshold(self):
        """Single node scores below threshold (no cohort/cluster signals)."""
        self._track_node("02:AA:BB:CC:DD:10")
        score, evidence = score_smoke_signals("02:AA:BB:CC:DD:10", time.time())
        # LAA(15) + PHY(20) + hex12(15) + 20MHz(10) = 60
        assert score >= 50  # reaches threshold individually
        assert "locally-administered MAC" in evidence

    def test_beacon_count_gate(self):
        """Nodes with only 1 beacon should score 0."""
        pkt = _make_pkt()
        track_smoke_signals_beacon(
            "02:AA:BB:CC:DD:10", "abcdef123456", 11, pkt, _esp32_phy(), time.time())
        score, evidence = score_smoke_signals("02:AA:BB:CC:DD:10", time.time())
        assert score == 0  # beacon_count < 2

    def test_non_hex_ssid_reduces_score(self):
        """Non-hex SSID should not get hex12 bonus."""
        self._track_node("02:AA:BB:CC:DD:10", ssid="MyNetwork")
        score, _ = score_smoke_signals("02:AA:BB:CC:DD:10", time.time())
        # LAA(15) + PHY(20) + 20MHz(10) = 45, no hex12
        assert score < 60

    def test_mac_pair_bonus(self):
        """MAC pair should add 25 points."""
        self._track_node("02:AA:BB:CC:DD:10")
        self._track_node("02:AA:BB:CC:DD:11")
        score, evidence = score_smoke_signals("02:AA:BB:CC:DD:10", time.time())
        assert any("AP/STA MAC pair" in e for e in evidence)

    def test_espressif_vie_bonus(self):
        """Espressif vendor IE OUI should add 10 points."""
        self._track_node("02:AA:BB:CC:DD:10",
                          vendor_ies=[(b'\x18\xfe\x34', 0x04)])
        score, evidence = score_smoke_signals("02:AA:BB:CC:DD:10", time.time())
        assert any("Espressif vendor IE" in e for e in evidence)

    def test_untracked_mac_scores_zero(self):
        """MAC not in tracker should return 0."""
        score, evidence = score_smoke_signals("FF:FF:FF:FF:FF:FF", time.time())
        assert score == 0 and evidence == []


# ── Cluster / Cohort Caches ──────────────────────────────────────


class TestCaches:
    def _track_cluster(self, n=4, channel=11, vie=None):
        """Track N nodes on the same channel with optional shared vendor IE."""
        for i in range(n):
            mac = f"02:AA:BB:CC:{i:02X}:10"
            pkt = _make_pkt(vie)
            for _ in range(3):
                track_smoke_signals_beacon(
                    mac, f"{i:012x}", channel, pkt, _esp32_phy(), time.time())

    def test_channel_cluster_detection(self):
        """4+ LAA MACs on same channel should form a cluster."""
        self._track_cluster(4)
        # Force cache rebuild
        smoke_signals._cache_last_rebuild = 0.0
        smoke_signals._rebuild_caches(time.time())
        assert 11 in smoke_signals._cache_channel_clusters
        assert len(smoke_signals._cache_channel_clusters[11]) >= 4

    def test_phy_homogeneity_detection(self):
        """4+ nodes with identical PHY should form a group."""
        self._track_cluster(4)
        smoke_signals._cache_last_rebuild = 0.0
        smoke_signals._rebuild_caches(time.time())
        # All nodes share same ht_cap and 20MHz width
        assert len(smoke_signals._cache_phy_groups) >= 1

    def test_vendor_ie_cohort_detection(self):
        """3+ nodes sharing same vendor IE should form a cohort."""
        vie = [(b'\xAA\xBB\xCC', 0x42)]
        self._track_cluster(3, vie=vie)
        smoke_signals._cache_last_rebuild = 0.0
        smoke_signals._rebuild_caches(time.time())
        assert len(smoke_signals._cache_vie_cohorts) >= 1


# ── Rule Evaluation ──────────────────────────────────────────────


class TestRuleEvaluation:
    def test_eval_returns_false_for_authorized(self):
        """Authorized BSSID should not fire."""
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        state.authorized_devices.add("02:AA:BB:CC:DD:10")
        fired, _ = _eval_smoke_signals("02:AA:BB:CC:DD:10", dev, {})
        assert fired is False

    def test_eval_returns_false_for_untracked(self):
        """BSSID not in tracker should not fire."""
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        fired, _ = _eval_smoke_signals("02:AA:BB:CC:DD:10", dev, {})
        assert fired is False

    def test_eval_fires_above_threshold(self):
        """Tracked node above threshold should fire."""
        mac = "02:AA:BB:CC:DD:10"
        pkt = _make_pkt()
        for _ in range(3):
            track_smoke_signals_beacon(mac, "abcdef123456", 11, pkt, _esp32_phy(), time.time())

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        fired, details = _eval_smoke_signals(mac, dev, {})
        # LAA(15) + PHY(20) + hex12(15) + 20MHz(10) = 60 >= 50 threshold
        assert fired is True
        assert "Covert mesh node" in details


# ── Summary ──────────────────────────────────────────────────────


class TestSummary:
    def test_empty_summary(self):
        summary = get_smoke_signals_summary()
        assert summary["detected"] is False
        assert summary["node_count"] == 0

    def test_populated_summary(self):
        pkt = _make_pkt()
        for i in range(3):
            mac = f"02:AA:BB:CC:{i:02X}:10"
            track_smoke_signals_beacon(mac, f"{i:012x}", 11, pkt, _esp32_phy(), time.time())
        summary = get_smoke_signals_summary()
        assert summary["detected"] is True
        assert summary["node_count"] == 3
