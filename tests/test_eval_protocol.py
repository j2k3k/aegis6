"""Tests for rules.eval_protocol — CSA abuse, auth flood, WPS bruteforce, KRACK, beacon spoof."""

import time
import pytest
from collections import deque
from unittest.mock import patch, MagicMock
from dataclasses import dataclass, field

from rules.eval_protocol import (
    _is_spoofed_csa,
    _detect_mc_mitm_pattern,
    _detect_csa_deauth_combo,
    _eval_chan_switch_abuse,
    _eval_auth_flood,
    _eval_wps_bruteforce,
    _eval_krack_replay,
    _eval_beacon_spoof,
)
import rules.eval_protocol


def _make_dev(signal_history=None, last_ssid="CorpNet", beacon_seen=True,
              first_seen=None, last_seen=None, frame_count=100,
              channels_seen=None):
    """Build a MagicMock DeviceState."""
    now = time.time()
    dev = MagicMock()
    dev.first_seen = first_seen if first_seen is not None else now - 3600
    dev.last_seen = last_seen if last_seen is not None else now
    dev.signal_history = deque(signal_history or [-60] * 30, maxlen=200)
    dev.last_ssid = last_ssid
    dev.beacon_seen = beacon_seen
    dev.frame_count = frame_count
    dev.channels_seen = set(channels_seen or [6])
    return dev


# ──────────────────────────────────────────────────────────────────
#  _is_spoofed_csa — signal drop / variance spike detection
# ──────────────────────────────────────────────────────────────────

class TestIsSpoofedCsa:
    def test_no_dev_returns_false(self):
        ok, reason = _is_spoofed_csa("MAC", None)
        assert ok is False

    def test_insufficient_history(self):
        dev = _make_dev(signal_history=[-60] * 5)
        ok, _ = _is_spoofed_csa("MAC", dev)
        assert ok is False

    def test_stable_signal_not_flagged(self):
        dev = _make_dev(signal_history=[-60] * 30)
        ok, _ = _is_spoofed_csa("MAC", dev)
        assert ok is False

    def test_large_signal_drop_flagged(self):
        # 20 strong samples then 10 very weak ones:
        # mean-over-30 ≈ -56, mean-of-last-10 = -90 → drop of 34 dBm > 25 threshold
        signals = [-40] * 20 + [-90] * 10
        dev = _make_dev(signal_history=signals)
        ok, reason = _is_spoofed_csa("MAC", dev)
        assert ok is True
        assert "drop" in reason.lower() or "dBm" in reason

    def test_small_drop_not_flagged(self):
        signals = [-50] * 20 + [-55] * 10  # only 5 dBm drop, below 25 threshold
        dev = _make_dev(signal_history=signals)
        ok, _ = _is_spoofed_csa("MAC", dev)
        assert ok is False

    def test_edge_signal_drop_ignored(self):
        # Baseline -75 (weak/edge signal), then bigger drop
        # Code only applies drop-check to strong signals (baseline > -70)
        signals = [-75] * 20 + [-95] * 10
        dev = _make_dev(signal_history=signals)
        ok, _ = _is_spoofed_csa("MAC", dev)
        assert ok is False


# ──────────────────────────────────────────────────────────────────
#  _detect_mc_mitm_pattern
# ──────────────────────────────────────────────────────────────────

class TestMcMitmPattern:
    @patch("rules.eval_protocol.state")
    def test_no_csa_returns_false(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {}
        dev = _make_dev()
        ok, _ = _detect_mc_mitm_pattern("MAC", dev)
        assert ok is False

    @patch("rules.eval_protocol.state")
    def test_no_dev_returns_false(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [time.time()]}
        ok, _ = _detect_mc_mitm_pattern("MAC", None)
        assert ok is False

    @patch("rules.eval_protocol.state")
    def test_evil_twin_on_same_channel_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - 10]}

        # Evil twin: appeared after CSA, same SSID, same channel
        evil = _make_dev(
            first_seen=now - 5,  # after CSA
            last_ssid="CorpNet",
            channels_seen=[6],
        )
        real = _make_dev(
            first_seen=now - 3600,
            last_ssid="CorpNet",
            channels_seen=[6],
        )
        mock_state.device_history = {
            "MAC": real,
            "EVIL": evil,
        }

        ok, reason = _detect_mc_mitm_pattern("MAC", real)
        assert ok is True
        assert "MC-MitM" in reason

    @patch("rules.eval_protocol.state")
    def test_different_channel_not_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - 10]}

        evil = _make_dev(first_seen=now - 5, last_ssid="CorpNet", channels_seen=[11])
        real = _make_dev(first_seen=now - 3600, last_ssid="CorpNet", channels_seen=[6])
        mock_state.device_history = {"MAC": real, "EVIL": evil}

        ok, _ = _detect_mc_mitm_pattern("MAC", real)
        assert ok is False

    @patch("rules.eval_protocol.state")
    def test_old_ap_not_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - 10]}

        # Other AP existed long before CSA
        other = _make_dev(first_seen=now - 7200, last_ssid="CorpNet", channels_seen=[6])
        real = _make_dev(first_seen=now - 3600, last_ssid="CorpNet", channels_seen=[6])
        mock_state.device_history = {"MAC": real, "OTHER": other}

        ok, _ = _detect_mc_mitm_pattern("MAC", real)
        assert ok is False


# ──────────────────────────────────────────────────────────────────
#  _detect_csa_deauth_combo
# ──────────────────────────────────────────────────────────────────

class TestCsaDeauthCombo:
    @patch("rules.eval_protocol.state")
    def test_no_csa_returns_false(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {}
        ok, _ = _detect_csa_deauth_combo("MAC", _make_dev())
        assert ok is False

    @patch("rules.eval_protocol.state")
    def test_csa_without_deauth_returns_false(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - 5]}
        mock_state.deauth_source_tracker = {}
        mock_state.detection_hits = {}
        ok, _ = _detect_csa_deauth_combo("MAC", _make_dev())
        assert ok is False

    @patch("rules.eval_protocol.state")
    def test_csa_plus_deauth_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - 10, now - 5]}
        mock_state.deauth_source_tracker = {
            "MAC": deque([(now - 8, "VIC1"), (now - 6, "VIC2"), (now - 4, "VIC3")]),
        }
        mock_state.detection_hits = {}
        ok, reason = _detect_csa_deauth_combo("MAC", _make_dev())
        assert ok is True
        assert "CSA+deauth" in reason or "combo" in reason.lower()

    @patch("rules.eval_protocol.state")
    def test_detection_hits_flood_counted(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - 5]}
        mock_state.deauth_source_tracker = {}
        mock_state.detection_hits = {"MAC": {"DEAUTH_FLOOD": 10}}
        ok, _ = _detect_csa_deauth_combo("MAC", _make_dev())
        assert ok is True


# ──────────────────────────────────────────────────────────────────
#  _eval_chan_switch_abuse
# ──────────────────────────────────────────────────────────────────

class TestEvalChanSwitchAbuse:
    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=True)
    def test_authorized_skipped(self, _mock_auth):
        ok, _ = _eval_chan_switch_abuse("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"chan_switch_detection_window": 30, "chan_switch_detection_threshold": 3})
    def test_below_threshold_not_flagged(self, mock_state, _auth):
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [time.time()]}
        ok, _ = _eval_chan_switch_abuse("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"chan_switch_detection_window": 30, "chan_switch_detection_threshold": 3})
    def test_above_threshold_flagged(self, mock_state, _auth):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.chan_switch_tracker = {"MAC": [now - i for i in range(5)]}
        mock_state.deauth_source_tracker = {}
        mock_state.detection_hits = {}
        mock_state.device_history = {}
        ok, reason = _eval_chan_switch_abuse("MAC", _make_dev(), {})
        assert ok is True
        assert "Channel Switch" in reason or "MC-MitM" in reason


# ──────────────────────────────────────────────────────────────────
#  _eval_auth_flood
# ──────────────────────────────────────────────────────────────────

class TestEvalAuthFlood:
    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"auth_flood_window": 10, "auth_flood_threshold": 100})
    def test_no_auth_activity(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.auth_flood_tracker = {}
        ok, _ = _eval_auth_flood("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"auth_flood_window": 10, "auth_flood_threshold": 100})
    def test_below_threshold(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.auth_flood_tracker = {"MAC": [now] * 50}
        ok, _ = _eval_auth_flood("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"auth_flood_window": 10, "auth_flood_threshold": 100})
    def test_flood_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.auth_flood_tracker = {"MAC": [now - 0.01 * i for i in range(150)]}
        ok, reason = _eval_auth_flood("MAC", _make_dev(), {})
        assert ok is True
        assert "Auth flood" in reason
        assert "AP table exhaustion" in reason


# ──────────────────────────────────────────────────────────────────
#  _eval_wps_bruteforce
# ──────────────────────────────────────────────────────────────────

class TestEvalWpsBruteforce:
    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"wps_bruteforce_window": 60, "wps_bruteforce_threshold": 10})
    def test_no_wps_activity(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.wps_auth_tracker = {}
        mock_state.wps_uuid_to_macs = {}
        ok, _ = _eval_wps_bruteforce("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"wps_bruteforce_window": 60, "wps_bruteforce_threshold": 10})
    def test_below_threshold(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.wps_auth_tracker = {"MAC": [now] * 5}
        mock_state.wps_uuid_to_macs = {}
        ok, _ = _eval_wps_bruteforce("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"wps_bruteforce_window": 60, "wps_bruteforce_threshold": 10})
    def test_bruteforce_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.wps_auth_tracker = {"MAC": [now - i for i in range(15)]}
        mock_state.wps_uuid_to_macs = {}
        ok, reason = _eval_wps_bruteforce("MAC", _make_dev(), {})
        assert ok is True
        assert "WPS" in reason

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"wps_bruteforce_window": 60, "wps_bruteforce_threshold": 10})
    def test_mac_rotation_detected(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.wps_auth_tracker = {"MAC": [now - i for i in range(15)]}
        mock_state.wps_uuid_to_macs = {"uuid_1": {"mac1", "mac2", "mac3", "mac4"}}
        ok, reason = _eval_wps_bruteforce("MAC", _make_dev(), {})
        assert ok is True
        assert "rotating" in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _eval_krack_replay
# ──────────────────────────────────────────────────────────────────

class TestEvalKrackReplay:
    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"krack_detection_window": 30, "krack_msg3_threshold": 5})
    def test_no_handshake_activity(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.eapol_handshake_tracker = {}
        ok, _ = _eval_krack_replay("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"krack_detection_window": 30, "krack_msg3_threshold": 5})
    def test_below_threshold_retries(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.eapol_handshake_tracker = {
            ("MAC", "CLIENT_A"): [(3, now, 0x01), (3, now - 1, 0x01)],
        }
        ok, _ = _eval_krack_replay("MAC", _make_dev(), {})
        assert ok is False

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"krack_detection_window": 30, "krack_msg3_threshold": 5})
    def test_krack_flagged(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        # 6 msg3 retransmissions with same replay counter = KRACK
        mock_state.eapol_handshake_tracker = {
            ("MAC", "CLIENT_A"): [(3, now - i, 0x01) for i in range(6)],
        }
        ok, reason = _eval_krack_replay("MAC", _make_dev(), {})
        assert ok is True
        assert "KRACK" in reason
        assert "CLIENT_A" in reason

    @patch("rules.eval_protocol.state")
    @patch.dict(rules.eval_protocol.CONFIG, {"krack_detection_window": 30, "krack_msg3_threshold": 5})
    def test_different_bssid_not_counted(self, mock_state):
        now = time.time()
        mock_state.lock = MagicMock()
        mock_state.eapol_handshake_tracker = {
            ("OTHER_AP", "CLIENT_A"): [(3, now - i, 0x01) for i in range(10)],
        }
        ok, _ = _eval_krack_replay("MAC", _make_dev(), {})
        assert ok is False


# ──────────────────────────────────────────────────────────────────
#  _eval_beacon_spoof
# ──────────────────────────────────────────────────────────────────

class TestEvalBeaconSpoof:
    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    def test_no_dev_returns_false(self, _auth):
        ok, _ = _eval_beacon_spoof("MAC", None, {})
        assert ok is False

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    def test_no_beacon_returns_false(self, _auth):
        dev = _make_dev(beacon_seen=False)
        ok, _ = _eval_beacon_spoof("MAC", dev, {})
        assert ok is False

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=True)
    def test_authorized_skipped(self, _auth):
        dev = _make_dev()
        ok, _ = _eval_beacon_spoof("MAC", dev, {})
        assert ok is False

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    def test_stable_signal_not_flagged(self, _auth):
        dev = _make_dev(signal_history=[-60] * 20)
        ok, _ = _eval_beacon_spoof("MAC", dev, {})
        assert ok is False

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    def test_high_variance_flagged(self, _auth):
        # High variance in signals
        dev = _make_dev(signal_history=[-30, -80, -35, -85, -25, -90] * 10)
        ok, reason = _eval_beacon_spoof("MAC", dev, {})
        # variance > 150 * 1.5 → should be flagged
        assert ok is True
        assert "Beacon" in reason

    @patch("rules.eval_protocol.is_authorized_or_mesh_sibling", return_value=False)
    def test_high_variance_and_rate_flagged(self, _auth):
        # High variance + high frame rate
        now = time.time()
        dev = _make_dev(
            signal_history=[-30, -80, -35, -85, -25, -90] * 10,
            first_seen=now - 10,
            last_seen=now,
            frame_count=300,  # 30 frames/sec
        )
        ok, reason = _eval_beacon_spoof("MAC", dev, {})
        assert ok is True
        assert "variance" in reason.lower()
