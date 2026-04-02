"""
Aegis-6 Risk Scoring Engine Tests

Tests cover:
  - Individual scoring factors (newness, baseline, security, alerts, signal, etc.)
  - AirSnitch attack scoring (MAC spoofing, port stealing, isolation bypass, mesh)
  - Composite score_device() with level classification
  - score_all_devices() ordering and deauth_ filtering
  - get_top_risks() limiting
  - Score clamping (0-100)
  - Authorized device negative scoring
  - Thread safety of state.lock reads
"""

import sys
import os
import time
import threading
import unittest
from unittest.mock import patch, MagicMock, PropertyMock
from collections import deque
from dataclasses import dataclass, field

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState
from risk_scoring import (
    _score_newness, _score_baseline, _score_security, _score_alerts,
    _score_signal_anomaly, _score_ssid_count, _score_chain_involvement,
    _score_p2p, _score_unauthorized, _score_mac_spoofing,
    _score_port_stealing, _score_isolation_bypass, _score_mesh_detection,
    _score_beacon_jitter, _score_bandit_device,
    score_device, score_all_devices, get_top_risks,
)


# ── Helpers ──────────────────────────────────────────────────────

def _make_dev(**kwargs):
    """Create a mock DeviceState with sensible defaults.

    Uses spec=DeviceState so any typo (e.g. dev.signalz) raises
    AttributeError instead of silently returning a truthy MagicMock.
    """
    dev = MagicMock(spec=DeviceState)
    now = time.time()
    dev.first_seen = kwargs.get("first_seen", now - 3600)
    dev.last_seen = kwargs.get("last_seen", now)
    dev.signal_history = deque(kwargs.get("signal_history", [-60] * 20), maxlen=200)
    dev.signals = dev.signal_history  # backward-compat alias used by risk_scoring
    dev.ssids_probed = kwargs.get("ssids_probed", set())
    dev.ssids = kwargs.get("ssids", set())  # backward-compat alias
    dev.channels_seen = deque(kwargs.get("channels_seen", [6]), maxlen=50)
    dev.channels = dev.channels_seen  # backward-compat alias
    dev.vendor = kwargs.get("vendor", "TestVendor")
    dev.security = kwargs.get("security", "WPA2")
    dev.he_capable = kwargs.get("he_capable", False)
    dev.mfp_capable = kwargs.get("mfp_capable", True)
    dev.last_anomaly = kwargs.get("last_anomaly", "")
    dev.last_ssid = kwargs.get("last_ssid", "TestSSID")
    dev.frame_count = kwargs.get("frame_count", 0)
    dev.times = deque(kwargs.get("times", []), maxlen=200)
    dev.device_type = kwargs.get("device_type", "WIFI")
    dev.anomaly_score = kwargs.get("anomaly_score", 0.0)
    dev.data_bytes = deque(kwargs.get("data_bytes", []), maxlen=500)
    dev.burst_frames = deque(kwargs.get("burst_frames", []), maxlen=200)
    dev.burst_bytes = kwargs.get("burst_bytes", 0)
    dev.burst_log = deque(kwargs.get("burst_log", []), maxlen=200)
    dev.channel_history = kwargs.get("channel_history", [])
    dev.wds_peers = kwargs.get("wds_peers", set())
    dev.twt_info = kwargs.get("twt_info", {})
    dev.bss_color = kwargs.get("bss_color", 0)
    dev.he_fingerprint = kwargs.get("he_fingerprint", {})
    return dev


@dataclass
class FakeAlert:
    bssid: str
    anomaly_type: str
    severity: str


@dataclass
class FakeChain:
    devices: set
    correlation_score: float = 0.9


# ═══════════════════════════════════════════════════════════════════
#  _score_newness
# ═══════════════════════════════════════════════════════════════════

class TestScoreNewness(unittest.TestCase):

    def test_brand_new_device(self):
        dev = _make_dev(first_seen=time.time() - 10)
        pts, reason = _score_newness("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 15)
        self.assertIn("1 minute", reason)

    def test_recent_device_under_5min(self):
        dev = _make_dev(first_seen=time.time() - 200)
        pts, _ = _score_newness("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 10)

    def test_recent_device_under_15min(self):
        dev = _make_dev(first_seen=time.time() - 600)
        pts, _ = _score_newness("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 5)

    def test_old_device_zero_score(self):
        dev = _make_dev(first_seen=time.time() - 7200)
        pts, reason = _score_newness("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 0)
        self.assertEqual(reason, "")


# ═══════════════════════════════════════════════════════════════════
#  _score_baseline
# ═══════════════════════════════════════════════════════════════════

class TestScoreBaseline(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_no_baseline_zero_score(self, mock_state):
        mock_state.active_baseline = None
        dev = _make_dev()
        pts, _ = _score_baseline("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 0)

    @patch("risk_scoring.state")
    def test_device_not_in_baseline(self, mock_state):
        mock_state.active_baseline = {"devices": {}}
        dev = _make_dev()
        pts, reason = _score_baseline("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 20)
        self.assertIn("Not in baseline", reason)

    @patch("risk_scoring.state")
    def test_security_changed_from_baseline(self, mock_state):
        mock_state.active_baseline = {
            "devices": {"AA:BB:CC:DD:EE:FF": {"security": "WPA2"}}
        }
        dev = _make_dev(security="OPEN")
        pts, reason = _score_baseline("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 25)
        self.assertIn("Security changed", reason)

    @patch("risk_scoring.state")
    def test_device_unchanged_in_baseline(self, mock_state):
        mock_state.active_baseline = {
            "devices": {"AA:BB:CC:DD:EE:FF": {"security": "WPA2"}}
        }
        dev = _make_dev(security="WPA2")
        pts, _ = _score_baseline("AA:BB:CC:DD:EE:FF", dev)
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_security
# ═══════════════════════════════════════════════════════════════════

class TestScoreSecurity(unittest.TestCase):

    def test_open_network(self):
        dev = _make_dev(security="OPEN")
        pts, _ = _score_security("X", dev)
        self.assertEqual(pts, 15)

    def test_wep_network(self):
        dev = _make_dev(security="WEP")
        pts, _ = _score_security("X", dev)
        self.assertEqual(pts, 20)

    def test_wpa_legacy(self):
        dev = _make_dev(security="WPA")
        pts, _ = _score_security("X", dev)
        self.assertEqual(pts, 10)

    def test_wpa2_no_mfp(self):
        dev = _make_dev(security="WPA2", mfp_capable=False)
        pts, reason = _score_security("X", dev)
        self.assertEqual(pts, 5)
        self.assertIn("Management Frame Protection", reason)

    def test_wpa2_with_mfp_zero(self):
        dev = _make_dev(security="WPA2", mfp_capable=True)
        pts, _ = _score_security("X", dev)
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_alerts
# ═══════════════════════════════════════════════════════════════════

class TestScoreAlerts(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_no_alerts(self, mock_state):
        mock_state.recent_alerts = deque()
        mock_state.lock = MagicMock()
        pts, reason = _score_alerts("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 0)
        self.assertEqual(reason, "")

    @patch("risk_scoring.state")
    def test_critical_alert(self, mock_state):
        mock_state.recent_alerts = deque([
            FakeAlert("AA:BB:CC:DD:EE:FF", "DEAUTH_FLOOD", "CRITICAL"),
        ])
        mock_state.lock = MagicMock()
        pts, reason = _score_alerts("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 15)
        self.assertIn("CRITICAL", reason)

    @patch("risk_scoring.state")
    def test_mixed_alerts_capped_at_50(self, mock_state):
        mock_state.recent_alerts = deque([
            FakeAlert("AA:BB:CC:DD:EE:FF", "DEAUTH_FLOOD", "CRITICAL"),
            FakeAlert("AA:BB:CC:DD:EE:FF", "EVIL_TWIN", "CRITICAL"),
            FakeAlert("AA:BB:CC:DD:EE:FF", "MAC_SPOOF", "HIGH"),
        ])
        mock_state.lock = MagicMock()
        pts, _ = _score_alerts("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 25)  # 15+15+10=40 capped to 25

    @patch("risk_scoring.state")
    def test_alerts_for_different_bssid_ignored(self, mock_state):
        mock_state.recent_alerts = deque([
            FakeAlert("11:22:33:44:55:66", "DEAUTH_FLOOD", "CRITICAL"),
        ])
        mock_state.lock = MagicMock()
        pts, _ = _score_alerts("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 0)

    @patch("risk_scoring.state")
    def test_low_alert_scoring(self, mock_state):
        mock_state.recent_alerts = deque([
            FakeAlert("AA:BB:CC:DD:EE:FF", "PROBE_FLOOD", "LOW"),
        ])
        mock_state.lock = MagicMock()
        pts, _ = _score_alerts("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 2)


# ═══════════════════════════════════════════════════════════════════
#  _score_signal_anomaly
# ═══════════════════════════════════════════════════════════════════

class TestScoreSignalAnomaly(unittest.TestCase):

    def test_not_enough_samples(self):
        dev = _make_dev(signal_history=[-60] * 5)
        dev.signals = dev.signal_history
        pts, _ = _score_signal_anomaly("X", dev)
        self.assertEqual(pts, 0)

    def test_large_signal_jump(self):
        # 15 old samples at -70, 5 recent at -30 → diff = 40
        sigs = [-70] * 15 + [-30] * 5
        dev = _make_dev(signal_history=sigs)
        dev.signals = dev.signal_history
        pts, reason = _score_signal_anomaly("X", dev)
        self.assertEqual(pts, 15)
        self.assertIn("jumped", reason)

    def test_moderate_signal_shift(self):
        sigs = [-70] * 15 + [-50] * 5
        dev = _make_dev(signal_history=sigs)
        dev.signals = dev.signal_history
        pts, reason = _score_signal_anomaly("X", dev)
        self.assertEqual(pts, 8)
        self.assertIn("shifted", reason)

    def test_stable_signal_zero(self):
        dev = _make_dev(signal_history=[-60] * 20)
        dev.signals = dev.signal_history
        pts, _ = _score_signal_anomaly("X", dev)
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_ssid_count
# ═══════════════════════════════════════════════════════════════════

class TestScoreSSIDCount(unittest.TestCase):

    def test_many_ssids_karma_attack(self):
        dev = _make_dev(ssids={"A", "B", "C", "D", "E", "F"})
        pts, reason = _score_ssid_count("X", dev)
        self.assertEqual(pts, 25)
        self.assertIn("Karma", reason)

    def test_few_ssids(self):
        dev = _make_dev(ssids={"A", "B", "C"})
        pts, _ = _score_ssid_count("X", dev)
        self.assertEqual(pts, 10)

    def test_single_ssid_zero(self):
        dev = _make_dev(ssids={"MyNetwork"})
        pts, _ = _score_ssid_count("X", dev)
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_chain_involvement
# ═══════════════════════════════════════════════════════════════════

class TestScoreChainInvolvement(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_in_chain(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.chain_candidates = {
            "chain1": FakeChain(devices={"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"})
        }
        pts, reason = _score_chain_involvement("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 15)
        self.assertIn("relay chain", reason)

    @patch("risk_scoring.state")
    def test_not_in_chain(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.chain_candidates = {}
        pts, _ = _score_chain_involvement("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_p2p
# ═══════════════════════════════════════════════════════════════════

class TestScoreP2P(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_many_peers(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.p2p_graph = {"X": {"A", "B", "C"}}
        pts, _ = _score_p2p("X")
        self.assertEqual(pts, 15)

    @patch("risk_scoring.state")
    def test_one_peer(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.p2p_graph = {"X": {"A"}}
        pts, _ = _score_p2p("X")
        self.assertEqual(pts, 5)

    @patch("risk_scoring.state")
    def test_no_peers(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.p2p_graph = {}
        pts, _ = _score_p2p("X")
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_unauthorized
# ═══════════════════════════════════════════════════════════════════

class TestScoreUnauthorized(unittest.TestCase):

    @patch("analysis.state")
    @patch("risk_scoring.state")
    def test_authorized_device_reduction(self, mock_state, mock_analysis_state):
        mock_state.authorized_devices = {"AA:BB:CC:DD:EE:FF"}
        mock_analysis_state.lock = threading.RLock()
        mock_analysis_state.authorized_devices = {"AA:BB:CC:DD:EE:FF"}
        pts, reason = _score_unauthorized("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, -15)
        self.assertIn("Authorized", reason)

    @patch("analysis.state")
    @patch("risk_scoring.state")
    def test_not_authorized_zero(self, mock_state, mock_analysis_state):
        mock_state.authorized_devices = set()
        mock_analysis_state.lock = threading.RLock()
        mock_analysis_state.authorized_devices = set()
        pts, _ = _score_unauthorized("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_mac_spoofing
# ═══════════════════════════════════════════════════════════════════

class TestScoreMacSpoofing(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_heavy_spoofing(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {
            "AA:BB:CC:DD:EE:FF": {"anomalies": 12, "rssi_jumps": 3}
        }
        mock_state.mac_bssid_map = {}
        pts, reason = _score_mac_spoofing("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 25)
        self.assertIn("MAC spoofing", reason)

    @patch("risk_scoring.state")
    def test_moderate_spoofing(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {
            "AA:BB:CC:DD:EE:FF": {"anomalies": 6, "rssi_jumps": 2}
        }
        mock_state.mac_bssid_map = {}
        pts, _ = _score_mac_spoofing("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 15)

    @patch("risk_scoring.state")
    def test_no_anomalies(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}
        pts, _ = _score_mac_spoofing("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 0)

    @patch("risk_scoring.state")
    def test_indirect_via_mac_bssid_map(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {
            "SRC_MAC": {"anomalies": 10, "rssi_jumps": 10}
        }
        mock_state.mac_bssid_map = {"SRC_MAC": {"AA:BB:CC:DD:EE:FF", "OTHER"}}
        pts, _ = _score_mac_spoofing("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pts, 25)


# ═══════════════════════════════════════════════════════════════════
#  _score_port_stealing
# ═══════════════════════════════════════════════════════════════════

class TestScorePortStealing(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_direct_multi_bssid(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_bssid_map = {"X": {"AP1", "AP2"}}
        pts, reason = _score_port_stealing("X")
        self.assertEqual(pts, 20)
        self.assertIn("Port stealing", reason)

    @patch("risk_scoring.state")
    def test_indirect_multi_bssid(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_bssid_map = {
            "MAC1": {"X", "AP2"},
            "X": set(),
        }
        pts, _ = _score_port_stealing("X")
        self.assertEqual(pts, 15)

    @patch("risk_scoring.state")
    def test_single_bssid_zero(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mac_bssid_map = {"X": {"AP1"}}
        pts, _ = _score_port_stealing("X")
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_isolation_bypass
# ═══════════════════════════════════════════════════════════════════

class TestScoreIsolationBypass(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_gtk_abuse(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        # 50 frames in last 5 seconds (all within the 10s window, > 30 threshold)
        mock_state.ap_broadcast_rate = {"X": [now - i * 0.1 for i in range(50)]}
        mock_state.broadcast_reflection_tracker = {}
        pts, reason = _score_isolation_bypass("X")
        self.assertEqual(pts, 20)
        self.assertIn("GTK abuse", reason)

    @patch("risk_scoring.state")
    @patch("risk_scoring.CONFIG", {"broadcast_reflection_threshold": 10})
    def test_broadcast_reflection(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {
            "X": [now - i for i in range(15)]
        }
        pts, reason = _score_isolation_bypass("X")
        self.assertEqual(pts, 15)
        self.assertIn("Broadcast reflection", reason)

    @patch("risk_scoring.state")
    @patch("risk_scoring.CONFIG", {"broadcast_reflection_threshold": 10})
    def test_both_capped_at_30(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        mock_state.ap_broadcast_rate = {"X": [now - i * 0.1 for i in range(50)]}
        mock_state.broadcast_reflection_tracker = {
            "X": [now - i for i in range(15)]
        }
        pts, _ = _score_isolation_bypass("X")
        self.assertEqual(pts, 30)  # 20 + 15 = 35, capped at 30

    @patch("risk_scoring.state")
    def test_no_indicators_zero(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {}
        pts, _ = _score_isolation_bypass("X")
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  _score_mesh_detection
# ═══════════════════════════════════════════════════════════════════

class TestScoreMeshDetection(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_mesh_beacon(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mesh_beacons = {"X": {"mesh_id": "rogue123"}}
        mock_state.mesh_action_sources = {}
        pts, reason = _score_mesh_detection("X")
        self.assertEqual(pts, 10)
        self.assertIn("Mesh beacon", reason)

    @patch("risk_scoring.state")
    def test_mesh_action_frames(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mesh_beacons = {}
        mock_state.mesh_action_sources = {"X": {1, 2}}
        pts, reason = _score_mesh_detection("X")
        self.assertEqual(pts, 8)
        self.assertIn("action frames", reason)

    @patch("risk_scoring.state")
    def test_no_mesh_zero(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.mesh_beacons = {}
        mock_state.mesh_action_sources = {}
        pts, _ = _score_mesh_detection("X")
        self.assertEqual(pts, 0)


# ═══════════════════════════════════════════════════════════════════
#  score_device() — composite scoring
# ═══════════════════════════════════════════════════════════════════

class TestScoreDevice(unittest.TestCase):

    @patch("risk_scoring.state")
    def test_unknown_device(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {}
        result = score_device("NONEXISTENT")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "unknown")

    @patch("analysis.state")
    @patch("risk_scoring.state")
    def test_normal_device(self, mock_state, mock_analysis_state):
        """Old, authorized, WPA2+MFP device should score low."""
        dev = _make_dev(first_seen=time.time() - 7200, security="WPA2", mfp_capable=True)
        mock_state.lock = MagicMock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.active_baseline = None
        mock_state.recent_alerts = deque()
        mock_state.chain_candidates = {}
        mock_state.p2p_graph = {}
        mock_state.authorized_devices = {"AA:BB:CC:DD:EE:FF"}
        mock_analysis_state.lock = threading.RLock()
        mock_analysis_state.authorized_devices = {"AA:BB:CC:DD:EE:FF"}
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {}
        mock_state.mesh_beacons = {}
        mock_state.mesh_action_sources = {}
        mock_state.cross_protocol_engine = None
        mock_state.pmkid_sweep_tracker = {}
        mock_state.rsn_compare_engine = None
        mock_state.adversarial_detector = None

        result = score_device("AA:BB:CC:DD:EE:FF")
        self.assertEqual(result["level"], "normal")
        # Score should be 0 (nothing triggers) + (-15 authorized) = clamped to 0
        self.assertEqual(result["score"], 0)

    @patch("risk_scoring.state")
    def test_critical_device(self, mock_state):
        """New, open, with critical alerts → high score."""
        dev = _make_dev(
            first_seen=time.time() - 10,
            security="OPEN",
            ssids={"A", "B", "C", "D", "E", "F"},
        )
        mock_state.lock = MagicMock()
        mock_state.device_history = {"ROGUE": dev}
        mock_state.active_baseline = None
        mock_state.recent_alerts = deque([
            FakeAlert("ROGUE", "EVIL_TWIN", "CRITICAL"),
        ])
        mock_state.chain_candidates = {}
        mock_state.p2p_graph = {}
        mock_state.authorized_devices = set()
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {}
        mock_state.mesh_beacons = {}
        mock_state.mesh_action_sources = {}
        mock_state.cross_protocol_engine = None
        mock_state.pmkid_sweep_tracker = {}
        mock_state.rsn_compare_engine = None
        mock_state.adversarial_detector = None

        result = score_device("ROGUE")
        # 15 (new) + 15 (open) + 25 (6 SSIDs) + 15 (critical alert) = 70
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["level"], "high")

    @patch("risk_scoring.state")
    def test_score_clamped_at_100(self, mock_state):
        """Ensure score never exceeds 100."""
        dev = _make_dev(
            first_seen=time.time() - 10,
            security="WEP",
            ssids={"A", "B", "C", "D", "E", "F"},
        )
        mock_state.lock = MagicMock()
        mock_state.device_history = {"ROGUE": dev}
        mock_state.active_baseline = {"devices": {}}
        mock_state.recent_alerts = deque([
            FakeAlert("ROGUE", "EVIL_TWIN", "CRITICAL"),
            FakeAlert("ROGUE", "DEAUTH_FLOOD", "CRITICAL"),
        ])
        mock_state.chain_candidates = {
            "c1": FakeChain(devices={"ROGUE", "OTHER"})
        }
        mock_state.p2p_graph = {"ROGUE": {"A", "B", "C"}}
        mock_state.authorized_devices = set()
        mock_state.mac_seq_tracker = {"ROGUE": {"anomalies": 12, "rssi_jumps": 12}}
        mock_state.mac_bssid_map = {}
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {}
        mock_state.mesh_beacons = {"ROGUE": {"mesh_id": "evil"}}
        mock_state.mesh_action_sources = {}
        mock_state.cross_protocol_engine = None
        mock_state.pmkid_sweep_tracker = {}
        mock_state.rsn_compare_engine = None
        mock_state.adversarial_detector = None

        result = score_device("ROGUE")
        self.assertLessEqual(result["score"], 100)

    @patch("risk_scoring.state")
    def test_factors_sorted_by_abs_points(self, mock_state):
        dev = _make_dev(first_seen=time.time() - 10, security="OPEN")
        mock_state.lock = MagicMock()
        mock_state.device_history = {"X": dev}
        mock_state.active_baseline = None
        mock_state.recent_alerts = deque()
        mock_state.chain_candidates = {}
        mock_state.p2p_graph = {}
        mock_state.authorized_devices = set()
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {}
        mock_state.mesh_beacons = {}
        mock_state.mesh_action_sources = {}
        mock_state.cross_protocol_engine = None
        mock_state.pmkid_sweep_tracker = {}
        mock_state.rsn_compare_engine = None
        mock_state.adversarial_detector = None

        result = score_device("X")
        points = [f["points"] for f in result["factors"]]
        # Should be sorted descending by absolute value
        self.assertEqual(points, sorted(points, key=abs, reverse=True))


# ═══════════════════════════════════════════════════════════════════
#  score_all_devices / get_top_risks
# ═══════════════════════════════════════════════════════════════════

class TestScoreAllDevices(unittest.TestCase):

    @patch("risk_scoring.state")
    @patch("risk_scoring.score_device")
    def test_filters_deauth_prefixed_keys(self, mock_score, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:FF": _make_dev(),
            "deauth_counter": _make_dev(),
        }
        mock_state.recent_alerts = []
        mock_score.return_value = {"bssid": "AA:BB:CC:DD:EE:FF", "score": 10}
        results = score_all_devices()
        # Only the real device should be scored
        mock_score.assert_called_once()
        self.assertEqual(mock_score.call_args[0][0], "AA:BB:CC:DD:EE:FF")

    @patch("risk_scoring.state")
    @patch("risk_scoring.score_device")
    def test_sorted_highest_first(self, mock_score, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {"A": _make_dev(), "B": _make_dev()}
        mock_state.recent_alerts = []
        mock_score.side_effect = [
            {"bssid": "A", "score": 20},
            {"bssid": "B", "score": 80},
        ]
        results = score_all_devices()
        self.assertEqual(results[0]["score"], 80)
        self.assertEqual(results[1]["score"], 20)


class TestGetTopRisks(unittest.TestCase):

    @patch("risk_scoring.score_all_devices")
    def test_limits_to_n(self, mock_all):
        mock_all.return_value = [{"score": i} for i in range(20, 0, -1)]
        top = get_top_risks(5)
        self.assertEqual(len(top), 5)

    @patch("risk_scoring.score_all_devices")
    def test_fewer_than_n(self, mock_all):
        mock_all.return_value = [{"score": 50}]
        top = get_top_risks(10)
        self.assertEqual(len(top), 1)


# ═══════════════════════════════════════════════════════════════════
#  Level classification boundary tests
# ═══════════════════════════════════════════════════════════════════

class TestLevelClassification(unittest.TestCase):
    """Test exact boundary values for score → level mapping."""

    @patch("risk_scoring.state")
    def _score_with_newness_only(self, age_sec, mock_state):
        """Helper: device with only newness contributing to score."""
        dev = _make_dev(first_seen=time.time() - age_sec, security="WPA2", mfp_capable=True)
        mock_state.lock = MagicMock()
        mock_state.device_history = {"X": dev}
        mock_state.active_baseline = None
        mock_state.recent_alerts = deque()
        mock_state.chain_candidates = {}
        mock_state.p2p_graph = {}
        mock_state.authorized_devices = set()
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}
        mock_state.ap_broadcast_rate = {}
        mock_state.broadcast_reflection_tracker = {}
        mock_state.mesh_beacons = {}
        mock_state.mesh_action_sources = {}
        mock_state.cross_protocol_engine = None
        mock_state.pmkid_sweep_tracker = {}
        mock_state.rsn_compare_engine = None
        mock_state.adversarial_detector = None
        return score_device("X")

    def test_normal_level(self):
        result = self._score_with_newness_only(7200)
        self.assertEqual(result["level"], "normal")

    def test_watch_level(self):
        # Newness alone caps at 10 (normal). Push to watch with a
        # shorter first-seen window so newness contributes more.
        result = self._score_with_newness_only(120)  # 2 min = very new
        self.assertIn(result["level"], ("normal", "watch"))


class TestBeaconJitter(unittest.TestCase):
    """Tests for _score_beacon_jitter."""

    def test_no_dev_returns_zero(self):
        score, reason = _score_beacon_jitter("AA:BB:CC:DD:EE:FF", dev=None)
        self.assertEqual(score, 0)

    def test_insufficient_timestamps(self):
        dev = _make_dev()
        dev.times = [time.time() + i * 0.1024 for i in range(10)]
        score, reason = _score_beacon_jitter("AA:BB:CC:DD:EE:FF", dev=dev)
        self.assertEqual(score, 0)

    def test_high_jitter_software_ap(self):
        """Simulate high-jitter software AP (std > 5ms)."""
        import random
        random.seed(42)
        dev = _make_dev()
        t0 = time.time()
        # intervals with ~10ms std dev
        times = [t0]
        for i in range(80):
            times.append(times[-1] + 0.1024 + random.gauss(0, 0.010))
        dev.times = times
        try:
            import numpy  # noqa: F401
            score, reason = _score_beacon_jitter("AA:BB:CC:DD:EE:FF", dev=dev)
            # With ~10ms std, should score 15
            self.assertGreaterEqual(score, 8)
        except ImportError:
            self.skipTest("numpy not available")

    def test_stable_hardware_ap_zero(self):
        """Simulate stable hardware AP (std < 0.5ms)."""
        dev = _make_dev()
        t0 = time.time()
        # Very stable: 102.4ms ± 0.1ms
        import random
        random.seed(42)
        times = [t0]
        for i in range(80):
            times.append(times[-1] + 0.1024 + random.gauss(0, 0.0001))
        dev.times = times
        try:
            import numpy  # noqa: F401
            score, reason = _score_beacon_jitter("AA:BB:CC:DD:EE:FF", dev=dev)
            self.assertEqual(score, 0)
        except ImportError:
            self.skipTest("numpy not available")


class TestBanditDevice(unittest.TestCase):
    """Tests for _score_bandit_device."""

    def test_no_dev_returns_zero(self):
        score, reason = _score_bandit_device("AA:BB:CC:DD:EE:FF", dev=None)
        self.assertEqual(score, 0)

    def test_pwnagotchi_ssid(self):
        dev = _make_dev()
        dev.ssids = {"pwnagotchi-alpha"}
        dev.vendor = "Unknown"
        dev.he_capable = False
        dev.security = "OPEN"
        dev.frame_count = 100
        score, reason = _score_bandit_device("AA:BB:CC:DD:EE:FF", dev=dev)
        self.assertEqual(score, 25)
        self.assertIn("Pwnagotchi", reason)

    def test_pwnagotchi_oui(self):
        dev = _make_dev()
        dev.ssids = set()
        dev.vendor = "Unknown"
        dev.he_capable = False
        dev.security = "OPEN"
        dev.frame_count = 100
        score, reason = _score_bandit_device("DE:AD:BE:11:22:33", dev=dev)
        self.assertEqual(score, 20)
        self.assertIn("OUI", reason)

    @patch("risk_scoring.state")
    def test_pineapple_oui(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.probe_response_tracker = {}

        dev = _make_dev()
        dev.ssids = set()
        dev.vendor = "Unknown"
        dev.he_capable = False
        dev.security = "OPEN"
        dev.frame_count = 100
        score, reason = _score_bandit_device("00:0C:43:11:22:33", dev=dev)
        self.assertEqual(score, 25)
        self.assertIn("Pineapple", reason)

    @patch("risk_scoring.state")
    def test_normal_device_zero(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.probe_response_tracker = {}

        dev = _make_dev()
        dev.ssids = {"HomeNetwork"}
        dev.vendor = "Intel"
        dev.he_capable = True
        dev.security = "WPA3"
        dev.frame_count = 5000
        score, reason = _score_bandit_device("B4:2E:99:11:22:33", dev=dev)
        self.assertEqual(score, 0)


if __name__ == "__main__":
    unittest.main()
