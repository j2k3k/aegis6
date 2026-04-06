import time
import threading
import pytest
from unittest.mock import patch, MagicMock
from collections import deque
from dataclasses import dataclass


from models import DeviceState
from engines.risk_scoring import (
    _score_newness, _score_baseline, _score_security, _score_alerts,
    _score_signal_anomaly, _score_ssid_count, _score_chain_involvement,
    _score_p2p, _score_unauthorized, _score_mac_spoofing,
    _score_port_stealing, _score_isolation_bypass, _score_mesh_detection,
    _score_beacon_jitter, _score_bandit_device,
    score_device, score_all_devices, get_top_risks,
)


def _make_dev(**kwargs):
    dev = MagicMock(spec=DeviceState)
    now = time.time()
    dev.first_seen = kwargs.get("first_seen", now - 3600)
    dev.last_seen = kwargs.get("last_seen", now)
    dev.signal_history = deque(kwargs.get("signal_history", [-60] * 20), maxlen=200)
    dev.signals = dev.signal_history
    dev.ssids = kwargs.get("ssids", set())
    dev.ssids_probed = kwargs.get("ssids_probed", set())
    dev.channels_seen = deque(kwargs.get("channels_seen", [6]), maxlen=50)
    dev.channels = dev.channels_seen
    dev.vendor = kwargs.get("vendor", "TestVendor")
    dev.security = kwargs.get("security", "WPA2")
    dev.he_capable = kwargs.get("he_capable", False)
    dev.mfp_capable = kwargs.get("mfp_capable", True)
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
    dev.last_anomaly = kwargs.get("last_anomaly", "")
    dev.last_ssid = kwargs.get("last_ssid", "TestSSID")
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
    devices: list
    correlation_score: float = 0.9


class TestScoreNewness:
    @pytest.mark.parametrize("age_sec,score,check_reason", [
        (10, 15, True), (200, 10, False), (600, 5, False), (7200, 0, False),
    ])
    def test_by_age(self, age_sec, score, check_reason):
        dev = _make_dev(first_seen=time.time() - age_sec)
        pts, reason = _score_newness("MAC", dev)
        assert pts == score
        if check_reason:
            assert "1 minute" in reason


class TestScoreBaseline:
    @pytest.mark.parametrize("baseline,security,expected_score", [
        (None, "WPA2", 0),
        ({"devices": {}}, "WPA2", 20),
        ({"devices": {"MAC": {"security": "WPA2"}}}, "OPEN", 25),
        ({"devices": {"MAC": {"security": "WPA2"}}}, "WPA2", 0),
    ])
    @patch("engines.risk_scoring.state")
    def test_baseline(self, mock_state, baseline, security, expected_score):
        mock_state.active_baseline = baseline
        dev = _make_dev(security=security)
        pts, _ = _score_baseline("MAC", dev)
        assert pts == expected_score


class TestScoreSecurity:
    @pytest.mark.parametrize("security,mfp,score", [
        ("OPEN", True, 15), ("WEP", True, 20), ("WPA", True, 10),
        ("WPA2", False, 5), ("WPA2", True, 0),
    ])
    def test_security(self, security, mfp, score):
        dev = _make_dev(security=security, mfp_capable=mfp)
        pts, _ = _score_security("X", dev)
        assert pts == score


class TestScoreAlerts:
    @pytest.mark.parametrize("alerts,expected_score", [
        ([], 0),
        ([FakeAlert("MAC", "DEAUTH_FLOOD", "CRITICAL")], 15),
        ([FakeAlert("OTHER", "DEAUTH_FLOOD", "CRITICAL")], 0),
        ([FakeAlert("MAC", "PROBE_FLOOD", "LOW")], 2),
    ])
    @patch("engines.risk_scoring.state")
    def test_alerts(self, mock_state, alerts, expected_score):
        mock_state.recent_alerts = deque(alerts)
        mock_state.lock = MagicMock()
        pts, _ = _score_alerts("MAC")
        assert pts == expected_score


class TestScoreSignalAnomaly:
    @pytest.mark.parametrize("history,score", [
        ([-60] * 5, 0),
        ([-70] * 15 + [-30] * 5, 15),
        ([-70] * 15 + [-50] * 5, 8),
        ([-60] * 20, 0),
    ])
    def test_signal(self, history, score):
        dev = _make_dev(signal_history=history)
        dev.signals = dev.signal_history
        pts, _ = _score_signal_anomaly("X", dev)
        assert pts == score


class TestScoreSSIDCount:
    @pytest.mark.parametrize("count,score", [(1, 0), (3, 10), (6, 25)])
    def test_ssid_count(self, count, score):
        ssids = {chr(65 + i) for i in range(count)}
        dev = _make_dev(ssids=ssids)
        pts, _ = _score_ssid_count("X", dev)
        assert pts == score


class TestScoreChainInvolvement:
    @pytest.mark.parametrize("in_chain,expected_score", [(True, 18), (False, 0)])
    @patch("engines.risk_scoring.state")
    def test_chain(self, mock_state, in_chain, expected_score):
        if in_chain:
            # corr=0.9, endpoint (hop=0): round(20 * 0.9) = 18
            mock_state.chain_candidates = {"c1": FakeChain(devices=["MAC", "OTHER"])}
        else:
            mock_state.chain_candidates = {}
        mock_state.lock = MagicMock()
        pts, _ = _score_chain_involvement("MAC")
        assert pts == expected_score


class TestScoreP2P:
    @pytest.mark.parametrize("peers,expected_score", [(0, 0), (1, 5), (5, 15)])
    @patch("engines.risk_scoring.state")
    def test_p2p(self, mock_state, peers, expected_score):
        mock_state.p2p_graph = {"MAC": {f"P{i}" for i in range(peers)}}
        mock_state.lock = MagicMock()
        pts, _ = _score_p2p("MAC")
        assert pts == expected_score


class TestScoreUnauthorized:
    @pytest.mark.parametrize("authorized,expected_score", [(True, -15), (False, 0)])
    @patch("analysis.mac_utils.state")
    @patch("engines.risk_scoring.state")
    def test_unauthorized(self, mock_state, mock_analysis_state, authorized, expected_score):
        if authorized:
            mock_state.authorized_devices = {"MAC"}
            mock_analysis_state.authorized_devices = {"MAC"}
        else:
            mock_state.authorized_devices = set()
            mock_analysis_state.authorized_devices = set()
        mock_analysis_state.lock = threading.RLock()
        pts, _ = _score_unauthorized("MAC")
        assert pts == expected_score


class TestScoreMacSpoofing:
    @pytest.mark.parametrize("anomalies,rssi,expected_score", [
        (10, 10, 25), (6, 2, 15), (0, 0, 0),
    ])
    @patch("engines.risk_scoring.state")
    def test_spoofing(self, mock_state, anomalies, rssi, expected_score):
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = (
            {"MAC": {"anomalies": anomalies, "rssi_jumps": rssi}} if anomalies else {}
        )
        mock_state.mac_bssid_map = {}
        pts, _ = _score_mac_spoofing("MAC")
        assert pts == expected_score


class TestScorePortStealing:
    @pytest.mark.parametrize("bssid_count,expected_score", [(1, 0), (2, 20)])
    @patch("engines.risk_scoring.state")
    def test_port_stealing(self, mock_state, bssid_count, expected_score):
        mock_state.lock = MagicMock()
        mock_state.mac_bssid_map = {"X": {f"AP{i}" for i in range(bssid_count)}}
        pts, _ = _score_port_stealing("X")
        assert pts == expected_score


class TestScoreIsolationBypass:
    @pytest.mark.parametrize("has_gtk,expected_score", [(False, 0), (True, 20)])
    @patch("engines.risk_scoring.state")
    def test_isolation_bypass(self, mock_state, has_gtk, expected_score):
        mock_state.lock = MagicMock()
        now = time.time()
        mock_state.ap_broadcast_rate = (
            {"X": [now - i * 0.1 for i in range(50)]} if has_gtk else {}
        )
        mock_state.broadcast_reflection_tracker = {}
        pts, _ = _score_isolation_bypass("X")
        assert pts == expected_score


class TestScoreMeshDetection:
    @pytest.mark.parametrize("beacon,action,expected_score", [
        (False, False, 0),
        (True, False, 10),
        (False, True, 8),
    ])
    @patch("engines.risk_scoring.state")
    def test_mesh(self, mock_state, beacon, action, expected_score):
        mock_state.lock = MagicMock()
        mock_state.mesh_beacons = {"X": {"mesh_id": "rogue"}} if beacon else {}
        mock_state.mesh_action_sources = {"X": {1, 2}} if action else {}
        pts, _ = _score_mesh_detection("X")
        assert pts == expected_score


class TestScoreDevice:
    @patch("engines.risk_scoring.state")
    def test_unknown_device(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {}
        result = score_device("NONEXISTENT")
        assert result["score"] == 0 and result["level"] == "unknown"

    def _setup_full_mocks(self, mock_state, dev, mac="MAC", authorized=False):
        mock_state.lock = MagicMock()
        mock_state.device_history = {mac: dev}
        mock_state.active_baseline = None
        mock_state.recent_alerts = deque()
        mock_state.chain_candidates = {}
        mock_state.p2p_graph = {}
        mock_state.authorized_devices = {mac} if authorized else set()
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

    @patch("analysis.mac_utils.state")
    @patch("engines.risk_scoring.state")
    def test_normal_device(self, mock_state, mock_analysis_state):
        dev = _make_dev(first_seen=time.time() - 7200, security="WPA2", mfp_capable=True)
        self._setup_full_mocks(mock_state, dev, authorized=True)
        mock_analysis_state.lock = threading.RLock()
        mock_analysis_state.authorized_devices = {"MAC"}
        result = score_device("MAC")
        assert result["level"] == "normal" and result["score"] == 0

    @patch("engines.risk_scoring.state")
    def test_critical_device(self, mock_state):
        dev = _make_dev(first_seen=time.time() - 10, security="OPEN",
                        ssids={"A", "B", "C", "D", "E", "F"})
        self._setup_full_mocks(mock_state, dev, mac="ROGUE")
        mock_state.recent_alerts = deque([FakeAlert("ROGUE", "EVIL_TWIN", "CRITICAL")])
        result = score_device("ROGUE")
        assert result["score"] == 70 and result["level"] == "high"

    @patch("engines.risk_scoring.state")
    def test_score_clamped_at_100(self, mock_state):
        dev = _make_dev(first_seen=time.time() - 10, security="WEP",
                        ssids={"A", "B", "C", "D", "E", "F"})
        self._setup_full_mocks(mock_state, dev, mac="ROGUE")
        mock_state.active_baseline = {"devices": {}}
        mock_state.recent_alerts = deque([
            FakeAlert("ROGUE", "EVIL_TWIN", "CRITICAL"),
            FakeAlert("ROGUE", "DEAUTH_FLOOD", "CRITICAL"),
        ])
        mock_state.chain_candidates = {"c1": FakeChain(devices=["ROGUE", "OTHER"])}
        mock_state.p2p_graph = {"ROGUE": {"A", "B", "C"}}
        mock_state.mac_seq_tracker = {"ROGUE": {"anomalies": 12, "rssi_jumps": 12}}
        mock_state.mesh_beacons = {"ROGUE": {"mesh_id": "evil"}}
        result = score_device("ROGUE")
        assert result["score"] == 100


class TestScoreAllDevices:
    @patch("engines.risk_scoring.state")
    @patch("engines.risk_scoring.score_device")
    def test_filters_deauth_prefixed_keys(self, mock_score, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {"MAC": _make_dev(), "deauth_X": _make_dev()}
        mock_state.recent_alerts = []
        mock_score.return_value = {"bssid": "MAC", "score": 50}
        score_all_devices()
        assert mock_score.call_args[0][0] == "MAC"

    @patch("engines.risk_scoring.state")
    @patch("engines.risk_scoring.score_device")
    def test_sorted_highest_first(self, mock_score, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {"A": _make_dev(), "B": _make_dev()}
        mock_state.recent_alerts = []
        mock_score.side_effect = [{"bssid": "A", "score": 20}, {"bssid": "B", "score": 80}]
        results = score_all_devices()
        assert results[0]["score"] == 80 and results[1]["score"] == 20


class TestGetTopRisks:
    @pytest.mark.parametrize("num_devices,top_n,expected_count", [(20, 5, 5), (1, 10, 1)])
    @patch("engines.risk_scoring.score_all_devices")
    def test_top_risks(self, mock_all, num_devices, top_n, expected_count):
        mock_all.return_value = [{"score": i} for i in range(num_devices, 0, -1)]
        top = get_top_risks(top_n)
        assert len(top) == expected_count


class TestBeaconJitter:
    def test_no_dev_returns_zero(self):
        score, _ = _score_beacon_jitter("MAC", dev=None)
        assert score == 0

    def test_insufficient_timestamps(self):
        dev = _make_dev()
        dev.times = [time.time() + i * 0.1024 for i in range(10)]
        score, _ = _score_beacon_jitter("MAC", dev=dev)
        assert score == 0

    def test_high_jitter_software_ap(self):
        pytest.importorskip("numpy")
        import random
        random.seed(42)
        dev = _make_dev()
        t0 = time.time()
        times = [t0]
        for i in range(80):
            times.append(times[-1] + 0.1024 + random.gauss(0, 0.010))
        dev.times = times
        score, _ = _score_beacon_jitter("MAC", dev=dev)
        assert score >= 8

    def test_stable_hardware_ap_zero(self):
        pytest.importorskip("numpy")
        import random
        random.seed(42)
        dev = _make_dev()
        t0 = time.time()
        times = [t0]
        for i in range(80):
            times.append(times[-1] + 0.1024 + random.gauss(0, 0.0001))
        dev.times = times
        score, _ = _score_beacon_jitter("MAC", dev=dev)
        assert score == 0


class TestBanditDevice:
    def test_no_dev_returns_zero(self):
        score, _ = _score_bandit_device("MAC", dev=None)
        assert score == 0

    def test_pwnagotchi_ssid(self):
        dev = _make_dev(ssids={"pwnagotchi-alpha"}, vendor="Unknown",
                        security="OPEN", frame_count=100)
        dev.he_capable = False
        score, reason = _score_bandit_device("MAC", dev=dev)
        assert score == 25 and "Pwnagotchi" in reason

    def test_pwnagotchi_oui(self):
        dev = _make_dev(vendor="Unknown", security="OPEN", frame_count=100)
        dev.he_capable = False
        score, reason = _score_bandit_device("DE:AD:BE:11:22:33", dev=dev)
        assert score == 20 and "OUI" in reason

    @patch("engines.risk_scoring.state")
    def test_pineapple_oui(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.probe_response_tracker = {}
        dev = _make_dev(vendor="Unknown", security="OPEN", frame_count=100)
        dev.he_capable = False
        score, reason = _score_bandit_device("00:0C:43:11:22:33", dev=dev)
        assert score == 25 and "Pineapple" in reason

    @patch("engines.risk_scoring.state")
    def test_normal_device_zero(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.probe_response_tracker = {}
        dev = _make_dev(ssids={"HomeNetwork"}, vendor="Intel", security="WPA3",
                        he_capable=True, frame_count=5000)
        score, reason = _score_bandit_device("B4:2E:99:11:22:33", dev=dev)
        assert score == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
