"""Additional risk_scoring tests — covers the ML/clock/IE/ vendor/PMKID score functions."""

import time
import pytest
from collections import deque
from unittest.mock import patch, MagicMock
from dataclasses import dataclass

from models import DeviceState
from engines.risk_scoring import (
    _score_longevity, _score_temporal_entropy, _score_cross_protocol,
    _score_adversarial, _score_rsn_changes, _score_pmkid_sweep,
    _score_vendor_risk, _score_ml_anomaly, _score_clock_skew,
    _score_beacon_hash, _score_ie_fingerprint, _score_ie_order,
    _score_probe_burst,
)


def _make_dev(**kwargs):
    """Build a MagicMock device with sensible defaults."""
    dev = MagicMock(spec=DeviceState)
    now = time.time()
    dev.first_seen = kwargs.get("first_seen", now - 3600)
    dev.last_seen = kwargs.get("last_seen", now)
    dev.signal_history = deque(kwargs.get("signal_history", [-60] * 20), maxlen=200)
    dev.signals = dev.signal_history
    dev.ssids = kwargs.get("ssids", set())
    dev.ssids_probed = kwargs.get("ssids_probed", set())
    dev.channels_seen = set(kwargs.get("channels_seen", [6]))
    dev.channels = dev.channels_seen
    dev.vendor = kwargs.get("vendor", "TestVendor")
    dev.security = kwargs.get("security", "WPA2")
    dev.he_capable = kwargs.get("he_capable", False)
    dev.mfp_capable = kwargs.get("mfp_capable", True)
    dev.beacon_seen = kwargs.get("beacon_seen", True)
    dev.frame_count = kwargs.get("frame_count", 100)
    dev.times = deque(kwargs.get("times", []), maxlen=200)
    dev.device_type = kwargs.get("device_type", "WIFI")
    dev.anomaly_score = kwargs.get("anomaly_score", 0.0)
    dev.data_bytes = deque(kwargs.get("data_bytes", []), maxlen=500)
    dev.last_ssid = kwargs.get("last_ssid", "TestSSID")
    dev.he_fingerprint = kwargs.get("he_fingerprint", {})
    return dev


# ──────────────────────────────────────────────────────────────────
#  _score_longevity
# ──────────────────────────────────────────────────────────────────

class TestScoreLongevity:
    def test_young_device_zero(self):
        dev = _make_dev(first_seen=time.time() - 30)
        pts, _ = _score_longevity("MAC", dev)
        assert pts == 0

    def test_few_signals_zero(self):
        dev = _make_dev(first_seen=time.time() - 7200, signal_history=[-60] * 2)
        dev.signals = dev.signal_history
        pts, _ = _score_longevity("MAC", dev)
        assert pts == 0

    def test_long_stable_reduces_score(self):
        dev = _make_dev(
            first_seen=time.time() - 7200,
            signal_history=[-60, -61, -59, -60, -60, -60, -61, -59, -60, -60] * 3,
        )
        dev.signals = dev.signal_history
        pts, reason = _score_longevity("MAC", dev)
        # Should be negative (reduction)
        assert pts < 0
        assert "stable" in reason.lower() or "long" in reason.lower()

    def test_unstable_signal_small_reduction_only(self):
        # Old device but unstable signal → gets -10 (age > 300) not -20 (age > 1800 AND stable)
        dev = _make_dev(
            first_seen=time.time() - 7200,
            signal_history=[-40, -80, -45, -85, -30, -90] * 10,
        )
        dev.signals = dev.signal_history
        pts, reason = _score_longevity("MAC", dev)
        # Unstable → generic -10 reduction, NOT the -20 "stable" reward
        assert pts == -10
        assert "stable" not in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _score_temporal_entropy
# ──────────────────────────────────────────────────────────────────

class TestScoreTemporalEntropy:
    @patch("engines.risk_scoring.state")
    def test_unknown_device(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.device_history = {}
        pts, _ = _score_temporal_entropy("MAC")
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_young_device_zero(self, mock_state):
        mock_state.lock = MagicMock()
        dev = _make_dev(first_seen=time.time() - 10, times=[time.time()] * 15)
        mock_state.device_history = {"MAC": dev}
        pts, _ = _score_temporal_entropy("MAC")
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_regular_timing_low_entropy(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        # Regular 1-second intervals — all in same bin, low entropy
        times = [now - 100 + i for i in range(100)]
        dev = _make_dev(first_seen=now - 200, times=times)
        mock_state.device_history = {"MAC": dev}
        pts, _ = _score_temporal_entropy("MAC")
        assert pts == 0  # Regular → not flagged

    @patch("engines.risk_scoring.state")
    def test_high_entropy_flagged(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        # Mix of very different intervals — high entropy
        times = [now - 200]
        for i in range(20):
            times.append(times[-1] + 0.1)
        for i in range(20):
            times.append(times[-1] + 5.0)
        for i in range(20):
            times.append(times[-1] + 100.0)
        dev = _make_dev(first_seen=now - 500, times=times, channels_seen={1, 6, 11})
        mock_state.device_history = {"MAC": dev}
        pts, reason = _score_temporal_entropy("MAC")
        assert pts > 0
        assert "entropy" in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _score_cross_protocol
# ──────────────────────────────────────────────────────────────────

class TestScoreCrossProtocol:
    @patch("engines.risk_scoring.state")
    def test_no_engine(self, mock_state):
        mock_state.cross_protocol_engine = None
        pts, _ = _score_cross_protocol("MAC")
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_confirmed_cross_protocol_link_reduces_score(self, mock_state):
        engine = MagicMock()
        engine.get_device_cluster = MagicMock(return_value={"confidence": 0.9})
        mock_state.cross_protocol_engine = engine
        pts, reason = _score_cross_protocol("MAC")
        assert pts == -5
        assert "cross-protocol" in reason.lower()

    @patch("engines.risk_scoring.state")
    def test_low_confidence_cluster_does_nothing(self, mock_state):
        engine = MagicMock()
        engine.get_device_cluster = MagicMock(return_value={"confidence": 0.3})
        engine._is_expected_ble_emitter = MagicMock(return_value=False)
        mock_state.cross_protocol_engine = engine
        # We need to avoid falling into the second branch
        del engine._lock
        pts, _ = _score_cross_protocol("MAC")
        assert pts == 0


# ──────────────────────────────────────────────────────────────────
#  _score_adversarial
# ──────────────────────────────────────────────────────────────────

class TestScoreAdversarial:
    @patch("engines.risk_scoring.state")
    def test_no_engine(self, mock_state):
        mock_state.adversarial_detector = None
        pts, _ = _score_adversarial("MAC")
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_detected_device_scores(self, mock_state):
        detector = MagicMock()
        detector.get_detections.return_value = [
            {"mac": "AA:BB:CC:DD:EE:FF", "score": 80,
             "indicators": [{"name": "signal_spoof"}, {"name": "timing_anomaly"}]},
        ]
        mock_state.adversarial_detector = detector
        pts, reason = _score_adversarial("AA:BB:CC:DD:EE:FF")
        assert pts == 20  # min(20, 80 // 4)
        assert "signal_spoof" in reason

    @patch("engines.risk_scoring.state")
    def test_undetected_device_zero(self, mock_state):
        detector = MagicMock()
        detector.get_detections.return_value = [
            {"mac": "OTHER_MAC", "score": 60, "indicators": [{"name": "x"}]},
        ]
        mock_state.adversarial_detector = detector
        pts, _ = _score_adversarial("AA:BB:CC:DD:EE:FF")
        assert pts == 0


# ──────────────────────────────────────────────────────────────────
#  _score_rsn_changes
# ──────────────────────────────────────────────────────────────────

class TestScoreRsnChanges:
    @patch("engines.risk_scoring.state")
    def test_no_engine(self, mock_state):
        mock_state.rsn_compare_engine = None
        pts, _ = _score_rsn_changes("MAC")
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_downgrade_scores_high(self, mock_state):
        engine = MagicMock()
        engine.get_changes.return_value = [
            {"is_downgrade": True, "similarity": 0.3},
        ]
        mock_state.rsn_compare_engine = engine
        pts, reason = _score_rsn_changes("MAC")
        assert pts == 20
        assert "downgrade" in reason.lower()

    @patch("engines.risk_scoring.state")
    def test_significant_change(self, mock_state):
        engine = MagicMock()
        engine.get_changes.return_value = [
            {"is_downgrade": False, "similarity": 0.5},
        ]
        mock_state.rsn_compare_engine = engine
        pts, reason = _score_rsn_changes("MAC")
        assert pts == 12
        assert "significantly" in reason.lower()

    @patch("engines.risk_scoring.state")
    def test_minor_change(self, mock_state):
        engine = MagicMock()
        engine.get_changes.return_value = [
            {"is_downgrade": False, "similarity": 0.85},
        ]
        mock_state.rsn_compare_engine = engine
        pts, reason = _score_rsn_changes("MAC")
        assert pts == 5
        assert "minor" in reason.lower()

    @patch("engines.risk_scoring.state")
    def test_no_changes(self, mock_state):
        engine = MagicMock()
        engine.get_changes.return_value = []
        mock_state.rsn_compare_engine = engine
        pts, _ = _score_rsn_changes("MAC")
        assert pts == 0


# ──────────────────────────────────────────────────────────────────
#  _score_pmkid_sweep
# ──────────────────────────────────────────────────────────────────

class TestScorePmkidSweep:
    @patch("engines.risk_scoring.state")
    def test_not_in_sweep(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.pmkid_sweep_tracker = {}
        pts, _ = _score_pmkid_sweep("MAC")
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_targeted_in_sweep(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        mock_state.pmkid_sweep_tracker = {
            "SRC_MAC_XX": {
                "AA:BB:CC:DD:EE:01": [now - 5, now - 10],
                "AA:BB:CC:DD:EE:02": [now - 3],
                "AA:BB:CC:DD:EE:03": [now - 8],
            }
        }
        pts, reason = _score_pmkid_sweep("aa:bb:cc:dd:ee:01")
        assert pts == 15
        assert "PMKID sweep" in reason

    @patch("engines.risk_scoring.state")
    def test_single_target_not_flagged(self, mock_state):
        mock_state.lock = MagicMock()
        now = time.time()
        # Only 1 BSSID targeted — below threshold
        mock_state.pmkid_sweep_tracker = {
            "SRC": {
                "AA:BB:CC:DD:EE:01": [now - 5, now - 10],
            }
        }
        pts, _ = _score_pmkid_sweep("aa:bb:cc:dd:ee:01")
        assert pts == 0


# ──────────────────────────────────────────────────────────────────
#  _score_vendor_risk
# ──────────────────────────────────────────────────────────────────

class TestScoreVendorRisk:
    @patch("oui.classify_device")
    def test_no_risk(self, mock_classify):
        mock_classify.return_value = {
            "vendor_risk": 0, "device_class": "known",
            "device_class_label": "Router", "oui_tag": {},
        }
        dev = _make_dev()
        pts, _ = _score_vendor_risk("MAC", dev)
        assert pts == 0

    @patch("oui.classify_device")
    def test_trusted_tag_gives_reduction(self, mock_classify):
        mock_classify.return_value = {
            "vendor_risk": 0, "oui_tag": {"tag": "trusted"},
            "device_class": "known", "device_class_label": "Router",
        }
        dev = _make_dev()
        pts, reason = _score_vendor_risk("MAC", dev)
        assert pts == -5
        assert "trusted" in reason.lower()

    @patch("oui.classify_device")
    def test_banned_tag(self, mock_classify):
        mock_classify.return_value = {
            "vendor_risk": 10, "oui_tag": {"tag": "banned"},
            "device_class": "unknown", "device_class_label": "Unknown",
        }
        dev = _make_dev()
        pts, reason = _score_vendor_risk("MAC", dev)
        assert pts == 10
        assert "banned" in reason.lower()

    @patch("oui.classify_device")
    def test_suspicious_tag(self, mock_classify):
        mock_classify.return_value = {
            "vendor_risk": 5, "oui_tag": {"tag": "suspicious"},
            "device_class": "unknown", "device_class_label": "Unknown",
        }
        dev = _make_dev()
        pts, reason = _score_vendor_risk("MAC", dev)
        assert pts == 5
        assert "suspicious" in reason.lower()

    @patch("oui.classify_device")
    def test_attack_tool_class(self, mock_classify):
        mock_classify.return_value = {
            "vendor_risk": 15, "oui_tag": {},
            "device_class": "attack-tool", "device_class_label": "Attack Tool",
        }
        dev = _make_dev()
        pts, reason = _score_vendor_risk("MAC", dev)
        assert pts == 15
        assert "attack tool" in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _score_ml_anomaly
# ──────────────────────────────────────────────────────────────────

class TestScoreMlAnomaly:
    @patch("engines.risk_scoring.state")
    def test_no_profile(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.ml_profiles = {}
        dev = _make_dev()
        pts, _ = _score_ml_anomaly("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_gmm_alert_score(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.ml_profiles = {
            "MAC": {
                "gmm_status": "alert",
                "gmm_score": 0.2,  # Strong mismatch
                "if_status": "untrained",
                "sn_status": "insufficient",
            }
        }
        dev = _make_dev()
        pts, reason = _score_ml_anomaly("MAC", dev)
        assert pts > 0
        assert "RSSI profile mismatch" in reason

    @patch("engines.risk_scoring.state")
    def test_if_anomaly_score(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.ml_profiles = {
            "MAC": {
                "gmm_status": "ready",
                "if_status": "ready",
                "if_score": 0.8,
                "sn_status": "insufficient",
            }
        }
        dev = _make_dev()
        pts, reason = _score_ml_anomaly("MAC", dev)
        assert pts > 0
        assert "Anomalous device profile" in reason

    @patch("engines.risk_scoring.state")
    def test_sn_anomaly_score(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.ml_profiles = {
            "MAC": {
                "gmm_status": "ready",
                "if_status": "ready",
                "if_score": 0.1,
                "sn_status": "ready",
                "sn_anomaly_rate": 0.3,
            }
        }
        dev = _make_dev()
        pts, reason = _score_ml_anomaly("MAC", dev)
        assert pts > 0
        assert "SN anomaly" in reason

    @patch("engines.risk_scoring.state")
    def test_total_capped_at_25(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.ml_profiles = {
            "MAC": {
                "gmm_status": "alert",
                "gmm_score": 0.0,  # max 10 pts
                "if_status": "ready",
                "if_score": 1.0,  # max 10 pts
                "sn_status": "ready",
                "sn_anomaly_rate": 1.0,  # max 10 pts
            }
        }
        dev = _make_dev()
        pts, _ = _score_ml_anomaly("MAC", dev)
        assert pts <= 25


# ──────────────────────────────────────────────────────────────────
#  _score_clock_skew
# ──────────────────────────────────────────────────────────────────

class TestScoreClockSkew:
    @patch("engines.risk_scoring.state")
    def test_no_dev_returns_zero(self, mock_state):
        pts, _ = _score_clock_skew("MAC", None)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_non_beacon_returns_zero(self, mock_state):
        mock_state.lock = MagicMock()
        dev = _make_dev(beacon_seen=False)
        pts, _ = _score_clock_skew("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_no_skew_data(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {}
        dev = _make_dev(beacon_seen=True)
        pts, _ = _score_clock_skew("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_poor_fit_flagged(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {"MAC": {"r_squared": 0.5, "jitter_us": 1.0, "skew_ppm": 5.0}}
        mock_state.device_history = {"MAC": _make_dev()}
        mock_state._clock_skew_history = {}
        dev = _make_dev(beacon_seen=True, last_ssid="Hidden")
        pts, reason = _score_clock_skew("MAC", dev)
        assert pts > 0
        assert "unstable" in reason.lower() or "timing" in reason.lower()

    @patch("engines.risk_scoring.state")
    def test_high_jitter_flagged(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {"MAC": {"r_squared": 0.99, "jitter_us": 20.0, "skew_ppm": 5.0}}
        mock_state.device_history = {"MAC": _make_dev()}
        mock_state._clock_skew_history = {}
        dev = _make_dev(beacon_seen=True, last_ssid="Hidden")
        pts, reason = _score_clock_skew("MAC", dev)
        assert pts > 0
        assert "jitter" in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _score_beacon_hash
# ──────────────────────────────────────────────────────────────────

class TestScoreBeaconHash:
    @patch("engines.risk_scoring.state")
    def test_no_baseline(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.beacon_hash_baseline = {}
        mock_state._beacon_hash_history = {}
        dev = _make_dev(beacon_seen=True)
        pts, _ = _score_beacon_hash("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_stable_hash_zero(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.beacon_hash_baseline = {"MAC": "stable_hash"}
        mock_state._beacon_hash_history = {"MAC": ["hash1"] * 20}
        dev = _make_dev(beacon_seen=True)
        pts, _ = _score_beacon_hash("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_unstable_hash_flagged(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.beacon_hash_baseline = {"MAC": "hash1"}
        # Alternating pattern — high change rate
        mock_state._beacon_hash_history = {
            "MAC": ["hash1", "hash2", "hash3", "hash4", "hash5"] * 10
        }
        dev = _make_dev(beacon_seen=True)
        pts, reason = _score_beacon_hash("MAC", dev)
        assert pts > 0


# ──────────────────────────────────────────────────────────────────
#  _score_ie_fingerprint
# ──────────────────────────────────────────────────────────────────

class TestScoreIeFingerprint:
    @patch("engines.risk_scoring.state")
    def test_no_engine(self, mock_state):
        mock_state.ie_fingerprint_engine = None
        dev = _make_dev(beacon_seen=True)
        pts, _ = _score_ie_fingerprint("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_no_mutations_no_clones(self, mock_state):
        engine = MagicMock()
        engine.check_mutation = MagicMock(return_value=None)
        engine.check_clone = MagicMock(return_value=None)
        mock_state.ie_fingerprint_engine = engine
        dev = _make_dev(beacon_seen=True)
        pts, _ = _score_ie_fingerprint("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_mutation_detected(self, mock_state):
        engine = MagicMock()
        engine.check_mutation = MagicMock(return_value=(5, "ie_order_changed"))
        engine.check_clone = MagicMock(return_value=None)
        mock_state.ie_fingerprint_engine = engine
        dev = _make_dev(beacon_seen=True)
        pts, reason = _score_ie_fingerprint("MAC", dev)
        assert pts > 0
        assert "mutation" in reason.lower()

    @patch("engines.risk_scoring.state")
    def test_clone_detected(self, mock_state):
        engine = MagicMock()
        engine.check_mutation = MagicMock(return_value=None)
        engine.check_clone = MagicMock(return_value=("legit_bssid", "ie_hash_match"))
        mock_state.ie_fingerprint_engine = engine
        dev = _make_dev(beacon_seen=True)
        pts, reason = _score_ie_fingerprint("MAC", dev)
        assert pts == 10
        assert "clone" in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _score_ie_order
# ──────────────────────────────────────────────────────────────────

class TestScoreIeOrder:
    @patch("engines.risk_scoring.state")
    def test_no_engine(self, mock_state):
        mock_state.ie_fingerprint_engine = None
        dev = _make_dev(beacon_seen=True)
        pts, _ = _score_ie_order("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_hidden_ssid_zero(self, mock_state):
        engine = MagicMock()
        mock_state.ie_fingerprint_engine = engine
        dev = _make_dev(beacon_seen=True, last_ssid="<HIDDEN>")
        pts, _ = _score_ie_order("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_order_divergence_detected(self, mock_state):
        engine = MagicMock()
        engine.check_order_mismatch = MagicMock(return_value=("peer_bssid", "divergent"))
        mock_state.ie_fingerprint_engine = engine
        dev = _make_dev(beacon_seen=True, last_ssid="CorpNet")
        pts, reason = _score_ie_order("MAC", dev)
        assert pts == 12
        assert "divergence" in reason.lower()


# ──────────────────────────────────────────────────────────────────
#  _score_probe_burst
# ──────────────────────────────────────────────────────────────────

class TestScoreProbeBurst:
    @patch("engines.risk_scoring.state")
    def test_no_engine(self, mock_state):
        mock_state.probe_intel_engine = None
        dev = _make_dev()
        pts, _ = _score_probe_burst("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_no_burst(self, mock_state):
        engine = MagicMock()
        engine.check_probe_burst = MagicMock(return_value=None)
        mock_state.probe_intel_engine = engine
        dev = _make_dev()
        pts, _ = _score_probe_burst("MAC", dev)
        assert pts == 0

    @patch("engines.risk_scoring.state")
    def test_probe_burst_flagged(self, mock_state):
        engine = MagicMock()
        engine.check_probe_burst = MagicMock(return_value={
            "burst_rate": 25, "unique_ssids": 15,
        })
        mock_state.probe_intel_engine = engine
        dev = _make_dev()
        pts, reason = _score_probe_burst("MAC", dev)
        assert pts > 0
        assert "SSIDs" in reason
