"""Tests for engines.ml_profiler (IsolationForest + GMM + SN bimodality)."""

import time
import pytest
import numpy as np
from collections import deque
from unittest.mock import patch, MagicMock

from state import state
from models import DeviceState
from engines.ml_profiler import MLProfilerEngine, SKLEARN_AVAILABLE


@pytest.fixture
def fresh_state():
    """Clean state.device_history and state.ml_profiles before each test."""
    with state.lock:
        state.device_history.clear()
        state.ml_profiles.clear()
        state.mac_seq_tracker.clear()
        state.clock_skew_cache.clear()
    yield
    with state.lock:
        state.device_history.clear()
        state.ml_profiles.clear()
        state.mac_seq_tracker.clear()
        state.clock_skew_cache.clear()


@pytest.fixture
def engine():
    """Fresh MLProfilerEngine instance."""
    return MLProfilerEngine()


def _make_device(signal_history=None, frame_count=100, beacon_seen=True,
                 ssids_probed=None, channels_seen=None, he_capable=False,
                 mfp_capable=False, age_sec=300, data_bytes=None):
    """Create a DeviceState with realistic defaults."""
    now = time.time()
    dev = DeviceState(first_seen=now - age_sec, last_seen=now)
    if signal_history:
        dev.signal_history = deque(signal_history, maxlen=200)
    dev.frame_count = frame_count
    dev.beacon_seen = beacon_seen
    dev.ssids_probed = ssids_probed or set()
    dev.channels_seen = channels_seen or {6}
    dev.he_capable = he_capable
    dev.mfp_capable = mfp_capable
    if data_bytes:
        dev.data_bytes = deque(data_bytes, maxlen=500)
    return dev


class TestEngineInit:
    def test_init_does_not_start_thread(self, engine):
        assert engine._thread is None
        assert engine._isolation_forest is None
        assert engine._gmm_profiles == {}

    def test_get_statistics_empty(self, engine):
        stats = engine.get_statistics()
        assert stats["if_trained"] is False
        assert stats["if_status"] == "untrained"
        assert stats["gmm_profile_count"] == 0
        assert stats["total_scoring_runs"] == 0
        assert stats["total_errors"] == 0
        assert stats["last_error"] is None


class TestFeatureExtraction:
    def test_extract_features_basic(self, engine):
        dev = _make_device(
            signal_history=[-60, -62, -58, -61, -59],
            frame_count=100, beacon_seen=True,
            channels_seen={1, 6, 11},
            ssids_probed={"Net1", "Net2"},
            he_capable=True, mfp_capable=True,
            age_sec=600,
        )
        features = engine._extract_features("aa:bb:cc:dd:ee:01", dev)
        assert features is not None
        assert features.shape == (10,)
        assert -65 <= features[0] <= -55  # rssi_mean
        assert features[1] >= 0  # rssi_std
        assert features[2] > 0  # frame_rate
        assert features[3] == 3  # channel_count
        assert features[4] == 2  # ssid_count
        assert features[5] == 1.0  # he_capable
        assert features[6] == 1.0  # mfp_capable
        assert features[7] > 0  # age_hours

    def test_extract_features_empty_signal_history(self, engine):
        now = time.time()
        dev = DeviceState(first_seen=now - 100, last_seen=now)
        features = engine._extract_features("aa", dev)
        assert features is not None
        assert features[0] == -100.0  # default rssi_mean when empty
        assert features[1] == 0.0  # default rssi_std

    def test_extract_features_returns_none_on_broken_device(self, engine):
        broken = object()  # no attributes
        features = engine._extract_features("aa", broken)
        assert features is None


@pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="sklearn required")
class TestIsolationForest:
    def test_isolation_forest_training_needs_min_devices(self, engine, fresh_state):
        # Only a few devices — should not train
        snapshot = {
            "devices": {
                f"aa:bb:cc:dd:ee:{i:02x}": {
                    "dev": _make_device(signal_history=[-60] * 10),
                    "features": np.array([-60.0, 2.0, 1.0, 1, 0, 0, 0, 0.5, 0, 0], dtype=np.float64),
                }
                for i in range(5)
            },
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._update_isolation_forest(snapshot)
        assert engine._isolation_forest is None
        assert engine._if_status == "untrained"

    def test_isolation_forest_trains_with_enough_devices(self, engine, fresh_state):
        # 25 devices, over the min_devices threshold of 20
        snapshot = {
            "devices": {
                f"aa:bb:cc:dd:ee:{i:02x}": {
                    "dev": _make_device(signal_history=[-60] * 10),
                    "features": np.array([-60.0 + i, 2.0, 1.0, 1, 0, 0, 0, 0.5, 0, 0], dtype=np.float64),
                }
                for i in range(25)
            },
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._update_isolation_forest(snapshot)
        assert engine._isolation_forest is not None
        assert engine._if_status == "ready"
        assert engine._if_device_count == 25

    def test_isolation_forest_respects_retrain_interval(self, engine, fresh_state):
        # Train once
        snapshot = {
            "devices": {
                f"aa:bb:cc:dd:ee:{i:02x}": {
                    "dev": _make_device(),
                    "features": np.array([-60.0 + i, 2.0, 1.0, 1, 0, 0, 0, 0.5, 0, 0], dtype=np.float64),
                }
                for i in range(25)
            },
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._update_isolation_forest(snapshot)
        first_model = engine._isolation_forest
        first_retrain_time = engine._if_last_retrain
        assert first_model is not None

        # Immediately call again — should not retrain (interval not elapsed)
        engine._update_isolation_forest(snapshot)
        assert engine._isolation_forest is first_model
        assert engine._if_last_retrain == first_retrain_time


@pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="sklearn required")
class TestGMMProfiler:
    def test_gmm_skips_non_beacon_devices(self, engine, fresh_state):
        dev = _make_device(signal_history=[-60] * 60, beacon_seen=False)
        snapshot = {
            "devices": {"aa": {"dev": dev, "features": None}},
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._update_gmm_profiles(snapshot)
        assert "aa" not in engine._gmm_profiles

    def test_gmm_skips_sparse_rssi(self, engine, fresh_state):
        dev = _make_device(signal_history=[-60] * 10, beacon_seen=True)
        snapshot = {
            "devices": {"aa": {"dev": dev, "features": None}},
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._update_gmm_profiles(snapshot)
        assert "aa" not in engine._gmm_profiles

    def test_gmm_trains_on_sufficient_samples(self, engine, fresh_state):
        # Bimodal-looking data: two clusters
        signals = [-60] * 30 + [-80] * 30
        dev = _make_device(signal_history=signals, beacon_seen=True)
        snapshot = {
            "devices": {"aa:bb": {"dev": dev, "features": None}},
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._update_gmm_profiles(snapshot)
        assert "aa:bb" in engine._gmm_profiles
        profile = engine._gmm_profiles["aa:bb"]
        assert profile["status"] == "ready"
        assert profile["samples"] == 60
        assert profile["model"] is not None
        assert profile["mean_ll"] is not None


class TestSNBimodality:
    def test_sn_bimodality_insufficient_entries(self, engine):
        snapshot = {
            "devices": {},
            "mac_seq_tracker": {
                "aa:bb": {"anomalies": 3, "total": 10},  # under 50
            },
            "timestamp": time.time(),
        }
        results = engine._compute_sn_bimodality(snapshot)
        assert "aa:bb" not in results

    def test_sn_bimodality_low_anomaly_rate(self, engine):
        snapshot = {
            "devices": {},
            "mac_seq_tracker": {
                "aa:bb": {"anomalies": 5, "total": 100},  # 5% rate
            },
            "timestamp": time.time(),
        }
        results = engine._compute_sn_bimodality(snapshot)
        assert "aa:bb" in results
        assert results["aa:bb"]["is_bimodal"] is False
        assert results["aa:bb"]["anomaly_rate"] == 0.05

    def test_sn_bimodality_high_anomaly_rate_flagged(self, engine):
        snapshot = {
            "devices": {},
            "mac_seq_tracker": {
                "aa:bb": {"anomalies": 40, "total": 100},  # 40% rate > 30%
            },
            "timestamp": time.time(),
        }
        results = engine._compute_sn_bimodality(snapshot)
        assert results["aa:bb"]["is_bimodal"] is True

    def test_sn_bimodality_ignores_non_dict_entries(self, engine):
        snapshot = {
            "devices": {},
            "mac_seq_tracker": {
                "aa:bb": "not a dict",
                "cc:dd": 12345,
            },
            "timestamp": time.time(),
        }
        results = engine._compute_sn_bimodality(snapshot)
        assert results == {}


@pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="sklearn required")
class TestPublishProfiles:
    def test_publish_writes_to_state(self, engine, fresh_state):
        # Set up a device with features
        dev = _make_device(signal_history=[-60] * 60, beacon_seen=True)
        with state.lock:
            state.device_history["aa:bb:cc:dd:ee:01"] = dev

        features = engine._extract_features("aa:bb:cc:dd:ee:01", dev)
        snapshot = {
            "devices": {"aa:bb:cc:dd:ee:01": {"dev": dev, "features": features}},
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }

        engine._publish_profiles(snapshot, {})

        with state.lock:
            assert "aa:bb:cc:dd:ee:01" in state.ml_profiles
            profile = state.ml_profiles["aa:bb:cc:dd:ee:01"]
        assert "gmm_score" in profile
        assert "if_score" in profile
        assert "sn_anomaly_rate" in profile
        assert "updated_at" in profile

    def test_publish_with_sn_results(self, engine, fresh_state):
        dev = _make_device(signal_history=[-60] * 60)
        with state.lock:
            state.device_history["aa:bb"] = dev
        features = engine._extract_features("aa:bb", dev)
        snapshot = {
            "devices": {"aa:bb": {"dev": dev, "features": features}},
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        sn_results = {
            "aa:bb": {"anomaly_rate": 0.45, "is_bimodal": True, "status": "ready"},
        }

        engine._publish_profiles(snapshot, sn_results)

        with state.lock:
            profile = state.ml_profiles["aa:bb"]
        assert profile["sn_anomaly_rate"] == 0.45
        assert profile["sn_status"] == "ready"

    def test_publish_skips_devices_without_features(self, engine, fresh_state):
        dev = _make_device()
        with state.lock:
            state.device_history["aa"] = dev
        snapshot = {
            "devices": {"aa": {"dev": dev, "features": None}},
            "mac_seq_tracker": {},
            "timestamp": time.time(),
        }
        engine._publish_profiles(snapshot, {})
        with state.lock:
            assert "aa" not in state.ml_profiles


class TestGetDeviceProfile:
    def test_returns_none_for_unknown_device(self, engine, fresh_state):
        assert engine.get_device_profile("no:such:device") is None

    def test_returns_profile_when_present(self, engine, fresh_state):
        dev = _make_device()
        with state.lock:
            state.device_history["aa:bb:cc:dd:ee:01"] = dev
            state.ml_profiles["aa:bb:cc:dd:ee:01"] = {
                "gmm_score": 0.75, "if_score": 0.2,
            }

        result = engine.get_device_profile("aa:bb:cc:dd:ee:01")
        assert result is not None
        assert result["gmm_score"] == 0.75
        assert result["if_score"] == 0.2

    def test_returns_none_when_profile_empty(self, engine, fresh_state):
        dev = _make_device()
        with state.lock:
            state.device_history["aa"] = dev
            # No entry in ml_profiles
        assert engine.get_device_profile("aa") is None


class TestSnapshot:
    def test_snapshot_skips_deauth_prefixed_keys(self, engine, fresh_state):
        with state.lock:
            state.device_history["deauth_abc"] = _make_device()
            state.device_history["aa:bb"] = _make_device()

        snapshot = engine._snapshot_devices()
        assert "deauth_abc" not in snapshot["devices"]
        assert "aa:bb" in snapshot["devices"]

    def test_snapshot_includes_mac_seq_tracker(self, engine, fresh_state):
        with state.lock:
            state.mac_seq_tracker["aa"] = {"anomalies": 1, "total": 10}
        snapshot = engine._snapshot_devices()
        assert "aa" in snapshot["mac_seq_tracker"]


class TestStartStop:
    def test_start_stop_without_sklearn_is_noop(self, engine):
        with patch("engines.ml_profiler.SKLEARN_AVAILABLE", False):
            engine.start()
            assert engine._thread is None

    @pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="sklearn required")
    def test_start_launches_thread(self, engine):
        # Short interval so stop() can break the loop quickly
        engine._scoring_interval = 0.05
        engine.start()
        try:
            assert engine._thread is not None
            assert engine._thread.is_alive()
        finally:
            engine.stop()
            assert engine._thread is None

    @pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="sklearn required")
    def test_start_twice_idempotent(self, engine):
        engine._scoring_interval = 0.05
        engine.start()
        thread1 = engine._thread
        engine.start()  # should no-op
        thread2 = engine._thread
        try:
            assert thread1 is thread2
        finally:
            engine.stop()
