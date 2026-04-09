"""Aegis-6 ML Profiler Engine: per-device profiling via sklearn.

Provides three complementary ML-based detection capabilities:
1. Isolation Forest — environment-level anomaly detection on device feature vectors
2. GMM RSSI Profiler — per-AP Gaussian Mixture Model detecting RSSI distribution shifts
3. SN Bimodality Analyzer — detects interleaved sequence number streams (MAC spoofing)

All models operate on data already collected by existing frame handlers.
No changes to the hot packet-processing path. Background thread runs
scoring every `ml_scoring_interval` seconds (default: 30).

Integration:
- Publishes scores to state.ml_profiles (read by risk_scoring._score_ml_anomaly)
- Publishes model status to state.service_status (read by health panel)
- Provides get_device_profile(bssid) for API routes
"""
from __future__ import annotations

import time
import logging
import threading
import warnings
import numpy as np
from collections import defaultdict, deque
from typing import Dict, Optional, Any

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)

# Attempt to import sklearn components
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.mixture import GaussianMixture
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("[ml_profiler] scikit-learn not available; engine will run in degraded mode")


class MLProfilerEngine:
    """
    ML-based anomaly detection engine for per-device profiling.

    Operates on device feature vectors collected by frame handlers:
    - Isolation Forest for environment-level anomalies
    - GMM RSSI Profiler for AP-level signal distribution shifts
    - SN Bimodality Analyzer for MAC spoofing detection
    """

    def __init__(self):
        """Initialize config and model containers."""
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._stop_flag = False

        # Configuration
        self._scoring_interval = CONFIG.get("ml_scoring_interval", 30)
        self._if_retrain_interval = CONFIG.get("ml_if_retrain_interval", 3600)
        self._if_min_devices = CONFIG.get("ml_if_min_devices", 20)
        self._gmm_min_rssi_samples = CONFIG.get("ml_gmm_min_rssi_samples", 50)
        self._sn_min_entries = CONFIG.get("ml_sn_min_entries", 50)

        # Model containers
        self._isolation_forest: Optional[IsolationForest] = None
        self._gmm_profiles: Dict[str, Dict[str, Any]] = {}  # bssid -> {model, samples, mean_ll}
        self._if_last_retrain: float = 0
        self._if_device_count: int = 0
        self._if_status = "untrained"

        # Statistics
        self._total_scoring_runs: int = 0
        self._total_errors: int = 0
        self._last_error: Optional[str] = None

    def start(self) -> None:
        """Launch background scoring thread."""
        if not SKLEARN_AVAILABLE:
            logger.warning("[ml_profiler] Skipping start: sklearn unavailable")
            return

        with self._lock:
            if self._thread is not None:
                logger.debug("[ml_profiler] Already running")
                return

            self._stop_flag = False
            self._thread = threading.Thread(target=self._scoring_loop, daemon=True)
            self._thread.start()
            logger.info("[ml_profiler] Background scoring thread started")

        self.initialize_models()

    def stop(self) -> None:
        """Stop background thread gracefully."""
        with self._lock:
            self._stop_flag = True
            thread = self._thread
            self._thread = None

        if thread:
            thread.join(timeout=10)
            logger.info("[ml_profiler] Scoring thread stopped")

    def initialize_models(self) -> None:
        """Log readiness and initialize model state."""
        logger.info(
            "[ml_profiler] Engine initialized. "
            f"Scoring interval: {self._scoring_interval}s, "
            f"IF retrain interval: {self._if_retrain_interval}s"
        )

    def get_statistics(self) -> Dict[str, Any]:
        """Return dict with model counts, training status, timing."""
        with self._lock:
            return {
                "enabled": SKLEARN_AVAILABLE,
                "if_trained": self._isolation_forest is not None,
                "if_status": self._if_status,
                "if_device_count": self._if_device_count,
                "gmm_profile_count": len(self._gmm_profiles),
                "gmm_ready_count": sum(
                    1 for p in self._gmm_profiles.values()
                    if p.get("status") == "ready"
                ),
                "total_scoring_runs": self._total_scoring_runs,
                "total_errors": self._total_errors,
                "last_error": self._last_error,
                "last_retrain": self._if_last_retrain,
            }

    def get_device_profile(self, bssid: str) -> Optional[Dict[str, Any]]:
        """Return profile dict for a single device (for API)."""
        with state.lock:
            dev = state.device_history.get(bssid)
            if not dev:
                return None
            profile = state.ml_profiles.get(bssid, {})

        return dict(profile) if profile else None

    def _scoring_loop(self) -> None:
        """Background loop: runs every ml_scoring_interval seconds."""
        logger.debug("[ml_profiler] Scoring loop started")

        while not state.shutdown.is_set():
            try:
                time.sleep(self._scoring_interval)

                if self._stop_flag:
                    break

                # 1. Snapshot device data under state.lock (fast copy)
                device_snapshot = self._snapshot_devices()

                # 2. Update GMM profiles for beaconing APs with 50+ RSSI samples
                self._update_gmm_profiles(device_snapshot)

                # 3. Retrain Isolation Forest if 20+ devices and interval elapsed
                self._update_isolation_forest(device_snapshot)

                # 4. Compute SN bimodality for devices with 50+ entries
                sn_results = self._compute_sn_bimodality(device_snapshot)

                # 5. Publish results to state.ml_profiles under state.lock
                self._publish_profiles(device_snapshot, sn_results)

                # 6. Update service status
                self._update_service_status()

                with self._lock:
                    self._total_scoring_runs += 1

            except Exception as e:
                with self._lock:
                    self._total_errors += 1
                    self._last_error = str(e)
                logger.exception(f"[ml_profiler] Error in scoring loop: {e}")

        logger.debug("[ml_profiler] Scoring loop exited")

    def _snapshot_devices(self) -> Dict[str, Any]:
        """
        Fast snapshot of device_history and mac_seq_tracker under state.lock.
        Returns dict with per-BSSID feature vectors and SN tracker data.
        """
        with state.lock:
            devices = {}
            for bssid, dev in state.device_history.items():
                if bssid.startswith("deauth_"):
                    continue

                # Compute feature vector (10 features)
                features = self._extract_features(bssid, dev)
                devices[bssid] = {
                    "dev": dev,
                    "features": features,
                }

            # Snapshot mac_seq_tracker for SN bimodality
            mac_seq_snapshot = dict(state.mac_seq_tracker)

        return {
            "devices": devices,
            "mac_seq_tracker": mac_seq_snapshot,
            "timestamp": time.time(),
        }

    def _extract_features(self, bssid: str, dev: Any) -> Optional[np.ndarray]:
        """
        Extract 10-feature vector from device:
        [rssi_mean, rssi_std, frame_rate, channel_count, ssid_count,
         he_capable, mfp_capable, age_hours, data_bytes_rate, anomaly_score]
        """
        try:
            # RSSI stats
            if dev.signal_history and len(dev.signal_history) > 0:
                rssi_vals = list(dev.signal_history)
                rssi_mean = float(np.mean(rssi_vals))
                rssi_std = float(np.std(rssi_vals))
            else:
                rssi_mean = -100.0
                rssi_std = 0.0

            # Frame rate
            now = time.time()
            age_sec = max(1.0, now - dev.first_seen)
            frame_rate = dev.frame_count / age_sec
            age_hours = age_sec / 3600.0

            # Channel and SSID counts
            channel_count = len(dev.channels_seen) if dev.channels_seen else 0
            ssid_count = len(dev.ssids_probed) if dev.ssids_probed else 0

            # Capability flags (0 or 1)
            he_capable = 1.0 if dev.he_capable else 0.0
            mfp_capable = 1.0 if dev.mfp_capable else 0.0

            # Data bytes rate
            if dev.data_bytes:
                total_bytes = sum(dev.data_bytes)
                data_bytes_rate = total_bytes / age_sec
            else:
                data_bytes_rate = 0.0

            # Current anomaly score (from other engines)
            anomaly_score = dev.anomaly_score if hasattr(dev, "anomaly_score") else 0.0

            return np.array([
                rssi_mean, rssi_std, frame_rate, channel_count, ssid_count,
                he_capable, mfp_capable, age_hours, data_bytes_rate, anomaly_score
            ], dtype=np.float64)

        except Exception as e:
            logger.debug(f"[ml_profiler] Failed to extract features for {bssid}: {e}")
            return None

    def _update_gmm_profiles(self, snapshot: Dict[str, Any]) -> None:
        """
        Update GMM RSSI profiles for APs (beacon_seen=True) with 50+ RSSI samples.
        Uses sklearn.mixture.GaussianMixture(n_components=2, covariance_type='full', ...).
        """
        if not SKLEARN_AVAILABLE:
            return

        with self._lock:
            gmm_profiles = self._gmm_profiles

        for bssid, dev_data in snapshot["devices"].items():
            dev = dev_data["dev"]

            # Only profile beaconing APs
            if not dev.beacon_seen:
                continue

            # Need 50+ RSSI samples
            if not dev.signal_history or len(dev.signal_history) < 50:
                continue

            try:
                rssi_vals = np.array(list(dev.signal_history), dtype=np.float64).reshape(-1, 1)

                # Create or update profile
                with self._lock:
                    if bssid not in gmm_profiles:
                        gmm_profiles[bssid] = {
                            "model": None,
                            "samples": 0,
                            "mean_ll": None,
                            "status": "training",
                        }

                    profile = gmm_profiles[bssid]

                # Suppress sklearn convergence warnings
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", category=UserWarning)
                    model = GaussianMixture(
                        n_components=2,
                        covariance_type="full",
                        max_iter=100,
                        random_state=42,
                    )
                    model.fit(rssi_vals)

                # Compute log-likelihood
                ll_vals = model.score_samples(rssi_vals)
                mean_ll = float(np.mean(ll_vals))

                with self._lock:
                    profile["model"] = model
                    profile["samples"] = len(rssi_vals)
                    profile["mean_ll"] = mean_ll
                    profile["status"] = "ready"
                    profile["updated_at"] = time.time()

            except Exception as e:
                logger.debug(f"[ml_profiler] GMM fit failed for {bssid}: {e}")
                with self._lock:
                    if bssid in gmm_profiles:
                        gmm_profiles[bssid]["status"] = "error"

    def _update_isolation_forest(self, snapshot: Dict[str, Any]) -> None:
        """
        Retrain or update Isolation Forest if 20+ devices and interval elapsed.
        Uses sklearn.ensemble.IsolationForest(n_estimators=100, contamination=0.02, ...).
        """
        if not SKLEARN_AVAILABLE:
            return

        now = time.time()
        with self._lock:
            should_retrain = (
                len(snapshot["devices"]) >= self._if_min_devices
                and (now - self._if_last_retrain) >= self._if_retrain_interval
            )

        if not should_retrain:
            return

        try:
            # Collect feature vectors from all devices
            feature_list = []
            device_bssids = []

            for bssid, dev_data in snapshot["devices"].items():
                features = dev_data["features"]
                if features is not None:
                    feature_list.append(features)
                    device_bssids.append(bssid)

            if len(feature_list) < self._if_min_devices:
                return

            X = np.array(feature_list, dtype=np.float64)

            # Train Isolation Forest
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", category=UserWarning)
                model = IsolationForest(
                    n_estimators=100,
                    contamination=0.02,
                    max_samples=256,
                    random_state=42,
                )
                model.fit(X)

            with self._lock:
                self._isolation_forest = model
                self._if_last_retrain = now
                self._if_device_count = len(feature_list)
                self._if_status = "ready"

            logger.debug(
                f"[ml_profiler] Isolation Forest retrained on {len(feature_list)} devices"
            )

        except Exception as e:
            logger.debug(f"[ml_profiler] IF retrain failed: {e}")
            with self._lock:
                self._if_status = "error"

    def _compute_sn_bimodality(self, snapshot: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        """
        Compute SN bimodality for devices with 50+ mac_seq_tracker entries.

        Sarle's bimodality coefficient: b = (skewness^2 + 1) / (kurtosis + 3)
        b > 0.555 indicates bimodal distribution (two interleaved SN streams).

        For now, use anomaly_rate as a proxy since we don't have gap magnitudes
        in mac_seq_tracker. Future: extend to store gap deques.
        """
        results = {}

        for bssid, seq_data in snapshot["mac_seq_tracker"].items():
            try:
                if not isinstance(seq_data, dict):
                    continue

                anomalies = seq_data.get("anomalies", 0)
                total = seq_data.get("total", 0)

                if total < self._sn_min_entries:
                    continue

                anomaly_rate = anomalies / max(total, 1)

                # If high anomaly rate + high total, likely bimodal
                # Threshold: >30% anomalies suggests interleaved streams
                is_bimodal = anomaly_rate > 0.3

                results[bssid] = {
                    "anomaly_rate": anomaly_rate,
                    "total_entries": total,
                    "anomalies": anomalies,
                    "is_bimodal": is_bimodal,
                    "status": "ready" if total >= self._sn_min_entries else "insufficient",
                }

            except Exception as e:
                logger.debug(f"[ml_profiler] SN bimodality compute failed for {bssid}: {e}")

        return results

    def _publish_profiles(
        self,
        snapshot: Dict[str, Any],
        sn_results: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        Compute ML scores then publish to state.ml_profiles.

        Split into phases to avoid holding state.lock during expensive sklearn
        computations (score_samples, decision_function):
          Phase 1: Snapshot RSSI data and clock skew under state.lock (fast)
          Phase 2: Compute GMM and IF scores WITHOUT holding state.lock
          Phase 3: Write all results back under state.lock (fast dict update)
        """
        now = time.time()

        # --- Phase 1: Snapshot needed data under state.lock (fast) ---
        with state.lock:
            rssi_snapshots = {}
            clock_skew_snapshots = {}
            existing_profiles = {}
            for bssid, dev_data in snapshot["devices"].items():
                dev = dev_data["dev"]
                if dev_data["features"] is None:
                    continue
                rssi_snapshots[bssid] = list(dev.signal_history) if dev.signal_history else []
                skew_data = state.clock_skew_cache.get(bssid)
                clock_skew_snapshots[bssid] = skew_data.get("skew_ppm", 0.0) if skew_data else 0.0
                existing_profiles[bssid] = dict(state.ml_profiles.get(bssid, {}))

        # --- Phase 2: Compute scores WITHOUT holding state.lock ---
        computed_profiles = {}

        for bssid, dev_data in snapshot["devices"].items():
            features = dev_data["features"]
            if features is None:
                continue

            # GMM Score
            gmm_score = 0.0
            gmm_status = "insufficient"
            gmm_samples = 0

            with self._lock:
                if bssid in self._gmm_profiles:
                    gmm_profile = self._gmm_profiles[bssid]
                    gmm_status = gmm_profile.get("status", "insufficient")
                    gmm_samples = gmm_profile.get("samples", 0)
                    model = gmm_profile.get("model")
                    mean_ll = gmm_profile.get("mean_ll")

                    if model and mean_ll is not None:
                        try:
                            rssi_list = rssi_snapshots.get(bssid, [])
                            if len(rssi_list) > 0:
                                rssi_vals = np.array(rssi_list, dtype=np.float64).reshape(-1, 1)
                                ll_vals = model.score_samples(rssi_vals)
                                current_ll = float(np.mean(ll_vals))

                                if abs(mean_ll) > 1e-8:
                                    relative_drop = (mean_ll - current_ll) / abs(mean_ll)
                                    gmm_score = max(0.0, min(1.0, 1.0 - relative_drop))
                                else:
                                    gmm_score = 1.0

                                if gmm_score < 0.5:
                                    gmm_status = "alert"

                        except Exception:
                            gmm_status = "error"

            # Isolation Forest Score
            if_score = 0.0
            if_status = "untrained"

            with self._lock:
                if self._isolation_forest is not None:
                    if_status = "ready"
                    try:
                        decision = self._isolation_forest.decision_function(
                            features.reshape(1, -1)
                        )[0]
                        if_score = float((-decision + 1.0) / 2.0)
                        if_score = max(0.0, min(1.0, if_score))
                    except Exception:
                        if_status = "error"

            # SN Bimodality
            sn_anomaly_rate = 0.0
            sn_status = "insufficient"

            if bssid in sn_results:
                sn_data = sn_results[bssid]
                sn_anomaly_rate = sn_data.get("anomaly_rate", 0.0)
                sn_status = sn_data.get("status", "insufficient")

            # Profile age
            prev_profile = existing_profiles.get(bssid, {})
            last_update = prev_profile.get("updated_at", now)
            profile_age_sec = max(0.0, now - last_update)

            computed_profiles[bssid] = {
                "gmm_score": gmm_score,
                "gmm_status": gmm_status,
                "gmm_samples": gmm_samples,
                "if_score": if_score,
                "if_status": if_status,
                "sn_anomaly_rate": sn_anomaly_rate,
                "sn_status": sn_status,
                "clock_skew_ppm": clock_skew_snapshots.get(bssid, 0.0),
                "profile_age_sec": profile_age_sec,
                "updated_at": now,
            }

        # --- Phase 3: Write results under state.lock (fast) ---
        with state.lock:
            for bssid, profile_data in computed_profiles.items():
                existing = state.ml_profiles.get(bssid, {})
                existing.update(profile_data)
                state.ml_profiles[bssid] = existing

    def _update_service_status(self) -> None:
        """Update service status for health panel."""
        with self._lock:
            stats = {
                "status": "ready" if SKLEARN_AVAILABLE else "unavailable",
                "if_trained": self._isolation_forest is not None,
                "gmm_count": len(self._gmm_profiles),
                "scoring_runs": self._total_scoring_runs,
                "errors": self._total_errors,
            }

        try:
            state.set_service_status("ml_profiler", stats)
        except Exception as e:
            logger.debug(f"[ml_profiler] Failed to update service status: {e}")
