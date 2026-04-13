"""Aegis-6: Detects adversarial monitoring equipment before active attacks (see RESEARCH.md §8.3)."""

from __future__ import annotations

import time
import logging
import numpy as np
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple, Any, cast

from state import state
from config import CONFIG
from engines.base import ThreadSafeEngine

logger = logging.getLogger(__name__)


class AdversarialDetector(ThreadSafeEngine):
    """Tracks adversarial monitoring indicators and generates alerts above threshold.

    LOCK INVARIANT: self._lock protects observations, detections, and channel/frame data.
    Never hold self._lock when acquiring state.lock.
    """

    def __init__(self):
        super().__init__()
        self._observations: Dict[str, dict] = {}
        self._channel_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self._frame_types: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._ack_leaks: Dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
        self._detections: deque = deque(maxlen=100)
        self._last_analysis: float = 0
        self._analysis_interval: float = CONFIG.get("adversarial_analysis_interval", 15)

    def record_frame(self, mac: str, channel: int, frame_type: str,
                     rssi: int = 0, has_association: bool = False,
                     has_probes: bool = False, timestamp: float | None = None) -> None:
        """Record observed frame for adversarial analysis."""
        ts = timestamp or time.time()
        mac = mac.upper()

        with self._lock:
            if mac not in self._observations:
                self._observations[mac] = {
                    "first_seen": ts, "last_seen": ts, "frame_count": 0,
                    "has_association": has_association, "has_probes": has_probes,
                    "channels_seen": set(), "rssi_samples": deque(maxlen=100),
                    "last_channel_time": {},
                }

            obs = self._observations[mac]
            obs["last_seen"] = ts
            obs["frame_count"] += 1
            if has_association:
                obs["has_association"] = True
            if has_probes:
                obs["has_probes"] = True
            obs["channels_seen"].add(channel)
            if rssi:
                obs["rssi_samples"].append(rssi)

            self._channel_history[mac].append((ts, channel))
            self._frame_types[mac][frame_type] += 1
            if channel not in obs["last_channel_time"]:
                obs["last_channel_time"][channel] = ts

    def record_ack_leak(self, mac: str, timestamp: float | None = None) -> None:
        """Record ACK from device sending when not addressed (monitor-mode leak)."""
        ts = timestamp or time.time()
        with self._lock:
            self._ack_leaks[mac.upper()].append(ts)

    def analyze(self) -> List[dict]:
        """Analyze tracked devices for adversarial indicators (throttled to configured interval)."""
        now = time.time()
        with self._lock:
            if now - self._last_analysis < self._analysis_interval:
                return []
            self._last_analysis = now
            macs = list(self._observations.keys())

        results = []

        # Standard adversarial presence detection
        for mac in macs:
            score, indicators = self._score_device(mac)
            if score >= CONFIG.get("adversarial_threshold", 40):
                detection = {"mac": mac, "score": score, "indicators": indicators, "timestamp": now}
                results.append(detection)

                with self._lock:
                    self._detections.append(detection)

                try:
                    from database import save_adversarial_detection
                    save_adversarial_detection(detection)
                except Exception as e:
                    logger.debug(f"Failed to persist detection: {e}")

                sev_crit = CONFIG.get("adversarial_severity_critical", 80)
                sev_high = CONFIG.get("adversarial_severity_high", 60)
                severity = "CRITICAL" if score >= sev_crit else ("HIGH" if score >= sev_high else "MEDIUM")
                ind_str = "; ".join(f"{i['name']}({i['points']}pt)" for i in indicators[:4])
                state.emit_alert(
                    "ADVERSARIAL_PRESENCE", mac, severity,
                    f"Possible monitoring device (score={score}). Indicators: {ind_str}",
                    cooldown=300,
                )

        # Enhanced evasion detection
        drift_detection = self.detect_feature_drift()
        if drift_detection:
            results.append(drift_detection)

        masking_detection = self.detect_gradient_masking()
        if masking_detection:
            results.append(masking_detection)

        ensemble_detection = self.detect_ensemble_disagreement()
        if ensemble_detection:
            results.append(ensemble_detection)

        return results

    def _score_channel_hopping(self, channels: list[tuple[float, int]]) -> Optional[dict]:
        """Score channel hopping behavior (0-30 pts)."""
        min_ch = CONFIG.get("adversarial_min_channels", 10)
        ch_window = CONFIG.get("adversarial_channel_window_sec", 10)
        if len(channels) < min_ch or len(channels) < 5:
            return None

        left, max_unique = 0, 0
        for right in range(len(channels)):
            while left < right and channels[right][0] - channels[left][0] > ch_window:
                left += 1
            unique = len({c for _, c in channels[left:right+1]})
            max_unique = max(max_unique, unique)
            if max_unique >= 4:
                break

        if max_unique >= 8:
            return {"name": "rapid_channel_hop", "points": 30, "detail": f"{max_unique} channels in {ch_window}s"}
        elif max_unique >= 4:
            return {"name": "channel_hopping", "points": 20, "detail": f"{max_unique} channels in {ch_window}s"}
        return None

    def _score_association_behavior(self, obs: dict, duration: float) -> Optional[dict]:
        """Score lack of association/probes (0-25 pts)."""
        if not obs["has_association"] and not obs["has_probes"]:
            min_frames = CONFIG.get("adversarial_no_assoc_min_frames", 10)
            min_dur = CONFIG.get("adversarial_no_assoc_min_duration", 30)
            if obs["frame_count"] > min_frames and duration > min_dur:
                return {
                    "name": "no_association_no_probes", "points": 25,
                    "detail": f"{obs['frame_count']} frames over {duration:.0f}s, never associated"
                }
        return None

    def _score_ack_leakage(self, ack_leaks: list[float]) -> Optional[dict]:
        """Score ACK leakage (0-20 pts)."""
        thresh = CONFIG.get("adversarial_ack_leak_threshold", 3)
        if len(ack_leaks) >= thresh:
            return {"name": "ack_leakage", "points": 20, "detail": f"{len(ack_leaks)} ACK leaks"}
        elif len(ack_leaks) >= 1:
            return {"name": "ack_leakage_minor", "points": 10, "detail": f"{len(ack_leaks)} ACK leak(s)"}
        return None

    def _score_frame_type_anomaly(self, frame_types: dict[str, int]) -> Optional[dict]:
        """Score frame type anomalies (0-15 pts)."""
        total = sum(frame_types.values())
        min_total = CONFIG.get("adversarial_min_total_frames", 20)
        if total <= min_total:
            return None

        has_beacon = frame_types.get('beacon', 0) > 0
        has_probe = frame_types.get('probe_req', 0) > 0
        has_data = frame_types.get('data', 0) > 0
        has_null = frame_types.get('null', 0) > 0

        if not has_beacon and not has_probe and (has_data or has_null):
            return {"name": "frame_type_anomaly", "points": 15, "detail": "Data/null frames only"}

        null_ratio = frame_types.get('null', 0) / total
        if null_ratio > 0.5:
            return {"name": "high_null_ratio", "points": 10, "detail": f"{null_ratio:.0%} null frames"}
        return None

    def _score_signal_stability(self, obs: dict) -> Optional[dict]:
        """Score signal strength stability (0-10 pts)."""
        rssi_samples = list(obs.get("rssi_samples", []))
        min_n = CONFIG.get("adversarial_rssi_min_samples", 10)
        if len(rssi_samples) < min_n:
            return None

        rssi_arr = np.array(rssi_samples)
        rssi_std = float(np.std(rssi_arr))
        max_std = CONFIG.get("adversarial_rssi_max_std", 2.0)
        min_mean = CONFIG.get("adversarial_rssi_min_mean", -50)

        if rssi_std < max_std and float(np.mean(rssi_arr)) > min_mean:
            return {
                "name": "stable_strong_signal", "points": 10,
                "detail": f"RSSI σ={rssi_std:.1f}dB, mean={np.mean(rssi_arr):.0f}dBm"
            }
        return None

    def _score_timing_regularity(self, channels: list[tuple[float, int]]) -> Optional[dict]:
        """Score channel hop timing regularity (0-10 pts)."""
        min_n = CONFIG.get("adversarial_min_hop_samples", 20)
        min_iv = CONFIG.get("adversarial_min_hop_intervals", 10)
        cv_thresh = CONFIG.get("adversarial_hop_cv_threshold", 0.1)
        if len(channels) < min_n:
            return None

        intervals = [
            channels[i+1][0] - channels[i][0]
            for i in range(len(channels)-1)
            if channels[i+1][1] != channels[i][1]
        ]
        if len(intervals) < min_iv:
            return None

        iv = np.array(intervals)
        cv = float(np.std(iv) / max(np.mean(iv), 1e-6))
        if cv < cv_thresh and np.mean(iv) < 2.0:
            return {"name": "regular_hopping", "points": 10, "detail": f"CV={cv:.3f} — timer-driven"}
        return None

    def _score_device(self, mac: str) -> Tuple[int, List[dict]]:
        """Score device for adversarial indicators (main orchestrator)."""
        with self._lock:
            obs = self._observations.get(mac)
            if not obs:
                return 0, []
            channels = list(self._channel_history.get(mac, []))
            frame_types = dict(self._frame_types.get(mac, {}))
            ack_leaks = list(self._ack_leaks.get(mac, []))

        duration = obs["last_seen"] - obs["first_seen"]
        min_obs = CONFIG.get("adversarial_min_observation_sec", 10)
        if duration < min_obs:
            return 0, []

        indicators = []
        scorers = [
            self._score_channel_hopping(channels),
            self._score_association_behavior(obs, duration),
            self._score_ack_leakage(ack_leaks),
            self._score_frame_type_anomaly(frame_types),
            self._score_signal_stability(obs),
            self._score_timing_regularity(channels),
        ]
        indicators = [s for s in scorers if s]

        total = min(100, sum(i["points"] for i in indicators))
        indicators.sort(key=lambda x: x["points"], reverse=True)
        return total, indicators

    def check_coordinated(self) -> Optional[dict]:
        """Detect coordinated multi-device monitoring (sync channel hopping)."""
        now = time.time()
        window = 10.0

        with self._lock:
            hop_timelines = {
                mac: [(t, ch) for t, ch in hist if t > now - window]
                for mac, hist in self._channel_history.items()
                if len([(t, ch) for t, ch in hist if t > now - window]) >= 3
            }

        if len(hop_timelines) < 2:
            return None

        macs = list(hop_timelines.keys())
        groups = []

        for i in range(len(macs)):
            for j in range(i + 1, len(macs)):
                hops_a, hops_b = hop_timelines[macs[i]], hop_timelines[macs[j]]

                sync_count = sum(
                    1 for ta, _ in hops_a
                    if any(abs(ta - tb) < 0.5 for tb, _ in hops_b)
                )

                ratio = sync_count / max(len(hops_a), 1)
                if ratio > 0.6 and sync_count >= 3:
                    chs_a = {ch for _, ch in hops_a[-5:]}
                    chs_b = {ch for _, ch in hops_b[-5:]}
                    if chs_a != chs_b:
                        groups.append({
                            "devices": [macs[i], macs[j]],
                            "sync_ratio": round(ratio, 2),
                            "sync_hops": sync_count,
                            "channels_a": sorted(chs_a),
                            "channels_b": sorted(chs_b),
                        })

        if groups:
            for g in groups:
                g_devices = g["devices"] if isinstance(g["devices"], list) else []
                devs = ", ".join(str(d) for d in g_devices)
                sync_ratio = float(cast(float, g['sync_ratio']))
                state.emit_alert(
                    "ADVERSARIAL_COORDINATED", str(g_devices[0]) if g_devices else "", "CRITICAL",
                    f"Coordinated hopping: {devs} ({sync_ratio*100:.0f}% sync)",
                    cooldown=300,
                )
            return {"type": "COORDINATED_MONITORING", "timestamp": now, "groups": groups}
        return None

    def detect_feature_drift(self) -> Optional[dict]:
        """Detect ML feature distribution drift (evasion indicator).

        If ML feature distributions shift significantly over time, attacker may be
        probing the decision boundary or evading detection. Tracks RSSI, jitter,
        frame rates to detect gradual shifts.
        """
        now = time.time()
        min_samples = CONFIG.get("adversarial_drift_min_samples", 30)
        drift_threshold = CONFIG.get("adversarial_drift_threshold", 2.0)

        with self._lock:
            obs_list = list(self._observations.values())

        if len(obs_list) < min_samples:
            return None

        rssi_samples = []
        for obs in obs_list:
            rssi_samples.extend(list(obs.get("rssi_samples", [])))

        if len(rssi_samples) < min_samples:
            return None

        rssi_arr = np.array(rssi_samples)
        mean_rssi = float(np.mean(rssi_arr))
        std_rssi = float(np.std(rssi_arr))

        frame_counts = [obs.get("frame_count", 0) for obs in obs_list]
        mean_frames = float(np.mean(frame_counts)) if frame_counts else 0
        std_frames = float(np.std(frame_counts)) if frame_counts else 0

        cv_rssi = std_rssi / max(abs(mean_rssi), 1.0)
        cv_frames = std_frames / max(mean_frames, 1.0)

        total_drift = (cv_rssi + cv_frames) / 2.0

        if total_drift > drift_threshold:
            detection = {
                "type": "FEATURE_DRIFT_DETECTED",
                "timestamp": now,
                "rssi_cv": round(cv_rssi, 3),
                "frame_cv": round(cv_frames, 3),
                "total_drift": round(total_drift, 3),
                "device_count": len(obs_list),
            }

            state.emit_alert(
                "FEATURE_DRIFT_DETECTED", "SENSOR", "MEDIUM",
                f"ML feature drift detected: RSSI CV={cv_rssi:.2f}, Frame CV={cv_frames:.2f} (evasion probe?)",
                cooldown=600,
            )

            return detection

        return None

    def detect_gradient_masking(self) -> Optional[dict]:
        """Detect if adversary is probing decision boundary via gradient masking.

        If devices consistently score near decision boundary (e.g., exactly at 50th percentile
        of adversarial threshold), attacker may be probing the ML classifier.
        """
        now = time.time()
        min_devices = CONFIG.get("adversarial_masking_min_devices", 5)
        boundary_window = CONFIG.get("adversarial_masking_boundary_pct", 10)

        with self._lock:
            macs = list(self._observations.keys())

        scores = []
        for mac in macs:
            score, _ = self._score_device(mac)
            scores.append(score)

        if len(scores) < min_devices:
            return None

        threshold = CONFIG.get("adversarial_threshold", 40)
        boundary_min = threshold - (threshold * boundary_window / 100.0)
        boundary_max = threshold + (threshold * boundary_window / 100.0)

        boundary_scores = [s for s in scores if boundary_min <= s <= boundary_max]
        boundary_ratio = len(boundary_scores) / max(len(scores), 1)

        if boundary_ratio > 0.5:
            detection = {
                "type": "GRADIENT_MASKING_DETECTED",
                "timestamp": now,
                "boundary_ratio": round(boundary_ratio, 3),
                "boundary_devices": len(boundary_scores),
                "total_devices": len(scores),
                "threshold": threshold,
            }

            state.emit_alert(
                "GRADIENT_MASKING_DETECTED", "SENSOR", "MEDIUM",
                f"Gradient masking detected: {len(boundary_scores)}/{len(scores)} devices "
                f"scoring at decision boundary ({boundary_ratio:.0%})",
                cooldown=600,
            )

            return detection

        return None

    def detect_ensemble_disagreement(self) -> Optional[dict]:
        """Detect ensemble disagreement in ML classifier scores.

        If IF (Isolation Forest), GMM, and SN (Spectral Normality) scoring
        disagree strongly on whether devices are anomalous, something unusual
        is happening (possibly adversarial behavior).

        Note: This requires integration with ML profiler engine. Stub for now.
        """
        now = time.time()

        if not hasattr(state, 'ml_profiler_engine') or state.ml_profiler_engine is None:
            return None

        try:
            ml_engine = state.ml_profiler_engine
            if not hasattr(ml_engine, 'get_device_scores'):
                return None

            disagreement_threshold = CONFIG.get("adversarial_ensemble_disagreement", 0.5)

            detections = []

            for obs in list(self._observations.values()):
                mac = obs.get("mac")
                if not mac:
                    continue

                try:
                    scores = ml_engine.get_device_scores(mac)
                    if not scores or len(scores) < 2:
                        continue

                    score_values = list(scores.values())
                    mean_score = float(np.mean(score_values))
                    std_score = float(np.std(score_values))

                    cv = std_score / max(abs(mean_score), 1e-8)

                    if cv > disagreement_threshold:
                        detections.append({
                            "mac": mac,
                            "ensemble_cv": round(cv, 3),
                            "scores": scores,
                        })
                except Exception as e:
                    logger.debug(f"Failed to score {mac}: {e}")
                    continue

            if detections:
                detection = {
                    "type": "ENSEMBLE_DISAGREEMENT_DETECTED",
                    "timestamp": now,
                    "threshold": disagreement_threshold,
                    "disagreement_count": len(detections),
                    "devices": detections[:5],
                }

                state.emit_alert(
                    "ENSEMBLE_DISAGREEMENT_DETECTED", detections[0]["mac"], "LOW",
                    f"ML ensemble disagreement: {len(detections)} device(s) with inconsistent scores",
                    cooldown=600,
                )

                return detection

        except Exception as e:
            logger.debug(f"Ensemble disagreement detection failed: {e}")

        return None

    def get_detections(self) -> List[dict]:
        """Return recent adversarial detections."""
        with self._lock:
            return list(self._detections)

    def get_statistics(self) -> dict:
        """Return engine statistics."""
        with self._lock:
            tracked = len(self._observations)
            detections = len(self._detections)
        return {
            "tracked_devices": tracked,
            "detections": detections,
            "analysis_interval": self._analysis_interval,
            "threshold": CONFIG.get("adversarial_threshold", 40),
        }

    def prune(self, max_age: float = 3600) -> None:
        """Remove observations older than max_age seconds."""
        now = time.time()
        cutoff = now - max_age
        with self._lock:
            stale = [mac for mac, obs in self._observations.items() if obs["last_seen"] < cutoff]
            for mac in stale:
                del self._observations[mac]
                self._channel_history.pop(mac, None)
                self._frame_types.pop(mac, None)
                self._ack_leaks.pop(mac, None)
