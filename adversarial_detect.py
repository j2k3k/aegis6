"""
Aegis-6 Adversarial Presence Detection

Detects the *presence of an attacker's monitoring equipment* even before
they launch an active attack. Indicators include:

1. Monitor-mode devices (no association, but ACK leaks visible)
2. Unusual channel-hopping patterns (legitimate clients don't hop)
3. Frame injection artifacts (monitor-mode cards sometimes ACK/respond)
4. Passive receiver RF leakage signatures
5. Probe-less devices (data/mgmt frames but never probes or associations)

Reference: Section 8.3 "Adversarial Presence Detection" in RESEARCH.md
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)


class AdversarialDetector:
    """
    Tracks indicators of adversarial monitoring equipment and generates
    alerts when confidence exceeds threshold.
    """

    def __init__(self):
        self._lock = threading.Lock()
        # MAC → observation history
        self._observations: Dict[str, dict] = {}
        # MAC → set of channels observed on
        self._channel_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        # MAC → frame type counters
        self._frame_types: Dict[str, Dict[str, int]] = defaultdict(
            lambda: defaultdict(int))
        # MAC → timestamps of ACK-like behavior
        self._ack_leaks: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))
        # Detected adversarial devices
        self._detections: deque = deque(maxlen=100)
        self._last_analysis: float = 0
        self._analysis_interval: float = CONFIG.get(
            "adversarial_analysis_interval", 15)

    def record_frame(self, mac: str, channel: int, frame_type: str,
                     rssi: int = 0, has_association: bool = False,
                     has_probes: bool = False, timestamp: float = None):
        """
        Record an observed frame for adversarial analysis.

        frame_type: 'beacon', 'probe_req', 'probe_resp', 'data',
                    'deauth', 'ack', 'action', 'null'
        """
        ts = timestamp or time.time()
        mac = mac.upper()

        with self._lock:
            if mac not in self._observations:
                self._observations[mac] = {
                    "first_seen": ts,
                    "last_seen": ts,
                    "frame_count": 0,
                    "has_association": has_association,
                    "has_probes": has_probes,
                    "channels_seen": set(),
                    "rssi_samples": deque(maxlen=100),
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

            # Track channel dwell timing
            if channel not in obs["last_channel_time"]:
                obs["last_channel_time"][channel] = ts

    def record_ack_leak(self, mac: str, timestamp: float = None):
        """
        Record an ACK frame from a device that shouldn't be sending them
        (e.g., responding to frames not addressed to it — monitor-mode leak).
        """
        ts = timestamp or time.time()
        with self._lock:
            self._ack_leaks[mac.upper()].append(ts)

    def analyze(self) -> List[dict]:
        """
        Analyze all tracked devices for adversarial indicators.
        Throttled to run at configured interval.
        """
        now = time.time()
        with self._lock:
            if now - self._last_analysis < self._analysis_interval:
                return []
            self._last_analysis = now

        results = []
        with self._lock:
            macs = list(self._observations.keys())

        for mac in macs:
            score, indicators = self._score_device(mac)
            if score >= CONFIG.get("adversarial_threshold", 40):
                detection = {
                    "mac": mac,
                    "score": score,
                    "indicators": indicators,
                    "timestamp": now,
                }
                results.append(detection)

                with self._lock:
                    self._detections.append(detection)

                # Persist to database
                try:
                    from database import save_adversarial_detection
                    save_adversarial_detection(detection)
                except Exception:
                    pass

                sev_crit = CONFIG.get("adversarial_severity_critical", 80)
                sev_high = CONFIG.get("adversarial_severity_high", 60)
                severity = "CRITICAL" if score >= sev_crit else "HIGH" if score >= sev_high else "MEDIUM"
                indicator_str = "; ".join(
                    f"{i['name']}({i['points']}pt)" for i in indicators[:4])
                state.emit_alert(
                    "ADVERSARIAL_PRESENCE",
                    mac,
                    severity,
                    f"Possible monitoring device detected (score={score}). "
                    f"Indicators: {indicator_str}",
                    cooldown=300,
                )

        return results

    def _score_channel_hopping(self, channels: list) -> Optional[dict]:
        """Score channel hopping behavior (0-30 pts)."""
        min_ch = CONFIG.get("adversarial_min_channels", 10)
        ch_window = CONFIG.get("adversarial_channel_window_sec", 10)
        if len(channels) < min_ch:
            return None
        ch_times = [(t, c) for t, c in channels]
        if len(ch_times) < 5:
            return None
        left = 0
        max_unique = 0
        for right, (_t_right, _c_right) in enumerate(ch_times):
            while left < right and ch_times[right][0] - ch_times[left][0] > ch_window:
                left += 1
            unique_in_window = {c for _, c in ch_times[left:right+1]}
            max_unique = max(max_unique, len(unique_in_window))
            if max_unique >= 4:
                break
        if max_unique >= 8:
            return {"name": "rapid_channel_hop", "points": 30, "detail": f"{max_unique} channels in {ch_window}s window"}
        elif max_unique >= 4:
            return {"name": "channel_hopping", "points": 20, "detail": f"{max_unique} channels in {ch_window}s"}
        return None

    def _score_association_behavior(self, obs: dict, duration: float) -> Optional[dict]:
        """Score lack of association/probes (0-25 pts)."""
        no_assoc_frames = CONFIG.get("adversarial_no_assoc_min_frames", 10)
        no_assoc_dur = CONFIG.get("adversarial_no_assoc_min_duration", 30)
        if not obs["has_association"] and not obs["has_probes"]:
            if obs["frame_count"] > no_assoc_frames and duration > no_assoc_dur:
                return {
                    "name": "no_association_no_probes", "points": 25,
                    "detail": f"{obs['frame_count']} frames over {duration:.0f}s, never associated or probed"
                }
        return None

    def _score_ack_leakage(self, ack_leaks: list) -> Optional[dict]:
        """Score ACK leakage (0-20 pts)."""
        ack_thresh = CONFIG.get("adversarial_ack_leak_threshold", 3)
        if len(ack_leaks) >= ack_thresh:
            return {"name": "ack_leakage", "points": 20, "detail": f"{len(ack_leaks)} ACK leaks detected"}
        elif len(ack_leaks) >= 1:
            return {"name": "ack_leakage_minor", "points": 10, "detail": f"{len(ack_leaks)} ACK leak(s)"}
        return None

    def _score_frame_type_anomaly(self, frame_types: dict) -> Optional[dict]:
        """Score frame type anomalies (0-15 pts)."""
        total_frames = sum(frame_types.values())
        min_total = CONFIG.get("adversarial_min_total_frames", 20)
        if total_frames <= min_total:
            return None
        has_beacons = frame_types.get('beacon', 0) > 0
        has_probes = frame_types.get('probe_req', 0) > 0
        has_data = frame_types.get('data', 0) > 0
        has_null = frame_types.get('null', 0) > 0
        if not has_beacons and not has_probes and (has_data or has_null):
            return {"name": "frame_type_anomaly", "points": 15, "detail": "Data/null frames only — no beacons or probes"}
        null_ratio = frame_types.get('null', 0) / total_frames
        if null_ratio > 0.5:
            return {"name": "high_null_ratio", "points": 10, "detail": f"{null_ratio:.0%} null frames"}
        return None

    def _score_signal_stability(self, obs: dict) -> Optional[dict]:
        """Score signal strength stability (0-10 pts)."""
        rssi_samples = list(obs.get("rssi_samples", []))
        rssi_min_n = CONFIG.get("adversarial_rssi_min_samples", 10)
        if len(rssi_samples) < rssi_min_n:
            return None
        import numpy as np
        rssi_arr = np.array(rssi_samples)
        rssi_std = float(np.std(rssi_arr))
        rssi_max_std = CONFIG.get("adversarial_rssi_max_std", 2.0)
        rssi_min_mean = CONFIG.get("adversarial_rssi_min_mean", -50)
        if rssi_std < rssi_max_std and float(np.mean(rssi_arr)) > rssi_min_mean:
            return {
                "name": "stable_strong_signal", "points": 10,
                "detail": f"RSSI σ={rssi_std:.1f}dB, mean={np.mean(rssi_arr):.0f}dBm — fixed nearby device"
            }
        return None

    def _score_timing_regularity(self, channels: list) -> Optional[dict]:
        """Score channel hop timing regularity (0-10 pts)."""
        min_hop_n = CONFIG.get("adversarial_min_hop_samples", 20)
        min_hop_iv = CONFIG.get("adversarial_min_hop_intervals", 10)
        hop_cv_thresh = CONFIG.get("adversarial_hop_cv_threshold", 0.1)
        if len(channels) < min_hop_n:
            return None
        intervals = [
            channels[i+1][0] - channels[i][0]
            for i in range(len(channels)-1)
            if channels[i+1][1] != channels[i][1]
        ]
        if len(intervals) < min_hop_iv:
            return None
        import numpy as np
        iv = np.array(intervals)
        cv = float(np.std(iv) / max(np.mean(iv), 1e-6))
        if cv < hop_cv_thresh and np.mean(iv) < 2.0:
            return {
                "name": "regular_hopping", "points": 10,
                "detail": f"Channel hop interval CV={cv:.3f} — timer-driven hopping"
            }
        return None

    def _score_device(self, mac: str) -> Tuple[int, List[dict]]:
        """Score a device for adversarial indicators (main orchestrator)."""
        indicators = []

        with self._lock:
            obs = self._observations.get(mac, {})
            channels = list(self._channel_history.get(mac, []))
            frame_types = dict(self._frame_types.get(mac, {}))
            ack_leaks = list(self._ack_leaks.get(mac, []))

        if not obs:
            return 0, []

        duration = obs["last_seen"] - obs["first_seen"]
        min_obs = CONFIG.get("adversarial_min_observation_sec", 10)
        if duration < min_obs:
            return 0, []

        score = self._score_channel_hopping(channels)
        if score:
            indicators.append(score)
        score = self._score_association_behavior(obs, duration)
        if score:
            indicators.append(score)
        score = self._score_ack_leakage(ack_leaks)
        if score:
            indicators.append(score)
        score = self._score_frame_type_anomaly(frame_types)
        if score:
            indicators.append(score)
        score = self._score_signal_stability(obs)
        if score:
            indicators.append(score)
        score = self._score_timing_regularity(channels)
        if score:
            indicators.append(score)

        total_score = min(100, sum(i["points"] for i in indicators))
        indicators.sort(key=lambda x: x["points"], reverse=True)
        return total_score, indicators

    def check_coordinated(self) -> Optional[dict]:
        """
        Detect coordinated multi-device monitoring — two or more devices
        hopping channels in sync (typical of professional SIGINT setups where
        multiple radios split channels to maximize coverage).

        Returns detection dict if found, else None.
        """
        now = time.time()
        window = 10.0  # seconds to look back for channel-hop correlation

        with self._lock:
            # Build channel-hop timeline per device (recent window only)
            hop_timelines = {}
            for mac, ch_hist in self._channel_history.items():
                hops = [(t, ch) for t, ch in ch_hist if t > now - window]
                if len(hops) >= 3:  # need enough hops to correlate
                    hop_timelines[mac] = hops

        if len(hop_timelines) < 2:
            return None

        # Check all pairs for synchronized hopping
        macs = list(hop_timelines.keys())
        coordinated_groups = []

        for i in range(len(macs)):
            for j in range(i + 1, len(macs)):
                hops_a = hop_timelines[macs[i]]
                hops_b = hop_timelines[macs[j]]

                # Check if they hop at nearly the same times (within 0.5s)
                sync_count = 0
                for ta, _ in hops_a:
                    for tb, _ in hops_b:
                        if abs(ta - tb) < 0.5:
                            sync_count += 1
                            break

                # If >60% of device A's hops align with device B → coordinated
                ratio = sync_count / max(len(hops_a), 1)
                if ratio > 0.6 and sync_count >= 3:
                    # Check they're on *different* channels (split coverage)
                    chs_a = {ch for _, ch in hops_a[-5:]}
                    chs_b = {ch for _, ch in hops_b[-5:]}
                    if chs_a != chs_b:
                        coordinated_groups.append({
                            "devices": [macs[i], macs[j]],
                            "sync_ratio": round(ratio, 2),
                            "sync_hops": sync_count,
                            "channels_a": sorted(chs_a),
                            "channels_b": sorted(chs_b),
                        })

        if coordinated_groups:
            result = {
                "type": "COORDINATED_MONITORING",
                "timestamp": now,
                "groups": coordinated_groups,
            }
            # Alert for each group
            for g in coordinated_groups:
                devs = ", ".join(g["devices"])
                state.emit_alert(
                    "ADVERSARIAL_COORDINATED",
                    g["devices"][0],
                    "CRITICAL",
                    f"Coordinated channel hopping detected: {devs} "
                    f"({g['sync_ratio']*100:.0f}% sync, "
                    f"channels {g['channels_a']} / {g['channels_b']})",
                    cooldown=300,
                )
            return result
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
        """Remove stale observations older than max_age seconds."""
        now = time.time()
        cutoff = now - max_age
        with self._lock:
            stale = [
                mac for mac, obs in self._observations.items()
                if obs["last_seen"] < cutoff
            ]
            for mac in stale:
                del self._observations[mac]
                self._channel_history.pop(mac, None)
                self._frame_types.pop(mac, None)
                self._ack_leaks.pop(mac, None)
