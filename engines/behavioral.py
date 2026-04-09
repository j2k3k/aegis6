"""Aegis-6 Behavioral Signature Engine — detects temporal anomalies in device behavior."""
from __future__ import annotations

import time
import math
import logging
import statistics
from collections import defaultdict, deque
from typing import Dict, List, Optional
from config import CONFIG
from engines.base import ThreadSafeEngine

logger = logging.getLogger(__name__)


def _make_tracking_state() -> dict[str, any]:
    return {
        "probe_times": deque(maxlen=500),
        "rssi_history": deque(maxlen=200),
        "channel_history": deque(maxlen=200),
        "appearance_windows": [],
        "daily_pattern": defaultdict(int),
        "frame_types_seen": set(),
        "associated": False,
        "established_cadence_ms": None,
        "cadence_observation_count": 0,
    }


class BehavioralEngine(ThreadSafeEngine):
    """Tracks per-identity temporal behavior and detects anomalous patterns.

    LOCK INVARIANT: self._lock protects self._tracking only.
    Never hold self._lock when acquiring state.lock.
    """

    def __init__(self):
        super().__init__()
        self._tracking: Dict[str, dict] = {}

    def record_probe(self, identity_id: str, timestamp: float, rssi: int, channel: int) -> None:
        """Record a probe request observation."""
        with self._lock:
            ts = self._get_or_create(identity_id)
            ts["probe_times"].append(timestamp)
            ts["rssi_history"].append((timestamp, rssi))
            ts["channel_history"].append((timestamp, channel))
            ts["frame_types_seen"].add("PROBE_REQ")
            self._update_appearance(ts, timestamp)
            self._update_cadence(ts)

    def record_appearance(self, identity_id: str, timestamp: float, rssi: int, frame_type: str = "BEACON") -> None:
        """Record a general appearance (beacon, data frame, etc.)."""
        with self._lock:
            ts = self._get_or_create(identity_id)
            ts["rssi_history"].append((timestamp, rssi))
            ts["frame_types_seen"].add(frame_type)
            self._update_appearance(ts, timestamp)
            if frame_type in ("DATA", "ASSOC"):
                ts["associated"] = True

    def evaluate(self, identity_id: str) -> list[dict[str, any]]:
        """Evaluate all behavioral signatures for an identity."""
        results = []
        with self._lock:
            ts = self._tracking.get(identity_id)
            if not ts:
                return results

            probe_times = list(ts["probe_times"])
            rssi_history = list(ts["rssi_history"])
            windows = list(ts["appearance_windows"])
            daily = dict(ts["daily_pattern"])
            frame_types = set(ts["frame_types_seen"])
            associated = ts["associated"]
            established_cadence = ts["established_cadence_ms"]
            cadence_count = ts["cadence_observation_count"]

        for check_func, config_keys in [
            (self._check_casing, ("behavioral_casing_min_windows", 3)),
            (self._check_loitering, ("behavioral_loiter_min_minutes", 30)),
            (self._check_cadence_anomaly, ("behavioral_cadence_change_factor", 3.0)),
            (self._check_erratic_rssi, ("behavioral_rssi_erratic_threshold", 15)),
        ]:
            config_key, default = config_keys if isinstance(config_keys, tuple) else (config_keys, None)
            param = CONFIG.get(config_key, default) if default is not None else CONFIG.get(config_key)
            if config_key == "behavioral_casing_min_windows":
                sig = check_func(windows, daily, param)
            elif config_key == "behavioral_loiter_min_minutes":
                sig = check_func(probe_times, associated, param)
            elif config_key == "behavioral_cadence_change_factor":
                sig = check_func(probe_times, established_cadence, cadence_count, param)
            elif config_key == "behavioral_rssi_erratic_threshold":
                sig = check_func(rssi_history, param)
            if sig:
                results.append(sig)

        shadow = self._check_shadow_network(identity_id, frame_types)
        if shadow:
            results.append(shadow)

        return results

    def prune(self, max_age: float = 86400) -> None:
        """Remove tracking state for identities not seen in max_age seconds."""
        now = time.time()
        with self._lock:
            stale = []
            for iid, ts in self._tracking.items():
                windows = ts["appearance_windows"]
                last_seen = windows[-1][1] if windows else (ts["probe_times"][-1] if ts["probe_times"] else 0)
                if now - last_seen > max_age:
                    stale.append(iid)
            for iid in stale:
                del self._tracking[iid]
            if stale:
                logger.debug(f"Behavioral pruned {len(stale)} stale identities")

    @staticmethod
    def _check_casing(windows: list[tuple[float, float]], daily: dict[int, int], min_windows: int) -> dict[str, any] | None:
        """CASING: Detects repeated temporal patterns at predictable hours."""
        if len(windows) < min_windows:
            return None

        import datetime
        hour_counts: Dict[int, int] = defaultdict(int)
        for first, _ in windows:
            try:
                hour_counts[datetime.datetime.fromtimestamp(first).hour] += 1
            except Exception as e:
                logger.error(f"Failed to extract hour from {first}: {e}")

        if not hour_counts:
            return None
        peak_hour = max(hour_counts, key=hour_counts.get)
        adjacent_count = sum(hour_counts.get((peak_hour + o) % 24, 0) for o in (-1, 0, 1))

        if adjacent_count >= min_windows:
            confidence = min(1.0, adjacent_count / 5.0)
            return {
                "signature": "CASING",
                "confidence": confidence,
                "details": f"Device appeared {adjacent_count} times around {peak_hour:02d}:00 (±1h) across {len(windows)} sessions",
            }
        return None

    @staticmethod
    def _check_loitering(probe_times: list[float], associated: bool, min_minutes: int) -> dict[str, any] | None:
        """LOITERING: Detects sustained, unassociated scanning behavior."""
        if associated or len(probe_times) < 10:
            return None

        max_span = 0.0
        window_start = probe_times[0]
        window_end = window_start
        for i in range(1, len(probe_times)):
            if probe_times[i] - probe_times[i - 1] < 120:
                window_end = probe_times[i]
            else:
                max_span = max(max_span, window_end - window_start)
                window_start = probe_times[i]
                window_end = probe_times[i]
        max_span = max(max_span, window_end - window_start)

        span_minutes = max_span / 60.0
        if span_minutes >= min_minutes:
            confidence = min(1.0, span_minutes / 60.0)
            return {
                "signature": "LOITERING",
                "confidence": confidence,
                "details": f"Device probed for {span_minutes:.0f} min continuously without associating ({len(probe_times)} probes)",
            }
        return None

    @staticmethod
    def _check_cadence_anomaly(probe_times: list[float], established_cadence: float | None, cadence_count: int, change_factor: float) -> dict[str, any] | None:
        """PROBE_CADENCE_ANOMALY: Detects sudden shifts in device probe intervals."""
        if established_cadence is None or cadence_count < 20 or len(probe_times) < 5:
            return None

        recent = probe_times[-10:]
        intervals = [(recent[i] - recent[i - 1]) * 1000.0 for i in range(1, len(recent)) if 0 < (recent[i] - recent[i - 1]) * 1000.0 < 60000]
        if len(intervals) < 3:
            return None

        recent_cadence = statistics.median(intervals)
        if established_cadence <= 0:
            return None

        ratio = recent_cadence / established_cadence
        if ratio > change_factor or ratio < (1.0 / change_factor):
            confidence = min(1.0, abs(math.log(ratio)) / 3.0)
            return {
                "signature": "PROBE_CADENCE_ANOMALY",
                "confidence": confidence,
                "details": f"Probe cadence shifted from {established_cadence:.0f}ms to {recent_cadence:.0f}ms ({ratio:.1f}x change)",
            }
        return None

    @staticmethod
    def _check_erratic_rssi(rssi_history: list[tuple[float, int]], threshold: float) -> dict[str, any] | None:
        """ERRATIC_RSSI: Detects rapid, erratic signal strength changes."""
        if len(rssi_history) < 10:
            return None

        now = rssi_history[-1][0] if rssi_history else time.time()
        recent = [rssi for ts, rssi in rssi_history if now - ts < 60]

        if len(recent) < 5:
            return None

        std = statistics.stdev(recent)
        if std > threshold:
            confidence = min(1.0, std / (threshold * 2))
            return {
                "signature": "ERRATIC_RSSI",
                "confidence": confidence,
                "details": f"RSSI std dev {std:.1f} dB over {len(recent)} samples in 60s (threshold {threshold} dB)",
            }
        return None

    @staticmethod
    def _check_shadow_network(identity_id: str, frame_types: set[str]) -> dict[str, any] | None:
        """SHADOW_NETWORK: Detects dual-role devices (AP and client simultaneously)."""
        is_client = "PROBE_REQ" in frame_types or "DATA" in frame_types
        is_ap = "BEACON" in frame_types

        if is_client and is_ap:
            try:
                from state import state
                with state.lock:
                    engine = state.identity_engine
                    if engine:
                        ident = engine.get_identity_by_id(identity_id)
                        if ident:
                            dual_count = sum(1 for mac in ident.known_macs if mac in state.dual_role_tracker)
                            confidence = min(1.0, 0.4 + dual_count * 0.2)
                            return {
                                "signature": "SHADOW_NETWORK",
                                "confidence": confidence,
                                "details": f"Identity acts as both AP and client ({len(ident.known_macs)} MACs, {dual_count} confirmed dual-role)",
                            }
            except Exception as e:
                logger.debug(f"Shadow network identity check error: {e}")

            return {
                "signature": "SHADOW_NETWORK",
                "confidence": 0.5,
                "details": "Device sends both beacons (AP) and probes (client)",
            }
        return None

    def _get_or_create(self, identity_id: str) -> dict[str, any]:
        """Get or create tracking state (must hold _lock)."""
        if identity_id not in self._tracking:
            self._tracking[identity_id] = _make_tracking_state()
        return self._tracking[identity_id]

    def _update_appearance(self, ts: dict[str, any], timestamp: float) -> None:
        """Update appearance windows and daily pattern (must hold _lock)."""
        import datetime
        try:
            ts["daily_pattern"][datetime.datetime.fromtimestamp(timestamp).hour] += 1
        except Exception as e:
            logger.error(f"Failed to update daily pattern for {timestamp}: {e}")

        windows = ts["appearance_windows"]
        gap_threshold = 300

        if not windows:
            windows.append((timestamp, timestamp))
        else:
            last_start, last_end = windows[-1]
            if timestamp - last_end < gap_threshold:
                windows[-1] = (last_start, timestamp)
            else:
                windows.append((timestamp, timestamp))

        if len(windows) > 100:
            ts["appearance_windows"] = windows[-100:]

    def _update_cadence(self, ts: dict[str, any]) -> None:
        """Update established probe cadence from observations (must hold _lock)."""
        probes = ts["probe_times"]
        if len(probes) < 5:
            return

        ts["cadence_observation_count"] += 1

        if ts["cadence_observation_count"] % 20 == 0 and len(probes) >= 20:
            recent = list(probes)[-20:]
            intervals = [(recent[i] - recent[i - 1]) * 1000.0 for i in range(1, len(recent)) if 0 < (recent[i] - recent[i - 1]) * 1000.0 < 60000]
            if len(intervals) >= 5:
                ts["established_cadence_ms"] = statistics.median(intervals)
