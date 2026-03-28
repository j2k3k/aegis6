"""
Aegis-6 Behavioral Signature Engine

Detects temporal anomalies in device behavior: probe cadence shifts, casing
patterns, loitering, erratic RSSI, and shadow network operation.

btrpa pattern: if state.behavioral_engine is None, all callers degrade gracefully.
"""

import time
import math
import logging
import threading
import statistics
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from config import CONFIG

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Per-Identity Tracking State
# ═══════════════════════════════════════════════════════════════════

def _make_tracking_state() -> dict:
    return {
        "probe_times": deque(maxlen=500),
        "rssi_history": deque(maxlen=200),        # (timestamp, rssi)
        "channel_history": deque(maxlen=200),      # (timestamp, channel)
        "appearance_windows": [],                   # [(first_seen, last_seen), ...]
        "daily_pattern": defaultdict(int),          # hour_of_day → count
        "frame_types_seen": set(),                  # "BEACON", "PROBE_REQ", "DATA", etc.
        "associated": False,                        # ever seen association/data
        "established_cadence_ms": None,             # settled median cadence
        "cadence_observation_count": 0,
    }


# ═══════════════════════════════════════════════════════════════════
#  Behavioral Engine
# ═══════════════════════════════════════════════════════════════════

class BehavioralEngine:
    """
    Tracks per-identity temporal behavior and detects anomalous patterns.

    All methods are thread-safe (guarded by internal lock).
    Performance target: evaluate() < 5ms per identity.
    """

    def __init__(self):
        self._tracking: Dict[str, dict] = {}  # identity_id → tracking state
        self._lock = threading.Lock()

    # ── Recording methods (called from handlers) ──────────────────

    def record_probe(self, identity_id: str, timestamp: float,
                     rssi: int, channel: int):
        """Record a probe request observation for an identity."""
        with self._lock:
            ts = self._get_or_create(identity_id)
            ts["probe_times"].append(timestamp)
            ts["rssi_history"].append((timestamp, rssi))
            ts["channel_history"].append((timestamp, channel))
            ts["frame_types_seen"].add("PROBE_REQ")
            self._update_appearance(ts, timestamp)
            self._update_cadence(ts)

    def record_appearance(self, identity_id: str, timestamp: float,
                          rssi: int, frame_type: str = "BEACON"):
        """Record a general appearance (beacon, data frame, etc.)."""
        with self._lock:
            ts = self._get_or_create(identity_id)
            ts["rssi_history"].append((timestamp, rssi))
            ts["frame_types_seen"].add(frame_type)
            self._update_appearance(ts, timestamp)
            if frame_type in ("DATA", "ASSOC"):
                ts["associated"] = True

    # ── Evaluation (called from rules engine) ─────────────────────

    def evaluate(self, identity_id: str) -> List[dict]:
        """
        Evaluate all behavioral signatures for an identity.
        Returns list of triggered signatures:
          [{"signature": str, "confidence": float, "details": str}, ...]
        """
        results = []
        with self._lock:
            ts = self._tracking.get(identity_id)
            if not ts:
                return results

            # Snapshot data under lock
            probe_times = list(ts["probe_times"])
            rssi_history = list(ts["rssi_history"])
            windows = list(ts["appearance_windows"])
            daily = dict(ts["daily_pattern"])
            frame_types = set(ts["frame_types_seen"])
            associated = ts["associated"]
            established_cadence = ts["established_cadence_ms"]
            cadence_count = ts["cadence_observation_count"]

        # ── a. CASING ─────────────────────────────────────────────
        min_windows = CONFIG.get("behavioral_casing_min_windows", 3)
        casing = self._check_casing(windows, daily, min_windows)
        if casing:
            results.append(casing)

        # ── b. LOITERING ──────────────────────────────────────────
        loiter_min = CONFIG.get("behavioral_loiter_min_minutes", 30)
        loiter = self._check_loitering(probe_times, associated, loiter_min)
        if loiter:
            results.append(loiter)

        # ── c. PROBE_CADENCE_ANOMALY ──────────────────────────────
        factor = CONFIG.get("behavioral_cadence_change_factor", 3.0)
        cadence = self._check_cadence_anomaly(
            probe_times, established_cadence, cadence_count, factor)
        if cadence:
            results.append(cadence)

        # ── d. ERRATIC_RSSI ───────────────────────────────────────
        rssi_thresh = CONFIG.get("behavioral_rssi_erratic_threshold", 15)
        erratic = self._check_erratic_rssi(rssi_history, rssi_thresh)
        if erratic:
            results.append(erratic)

        # ── e. SHADOW_NETWORK ─────────────────────────────────────
        shadow = self._check_shadow_network(identity_id, frame_types)
        if shadow:
            results.append(shadow)

        return results

    # ── Pruning ───────────────────────────────────────────────────

    def prune(self, max_age: float = 86400):
        """Remove tracking state for identities not seen in max_age seconds."""
        now = time.time()
        with self._lock:
            stale = []
            for iid, ts in self._tracking.items():
                windows = ts["appearance_windows"]
                if windows:
                    last = windows[-1][1]
                    if now - last > max_age:
                        stale.append(iid)
                elif ts["probe_times"]:
                    if now - ts["probe_times"][-1] > max_age:
                        stale.append(iid)
                else:
                    stale.append(iid)
            for iid in stale:
                del self._tracking[iid]
            if stale:
                logger.debug(f"Behavioral pruned {len(stale)} stale identities")

    # ═══════════════════════════════════════════════════════════════
    #  Signature Implementations
    # ═══════════════════════════════════════════════════════════════

    @staticmethod
    def _check_casing(
        windows: list, daily: dict, min_windows: int
    ) -> Optional[dict]:
        """
        CASING: Detects repeated temporal patterns — device appearing at predictable hours
        across multiple sessions, indicating scheduled/automated behavior rather than random scanning.

        Scoring approach:
        - Extracts hour-of-day from each appearance window's start timestamp.
        - Counts appearances in peak_hour ± 1h (3-hour window covering {hour-1, hour, hour+1}).
        - Threshold: adjacent_count >= min_windows (default 3) triggers signature.
        - Confidence: min(1.0, adjacent_count / 5.0) — scales linearly up to 5+ occurrences (100%).

        Returns: dict with signature="CASING", confidence [0-1], details string describing
        the peak hour and session count; or None if no pattern detected.
        """
        if len(windows) < min_windows:
            return None

        # Count appearances per hour-of-day
        hour_counts: Dict[int, int] = defaultdict(int)
        for first, last in windows:
            try:
                import datetime
                dt = datetime.datetime.fromtimestamp(first)
                hour_counts[dt.hour] += 1
            except Exception as e:
                logger.error(f"Failed to extract hour from timestamp {first}: {e}")

        # Find peak hour
        if not hour_counts:
            return None
        peak_hour = max(hour_counts, key=hour_counts.get)
        # Count ±1h window
        adjacent_count = sum(
            hour_counts.get((peak_hour + offset) % 24, 0)
            for offset in (-1, 0, 1)
        )

        if adjacent_count >= min_windows:
            confidence = min(1.0, adjacent_count / 5.0)
            return {
                "signature": "CASING",
                "confidence": confidence,
                "details": (
                    f"Device appeared {adjacent_count} times around "
                    f"{peak_hour:02d}:00 (±1h) across {len(windows)} sessions"
                ),
            }
        return None

    @staticmethod
    def _check_loitering(
        probe_times: list, associated: bool, min_minutes: int
    ) -> Optional[dict]:
        """
        LOITERING: Detects sustained, unassociated scanning behavior — a device probing
        networks continuously without ever associating or exchanging data (reconnaissance pattern).

        Scoring approach:
        - Requires non-associated device (no DATA or ASSOC frames seen) with 10+ probe observations.
        - Identifies longest continuous probe window: consecutive probes with inter-probe gaps < 120s
          are in same window; gaps >= 120s mark window boundaries.
        - Threshold: span_minutes >= min_minutes (default 30) triggers signature.
        - Confidence: min(1.0, span_minutes / 60.0) — reaches 100% at 60+ minute continuous scanning.

        Returns: dict with signature="LOITERING", confidence [0-1], details describing span duration
        and probe count; or None if span < min_minutes or device is associated.
        """
        if associated or len(probe_times) < 10:
            return None

        # Find longest continuous probe window (gap < 120s = same window)
        max_span = 0.0
        window_start = probe_times[0] if probe_times else 0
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
                "details": (
                    f"Device probed for {span_minutes:.0f} min continuously "
                    f"without associating ({len(probe_times)} probes)"
                ),
            }
        return None

    @staticmethod
    def _check_cadence_anomaly(
        probe_times: list,
        established_cadence: Optional[float],
        cadence_count: int,
        change_factor: float,
    ) -> Optional[dict]:
        """
        PROBE_CADENCE_ANOMALY: Detects sudden shifts in device probe request intervals,
        indicating state changes (e.g., mode switching, attempted network re-entry after blocking).

        Scoring approach:
        - Requires established baseline: cadence_count >= 20 prior observations and at least 5 probes in observation window.
        - Baseline cadence (established_cadence_ms): running median of inter-probe intervals from batches of 20,
          computed every 20 observations and updated via _update_cadence().
        - Recent cadence: median of last 10 probe intervals (ms), filtered to 0-60000ms range.
        - Threshold: ratio = recent_cadence / established_cadence must exceed change_factor (default 3.0x)
          in either direction (>3.0x speedup or <1/3x slowdown).
        - Confidence: min(1.0, abs(log(ratio)) / 3.0) — reaches 100% at ~20x ratio change.

        Returns: dict with signature="PROBE_CADENCE_ANOMALY", confidence [0-1], details showing
        old/new cadence and ratio; or None if no anomaly detected.
        """
        if established_cadence is None or cadence_count < 20:
            return None
        if len(probe_times) < 5:
            return None

        # Compute recent cadence (last 10 probes)
        recent = probe_times[-10:]
        intervals = [
            (recent[i] - recent[i - 1]) * 1000.0
            for i in range(1, len(recent))
            if 0 < (recent[i] - recent[i - 1]) * 1000.0 < 60000
        ]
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
                "details": (
                    f"Probe cadence shifted from {established_cadence:.0f}ms "
                    f"to {recent_cadence:.0f}ms ({ratio:.1f}x change)"
                ),
            }
        return None

    @staticmethod
    def _check_erratic_rssi(
        rssi_history: list, threshold: float
    ) -> Optional[dict]:
        """
        ERRATIC_RSSI: Detects rapid, erratic signal strength changes indicating abnormal
        movement patterns or physical manipulation (e.g., device repositioning, antenna switching).

        Scoring approach:
        - Requires 10+ historical RSSI readings; only considers samples from last 60 seconds.
        - Computes standard deviation of recent RSSI samples (dB).
        - Threshold: std > threshold (default 15 dB) signals erratic behavior. Normal stationary
          devices exhibit std < 5 dB; values 15+ dB indicate rapid signal fluctuation.
        - Confidence: min(1.0, std / (threshold * 2)) — reaches 100% at std >= 30 dB.

        Returns: dict with signature="ERRATIC_RSSI", confidence [0-1], details showing std dev,
        sample count, and threshold; or None if std <= threshold or < 5 samples in 60s window.
        """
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
                "details": (
                    f"RSSI std dev {std:.1f} dB over {len(recent)} samples "
                    f"in 60s (threshold {threshold} dB)"
                ),
            }
        return None

    @staticmethod
    def _check_shadow_network(
        identity_id: str, frame_types: set
    ) -> Optional[dict]:
        """
        SHADOW_NETWORK: Detects dual-role devices operating simultaneously as both WiFi client
        and access point, a strong indicator of rogue AP/bridge/repeater deployment for network extension or relay.

        Scoring approach:
        - Frame type detection: is_client = PROBE_REQ | DATA frames present (client behavior);
          is_ap = BEACON frames present (AP behavior).
        - Threshold: both is_client AND is_ap triggers signature.
        - Confidence calculation (two paths):
          1) With identity details: base 0.4 + 0.2 per dual-role MAC in identity.known_macs
             (confirmed via state.dual_role_tracker), capped at 1.0.
          2) Fallback without identity: fixed 0.5 confidence if both roles detected.
        - Details include MAC count and dual-role confirmation count.

        Returns: dict with signature="SHADOW_NETWORK", confidence [0.4-1.0], details describing
        MAC count and dual-role evidence; or None if device exhibits only one role.
        """
        is_client = "PROBE_REQ" in frame_types or "DATA" in frame_types
        is_ap = "BEACON" in frame_types

        if is_client and is_ap:
            # Also check dual_role_tracker in state for extra evidence
            try:
                from state import state
                with state.lock:
                    # Count how many MACs in this identity are dual-role
                    engine = state.identity_engine
                    if engine:
                        ident = engine.get_identity_by_id(identity_id)
                        if ident:
                            dual_count = sum(
                                1 for mac in ident.known_macs
                                if mac in state.dual_role_tracker
                            )
                            confidence = min(1.0, 0.4 + dual_count * 0.2)
                            return {
                                "signature": "SHADOW_NETWORK",
                                "confidence": confidence,
                                "details": (
                                    f"Identity acts as both AP and client "
                                    f"({len(ident.known_macs)} MACs, "
                                    f"{dual_count} confirmed dual-role)"
                                ),
                            }
            except Exception as e:
                logger.debug(f"Shadow network identity check error: {e}")

            # Fallback without identity details
            return {
                "signature": "SHADOW_NETWORK",
                "confidence": 0.5,
                "details": "Device sends both beacons (AP) and probes (client)",
            }
        return None

    # ═══════════════════════════════════════════════════════════════
    #  Internal Helpers
    # ═══════════════════════════════════════════════════════════════

    def _get_or_create(self, identity_id: str) -> dict:
        """Get or create tracking state. Must hold _lock."""
        if identity_id not in self._tracking:
            self._tracking[identity_id] = _make_tracking_state()
        return self._tracking[identity_id]

    def _update_appearance(self, ts: dict, timestamp: float):
        """Update appearance windows and daily pattern. Must hold _lock."""
        import datetime
        try:
            dt = datetime.datetime.fromtimestamp(timestamp)
            ts["daily_pattern"][dt.hour] += 1
        except Exception as e:
            logger.error(f"Failed to update daily pattern for timestamp {timestamp}: {e}")

        windows = ts["appearance_windows"]
        gap_threshold = 300  # 5 min gap = new window

        if not windows:
            windows.append((timestamp, timestamp))
        else:
            last_start, last_end = windows[-1]
            if timestamp - last_end < gap_threshold:
                windows[-1] = (last_start, timestamp)
            else:
                windows.append((timestamp, timestamp))

        # Cap window count
        if len(windows) > 100:
            ts["appearance_windows"] = windows[-100:]

    def _update_cadence(self, ts: dict):
        """Update established probe cadence from observations. Must hold _lock."""
        probes = ts["probe_times"]
        if len(probes) < 5:
            return

        ts["cadence_observation_count"] += 1

        # Compute running median every 20 observations
        if ts["cadence_observation_count"] % 20 == 0 and len(probes) >= 20:
            recent = list(probes)[-20:]
            intervals = [
                (recent[i] - recent[i - 1]) * 1000.0
                for i in range(1, len(recent))
                if 0 < (recent[i] - recent[i - 1]) * 1000.0 < 60000
            ]
            if len(intervals) >= 5:
                ts["established_cadence_ms"] = statistics.median(intervals)
