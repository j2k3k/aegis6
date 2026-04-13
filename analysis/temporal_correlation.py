"""Aegis-6: Temporal anomaly detection on device telemetry.

Detects coordinated timing anomalies across devices via sliding window
autocorrelation and cross-correlation. Attacks often create distinctive patterns:

- Synchronized probing: many devices probe at same time (scripted attack)
- Periodic exfiltration: regular intervals (C2 beaconing)
- Correlated deauth+evil twin: deauth stops exactly when twin appears
"""

from __future__ import annotations

import time
import logging
import threading
import numpy as np
from collections import defaultdict, deque
from typing import Optional, Dict, List, Tuple, Any

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


class TemporalAnomalyDetector:
    """Detect coordinated timing anomalies across devices using time-series analysis.

    Methods:
    - detect_synchronized_probing: Find groups of devices probing in lockstep
    - detect_periodic_pattern: Detect periodic behavior (C2 beaconing)
    - detect_correlated_events: Find events that consistently co-occur
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._probe_times: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._frame_times: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._deauth_times: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self._beacon_times: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self._data_frame_times: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._last_analysis: float = 0.0
        self._analysis_interval: float = CONFIG.get("temporal_analysis_interval", 60.0)
        self._detections: deque = deque(maxlen=100)

    def record_probe(self, bssid: str, timestamp: float | None = None) -> None:
        """Record probe request from device."""
        ts = timestamp or time.time()
        with self._lock:
            self._probe_times[bssid].append(ts)
            self._frame_times[bssid].append(ts)

    def record_deauth(self, bssid: str, timestamp: float | None = None) -> None:
        """Record deauth/disassoc frame."""
        ts = timestamp or time.time()
        with self._lock:
            self._deauth_times[bssid].append(ts)
            self._frame_times[bssid].append(ts)

    def record_beacon(self, bssid: str, timestamp: float | None = None) -> None:
        """Record beacon transmission."""
        ts = timestamp or time.time()
        with self._lock:
            self._beacon_times[bssid].append(ts)
            self._frame_times[bssid].append(ts)

    def record_data_frame(self, bssid: str, timestamp: float | None = None) -> None:
        """Record data frame transmission."""
        ts = timestamp or time.time()
        with self._lock:
            self._data_frame_times[bssid].append(ts)
            self._frame_times[bssid].append(ts)

    def analyze(self) -> List[Dict[str, Any]]:
        """Run all temporal analyses (throttled to configured interval).

        Returns list of detections: synchronized probing, periodic patterns, and correlations.
        """
        now = time.time()
        with self._lock:
            if now - self._last_analysis < self._analysis_interval:
                return []
            self._last_analysis = now

        results = []

        sync_probing = self.detect_synchronized_probing()
        if sync_probing:
            results.append(sync_probing)

        with self._lock:
            bssids = list(self._probe_times.keys())

        for bssid in bssids:
            periodic = self.detect_periodic_pattern(bssid)
            if periodic:
                results.append(periodic)

        correlated = self.detect_correlated_events("deauth", "beacon")
        if correlated:
            results.extend(correlated)

        with self._lock:
            for r in results:
                self._detections.append(r)

        return results

    def detect_synchronized_probing(self, window_sec: float = 60.0) -> Optional[Dict[str, Any]]:
        """Find groups of devices probing in lockstep within a time window.

        Synchronized probing is a strong indicator of scripted attacks.
        Measures cross-correlation of probe arrival times.
        """
        min_devices = CONFIG.get("temporal_sync_min_devices", 3)
        min_probes = CONFIG.get("temporal_sync_min_probes", 5)
        sync_threshold = CONFIG.get("temporal_sync_threshold", 0.7)

        with self._lock:
            now = time.time()
            probe_times = {
                bssid: [t for t in times if t > now - window_sec]
                for bssid, times in self._probe_times.items()
            }

        active_devices = {
            bssid: times for bssid, times in probe_times.items()
            if len(times) >= min_probes
        }

        if len(active_devices) < min_devices:
            return None

        bssids = sorted(active_devices.keys())
        groups = []

        for i in range(len(bssids)):
            for j in range(i + 1, len(bssids)):
                bssid_a, bssid_b = bssids[i], bssids[j]
                times_a = sorted(active_devices[bssid_a])
                times_b = sorted(active_devices[bssid_b])

                correlation = self._compute_probe_correlation(times_a, times_b)
                if correlation >= sync_threshold:
                    groups.append({
                        "device_a": bssid_a,
                        "device_b": bssid_b,
                        "correlation": round(correlation, 3),
                        "probes_a": len(times_a),
                        "probes_b": len(times_b),
                    })

        if groups:
            detection = {
                "type": "SYNCHRONIZED_PROBING",
                "timestamp": time.time(),
                "window_sec": window_sec,
                "group_count": len(groups),
                "groups": groups,
            }
            state.emit_alert(
                "SYNCHRONIZED_PROBING", str(groups[0]["device_a"]), "HIGH",
                f"Synchronized probing detected: {len(groups)} device pair(s) "
                f"with correlation >= {sync_threshold}",
                cooldown=300,
            )
            return detection

        return None

    def _compute_probe_correlation(self, times_a: List[float], times_b: List[float], window: float = 2.0) -> float:
        """Compute cross-correlation of probe arrival times.

        Counts synchronized arrivals within 'window' seconds of each other
        as a proxy for correlation (fast O(n) approximation).
        """
        if not times_a or not times_b:
            return 0.0

        sync_count = 0
        j = 0
        for ta in times_a:
            while j < len(times_b) and times_b[j] < ta - window:
                j += 1
            if j < len(times_b) and abs(times_b[j] - ta) <= window:
                sync_count += 1

        max_len = max(len(times_a), len(times_b))
        return float(sync_count) / max_len if max_len > 0 else 0.0

    def detect_periodic_pattern(
        self, bssid: str, min_period: float = 5.0, max_period: float = 300.0
    ) -> Optional[Dict[str, Any]]:
        """Detect periodic behavior (C2 beaconing intervals).

        C2 channels often exhibit regular beacon intervals (30s, 60s, 300s).
        Uses FFT-based periodicity detection on inter-frame intervals.
        """
        min_samples = CONFIG.get("temporal_periodic_min_samples", 10)
        periodicity_threshold = CONFIG.get("temporal_periodicity_threshold", 0.6)

        with self._lock:
            times = list(self._frame_times.get(bssid, []))

        if len(times) < min_samples:
            return None

        times = sorted(times)
        intervals = np.diff(times)

        if len(intervals) < 5:
            return None

        period, strength = self._detect_periodicity(intervals, min_period, max_period)

        if strength >= periodicity_threshold:
            detection = {
                "type": "PERIODIC_PATTERN",
                "timestamp": time.time(),
                "bssid": bssid,
                "period_sec": round(period, 2),
                "strength": round(strength, 3),
                "sample_count": len(times),
            }
            state.emit_alert(
                "PERIODIC_PATTERN", bssid, "MEDIUM",
                f"Periodic traffic pattern detected: period={period:.1f}s, strength={strength:.2f} (C2 beaconing?)",
                cooldown=300,
            )
            return detection

        return None

    def _detect_periodicity(
        self, intervals: np.ndarray, min_period: float, max_period: float
    ) -> Tuple[float, float]:
        """Detect periodicity in intervals using autocorrelation.

        Returns (best_period, strength) where strength is normalized autocorrelation.
        """
        if len(intervals) < 5:
            return 0.0, 0.0

        intervals = intervals[intervals > 0.01]
        if len(intervals) < 5:
            return 0.0, 0.0

        mean_interval = float(np.mean(intervals))
        normalized = (intervals - mean_interval) / (np.std(intervals) + 1e-8)

        best_period = 0.0
        best_strength = 0.0

        for lag in range(1, min(len(normalized) // 2, 50)):
            if lag * mean_interval < min_period:
                continue
            if lag * mean_interval > max_period:
                break

            lag_sec = lag * mean_interval
            autocorr = float(np.correlate(normalized, np.roll(normalized, lag))[0] / len(normalized))

            if autocorr > best_strength:
                best_strength = autocorr
                best_period = lag_sec

        return best_period, max(0.0, best_strength)

    def detect_correlated_events(
        self, event_type_a: str, event_type_b: str, max_lag: float = 5.0
    ) -> List[Dict[str, Any]]:
        """Find events that consistently co-occur within a time window.

        Example: deauth frames consistently followed by beacon-stealing within 2 seconds.
        Returns list of correlations found.
        """
        min_cooccurrences = CONFIG.get("temporal_corr_min_cooccurrences", 3)
        cooccur_threshold = CONFIG.get("temporal_corr_threshold", 0.6)

        type_map = {
            "deauth": self._deauth_times,
            "beacon": self._beacon_times,
            "probe": self._probe_times,
            "data": self._data_frame_times,
        }

        if event_type_a not in type_map or event_type_b not in type_map:
            return []

        with self._lock:
            times_a = {bssid: list(times) for bssid, times in type_map[event_type_a].items()}
            times_b = {bssid: list(times) for bssid, times in type_map[event_type_b].items()}

        results = []

        # Derive bssids from already-snapshotted data (no lock needed)
        bssids = set(times_a.keys()) | set(times_b.keys())

        for bssid in bssids:
            events_a = sorted(times_a.get(bssid, []))
            events_b = sorted(times_b.get(bssid, []))

            if len(events_a) < min_cooccurrences or len(events_b) < min_cooccurrences:
                continue

            cooccurrences = 0
            for ta in events_a:
                for tb in events_b:
                    if 0 < tb - ta <= max_lag:
                        cooccurrences += 1
                        break

            ratio = cooccurrences / max(len(events_a), 1)

            if ratio >= cooccur_threshold and cooccurrences >= min_cooccurrences:
                results.append({
                    "type": "CORRELATED_EVENTS",
                    "timestamp": time.time(),
                    "bssid": bssid,
                    "event_a": event_type_a,
                    "event_b": event_type_b,
                    "cooccurrences": cooccurrences,
                    "correlation_ratio": round(ratio, 3),
                    "max_lag_sec": max_lag,
                })
                state.emit_alert(
                    "CORRELATED_EVENTS", bssid, "MEDIUM",
                    f"Correlated events: {event_type_a} → {event_type_b} "
                    f"({cooccurrences} cooccurrences, {ratio:.1%} ratio)",
                    cooldown=300,
                )

        return results

    def get_detections(self) -> List[Dict[str, Any]]:
        """Return recent detections."""
        with self._lock:
            return list(self._detections)

    def get_statistics(self) -> Dict[str, Any]:
        """Return engine statistics."""
        with self._lock:
            stats = {
                "tracked_devices": len(self._probe_times),
                "total_probes": sum(len(t) for t in self._probe_times.values()),
                "total_deauths": sum(len(t) for t in self._deauth_times.values()),
                "total_beacons": sum(len(t) for t in self._beacon_times.values()),
                "total_data_frames": sum(len(t) for t in self._data_frame_times.values()),
                "detections": len(self._detections),
                "last_analysis": self._last_analysis,
            }

        return stats
