"""Aegis-6: Detect C2 (command-and-control) channels hidden in WiFi traffic patterns.

C2 channels have distinctive patterns that differ from normal traffic:
- Regular beacon intervals (30s, 60s, 300s common for C2 check-ins)
- Small, fixed-size data bursts
- Consistent timing even across sessions
- Low volume but persistent over time

Uses entropy analysis + periodicity detection on per-device data frame timing
to identify suspicious beacon/exfiltration patterns.
"""

from __future__ import annotations

import time
import logging
import threading
import numpy as np
from collections import defaultdict, deque
from typing import Optional, Dict, List, Any

from config import CONFIG
from state import state
logger = logging.getLogger(__name__)


class C2ChannelDetector:
    """Detect C2 beaconing patterns in WiFi traffic.

    Tracks per-device frame timing and sizes to identify regular,
    low-volume persistent patterns characteristic of C2 channels.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._device_frames: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._device_beacons: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._device_sizes: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._detections: deque = deque(maxlen=100)
        self._last_analysis: float = 0.0
        self._analysis_interval: float = CONFIG.get("c2_analysis_interval", 120.0)

    def record_frame(self, bssid: str, frame_type: str, size_bytes: int = 0, timestamp: float | None = None) -> None:
        """Record frame from device for C2 analysis.

        Args:
            bssid: Device MAC address
            frame_type: 'beacon', 'probe', 'data', 'deauth', etc.
            size_bytes: Frame payload size
            timestamp: Frame timestamp (now if not provided)
        """
        ts = timestamp or time.time()

        with self._lock:
            self._device_frames[bssid].append((ts, frame_type, size_bytes))
            if frame_type == "beacon":
                self._device_beacons[bssid].append(ts)
            if size_bytes > 0:
                self._device_sizes[bssid].append(size_bytes)

    def analyze(self) -> List[Dict[str, Any]]:
        """Run C2 detection analysis (throttled to configured interval).

        Returns list of potential C2 detections.
        """
        now = time.time()

        with self._lock:
            if now - self._last_analysis < self._analysis_interval:
                return []
            self._last_analysis = now
            bssids = list(self._device_frames.keys())

        results = []

        for bssid in bssids:
            detection = self.analyze_device(bssid)
            if detection:
                results.append(detection)
                with self._lock:
                    self._detections.append(detection)

        return results

    def analyze_device(self, bssid: str) -> Optional[Dict[str, Any]]:
        """Check a device's traffic pattern for C2 indicators.

        Returns detection dict if C2 score exceeds threshold, else None.
        """
        with self._lock:
            frames = list(self._device_frames.get(bssid, []))
            beacons = list(self._device_beacons.get(bssid, []))
            sizes = list(self._device_sizes.get(bssid, []))

        if len(frames) < 10:
            return None

        now = time.time()
        window = CONFIG.get("c2_window_sec", 3600)
        recent_frames = [f for f in frames if f[0] > now - window]

        if len(recent_frames) < 10:
            return None

        score = 0
        indicators = []

        # Check beacon periodicity (common in C2)
        if len(beacons) >= 5:
            beacon_period, periodicity = self._analyze_beacon_periodicity(beacons)
            if periodicity > CONFIG.get("c2_periodicity_threshold", 0.5):
                score += 20
                indicators.append({
                    "name": "beacon_periodicity",
                    "period_sec": round(beacon_period, 1),
                    "strength": round(periodicity, 3),
                })

        # Check for low-volume persistence
        if len(recent_frames) > 0:
            duration = recent_frames[-1][0] - recent_frames[0][0]
            if duration > CONFIG.get("c2_min_duration_sec", 300):
                frame_rate = len(recent_frames) / max(duration, 1.0)
                if frame_rate < CONFIG.get("c2_max_frame_rate", 0.5):
                    score += 15
                    indicators.append({
                        "name": "low_volume_persistent",
                        "frame_rate": round(frame_rate, 3),
                        "duration_sec": round(duration, 1),
                    })

        # Check for size regularity (fixed-size exfil bursts)
        if len(sizes) >= 5:
            size_entropy, size_consistency = self._analyze_size_pattern(sizes)
            if size_consistency > CONFIG.get("c2_size_consistency_threshold", 0.7):
                score += 15
                indicators.append({
                    "name": "fixed_size_bursts",
                    "entropy": round(size_entropy, 2),
                    "consistency": round(size_consistency, 3),
                    "modal_size": int(np.median(sizes)) if sizes else 0,
                })

        # Check for inter-frame timing regularity
        frame_times = [f[0] for f in recent_frames]
        if len(frame_times) >= 5:
            timing_score = self._analyze_timing_regularity(frame_times)
            if timing_score > CONFIG.get("c2_timing_regularity_threshold", 0.6):
                score += 15
                indicators.append({
                    "name": "regular_timing",
                    "regularity": round(timing_score, 3),
                })

        # Check for data-only silence (no probes, just data)
        data_only = all(f[1] not in ("probe", "beacon") for f in recent_frames)
        if data_only and len(recent_frames) > 5:
            score += 10
            indicators.append({
                "name": "data_only_silent",
                "frame_count": len(recent_frames),
            })

        if score >= CONFIG.get("c2_detection_threshold", 50):
            detection = {
                "type": "C2_CHANNEL_DETECTED",
                "timestamp": now,
                "bssid": bssid,
                "c2_score": min(100, score),
                "indicators": indicators,
                "frame_count": len(recent_frames),
            }

            severity = (
                "CRITICAL" if score >= 80 else
                "HIGH" if score >= 60 else
                "MEDIUM"
            )
            ind_str = "; ".join(f"{i['name']}" for i in indicators[:3])
            state.emit_alert(
                "C2_CHANNEL_DETECTED", bssid, severity,
                f"C2 beaconing detected: score={score}, indicators: {ind_str}",
                cooldown=600,
            )

            return detection

        return None

    def _analyze_beacon_periodicity(self, beacon_times: List[float]) -> tuple[float, float]:
        """Analyze beacon transmission periodicity.

        Returns (period, strength) where strength is autocorrelation at best period.
        """
        if len(beacon_times) < 3:
            return 0.0, 0.0

        beacon_times = sorted(beacon_times)
        intervals = np.diff(beacon_times)

        if len(intervals) < 2:
            return 0.0, 0.0

        mean_interval = float(np.mean(intervals))
        std_interval = float(np.std(intervals))

        if mean_interval < 1.0 or std_interval > mean_interval * 0.5:
            return mean_interval, 0.0

        normalized = (intervals - mean_interval) / (std_interval + 1e-8)

        best_period = mean_interval
        # Clamp to 0 — negative autocorrelation means anti-correlation, not periodicity
        best_strength = max(0.0, float(np.correlate(normalized, np.roll(normalized, 1))[0] / len(normalized)))

        for lag in range(2, min(len(normalized) // 2, 20)):
            lag_sec = lag * mean_interval
            if lag_sec < 5.0 or lag_sec > 600.0:
                continue

            autocorr = float(np.correlate(normalized, np.roll(normalized, lag))[0] / len(normalized))

            if autocorr > best_strength:
                best_strength = autocorr
                best_period = lag_sec

        return best_period, max(0.0, best_strength)

    def _analyze_size_pattern(self, sizes: List[int]) -> tuple[float, float]:
        """Analyze payload size consistency.

        Returns (entropy, consistency) where consistency is inverse of normalized entropy.
        C2 channels often have fixed-size exfiltration bursts.
        """
        if not sizes:
            return 0.0, 0.0

        # Compute entropy directly on size distribution (handles sizes > 255)
        sizes_arr = np.array(sizes, dtype=np.int64)
        unique, counts = np.unique(sizes_arr, return_counts=True)
        probs = counts / len(sizes_arr)
        entropy = float(-np.sum(probs * np.log2(probs))) if len(unique) > 1 else 0.0

        mean_size = float(np.mean(sizes_arr))
        std_size = float(np.std(sizes_arr))

        if mean_size < 1:
            return entropy, 0.0

        cv = std_size / mean_size

        consistency = 1.0 / (1.0 + cv)

        return entropy, consistency

    def _analyze_timing_regularity(self, frame_times: List[float]) -> float:
        """Analyze inter-frame timing regularity.

        Returns regularity score (0-1) based on coefficient of variation.
        """
        if len(frame_times) < 3:
            return 0.0

        frame_times = sorted(frame_times)
        intervals = np.diff(frame_times)

        if len(intervals) < 2:
            return 0.0

        mean_interval = float(np.mean(intervals))
        std_interval = float(np.std(intervals))

        if mean_interval < 0.01:
            return 0.0

        cv = std_interval / mean_interval

        regularity = max(0.0, 1.0 - cv)

        return regularity

    def get_detections(self) -> List[Dict[str, Any]]:
        """Return recent C2 detections."""
        with self._lock:
            return list(self._detections)

    def get_statistics(self) -> Dict[str, Any]:
        """Return detector statistics."""
        with self._lock:
            stats = {
                "tracked_devices": len(self._device_frames),
                "total_frames": sum(len(f) for f in self._device_frames.values()),
                "total_beacons": sum(len(b) for b in self._device_beacons.values()),
                "detections": len(self._detections),
                "last_analysis": self._last_analysis,
            }

        return stats
