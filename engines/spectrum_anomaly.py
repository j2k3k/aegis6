"""
Software-based spectrum anomaly detection.

Without dedicated SDR hardware, detects RF-level anomalies by analyzing:
  - Noise floor: sudden increases indicate jamming or interference
  - Channel utilization: packet rate drops suggest channel congestion
  - Cross-device signal degradation: all devices on a channel drop simultaneously
  - Beacon loss ratio: high loss suggests intentional interference

This is not a replacement for SDR spectrum analysis but provides useful
RF awareness from standard WiFi adapter data.
"""

from __future__ import annotations

import time
import logging
import threading
import numpy as np
from collections import defaultdict, deque
from typing import Any
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


class SpectrumAnalyzer:
    """Analyze RF spectrum health from WiFi frame metadata."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

        # Per-channel noise floor tracking: channel -> deque of (timestamp, noise_dbm)
        self._noise_floor: dict[int, deque[tuple[float, int]]] = defaultdict(lambda: deque(maxlen=500))

        # Per-channel packet rates: channel -> deque of (timestamp,) single-element tuples
        self._channel_rates: dict[int, deque[tuple[float, ...]]] = defaultdict(lambda: deque(maxlen=2000))

        # Per-channel beacon tracking: channel -> {bssid: deque of timestamps}
        self._beacon_times: dict[int, dict[str, deque[float]]] = defaultdict(lambda: defaultdict(lambda: deque(maxlen=100)))

        # Per-channel RSSI tracking (all devices): channel -> deque of (timestamp, rssi)
        self._channel_rssi: dict[int, deque[tuple[float, int]]] = defaultdict(lambda: deque(maxlen=1000))

        # Baseline noise floor per channel
        self._noise_baseline: dict[int, tuple[float, float]] = {}  # channel -> (mean, std)

        # Alert state
        self._last_alert: dict[int, float] = {}  # channel -> timestamp

        # Cached anomaly results (avoids redundant per-device scans)
        self._anomaly_cache: list[dict[str, Any]] = []   # list of anomaly dicts
        self._anomaly_cache_time = 0.0  # timestamp of last scan
        self._anomaly_cache_ttl = 5.0   # seconds

    def feed_packet(self, channel: int, rssi: int, noise: int = 0) -> None:
        """Feed packet metadata for spectrum analysis."""
        now = time.time()
        with self._lock:
            if noise and noise < 0:  # Valid noise floor reading
                self._noise_floor[channel].append((now, noise))
            if rssi and rssi < 0:  # Valid RSSI
                self._channel_rssi[channel].append((now, rssi))
            self._channel_rates[channel].append((now,))

    def feed_beacon(self, channel: int, bssid: str) -> None:
        """Track beacon reception for loss detection."""
        now = time.time()
        with self._lock:
            self._beacon_times[channel][bssid].append(now)

    def _update_noise_baseline(self, channel: int) -> None:
        """Update baseline noise floor statistics."""
        with self._lock:
            readings = list(self._noise_floor[channel])

        if len(readings) < 30:
            return

        # Use the middle 80% (exclude extremes)
        values = sorted([n for _, n in readings])
        trim = len(values) // 10
        if trim > 0:
            values = values[trim:-trim]

        mean = float(np.mean(values))
        std = float(np.std(values))
        self._noise_baseline[channel] = (mean, std)

    def check_anomalies(self, use_cache: bool = True) -> list[dict[str, int | str | float]]:
        """Check for spectrum anomalies across all channels.

        Args:
            use_cache: If True, return cached results when TTL hasn't expired.
                       Set False to force a fresh scan.

        Returns list of anomaly dicts.
        """
        now = time.time()

        # Return cached results if still fresh
        if use_cache and (now - self._anomaly_cache_time) < self._anomaly_cache_ttl:
            return self._anomaly_cache

        anomalies = []

        with self._lock:
            channels = list(self._noise_floor.keys()) + list(self._channel_rates.keys())
            channels = list(set(channels))

        for ch in channels:
            # Check noise floor spike
            noise_anomaly = self._check_noise_spike(ch, now)
            if noise_anomaly:
                anomalies.append(noise_anomaly)

            # Check cross-device signal degradation
            rssi_anomaly = self._check_rssi_degradation(ch, now)
            if rssi_anomaly:
                anomalies.append(rssi_anomaly)

            # Check packet rate collapse
            rate_anomaly = self._check_rate_collapse(ch, now)
            if rate_anomaly:
                anomalies.append(rate_anomaly)

            # Check beacon loss
            beacon_anomaly = self._check_beacon_loss(ch, now)
            if beacon_anomaly:
                anomalies.append(beacon_anomaly)

        # Update cache
        self._anomaly_cache = anomalies
        self._anomaly_cache_time = now

        return anomalies

    def _check_noise_spike(self, channel: int, now: float) -> dict[str, int | str | float] | None:
        """Detect sudden noise floor increase (possible jamming)."""
        baseline = self._noise_baseline.get(channel)
        if not baseline:
            self._update_noise_baseline(channel)
            return None

        mean, std = baseline
        if std < 0.5:
            std = 0.5  # Minimum std to avoid false positives on stable channels

        with self._lock:
            recent = [n for t, n in self._noise_floor[channel] if now - t < 10]

        if len(recent) < 5:
            return None

        current_mean = float(np.mean(recent))
        sigma = CONFIG.get("spectrum_noise_sigma", 3.0)

        if current_mean > mean + sigma * std:
            delta = current_mean - mean
            return {
                "type": "NOISE_SPIKE",
                "channel": channel,
                "severity": "HIGH" if delta > 10 else "MEDIUM",
                "details": f"Noise floor +{delta:.1f}dBm on ch{channel} "
                          f"(current {current_mean:.1f} vs baseline {mean:.1f}±{std:.1f})",
                "delta_db": round(delta, 1),
            }

        # Update baseline periodically
        if len(recent) >= 20:
            self._update_noise_baseline(channel)

        return None

    def _check_rssi_degradation(self, channel: int, now: float) -> dict[str, int | str | float] | None:
        """Detect simultaneous RSSI drop across all devices on a channel."""
        with self._lock:
            # Compare last 10s vs previous 60s
            recent = [r for t, r in self._channel_rssi[channel] if now - t < 10]
            baseline = [r for t, r in self._channel_rssi[channel] if 10 <= now - t < 60]

        if len(recent) < 10 or len(baseline) < 20:
            return None

        recent_mean = float(np.mean(recent))
        baseline_mean = float(np.mean(baseline))
        drop = baseline_mean - recent_mean  # Positive = signal got worse

        threshold = CONFIG.get("spectrum_rssi_drop_threshold", 15)  # dBm
        if drop > threshold:
            return {
                "type": "SIGNAL_DEGRADATION",
                "channel": channel,
                "severity": "HIGH" if drop > 25 else "MEDIUM",
                "details": f"Cross-device RSSI drop {drop:.1f}dBm on ch{channel} "
                          f"({len(recent)} pkts, baseline {baseline_mean:.0f} → {recent_mean:.0f})",
                "delta_db": round(drop, 1),
            }
        return None

    def _check_rate_collapse(self, channel: int, now: float) -> dict[str, int | str | float] | None:
        """Detect sudden packet rate collapse (possible interference)."""
        with self._lock:
            recent = sum(1 for (t,) in self._channel_rates[channel] if now - t < 5)
            baseline = sum(1 for (t,) in self._channel_rates[channel] if 10 <= now - t < 30)

        baseline_rate = baseline / 20.0  # per second
        recent_rate = recent / 5.0

        if baseline_rate < 5:  # Too little traffic to measure
            return None

        drop_ratio = 1 - (recent_rate / baseline_rate)
        threshold = CONFIG.get("spectrum_rate_drop_threshold", 0.8)  # 80% drop

        if drop_ratio > threshold:
            return {
                "type": "RATE_COLLAPSE",
                "channel": channel,
                "severity": "MEDIUM",
                "details": f"Packet rate collapsed {drop_ratio:.0%} on ch{channel} "
                          f"({recent_rate:.1f}/s vs baseline {baseline_rate:.1f}/s)",
                "drop_pct": round(drop_ratio * 100, 1),
            }
        return None

    def _check_beacon_loss(self, channel: int, now: float) -> dict[str, int | str | float] | None:
        """Detect high beacon loss ratio (expected beacons not received)."""
        with self._lock:
            bssids = dict(self._beacon_times[channel])

        missing_count = 0
        total_tracked = 0

        for bssid, times in bssids.items():
            times_list = list(times)
            if len(times_list) < 5:
                continue

            total_tracked += 1
            # Expected ~10 beacons per second (100ms interval)
            # Check if we've received any in last 3 seconds
            recent = sum(1 for t in times_list if now - t < 3)
            if recent == 0 and (now - times_list[-1]) < 10:
                missing_count += 1

        if total_tracked < 3:
            return None

        loss_ratio = missing_count / total_tracked
        threshold = CONFIG.get("spectrum_beacon_loss_threshold", 0.5)  # 50% of APs lost

        if loss_ratio > threshold:
            return {
                "type": "BEACON_LOSS",
                "channel": channel,
                "severity": "HIGH" if loss_ratio > 0.8 else "MEDIUM",
                "details": f"Beacon loss: {missing_count}/{total_tracked} APs silent on ch{channel} "
                          f"({loss_ratio:.0%} loss)",
                "loss_ratio": round(loss_ratio, 2),
            }
        return None

    def get_spectrum_report(self) -> dict[str, Any]:
        """Get current spectrum health report."""
        now = time.time()
        channels = {}

        with self._lock:
            all_channels = set(self._noise_floor.keys()) | set(self._channel_rates.keys())

            for ch in sorted(all_channels):
                noise_readings = [n for t, n in self._noise_floor[ch] if now - t < 60]
                rssi_readings = [r for t, r in self._channel_rssi[ch] if now - t < 60]
                rate_60s = sum(1 for (t,) in self._channel_rates[ch] if now - t < 60)

                channels[ch] = {
                    "noise_floor_avg": round(float(np.mean(noise_readings)), 1) if noise_readings else None,
                    "noise_floor_current": noise_readings[-1] if noise_readings else None,
                    "rssi_avg": round(float(np.mean(rssi_readings)), 1) if rssi_readings else None,
                    "packet_rate": round(rate_60s / 60.0, 1),
                    "beacon_aps": len(self._beacon_times.get(ch, {})),
                    "baseline_noise": self._noise_baseline.get(ch),
                }

        anomalies = self.check_anomalies()

        return {
            "channels": channels,
            "anomalies": anomalies,
            "anomaly_count": len(anomalies),
        }


# Module-level singleton
spectrum_analyzer = SpectrumAnalyzer()


# ── Rules engine integration ────────────────────────────────────────

def _eval_spectrum_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check for spectrum anomalies (noise spikes, signal degradation, jamming).

    This rule doesn't operate on a per-device basis but on per-channel.
    Uses bssid as a channel proxy — fires once per anomaly detection cycle.

    Note: This evaluator has automatic error handling via @rule_evaluator decorator
    applied in rules_engine.py to catch KeyError/AttributeError gracefully.
    """
    anomalies = spectrum_analyzer.check_anomalies()
    if not anomalies:
        return False, ""

    # Report the most severe anomaly
    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    worst = max(anomalies, key=lambda a: severity_rank.get(str(a.get("severity", "LOW")), 0))

    return True, str(worst["details"])
