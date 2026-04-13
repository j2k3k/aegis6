from __future__ import annotations

import time
import logging
from typing import Any, Dict, Optional, Tuple
from state import state
from config import CONFIG, typed_config
from utils.validation import validate_mac, validate_timestamp

logger = logging.getLogger(__name__)


class DeauthEWMA:
    """EWMA-based slow deauth detection.

    Catches persistent low-rate deauth attacks that stay below the burst
    threshold but cause sustained service disruption over hours.

    Uses exponential weighted moving average to smoothly track deauth rate
    with memory of recent history, enabling detection of "low-and-slow" DoS.
    """

    def __init__(self):
        self._ewma_rates: Dict[str, float] = {}          # per-BSSID EWMA deauth rate (deauths/sec)
        self._baselines: Dict[str, float] = {}           # per-BSSID learned baseline rate
        self._learning_start: Dict[str, float] = {}      # when learning began (epoch sec)
        self._last_update: Dict[str, float] = {}         # last timestamp we saw a deauth

    def update(self, bssid: str, timestamp: float) -> Optional[Tuple[bool, str]]:
        """Called on each deauth frame. Returns (fired, details) if slow attack detected.

        Args:
            bssid: BSSID (deauth source)
            timestamp: Current timestamp (epoch seconds)

        Returns:
            (True, details_str) if slow attack detected, (False, "") otherwise
        """
        alpha = CONFIG.get("deauth_ewma_alpha", 0.1)
        baseline_duration = CONFIG.get("deauth_ewma_baseline_min", 600)  # 10 min default
        threshold_multiplier = CONFIG.get("deauth_ewma_threshold_mult", 3.0)
        min_baseline_rate = CONFIG.get("deauth_ewma_min_baseline", 0.01)  # 0.01 deauth/sec = 1 per 100s

        now = timestamp

        # Initialize tracking for this BSSID if first seen
        if bssid not in self._ewma_rates:
            self._ewma_rates[bssid] = 0.0
            self._baselines[bssid] = min_baseline_rate
            self._learning_start[bssid] = now
            self._last_update[bssid] = now
            return False, ""

        # Calculate instantaneous rate (deauths/sec) since last update
        # Clamp to 0.1s minimum to avoid inflated rates from rapid-fire frames
        time_delta = max(now - self._last_update[bssid], 0.1)
        instant_rate = 1.0 / time_delta  # 1 deauth in time_delta seconds

        # Update EWMA: new_ewma = alpha * instant + (1 - alpha) * old_ewma
        self._ewma_rates[bssid] = (alpha * instant_rate +
                                    (1.0 - alpha) * self._ewma_rates[bssid])
        self._last_update[bssid] = now

        # Baseline learning phase
        learning_elapsed = now - self._learning_start[bssid]
        in_learning = learning_elapsed < baseline_duration

        if in_learning:
            # During learning: adaptively adjust baseline to track normal rate
            # Baseline = max(observed EWMA, minimum rate)
            self._baselines[bssid] = max(self._ewma_rates[bssid], min_baseline_rate)
            return False, ""

        # After learning: check if EWMA exceeds threshold
        ewma_rate = self._ewma_rates[bssid]
        baseline = self._baselines[bssid]
        threshold = baseline * threshold_multiplier

        if ewma_rate > threshold:
            deauths_per_min = ewma_rate * 60.0
            details = (f"EWMA rate {ewma_rate:.4f}/s ({deauths_per_min:.1f}/min) "
                      f"exceeds baseline {baseline:.4f}/s * {threshold_multiplier}x")
            return True, details

        return False, ""

    def get_stats(self, bssid: str) -> Dict[str, Any]:
        """Get EWMA statistics for a BSSID (for diagnostics/API).

        Args:
            bssid: BSSID to query

        Returns:
            Dict with keys: ewma_rate, baseline, threshold, deauths_per_min, learning_phase
        """
        alpha = CONFIG.get("deauth_ewma_alpha", 0.1)
        baseline_duration = CONFIG.get("deauth_ewma_baseline_min", 600)
        threshold_multiplier = CONFIG.get("deauth_ewma_threshold_mult", 3.0)

        if bssid not in self._ewma_rates:
            return {
                "ewma_rate": 0.0,
                "baseline": 0.0,
                "threshold": 0.0,
                "deauths_per_min": 0.0,
                "learning_phase": False,
                "config_alpha": alpha,
                "config_baseline_min": baseline_duration,
            }

        now = time.time()
        learning_elapsed = now - self._learning_start.get(bssid, now)
        in_learning = learning_elapsed < baseline_duration

        ewma_rate = self._ewma_rates[bssid]
        baseline = self._baselines[bssid]
        threshold = baseline * threshold_multiplier
        deauths_per_min = ewma_rate * 60.0

        return {
            "ewma_rate": ewma_rate,
            "baseline": baseline,
            "threshold": threshold,
            "deauths_per_min": deauths_per_min,
            "learning_phase": in_learning,
            "learning_elapsed_sec": learning_elapsed,
            "config_alpha": alpha,
            "config_baseline_min": baseline_duration,
        }


# Global EWMA tracker instance
_deauth_ewma = DeauthEWMA()


def check_deauth_flood(bssid: str, timestamp: float) -> bool:
    """
    Detect deauth frame floods (too many deauth frames from one source).

    Covers two attack types:
    1. DEAUTH_FLOOD: burst attack (>threshold in window, default 20/10s)
    2. DEAUTH_SLOW: persistent low-rate attack (EWMA-based detection)

    Args:
        bssid: BSSID (source MAC address of deauth frames)
        timestamp: Timestamp of deauth frame (epoch seconds)

    Returns:
        True if flood detected, False otherwise
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_deauth_flood: {e}")
        return False

    try:
        timestamp = validate_timestamp(timestamp, caller="check_deauth_flood")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in check_deauth_flood: {e}")
        return False

    key = f"deauth_{bssid}"
    tc = typed_config()
    flood_detected = False

    with state.lock:
        if key not in state.device_history:
            from models import DeviceState
            state.device_history[key] = DeviceState(
                first_seen=timestamp, last_seen=timestamp
            )
        dev = state.device_history[key]
        dev.times.append(timestamp)
        dev.last_seen = timestamp

        window = tc.deauth.window
        threshold = tc.deauth.threshold
        recent = [t for t in dev.times if timestamp - t < window]
        flood_detected = len(recent) >= threshold

    # Update EWMA tracker (rules engine handles DEAUTH_SLOW emission via _eval_deauth_slow)
    _deauth_ewma.update(bssid, timestamp)

    return bool(flood_detected)


def get_deauth_ewma_stats(bssid: str) -> Dict[str, Any]:
    """Get EWMA statistics for a BSSID.

    Args:
        bssid: BSSID to query

    Returns:
        Dict with EWMA rate, baseline, threshold, learning status
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.debug(f"Invalid BSSID in get_deauth_ewma_stats: {e}")
        return {}
    return _deauth_ewma.get_stats(bssid)


def get_deauth_statistics(bssid: str) -> Dict[str, Any]:
    """
    Enhanced deauth statistics with sliding windows and trend analysis.

    Args:
        bssid: BSSID (source MAC address) to analyze

    Returns:
        dict with keys: total, rate_1m, rate_5m, rate_15m, targets,
                        unique_targets, is_targeted, is_broadcast
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in get_deauth_statistics: {e}")
        return {
            "total": 0, "rate_1m": 0.0, "rate_5m": 0.0, "rate_15m": 0.0,
            "targets": [], "unique_targets": 0,
            "is_targeted": False, "is_broadcast": False,
        }

    src_key = bssid.lower()
    now = time.time()
    result = {
        "total": 0, "rate_1m": 0.0, "rate_5m": 0.0, "rate_15m": 0.0,
        "targets": [], "unique_targets": 0,
        "is_targeted": False, "is_broadcast": False,
    }

    with state.lock:
        tracker = state.deauth_source_tracker.get(src_key, None)
        if not tracker or len(tracker) == 0:
            return result

        events = list(tracker)  # list of (timestamp, target_mac)
        result["total"] = len(events)

        # Sliding window rates
        count_1m = sum(1 for ts, _ in events if now - ts < 60)
        count_5m = sum(1 for ts, _ in events if now - ts < 300)
        count_15m = sum(1 for ts, _ in events if now - ts < 900)
        result["rate_1m"] = count_1m / 1.0   # per minute
        result["rate_5m"] = count_5m / 5.0
        result["rate_15m"] = count_15m / 15.0

        # Target analysis
        targets = set()
        broadcast_count = 0
        for _, tgt in events:
            if tgt:
                try:
                    # Validate target MAC if present
                    tgt = validate_mac(tgt)
                    if tgt.lower() != "ff:ff:ff:ff:ff:ff":
                        targets.add(tgt)
                    else:
                        broadcast_count += 1
                except ValueError:
                    # Invalid target MAC, skip it
                    logger.debug(f"Skipping invalid target MAC in deauth stats: {tgt}")
                    continue
            else:
                broadcast_count += 1

        result["unique_targets"] = len(targets)
        result["targets"] = list(targets)[:20]  # cap for API response
        result["is_broadcast"] = broadcast_count > len(events) * 0.5
        result["is_targeted"] = len(targets) == 1 and len(events) > 3

    return result
