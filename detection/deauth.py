from __future__ import annotations

import time
import logging
from typing import Any, Dict
from state import state
from config import CONFIG, typed_config
from utils.validation import validate_mac, validate_timestamp

logger = logging.getLogger(__name__)


def check_deauth_flood(bssid: str, timestamp: float) -> bool:
    """
    Detect deauth frame floods (too many deauth frames from one source).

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
    with state.lock:
        if key not in state.device_history:
            from models import DeviceState
            state.device_history[key] = DeviceState(
                first_seen=timestamp, last_seen=timestamp
            )
        dev = state.device_history[key]
        dev.times.append(timestamp)
        dev.last_seen = timestamp

        window = tc.detection.deauth_window
        threshold = tc.detection.deauth_threshold
        recent = [t for t in dev.times if timestamp - t < window]
        return len(recent) >= threshold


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
