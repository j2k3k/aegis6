"""
Aegis-6 Clock Skew Fingerprinting Engine

Background thread that:
1. Precomputes clock skew for all tracked BSSIDs (warms state.clock_skew_cache)
2. Detects device swaps: BSSID whose skew suddenly shifts (hardware replaced)

Evil twin detection (same SSID, different skew) is handled by
rules/eval_rogue.py:_eval_clock_skew_mismatch — no duplication here.

Software AP detection via beacon jitter is handled by
risk_scoring.py:_score_beacon_jitter — no duplication here.

Reference: Jana & Kasera, MobiCom 2008
"""

import logging
from typing import Dict

from state import state
from config import CONFIG
from analysis import compute_clock_skew

logger = logging.getLogger(__name__)

# bssid → last known skew_ppm for device-swap detection
_previous_skew: Dict[str, float] = {}


def _analyze_all():
    """Single pass: warm skew cache + detect device swaps."""
    confidence = CONFIG.get("clock_skew_confidence_threshold", 0.95)
    swap_threshold = CONFIG.get("clock_skew_swap_threshold_ppm", 2.0)

    with state.lock:
        bssids = list(state.tsf_tracker.keys())

    for bssid in bssids:
        try:
            skew = compute_clock_skew(bssid)
        except Exception as e:
            logger.debug(f"Skew compute failed for {bssid}: {e}")
            continue

        if not skew or skew.get("r_squared", 0) < confidence:
            continue

        current_ppm = skew["skew_ppm"]
        prev_ppm = _previous_skew.get(bssid)
        _previous_skew[bssid] = current_ppm

        if prev_ppm is None:
            continue

        delta = abs(current_ppm - prev_ppm)
        if delta > swap_threshold:
            from analysis import is_authorized_or_mesh_sibling
            if is_authorized_or_mesh_sibling(bssid):
                continue
            state.emit_alert(
                "DEVICE_SWAP", bssid, "HIGH",
                f"Clock skew shifted {prev_ppm:.1f} -> {current_ppm:.1f}ppm "
                f"(delta={delta:.1f}ppm) — possible hardware swap",
                cooldown=300,
            )


def clock_skew_loop():
    """Background thread entry point."""
    logger.info("[ClockSkew] Engine started")
    interval = CONFIG.get("clock_skew_interval", 15)

    while not state.shutdown.is_set():
        state.shutdown.wait(interval)
        if state.shutdown.is_set():
            break
        try:
            from pcap_replay import should_engines_run
            if should_engines_run():
                _analyze_all()
        except Exception as e:
            logger.error(f"[ClockSkew] Analysis error: {e}")


def prune():
    """Remove tracking for BSSIDs no longer in tsf_tracker."""
    with state.lock:
        active = set(state.tsf_tracker.keys())
    stale = [b for b in _previous_skew if b not in active]
    for b in stale:
        del _previous_skew[b]
