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

from __future__ import annotations

import logging
from typing import Dict

from state import state
from config import CONFIG
from analysis import compute_clock_skew

logger = logging.getLogger(__name__)

# bssid → last known skew_ppm for device-swap detection
_previous_skew: Dict[str, float] = {}


def _get_bssid_channel(bssid: str) -> int:
    """Get the primary channel for a BSSID from device state."""
    with state.lock.read():
        dev = state.device_history.get(bssid)
        if dev:
            channels = getattr(dev, 'channels_seen', None)
            if channels:
                ch_list = list(channels)
                if ch_list:
                    return ch_list[-1]
    return 0


def _analyze_all() -> None:
    """Single pass: warm skew cache + detect device swaps + spoof detection."""
    from engines.coverage_analysis import coverage_analyzer
    from analysis import is_authorized_or_mesh_sibling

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

        # Coverage gate: skip alerts on poorly-covered channels
        channel = _get_bssid_channel(bssid)
        ch_confidence = coverage_analyzer.get_channel_confidence(channel) if channel else 0.5
        if ch_confidence < 0.4:
            logger.debug(f"Skipping clock-skew alerts for {bssid}: low coverage ({ch_confidence:.2f})")
            _previous_skew[bssid] = skew["skew_ppm"]
            continue

        current_ppm = skew["skew_ppm"]
        prev_ppm = _previous_skew.get(bssid)
        _previous_skew[bssid] = current_ppm

        if prev_ppm is None:
            continue

        delta = abs(current_ppm - prev_ppm)
        if delta > swap_threshold:
            if is_authorized_or_mesh_sibling(bssid):
                continue
            state.emit_alert(
                "DEVICE_SWAP", bssid, "HIGH",
                f"Clock skew shifted {prev_ppm:.1f} -> {current_ppm:.1f}ppm "
                f"(delta={delta:.1f}ppm) — possible hardware swap",
                cooldown=300,
            )
        elif skew.get("residual_mad_us", 0) > 200 and skew.get("discontinuity_count", 0) > 10:
            # Skew matches but timing artifacts suggest SDR manipulation
            if not is_authorized_or_mesh_sibling(bssid):
                state.emit_alert(
                    "TSF_MANIPULATION", bssid, "HIGH",
                    f"Clock skew matches but timing artifacts detected: "
                    f"MAD={skew['residual_mad_us']:.0f}us, "
                    f"{skew['discontinuity_count']} discontinuities",
                    cooldown=600,
                )


def clock_skew_loop() -> None:
    """Background thread entry point."""
    logger.debug("[ClockSkew] Engine started")
    interval = CONFIG.get("clock_skew_interval", 15)

    while not state.shutdown.is_set():
        state.shutdown.wait(interval)
        if state.shutdown.is_set():
            break
        try:
            from engines.pcap_replay import should_engines_run
            if should_engines_run():
                _analyze_all()
        except Exception as e:
            logger.error(f"[ClockSkew] Analysis error: {e}")


def prune() -> None:
    """Remove tracking for BSSIDs no longer in tsf_tracker."""
    with state.lock:
        active = set(state.tsf_tracker.keys())
    stale = [b for b in _previous_skew if b not in active]
    for b in stale:
        del _previous_skew[b]
