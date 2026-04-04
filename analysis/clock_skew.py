"""Clock skew (TSF-based fingerprinting) — record, compute, compare."""
from __future__ import annotations
import time
import logging

import numpy as np

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


def record_tsf(bssid: str, recv_time: float, tsf_value: int):
    """Append a TSF measurement for clock skew computation."""
    with state.lock:
        state.tsf_tracker[bssid].append((recv_time, tsf_value))


def compute_clock_skew(bssid: str) -> dict:
    """
    Compute clock drift in PPM via linear regression on TSF timestamps.
    Needs ~50-100 beacons (~10s of observation at 10 beacons/s).

    Returns dict with:
      skew_ppm      — clock drift in parts per million
      r_squared     — goodness of linear fit (>0.95 = confident)
      intercept     — x-intercept of fitted line (µs). Real APs have small
                       intercepts; spoofed APs show large absolute values due
                       to TSF sync artifacts (Arackaparambil et al., WiSec 2010)
      jitter        — mean absolute successive difference of clock offsets (µs).
                       Real APs have smooth offsets; spoofers show periodic dips
                       from the sync process, producing elevated jitter.
      sample_count  — number of beacon samples used

    The intercept and jitter parameters are critical for detecting clock skew
    spoofing attacks where a fake AP continuously syncs its TSF from the real
    AP's beacons, making skew_ppm nearly identical but leaving telltale
    artifacts in the offset trace.
    """
    min_samples = CONFIG.get("clock_skew_min_samples", 50)

    with state.lock:
        # Check cache freshness
        cached = state.clock_skew_cache.get(bssid)
        if cached and time.time() - cached.get("computed_at", 0) < 10:
            return cached

        samples = list(state.tsf_tracker.get(bssid, []))

    if len(samples) < min_samples:
        return {}

    recv_times = np.array([s[0] for s in samples])
    tsf_values = np.array([s[1] for s in samples], dtype=np.float64)

    # TSF is in microseconds; convert to seconds for regression
    tsf_sec = tsf_values / 1e6

    # Handle TSF wraparound (64-bit counter wraps at ~584,942 years, unlikely
    # but handle discontinuities from AP restarts)
    diffs = np.diff(tsf_sec)
    if np.any(diffs < -1e6):  # large backward jump = restart
        # Use only data after last restart
        restart_idx = np.where(diffs < -1e6)[0][-1] + 1
        recv_times = recv_times[restart_idx:]
        tsf_sec = tsf_sec[restart_idx:]
        if len(recv_times) < min_samples:
            return {}

    # Normalize to avoid numerical issues
    t0 = recv_times[0]
    tsf0 = tsf_sec[0]
    dt = recv_times - t0
    dtsf = tsf_sec - tsf0

    # Linear regression: dtsf = slope * dt + intercept
    # slope should be ~1.0 for a perfect clock; deviation = skew
    if len(dt) < 2 or np.ptp(dt) < 1.0:
        return {}

    try:
        coeffs = np.polyfit(dt, dtsf, 1)
        slope = coeffs[0]
        intercept_sec = coeffs[1]
    except (np.linalg.LinAlgError, ValueError):
        return {}

    # R² (goodness of fit)
    predicted = np.polyval(coeffs, dt)
    residuals = dtsf - predicted
    ss_res = np.sum(residuals ** 2)
    ss_tot = np.sum((dtsf - np.mean(dtsf)) ** 2)
    if ss_tot <= 0:
        return {}
    r_squared = 1 - (ss_res / ss_tot)

    # Clock skew in PPM: (slope - 1.0) * 1e6
    skew_ppm = (slope - 1.0) * 1e6

    # ── Anti-spoof parameters (Arackaparambil et al., WiSec 2010) ──
    #
    # Line intercept c: In an ideal measurement the fitted line passes
    # through the origin, so |c| ≈ 0. A spoofed AP that syncs its TSF
    # from the real AP introduces offset artifacts, inflating |c|.
    # We report in microseconds for interpretability.
    intercept_us = intercept_sec * 1e6

    # Jitter γ: mean absolute successive difference of clock offsets.
    #   γ = (1/(n-1)) * Σ|y_{i+1} - y_i|
    # where y_i are the clock offset points (in µs).
    # Real APs produce smooth linear offsets (low γ). Spoofed APs show
    # periodic dips from the TSF sync process, producing elevated γ.
    # Convert offsets to microseconds for the jitter calculation.
    offsets_us = (dtsf - dt) * 1e6  # clock offset = TSF drift - real time
    jitter = 0.0
    if len(offsets_us) >= 2:
        diffs = np.diff(offsets_us)
        if len(diffs) > 0:
            jitter = float(np.mean(np.abs(diffs)))

    result = {
        "skew_ppm": round(skew_ppm, 3),
        "r_squared": round(r_squared, 6),
        "intercept_us": round(intercept_us, 3),
        "jitter_us": round(jitter, 3),
        "sample_count": len(recv_times),
        "computed_at": time.time(),
    }

    with state.lock:
        state.clock_skew_cache[bssid] = result

    return result


def compare_clock_skew(bssid_a: str, bssid_b: str) -> float:
    """
    Compare clock skew of two BSSIDs. Returns similarity 0-1.

    Uses three parameters per Arackaparambil et al. (WiSec 2010):
      1. skew_ppm delta  — different crystals = different drift
      2. intercept_us    — spoofed APs show inflated line intercept
      3. jitter_us ratio — spoofed APs show elevated jitter from sync dips

    A sophisticated attacker can match skew_ppm by continuously syncing
    their TSF timer from the real AP's beacons, but the sync process
    leaves artifacts detectable via intercept and jitter.

    Two radios on the same physical AP share one oscillator AND one
    timer source, so all three parameters will be very similar.
    """
    skew_a = compute_clock_skew(bssid_a)
    skew_b = compute_clock_skew(bssid_b)

    if not skew_a or not skew_b:
        return 0.0

    confidence = CONFIG.get("clock_skew_confidence_threshold", 0.95)
    if skew_a["r_squared"] < confidence or skew_b["r_squared"] < confidence:
        return 0.0  # Not enough confidence

    # ── Check 1: PPM delta (primary) ──────────────────────────────
    threshold_ppm = CONFIG.get("clock_skew_similarity_ppm", 0.5)
    delta_ppm = abs(skew_a["skew_ppm"] - skew_b["skew_ppm"])

    if delta_ppm > threshold_ppm * 5:
        return 0.0  # Clearly different hardware

    if delta_ppm <= threshold_ppm:
        ppm_score = 1.0
    else:
        ppm_score = max(0.0, 1.0 - (delta_ppm / (threshold_ppm * 5)))

    # ── Check 2: Intercept comparison (anti-spoof) ────────────────
    # Two BSSIDs on the same radio will have similar intercepts because
    # they share the same timer source. A spoofed AP syncing from beacons
    # shows inflated |intercept| due to the sync offset artifacts.
    # Arackaparambil Table 4: real intercept ~0.5µs, fake ~-1.5µs.
    intercept_a = skew_a.get("intercept_us", 0)
    intercept_b = skew_b.get("intercept_us", 0)
    intercept_delta = abs(intercept_a - intercept_b)
    # Siblings on same hardware: intercept delta should be < 5µs
    # Spoofed: typically 10-70µs delta (Tables 4-5 in the paper)
    intercept_penalty = 0.0
    if intercept_delta > 20:
        intercept_penalty = 0.5  # Strong spoofing indicator
    elif intercept_delta > 5:
        intercept_penalty = 0.2 * (intercept_delta - 5) / 15  # Linear ramp

    # ── Check 3: Jitter comparison (anti-spoof) ───────────────────
    # Real same-hardware siblings will have similar jitter. A spoofed AP
    # shows periodic dips (Figures 3, 5 in paper) producing much higher
    # jitter than the real AP.
    jitter_a = skew_a.get("jitter_us", 0)
    jitter_b = skew_b.get("jitter_us", 0)
    jitter_penalty = 0.0
    if jitter_a > 0 and jitter_b > 0:
        min_jitter = min(jitter_a, jitter_b)
        if min_jitter > 0.001:  # Avoid division by near-zero
            jitter_ratio = max(jitter_a, jitter_b) / min_jitter
            # Same hardware: ratio ~1.0. Spoofed: ratio >> 3 (Table 6 shows
            # γ-Fake/γ-Real ratios of 3-6x depending on beacon interval)
            if jitter_ratio > 5:
                jitter_penalty = 0.4
            elif jitter_ratio > 2:
                jitter_penalty = 0.15 * (jitter_ratio - 2) / 3  # Linear ramp

    # ── Combine ───────────────────────────────────────────────────
    similarity = max(0.0, ppm_score - intercept_penalty - jitter_penalty)
    return round(similarity, 3)
