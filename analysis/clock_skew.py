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
    """Compute clock drift (PPM) via linear regression on TSF timestamps."""
    min_samples = CONFIG.get("clock_skew_min_samples", 50)

    with state.lock:
        cached = state.clock_skew_cache.get(bssid)
        if cached and time.time() - cached.get("computed_at", 0) < 10:
            return cached
        samples = list(state.tsf_tracker.get(bssid, []))

    if len(samples) < min_samples:
        return {}

    recv_times = np.array([s[0] for s in samples])
    tsf_values = np.array([s[1] for s in samples], dtype=np.float64)
    tsf_sec = tsf_values / 1e6

    diffs = np.diff(tsf_sec)
    if np.any(diffs < -1e6):
        restart_idx = np.where(diffs < -1e6)[0][-1] + 1
        recv_times = recv_times[restart_idx:]
        tsf_sec = tsf_sec[restart_idx:]
        if len(recv_times) < min_samples:
            return {}

    t0 = recv_times[0]
    tsf0 = tsf_sec[0]
    dt = recv_times - t0
    dtsf = tsf_sec - tsf0

    if len(dt) < 2 or np.ptp(dt) < 1.0:
        return {}

    try:
        coeffs = np.polyfit(dt, dtsf, 1)
        slope = coeffs[0]
        intercept_sec = coeffs[1]
    except (np.linalg.LinAlgError, ValueError):
        return {}

    predicted = np.polyval(coeffs, dt)
    residuals = dtsf - predicted
    ss_res = np.sum(residuals ** 2)
    ss_tot = np.sum((dtsf - np.mean(dtsf)) ** 2)
    if ss_tot <= 0:
        return {}
    r_squared = 1 - (ss_res / ss_tot)
    skew_ppm = (slope - 1.0) * 1e6
    intercept_us = intercept_sec * 1e6

    offsets_us = (dtsf - dt) * 1e6
    jitter = 0.0
    if len(offsets_us) >= 2:
        diffs = np.diff(offsets_us)
        if len(diffs) > 0:
            jitter = float(np.mean(np.abs(diffs)))

    # --- Spoof-resistance metrics (Technique 4) ---
    # Residual MAD: real oscillators have tight Gaussian residuals.
    # SDR correction creates fat tails / outliers.
    residuals_us = residuals * 1e6
    residual_median = float(np.median(residuals_us))
    residual_mad = float(np.median(np.abs(residuals_us - residual_median)))

    # Intercept drift: split samples into halves, fit each, compare intercepts.
    # Real hardware: stable (temperature-driven, slow).
    # SDR correction: jumps when correction algorithm adjusts.
    intercept_drift = 0.0
    mid = len(dt) // 2
    if mid >= 25:
        try:
            c1 = np.polyfit(dt[:mid], dtsf[:mid], 1)
            c2 = np.polyfit(dt[mid:], dtsf[mid:], 1)
            intercept_drift = abs(c2[1] - c1[1]) * 1e6
        except (np.linalg.LinAlgError, ValueError):
            pass

    # Offset discontinuities: count jumps exceeding a threshold in offset-vs-time.
    # Floor of 10us avoids false counts from normal oscillator jitter.
    # Cap (default 500us) prevents high-noise spoofed data from masking real discontinuities.
    disc_floor = CONFIG.get("clock_skew_disc_threshold_min_us", 10.0)
    disc_cap = CONFIG.get("clock_skew_disc_threshold_max_us", 500.0)
    disc_threshold = min(max(3 * residual_mad, disc_floor), disc_cap) if residual_mad > 0 else disc_floor
    offset_diffs_us = np.abs(np.diff(offsets_us)) if len(offsets_us) >= 2 else np.array([])
    discontinuity_count = int(np.sum(offset_diffs_us > disc_threshold)) if len(offset_diffs_us) > 0 else 0

    result = {
        "skew_ppm": round(skew_ppm, 3),
        "r_squared": round(r_squared, 6),
        "intercept_us": round(intercept_us, 3),
        "jitter_us": round(jitter, 3),
        "sample_count": len(recv_times),
        "computed_at": time.time(),
        # Spoof-resistance metrics
        "residual_mad_us": round(residual_mad, 3),
        "intercept_drift_us": round(intercept_drift, 3),
        "discontinuity_count": discontinuity_count,
    }

    with state.lock:
        state.clock_skew_cache[bssid] = result

    return result


def compare_clock_skew(bssid_a: str, bssid_b: str) -> float:
    """Compare clock skew of two BSSIDs (0-1 similarity)."""
    skew_a = compute_clock_skew(bssid_a)
    skew_b = compute_clock_skew(bssid_b)

    if not skew_a or not skew_b:
        return 0.0

    confidence = CONFIG.get("clock_skew_confidence_threshold", 0.95)
    if skew_a["r_squared"] < confidence or skew_b["r_squared"] < confidence:
        return 0.0

    threshold_ppm = CONFIG.get("clock_skew_similarity_ppm", 0.5)
    delta_ppm = abs(skew_a["skew_ppm"] - skew_b["skew_ppm"])

    if delta_ppm > threshold_ppm * 5:
        return 0.0

    ppm_score = 1.0 if delta_ppm <= threshold_ppm else max(0.0, 1.0 - (delta_ppm / (threshold_ppm * 5)))

    intercept_a = skew_a.get("intercept_us", 0)
    intercept_b = skew_b.get("intercept_us", 0)
    intercept_delta = abs(intercept_a - intercept_b)
    intercept_penalty = 0.5 if intercept_delta > 20 else (0.2 * (intercept_delta - 5) / 15 if intercept_delta > 5 else 0.0)

    jitter_a = skew_a.get("jitter_us", 0)
    jitter_b = skew_b.get("jitter_us", 0)
    jitter_penalty = 0.0
    if jitter_a > 0 and jitter_b > 0:
        min_jitter = min(jitter_a, jitter_b)
        if min_jitter > 0.001:
            jitter_ratio = max(jitter_a, jitter_b) / min_jitter
            jitter_penalty = 0.4 if jitter_ratio > 5 else (0.15 * (jitter_ratio - 2) / 3 if jitter_ratio > 2 else 0.0)

    similarity = max(0.0, ppm_score - intercept_penalty - jitter_penalty)
    return round(similarity, 3)
