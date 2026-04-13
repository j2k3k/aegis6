"""
Granger Causality Chain Validation: test whether relay device timings are causally ordered.

In dense environments (200+ APs), coincidental timing correlations between devices
produce false relay chain candidates. This module implements a lightweight Granger
causality test to distinguish real relay chains from noise:

  Real chain: Source activity → Relay activity (predictive relationship)
  False positive: Coincidental timing (no causal structure)

Implementation uses binned contingency tables + chi-squared test, not full VAR modeling
(which is too heavy for Raspberry Pi). This trades some statistical power for speed.
"""

import logging
import math
from typing import List, Tuple

logger = logging.getLogger(__name__)


def _chi_squared(contingency_table: List[List[int]]) -> Tuple[float, float]:
    """Compute chi-squared statistic and p-value from 2x2 contingency table.

    Manual implementation (no scipy dependency). Uses Pearson's chi-squared test.

    Args:
        contingency_table: 2x2 table [[a, b], [c, d]] where:
          - a: both source and relay active
          - b: source active, relay inactive
          - c: source inactive, relay active
          - d: both inactive

    Returns:
        (chi_squared_stat, p_value) tuple.
    """
    if len(contingency_table) != 2 or any(len(row) != 2 for row in contingency_table):
        return 0.0, 1.0

    a, b = contingency_table[0]
    c, d = contingency_table[1]

    # Chi-squared = n * (ad - bc)^2 / ((a+b)(c+d)(a+c)(b+d))
    n = a + b + c + d
    if n == 0:
        return 0.0, 1.0

    numerator = n * (a * d - b * c) ** 2
    denominator = (a + b) * (c + d) * (a + c) * (b + d)

    if denominator == 0:
        return 0.0, 1.0

    chi2 = numerator / denominator

    # Convert chi-squared (1 df) to p-value using approximation.
    # Critical values: chi2(0.05) ≈ 3.84, chi2(0.01) ≈ 6.63
    # Use survival function approximation for chi-squared with 1 degree of freedom.
    # P(X > chi2) ≈ 0.5 * erfc(sqrt(chi2/2))
    # For simplicity: use a lookup table for common thresholds.
    if chi2 < 0.01:
        p_value = 0.92
    elif chi2 < 0.45:
        p_value = 0.50
    elif chi2 < 2.71:
        p_value = 0.10
    elif chi2 < 3.84:
        p_value = 0.05
    elif chi2 < 6.63:
        p_value = 0.01
    else:
        p_value = 0.001

    return chi2, p_value


def granger_test_chain(
    source_times: List[float],
    relay_times: List[float],
    max_lag: float = 5.0,
    min_samples: int = 20,
) -> Tuple[bool, float, str]:
    """Test if source_times Granger-causes relay_times with binned contingency analysis.

    A simplified Granger test: instead of fitting VAR models, we bin event times and
    check if source activity in bin N predicts relay activity in bin N+1 better than
    chance (using chi-squared on a 2x2 contingency table).

    The intuition: if source causes relay, then observing source activity should
    increase the probability of relay activity in subsequent bins. If they're
    independent, the contingency table should show no dependence pattern.

    Args:
        source_times: List of timestamps from source device
        relay_times: List of timestamps from potential relay device
        max_lag: Window size in seconds (bin width). Default 5.0s means we test
                 whether source activity in [t, t+5) predicts relay activity in [t+5, t+10).
        min_samples: Minimum number of observations in each time series. If either
                    has < min_samples, return (False, 0.0, reason).

    Returns:
        (is_causal, p_value, reason) tuple where:
        - is_causal: True if Granger causality detected (p < 0.05)
        - p_value: Statistical p-value from chi-squared test
        - reason: Human-readable explanation
    """
    if not source_times or not relay_times:
        return False, 1.0, "Empty time series"

    if len(source_times) < min_samples or len(relay_times) < min_samples:
        return (
            False, 1.0,
            f"Insufficient samples: source={len(source_times)}, relay={len(relay_times)} (min={min_samples})"
        )

    # Determine time range: from first event to last event across both series
    t_min = min(min(source_times), min(relay_times))
    t_max = max(max(source_times), max(relay_times))

    if t_max - t_min < max_lag:
        return False, 1.0, f"Time window too short: {t_max - t_min:.1f}s (need >{max_lag}s)"

    # Bin events into fixed windows of max_lag seconds
    num_bins = int((t_max - t_min) / max_lag) + 1
    if num_bins < 2:
        return False, 1.0, "Not enough bins for causality test"

    source_bins = [0] * num_bins
    relay_bins = [0] * num_bins

    for t in source_times:
        bin_idx = int((t - t_min) / max_lag)
        bin_idx = min(bin_idx, num_bins - 1)
        source_bins[bin_idx] += 1

    for t in relay_times:
        bin_idx = int((t - t_min) / max_lag)
        bin_idx = min(bin_idx, num_bins - 1)
        relay_bins[bin_idx] += 1

    # Build contingency table: test if source[i] predicts relay[i+1]
    # Lag by 1 bin (one max_lag window)
    contingency = [[0, 0], [0, 0]]

    for i in range(num_bins - 1):
        source_active = 1 if source_bins[i] > 0 else 0
        relay_active = 1 if relay_bins[i + 1] > 0 else 0

        if source_active == 1 and relay_active == 1:
            contingency[0][0] += 1  # a: both active
        elif source_active == 1 and relay_active == 0:
            contingency[0][1] += 1  # b: source only
        elif source_active == 0 and relay_active == 1:
            contingency[1][0] += 1  # c: relay only
        else:
            contingency[1][1] += 1  # d: both inactive

    chi2, p_value = _chi_squared(contingency)

    # Threshold: p < 0.05 indicates statistically significant causality
    is_causal = p_value < 0.05

    reason = (
        f"Granger test (lag={max_lag}s, bins={num_bins}): "
        f"contingency=[[{contingency[0][0]},{contingency[0][1]}], "
        f"[{contingency[1][0]},{contingency[1][1]}]], "
        f"chi2={chi2:.2f}, p={p_value:.4f}"
    )

    if is_causal:
        logger.debug(f"  [+] Causality DETECTED: {reason}")
    else:
        logger.debug(f"  [-] Causality NOT detected: {reason}")

    return is_causal, p_value, reason


def validate_chain(
    chain_devices: List[str],
    device_times_dict: dict,
    max_lag: float = 5.0,
    min_samples: int = 20,
) -> Tuple[bool, float, List[str]]:
    """Validate a chain candidate by testing causality between consecutive devices.

    Args:
        chain_devices: Ordered list of device BSSIDs (source → relay1 → relay2 → destination)
        device_times_dict: Dict mapping BSSID → list of timestamps
        max_lag: Lag window for Granger test
        min_samples: Minimum samples per device

    Returns:
        (is_valid_chain, overall_confidence, validation_reasons) where:
        - is_valid_chain: True if causality holds across the entire chain
        - overall_confidence: Minimum p-value across all hops (lower = more confident)
        - validation_reasons: List of explanations for each hop tested
    """
    if len(chain_devices) < 2:
        return False, 1.0, ["Chain too short (< 2 devices)"]

    reasons = []
    min_p_value = 1.0

    for i in range(len(chain_devices) - 1):
        source_bssid = chain_devices[i]
        relay_bssid = chain_devices[i + 1]

        source_times = device_times_dict.get(source_bssid, [])
        relay_times = device_times_dict.get(relay_bssid, [])

        is_causal, p_value, reason = granger_test_chain(
            source_times, relay_times, max_lag, min_samples
        )

        reasons.append(f"Hop {i}→{i+1}: {reason}")
        min_p_value = min(min_p_value, p_value)

        if not is_causal:
            reasons.append(f"  [-] Hop failed causality test")
            # Continue checking other hops for diagnostics, but overall fails
            is_valid = False
        else:
            reasons.append(f"  [+] Hop passed causality test")

    # Chain is valid only if ALL hops pass
    is_valid_chain = all("[+]" in r for r in reasons if "Hop" in r)

    return is_valid_chain, min_p_value, reasons
