"""Tests for clock-skew spoof resistance metrics (Technique 4)."""

import time
import numpy as np
import pytest
from unittest.mock import patch, MagicMock

from analysis.clock_skew import compute_clock_skew


def _make_tsf_samples(n=100, skew_ppm=5.0, noise_std_us=1.0, seed=42):
    """Generate synthetic TSF samples with known skew and noise."""
    rng = np.random.RandomState(seed)
    t0 = time.time() - n
    recv_times = [t0 + i for i in range(n)]
    tsf_values = []
    for i, rt in enumerate(recv_times):
        dt = rt - t0
        # Ideal TSF = dt * (1 + skew_ppm/1e6) in seconds, convert to microseconds
        ideal_tsf = dt * (1.0 + skew_ppm / 1e6) * 1e6
        noise = rng.normal(0, noise_std_us)
        tsf_values.append(int(ideal_tsf + noise))
    return list(zip(recv_times, tsf_values))


def _make_spoofed_samples(n=100, skew_ppm=5.0, seed=42):
    """Generate TSF samples mimicking SDR correction artifacts.

    SDR correction introduces: high residual noise, intercept jumps between
    halves (correction recalibrates), and offset discontinuities.
    """
    rng = np.random.RandomState(seed)
    t0 = time.time() - n
    recv_times = [t0 + i for i in range(n)]
    tsf_values = []
    for i, rt in enumerate(recv_times):
        dt = rt - t0
        ideal_tsf = dt * (1.0 + skew_ppm / 1e6) * 1e6
        # High noise (fat-tailed)
        noise = rng.normal(0, 500)  # 500us noise vs 1us normal
        # Inject discontinuities every ~8 samples
        if i > 0 and i % 8 == 0:
            noise += rng.choice([-2000, 2000])
        # Intercept shift at midpoint (correction recalibrates)
        if i >= n // 2:
            noise += 5000  # 5ms shift
        tsf_values.append(int(ideal_tsf + noise))
    return list(zip(recv_times, tsf_values))


class TestSpoofResistanceMetrics:
    @patch("analysis.clock_skew.state")
    def test_clean_ap_has_low_metrics(self, mock_state):
        """Real hardware AP: low MAD, low drift, few discontinuities."""
        samples = _make_tsf_samples(n=100, noise_std_us=1.0)
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {}
        mock_state.tsf_tracker = {"AP1": samples}
        with patch("analysis.clock_skew.CONFIG") as mock_config:
            mock_config.get = lambda k, d: 50 if k == "clock_skew_min_samples" else d
            result = compute_clock_skew("AP1")

        assert result["residual_mad_us"] < 5.0
        assert result["intercept_drift_us"] < 10.0
        assert result["discontinuity_count"] < 5

    @patch("analysis.clock_skew.state")
    def test_spoofed_ap_has_high_metrics(self, mock_state):
        """SDR-spoofed AP: high MAD, high drift, many discontinuities."""
        samples = _make_spoofed_samples(n=100)
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {}
        mock_state.tsf_tracker = {"SPOOF1": samples}
        with patch("analysis.clock_skew.CONFIG") as mock_config:
            mock_config.get = lambda k, d: 50 if k == "clock_skew_min_samples" else d
            result = compute_clock_skew("SPOOF1")

        assert result["residual_mad_us"] > 200  # Above TSF_MANIPULATION threshold
        assert result["discontinuity_count"] > 10  # Above TSF_MANIPULATION threshold

    @patch("analysis.clock_skew.state")
    def test_metrics_present_in_result(self, mock_state):
        """All 3 new metrics are present in the return dict."""
        samples = _make_tsf_samples(n=60)
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {}
        mock_state.tsf_tracker = {"AP2": samples}
        with patch("analysis.clock_skew.CONFIG") as mock_config:
            mock_config.get = lambda k, d: 50 if k == "clock_skew_min_samples" else d
            result = compute_clock_skew("AP2")

        assert "residual_mad_us" in result
        assert "intercept_drift_us" in result
        assert "discontinuity_count" in result

    @patch("analysis.clock_skew.state")
    def test_intercept_drift_needs_enough_samples(self, mock_state):
        """With fewer than 50 samples (25 per half), intercept_drift defaults to 0."""
        samples = _make_tsf_samples(n=52)  # 26 per half — just above threshold
        mock_state.lock = MagicMock()
        mock_state.clock_skew_cache = {}
        mock_state.tsf_tracker = {"AP3": samples}
        with patch("analysis.clock_skew.CONFIG") as mock_config:
            mock_config.get = lambda k, d: 50 if k == "clock_skew_min_samples" else d
            result = compute_clock_skew("AP3")

        # With 52 samples, mid=26 >= 25, so drift should be computed
        assert "intercept_drift_us" in result
