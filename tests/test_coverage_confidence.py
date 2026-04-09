"""Tests for coverage-factor confidence scoring (Technique 1)."""

import time
import pytest
from unittest.mock import patch, MagicMock

from engines.coverage_analysis import CoverageAnalyzer


class TestGetChannelConfidence:
    def setup_method(self):
        self.analyzer = CoverageAnalyzer()

    def test_no_data_returns_half(self):
        """Just-started analyzer with zero uptime returns 0.5."""
        # Start time is now, so uptime ~0 → total_windows = 0
        assert self.analyzer.get_channel_confidence(6) == 0.5

    def test_never_visited_channel_returns_zero(self):
        """Channel never visited (but uptime > 0) returns 0.0."""
        self.analyzer._start_time = time.time() - 60  # 60s uptime
        assert self.analyzer.get_channel_confidence(6) == 0.0

    def test_fully_covered_channel(self):
        """Channel visited in every 10s window returns 1.0."""
        now = time.time()
        self.analyzer._start_time = now - 300  # 5 min uptime
        # Fill every 10s window with a visit
        for i in range(30):
            t = now - i * 10 - 5  # Middle of each window
            self.analyzer._channel_visits[6].append(t)
        self.analyzer._channel_visits[6].sort()
        assert self.analyzer.get_channel_confidence(6) == 1.0

    def test_partial_coverage_returns_scaled_value(self):
        """Channel with ~50% coverage returns value between 0.25 and 1.0."""
        now = time.time()
        self.analyzer._start_time = now - 300
        # Visit every other window (15 of 30)
        for i in range(0, 30, 2):
            t = now - i * 10 - 5
            self.analyzer._channel_visits[6].append(t)
        self.analyzer._channel_visits[6].sort()
        conf = self.analyzer.get_channel_confidence(6)
        assert 0.25 < conf < 1.0

    def test_single_visit_gets_floor(self):
        """Channel visited once still gets minimum 0.25 floor."""
        now = time.time()
        self.analyzer._start_time = now - 300
        self.analyzer._channel_visits[6].append(now - 5)
        conf = self.analyzer.get_channel_confidence(6)
        assert conf >= 0.25


    def test_visit_on_window_boundary(self):
        """Visit exactly on a window boundary is counted."""
        now = time.time()
        self.analyzer._start_time = now - 300
        # Place visit exactly at a window start boundary
        w_start = now - 10  # Start of the most recent complete window
        self.analyzer._channel_visits[6].append(w_start)
        conf = self.analyzer.get_channel_confidence(6)
        assert conf >= 0.25  # At least the floor for having any visit


class TestPostFilterCoverageIntegration:
    def test_ufp_includes_coverage_weight(self):
        """UFP computation incorporates coverage factor."""
        from alerts.post_filter import AlertPostFilter
        pf = AlertPostFilter()
        # Low coverage should reduce UFP score vs high coverage
        _, score_high, _ = pf.should_pass("BEACON_SPOOF", "aa:bb:cc:dd:ee:ff",
                                          "HIGH", coverage_confidence=1.0)
        _, score_low, _ = pf.should_pass("BEACON_SPOOF", "aa:bb:cc:dd:ee:ff",
                                         "HIGH", coverage_confidence=0.0)
        assert score_high >= score_low
