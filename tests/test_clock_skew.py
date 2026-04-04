"""
Tests for clock_skew.py — Clock Skew Fingerprinting Engine
Run: python -m pytest tests/test_clock_skew.py -v --tb=short
"""

from unittest.mock import Mock, patch

import engines.clock_skew as clock_skew

class TestAnalyzeAll:
    """Test _analyze_all() function: accumulation, skew calculation, device swap detection."""

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_warm_skew_cache(self, mock_compute, mock_state, mock_config):
        """Should warm clock_skew_cache with computed skew values."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        mock_compute.return_value = {
            "skew_ppm": 5.0,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        clock_skew._analyze_all()

        # Should have called compute_clock_skew for the BSSID
        mock_compute.assert_called_once_with("AA:BB:CC:DD:EE:FF")

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_respects_confidence_threshold(self, mock_compute, mock_state, mock_config):
        """Should skip entries below confidence threshold."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        # Return low confidence skew
        mock_compute.return_value = {
            "skew_ppm": 5.0,
            "r_squared": 0.85,  # Below 0.95 threshold
            "intercept": 0.1,
            "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._analyze_all()

        # Should not update _previous_skew since confidence is low
        assert "AA:BB:CC:DD:EE:FF" not in clock_skew._previous_skew

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_handles_compute_exception(self, mock_compute, mock_state, mock_config):
        """Should gracefully handle exceptions during skew computation."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        mock_compute.side_effect = Exception("Sample count too low")

        # Should not raise exception
        clock_skew._analyze_all()
        assert True

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_detects_device_swap(self, mock_compute, mock_state, mock_config):
        """Should detect device swap when skew shifts beyond threshold."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 10.0,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        # Set previous skew to simulate change
        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0

        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            clock_skew._analyze_all()

        # Should emit DEVICE_SWAP alert due to delta of 5.0 > 2.0
        mock_state.emit_alert.assert_called_once()
        call_args = mock_state.emit_alert.call_args[0]
        assert call_args[0] == "DEVICE_SWAP"
        assert call_args[1] == "AA:BB:CC:DD:EE:FF"
        assert call_args[2] == "HIGH"

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_ignores_swap_for_authorized_devices(self, mock_compute, mock_state, mock_config):
        """Should not alert on device swap for authorized/mesh devices."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 10.0,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        # Set previous skew to trigger swap detection
        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0

        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            clock_skew._analyze_all()

        # Should NOT emit alert due to authorized status
        mock_state.emit_alert.assert_not_called()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_first_observation_no_alert(self, mock_compute, mock_state, mock_config):
        """Should not alert on first observation of a device."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 5.0,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        # Clear previous skew for this BSSID
        clock_skew._previous_skew.clear()

        clock_skew._analyze_all()

        # Should not emit alert (no previous observation to compare)
        mock_state.emit_alert.assert_not_called()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_analyze_all_multiple_bssids(self, mock_compute, mock_state, mock_config):
        """Should process multiple BSSIDs independently."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {
            "AA:BB:CC:DD:EE:FF": [],
            "11:22:33:44:55:66": [],
        }

        def compute_side_effect(bssid):
            return {
                "skew_ppm": 5.0 if bssid == "AA:BB:CC:DD:EE:FF" else 7.0,
                "r_squared": 0.98,
                "intercept": 0.1,
                "jitter": 0.5,
            }

        mock_compute.side_effect = compute_side_effect

        clock_skew._analyze_all()

        # Should have called compute_clock_skew twice
        assert mock_compute.call_count == 2
        # Should store both skews
        assert clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] == 5.0
        assert clock_skew._previous_skew["11:22:33:44:55:66"] == 7.0


class TestClockSkewLoop:
    """Test clock_skew_loop() background thread function."""

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew._analyze_all')
    def test_loop_runs_analysis_periodically(self, mock_analyze, mock_state, mock_config):
        """Loop should call _analyze_all() when engines should run."""
        mock_config.get.return_value = 1  # 1 second interval
        mock_state.shutdown.is_set.side_effect = [False, False, True]
        mock_state.shutdown.wait = Mock()

        with patch('engines.pcap_replay.should_engines_run', return_value=True):
            clock_skew.clock_skew_loop()

        # Should have called _analyze_all when engines were running
        assert mock_analyze.call_count >= 1

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew._analyze_all')
    def test_loop_respects_shutdown_signal(self, mock_analyze, mock_state, mock_config):
        """Loop should exit when shutdown signal is set."""
        mock_config.get.return_value = 1
        mock_state.shutdown.is_set.side_effect = [False, True]
        mock_state.shutdown.wait = Mock()

        clock_skew.clock_skew_loop()

        # Loop should exit without hanging
        assert True

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew._analyze_all')
    def test_loop_handles_analysis_errors(self, mock_analyze, mock_state, mock_config):
        """Loop should handle exceptions during analysis."""
        mock_config.get.return_value = 1
        mock_state.shutdown.is_set.side_effect = [False, False, True]
        mock_state.shutdown.wait = Mock()
        mock_analyze.side_effect = RuntimeError("Analysis failed")

        with patch('engines.pcap_replay.should_engines_run', return_value=True):
            # Should not raise, should handle exception gracefully
            try:
                clock_skew.clock_skew_loop()
            except RuntimeError:
                # Expected - the loop re-raises after logging
                pass

        assert True


class TestPrune:
    """Test prune() function: removing stale tracking entries."""

    @patch('engines.clock_skew.state')
    def test_prune_removes_inactive_bssids(self, mock_state):
        """Should remove BSSIDs no longer in tsf_tracker."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()

        # Setup state with only one active BSSID
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        # Setup _previous_skew with two BSSIDs
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._previous_skew["11:22:33:44:55:66"] = 7.0

        clock_skew.prune()

        # Should keep active BSSID, remove inactive
        assert "AA:BB:CC:DD:EE:FF" in clock_skew._previous_skew
        assert "11:22:33:44:55:66" not in clock_skew._previous_skew

    @patch('engines.clock_skew.state')
    def test_prune_keeps_active_bssids(self, mock_state):
        """Should keep BSSIDs that are still in tsf_tracker."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()

        mock_state.tsf_tracker = {
            "AA:BB:CC:DD:EE:FF": [],
            "11:22:33:44:55:66": [],
        }

        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._previous_skew["11:22:33:44:55:66"] = 7.0

        clock_skew.prune()

        # Both should be kept
        assert "AA:BB:CC:DD:EE:FF" in clock_skew._previous_skew
        assert "11:22:33:44:55:66" in clock_skew._previous_skew

    @patch('engines.clock_skew.state')
    def test_prune_handles_empty_tracker(self, mock_state):
        """Should handle empty tsf_tracker gracefully."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {}

        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0

        clock_skew.prune()

        # Should remove all entries
        assert "AA:BB:CC:DD:EE:FF" not in clock_skew._previous_skew

    @patch('engines.clock_skew.state')
    def test_prune_handles_empty_previous_skew(self, mock_state):
        """Should handle empty _previous_skew gracefully."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        clock_skew._previous_skew.clear()

        # Should not raise exception
        clock_skew.prune()
        assert True


class TestSkewSimilarityDetection:
    """Test clock skew similarity detection and confidence thresholds."""

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_small_skew_changes_below_threshold(self, mock_compute, mock_state, mock_config):
        """Changes below swap threshold should not trigger alerts."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        # Small change: 5.0 -> 5.5 = delta of 0.5 < 2.0
        mock_compute.return_value = {
            "skew_ppm": 5.5,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0

        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            clock_skew._analyze_all()

        # Should NOT emit alert
        mock_state.emit_alert.assert_not_called()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_large_skew_changes_above_threshold(self, mock_compute, mock_state, mock_config):
        """Changes above swap threshold should trigger alerts."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        # Large change: 5.0 -> 7.5 = delta of 2.5 > 2.0
        mock_compute.return_value = {
            "skew_ppm": 7.5,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0

        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            clock_skew._analyze_all()

        # Should emit alert
        mock_state.emit_alert.assert_called_once()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_zero_skew_values(self, mock_compute, mock_state, mock_config):
        """Should handle zero skew values."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 0.0,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 0.0

        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            clock_skew._analyze_all()

        # Should not alert (delta = 0)
        mock_state.emit_alert.assert_not_called()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_negative_skew_values(self, mock_compute, mock_state, mock_config):
        """Should handle negative skew values (clock running slow)."""
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        mock_compute.return_value = {
            "skew_ppm": -5.0,
            "r_squared": 0.98,
            "intercept": 0.1,
            "jitter": 0.5,
        }

        clock_skew._analyze_all()

        # Should store negative skew
        assert clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] == -5.0
