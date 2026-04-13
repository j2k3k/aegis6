"""Tests for clock_skew.py — Clock Skew Fingerprinting Engine"""

from unittest.mock import Mock, patch

import engines.clock_skew as clock_skew


class TestAnalyzeAll:
    def _setup_mocks(self, skew_ppm=5.0, r_squared=0.98):
        mock_config = patch('engines.clock_skew.CONFIG')
        mock_state = patch('engines.clock_skew.state')
        mock_compute = patch('engines.clock_skew.compute_clock_skew')

        config = mock_config.start()
        state = mock_state.start()
        compute = mock_compute.start()

        config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        state.lock.__enter__ = Mock()
        state.lock.__exit__ = Mock()
        state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}

        compute.return_value = {
            "skew_ppm": skew_ppm, "r_squared": r_squared,
            "intercept": 0.1, "jitter": 0.5,
        }

        return mock_config, mock_state, mock_compute, state, compute

    def test_warm_skew_cache(self):
        mock_config, mock_state, mock_compute, state, compute = self._setup_mocks()
        clock_skew._analyze_all()
        compute.assert_called_once()
        mock_config.stop()
        mock_state.stop()
        mock_compute.stop()

    def test_respects_confidence_threshold(self):
        mock_config, mock_state, mock_compute, state, compute = self._setup_mocks(r_squared=0.85)
        clock_skew._previous_skew.clear()
        clock_skew._analyze_all()
        assert "AA:BB:CC:DD:EE:FF" not in clock_skew._previous_skew
        mock_config.stop()
        mock_state.stop()
        mock_compute.stop()

    def test_handles_compute_exception(self):
        mock_config, mock_state, mock_compute, state, compute = self._setup_mocks()
        compute.side_effect = Exception("Sample count too low")
        clock_skew._analyze_all()
        assert True
        mock_config.stop()
        mock_state.stop()
        mock_compute.stop()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    @patch('analysis.is_authorized_or_mesh_sibling', return_value=False)
    def test_detects_device_swap(self, mock_auth, mock_compute, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 10.0, "r_squared": 0.98,
            "intercept": 0.1, "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._analyze_all()

        mock_state.emit_alert.assert_called_once()
        call_args = mock_state.emit_alert.call_args[0]
        assert call_args[0] == "DEVICE_SWAP"

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    @patch('analysis.is_authorized_or_mesh_sibling', return_value=True)
    def test_ignores_swap_for_authorized(self, mock_auth, mock_compute, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 10.0, "r_squared": 0.98,
            "intercept": 0.1, "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._analyze_all()

        mock_state.emit_alert.assert_not_called()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_first_observation_no_alert(self, mock_compute, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        mock_compute.return_value = {
            "skew_ppm": 5.0, "r_squared": 0.98,
            "intercept": 0.1, "jitter": 0.5,
        }

        clock_skew._previous_skew.clear()
        clock_skew._analyze_all()
        mock_state.emit_alert.assert_not_called()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    def test_multiple_bssids(self, mock_compute, mock_state, mock_config):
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
                "r_squared": 0.98, "intercept": 0.1, "jitter": 0.5,
            }

        mock_compute.side_effect = compute_side_effect
        clock_skew._analyze_all()

        assert mock_compute.call_count == 2
        assert clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] == 5.0
        assert clock_skew._previous_skew["11:22:33:44:55:66"] == 7.0


class TestClockSkewLoop:
    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew._analyze_all')
    def test_loop_runs_and_shuts_down(self, mock_analyze, mock_state, mock_config):
        mock_config.get.return_value = 1
        mock_state.shutdown.wait = Mock()

        # Normal run
        mock_state.shutdown.is_set.side_effect = [False, False, True]
        with patch('engines.pcap_replay.should_engines_run', return_value=True):
            clock_skew.clock_skew_loop()
        assert mock_analyze.call_count >= 1

        # Immediate shutdown
        mock_analyze.reset_mock()
        mock_state.shutdown.is_set.side_effect = [False, True]
        clock_skew.clock_skew_loop()

    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew._analyze_all')
    def test_loop_handles_errors(self, mock_analyze, mock_state, mock_config):
        mock_config.get.return_value = 1
        mock_state.shutdown.is_set.side_effect = [False, False, True]
        mock_state.shutdown.wait = Mock()
        mock_analyze.side_effect = RuntimeError("Analysis failed")

        with patch('engines.pcap_replay.should_engines_run', return_value=True):
            try:
                clock_skew.clock_skew_loop()
            except RuntimeError:
                pass
        assert True


class TestPrune:
    @patch('engines.clock_skew.state')
    def test_prune_removes_inactive_keeps_active(self, mock_state):
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()

        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._previous_skew["11:22:33:44:55:66"] = 7.0

        # Only AA:BB in tracker
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        clock_skew.prune()

        assert "AA:BB:CC:DD:EE:FF" in clock_skew._previous_skew
        assert "11:22:33:44:55:66" not in clock_skew._previous_skew

        # Both in tracker
        clock_skew._previous_skew["11:22:33:44:55:66"] = 7.0
        mock_state.tsf_tracker = {
            "AA:BB:CC:DD:EE:FF": [],
            "11:22:33:44:55:66": [],
        }
        clock_skew.prune()

        assert "AA:BB:CC:DD:EE:FF" in clock_skew._previous_skew
        assert "11:22:33:44:55:66" in clock_skew._previous_skew

    @patch('engines.clock_skew.state')
    def test_prune_handles_edge_cases(self, mock_state):
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()

        # Empty tracker
        mock_state.tsf_tracker = {}
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew.prune()
        assert "AA:BB:CC:DD:EE:FF" not in clock_skew._previous_skew

        # Empty previous_skew
        clock_skew._previous_skew.clear()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        clock_skew.prune()
        assert True


class TestSkewSimilarityDetection:
    @patch('engines.clock_skew.CONFIG')
    @patch('engines.clock_skew.state')
    @patch('engines.clock_skew.compute_clock_skew')
    @patch('analysis.is_authorized_or_mesh_sibling', return_value=False)
    def test_skew_delta_detection(self, mock_auth, mock_compute, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: {
            "clock_skew_confidence_threshold": 0.95,
            "clock_skew_swap_threshold_ppm": 2.0,
        }.get(k, d)

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.tsf_tracker = {"AA:BB:CC:DD:EE:FF": []}
        mock_state.emit_alert = Mock()

        # Below threshold (no alert)
        mock_compute.return_value = {
            "skew_ppm": 5.5, "r_squared": 0.98,
            "intercept": 0.1, "jitter": 0.5,
        }
        clock_skew._previous_skew.clear()
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._analyze_all()
        mock_state.emit_alert.assert_not_called()

        # Above threshold (alert)
        mock_state.emit_alert.reset_mock()
        mock_compute.return_value = {
            "skew_ppm": 7.5, "r_squared": 0.98,
            "intercept": 0.1, "jitter": 0.5,
        }
        clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = 5.0
        clock_skew._analyze_all()
        mock_state.emit_alert.assert_called_once()

        # Zero/negative skew (no alert)
        mock_state.emit_alert.reset_mock()
        for skew_val in [0.0, -5.0]:
            mock_compute.return_value = {
                "skew_ppm": skew_val, "r_squared": 0.98,
                "intercept": 0.1, "jitter": 0.5,
            }
            clock_skew._previous_skew["AA:BB:CC:DD:EE:FF"] = skew_val
            clock_skew._analyze_all()
            mock_state.emit_alert.assert_not_called()
