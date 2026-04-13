"""Tests for handlers/shared.py — alert throttling and queue helpers."""

import queue
import pytest
from unittest.mock import patch, MagicMock, PropertyMock


class TestAirsnitchThrottled:
    @patch("handlers.shared._airsnitch_throttler")
    def test_first_call_not_throttled(self, mock_throttler):
        mock_throttler.should_suppress.return_value = False
        from handlers.shared import airsnitch_throttled
        assert airsnitch_throttled("EVIL_TWIN", "aa:bb:cc:dd:ee:ff", 1000.0) is False
        mock_throttler.record.assert_called_once()

    @patch("handlers.shared._airsnitch_throttler")
    def test_suppressed_within_window(self, mock_throttler):
        mock_throttler.should_suppress.return_value = True
        from handlers.shared import airsnitch_throttled
        assert airsnitch_throttled("EVIL_TWIN", "aa:bb:cc:dd:ee:ff", 1001.0) is True
        mock_throttler.record.assert_not_called()

    @patch("handlers.shared._airsnitch_throttler")
    def test_different_detectors_independent(self, mock_throttler):
        mock_throttler.should_suppress.return_value = False
        from handlers.shared import airsnitch_throttled
        airsnitch_throttled("EVIL_TWIN", "aa:bb:cc:dd:ee:ff", 1000.0)
        airsnitch_throttled("DEAUTH_FLOOD", "aa:bb:cc:dd:ee:ff", 1000.0)
        assert mock_throttler.record.call_count == 2

    @patch("handlers.shared._airsnitch_throttler")
    def test_key_is_detector_mac_string(self, mock_throttler):
        """Throttler key is 'detector:mac' string — AlertThrottler expects str keys."""
        mock_throttler.should_suppress.return_value = False
        from handlers.shared import airsnitch_throttled
        airsnitch_throttled("ROGUE_AP", "11:22:33:44:55:66", 500.0)
        call_args = mock_throttler.should_suppress.call_args
        assert call_args[0][0] == "ROGUE_AP:11:22:33:44:55:66"


class TestPruneAirsnitchThrottleCache:
    @patch("handlers.shared._airsnitch_throttler")
    def test_calls_prune(self, mock_throttler):
        from handlers.shared import prune_airsnitch_throttle_cache
        prune_airsnitch_throttle_cache()
        mock_throttler.prune.assert_called_once()


class TestEnqueueAlertNowait:
    @patch("handlers.shared.state")
    def test_enqueues_alert(self, mock_state):
        mock_state.alert_queue = MagicMock()
        mock_state._alert_queue_full_count = 0
        from handlers.shared import enqueue_alert_nowait
        alert = {"type": "EVIL_TWIN", "bssid": "aa:bb:cc:dd:ee:ff"}
        enqueue_alert_nowait(alert, "EVIL_TWIN")
        mock_state.alert_queue.put_nowait.assert_called_once_with(alert)

    @patch("handlers.shared.state")
    def test_handles_full_queue_drop_oldest(self, mock_state):
        mock_q = MagicMock()
        mock_q.put_nowait.side_effect = [queue.Full(), None]  # first fails, retry succeeds
        mock_q.get_nowait.return_value = {"old": True}
        mock_state.alert_queue = mock_q
        mock_state._alert_queue_full_count = 0
        from handlers.shared import enqueue_alert_nowait
        enqueue_alert_nowait({"new": True}, "TEST")
        # get_nowait called to drop oldest, then put_nowait retried
        mock_q.get_nowait.assert_called_once()
        assert mock_q.put_nowait.call_count == 2

    @patch("handlers.shared.state")
    def test_full_count_increments(self, mock_state):
        mock_q = MagicMock()
        mock_q.put_nowait.side_effect = queue.Full()
        mock_q.get_nowait.side_effect = queue.Empty()
        mock_state.alert_queue = mock_q
        mock_state._alert_queue_full_count = 0
        from handlers.shared import enqueue_alert_nowait
        enqueue_alert_nowait({"x": 1}, "TEST")
        assert mock_state._alert_queue_full_count == 1

    @patch("handlers.shared.state")
    def test_rate_limited_logging(self, mock_state):
        mock_q = MagicMock()
        mock_q.put_nowait.side_effect = queue.Full()
        mock_q.get_nowait.side_effect = queue.Empty()
        mock_state.alert_queue = mock_q
        # Start at count 99 so next call hits the %100 boundary
        mock_state._alert_queue_full_count = 99
        from handlers.shared import enqueue_alert_nowait
        with patch("handlers.shared.logger") as mock_logger:
            enqueue_alert_nowait({"x": 1}, "FLOOD")
            mock_logger.warning.assert_called_once()
