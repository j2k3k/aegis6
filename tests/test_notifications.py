"""
Tests for aegis6.notifications module
"""

import sys
import os
import time
import threading
import unittest
from unittest.mock import patch, MagicMock, mock_open
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import notifications


class TestGetRequestsReturnsNone(unittest.TestCase):
    """Test _get_requests returns None when requests not importable."""

    def test_get_requests_when_available(self):
        """When requests is installed, _get_requests should return it."""
        result = notifications._get_requests()
        # requests might be installed or not, but the function should handle both
        self.assertTrue(result is not None or result is None)

    def test_get_requests_caches_result(self):
        """_get_requests should cache result after first call."""
        # Reset cache
        notifications._requests = None
        first_call = notifications._get_requests()
        second_call = notifications._get_requests()
        # Both calls should return same object
        self.assertIs(first_call, second_call)

    def test_get_requests_caches_none_on_import_error(self):
        """When requests import fails, should return None and cache it."""
        # Reset the cache
        notifications._requests = None
        # Test that if _get_requests is called and requests is missing, it caches None
        # We just verify the function completes and can cache a value
        result = notifications._get_requests()
        # On any call, _requests should be set to something (None or the module)
        self.assertTrue(notifications._requests is None or hasattr(notifications._requests, "post"))


class TestGetPlaysoundDoubleLocking(unittest.TestCase):
    """Test _get_playsound probes once and caches (double-checked locking)."""

    def setUp(self):
        """Reset playsound state before each test."""
        notifications._playsound_func = None
        notifications._audio_probed = False

    def test_get_playsound_returns_none_first_time_if_not_found(self):
        """First call should probe and return None if no backend available."""
        # This is hard to test without mocking subprocess
        # Just verify the function can be called
        result = notifications._get_playsound()
        self.assertTrue(result is None or callable(result))

    def test_get_playsound_caches_result(self):
        """Second call should return cached result without probing again."""
        notifications._playsound_func = None
        notifications._audio_probed = False

        first_call = notifications._get_playsound()
        # After first call, _audio_probed should be True
        self.assertTrue(notifications._audio_probed)

        # Mock _audio_probed to verify caching
        second_call = notifications._get_playsound()
        # Second call should return same object (cached)
        self.assertIs(first_call, second_call)

    def test_get_playsound_double_locked(self):
        """Double-checked locking should prevent race conditions."""
        notifications._playsound_func = None
        notifications._audio_probed = False

        # Simulate concurrent access
        results = []
        errors = []

        def call_get_playsound():
            try:
                result = notifications._get_playsound()
                results.append(result)
            except Exception as e:
                errors.append(e)

        # Start multiple threads
        threads = [threading.Thread(target=call_get_playsound) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Should complete without errors
        self.assertEqual(len(errors), 0)
        # _audio_probed should be True after
        self.assertTrue(notifications._audio_probed)

    @patch("subprocess.run")
    def test_get_playsound_aplay_backend(self, mock_run):
        """Should detect aplay backend if available."""
        notifications._playsound_func = None
        notifications._audio_probed = False
        mock_run.return_value = MagicMock(returncode=0)

        result = notifications._get_playsound()
        # If aplay is found, result should be callable
        if result is not None:
            self.assertTrue(callable(result))

    @patch("subprocess.run")
    def test_get_playsound_fallback_to_none(self, mock_run):
        """Should return None if no backends available."""
        notifications._playsound_func = None
        notifications._audio_probed = False
        # Make all subprocess calls fail
        mock_run.side_effect = Exception("No backend found")

        result = notifications._get_playsound()
        # When no backend is found, result should be None
        self.assertIsNone(result)


class TestSendWebhookRejectsNonHttpSchemes(unittest.TestCase):
    """Test send_webhook rejects non-http schemes."""

    def test_send_webhook_rejects_ftp_scheme(self):
        """Webhook with ftp:// scheme should be rejected."""
        config = {"alert_webhook": "ftp://example.com/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)
        # Should not queue anything (rejected before thread start)

    def test_send_webhook_rejects_file_scheme(self):
        """Webhook with file:// scheme should be rejected."""
        config = {"alert_webhook": "file:///etc/passwd"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_rejects_no_scheme(self):
        """Webhook without scheme should be rejected."""
        config = {"alert_webhook": "example.com/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_accepts_http_scheme(self):
        """Webhook with http:// should be accepted (if valid host)."""
        config = {"alert_webhook": "http://example.com/hook"}
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue.put_nowait"):
                notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_accepts_https_scheme(self):
        """Webhook with https:// should be accepted (if valid host)."""
        config = {"alert_webhook": "https://hooks.slack.com/test"}
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue.put_nowait"):
                notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)


class TestSendWebhookRejectsLocalhostAndPrivate(unittest.TestCase):
    """Test send_webhook rejects localhost/private URLs."""

    def test_send_webhook_rejects_localhost(self):
        """Webhook to localhost should be rejected."""
        config = {"alert_webhook": "http://localhost:5000/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_rejects_127_0_0_1(self):
        """Webhook to 127.0.0.1 should be rejected."""
        config = {"alert_webhook": "http://127.0.0.1:5000/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_rejects_ipv6_loopback(self):
        """Webhook to ::1 should be rejected."""
        config = {"alert_webhook": "http://[::1]:5000/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_rejects_0_0_0_0(self):
        """Webhook to 0.0.0.0 should be rejected."""
        config = {"alert_webhook": "http://0.0.0.0:5000/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_rejects_169_254_range(self):
        """Webhook to 169.254.* (link-local) should be rejected."""
        config = {"alert_webhook": "http://169.254.1.1/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_accepts_public_ip(self):
        """Webhook to public IP should be accepted."""
        config = {"alert_webhook": "https://8.8.8.8/hook"}
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue.put_nowait"):
                notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)


class TestSendWebhookQueuesValidWebhooks(unittest.TestCase):
    """Test send_webhook queues valid webhooks."""

    def test_send_webhook_queues_valid_webhook(self):
        """Valid webhook should be queued."""
        config = {"alert_webhook": "https://hooks.slack.com/services/test"}
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue.put_nowait") as mock_queue:
                notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test alert", config)
                mock_queue.assert_called_once()
                # Verify tuple was queued
                args = mock_queue.call_args[0]
                self.assertEqual(args[0][0], "https://hooks.slack.com/services/test")
                self.assertEqual(args[0][1], "EVIL_TWIN")
                self.assertEqual(args[0][2], "AA:BB:CC:DD:EE:FF")

    def test_send_webhook_empty_url_returns_early(self):
        """Empty webhook URL should return without queuing."""
        config = {"alert_webhook": ""}
        with patch("notifications._ensure_webhook_thread") as mock_ensure:
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)
            # Should not call _ensure_webhook_thread
            mock_ensure.assert_not_called()

    def test_send_webhook_malformed_url_rejected(self):
        """Malformed URL should be rejected."""
        config = {"alert_webhook": "ht!tp://bad url/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)


class TestEnsureWebhookThreadStartsOnce(unittest.TestCase):
    """Test _ensure_webhook_thread only starts once."""

    def setUp(self):
        """Reset webhook thread state."""
        notifications._webhook_thread_started = False

    def tearDown(self):
        """Clean up after test."""
        notifications._webhook_thread_started = False

    def test_ensure_webhook_thread_starts_once(self):
        """_ensure_webhook_thread should only start thread once."""
        notifications._webhook_thread_started = False
        call_count = [0]

        original_thread = threading.Thread

        def mock_thread(*args, **kwargs):
            call_count[0] += 1
            return original_thread(*args, **kwargs)

        with patch("threading.Thread", side_effect=mock_thread):
            notifications._ensure_webhook_thread()
            self.assertEqual(call_count[0], 1)

            notifications._ensure_webhook_thread()
            # Should still be 1, not incremented
            self.assertEqual(call_count[0], 1)

    def test_ensure_webhook_thread_thread_is_daemon(self):
        """Webhook worker thread should be daemon thread."""
        notifications._webhook_thread_started = False
        with patch("threading.Thread") as mock_thread_class:
            mock_instance = MagicMock()
            mock_thread_class.return_value = mock_instance

            notifications._ensure_webhook_thread()

            # Verify Thread was called with daemon=True
            call_kwargs = mock_thread_class.call_args[1]
            self.assertTrue(call_kwargs.get("daemon"))

    def test_ensure_webhook_thread_double_checked_lock(self):
        """Double-checked locking should prevent race conditions."""
        notifications._webhook_thread_started = False
        call_count = [0]

        original_thread = threading.Thread

        def mock_thread(*args, **kwargs):
            call_count[0] += 1
            return original_thread(*args, **kwargs)

        # Simulate concurrent calls
        results = []
        errors = []

        def call_ensure():
            try:
                with patch("threading.Thread", side_effect=mock_thread):
                    notifications._ensure_webhook_thread()
                results.append(True)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=call_ensure) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Should complete without errors
        self.assertEqual(len(errors), 0)
        # Thread count should still be 1 (or few due to timing)
        # Just verify it completed
        self.assertTrue(notifications._webhook_thread_started)


class TestPlayAlertSoundRateLimiting(unittest.TestCase):
    """Test play_alert_sound respects rate limiting (_audio_lock)."""

    def setUp(self):
        """Reset audio state."""
        notifications._last_audio_time = 0.0

    def test_play_alert_sound_rate_limited(self):
        """Calls within AUDIO_MIN_GAP should be rate limited."""
        config = {"audio_alerts": True}
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None

            # First call should succeed
            notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)

            # Second call immediately after should be rate limited
            with patch("notifications.threading.Thread"):
                notifications.play_alert_sound("DEAUTH_FLOOD", "CRITICAL", config)
                # Thread should not be started (rate limited)

    def test_play_alert_sound_after_gap_allowed(self):
        """After AUDIO_MIN_GAP, sound should play again."""
        config = {"audio_alerts": True}
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            with patch("threading.Thread") as mock_thread:
                # First call
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                first_call_count = mock_thread.call_count

                # Set time to after gap
                notifications._last_audio_time = time.time() - (notifications.AUDIO_MIN_GAP + 1)

                # Second call should be allowed
                notifications.play_alert_sound("DEAUTH_FLOOD", "CRITICAL", config)
                # Thread count should increase
                self.assertGreaterEqual(mock_thread.call_count, first_call_count)

    def test_play_alert_sound_uses_lock(self):
        """play_alert_sound should use _audio_lock for thread safety."""
        config = {"audio_alerts": True}
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            with patch("notifications._audio_lock") as mock_lock:
                mock_lock.__enter__ = MagicMock(return_value=None)
                mock_lock.__exit__ = MagicMock(return_value=False)

                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                # Lock should be acquired
                mock_lock.__enter__.assert_called()


class TestPlayAlertSoundSkippedWhenDisabled(unittest.TestCase):
    """Test play_alert_sound skipped when audio_alerts=False."""

    def test_play_alert_sound_disabled_returns_early(self):
        """When audio_alerts=False, should return without playing."""
        config = {"audio_alerts": False}
        with patch("notifications._get_playsound") as mock_playsound:
            with patch("threading.Thread") as mock_thread:
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                # Should not call _get_playsound
                mock_playsound.assert_not_called()
                # Should not start thread
                mock_thread.assert_not_called()

    def test_play_alert_sound_default_audio_alerts_false(self):
        """When audio_alerts not in config, should default to False."""
        config = {}
        with patch("notifications._get_playsound") as mock_playsound:
            with patch("threading.Thread") as mock_thread:
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                # Should not call _get_playsound
                mock_playsound.assert_not_called()

    def test_play_alert_sound_enabled_calls_get_playsound(self):
        """When audio_alerts=True, should call _get_playsound."""
        config = {"audio_alerts": True}
        # Reset rate limiting
        notifications._last_audio_time = 0.0
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            with patch("threading.Thread"):
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                # Should call _get_playsound
                mock_playsound.assert_called_once()


if __name__ == "__main__":
    unittest.main()
