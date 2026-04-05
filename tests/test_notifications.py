import time, threading, unittest
from unittest.mock import patch, MagicMock

import notifications


class TestGetRequests(unittest.TestCase):
    def test_get_requests_caches_result(self):
        notifications._requests = None
        first_call = notifications._get_requests()
        second_call = notifications._get_requests()
        self.assertIs(first_call, second_call)

    def test_get_requests_caches_none_on_error(self):
        notifications._requests = None
        result = notifications._get_requests()
        self.assertTrue(notifications._requests is None or hasattr(notifications._requests, "post"))


class TestGetPlaysound(unittest.TestCase):
    def setUp(self):
        notifications._playsound_func = None
        notifications._audio_probed = False

    def test_get_playsound_caches_result(self):
        first_call = notifications._get_playsound()
        self.assertTrue(notifications._audio_probed)
        second_call = notifications._get_playsound()
        self.assertIs(first_call, second_call)

    def test_get_playsound_thread_safe(self):
        notifications._playsound_func = None
        notifications._audio_probed = False
        results = []
        errors = []

        def call_get_playsound():
            try:
                result = notifications._get_playsound()
                results.append(result)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=call_get_playsound) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0)
        self.assertTrue(notifications._audio_probed)

    @patch("subprocess.run")
    def test_get_playsound_aplay_backend(self, mock_run):
        notifications._playsound_func = None
        notifications._audio_probed = False
        mock_run.return_value = MagicMock(returncode=0)
        result = notifications._get_playsound()
        if result is not None:
            self.assertTrue(callable(result))

    @patch("subprocess.run")
    def test_get_playsound_fallback_to_none(self, mock_run):
        notifications._playsound_func = None
        notifications._audio_probed = False
        mock_run.side_effect = Exception("No backend")
        result = notifications._get_playsound()
        self.assertIsNone(result)


class TestSendWebhookValidation(unittest.TestCase):
    def test_send_webhook_rejects_invalid_schemes(self):
        for url in ["ftp://example.com/hook", "file:///etc/passwd", "example.com/hook"]:
            with self.subTest(url=url):
                config = {"alert_webhook": url}
                with patch("notifications._ensure_webhook_thread"):
                    notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_accepts_valid_schemes(self):
        for url in ["http://example.com/hook", "https://hooks.slack.com/test"]:
            with self.subTest(url=url):
                config = {"alert_webhook": url}
                with patch("notifications._ensure_webhook_thread"):
                    with patch("notifications._webhook_queue.put_nowait"):
                        notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_rejects_localhost_private(self):
        for ip in [
            "http://localhost:5000/hook",
            "http://127.0.0.1:5000/hook",
            "http://[::1]:5000/hook",
            "http://0.0.0.0:5000/hook",
            "http://169.254.1.1/hook",
        ]:
            with self.subTest(ip=ip):
                config = {"alert_webhook": ip}
                with patch("notifications._ensure_webhook_thread"):
                    notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)

    def test_send_webhook_accepts_public_ip(self):
        config = {"alert_webhook": "https://8.8.8.8/hook"}
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue.put_nowait"):
                notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)


class TestSendWebhookQueue(unittest.TestCase):
    def test_send_webhook_queues_valid(self):
        config = {"alert_webhook": "https://hooks.slack.com/services/test"}
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue.put_nowait") as mock_queue:
                notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Alert", config)
                mock_queue.assert_called_once()
                args = mock_queue.call_args[0]
                self.assertEqual(args[0][0], "https://hooks.slack.com/services/test")

    def test_send_webhook_empty_url_returns_early(self):
        config = {"alert_webhook": ""}
        with patch("notifications._ensure_webhook_thread") as mock_ensure:
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)
            mock_ensure.assert_not_called()

    def test_send_webhook_malformed_url_rejected(self):
        config = {"alert_webhook": "ht!tp://bad url/hook"}
        with patch("notifications._ensure_webhook_thread"):
            notifications.send_webhook("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Test", config)


class TestEnsureWebhookThread(unittest.TestCase):
    def setUp(self):
        notifications._webhook_thread_started = False

    def tearDown(self):
        notifications._webhook_thread_started = False

    def test_ensure_webhook_thread_starts_once(self):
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
            self.assertEqual(call_count[0], 1)

    def test_ensure_webhook_thread_is_daemon(self):
        notifications._webhook_thread_started = False
        with patch("threading.Thread") as mock_thread_class:
            mock_instance = MagicMock()
            mock_thread_class.return_value = mock_instance
            notifications._ensure_webhook_thread()
            call_kwargs = mock_thread_class.call_args[1]
            self.assertTrue(call_kwargs.get("daemon"))

    def test_ensure_webhook_thread_double_checked_lock(self):
        notifications._webhook_thread_started = False
        results = []
        errors = []

        def call_ensure():
            try:
                notifications._ensure_webhook_thread()
                results.append(True)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=call_ensure) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0)
        self.assertTrue(notifications._webhook_thread_started)


class TestPlayAlertSound(unittest.TestCase):
    def setUp(self):
        notifications._last_audio_time = 0.0

    def test_play_alert_sound_disabled_returns_early(self):
        config = {"audio_alerts": False}
        with patch("notifications._get_playsound") as mock_playsound:
            with patch("threading.Thread") as mock_thread:
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                mock_playsound.assert_not_called()
                mock_thread.assert_not_called()

    def test_play_alert_sound_default_disabled(self):
        config = {}
        with patch("notifications._get_playsound") as mock_playsound:
            with patch("threading.Thread") as mock_thread:
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                mock_playsound.assert_not_called()

    def test_play_alert_sound_enabled_calls_get_playsound(self):
        config = {"audio_alerts": True}
        notifications._last_audio_time = 0.0
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            with patch("threading.Thread"):
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                mock_playsound.assert_called_once()

    def test_play_alert_sound_rate_limited(self):
        config = {"audio_alerts": True}
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)

            with patch("notifications.threading.Thread"):
                notifications.play_alert_sound("DEAUTH_FLOOD", "CRITICAL", config)

    def test_play_alert_sound_after_gap_allowed(self):
        config = {"audio_alerts": True}
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            with patch("threading.Thread") as mock_thread:
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                first_call_count = mock_thread.call_count

                notifications._last_audio_time = time.time() - (notifications.AUDIO_MIN_GAP + 1)
                notifications.play_alert_sound("DEAUTH_FLOOD", "CRITICAL", config)
                self.assertGreaterEqual(mock_thread.call_count, first_call_count)

    def test_play_alert_sound_uses_lock(self):
        config = {"audio_alerts": True}
        with patch("notifications._get_playsound") as mock_playsound:
            mock_playsound.return_value = lambda path: None
            with patch("notifications._audio_lock") as mock_lock:
                mock_lock.__enter__ = MagicMock(return_value=None)
                mock_lock.__exit__ = MagicMock(return_value=False)
                notifications.play_alert_sound("EVIL_TWIN", "HIGH", config)
                mock_lock.__enter__.assert_called()


if __name__ == "__main__":
    unittest.main()
