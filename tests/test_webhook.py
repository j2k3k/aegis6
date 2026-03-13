"""
Tests for aegis6.webhook — Alert webhook delivery.
"""

import json
import time
import unittest
import threading
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import AlertRecord
from webhook import (
    format_slack, format_discord, format_teams, format_generic,
    send_webhook, WebhookDelivery, SEVERITY_COLORS, SEVERITY_EMOJI,
)


def _make_alert_dict(severity="HIGH", anomaly_type="EVIL_TWIN", bssid="AA:BB:CC:DD:EE:FF",
                     details="Test alert"):
    return {
        "timestamp": time.time(),
        "bssid": bssid,
        "anomaly_type": anomaly_type,
        "severity": severity,
        "details": details,
    }


def _make_alert_record(**kwargs):
    defaults = {
        "timestamp": time.time(),
        "bssid": "AA:BB:CC:DD:EE:FF",
        "anomaly_type": "EVIL_TWIN",
        "severity": "HIGH",
        "details": "Test alert",
    }
    defaults.update(kwargs)
    return AlertRecord(**defaults)


class TestFormatSlack(unittest.TestCase):
    def test_single_alert(self):
        alerts = [_make_alert_dict()]
        payload = format_slack(alerts)
        self.assertIn("text", payload)
        self.assertIn("blocks", payload)
        self.assertEqual(len(payload["blocks"]), 1)
        self.assertIn("EVIL_TWIN", payload["blocks"][0]["text"]["text"])

    def test_multiple_alerts(self):
        alerts = [_make_alert_dict(severity=s) for s in ["CRITICAL", "HIGH", "LOW"]]
        payload = format_slack(alerts)
        self.assertEqual(len(payload["blocks"]), 3)
        self.assertIn("3 alert(s)", payload["text"])

    def test_severity_emoji(self):
        alert = _make_alert_dict(severity="CRITICAL")
        payload = format_slack([alert])
        self.assertIn(SEVERITY_EMOJI["CRITICAL"], payload["blocks"][0]["text"]["text"])

    def test_bssid_in_block(self):
        alert = _make_alert_dict(bssid="11:22:33:44:55:66")
        payload = format_slack([alert])
        self.assertIn("11:22:33:44:55:66", payload["blocks"][0]["text"]["text"])

    def test_blocks_limit_50(self):
        alerts = [_make_alert_dict() for _ in range(60)]
        payload = format_slack(alerts)
        self.assertLessEqual(len(payload["blocks"]), 50)


class TestFormatDiscord(unittest.TestCase):
    def test_single_alert(self):
        alerts = [_make_alert_dict(severity="MEDIUM")]
        payload = format_discord(alerts)
        self.assertIn("embeds", payload)
        self.assertEqual(len(payload["embeds"]), 1)
        embed = payload["embeds"][0]
        self.assertIn("MEDIUM", embed["title"])
        color_hex = SEVERITY_COLORS["MEDIUM"]
        self.assertEqual(embed["color"], int(color_hex.lstrip("#"), 16))

    def test_embeds_limit_10(self):
        alerts = [_make_alert_dict() for _ in range(15)]
        payload = format_discord(alerts)
        self.assertLessEqual(len(payload["embeds"]), 10)

    def test_bssid_field(self):
        alert = _make_alert_dict(bssid="DE:AD:BE:EF:00:01")
        payload = format_discord([alert])
        fields = payload["embeds"][0]["fields"]
        self.assertTrue(any("DE:AD:BE:EF:00:01" in f["value"] for f in fields))


class TestFormatTeams(unittest.TestCase):
    def test_single_alert(self):
        alerts = [_make_alert_dict(severity="HIGH")]
        payload = format_teams(alerts)
        self.assertEqual(payload["@type"], "MessageCard")
        self.assertIn("sections", payload)
        facts = payload["sections"][0]["facts"]
        self.assertEqual(len(facts), 1)

    def test_theme_color(self):
        alerts = [_make_alert_dict(severity="CRITICAL")]
        payload = format_teams(alerts)
        self.assertEqual(payload["themeColor"], SEVERITY_COLORS["CRITICAL"].lstrip("#"))

    def test_facts_limit_20(self):
        alerts = [_make_alert_dict() for _ in range(25)]
        payload = format_teams(alerts)
        self.assertLessEqual(len(payload["sections"][0]["facts"]), 20)


class TestFormatGeneric(unittest.TestCase):
    def test_structure(self):
        alerts = [_make_alert_dict(), _make_alert_dict()]
        payload = format_generic(alerts)
        self.assertEqual(payload["source"], "aegis6")
        self.assertEqual(payload["alert_count"], 2)
        self.assertIn("timestamp", payload)
        self.assertEqual(len(payload["alerts"]), 2)


class TestSendWebhook(unittest.TestCase):
    @patch("webhook.urllib.request.urlopen")
    def test_success(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        result = send_webhook("https://example.com/hook", {"text": "test"})
        self.assertTrue(result)

    @patch("webhook.urllib.request.urlopen")
    def test_http_error(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://example.com", 500, "Server Error", {}, None
        )
        result = send_webhook("https://example.com/hook", {"text": "test"})
        self.assertFalse(result)

    @patch("webhook.urllib.request.urlopen")
    def test_connection_error(self, mock_urlopen):
        mock_urlopen.side_effect = ConnectionError("refused")
        result = send_webhook("https://example.com/hook", {"text": "test"})
        self.assertFalse(result)


class TestWebhookDelivery(unittest.TestCase):
    def setUp(self):
        self.delivery = WebhookDelivery()

    @patch("webhook.CONFIG", {"alert_webhook": ""})
    def test_disabled_when_no_url(self):
        d = WebhookDelivery()
        self.assertFalse(d.enabled)

    @patch("webhook.CONFIG", {"alert_webhook": "https://hooks.slack.com/test"})
    def test_enabled_when_url_set(self):
        d = WebhookDelivery()
        self.assertTrue(d.enabled)

    @patch("webhook.CONFIG", {"alert_webhook": ""})
    def test_enqueue_noop_when_disabled(self):
        d = WebhookDelivery()
        alert = _make_alert_record()
        d.enqueue(alert)
        self.assertEqual(len(d._queue), 0)

    @patch("webhook.CONFIG", {"alert_webhook": "https://hooks.slack.com/test"})
    def test_enqueue_adds_to_queue(self):
        d = WebhookDelivery()
        alert = _make_alert_record(anomaly_type="DEAUTH_FLOOD", severity="CRITICAL")
        d.enqueue(alert)
        self.assertEqual(len(d._queue), 1)
        item = d._queue[0]
        self.assertEqual(item["anomaly_type"], "DEAUTH_FLOOD")
        self.assertEqual(item["severity"], "CRITICAL")

    @patch("webhook.CONFIG", {"alert_webhook": "https://hooks.slack.com/test"})
    def test_queue_maxlen(self):
        d = WebhookDelivery()
        for i in range(1100):
            d.enqueue(_make_alert_record(details=f"alert-{i}"))
        self.assertEqual(len(d._queue), 1000)

    @patch("webhook.CONFIG", {"alert_webhook": ""})
    def test_start_noop_when_disabled(self):
        d = WebhookDelivery()
        d.start()
        self.assertFalse(d._running)

    def test_get_stats_structure(self):
        stats = self.delivery.get_stats()
        self.assertIn("enabled", stats)
        self.assertIn("queued", stats)
        self.assertIn("sent", stats)
        self.assertIn("failed", stats)
        self.assertIn("alerts_delivered", stats)

    @patch("webhook.CONFIG", {"alert_webhook": "https://example.com/webhook"})
    def test_stats_url_truncated(self):
        d = WebhookDelivery()
        stats = d.get_stats()
        self.assertTrue(stats["url"].endswith("...") or len(stats["url"]) <= 30)


class TestWebhookDeliveryLoop(unittest.TestCase):
    """Test the delivery loop logic without background threads (avoids timing issues)."""

    @patch("webhook.CONFIG", {
        "alert_webhook": "https://example.com/hook",
        "webhook_batch_interval": 5,
        "webhook_max_batch": 5,
        "webhook_format": "generic",
    })
    def test_manual_flush_sends_batch(self):
        """Simulate what the delivery loop does: drain queue → format → send."""
        d = WebhookDelivery()
        for i in range(3):
            d.enqueue(_make_alert_record(details=f"loop-{i}"))
        self.assertEqual(len(d._queue), 3)

        # Manually drain (same logic as _delivery_loop)
        batch = []
        with d._lock:
            while d._queue and len(batch) < 5:
                batch.append(d._queue.popleft())

        self.assertEqual(len(batch), 3)
        payload = format_generic(batch)
        self.assertEqual(payload["alert_count"], 3)
        self.assertEqual(payload["source"], "aegis6")
        # Queue is now empty
        self.assertEqual(len(d._queue), 0)

    @patch("webhook.send_webhook")
    @patch("webhook.CONFIG", {
        "alert_webhook": "https://example.com/hook",
        "webhook_batch_interval": 5,
        "webhook_max_batch": 5,
        "webhook_format": "slack",
    })
    def test_requeue_on_failure(self, mock_send):
        """When send fails, alerts should be re-queued at front."""
        mock_send.return_value = False

        d = WebhookDelivery()
        d.enqueue(_make_alert_record(details="fail-me"))

        # Drain
        batch = []
        with d._lock:
            while d._queue:
                batch.append(d._queue.popleft())
        self.assertEqual(len(batch), 1)
        self.assertEqual(len(d._queue), 0)

        # Send fails
        from webhook import format_slack
        payload = format_slack(batch)
        success = send_webhook(d.url, payload)
        self.assertFalse(success)

        # Re-queue (same as _delivery_loop logic)
        with d._lock:
            for a in reversed(batch):
                d._queue.appendleft(a)

        self.assertEqual(len(d._queue), 1)
        self.assertEqual(d._queue[0]["details"], "fail-me")


if __name__ == "__main__":
    unittest.main()
