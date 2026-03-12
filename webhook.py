"""
Aegis-6 Alert Webhook Delivery

Sends alert notifications to configured webhook URLs (Slack, Discord, Teams, generic).
Runs in a background thread, draining from state.alert_queue.

Config (aegis6.yaml):
    alert_webhook: "https://hooks.slack.com/services/T.../B.../xxx"
    webhook_format: "slack"   # slack | discord | teams | generic
    webhook_batch_interval: 5  # seconds between webhook flushes
    webhook_max_batch: 10      # max alerts per webhook POST
"""

import json
import time
import logging
import threading
import urllib.request
import urllib.error
from typing import Optional, List, Dict
from collections import deque

from config import CONFIG
from models import AlertRecord

logger = logging.getLogger("aegis6.webhook")


# ── Severity → color mapping for rich embeds ──────────────────────
SEVERITY_COLORS = {
    "CRITICAL": "#FF0000",
    "HIGH":     "#FF6600",
    "MEDIUM":   "#FFAA00",
    "LOW":      "#00AAFF",
    "INFO":     "#888888",
}

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
}


def format_slack(alerts: List[dict]) -> dict:
    """Format alerts as a Slack incoming webhook payload."""
    blocks = []
    for a in alerts:
        emoji = SEVERITY_EMOJI.get(a["severity"], "⚪")
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    f"{emoji} *[{a['severity']}] {a['anomaly_type']}*\n"
                    f"BSSID: `{a['bssid']}`\n"
                    f"{a.get('details', '')}"
                ),
            },
        })
    return {
        "text": f"Aegis-6: {len(alerts)} alert(s) detected",
        "blocks": blocks[:50],  # Slack limit
    }


def format_discord(alerts: List[dict]) -> dict:
    """Format alerts as a Discord webhook payload."""
    embeds = []
    for a in alerts:
        color_hex = SEVERITY_COLORS.get(a["severity"], "#888888")
        color_int = int(color_hex.lstrip("#"), 16)
        embeds.append({
            "title": f"[{a['severity']}] {a['anomaly_type']}",
            "description": a.get("details", ""),
            "color": color_int,
            "fields": [
                {"name": "BSSID", "value": f"`{a['bssid']}`", "inline": True},
            ],
        })
    return {
        "content": f"**Aegis-6**: {len(alerts)} alert(s)",
        "embeds": embeds[:10],  # Discord limit
    }


def format_teams(alerts: List[dict]) -> dict:
    """Format alerts as a Microsoft Teams webhook payload."""
    facts = []
    for a in alerts:
        emoji = SEVERITY_EMOJI.get(a["severity"], "")
        facts.append({
            "name": f"{emoji} {a['anomaly_type']} ({a['severity']})",
            "value": f"BSSID: {a['bssid']} — {a.get('details', '')}",
        })
    return {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "summary": f"Aegis-6: {len(alerts)} alerts",
        "themeColor": SEVERITY_COLORS.get(
            alerts[0]["severity"] if alerts else "INFO", "#888888"
        ).lstrip("#"),
        "title": f"Aegis-6 Alert ({len(alerts)})",
        "sections": [{"facts": facts[:20]}],
    }


def format_generic(alerts: List[dict]) -> dict:
    """Format as generic JSON payload."""
    return {
        "source": "aegis6",
        "alert_count": len(alerts),
        "timestamp": time.time(),
        "alerts": alerts,
    }


FORMATTERS = {
    "slack": format_slack,
    "discord": format_discord,
    "teams": format_teams,
    "generic": format_generic,
}


def send_webhook(url: str, payload: dict, timeout: int = 10) -> bool:
    """POST JSON payload to webhook URL. Returns True on success."""
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status < 300
    except urllib.error.HTTPError as e:
        logger.warning(f"Webhook HTTP error {e.code}: {e.reason}")
        return False
    except Exception as e:
        logger.warning(f"Webhook delivery failed: {e}")
        return False


class WebhookDelivery:
    """
    Background thread that batches alerts and delivers them via webhook.
    Thread-safe — alerts are pushed via enqueue().
    """

    def __init__(self):
        self._queue: deque = deque(maxlen=1000)
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._stats = {"sent": 0, "failed": 0, "alerts_delivered": 0}

    @property
    def url(self) -> str:
        return CONFIG.get("alert_webhook", "") or ""

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def enqueue(self, alert: AlertRecord):
        """Thread-safe enqueue of an alert for webhook delivery."""
        if not self.enabled:
            return
        with self._lock:
            self._queue.append({
                "timestamp": alert.timestamp,
                "bssid": alert.bssid,
                "anomaly_type": alert.anomaly_type,
                "severity": alert.severity,
                "details": alert.details,
            })

    def start(self):
        """Start the background delivery thread."""
        if not self.enabled:
            logger.info("No webhook URL configured — webhook delivery disabled")
            return
        if self._running:
            return

        self._running = True
        self._thread = threading.Thread(
            target=self._delivery_loop,
            daemon=True,
            name="webhook-delivery",
        )
        self._thread.start()
        logger.info(f"Webhook delivery started → {self.url}")

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)

    def _delivery_loop(self):
        """Periodically flush queued alerts to webhook."""
        from state import state
        interval = CONFIG.get("webhook_batch_interval", 5)
        max_batch = CONFIG.get("webhook_max_batch", 10)
        fmt = CONFIG.get("webhook_format", "generic")
        formatter = FORMATTERS.get(fmt, format_generic)

        while self._running and not state.shutdown.is_set():
            try:
                batch = []
                with self._lock:
                    while self._queue and len(batch) < max_batch:
                        batch.append(self._queue.popleft())

                if batch:
                    payload = formatter(batch)
                    success = send_webhook(self.url, payload)
                    if success:
                        self._stats["sent"] += 1
                        self._stats["alerts_delivered"] += len(batch)
                        logger.debug(f"Webhook delivered {len(batch)} alerts")
                    else:
                        self._stats["failed"] += 1
                        # Re-queue failed alerts (at front)
                        with self._lock:
                            for a in reversed(batch):
                                self._queue.appendleft(a)

            except Exception as e:
                logger.error(f"Webhook delivery error: {e}")

            state.shutdown.wait(interval)

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "enabled": self.enabled,
                "url": self.url[:30] + "..." if len(self.url) > 30 else self.url,
                "queued": len(self._queue),
                **self._stats,
            }


# Module-level singleton
webhook = WebhookDelivery()
