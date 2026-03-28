"""
Aegis-6 Notification Delivery
Webhook (ntfy/Slack/Discord) and audio alerts.
Called by state.emit_alert() via registered callback.
"""

import os
import time
import threading
import logging
from queue import Queue, Empty
from typing import Optional

logger = logging.getLogger(__name__)


# ── Lazy imports (avoid blocking startup) ─────────────────────────
_requests = None


def _get_requests():
    global _requests
    if _requests is None:
        try:
            import requests
            _requests = requests
        except ImportError:
            logger.debug("requests not available — webhook disabled")
    return _requests


# ── Audio backend detection ───────────────────────────────────────
# FIX #2/#3: Use explicit _audio_probed flag instead of False sentinel.
_playsound_func = None
_audio_probed = False
_playsound_lock = threading.Lock()


def _get_playsound():
    """
    Try multiple audio backends in order of preference.
    Probes once, caches result. Returns callable or None.
    """
    global _playsound_func, _audio_probed

    if _audio_probed:
        return _playsound_func

    with _playsound_lock:
        if _audio_probed:
            return _playsound_func

        # Try 1: subprocess aplay (Linux, no deps)
        import subprocess
        try:
            subprocess.run(["which", "aplay"], capture_output=True, check=True)
            def _play_aplay(path):
                subprocess.Popen(["aplay", "-q", path],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _playsound_func = _play_aplay
            logger.info("Audio backend: aplay")
            _audio_probed = True
            return _playsound_func
        except Exception as e:
            logger.error(f"Failed to initialize aplay audio backend: {e}")

        # Try 2: subprocess paplay (PulseAudio)
        try:
            subprocess.run(["which", "paplay"], capture_output=True, check=True)
            def _play_paplay(path):
                subprocess.Popen(["paplay", path],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _playsound_func = _play_paplay
            logger.info("Audio backend: paplay (PulseAudio)")
            _audio_probed = True
            return _playsound_func
        except Exception as e:
            logger.error(f"Failed to initialize paplay audio backend: {e}")

        # Try 3: pygame.mixer
        try:
            import pygame
            pygame.mixer.init()
            def _play_pygame(path):
                pygame.mixer.Sound(path).play()
            _playsound_func = _play_pygame
            logger.info("Audio backend: pygame")
            _audio_probed = True
            return _playsound_func
        except Exception as e:
            logger.error(f"Failed to initialize pygame audio backend: {e}")

        _audio_probed = True
        logger.debug("No audio backend available — audio alerts disabled")
        return None


# ── Sound file mapping ────────────────────────────────────────────

SOUND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sounds")

SEVERITY_SOUNDS = {
    "CRITICAL": "critical.wav",
    "HIGH": "high.wav",
    "MEDIUM": "medium.wav",
    "LOW": "low.wav",
}

ANOMALY_SOUNDS = {
    "EVIL_TWIN": "evil_twin.wav",
    "DEAUTH_FLOOD": "deauth.wav",
    "KARMA_ATTACK": "karma.wav",
    "DISTRIBUTED_BURST": "burst.wav",
}

# FIX #7: Warn at import time if sounds dir is missing
if not os.path.isdir(SOUND_DIR):
    logger.debug(f"Sound directory not found: {SOUND_DIR} — audio alerts will use fallback")


# ══════════════════════════════════════════════════════════════════
#  Webhook Delivery — single background thread with queue
# ══════════════════════════════════════════════════════════════════
# FIX #1: Replaced thread-per-webhook with a bounded delivery queue
# and a single persistent worker thread. Prevents thread storms
# during alert bursts.

_webhook_queue: Queue = Queue(maxsize=200)
_webhook_thread_started = False
_webhook_lock = threading.Lock()

MAX_RETRIES = 2
RETRY_DELAY = 3.0  # seconds


def _webhook_worker():
    """Single persistent thread that drains the webhook delivery queue."""
    while True:
        try:
            item = _webhook_queue.get(timeout=30)
        except Empty:
            continue

        url, anomaly_type, bssid, severity, details = item

        requests = _get_requests()
        if not requests:
            continue

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                if "ntfy" in url:
                    _send_ntfy(requests, url, anomaly_type, bssid, severity, details)
                elif "hooks.slack.com" in url:
                    _send_slack(requests, url, anomaly_type, bssid, severity, details)
                elif "discord.com/api/webhooks" in url:
                    _send_discord(requests, url, anomaly_type, bssid, severity, details)
                else:
                    _send_generic(requests, url, anomaly_type, bssid, severity, details)
                break  # Success
            except Exception as e:
                if attempt < MAX_RETRIES:
                    logger.debug(f"Webhook attempt {attempt} failed: {e} — retrying in {RETRY_DELAY}s")
                    time.sleep(RETRY_DELAY)
                else:
                    logger.warning(f"Webhook delivery failed after {MAX_RETRIES} attempts: {e}")


def _ensure_webhook_thread():
    """Start the webhook worker thread once (lazy)."""
    global _webhook_thread_started
    if _webhook_thread_started:
        return
    with _webhook_lock:
        if _webhook_thread_started:
            return
        t = threading.Thread(target=_webhook_worker, daemon=True, name="WebhookWorker")
        t.start()
        _webhook_thread_started = True


def send_webhook(anomaly_type: str, bssid: str, severity: str,
                 details: str, config: dict):
    """
    Queue an alert for webhook delivery.
    FIX #1: No longer spawns a thread per alert.
    FIX #4: Worker thread retries on failure.
    """
    url = config.get("alert_webhook")
    if not url:
        return

    # Validate webhook URL scheme (prevent SSRF to internal services)
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            logger.warning(f"Webhook rejected: invalid scheme '{parsed.scheme}'")
            return
        # Block common internal/private ranges
        host = parsed.hostname or ''
        if host in ('localhost', '127.0.0.1', '::1', '0.0.0.0') or host.startswith('169.254.'):
            logger.warning(f"Webhook rejected: private/localhost URL")
            return
    except Exception:
        logger.warning("Webhook rejected: malformed URL")
        return

    _ensure_webhook_thread()

    try:
        _webhook_queue.put_nowait((url, anomaly_type, bssid, severity, details))
    except Exception:
        logger.debug("Webhook queue full — dropping alert")


# ── Webhook senders ───────────────────────────────────────────────

def _send_ntfy(requests, url, anomaly_type, bssid, severity, details):
    """ntfy.sh — simple topic-based push notifications."""
    priority_map = {"CRITICAL": "5", "HIGH": "4", "MEDIUM": "3", "LOW": "2"}
    tag_map = {"CRITICAL": "rotating_light", "HIGH": "warning",
               "MEDIUM": "eyes", "LOW": "information_source"}

    requests.post(url, data=f"[{severity}] {anomaly_type}\n{bssid}\n{details}",
                  headers={
                      "Title": f"Aegis-6: {anomaly_type}",
                      "Priority": priority_map.get(severity, "3"),
                      "Tags": tag_map.get(severity, "bell"),
                  }, timeout=10)


def _send_slack(requests, url, anomaly_type, bssid, severity, details):
    """Slack incoming webhook."""
    color_map = {"CRITICAL": "#FF0000", "HIGH": "#FF6600",
                 "MEDIUM": "#FFCC00", "LOW": "#36A64F"}
    requests.post(url, json={
        "attachments": [{
            "color": color_map.get(severity, "#808080"),
            "title": f"Aegis-6: {anomaly_type}",
            "fields": [
                {"title": "Severity", "value": severity, "short": True},
                {"title": "BSSID", "value": bssid, "short": True},
                {"title": "Details", "value": details or "—"},
            ],
        }]
    }, timeout=10)


def _send_discord(requests, url, anomaly_type, bssid, severity, details):
    """Discord webhook."""
    color_map = {"CRITICAL": 0xFF0000, "HIGH": 0xFF6600,
                 "MEDIUM": 0xFFCC00, "LOW": 0x36A64F}
    requests.post(url, json={
        # FIX #5: Include username so it's identifiable in channels
        "username": "Aegis-6",
        "embeds": [{
            "title": f"Aegis-6: {anomaly_type}",
            "color": color_map.get(severity, 0x808080),
            "fields": [
                {"name": "Severity", "value": severity, "inline": True},
                {"name": "BSSID", "value": bssid, "inline": True},
                {"name": "Details", "value": details or "—"},
            ],
        }]
    }, timeout=10)


def _send_generic(requests, url, anomaly_type, bssid, severity, details):
    """Generic JSON POST for any endpoint."""
    requests.post(url, json={
        "source": "aegis6",
        "anomaly_type": anomaly_type,
        "bssid": bssid,
        "severity": severity,
        "details": details,
    }, timeout=10)


# ══════════════════════════════════════════════════════════════════
#  Audio Alerts
# ══════════════════════════════════════════════════════════════════

# FIX #8: Minimum gap between audio plays to avoid overlapping sounds
_last_audio_time = 0.0
_audio_lock = threading.Lock()
AUDIO_MIN_GAP = 2.0  # seconds


def play_alert_sound(anomaly_type: str, severity: str, config: dict):
    """
    Play an audio alert if enabled in config.
    Looks for anomaly-specific sound first, falls back to severity-based.
    Non-blocking — plays in background.
    """
    global _last_audio_time

    if not config.get("audio_alerts", False):
        return

    # FIX #8: Rate limit audio to avoid overlapping sounds
    now = time.time()
    with _audio_lock:
        if now - _last_audio_time < AUDIO_MIN_GAP:
            return
        _last_audio_time = now

    play = _get_playsound()
    if not play:
        return

    # Pick sound file: anomaly-specific → severity → fallback
    filename = ANOMALY_SOUNDS.get(anomaly_type)
    if not filename or not os.path.exists(os.path.join(SOUND_DIR, filename)):
        filename = SEVERITY_SOUNDS.get(severity, "medium.wav")

    filepath = os.path.join(SOUND_DIR, filename)
    if not os.path.exists(filepath):
        # Last resort: any .wav in sounds/
        wavs = [f for f in os.listdir(SOUND_DIR) if f.endswith(".wav")] if os.path.isdir(SOUND_DIR) else []
        if wavs:
            filepath = os.path.join(SOUND_DIR, wavs[0])
        else:
            return

    try:
        threading.Thread(target=play, args=(filepath,), daemon=True).start()
    except Exception as e:
        logger.debug(f"Audio alert failed: {e}")


# ══════════════════════════════════════════════════════════════════
#  Unified Dispatch (called from state.emit_alert via callback)
# ══════════════════════════════════════════════════════════════════

def dispatch_alert(anomaly_type: str, bssid: str, severity: str,
                   details: str, config: dict):
    """
    Single entry point for all notification channels.
    Called by state.emit_alert() after cooldown passes.
    """
    send_webhook(anomaly_type, bssid, severity, details, config)
    play_alert_sound(anomaly_type, severity, config)