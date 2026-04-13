"""
Aegis-6 Handlers Shared State
Consolidates common alert throttling and tracking shared between multiple handlers.
"""

import logging
import queue
from config import CONFIG, typed_config
from state import state
from utils.throttle import AlertThrottler

logger = logging.getLogger(__name__)

# ── AirSnitch alert throttling (shared by beacon.py, pipeline.py, mgmt.py, data.py) ──
# Prevents alert flooding: one alert per (detector, MAC) per cooldown period.
tc = typed_config()
_AIRSNITCH_ALERT_COOLDOWN = tc.airsnitch.alert_cooldown
_AIRSNITCH_ALERT_MAX_SIZE = tc.airsnitch.cache_max_size
_airsnitch_throttler = AlertThrottler(default_window=_AIRSNITCH_ALERT_COOLDOWN)

# Backward-compat: tests and pipeline.py import this dict directly
_airsnitch_last_alert = _airsnitch_throttler._last_fired


def airsnitch_throttled(detector: str, mac: str, timestamp: float) -> bool:
    """Return True if this alert should be suppressed (too recent).

    Thread-safe. Shared across all handler modules for consistent alert throttling.
    Internally uses AlertThrottler for rate limiting.
    """
    key = f"{detector}:{mac}"
    if _airsnitch_throttler.should_suppress(key, window=_AIRSNITCH_ALERT_COOLDOWN, now=timestamp):
        return True
    _airsnitch_throttler.record(key, now=timestamp)
    return False


def prune_airsnitch_throttle_cache(now: float | None = None):
    """Remove stale entries from AirSnitch throttle cache. Called by memory_pruner."""
    # Prune entries using the configured max_size. Keep the oldest max_size entries.
    _airsnitch_throttler.prune(max_age=_AIRSNITCH_ALERT_COOLDOWN)


def enqueue_alert_nowait(alert, anomaly_name: str = "UNKNOWN"):
    """Non-blocking alert enqueue. Drops oldest if queue is full.

    Shared across all handler modules to avoid duplicating queue.Full handling.
    """
    try:
        state.alert_queue.put_nowait(alert)
    except queue.Full:
        # Rate-limited logging — counter is on state to avoid per-module tracking
        state._alert_queue_full_count += 1
        if state._alert_queue_full_count <= 1 or state._alert_queue_full_count % 100 == 0:
            logger.warning("Alert queue full (%s, dropped %d so far)",
                           anomaly_name, state._alert_queue_full_count)
        try:
            state.alert_queue.get_nowait()
            state.alert_queue.put_nowait(alert)
        except queue.Empty as e:
            logger.debug(f"Alert queue remains full after attempting drop-oldest: {e}")
