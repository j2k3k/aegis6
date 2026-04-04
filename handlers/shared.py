"""
Aegis-6 Handlers Shared State
Consolidates common alert throttling and tracking shared between multiple handlers.
"""

import logging
import queue
import threading
from config import CONFIG, typed_config
from state import state

logger = logging.getLogger(__name__)

# ── AirSnitch alert throttling (shared by beacon.py, pipeline.py, mgmt.py, data.py) ──
# Prevents alert flooding: one alert per (detector, MAC) per cooldown period.
tc = typed_config()
_AIRSNITCH_ALERT_COOLDOWN = tc.airsnitch.alert_cooldown
_AIRSNITCH_ALERT_MAX_SIZE = tc.airsnitch.cache_max_size
_airsnitch_last_alert: dict = {}  # (detector_name, mac) → timestamp
_airsnitch_lock = threading.Lock()


def airsnitch_throttled(detector: str, mac: str, timestamp: float) -> bool:
    """Return True if this alert should be suppressed (too recent).

    Thread-safe. Shared across all handler modules for consistent alert throttling.
    """
    key = (detector, mac)
    with _airsnitch_lock:
        last = _airsnitch_last_alert.get(key, 0)
        if timestamp - last < _AIRSNITCH_ALERT_COOLDOWN:
            return True
        _airsnitch_last_alert[key] = timestamp
        # Evict oldest entries if cache grows too large
        if len(_airsnitch_last_alert) > _AIRSNITCH_ALERT_MAX_SIZE:
            import time
            cutoff = time.time() - 300  # 5 minute window
            stale = [k for k, t in _airsnitch_last_alert.items() if t < cutoff]
            for k in stale:
                del _airsnitch_last_alert[k]
    return False


def prune_airsnitch_throttle_cache(now: float = None):
    """Remove stale entries from _airsnitch_last_alert. Called by memory_pruner."""
    import time
    if now is None:
        now = time.time()
    with _airsnitch_lock:
        # Prune entries older than one cooldown period for more aggressive cleanup
        cutoff = now - _AIRSNITCH_ALERT_COOLDOWN
        stale = [k for k, ts in _airsnitch_last_alert.items() if ts < cutoff]
        for k in stale:
            del _airsnitch_last_alert[k]
        # If still above 500 entries, keep only the 500 most recent
        if len(_airsnitch_last_alert) > 500:
            sorted_entries = sorted(_airsnitch_last_alert.items(), key=lambda x: x[1])
            excess = sorted_entries[:-500]
            for k, _ in excess:
                del _airsnitch_last_alert[k]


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
        except queue.Empty:
            pass
