"""
Alert throttling utility.

Provides AlertThrottler for rate-limiting alerts by key (e.g., detector+MAC, BSSID+type).
Used by handlers/shared.py and other alert-emitting code to prevent flooding.

Thread-safe via internal lock.
"""

import time
import threading


class AlertThrottler:
    """Rate-limits alerts by key within a configured window.

    Tracks the last time each key fired and suppresses duplicate fires
    within the cooldown window. Thread-safe.

    Example:
        throttler = AlertThrottler(default_window=60.0)
        if throttler.should_suppress("detector_foo:mac_bar"):
            return  # Suppress this alert
        throttler.record("detector_foo:mac_bar")
        emit_alert(...)
    """

    def __init__(self, default_window: float = 60.0):
        """Initialize the throttler.

        Args:
            default_window: default cooldown window in seconds. Can be overridden
                           per call to should_suppress().
        """
        self._default_window = default_window
        self._last_fired: dict[str, float] = {}  # key → timestamp of last fire
        self._lock = threading.Lock()

    def should_suppress(self, key: str, window: float | None = None, now: float | None = None) -> bool:
        """Check if this key should be suppressed (fired recently).

        Args:
            key: identifier for this alert (e.g., "detector:mac", "bssid:type")
            window: cooldown window in seconds (defaults to self._default_window)
            now: current timestamp (defaults to time.time())

        Returns:
            True if this key fired within the window (suppress this alert).
            False if it's safe to fire (key is stale or new).
        """
        if window is None:
            window = self._default_window
        if now is None:
            now = time.time()

        with self._lock:
            last = self._last_fired.get(key, 0)
            if now - last < window:
                return True
        return False

    def record(self, key: str, now: float | None = None):
        """Record that this key fired now.

        Args:
            key: identifier for this alert
            now: current timestamp (defaults to time.time())
        """
        if now is None:
            now = time.time()
        with self._lock:
            self._last_fired[key] = now

    def prune(self, max_age: float = 3600):
        """Remove stale entries from throttle cache.

        Called periodically to clean up keys that haven't fired recently.
        Useful to prevent unbounded growth.

        Args:
            max_age: remove entries older than this (seconds, default 1 hour)
        """
        cutoff = time.time() - max_age
        with self._lock:
            stale = [k for k, t in self._last_fired.items() if t < cutoff]
            for k in stale:
                del self._last_fired[k]

    def clear(self):
        """Clear all throttle records."""
        with self._lock:
            self._last_fired.clear()

    def get_stats(self) -> dict:
        """Return throttler statistics."""
        with self._lock:
            return {
                "tracked_keys": len(self._last_fired),
                "default_window": self._default_window,
            }
