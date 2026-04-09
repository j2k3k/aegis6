"""Common handler utilities — shared validation, signal emission, and rate limiting.

Extracted from beacon.py, probe.py, and data.py to reduce duplication.
Each handler still owns its own logic; this module provides reusable building blocks.
"""
from __future__ import annotations

import time
import logging
from typing import Any, Optional

from state import state
from models import SignalRecord
from gps_handler import get_gps
from analysis import get_frequency_from_channel

logger = logging.getLogger(__name__)

# Broadcast / multicast MACs that should be ignored as source addresses
_INVALID_SOURCE_MACS = frozenset({
    "ff:ff:ff:ff:ff:ff",
    "00:00:00:00:00:00",
})


def validate_mac(mac: Optional[str]) -> bool:
    """Return True if MAC is a valid unicast source address."""
    if not mac or mac.lower() in _INVALID_SOURCE_MACS:
        return False
    return True


def emit_signal(
    bssid: str,
    ssid: str,
    signal_dbm: int,
    channel: int,
    frame_type: str,
    timestamp: float,
    *,
    vendor: str = "",
    he_capable: bool = False,
    security: str = "",
    device_type: str = "WIFI",
    is_randomized_mac: bool = False,
    anomaly_type: str = "",
    jitter_ms: float = 0,
    entropy: float = 0,
    dist_ft: float = 0,
) -> None:
    """Create a SignalRecord and enqueue it for database + dashboard emission.

    Consolidates the pattern repeated in beacon.py, probe.py, and data.py.
    """
    gps = get_gps()
    record = SignalRecord(
        timestamp=timestamp,
        bssid=bssid,
        ssid=ssid,
        vendor=vendor,
        signal_dbm=signal_dbm,
        dist_ft=dist_ft,
        jitter_ms=jitter_ms,
        entropy=entropy,
        anomaly_type=anomaly_type or frame_type,
        lat=gps.get('lat'),
        lon=gps.get('lon'),
        channel=channel,
        frequency=get_frequency_from_channel(channel),
        frame_type=frame_type,
        he_capable=he_capable,
        security=security,
        device_type=device_type,
        is_randomized_mac=is_randomized_mac,
    )
    state.signal_queue.put(record)


class RateLimiter:
    """Simple per-key rate limiter.

    Used by handlers to prevent flood of alerts or engine calls for the same BSSID.

    Thread safety: relies on CPython GIL for dict atomicity. Worst-case race
    allows one extra event through — acceptable for rate limiting.

    Example:
        limiter = RateLimiter(interval=5.0)
        if limiter.allow("aa:bb:cc:dd:ee:ff"):
            # process
    """

    def __init__(self, interval: float = 5.0):
        self._interval = interval
        self._last: dict[str, float] = {}

    def allow(self, key: str) -> bool:
        """Return True if at least ``interval`` seconds have passed since last allow."""
        now = time.time()
        last = self._last.get(key, 0)
        if now - last >= self._interval:
            self._last[key] = now
            return True
        return False

    def prune(self, max_age: float = 300.0) -> int:
        """Remove entries older than max_age. Returns count removed."""
        now = time.time()
        stale = [k for k, t in self._last.items() if now - t > max_age]
        for k in stale:
            del self._last[k]
        return len(stale)
