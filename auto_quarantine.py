"""
Aegis-6 Auto-Quarantine Watch List

After a BSSID triggers N+ alerts, auto-adds it to a watch list with
lower detection thresholds and enhanced scrutiny. The watch list persists
in state and can be exported/reviewed via API.

Usage:
    from auto_quarantine import AutoQuarantine, quarantine

    # Register as alert callback:
    state._alert_callbacks.append(quarantine.on_alert)

    # Check if a device is quarantined:
    if quarantine.is_quarantined(bssid):
        # Apply stricter thresholds
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Dict, List, Optional, Set

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)

DEFAULT_QUARANTINE_THRESHOLD = 5    # alerts to auto-quarantine
DEFAULT_QUARANTINE_WINDOW = 300     # seconds to count alerts in
DEFAULT_QUARANTINE_DURATION = 3600  # how long quarantine lasts (seconds)
DEFAULT_THRESHOLD_MULTIPLIER = 0.5  # lower thresholds by 50% for quarantined devices


class QuarantineEntry:
    """A single quarantined device."""
    __slots__ = ("bssid", "quarantined_at", "expires_at", "reason",
                 "alert_count", "alert_types", "manual")

    def __init__(self, bssid: str, reason: str, alert_count: int,
                 alert_types: Set[str], duration: float, manual: bool = False):
        self.bssid = bssid
        self.quarantined_at = time.time()
        self.expires_at = self.quarantined_at + duration
        self.reason = reason
        self.alert_count = alert_count
        self.alert_types = alert_types
        self.manual = manual

    @property
    def expired(self) -> bool:
        return not self.manual and time.time() > self.expires_at

    @property
    def remaining_sec(self) -> float:
        if self.manual:
            return float("inf")
        return max(0, self.expires_at - time.time())

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "quarantined_at": self.quarantined_at,
            "expires_at": self.expires_at if not self.manual else None,
            "remaining_sec": round(self.remaining_sec, 1) if not self.manual else None,
            "reason": self.reason,
            "alert_count": self.alert_count,
            "alert_types": sorted(self.alert_types),
            "manual": self.manual,
        }


class AutoQuarantine:
    """Auto-quarantine watch list for suspicious devices."""

    def __init__(self):
        # bssid → deque of (timestamp, anomaly_type)
        self._alert_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        self._quarantined: Dict[str, QuarantineEntry] = {}
        self._lock = threading.Lock()
        self._total_auto_quarantined = 0
        self._total_manual_quarantined = 0

    def on_alert(self, anomaly_type: str, bssid: str, severity: str,
                 details: str = ""):
        """Alert callback — tracks frequency and auto-quarantines if threshold hit."""
        if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
            return
        if severity == "LOW":
            return

        now = time.time()
        threshold = CONFIG.get("quarantine_threshold", DEFAULT_QUARANTINE_THRESHOLD)
        window = CONFIG.get("quarantine_window", DEFAULT_QUARANTINE_WINDOW)
        duration = CONFIG.get("quarantine_duration", DEFAULT_QUARANTINE_DURATION)

        with self._lock:
            self._alert_history[bssid].append((now, anomaly_type))

            # Already quarantined? Update alert count
            if bssid in self._quarantined:
                entry = self._quarantined[bssid]
                entry.alert_count += 1
                entry.alert_types.add(anomaly_type)
                # Extend expiry on continued alerts
                if not entry.manual:
                    entry.expires_at = max(entry.expires_at, now + duration)
                return

            # Count recent alerts
            cutoff = now - window
            recent = [(t, at) for t, at in self._alert_history[bssid] if t >= cutoff]

            if len(recent) >= threshold:
                alert_types = set(at for _, at in recent)
                reason = (f"Auto-quarantined: {len(recent)} alerts in "
                          f"{window}s ({', '.join(sorted(alert_types))})")

                self._quarantined[bssid] = QuarantineEntry(
                    bssid=bssid, reason=reason, alert_count=len(recent),
                    alert_types=alert_types, duration=duration)
                self._total_auto_quarantined += 1

                logger.warning(f"Device quarantined: {bssid} — {reason}")

                # Emit quarantine alert
                state.emit_alert(
                    anomaly_type="DEVICE_QUARANTINED",
                    bssid=bssid,
                    severity="HIGH",
                    details=reason,
                    cooldown=duration,
                )

    def quarantine_manual(self, bssid: str, reason: str = "Manual quarantine"):
        """Manually quarantine a device (no auto-expiry)."""
        with self._lock:
            self._quarantined[bssid] = QuarantineEntry(
                bssid=bssid, reason=reason, alert_count=0,
                alert_types=set(), duration=0, manual=True)
            self._total_manual_quarantined += 1
        logger.info(f"Manual quarantine: {bssid} — {reason}")

    def unquarantine(self, bssid: str) -> bool:
        """Remove a device from quarantine."""
        with self._lock:
            if bssid in self._quarantined:
                del self._quarantined[bssid]
                logger.info(f"Device unquarantined: {bssid}")
                return True
        return False

    def is_quarantined(self, bssid: str) -> bool:
        """Check if a device is currently quarantined."""
        with self._lock:
            entry = self._quarantined.get(bssid)
            if entry is None:
                return False
            if entry.expired:
                del self._quarantined[bssid]
                return False
            return True

    def get_threshold_multiplier(self, bssid: str) -> float:
        """
        Return threshold multiplier for a device.
        1.0 = normal, <1.0 = stricter (quarantined).
        """
        if self.is_quarantined(bssid):
            return CONFIG.get("quarantine_threshold_multiplier",
                              DEFAULT_THRESHOLD_MULTIPLIER)
        return 1.0

    def get_quarantined(self) -> List[dict]:
        """Return all currently quarantined devices."""
        self._prune_expired()
        with self._lock:
            return [e.to_dict() for e in self._quarantined.values()]

    def _prune_expired(self):
        """Remove expired quarantine entries."""
        with self._lock:
            expired = [b for b, e in self._quarantined.items() if e.expired]
            for b in expired:
                del self._quarantined[b]
                logger.debug(f"Quarantine expired: {b}")

    def prune_history(self, max_age: float = None):
        """Remove stale alert history entries."""
        if max_age is None:
            max_age = CONFIG.get("quarantine_window", DEFAULT_QUARANTINE_WINDOW) * 5

        cutoff = time.time() - max_age
        with self._lock:
            stale = []
            for bssid, history in self._alert_history.items():
                while history and history[0][0] < cutoff:
                    history.popleft()
                if not history:
                    stale.append(bssid)
            for b in stale:
                del self._alert_history[b]

    def get_stats(self) -> dict:
        self._prune_expired()
        with self._lock:
            return {
                "quarantined_count": len(self._quarantined),
                "tracked_devices": len(self._alert_history),
                "total_auto_quarantined": self._total_auto_quarantined,
                "total_manual_quarantined": self._total_manual_quarantined,
            }

    def clear(self):
        with self._lock:
            self._quarantined.clear()
            self._alert_history.clear()


# Module-level singleton
quarantine = AutoQuarantine()
