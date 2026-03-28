"""
Aegis-6 Alert Deduplication & Grouping

Collapses repeated alerts into grouped summaries instead of flooding.
Tracks alert frequency per (anomaly_type, bssid) and emits grouped
summaries like "EVIL_TWIN on AA:BB:CC:DD:EE:01 — seen 12 times in last 5m".

Usage:
    from alert_dedup import AlertDeduplicator, alert_dedup

    # Instead of directly emitting:
    alert_dedup.record(anomaly_type, bssid, severity, details)

    # Periodically flush grouped alerts:
    grouped = alert_dedup.flush()
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import List, Dict, Optional

from config import CONFIG

logger = logging.getLogger(__name__)

DEFAULT_GROUP_WINDOW = 300      # 5 minutes
DEFAULT_MIN_GROUP_SIZE = 3      # min occurrences before grouping
DEFAULT_FLUSH_INTERVAL = 60     # seconds between flushes


class AlertGroup:
    """Tracks a group of identical alerts."""
    __slots__ = ("anomaly_type", "bssid", "severity", "first_seen",
                 "last_seen", "count", "details_samples", "max_severity")

    SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    def __init__(self, anomaly_type: str, bssid: str, severity: str,
                 details: str, timestamp: float):
        self.anomaly_type = anomaly_type
        self.bssid = bssid
        self.severity = severity
        self.max_severity = severity
        self.first_seen = timestamp
        self.last_seen = timestamp
        self.count = 1
        self.details_samples: deque = deque(maxlen=5)
        if details:
            self.details_samples.append(details)

    def add(self, severity: str, details: str, timestamp: float):
        self.count += 1
        self.last_seen = timestamp
        if self.SEVERITY_RANK.get(severity, 0) > self.SEVERITY_RANK.get(self.max_severity, 0):
            self.max_severity = severity
        if details and details not in self.details_samples:
            self.details_samples.append(details)

    @property
    def duration_sec(self) -> float:
        return self.last_seen - self.first_seen

    def to_dict(self) -> dict:
        return {
            "anomaly_type": self.anomaly_type,
            "bssid": self.bssid,
            "severity": self.max_severity,
            "count": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_sec": round(self.duration_sec, 1),
            "details_samples": list(self.details_samples),
            "summary": self._summary(),
        }

    def _summary(self) -> str:
        dur = self.duration_sec
        if dur < 60:
            time_str = f"{dur:.0f}s"
        else:
            time_str = f"{dur / 60:.1f}m"
        return (f"{self.anomaly_type} on {self.bssid} — "
                f"seen {self.count} times in last {time_str}")


class AlertDeduplicator:
    """Deduplicates and groups repeated alerts."""

    def __init__(self):
        self._groups: Dict[tuple, AlertGroup] = {}
        self._lock = threading.Lock()
        self._total_recorded = 0
        self._total_grouped = 0
        self._total_flushed = 0

    def record(self, anomaly_type: str, bssid: str, severity: str,
               details: str = "", timestamp: float = None) -> bool:
        """
        Record an alert occurrence. Returns True if this is a new (ungrouped)
        alert, False if it was absorbed into an existing group.
        """
        if timestamp is None:
            timestamp = time.time()

        key = (anomaly_type, bssid)
        window = CONFIG.get("alert_group_window", DEFAULT_GROUP_WINDOW)

        with self._lock:
            self._total_recorded += 1

            if key in self._groups:
                group = self._groups[key]
                # If the group is stale (older than window), start fresh
                if timestamp - group.first_seen > window:
                    self._groups[key] = AlertGroup(
                        anomaly_type, bssid, severity, details, timestamp)
                    return True
                else:
                    group.add(severity, details, timestamp)
                    self._total_grouped += 1
                    return False
            else:
                self._groups[key] = AlertGroup(
                    anomaly_type, bssid, severity, details, timestamp)
                return True

    def flush(self, min_count: int = None) -> List[dict]:
        """
        Return all groups with count >= min_count, then clear them.
        Groups below min_count are kept for further accumulation.
        """
        if min_count is None:
            min_count = CONFIG.get("alert_group_min_size", DEFAULT_MIN_GROUP_SIZE)

        now = time.time()
        window = CONFIG.get("alert_group_window", DEFAULT_GROUP_WINDOW)
        flushed = []

        with self._lock:
            stale_keys = []
            for key, group in self._groups.items():
                # Flush if group has enough alerts OR if group is stale
                if group.count >= min_count or (now - group.last_seen > window):
                    if group.count >= 2:  # Only report groups with 2+ occurrences
                        flushed.append(group.to_dict())
                    stale_keys.append(key)

            for key in stale_keys:
                del self._groups[key]

            self._total_flushed += len(flushed)

        return flushed

    def get_active_groups(self) -> List[dict]:
        """Return current active groups without flushing."""
        with self._lock:
            return [g.to_dict() for g in self._groups.values() if g.count >= 2]

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "active_groups": len(self._groups),
                "total_recorded": self._total_recorded,
                "total_grouped": self._total_grouped,
                "total_flushed": self._total_flushed,
                "dedup_ratio": (self._total_grouped / max(self._total_recorded, 1)),
            }

    def clear(self):
        with self._lock:
            self._groups.clear()


# Module-level singleton
alert_dedup = AlertDeduplicator()
