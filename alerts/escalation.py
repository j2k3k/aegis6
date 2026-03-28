"""
Aegis-6 Rate-Limited Alert Escalation

If the same BSSID triggers N+ alerts within a time window, escalate to
CRITICAL severity and emit a meta-alert. This catches sustained attacks
that individual detectors might only rate as HIGH.

Usage:
    from alert_escalation import AlertEscalator, alert_escalator

    # Register as alert callback:
    state._alert_callbacks.append(alert_escalator.on_alert)
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Optional

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)

DEFAULT_ESCALATION_THRESHOLD = 5    # alerts from same BSSID to trigger
DEFAULT_ESCALATION_WINDOW = 60      # seconds
DEFAULT_ESCALATION_COOLDOWN = 300   # seconds between escalation alerts for same BSSID


class AlertEscalator:
    """Monitors alert frequency per BSSID and escalates sustained attacks."""

    def __init__(self):
        # bssid → deque of (timestamp, anomaly_type, severity)
        self._history: dict = defaultdict(lambda: deque(maxlen=100))
        self._lock = threading.Lock()
        self._last_escalation: dict = {}  # bssid → timestamp
        self._total_escalations = 0

    def on_alert(self, anomaly_type: str, bssid: str, severity: str,
                 details: str = ""):
        """
        Alert callback. Tracks alert frequency and escalates if threshold hit.
        """
        if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
            return
        if severity == "LOW":
            return  # Don't count low-severity toward escalation

        now = time.time()
        threshold = CONFIG.get("escalation_threshold", DEFAULT_ESCALATION_THRESHOLD)
        window = CONFIG.get("escalation_window", DEFAULT_ESCALATION_WINDOW)
        cooldown = CONFIG.get("escalation_cooldown", DEFAULT_ESCALATION_COOLDOWN)

        with self._lock:
            history = self._history[bssid]
            history.append((now, anomaly_type, severity))

            # Count recent alerts within window
            cutoff = now - window
            recent = [(t, at, s) for t, at, s in history if t >= cutoff]

            if len(recent) >= threshold:
                # Check escalation cooldown
                last_esc = self._last_escalation.get(bssid, 0)
                if now - last_esc < cooldown:
                    return

                self._last_escalation[bssid] = now
                self._total_escalations += 1

                # Gather unique alert types
                unique_types = set(at for _, at, _ in recent)
                type_list = ", ".join(sorted(unique_types))

                details_str = (
                    f"Sustained attack: {len(recent)} alerts in {window}s "
                    f"({type_list})"
                )

                # Emit escalated meta-alert
                state.emit_alert(
                    anomaly_type="SUSTAINED_ATTACK",
                    bssid=bssid,
                    severity="CRITICAL",
                    details=details_str,
                    cooldown=cooldown,
                )
                logger.warning(f"Alert escalation: {bssid} — {details_str}")

    def prune(self, max_age: float = None):
        """Remove stale history entries."""
        if max_age is None:
            max_age = CONFIG.get("escalation_window", DEFAULT_ESCALATION_WINDOW) * 5

        cutoff = time.time() - max_age
        with self._lock:
            stale_keys = []
            for bssid, history in self._history.items():
                # Remove old entries
                while history and history[0][0] < cutoff:
                    history.popleft()
                if not history:
                    stale_keys.append(bssid)

            for key in stale_keys:
                del self._history[key]

            # Also prune escalation cooldowns
            esc_stale = [b for b, t in self._last_escalation.items()
                         if time.time() - t > max_age]
            for b in esc_stale:
                del self._last_escalation[b]

    def get_hot_devices(self, min_alerts: int = 3) -> list:
        """Return BSSIDs with high recent alert counts."""
        now = time.time()
        window = CONFIG.get("escalation_window", DEFAULT_ESCALATION_WINDOW)
        cutoff = now - window

        results = []
        with self._lock:
            for bssid, history in self._history.items():
                recent = [(t, at, s) for t, at, s in history if t >= cutoff]
                if len(recent) >= min_alerts:
                    unique_types = set(at for _, at, _ in recent)
                    max_sev = max((s for _, _, s in recent),
                                  key=lambda s: {"LOW": 0, "MEDIUM": 1,
                                                 "HIGH": 2, "CRITICAL": 3}.get(s, 0))
                    results.append({
                        "bssid": bssid,
                        "alert_count": len(recent),
                        "unique_types": sorted(unique_types),
                        "max_severity": max_sev,
                        "last_alert": recent[-1][0],
                    })

        results.sort(key=lambda r: r["alert_count"], reverse=True)
        return results

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "tracked_devices": len(self._history),
                "total_escalations": self._total_escalations,
                "active_cooldowns": len(self._last_escalation),
            }

    def clear(self):
        with self._lock:
            self._history.clear()
            self._last_escalation.clear()


# Module-level singleton
alert_escalator = AlertEscalator()
