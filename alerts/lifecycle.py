"""
Aegis-6 Stateful Alert Lifecycle

Transforms point-in-time detections into evolving threat narratives.
Alerts progress through states (CREATED → ENRICHED → ESCALATED → RESOLVED)
as new evidence arrives.

This SUPPLEMENTS (does not replace) the existing alert_dedup and
alert_escalation systems.

btrpa pattern: if state.alert_lifecycle is None, all callers degrade gracefully.
"""

import time
import uuid
import logging
import threading
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from collections import defaultdict

from config import CONFIG

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Alert State Machine
# ═══════════════════════════════════════════════════════════════════

class AlertState(Enum):
    CREATED = "CREATED"
    ENRICHED = "ENRICHED"
    ESCALATED = "ESCALATED"
    RESOLVED = "RESOLVED"
    SUPPRESSED = "SUPPRESSED"


# Severity ordering for upgrades
_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEVERITY_NAMES = {v: k for k, v in _SEVERITY_ORDER.items()}


def _next_severity(current: str) -> str:
    """Upgrade severity by one level, capping at CRITICAL."""
    idx = _SEVERITY_ORDER.get(current, 2)
    return _SEVERITY_NAMES.get(min(idx + 1, 4), "CRITICAL")


# Initial confidence by severity
_INITIAL_CONFIDENCE = {
    "INFO": 0.1,
    "LOW": 0.2,
    "MEDIUM": 0.4,
    "HIGH": 0.6,
    "CRITICAL": 0.8,
}

# Auto-resolve windows by anomaly type (seconds, 0 = never)
# Values are loaded from CONFIG, with defaults provided
def _get_auto_resolve_config() -> dict:
    """Build auto-resolve windows from CONFIG."""
    return {
        "DEAUTH_FLOOD": CONFIG.get("alert_lifecycle_auto_resolve_deauth_flood", 300),
        "BURST_EXFIL": CONFIG.get("alert_lifecycle_auto_resolve_burst_exfil", 300),
        "REGULAR_TIMING_EXFIL": CONFIG.get("alert_lifecycle_auto_resolve_regular_timing_exfil", 600),
        "VOLUME_EXFIL": CONFIG.get("alert_lifecycle_auto_resolve_volume_exfil", 600),
        "SIGNAL_ANOMALY": CONFIG.get("alert_lifecycle_auto_resolve_signal_anomaly", 600),
        "BSS_COLOR_COLLISION": CONFIG.get("alert_lifecycle_auto_resolve_bss_color_collision", 600),
        "TWT_ANOMALY": CONFIG.get("alert_lifecycle_auto_resolve_twt_anomaly", 600),
        "BROADCAST_REFLECTION": CONFIG.get("alert_lifecycle_auto_resolve_broadcast_reflection", 300),
        "GTK_ABUSE": CONFIG.get("alert_lifecycle_auto_resolve_gtk_abuse", 600),
        "PORT_STEALING": CONFIG.get("alert_lifecycle_auto_resolve_port_stealing", 300),
        "GATEWAY_BOUNCE": CONFIG.get("alert_lifecycle_auto_resolve_gateway_bounce", 300),
        "MAC_SPOOFING": CONFIG.get("alert_lifecycle_auto_resolve_mac_spoofing", 600),
        "BEHAVIORAL_ANOMALY": CONFIG.get("alert_lifecycle_auto_resolve_behavioral_anomaly", 900),
        "EVIL_TWIN": CONFIG.get("alert_lifecycle_auto_resolve_evil_twin", 3600),
        "KARMA_ATTACK": CONFIG.get("alert_lifecycle_auto_resolve_karma_attack", 3600),
        "PMKID_HARVEST": CONFIG.get("alert_lifecycle_auto_resolve_pmkid_harvest", 3600),
        "ROGUE_MESH": CONFIG.get("alert_lifecycle_auto_resolve_rogue_mesh", 0),
        "MESH_BEACON": CONFIG.get("alert_lifecycle_auto_resolve_mesh_beacon", 0),
        "CHAIN_EXFIL_MULTI_HOP": CONFIG.get("alert_lifecycle_auto_resolve_chain_exfil_multi_hop", 0),
    }

_AUTO_RESOLVE = _get_auto_resolve_config()


# ═══════════════════════════════════════════════════════════════════
#  LiveAlert
# ═══════════════════════════════════════════════════════════════════

def _gen_alert_id() -> str:
    return f"a-{uuid.uuid4().hex[:8]}"


@dataclass
class LiveAlert:
    """A stateful alert that evolves as evidence accumulates.
    FIX: evidence list is protected by AlertLifecycleManager._lock.
    """
    alert_id: str
    anomaly_type: str
    identity_id: Optional[str]
    bssid: str
    state: AlertState = AlertState.CREATED
    confidence: float = 0.4
    severity: str = "MEDIUM"
    created_at: float = 0.0
    updated_at: float = 0.0
    # FIX: evidence list is mutable but only accessed under AlertLifecycleManager._lock
    evidence: List[dict] = field(default_factory=list)
    corroboration_count: int = 0
    auto_resolve_after: float = 0.0   # seconds, 0 = never
    resolved_at: Optional[float] = None
    resolution: str = ""               # "", "auto_timeout", "operator_resolved", "escalated"
    details: str = ""                  # initial details string

    def to_dict(self) -> dict:
        # NOTE: Must be called under AlertLifecycleManager._lock to prevent
        # races on self.evidence list access/modification.
        return {
            "alert_id": self.alert_id,
            "anomaly_type": self.anomaly_type,
            "identity_id": self.identity_id,
            "bssid": self.bssid,
            "state": self.state.value,
            "confidence": round(self.confidence, 4),
            "severity": self.severity,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "evidence": self.evidence[-20:],   # last 20 evidence items (under lock)
            "corroboration_count": self.corroboration_count,
            "auto_resolve_after": self.auto_resolve_after,
            "resolved_at": self.resolved_at,
            "resolution": self.resolution,
            "details": self.details,
        }


# ═══════════════════════════════════════════════════════════════════
#  AlertLifecycleManager
# ═══════════════════════════════════════════════════════════════════

class AlertLifecycleManager:
    """
    Manages the lifecycle of live alerts. Alerts are created, corroborated
    with new evidence, escalated, and eventually resolved.

    Thread-safe via internal lock. Performance: create_alert < 1ms.
    """

    def __init__(self):
        self.live_alerts: Dict[str, LiveAlert] = {}
        self.bssid_alerts: Dict[str, List[str]] = defaultdict(list)
        self.identity_alerts: Dict[str, List[str]] = defaultdict(list)
        self._lock = threading.Lock()

    # ── Create / Corroborate ──────────────────────────────────────

    def create_alert(
        self,
        anomaly_type: str,
        bssid: str,
        severity: str,
        details: str,
        identity_id: Optional[str] = None,
    ) -> LiveAlert:
        """
        Create a new alert or corroborate an existing active alert of the
        same type for the same BSSID. Returns the LiveAlert.
        """
        now = time.time()

        with self._lock:
            # Check for existing active alert of same type + bssid
            existing = self._find_active_alert(anomaly_type, bssid)
            if existing:
                self._corroborate_internal(
                    existing, "repeat_detection", details, 0.1)
                return existing

            # Create new alert
            alert_id = _gen_alert_id()
            confidence = _INITIAL_CONFIDENCE.get(severity, 0.4)
            auto_resolve = _AUTO_RESOLVE.get(anomaly_type, 1800)

            alert = LiveAlert(
                alert_id=alert_id,
                anomaly_type=anomaly_type,
                identity_id=identity_id,
                bssid=bssid,
                state=AlertState.CREATED,
                confidence=confidence,
                severity=severity,
                created_at=now,
                updated_at=now,
                evidence=[{
                    "timestamp": now,
                    "type": "initial_detection",
                    "details": details,
                }],
                corroboration_count=0,
                auto_resolve_after=auto_resolve,
                details=details,
            )

            self.live_alerts[alert_id] = alert
            self.bssid_alerts[bssid].append(alert_id)
            if identity_id:
                self.identity_alerts[identity_id].append(alert_id)

            return alert

    def corroborate(
        self,
        alert_id: str,
        evidence_type: str,
        details: str,
        confidence_boost: float = 0.1,
    ):
        """Add corroborating evidence to an existing alert."""
        with self._lock:
            alert = self.live_alerts.get(alert_id)
            if not alert or alert.state == AlertState.RESOLVED:
                return
            self._corroborate_internal(alert, evidence_type, details, confidence_boost)

    def _corroborate_internal(
        self,
        alert: LiveAlert,
        evidence_type: str,
        details: str,
        confidence_boost: float,
    ):
        """Internal corroborate — must hold _lock."""
        now = time.time()

        # Add evidence
        alert.evidence.append({
            "timestamp": now,
            "type": evidence_type,
            "details": details,
        })
        # Cap evidence list at 100
        if len(alert.evidence) > 100:
            alert.evidence = alert.evidence[-100:]

        # Bayesian confidence update
        alert.confidence = 1.0 - (1.0 - alert.confidence) * (1.0 - confidence_boost)
        alert.corroboration_count += 1
        alert.updated_at = now

        # State transitions
        confidence_threshold = CONFIG.get("alert_lifecycle_confidence_enrichment", 0.8)
        if alert.confidence > confidence_threshold and alert.state == AlertState.CREATED:
            alert.state = AlertState.ENRICHED
            logger.debug(f"Alert {alert.alert_id} → ENRICHED (conf={alert.confidence:.2f})")

        corroboration_threshold = CONFIG.get("alert_lifecycle_corroboration_escalation", 5)
        if alert.corroboration_count >= corroboration_threshold and alert.severity != "CRITICAL":
            alert.severity = _next_severity(alert.severity)
            if alert.state in (AlertState.CREATED, AlertState.ENRICHED):
                alert.state = AlertState.ESCALATED
                logger.info(
                    f"Alert {alert.alert_id} ESCALATED to {alert.severity} "
                    f"({alert.corroboration_count} corroborations)"
                )

    # ── Resolve ───────────────────────────────────────────────────

    def resolve(self, alert_id: str, resolution: str = "operator_resolved"):
        """Resolve an alert."""
        with self._lock:
            alert = self.live_alerts.get(alert_id)
            if not alert:
                return
            alert.state = AlertState.RESOLVED
            alert.resolved_at = time.time()
            alert.resolution = resolution
            alert.updated_at = alert.resolved_at

    def suppress(self, alert_id: str):
        """Suppress an alert (operator-initiated, stops corroboration)."""
        with self._lock:
            alert = self.live_alerts.get(alert_id)
            if not alert:
                return
            alert.state = AlertState.SUPPRESSED
            alert.updated_at = time.time()

    # ── Timeout Checker ───────────────────────────────────────────

    def check_timeouts(self):
        """
        Auto-resolve stale alerts and prune old resolved ones.
        Called periodically (every N seconds, configurable) from a background thread.
        """
        now = time.time()
        resolved_prune_age = CONFIG.get("alert_lifecycle_resolved_prune_age", 3600)

        with self._lock:
            for alert in list(self.live_alerts.values()):
                # Auto-resolve if past threshold with no recent corroboration
                if (alert.state not in (AlertState.RESOLVED, AlertState.SUPPRESSED)
                        and alert.auto_resolve_after > 0):
                    idle_time = now - alert.updated_at
                    if idle_time > alert.auto_resolve_after:
                        alert.state = AlertState.RESOLVED
                        alert.resolved_at = now
                        alert.resolution = "auto_timeout"
                        alert.updated_at = now

            # Prune resolved alerts older than configured age
            stale = [
                aid for aid, a in self.live_alerts.items()
                if a.state == AlertState.RESOLVED
                and a.resolved_at
                and now - a.resolved_at > resolved_prune_age
            ]
            for aid in stale:
                a = self.live_alerts.pop(aid)
                # Clean up indices
                if a.bssid in self.bssid_alerts:
                    try:
                        self.bssid_alerts[a.bssid].remove(aid)
                    except ValueError:
                        pass
                if a.identity_id and a.identity_id in self.identity_alerts:
                    try:
                        self.identity_alerts[a.identity_id].remove(aid)
                    except ValueError:
                        pass

            if stale:
                logger.debug(f"Pruned {len(stale)} resolved alerts")

    # ── Queries ───────────────────────────────────────────────────

    def get_active_alerts(self) -> List[dict]:
        """Return all non-resolved alerts as dicts."""
        with self._lock:
            return [
                a.to_dict() for a in self.live_alerts.values()
                if a.state not in (AlertState.RESOLVED,)
            ]

    def get_alerts_for_identity(self, identity_id: str) -> List[dict]:
        """Return all alerts for a specific device identity."""
        with self._lock:
            ids = self.identity_alerts.get(identity_id, [])
            return [
                self.live_alerts[aid].to_dict()
                for aid in ids
                if aid in self.live_alerts
            ]

    def get_alert(self, alert_id: str) -> Optional[dict]:
        """Return a single alert with full evidence chain."""
        with self._lock:
            alert = self.live_alerts.get(alert_id)
            return alert.to_dict() if alert else None

    def get_stats(self) -> dict:
        """Return lifecycle statistics."""
        with self._lock:
            states = defaultdict(int)
            for a in self.live_alerts.values():
                states[a.state.value] += 1
            return {
                "total": len(self.live_alerts),
                "by_state": dict(states),
            }

    # ── Internal Helpers ──────────────────────────────────────────

    def _find_active_alert(
        self, anomaly_type: str, bssid: str
    ) -> Optional[LiveAlert]:
        """Find an existing active alert of the same type for this BSSID. Must hold _lock."""
        for aid in self.bssid_alerts.get(bssid, []):
            alert = self.live_alerts.get(aid)
            if (alert
                    and alert.anomaly_type == anomaly_type
                    and alert.state not in (AlertState.RESOLVED, AlertState.SUPPRESSED)):
                return alert
        return None


# ═══════════════════════════════════════════════════════════════════
#  Background timeout checker thread target
# ═══════════════════════════════════════════════════════════════════

def lifecycle_timeout_checker():
    """Background thread: periodically check for stale alerts."""
    from state import state
    while not state.shutdown.is_set():
        state.shutdown.wait(30)
        if state.shutdown.is_set():
            break
        if state.alert_lifecycle:
            try:
                state.alert_lifecycle.check_timeouts()
            except Exception as e:
                logger.warning(f"Lifecycle timeout check error: {e}")
