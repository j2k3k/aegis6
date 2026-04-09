"""
Aegis-6 Alerts Package

Consolidates all alert-related modules:
  alerts.records    — ALERT_INFO dict, get_alert_info(), format_alert_plain()
  alerts.lifecycle  — AlertLifecycleManager, LiveAlert, AlertState
  alerts.dedup      — AlertDeduplicator, AlertGroup
  alerts.escalation — AlertEscalator

Usage:
    from alerts import get_alert_info, format_alert_plain, ALERT_INFO
    from alerts import AlertLifecycleManager, lifecycle_timeout_checker
    from alerts import AlertDeduplicator, alert_dedup
    from alerts import AlertEscalator, alert_escalator
"""

from alerts.records import ALERT_INFO, get_alert_info, format_alert_plain  # noqa: F401
from alerts.lifecycle import (  # noqa: F401
    AlertLifecycleManager, LiveAlert, AlertState,
    lifecycle_timeout_checker,
)
from alerts.dedup import AlertDeduplicator, AlertGroup, alert_dedup  # noqa: F401
from alerts.escalation import AlertEscalator, alert_escalator  # noqa: F401
