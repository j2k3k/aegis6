"""Backward-compat shim — real code lives in alerts.escalation."""
from alerts.escalation import AlertEscalator, alert_escalator  # noqa: F401

__all__ = ["AlertEscalator", "alert_escalator"]
