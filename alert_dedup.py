"""Backward-compat shim — real code lives in alerts.dedup."""
from alerts.dedup import AlertDeduplicator, AlertGroup, alert_dedup  # noqa: F401

__all__ = ["AlertDeduplicator", "AlertGroup", "alert_dedup"]
