"""Backward-compat shim — real code lives in alerts.records."""
from alerts.records import ALERT_INFO, _DEFAULT, get_alert_info, format_alert_plain  # noqa: F401

__all__ = ["ALERT_INFO", "_DEFAULT", "get_alert_info", "format_alert_plain"]
