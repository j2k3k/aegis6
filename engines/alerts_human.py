"""Backward-compatibility shim for human-readable alert formatting.

This module re-exports classes and functions from alerts.records to maintain
API compatibility with older code. New code should import directly from
alerts.records. This module exists solely to support existing imports.
"""
from __future__ import annotations

from alerts.records import ALERT_INFO, _DEFAULT, get_alert_info, format_alert_plain  # noqa: F401

__all__ = ["ALERT_INFO", "_DEFAULT", "get_alert_info", "format_alert_plain"]
