"""Backward-compatibility shim for alert escalation.

This module re-exports classes and functions from alerts.escalation to maintain
API compatibility with older code. New code should import directly from
alerts.escalation. This module exists solely to support existing imports.
"""
from __future__ import annotations

from alerts.escalation import AlertEscalator, alert_escalator  # noqa: F401

__all__ = ["AlertEscalator", "alert_escalator"]
