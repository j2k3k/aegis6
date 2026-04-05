"""Backward-compatibility shim for alert deduplication.

This module re-exports classes and functions from alerts.dedup to maintain
API compatibility with older code. New code should import directly from
alerts.dedup. This module exists solely to support existing imports.
"""
from __future__ import annotations

from alerts.dedup import AlertDeduplicator, AlertGroup, alert_dedup  # noqa: F401

__all__ = ["AlertDeduplicator", "AlertGroup", "alert_dedup"]
