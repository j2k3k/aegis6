"""Backward-compatibility shim for alert lifecycle management.

This module re-exports classes and functions from alerts.lifecycle to maintain
API compatibility with older code. New code should import directly from
alerts.lifecycle. This module exists solely to support existing imports.
"""
from __future__ import annotations

from alerts.lifecycle import (  # noqa: F401
    AlertLifecycleManager, LiveAlert, AlertState,
    lifecycle_timeout_checker,
)

__all__ = [
    "AlertLifecycleManager", "LiveAlert", "AlertState",
    "lifecycle_timeout_checker",
]
