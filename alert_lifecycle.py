"""Backward-compat shim — real code lives in alerts.lifecycle."""
from alerts.lifecycle import (  # noqa: F401
    AlertLifecycleManager, LiveAlert, AlertState,
    lifecycle_timeout_checker,
)

__all__ = [
    "AlertLifecycleManager", "LiveAlert", "AlertState",
    "lifecycle_timeout_checker",
]
