"""Vendor cluster info for API/dashboard."""
from __future__ import annotations
import time
from typing import List

from state import state


def get_vendor_cluster_info() -> List[dict]:
    """Return active vendor clusters for API/dashboard."""
    with state.lock.read():
        return [
            {
                "oui": oui,
                "vendor": info.get("vendor") or "unknown",
                "known_mesh": info.get("known_mesh", False),
                "device_count": len(info["macs"]),
                "macs": sorted(info["macs"]),
                "first_seen": info["first_seen"],
                "last_seen": info["last_seen"],
                "age_sec": time.time() - info["first_seen"],
            }
            for oui, info in state.vendor_cluster_tracker.items()
            if len(info["macs"]) >= 2
        ]
