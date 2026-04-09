"""PMKID stealth harvesting detection via state machine.

PMKID harvesting (hcxdumptool, hashcat) captures the first EAP message
containing PMKID. Typically sends 1-2 association requests per AP target.

Too few frames for traditional flood detection, but distinctive signature:
a single source touching 5+ APs with exactly 1-2 auth/assoc each = harvesting.

State machine tracks per-source-MAC:
1. IDLE → first auth/assoc seen
2. PROBING → touching <5 APs, could be legitimate roaming
3. HARVESTING → 5+ APs with 1-2 assoc each → ALERT
"""

from __future__ import annotations

import logging
import time
import threading
from typing import Dict, Optional, Tuple, NamedTuple
from enum import Enum
from collections import defaultdict

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


class PMKIDHarvestState(Enum):
    """State machine states for PMKID harvest detection."""
    IDLE = 0
    PROBING = 1           # <5 APs touched, possibly roaming
    HARVESTING = 2        # 5+ APs with 1-2 assoc each


class PMKIDSourceTracker(NamedTuple):
    """Per-source-MAC tracker."""
    state: PMKIDHarvestState
    aps_touched: Dict[str, int]       # bssid -> assoc_count
    first_seen: float
    last_seen: float
    auth_count: int
    assoc_count: int


class PMKIDHarvestDetector:
    """State machine to detect PMKID harvesting campaigns."""

    def __init__(self):
        self._lock = threading.Lock()

        # source_mac -> PMKIDSourceTracker
        self._sources: Dict[str, PMKIDSourceTracker] = {}

        # Tunable parameters
        self.window_sec = CONFIG.get("pmkid_harvest_window", 300.0)  # 5 min window
        self.harvest_ap_threshold = CONFIG.get("pmkid_harvest_ap_threshold", 5)  # 5+ APs
        self.assoc_per_ap_max = CONFIG.get("pmkid_harvest_assoc_per_ap_max", 2)  # 1-2 per AP
        self.probing_ap_threshold = CONFIG.get("pmkid_harvest_probing_threshold", 3)  # <3 APs = probably roaming

    def observe_auth(self, src_mac: str, dst_bssid: str, timestamp: float) -> None:
        """Called when auth frame observed from src_mac → dst_bssid."""
        if not src_mac or not dst_bssid:
            return

        src_mac = src_mac.upper()
        dst_bssid = dst_bssid.upper()

        with self._lock:
            if src_mac not in self._sources:
                self._sources[src_mac] = PMKIDSourceTracker(
                    state=PMKIDHarvestState.IDLE,
                    aps_touched={},
                    first_seen=timestamp,
                    last_seen=timestamp,
                    auth_count=1,
                    assoc_count=0,
                )
                logger.debug(f"PMKID: Started tracking source {src_mac}")
            else:
                tracker = self._sources[src_mac]
                tracker = tracker._replace(
                    last_seen=timestamp,
                    auth_count=tracker.auth_count + 1,
                )
                self._sources[src_mac] = tracker

            # Refresh AP list for this auth
            tracker = self._sources[src_mac]
            if dst_bssid not in tracker.aps_touched:
                tracker.aps_touched[dst_bssid] = 0
                self._sources[src_mac] = tracker._replace(aps_touched=dict(tracker.aps_touched))

    def observe_assoc(self, src_mac: str, dst_bssid: str, timestamp: float) -> None:
        """Called when association request observed from src_mac → dst_bssid."""
        if not src_mac or not dst_bssid:
            return

        src_mac = src_mac.upper()
        dst_bssid = dst_bssid.upper()

        with self._lock:
            if src_mac not in self._sources:
                self._sources[src_mac] = PMKIDSourceTracker(
                    state=PMKIDHarvestState.IDLE,
                    aps_touched={dst_bssid: 1},
                    first_seen=timestamp,
                    last_seen=timestamp,
                    auth_count=0,
                    assoc_count=1,
                )
                logger.debug(f"PMKID: Started tracking source {src_mac} via assoc")
            else:
                tracker = self._sources[src_mac]
                tracker = tracker._replace(
                    last_seen=timestamp,
                    assoc_count=tracker.assoc_count + 1,
                )
                self._sources[src_mac] = tracker

                # Increment AP-specific count
                aps = dict(tracker.aps_touched)
                aps[dst_bssid] = aps.get(dst_bssid, 0) + 1
                self._sources[src_mac] = tracker._replace(aps_touched=aps)

    def check(self, src_mac: str) -> Optional[Tuple[bool, str]]:
        """Check if source MAC is in harvesting state.

        Returns (is_harvesting, reason_str) or None if not tracked.
        """
        if not src_mac:
            return None

        src_mac = src_mac.upper()

        with self._lock:
            tracker = self._sources.get(src_mac)
            if not tracker:
                return None

            now = time.time()
            age = now - tracker.first_seen

            # Expired window → reset state
            if age > self.window_sec:
                del self._sources[src_mac]
                return None

            # Evaluate state machine
            ap_count = len(tracker.aps_touched)

            if ap_count < self.probing_ap_threshold:
                # Probably roaming (2 APs or less)
                return False, ""

            if ap_count >= self.harvest_ap_threshold:
                # Check if assoc pattern matches harvesting
                assoc_patterns = list(tracker.aps_touched.values())
                max_assoc = max(assoc_patterns) if assoc_patterns else 0
                avg_assoc = sum(assoc_patterns) / len(assoc_patterns) if assoc_patterns else 0

                # Harvesting: 1-2 assoc per AP on average
                if (max_assoc <= self.assoc_per_ap_max and
                    avg_assoc <= 1.5):
                    return True, (
                        f"PMKID harvesting: source {src_mac} touched {ap_count} APs "
                        f"with {max_assoc} max assocs (pattern={assoc_patterns}, "
                        f"auth={tracker.auth_count})"
                    )

            # Probing but not yet harvesting
            return False, ""

    def prune_old_sources(self, max_age_sec: Optional[float] = None) -> None:
        """Remove sources that haven't been active recently."""
        if max_age_sec is None:
            max_age_sec = self.window_sec * 2

        now = time.time()
        stale = []

        with self._lock:
            for src_mac, tracker in self._sources.items():
                if now - tracker.last_seen > max_age_sec:
                    stale.append(src_mac)

            for src_mac in stale:
                del self._sources[src_mac]
                logger.debug(f"PMKID: Pruned stale source {src_mac}")

    def get_active_sources(self) -> Dict[str, Dict]:
        """Return active sources for debugging/dashboard."""
        with self._lock:
            return {
                mac: {
                    "state": tracker.state.name,
                    "aps_touched": len(tracker.aps_touched),
                    "auth_count": tracker.auth_count,
                    "assoc_count": tracker.assoc_count,
                    "first_seen": tracker.first_seen,
                    "last_seen": tracker.last_seen,
                    "age_sec": time.time() - tracker.first_seen,
                }
                for mac, tracker in self._sources.items()
            }

    def get_suspect_sources(self) -> Dict[str, Dict]:
        """Return sources currently in or near harvesting state."""
        suspects = {}

        with self._lock:
            for mac, tracker in self._sources.items():
                ap_count = len(tracker.aps_touched)
                if ap_count >= (self.harvest_ap_threshold - 1):  # Close to threshold
                    suspects[mac] = {
                        "state": tracker.state.name,
                        "aps_touched": ap_count,
                        "assoc_patterns": list(tracker.aps_touched.values()),
                        "age_sec": time.time() - tracker.first_seen,
                    }

        return suspects
