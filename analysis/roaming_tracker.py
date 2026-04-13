"""Per-client roaming state machine for deauth-on-roam classification.

Tracks management frame transitions per client MAC to distinguish
legitimate 802.11r/k/v roaming handoffs from attack-generated deauth.

State machine:
    IDLE -> SCANNING (probe request observed)
    SCANNING -> AUTHENTICATING (auth frame to AP)
    AUTHENTICATING -> ASSOCIATED (assoc/reassoc response)
    ASSOCIATED -> ROAMING (deauth from/to current AP)
    ROAMING -> ASSOCIATED (assoc/reassoc to new AP)
    any -> IDLE (timeout)

Usage:
    from analysis.roaming_tracker import roaming_tracker

    roaming_tracker.observe_probe(client_mac, timestamp)
    roaming_tracker.observe_auth(client_mac, ap_bssid, timestamp)
    roaming_tracker.observe_assoc(client_mac, ap_bssid, timestamp)
    is_roam = roaming_tracker.observe_deauth(src_mac, target_mac, timestamp)

    if roaming_tracker.is_roaming(client_mac):
        # suppress deauth alert
"""

from __future__ import annotations

import logging
import time
import threading
from collections import OrderedDict
from typing import Any

logger = logging.getLogger(__name__)

# States
IDLE = "IDLE"
SCANNING = "SCANNING"
AUTHENTICATING = "AUTHENTICATING"
ASSOCIATED = "ASSOCIATED"
ROAMING = "ROAMING"

# Timeouts (seconds)
_ROAMING_TIMEOUT = 5.0    # Max time in ROAMING before falling back to IDLE
_SCANNING_TIMEOUT = 10.0  # Max time in SCANNING/AUTHENTICATING before IDLE
_PRUNE_INTERVAL = 60.0    # How often to prune stale clients
_MAX_IDLE_AGE = 300.0     # Remove clients idle for this long
_MAX_CLIENTS = 2000       # LRU eviction cap


class _ClientState:
    __slots__ = ("state", "current_ap", "previous_ap", "last_transition",
                 "roam_count")

    def __init__(self):
        self.state: str = IDLE
        self.current_ap: str = ""
        self.previous_ap: str = ""
        self.last_transition: float = 0.0
        self.roam_count: int = 0


class RoamingTracker:
    """Lightweight per-client roaming FSM. Thread-safe, no background thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._clients: OrderedDict[str, _ClientState] = OrderedDict()
        self._last_prune: float = 0.0

    def _get(self, mac: str, now: float) -> _ClientState:
        """Get or create client state, applying timeouts. Caller holds _lock."""
        if mac in self._clients:
            self._clients.move_to_end(mac)
            cs = self._clients[mac]
            elapsed = now - cs.last_transition
            # Timeout: ROAMING -> IDLE (handoff never completed)
            if cs.state == ROAMING and elapsed > _ROAMING_TIMEOUT:
                cs.state = IDLE
                cs.previous_ap = ""
            # Timeout: SCANNING/AUTHENTICATING -> IDLE
            elif cs.state in (SCANNING, AUTHENTICATING) and elapsed > _SCANNING_TIMEOUT:
                cs.state = IDLE
            return cs

        cs = _ClientState()
        cs.last_transition = now
        self._clients[mac] = cs
        # LRU eviction
        while len(self._clients) > _MAX_CLIENTS:
            self._clients.popitem(last=False)
        return cs

    def _maybe_prune(self, now: float) -> None:
        """Remove clients idle too long. Caller holds _lock."""
        if now - self._last_prune < _PRUNE_INTERVAL:
            return
        self._last_prune = now
        cutoff = now - _MAX_IDLE_AGE
        stale = [m for m, cs in self._clients.items()
                 if cs.last_transition < cutoff and cs.state == IDLE]
        for m in stale:
            del self._clients[m]

    def observe_probe(self, client_mac: str, timestamp: float) -> None:
        """Client sent a probe request (scanning for APs)."""
        with self._lock:
            cs = self._get(client_mac, timestamp)
            if cs.state in (IDLE, ASSOCIATED):
                cs.state = SCANNING
                cs.last_transition = timestamp
            self._maybe_prune(timestamp)

    def observe_auth(self, client_mac: str, ap_bssid: str, timestamp: float) -> None:
        """Client sent auth frame to an AP."""
        with self._lock:
            cs = self._get(client_mac, timestamp)
            if cs.state in (IDLE, SCANNING, ASSOCIATED):
                cs.state = AUTHENTICATING
                cs.last_transition = timestamp

    def observe_assoc(self, client_mac: str, ap_bssid: str, timestamp: float) -> None:
        """Client received assoc/reassoc response from AP."""
        with self._lock:
            cs = self._get(client_mac, timestamp)
            was_roaming = cs.state == ROAMING
            cs.previous_ap = cs.current_ap if was_roaming else ""
            cs.current_ap = ap_bssid
            cs.state = ASSOCIATED
            cs.last_transition = timestamp
            if was_roaming:
                cs.roam_count += 1

    def observe_deauth(self, src_mac: str, target_mac: str,
                       timestamp: float) -> bool:
        """Deauth/disassoc observed. Returns True if this is a roaming deauth.

        A deauth is classified as roaming if the target is a client currently
        ASSOCIATED and the source is its current AP (AP kicking client during
        handoff), or if the client is already in ROAMING state.

        Only checks MACs already tracked — does NOT create entries for unknown
        MACs, preventing LRU cache poisoning from deauth floods with random MACs.
        """
        with self._lock:
            # Check if target_mac is a tracked client whose AP is src_mac
            if target_mac in self._clients:
                cs = self._get(target_mac, timestamp)  # apply timeouts
                if cs.state == ASSOCIATED and cs.current_ap == src_mac:
                    cs.state = ROAMING
                    cs.last_transition = timestamp
                    return True
                if cs.state == ROAMING:
                    return True

            # Check if src_mac is a client deauthing from its AP (client-initiated)
            if src_mac in self._clients:
                cs = self._get(src_mac, timestamp)  # apply timeouts
                if cs.state == ASSOCIATED and cs.current_ap == target_mac:
                    cs.state = ROAMING
                    cs.last_transition = timestamp
                    return True
                if cs.state == ROAMING:
                    return True

        return False

    def is_roaming(self, client_mac: str) -> bool:
        """Is this client currently in a roaming transition?"""
        with self._lock:
            cs = self._clients.get(client_mac)
            if not cs:
                return False
            # Apply timeout check
            now = time.time()
            if cs.state == ROAMING and now - cs.last_transition > _ROAMING_TIMEOUT:
                cs.state = IDLE
                return False
            return cs.state == ROAMING

    def get_stats(self) -> dict:
        """Diagnostic stats for the tracker."""
        with self._lock:
            states: dict[str, Any] = {}
            for cs in self._clients.values():
                states[cs.state] = states.get(cs.state, 0) + 1
            total_roams = sum(cs.roam_count for cs in self._clients.values())
            return {
                "tracked_clients": len(self._clients),
                "state_counts": states,
                "total_roams_observed": total_roams,
            }


# Module-level singleton
roaming_tracker = RoamingTracker()
