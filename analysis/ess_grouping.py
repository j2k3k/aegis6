"""ESS (Extended Service Set) grouping to suppress roaming false positives.

802.11r/k/v roaming causes legitimate clients to appear on multiple BSSIDs,
triggering false MAC_SPOOFING and PORT_STEALING alerts.

ESSGroupManager groups APs that belong to the same logical network:
- Same SSID + same security config
- Same vendor OUI (single physical device multi-band)
- Overlapping client MACs (clients roam between them)

When a client roams between BSSIDs in the same ESS, it's legitimate roaming,
not a spoofing/port-stealing attack.
"""

from __future__ import annotations

import logging
import time
import threading
from typing import Dict, Set, Optional, Tuple
from collections import defaultdict

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


class ESSGroupManager:
    """Groups APs into Extended Service Sets to suppress roaming false positives."""

    def __init__(self):
        self._lock = threading.Lock()

        # ess_id (str) -> Set[str] of BSSIDs
        self._ess_groups: Dict[str, Set[str]] = {}

        # BSSID (str) -> ess_id (str)
        self._bssid_to_ess: Dict[str, str] = {}

        # Track client overlaps: (bssid_a, bssid_b) -> count of shared clients
        self._bssid_client_overlap: Dict[Tuple[str, str], int] = defaultdict(int)

        # ESS metadata: ess_id -> {"ssid": str, "security": str, "oui": str, "last_update": float}
        self._ess_meta: Dict[str, Dict] = {}

    def update(self, bssid: str, ssid: str, security: str, vendor: str) -> None:
        """Update ESS group membership for a BSSID.

        Thread-safe. Should be called whenever AP properties change.
        """
        if not bssid or not ssid:
            return

        with self._lock:
            # Normalize inputs
            bssid = bssid.upper()
            ssid = ssid.strip()
            security = security.upper() if security else "OPEN"

            # Extract OUI (first 8 chars: XX:XX:XX)
            oui = self._extract_oui(bssid)

            # Check if this BSSID is already in an ESS
            existing_ess = self._bssid_to_ess.get(bssid)
            if existing_ess:
                # Update metadata if properties changed
                meta = self._ess_meta[existing_ess]
                if meta["ssid"] != ssid or meta["security"] != security:
                    logger.info(
                        f"ESS {existing_ess} properties changed: "
                        f"{meta['ssid']} → {ssid}, {meta['security']} → {security}"
                    )
                    meta.update({
                        "ssid": ssid,
                        "security": security,
                        "last_update": time.time(),
                    })
                return

            # Find matching ESS: same SSID + same security + same OUI OR shared clients
            matched_ess = self._find_matching_ess(ssid, security, oui, bssid)

            if matched_ess:
                # Add to existing ESS
                self._ess_groups[matched_ess].add(bssid)
                self._bssid_to_ess[bssid] = matched_ess
                meta = self._ess_meta[matched_ess]
                meta["last_update"] = time.time()
                logger.debug(
                    f"Added BSSID {bssid} to existing ESS {matched_ess} "
                    f"({ssid}, {security}, OUI={oui})"
                )
            else:
                # Create new ESS
                ess_id = f"{ssid}_{oui}_{int(time.time())}"
                self._ess_groups[ess_id] = {bssid}
                self._bssid_to_ess[bssid] = ess_id
                self._ess_meta[ess_id] = {
                    "ssid": ssid,
                    "security": security,
                    "oui": oui,
                    "created": time.time(),
                    "last_update": time.time(),
                }
                logger.debug(
                    f"Created new ESS {ess_id} for {bssid} "
                    f"({ssid}, {security}, OUI={oui})"
                )

    def observe_client(self, client_mac: str, bssid: str) -> None:
        """Observe client on BSSID. Used to infer shared clients between BSSIDs."""
        if not client_mac or not bssid:
            return

        bssid = bssid.upper()
        client_mac = client_mac.upper()

        with self._lock:
            ess_id = self._bssid_to_ess.get(bssid)
            if not ess_id:
                return

            # Track client overlaps within this ESS
            for other_bssid in self._ess_groups[ess_id]:
                if other_bssid == bssid:
                    continue
                lo, hi = sorted([bssid, other_bssid])
                self._bssid_client_overlap[(lo, hi)] += 1

    def same_ess(self, bssid_a: str, bssid_b: str) -> bool:
        """Check if two BSSIDs belong to the same ESS.

        Returns True if both BSSIDs are in the same ESS group.
        Thread-safe.
        """
        if not bssid_a or not bssid_b:
            return False

        bssid_a = bssid_a.upper()
        bssid_b = bssid_b.upper()

        if bssid_a == bssid_b:
            return True

        with self._lock:
            ess_a = self._bssid_to_ess.get(bssid_a)
            ess_b = self._bssid_to_ess.get(bssid_b)

            if not ess_a or not ess_b:
                return False

            return ess_a == ess_b

    def get_ess_group(self, bssid: str) -> Optional[Set[str]]:
        """Get all BSSIDs in this BSSID's ESS group.

        Returns a copy of the set to avoid external modification.
        Returns None if BSSID not found.
        Thread-safe.
        """
        if not bssid:
            return None

        bssid = bssid.upper()

        with self._lock:
            ess_id = self._bssid_to_ess.get(bssid)
            if not ess_id:
                return None

            return set(self._ess_groups[ess_id])

    def get_ess_metadata(self, ess_id: str) -> Optional[Dict]:
        """Get metadata for an ESS group."""
        with self._lock:
            if ess_id in self._ess_meta:
                return dict(self._ess_meta[ess_id])
            return None

    def _find_matching_ess(self, ssid: str, security: str, oui: str, bssid: str) -> Optional[str]:
        """Find an ESS that matches the same SSID + security + OUI.

        Also checks for shared clients via roaming signature.
        Returns the ESS ID if found, None otherwise.
        """
        matching_by_properties = []
        matching_by_clients = []

        for ess_id, group_bssids in self._ess_groups.items():
            meta = self._ess_meta[ess_id]

            # Exact match: same SSID + security + OUI (multi-band single AP)
            if (meta["ssid"] == ssid and
                meta["security"] == security and
                meta["oui"] == oui):
                matching_by_properties.append(ess_id)

            # Client overlap match: check if this BSSID shares clients with any
            # BSSID in the group (indicates roaming infrastructure)
            for existing_bssid in group_bssids:
                lo, hi = sorted([bssid, existing_bssid])
                overlap_count = self._bssid_client_overlap.get((lo, hi), 0)

                # Threshold: 3+ shared clients suggests roaming infrastructure
                threshold = CONFIG.get("ess_grouping_client_overlap_threshold", 3)
                if overlap_count >= threshold:
                    matching_by_clients.append(ess_id)
                    break

        # Prefer properties match (more reliable)
        if matching_by_properties:
            return matching_by_properties[0]

        if matching_by_clients:
            return matching_by_clients[0]

        return None

    def _extract_oui(self, bssid: str) -> str:
        """Extract OUI prefix (first 3 octets) from BSSID."""
        try:
            parts = bssid.replace("-", ":").upper().split(":")
            if len(parts) >= 3:
                return f"{parts[0]}:{parts[1]}:{parts[2]}"
        except Exception:
            pass
        return "UNKNOWN"

    def prune_stale_ess(self, max_age_sec: float = 3600.0) -> None:
        """Remove ESS groups that haven't been updated recently.

        Useful for cleanup after long periods of silence.
        """
        now = time.time()
        stale_ess = []

        with self._lock:
            for ess_id, meta in self._ess_meta.items():
                age = now - meta.get("last_update", now)
                if age > max_age_sec:
                    stale_ess.append(ess_id)

            for ess_id in stale_ess:
                for bssid in self._ess_groups[ess_id]:
                    del self._bssid_to_ess[bssid]
                del self._ess_groups[ess_id]
                del self._ess_meta[ess_id]
                logger.debug(f"Pruned stale ESS {ess_id}")

    def get_stats(self) -> Dict:
        """Return current stats for debugging/dashboard."""
        with self._lock:
            return {
                "ess_count": len(self._ess_groups),
                "total_bssids": len(self._bssid_to_ess),
                "avg_bssids_per_ess": (
                    sum(len(v) for v in self._ess_groups.values()) /
                    max(len(self._ess_groups), 1)
                ),
            }
