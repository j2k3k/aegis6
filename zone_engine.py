"""
Aegis-6 RSSI Zone Estimation + Geofencing

Classifies devices into proximity zones based on RSSI-derived distance
estimates, and enforces geofence policies for spatial alert correlation
and suppression.

btrpa pattern: if state.zone_engine is None, skip zone updates and
never suppress alerts.
"""

from __future__ import annotations

import logging
import threading
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from collections import defaultdict

from config import CONFIG

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  RSSI-to-Distance Estimation
# ═══════════════════════════════════════════════════════════════════

METERS_TO_FEET = 3.28084


def estimate_zone_distance_ft(
    rssi_dbm: int,
    tx_power: int = -40,
    path_loss_exp: float = 2.7,
) -> float:
    """
    Indoor path-loss model with configurable exponent for zone classification.
    Default path_loss_exp=2.7 works for indoor with light walls.
    Returns estimated distance in feet.

    For frequency-based FSPL (dashboard display), use utils.distance.estimate_distance_ft.
    """
    rssi_dbm = max(-120, min(0, rssi_dbm))
    if rssi_dbm >= tx_power:
        return 1.0  # Can't be closer than 1 foot
    ratio = (tx_power - rssi_dbm) / (10 * path_loss_exp)
    meters = 10 ** ratio
    return meters * METERS_TO_FEET


# Backward compat alias
estimate_distance_ft = estimate_zone_distance_ft


# ═══════════════════════════════════════════════════════════════════
#  Zone Classification
# ═══════════════════════════════════════════════════════════════════

class Zone(Enum):
    IMMEDIATE = "immediate"   # <10 ft — device is very close / plugged in
    NEAR = "near"             # 10-50 ft — same room
    MEDIUM = "medium"         # 50-150 ft — same floor/building
    FAR = "far"               # 150-500 ft — nearby but could be outside
    DISTANT = "distant"       # >500 ft — likely outside perimeter


# Zone ordering for comparison
_ZONE_ORDER = {
    Zone.IMMEDIATE: 0,
    Zone.NEAR: 1,
    Zone.MEDIUM: 2,
    Zone.FAR: 3,
    Zone.DISTANT: 4,
}


def classify_zone(rssi_dbm: int) -> Zone:
    """Classify device into proximity zone based on RSSI."""
    tx_power = CONFIG.get("zone_tx_power", -40)
    path_loss = CONFIG.get("zone_path_loss_exp", 2.7)
    dist = estimate_zone_distance_ft(rssi_dbm, tx_power, path_loss)
    if dist < CONFIG.get("zone_boundary_immediate", 10):
        return Zone.IMMEDIATE
    if dist < CONFIG.get("zone_boundary_near", 50):
        return Zone.NEAR
    if dist < CONFIG.get("zone_boundary_medium", 150):
        return Zone.MEDIUM
    if dist < CONFIG.get("zone_boundary_far", 500):
        return Zone.FAR
    return Zone.DISTANT


# ═══════════════════════════════════════════════════════════════════
#  Geofence
# ═══════════════════════════════════════════════════════════════════

@dataclass
class Geofence:
    """A spatial policy rule tied to a proximity zone."""
    fence_id: str
    name: str                                    # e.g., "Server Room", "Perimeter"
    zone: Zone                                   # the zone this fence applies to
    policy: str                                  # "alert", "suppress", "watch"
    authorized_identities: Set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {
            "fence_id": self.fence_id,
            "name": self.name,
            "zone": self.zone.value,
            "policy": self.policy,
            "authorized_identities": sorted(self.authorized_identities),
        }


# ═══════════════════════════════════════════════════════════════════
#  Zone Engine
# ═══════════════════════════════════════════════════════════════════

class ZoneEngine:
    """
    Tracks device proximity zones via RSSI-based distance estimation
    and enforces geofence policies.

    Thread-safe via internal lock. Lightweight: update_zone is O(1).
    """

    def __init__(self) -> None:
        self.geofences: Dict[str, Geofence] = {}
        self.device_zones: Dict[str, Zone] = {}      # mac → current zone
        self._rssi_ema: Dict[str, float] = {}         # mac → smoothed RSSI
        self._lock = threading.Lock()

    # ── Zone Update ───────────────────────────────────────────────

    def update_zone(self, mac: str, rssi_dbm: int) -> Zone:
        """
        Update a device's zone based on RSSI observation.
        Uses EMA smoothing to prevent zone flapping.
        Returns the current zone.
        """
        alpha = CONFIG.get("zone_rssi_alpha", 0.3)
        mac = mac.lower()

        with self._lock:
            prev = self._rssi_ema.get(mac)
            if prev is None:
                smoothed = float(rssi_dbm)
            else:
                smoothed = alpha * rssi_dbm + (1 - alpha) * prev
            self._rssi_ema[mac] = smoothed

            clamped = max(-120, min(0, int(smoothed)))
            zone = classify_zone(clamped)
            self.device_zones[mac] = zone
            return zone

    def get_zone(self, mac: str) -> Optional[Zone]:
        """Get current zone for a MAC address."""
        with self._lock:
            return self.device_zones.get(mac.lower())

    # ── Geofence Enforcement ──────────────────────────────────────

    def check_geofence(
        self, mac: str, identity_id: Optional[str] = None
    ) -> Optional[dict]:
        """
        Check if device's current zone violates any geofence.
        Returns {"fence": Geofence.to_dict(), "violation": str} or None.
        """
        mac = mac.lower()
        with self._lock:
            zone = self.device_zones.get(mac)
            if zone is None:
                return None

            for fence in self.geofences.values():
                if fence.zone != zone:
                    continue

                if fence.policy == "alert":
                    # Alert policy: unauthorized devices in this zone
                    if identity_id and identity_id in fence.authorized_identities:
                        continue  # authorized, no violation
                    return {
                        "fence": fence.to_dict(),
                        "violation": (
                            f"Unauthorized device in {fence.name} "
                            f"({zone.value} zone)"
                        ),
                    }

                if fence.policy == "watch":
                    # Watch: log-only, still return the violation for tracking
                    if identity_id and identity_id in fence.authorized_identities:
                        continue
                    return {
                        "fence": fence.to_dict(),
                        "violation": (
                            f"Watched device in {fence.name} "
                            f"({zone.value} zone)"
                        ),
                    }

        return None

    def should_suppress_alert(self, mac: str, anomaly_type: str) -> bool:
        """
        Check if an alert should be suppressed based on device zone.
        Returns True if the device is in a zone with a "suppress" geofence.
        """
        if not CONFIG.get("zone_suppress_distant", True):
            return False

        mac = mac.lower()
        with self._lock:
            zone = self.device_zones.get(mac)
            if zone is None:
                return False

            for fence in self.geofences.values():
                if fence.zone == zone and fence.policy == "suppress":
                    return True

        return False

    # ── Geofence Management ───────────────────────────────────────

    def add_geofence(self, fence: Geofence) -> None:
        """Add or update a geofence."""
        with self._lock:
            self.geofences[fence.fence_id] = fence
            logger.info(
                f"Geofence added: {fence.name} ({fence.zone.value}, "
                f"policy={fence.policy})"
            )

    def remove_geofence(self, fence_id: str) -> bool:
        """Remove a geofence. Returns True if it existed."""
        with self._lock:
            if fence_id in self.geofences:
                del self.geofences[fence_id]
                return True
            return False

    def get_geofences(self) -> List[dict]:
        """Return all geofences as dicts."""
        with self._lock:
            return [f.to_dict() for f in self.geofences.values()]

    # ── Queries ───────────────────────────────────────────────────

    def get_zone_summary(self) -> dict:
        """Return device count per zone."""
        with self._lock:
            counts = defaultdict(int)
            for zone in self.device_zones.values():
                counts[zone.value] += 1
            return {
                "total_devices": len(self.device_zones),
                "by_zone": dict(counts),
            }

    # ── Pruning ───────────────────────────────────────────────────

    def prune(self, active_macs: Set[str]) -> None:
        """Remove zone tracking for MACs no longer active."""
        active_macs = {mac.lower() for mac in active_macs}
        with self._lock:
            stale = [
                mac for mac in self.device_zones
                if mac not in active_macs
            ]
            for mac in stale:
                del self.device_zones[mac]
                self._rssi_ema.pop(mac, None)
            if stale:
                logger.debug(f"Zone engine pruned {len(stale)} stale MACs")

    def get_state_size(self) -> dict:
        """Return memory state metrics for monitoring unbounded growth."""
        with self._lock:
            return {
                "tracked_devices": len(self.device_zones),
                "rssi_samples": len(self._rssi_ema),
                "geofences": len(self.geofences),
            }
