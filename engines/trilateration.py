"""
Aegis-6 Multi-Adapter Trilateration Engine (Sprint 9 — Phase B)

Manages sensor positions and computes estimated device positions from
multiple bearing observations using weighted least-squares intersection.

Sensor positions can come from:
  1. Manual registration via API (fixed adapter locations)
  2. GPS position at time of bearing scan (mobile/single adapter)
  3. Per-adapter GPS (multiple adapters with own GPS receivers)

The engine auto-triggers trilateration whenever a device has 2+ bearing
observations from different sensor positions.
"""

from __future__ import annotations

import time
import math
import logging
import threading
from typing import Any, Dict, List, Optional, Tuple
from collections import defaultdict

from state import state

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════
#  Bearing Observation Store
# ═══════════════════════════════════════════════════════════════════

# Per-device bearing observations: bssid -> list of BearingObs
_observations: Dict[str, list] = defaultdict(list)
_lock = threading.Lock()

# Max observations per device (keep most recent)
_MAX_OBS = 20
# Max age of observations for trilateration (seconds)
_OBS_MAX_AGE = 300  # 5 minutes


class BearingObs:
    """A single bearing observation from a sensor position."""
    __slots__ = ('sensor_lat', 'sensor_lon', 'sensor_id',
                 'bearing_deg', 'confidence', 'timestamp')

    def __init__(self, sensor_lat: float, sensor_lon: float, sensor_id: str,
                 bearing_deg: float, confidence: float, timestamp: float = 0):
        self.sensor_lat = sensor_lat
        self.sensor_lon = sensor_lon
        self.sensor_id = sensor_id
        self.bearing_deg = bearing_deg
        self.confidence = confidence
        self.timestamp = timestamp or time.time()


# ═══════════════════════════════════════════════════════════════════
#  Sensor Position Management
# ═══════════════════════════════════════════════════════════════════

def register_sensor(adapter_id: str, lat: float, lon: float,
                    alt: float = 0.0, label: str = "") -> None:  # type: ignore
    """Register or update a sensor adapter's known position."""
    state.sensor_positions[adapter_id] = {
        "lat": lat, "lon": lon, "alt": alt,
        "label": label or adapter_id,
        "updated_at": time.time(),
    }
    logger.info(f"Sensor registered: {adapter_id} at ({lat:.6f}, {lon:.6f})")


def remove_sensor(adapter_id: str) -> None:  # type: ignore
    """Remove a sensor position."""
    state.sensor_positions.pop(adapter_id, None)


def get_sensors() -> Dict[str, dict[str, Any]]:  # type: ignore
    """Return all registered sensor positions."""
    return dict(state.sensor_positions)


def get_sensor_position(adapter_id: str = "default") -> Optional[Tuple[float, float]]:  # type: ignore
    """Get a sensor's (lat, lon) or fall back to GPS cache."""
    pos = state.sensor_positions.get(adapter_id)
    if pos and pos["lat"] != 0:
        return (pos["lat"], pos["lon"])
    # Fall back to GPS cache
    gps = state.gps_cache
    if gps.get("lat") and gps.get("lon"):
        return (gps["lat"], gps["lon"])
    return None


# ═══════════════════════════════════════════════════════════════════
#  Bearing Observation Recording
# ═══════════════════════════════════════════════════════════════════

def record_bearing(bssid: str, bearing_deg: float, confidence: float,
                   sensor_id: str = "default") -> None:  # type: ignore
    """
    Record a bearing observation for a device.

    Automatically attaches the sensor's current position.
    If 2+ observations exist from different positions, triggers trilateration.
    """
    pos = get_sensor_position(sensor_id)
    if not pos:
        logger.debug(f"No sensor position for {sensor_id}, skipping bearing record")
        return

    obs = BearingObs(
        sensor_lat=pos[0], sensor_lon=pos[1],
        sensor_id=sensor_id,
        bearing_deg=bearing_deg, confidence=confidence,
    )

    with _lock:
        _observations[bssid.upper()].append(obs)
        # Trim to max
        if len(_observations[bssid.upper()]) > _MAX_OBS:
            _observations[bssid.upper()] = _observations[bssid.upper()][-_MAX_OBS:]

    # Auto-trilaterate if we have enough observations
    _try_trilaterate(bssid.upper())


def get_observations(bssid: str) -> List[dict[str, Any]]:  # type: ignore
    """Return bearing observations for a device."""
    now = time.time()
    with _lock:
        obs_list = _observations.get(bssid.upper(), [])
        return [
            {
                "sensor_lat": o.sensor_lat, "sensor_lon": o.sensor_lon,
                "sensor_id": o.sensor_id,
                "bearing_deg": o.bearing_deg, "confidence": o.confidence,
                "timestamp": o.timestamp,
                "age_sec": round(now - o.timestamp, 1),
            }
            for o in obs_list if now - o.timestamp < _OBS_MAX_AGE
        ]


# ═══════════════════════════════════════════════════════════════════
#  Trilateration Computation
# ═══════════════════════════════════════════════════════════════════

def _try_trilaterate(bssid: str) -> None:  # type: ignore
    """
    Attempt trilateration for a device if sufficient observations exist.

    Requires 2+ observations from distinct sensor positions (>5m apart).
    Updates DeviceState.estimated_pos and position_accuracy_m.
    """
    now = time.time()

    with _lock:
        obs_list = [o for o in _observations.get(bssid, [])
                    if now - o.timestamp < _OBS_MAX_AGE]

    if len(obs_list) < 2:
        return

    # Filter to observations from distinct positions (>5m apart)
    distinct = _filter_distinct_positions(obs_list)
    if len(distinct) < 2:
        return

    # Build input for triangulate_from_bearings
    from engines.antenna_profile import triangulate_from_bearings
    bearing_inputs = [
        (o.sensor_lat, o.sensor_lon, o.bearing_deg, o.confidence)
        for o in distinct
    ]

    result = triangulate_from_bearings(bearing_inputs)
    if not result:
        return

    # Update DeviceState
    dev = state.device_history.get(bssid)
    if dev:
        dev.estimated_pos = (result["lat"], result["lon"])
        dev.position_accuracy_m = result["accuracy_m"]
        logger.info(
            f"Trilaterated {bssid}: ({result['lat']:.6f}, {result['lon']:.6f}) "
            f"accuracy={result['accuracy_m']:.0f}m from {len(distinct)} bearings"
        )


def _filter_distinct_positions(obs_list: list[BearingObs], min_dist_m: float = 5.0) -> list[BearingObs]:  # type: ignore
    """
    Keep only the best (highest confidence) observation per distinct sensor position.
    Two positions are distinct if they're > min_dist_m apart.
    """
    groups = []
    for obs in obs_list:
        placed = False
        for group in groups:
            ref = group[0]
            dist = _haversine_m(ref.sensor_lat, ref.sensor_lon,
                                obs.sensor_lat, obs.sensor_lon)
            if dist < min_dist_m:
                group.append(obs)
                placed = True
                break
        if not placed:
            groups.append([obs])

    # From each group, pick the highest-confidence observation
    best = []
    for group in groups:
        group.sort(key=lambda o: o.confidence, reverse=True)
        best.append(group[0])

    return best


def _haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:  # type: ignore
    """Haversine distance in meters."""
    R = 6371000
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (math.sin(dlat / 2) ** 2 +
         math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) *
         math.sin(dlon / 2) ** 2)
    a = min(1.0, max(0.0, a))  # Clamp to avoid NaN from float errors
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def compute_trilateration(bssid: str) -> Optional[dict[str, Any]]:  # type: ignore
    """
    On-demand trilateration for a specific device.
    Returns position dict or None.
    """
    _try_trilaterate(bssid.upper())
    with state.lock:
        dev = state.device_history.get(bssid.upper())
        if dev and dev.estimated_pos:
            return {
                "bssid": bssid.upper(),
                "lat": dev.estimated_pos[0],
                "lon": dev.estimated_pos[1],
                "accuracy_m": dev.position_accuracy_m,
                "observations": get_observations(bssid),
            }
    return None


def get_trilaterated_devices() -> List[dict[str, Any]]:  # type: ignore
    """Return all devices with estimated positions."""
    result = []
    with state.lock:
        items = list(state.device_history.items())
    for bssid, dev in items:
        if bssid.startswith("deauth_"):
            continue
        if dev.estimated_pos:
            from oui import get_vendor
            result.append({
                "bssid": bssid,
                "vendor": get_vendor(bssid) or "Unknown",
                "lat": dev.estimated_pos[0],
                "lon": dev.estimated_pos[1],
                "accuracy_m": dev.position_accuracy_m,
                "signal_dbm": dev.signal_history[-1] if dev.signal_history else None,
                "bearing_deg": dev.bearing_deg,
                "bearing_confidence": dev.bearing_confidence,
            })
    return result
