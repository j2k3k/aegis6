"""
Aegis-6 Antenna Gain Profile Module

Models directional antenna gain patterns for RSSI-based bearing estimation.
Supports common antenna types used in WiFi direction finding:
- Omnidirectional (dipole/rubber duck)
- Yagi (directional, narrow beam)
- Panel/patch (directional, moderate beam)
- Cantenna (directional, moderate beam)

The gain pattern is used to:
1. Convert raw RSSI vs angle measurements into bearing estimates
2. Apply antenna correction factors for more accurate bearing
3. Estimate bearing confidence based on pattern characteristics
"""
from __future__ import annotations

import math
import logging
from typing import List, Tuple, Optional, Dict, Any

logger = logging.getLogger(__name__)


# ── Antenna type definitions ──────────────────────────────────────────────

ANTENNA_PROFILES: Dict[str, dict] = {
    "omni": {
        "label": "Omnidirectional (dipole)",
        "half_power_beamwidth": 360,  # degrees
        "gain_dbi": 2.0,
        "method": "body_shielding",   # bearing from RSSI minimum + 180°
        "bearing_accuracy_deg": 30,   # typical accuracy
        "description": "Standard rubber duck / dipole. Uses body shielding for bearing.",
    },
    "yagi": {
        "label": "Yagi-Uda",
        "half_power_beamwidth": 30,   # degrees (typical 5-element yagi)
        "gain_dbi": 12.0,
        "method": "peak_gain",        # bearing from RSSI maximum
        "bearing_accuracy_deg": 10,
        "description": "Directional beam antenna. Point at target for peak signal.",
    },
    "panel": {
        "label": "Panel / Patch",
        "half_power_beamwidth": 60,
        "gain_dbi": 9.0,
        "method": "peak_gain",
        "bearing_accuracy_deg": 15,
        "description": "Flat panel antenna. Point face toward target.",
    },
    "cantenna": {
        "label": "Cantenna / Waveguide",
        "half_power_beamwidth": 40,
        "gain_dbi": 10.0,
        "method": "peak_gain",
        "bearing_accuracy_deg": 12,
        "description": "Pringles can / waveguide. Point opening at target.",
    },
}

DEFAULT_PROFILE = "omni"


# ── Bearing estimation from RSSI samples ──────────────────────────────────

def estimate_bearing(
    samples: List[Tuple[float, float]],
    profile: str = "omni",
) -> dict[str, Any]:
    """Estimate bearing from a set of (angle_deg, rssi_dbm) samples.

    For directional antennas (yagi/panel/cantenna): bearing = angle of peak RSSI.
    For omnidirectional: bearing = angle of minimum RSSI + 180° (body shielding).

    Returns:
        {
            "bearing_deg": float,        # 0-360
            "confidence": float,         # 0.0-1.0
            "method": str,               # "peak_gain" or "body_shielding"
            "profile": str,              # antenna profile used
            "accuracy_deg": float,       # expected accuracy
            "peak_rssi": float,
            "min_rssi": float,
            "sample_count": int,
        }
    """
    if len(samples) < 4:
        return {
            "bearing_deg": None,
            "confidence": 0.0,
            "method": "insufficient_data",
            "profile": profile,
            "accuracy_deg": 180,
            "peak_rssi": None,
            "min_rssi": None,
            "sample_count": len(samples),
        }

    prof = ANTENNA_PROFILES.get(profile, ANTENNA_PROFILES[DEFAULT_PROFILE])
    angles = [s[0] % 360 for s in samples]
    rssis = [s[1] for s in samples]

    peak_rssi = max(rssis)
    min_rssi = min(rssis)
    avg_rssi = sum(rssis) / len(rssis)
    spread = peak_rssi - min_rssi

    if prof["method"] == "peak_gain":
        # Weighted centroid around peak for sub-sample accuracy
        bearing = _weighted_peak_bearing(angles, rssis)
        margin = peak_rssi - avg_rssi
        confidence = min(1.0, margin / 8.0)  # 8dB margin = full confidence
    else:
        # Body shielding: minimum RSSI direction + 180°
        bearing = _weighted_dip_bearing(angles, rssis)
        bearing = (bearing + 180) % 360
        margin = avg_rssi - min_rssi
        confidence = min(1.0, margin / 6.0)  # 6dB dip = full confidence

    # Adjust confidence based on sample count and spread
    sample_factor = min(1.0, len(samples) / 12)  # 12+ samples = full
    spread_factor = min(1.0, spread / 10.0)       # 10dB spread = good
    confidence *= sample_factor * max(0.3, spread_factor)

    return {
        "bearing_deg": round(bearing, 1),
        "confidence": round(confidence, 3),
        "method": prof["method"],
        "profile": profile,
        "accuracy_deg": prof["bearing_accuracy_deg"],
        "peak_rssi": peak_rssi,
        "min_rssi": min_rssi,
        "sample_count": len(samples),
    }


def _weighted_peak_bearing(angles: list[float], rssis: list[float]) -> float:
    """Compute bearing as RSSI-weighted centroid of angles near peak."""
    peak = max(rssis)
    threshold = peak - 6  # within 6dB of peak
    wx, wy = 0.0, 0.0
    for ang, r in zip(angles, rssis, strict=True):
        if r >= threshold:
            w = 10 ** ((r - threshold) / 10)  # linear weight
            rad = math.radians(ang)
            wx += w * math.cos(rad)
            wy += w * math.sin(rad)
    return math.degrees(math.atan2(wy, wx)) % 360


def _weighted_dip_bearing(angles: list[float], rssis: list[float]) -> float:
    """Compute bearing as inverse-RSSI-weighted centroid (dip direction)."""
    peak = max(rssis)
    wx, wy = 0.0, 0.0
    for ang, r in zip(angles, rssis, strict=True):
        w = 10 ** ((peak - r) / 10)  # stronger weight for lower RSSI
        rad = math.radians(ang)
        wx += w * math.cos(rad)
        wy += w * math.sin(rad)
    return math.degrees(math.atan2(wy, wx)) % 360


# ── RSSI-to-distance path loss model ─────────────────────────────────────

def rssi_to_distance_m(
    rssi: float,
    tx_power: float = -40.0,
    path_loss_exp: float = 2.7,
    profile: str = "omni",
) -> float:
    """Estimate distance in meters from RSSI using log-distance path loss model.

    d = 10^((tx_power + gain - rssi) / (10 * n))

    Args:
        rssi: Measured signal strength in dBm
        tx_power: Transmitter power at 1 meter (dBm), default -40
        path_loss_exp: Path loss exponent (2.0=free space, 2.7=indoor, 3.5=dense)
        profile: Antenna profile name (adds gain correction)
    """
    prof = ANTENNA_PROFILES.get(profile, ANTENNA_PROFILES[DEFAULT_PROFILE])
    gain = prof["gain_dbi"]
    effective_rssi = rssi - gain  # remove antenna gain for distance calc
    if effective_rssi >= tx_power:
        return 0.3  # closer than reference distance
    exponent = (tx_power - effective_rssi) / (10 * path_loss_exp)
    return float(round(10 ** exponent, 1))


# ── Multi-sample bearing refinement ──────────────────────────────────────

def refine_bearing_multi_scan(
    scans: list[dict[str, Any]],
) -> dict[str, Any]:
    """Combine multiple bearing scans for improved accuracy.

    Takes a list of scan results (from estimate_bearing) and produces
    a confidence-weighted average bearing.

    Returns refined bearing dict with combined confidence.
    """
    if not scans:
        return {"bearing_deg": None, "confidence": 0.0, "method": "no_scans", "scan_count": 0}

    valid = [s for s in scans if s.get("bearing_deg") is not None and s.get("confidence", 0) > 0]
    if not valid:
        return {"bearing_deg": None, "confidence": 0.0, "method": "no_valid_scans", "scan_count": len(scans)}

    if len(valid) == 1:
        return valid[0]

    # Weighted circular mean
    wx, wy, total_w = 0.0, 0.0, 0.0
    for s in valid:
        w = s["confidence"]
        rad = math.radians(s["bearing_deg"])
        wx += w * math.cos(rad)
        wy += w * math.sin(rad)
        total_w += w

    avg_bearing = math.degrees(math.atan2(wy / total_w, wx / total_w)) % 360

    # Combined confidence: improves with more scans and agreement
    r = math.sqrt((wx / total_w) ** 2 + (wy / total_w) ** 2)  # 0-1, 1=perfect agreement
    avg_conf = total_w / len(valid)
    combined_confidence = min(1.0, avg_conf * r * min(1.3, 1.0 + len(valid) * 0.1))

    return {
        "bearing_deg": round(avg_bearing, 1),
        "confidence": round(combined_confidence, 3),
        "method": "multi_scan",
        "profile": valid[0].get("profile", "omni"),
        "accuracy_deg": max(5, valid[0].get("accuracy_deg", 30) / math.sqrt(len(valid))),
        "scan_count": len(valid),
    }


# ── Triangulation from multiple bearing lines ────────────────────────────

def triangulate_from_bearings(
    observations: list[tuple[float, float, float, float]],
) -> dict[str, Any] | None:
    """Estimate target position from multiple sensor bearing observations.

    Args:
        observations: List of (sensor_lat, sensor_lon, bearing_deg, confidence)
                      Need at least 2 observations from different positions.

    Returns:
        {"lat": float, "lon": float, "accuracy_m": float, "method": "bearing_triangulation"}
        or None if insufficient data.
    """
    if len(observations) < 2:
        return None

    # Use weighted least-squares intersection of bearing lines
    # Convert to local cartesian (meters from first sensor)
    ref_lat, ref_lon = observations[0][0], observations[0][1]
    m_per_deg_lat = 111320
    m_per_deg_lon = 111320 * math.cos(math.radians(ref_lat))

    lines = []
    for lat, lon, bearing, conf in observations:
        x = (lon - ref_lon) * m_per_deg_lon
        y = (lat - ref_lat) * m_per_deg_lat
        rad = math.radians(bearing)
        dx = math.sin(rad)
        dy = math.cos(rad)
        lines.append((x, y, dx, dy, conf))

    # Weighted least-squares intersection
    a11, a12, a22 = 0.0, 0.0, 0.0
    b1, b2 = 0.0, 0.0

    for x, y, dx, dy, w in lines:
        # Line: point (x,y) + t*(dx,dy)
        # Normal form: -dy*(X-x) + dx*(Y-y) = 0
        nx, ny = -dy, dx
        d = nx * x + ny * y
        a11 += w * nx * nx
        a12 += w * nx * ny
        a22 += w * ny * ny
        b1 += w * nx * d
        b2 += w * ny * d

    det = a11 * a22 - a12 * a12
    if abs(det) < 1e-10:
        return None  # Lines are parallel

    est_x = (a22 * b1 - a12 * b2) / det
    est_y = (-a12 * b1 + a11 * b2) / det

    est_lat = ref_lat + est_y / m_per_deg_lat
    est_lon = ref_lon + est_x / m_per_deg_lon

    # Rough accuracy estimate from bearing accuracy and baseline distance
    avg_accuracy = sum(o[3] for o in observations) / len(observations)
    accuracy_m = max(5, 50 * (1 - avg_accuracy))

    return {
        "lat": round(est_lat, 7),
        "lon": round(est_lon, 7),
        "accuracy_m": round(accuracy_m, 1),
        "method": "bearing_triangulation",
        "bearing_count": len(observations),
    }


def get_antenna_profiles() -> dict[str, dict[str, Any]]:
    """Return all available antenna profiles for API/UI."""
    return ANTENNA_PROFILES
