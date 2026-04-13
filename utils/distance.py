"""
Aegis-6 — Distance estimation from signal strength (FSPL).
"""
import math
import logging
from typing import Optional
from config import CONFIG

logger = logging.getLogger(__name__)


def calculate_distance(signal_dbm, freq_mhz: int,
                       antenna_gain: float | None = None) -> float:
    """Free-space path loss → distance in feet, adjusted for antenna gain."""
    try:
        if signal_dbm is None or freq_mhz is None:
            return 0.0
        if signal_dbm >= 0 or freq_mhz <= 0:
            return 0.0
        if antenna_gain is None:
            antenna_gain = CONFIG.get("antenna_gain_dbi", 5.0)
        # Subtract antenna gain from the path loss equation
        adjusted_signal = signal_dbm + antenna_gain
        exp = (27.55 - (20 * math.log10(freq_mhz)) + abs(adjusted_signal)) / 20.0
        return float(round(10 ** exp * 3.281, 1))
    except (ValueError, OverflowError, TypeError):
        return 0.0


def estimate_distance_ft(signal_dbm: int, freq_mhz: int = 2437) -> Optional[float]:
    """Simple FSPL distance estimate in feet. No antenna gain adjustment.

    Used by dashboard endpoints that don't have per-device frequency data.
    For the full version with antenna gain, use calculate_distance().
    """
    try:
        if signal_dbm is None:
            return None
        dist_m = 10 ** ((27.55 - 20 * math.log10(freq_mhz) + abs(signal_dbm)) / 20)
        return round(dist_m * 3.281, 1)
    except (ValueError, ZeroDivisionError, TypeError):
        return None
