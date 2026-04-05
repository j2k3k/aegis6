"""BLE (Bluetooth Low Energy) detection rules."""

import time
import logging
import numpy as np
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


def _eval_ble_rpa_resolved(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when an RPA is resolved to known identity."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    resolved = ctx.get("resolved_identity", "")
    return (True, f"RPA resolved: {resolved}") if resolved else (False, "")


def _eval_ble_rssi_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE RSSI variance indicating relay/replay attack.

    BLE RSSI variance >80 dBm² in 8+ samples indicates relay/replay attack or severe multipath.
    Normal single-device variance is <30 dBm² at stable distance.

    Physical basis: BLE RSSI range is -26 to -100 dBm (74 dBm total range). Variance >200
    is unrealistic as it would require readings outside transmission range. Real relay attacks
    show RSSI swings of 40+ dBm in rapid succession (e.g., -40 to -80 dBm).
    """
    if ctx.get("device_type", "WIFI") != "BLE" or not dev or len(dev.signal_history) < 8:
        return False, ""
    recent = list(dev.signal_history)[-8:]
    variance = float(np.var(recent))
    return (True, f"BLE RSSI variance {variance:.0f} dBm²") if variance > 80 else (False, "")


def _eval_ble_proximity_alert(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when resolved BLE identity enters close proximity (<threshold m)."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev or not ble_dev.resolved_identity:
        return False, ""

    distance = getattr(ble_dev, 'distance_m', 0.0)
    threshold = CONFIG.get("btrpa_alert_within", 0.0)
    if threshold <= 0:
        threshold = 5.0
    if 0 < distance <= threshold:
        return True, (f"Resolved '{ble_dev.resolved_identity}' within {distance:.1f}m (threshold {threshold:.0f}m)")
    return False, ""


def _eval_ble_wifi_correlation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Correlate resolved BLE identity with active WiFi threats."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev or not ble_dev.resolved_identity:
        return False, ""

    now = time.time()
    try:
        from database import db_read
        rows = db_read(
            "SELECT bssid, anomaly_type, severity, details FROM alerts "
            "WHERE severity IN ('HIGH', 'CRITICAL') AND timestamp > ? "
            "ORDER BY timestamp DESC LIMIT 10",
            [now - 300]
        )
        wifi_threats = [
            r for r in rows if r[1] in ("EVIL_TWIN", "KARMA_ATTACK", "DEAUTH_FLOOD",
                                        "EVIL_TWIN_TOOL", "WIFI_PINEAPPLE", "SUSPICIOUS_MESH")
        ]
        if not wifi_threats:
            return False, ""
        threat = wifi_threats[0]
        distance_str = f" at {getattr(ble_dev, 'distance_m', 0.0):.1f}m" if getattr(ble_dev, 'distance_m', 0.0) > 0 else ""
        return True, (f"Resolved BLE '{ble_dev.resolved_identity}'{distance_str} near {threat[1]} on {threat[0]}")
    except Exception:
        return False, ""


def _eval_findmy_tracker(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect Apple Find My / OpenHaystack / DIY AirTag trackers.

    AirTag broadcast characteristics:
      - Registered AirTags: broadcast every 2 seconds with rotating public keys (changes every 15 minutes)
      - Unregistered AirTags: advertise at 33ms intervals
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev or not ble_dev.findmy_detected:
        return False, ""

    indicators = []
    is_clone = False

    try:
        first_byte = int(bssid.split(":")[0], 16)
        if first_byte & 0xC0 == 0xC0:
            indicators.append("random MAC (key-derived)")
    except (ValueError, IndexError):
        pass

    name = ble_dev.name or ""
    if not name or name in ("Unknown", ""):
        indicators.append("no device name")
        is_clone = True
    elif "airtag" in name.lower():
        indicators.append(f"name='{name}'")

    if ble_dev.scan_count <= 2 and ble_dev.is_rpa:
        indicators.append("ephemeral (key rotating)")
        is_clone = True

    vendor = ble_dev.vendor or ""
    clone_vendors = ("espressif", "nordic", "randomized", "unknown")
    if any(v in vendor.lower() for v in clone_vendors):
        indicators.append(f"vendor={vendor}")
        is_clone = True

    device_type = "OpenHaystack/DIY clone" if is_clone else "Apple Find My accessory"
    indicator_str = ", ".join(indicators) if indicators else "OF payload detected"
    distance_str = f", ~{ble_dev.distance_m:.1f}m away" if ble_dev.distance_m and ble_dev.distance_m > 0 else ""

    return True, f"[{device_type}] BLE tracker: {bssid} ({indicator_str}{distance_str})"


def _eval_behavioral(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Evaluate behavioral signatures for device identity."""
    if not state.behavioral_engine or not state.identity_engine:
        return False, ""
    try:
        ident = state.identity_engine.get_identity(bssid)
        if not ident:
            return False, ""
        sigs = state.behavioral_engine.evaluate(ident.identity_id)
        high_conf = [s for s in sigs if s["confidence"] > 0.6]
        if high_conf:
            best = max(high_conf, key=lambda s: s["confidence"])
            all_names = ", ".join(s["signature"] for s in high_conf)
            return True, f"[{all_names}] {best['details']} (conf={best['confidence']:.2f})"
    except (KeyError, IndexError, AttributeError, TypeError) as e:
        logger.debug(f"Behavioral eval error: {e}")
    return False, ""


_ble_adv_flood_window = []
_ble_adv_flood_last_alert = 0.0


def _eval_ble_adv_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE advertising flood (spam attack with many unique MACs).

    Normal BLE advertisement rate: 20ms to 10.24s intervals. Typical devices: 100ms-1s.
    Flipper Zero BLE spam attack: rapid-fire with random MACs showing similar RSSI.

    Attack signature: many UNIQUE device names/MACs appearing in rapid succession from
    similar RSSI (same physical location). Android mitigates with 5-notification limit
    per device. Attack is detected by many unique MACs, not high rate from single device.

    Detection threshold: >30 unique new BLE devices per 10 seconds = likely spam attack.
    """
    global _ble_adv_flood_window, _ble_adv_flood_last_alert

    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    now = time.time()
    window_sec = CONFIG.get("ble_adv_flood_window", 10)
    threshold = CONFIG.get("ble_adv_flood_threshold", 30)

    _ble_adv_flood_window.append((now, bssid))
    cutoff = now - window_sec
    _ble_adv_flood_window = [(t, m) for t, m in _ble_adv_flood_window if t > cutoff]

    unique_macs = set(m for _, m in _ble_adv_flood_window)
    unique_count = len(unique_macs)

    if unique_count < threshold or now - _ble_adv_flood_last_alert < 30:
        return False, ""

    _ble_adv_flood_last_alert = now

    apple_count = 0
    for mac in unique_macs:
        with state.lock:
            ble_dev = state.ble_devices.get(mac)
        if ble_dev:
            mfr = getattr(ble_dev, 'manufacturer_data', b'') or b''
            if b'\x4c\x00' in mfr:
                apple_count += 1

    attack_type = "Apple spam" if apple_count > unique_count * 0.5 else "BLE advertising flood"
    return True, f"{attack_type}: {unique_count} MACs in {window_sec}s (threshold {threshold})"
