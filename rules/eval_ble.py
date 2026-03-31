"""
BLE (Bluetooth Low Energy) detection rules.
"""

import time
import logging
import numpy as np
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


def _eval_ble_rpa_resolved(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when an RPA is resolved to a known identity."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    resolved = ctx.get("resolved_identity", "")
    if resolved:
        return True, f"RPA resolved to known identity: {resolved}"
    return False, ""


def _eval_ble_rssi_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE devices with rapidly changing RSSI (relay/replay)."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    if not dev or len(dev.signal_history) < 5:
        return False, ""

    # FIX #2: numpy imported at top level
    recent = list(dev.signal_history)[-8:]
    variance = float(np.var(recent))

    if variance > 200:
        return True, f"BLE RSSI variance {variance:.0f}"
    return False, ""


## _eval_ble_mac_randomization REMOVED — pure noise, every modern phone uses BLE MAC randomization.


def _eval_ble_proximity_alert(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when a resolved BLE identity enters close proximity."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev:
        return False, ""

    if not ble_dev.resolved_identity:
        return False, ""

    distance = getattr(ble_dev, 'distance_m', 0.0)
    threshold = CONFIG.get("btrpa_alert_within", 0.0)
    if threshold <= 0:
        threshold = 5.0  # default 5m if not configured

    if 0 < distance <= threshold:
        return True, (f"Resolved identity '{ble_dev.resolved_identity}' "
                      f"within {distance:.1f}m (threshold {threshold:.0f}m)")
    return False, ""


def _eval_ble_wifi_correlation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Cross-correlate resolved BLE identity with active WiFi threats.
    Fires when a known BLE device is near an evil twin or rogue AP.
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev or not ble_dev.resolved_identity:
        return False, ""

    # Check if there are any active high-severity WiFi alerts
    now = time.time()
    wifi_threats = []
    try:
        from database import db_read
        rows = db_read(
            "SELECT bssid, anomaly_type, severity, details FROM alerts "
            "WHERE severity IN ('HIGH', 'CRITICAL') "
            "AND timestamp > ? ORDER BY timestamp DESC LIMIT 10",
            [now - 300]  # last 5 minutes
        )
        wifi_threats = [
            {"bssid": r[0], "type": r[1], "severity": r[2], "details": r[3]}
            for r in rows
            if r[1] in ("EVIL_TWIN", "KARMA_ATTACK", "DEAUTH_FLOOD",
                         "EVIL_TWIN_TOOL", "WIFI_PINEAPPLE", "SUSPICIOUS_MESH")
        ]
    except Exception:
        return False, ""

    if not wifi_threats:
        return False, ""

    threat = wifi_threats[0]
    distance_str = ""
    distance = getattr(ble_dev, 'distance_m', 0.0)
    if distance > 0:
        distance_str = f" at {distance:.1f}m"

    return True, (f"Resolved BLE identity '{ble_dev.resolved_identity}'{distance_str} "
                  f"near active {threat['type']} on {threat['bssid']}")


def _eval_findmy_tracker(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect Apple Find My / OpenHaystack / DIY AirTag trackers.

    These devices broadcast BLE advertisements with Apple's company ID (0x004C)
    and the Offline Finding (OF) payload type 0x12, length 0x19.
    The 28-byte P-224 public key is split between the BLE address and the
    advertisement payload. Genuine AirTags and OpenHaystack clones (ESP32,
    nRF52, etc.) both use this exact format.

    Detection heuristics:
    1. Apple OF payload signature (0x12 0x19) in manufacturer data
    2. Randomized MAC (upper bits set — key material in address)
    3. No device name (genuine AirTags may have a name, clones often don't)
    4. Rapid key rotation (stealth clones cycle keys to evade tracking)
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev:
        return False, ""

    if not ble_dev.findmy_detected:
        return False, ""

    # Classify as likely genuine AirTag vs DIY/OpenHaystack clone
    indicators = []
    is_clone = False

    # Check 1: Randomized MAC with upper 2 bits set (key in address)
    try:
        first_byte = int(bssid.split(":")[0], 16)
        if first_byte & 0xC0 == 0xC0:
            indicators.append("random MAC (key-derived)")
    except (ValueError, IndexError):
        pass

    # Check 2: No name suggests clone (AirTags announce as "AirTag")
    name = ble_dev.name or ""
    if not name or name in ("Unknown", ""):
        indicators.append("no device name")
        is_clone = True
    elif "airtag" in name.lower():
        indicators.append(f"name='{name}'")

    # Check 3: Very low scan count with randomized MAC suggests key rotation
    if ble_dev.scan_count <= 2 and ble_dev.is_rpa:
        indicators.append("ephemeral (key rotating)")
        is_clone = True

    # Check 4: Non-Apple vendor OUI (ESP32, nRF52 clones have Espressif/Nordic OUI)
    vendor = ble_dev.vendor or ""
    clone_vendors = ("espressif", "nordic", "randomized", "unknown")
    if any(v in vendor.lower() for v in clone_vendors):
        indicators.append(f"vendor={vendor}")
        is_clone = True

    device_type = "OpenHaystack/DIY clone" if is_clone else "Apple Find My accessory"
    indicator_str = ", ".join(indicators) if indicators else "OF payload detected"

    distance_str = ""
    if ble_dev.distance_m and ble_dev.distance_m > 0:
        distance_str = f", ~{ble_dev.distance_m:.1f}m away"

    return True, (f"[{device_type}] Apple Offline Finding BLE tracker detected: "
                  f"{bssid} ({indicator_str}{distance_str})")


def _eval_behavioral(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Evaluate behavioral signatures for the device's identity."""
    if not state.behavioral_engine or not state.identity_engine:
        return False, ""
    try:
        ident = state.identity_engine.get_identity(bssid)
        if not ident:
            return False, ""
        sigs = state.behavioral_engine.evaluate(ident.identity_id)
        # Filter for high-confidence signatures
        high_conf = [s for s in sigs if s["confidence"] > 0.6]
        if high_conf:
            best = max(high_conf, key=lambda s: s["confidence"])
            all_names = ", ".join(s["signature"] for s in high_conf)
            return True, f"[{all_names}] {best['details']} (conf={best['confidence']:.2f})"
    except (KeyError, IndexError, AttributeError, TypeError) as e:
        logger.debug(f"Behavioral eval error for {bssid}: {e}")
    return False, ""


# ── BLE advertisement flood tracking state ───────────────────────
_ble_adv_flood_window: list = []  # list of (timestamp, mac) tuples
_ble_adv_flood_last_alert: float = 0.0


def _eval_ble_adv_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE advertising flood / notification spam attacks.

    Research basis:
      - DEF CON 31 (2023): Demonstration of BLE notification spam using
        Raspberry Pi + custom firmware. Floods iOS/Android with phantom
        pairing popups by broadcasting spoofed BLE advertisements.
      - Flipper Zero BLE spam module: Sends Apple TV, AirPods, Samsung
        SmartTag, and Windows Swift Pair notifications at high rate.
      - BlueDoS (SECRYPT 2024): Novel BLE DoS via advertising flood that
        exhausts target device BLE scanning resources.
      - iOS 17.2 added partial mitigation, but attack still effective on
        older OS and non-Apple devices.

    Detection method:
      Track the rate of *unique* BLE MAC addresses seen in a sliding window.
      A legitimate environment sees gradual churn. An advertising flood
      produces 50-200+ unique MACs per second (each spoofed advertisement
      uses a different random MAC).

    Thresholds (configurable):
      - Window: 10 seconds
      - Threshold: 50 unique MACs (CONFIG "ble_adv_flood_threshold")
      A typical busy conference might see 5-15 new BLE MACs per 10s window.
      50+ is unambiguously an advertising flood.
    """
    global _ble_adv_flood_window, _ble_adv_flood_last_alert

    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    now = time.time()
    window_sec = CONFIG.get("ble_adv_flood_window", 10)
    threshold = CONFIG.get("ble_adv_flood_threshold", 50)

    # Record this BLE advertisement
    _ble_adv_flood_window.append((now, bssid))

    # Prune entries older than window
    cutoff = now - window_sec
    _ble_adv_flood_window = [(t, m) for t, m in _ble_adv_flood_window if t > cutoff]

    # Count unique MACs in window
    unique_macs = set(m for _, m in _ble_adv_flood_window)
    unique_count = len(unique_macs)

    if unique_count < threshold:
        return False, ""

    # Rate-limit this alert (don't fire every frame during a flood)
    if now - _ble_adv_flood_last_alert < 30:
        return False, ""
    _ble_adv_flood_last_alert = now

    # Check for Apple-specific spam signatures
    apple_count = 0
    for mac in unique_macs:
        with state.lock:
            ble_dev = state.ble_devices.get(mac)
        if ble_dev:
            mfr = getattr(ble_dev, 'manufacturer_data', b'') or b''
            # Apple company ID is 0x004C (little-endian: 4C 00)
            if b'\x4c\x00' in mfr:
                apple_count += 1

    attack_type = "Apple notification spam" if apple_count > unique_count * 0.5 else "BLE advertising flood"

    return True, (
        f"{attack_type}: {unique_count} unique BLE MACs in {window_sec}s window "
        f"(threshold {threshold}). "
        f"Likely Flipper Zero / BLE DoS tool active."
    )
