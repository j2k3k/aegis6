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

logger = logging.getLogger("aegis6.rules")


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


def _eval_ble_mac_randomization(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect potential BLE MAC randomization patterns."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    try:
        first_octet = int(bssid.split(":")[0], 16)
        if first_octet & 0x02:  # Locally administered bit
            age = time.time() - dev.first_seen if dev else 0
            if dev and age < 30:
                return True, f"Locally-administered BLE MAC, age {age:.0f}s"
    except (ValueError, IndexError):
        pass
    return False, ""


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
    except Exception as e:
        logger.debug(f"Behavioral eval error for {bssid}: {e}")
    return False, ""
