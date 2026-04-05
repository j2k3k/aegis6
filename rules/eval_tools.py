"""Threat tool signature detection rules."""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)

# Hak5 OUI 00:13:37 confirmed for Mark V/Nano/Tetra/Mark VII. PineAP behavioral detection supplements OUI check.
HAK5_OUIS = {"00:0c:43", "00:17:7c", "00:13:37"}

# Flipper Devices registered OUI 0C:FA:22 in 2024. Generic Espressif OUI matches have high false positive rates against legitimate IoT devices.
FLIPPER_OUIS = {"0c:fa:22"}

# Complete known ESP32 OUI set
ESP32_OUIS = {"24:0a:c4", "24:6f:28", "24:62:ab", "30:ae:a4",
              "08:3a:f2", "08:b6:1f", "40:22:d8", "7c:df:a1",
              "84:fc:e6", "ac:67:b2", "c8:c9:a3"}

# Complete known ESP8266 OUI set
ESP8266_OUIS = {"18:fe:34", "2c:3a:e8", "5c:cf:7f", "60:01:94",
                "a4:cf:12", "68:c6:3a", "a0:20:a6", "dc:4f:22"}

REALTEK_OUIS = {"00:e0:4c", "48:02:86", "50:2b:73", "80:26:89"}
ESPRESSIF_ALL = ESP32_OUIS | ESP8266_OUIS


def _get_oui(mac: str) -> str:
    """Extract OUI prefix from MAC address."""
    return mac.lower()[:8] if mac and len(mac) >= 8 else ""


def _eval_pineapple(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect WiFi Pineapple via behavioral signals (SSID pool, karma).

    Hak5 OUI 00:13:37 confirmed for Mark V/Nano/Tetra/Mark VII. PineAP behavioral
    detection supplements OUI check.
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    is_hak5 = oui in HAK5_OUIS
    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
    oui_note = f" [Hak5 OUI {oui}]" if is_hak5 else ""

    with state.lock:
        response_ssids = len(state.probe_response_tracker.get(bssid, set()))

    ssid_threshold = 5 if is_hak5 else 10
    karma_threshold = 5 if is_hak5 else 10

    if ssid_count > ssid_threshold:
        return True, (f"SSID pool attack: {ssid_count} SSIDs from {bssid} "
                      f"(vendor: {ctx.get('vendor', '?')}){oui_note}")
    if response_ssids > karma_threshold:
        detail = (f"Karma/PineAP attack: {bssid} responded to {response_ssids} "
                  f"probe SSIDs (vendor: {ctx.get('vendor', '?')}){oui_note}")
        # Behavioral indicator: single MAC responding to 5+ different SSIDs is strong PineAP/KARMA signature
        if response_ssids >= 5:
            detail += " [PineAP/KARMA behavioral indicator]"
        return True, detail
    return False, ""


def _eval_flipper(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect Flipper Zero via scoring (OUI, deauth activity, beacon flooding).

    Flipper Devices registered OUI 0C:FA:22 in 2024. Generic Espressif OUI matches
    have high false positive rates against legitimate IoT devices. Dedicated Flipper
    OUI check takes priority; fall back to ESP32 OUIs only with behavioral indicators.
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)

    # High-confidence Flipper detection: dedicated OUI
    if oui in FLIPPER_OUIS:
        indicators = [f"Flipper OUI ({oui})"]
        score = 50

        now = time.time()
        with state.lock:
            deauth_entries = state.deauth_source_tracker.get(bssid, [])
            recent_deauths = sum(1 for ts, _ in deauth_entries if now - ts < 60)
            if recent_deauths > 5:
                indicators.append(f"{recent_deauths} deauths/min")
                score += 40

        ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
        if ssid_count > 5:
            indicators.append(f"{ssid_count} SSIDs")
            score += 30

        age = now - dev.first_seen if dev.first_seen else 0
        if age < 60 and dev.frame_count > 50:
            indicators.append(f"{dev.frame_count} frames in {age:.0f}s")
            score += 20

        if indicators:
            return True, f"Flipper Zero ({oui}) attack indicators: {', '.join(indicators)} (score={score})"

    # Fallback: generic ESP32 OUI requires strong behavioral indicators to avoid false positives
    if oui not in ESP32_OUIS:
        return False, ""

    indicators = []
    score = 0
    now = time.time()

    # For generic ESP32: require both OUI match AND attack behavioral indicators
    with state.lock:
        deauth_entries = state.deauth_source_tracker.get(bssid, [])
        recent_deauths = sum(1 for ts, _ in deauth_entries if now - ts < 60)
        if recent_deauths > 5:
            indicators.append(f"{recent_deauths} deauths/min")
            score += 25  # Reduced confidence for generic ESP32

    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
    if ssid_count > 5:
        indicators.append(f"{ssid_count} SSIDs")
        score += 25  # Reduced confidence for generic ESP32

    age = now - dev.first_seen if dev.first_seen else 0
    if age < 60 and dev.frame_count > 50:
        indicators.append(f"{dev.frame_count} frames in {age:.0f}s")
        score += 15  # Reduced confidence for generic ESP32

    if age > 600:
        sigs = list(dev.signal_history)
        if len(sigs) >= 10:
            import numpy as _np
            sig_std = float(_np.std(sigs[-20:]))
            if sig_std < 6.0:
                score -= 20
                indicators.append(f"stable {age / 60:.0f}min (dampener)")

    # Higher threshold for generic ESP32 to reduce false positives against legitimate IoT
    if score >= 50 and indicators:
        return True, f"ESP32 ({oui}) attack indicators: {', '.join(indicators)} (score={score})"

    return False, ""


def _eval_evil_twin_tool(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect automated evil twin tools (hostapd-mana, wifiphisher)."""
    if not dev:
        return False, ""

    with state.lock:
        response_count = len(state.probe_response_tracker.get(bssid, set()))

    if response_count > 5:
        return True, (f"MANA-style karma: {bssid} responded to {response_count} "
                      f"probe SSIDs (automated attack)")

    ssid = ctx.get("ssid", "")
    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            known_pairs = state.ssid_bssid_map.get(ssid, set())
            for known_bssid, _ in known_pairs:
                if known_bssid == bssid:
                    continue
                deauth_entries = state.deauth_source_tracker.get(known_bssid, [])
                now = time.time()
                recent = sum(1 for ts, _ in deauth_entries if now - ts < 30)
                if recent > 10:
                    age = now - dev.first_seen if dev.first_seen else 999
                    if age < 60:
                        return True, (f"Wifiphisher: deauths on {known_bssid} + "
                                      f"new clone {bssid} for '{ssid}' ({age:.0f}s ago)")

    return False, ""


def _eval_rogue_adapter(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect USB implant via close range + Espressif/Realtek OUI + data-only."""
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    if oui not in (ESPRESSIF_ALL | REALTEK_OUIS):
        return False, ""

    rogue_adapter_rssi = CONFIG.get("rogue_adapter_rssi_threshold", -50)
    signal = ctx.get("signal_dbm", -100)
    if signal < rogue_adapter_rssi:
        return False, ""

    with state.lock:
        probed_ssids = state.probe_tracker.get(bssid, set())
        has_probes = len(probed_ssids) > 0

    if has_probes or dev.frame_count < 10:
        return False, ""

    frame_type = ctx.get("frame_type", "")
    if frame_type == "DATA" or dev.frame_count > 20:
        return True, (f"USB implant: {oui} OUI, signal={signal} dBm, "
                      f"{dev.frame_count} data frames, no probes")

    return False, ""


def _eval_deauth_tool(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect dedicated deauth tool (>50 broadcast deauths/min or >5 unique targets).

    Research confirms ESP8266 Deauther firmware is common but shares OUIs with
    legitimate devices. Require BOTH OUI match AND behavioral indicators.
    Marauder firmware signature: concurrent beacon spam + deauth from same OUI.
    """
    oui = _get_oui(bssid)
    is_espressif = oui in ESPRESSIF_ALL

    now = time.time()
    with state.lock:
        entries = state.deauth_source_tracker.get(bssid, [])
        recent = [(ts, target) for ts, target in entries if now - ts < 60]

    if not recent:
        return False, ""

    total_deauths = len(recent)
    broadcast_deauths = sum(1 for _, target in recent if target == "ff:ff:ff:ff:ff:ff" or target == "")
    unique_targets = len(set(target for _, target in recent if target))

    indicators = []
    score = 0

    # Higher threshold for deauth activity
    if broadcast_deauths > 50:
        indicators.append(f"{broadcast_deauths} broadcast deauths/min")
        score += 40
    if unique_targets > 5:
        indicators.append(f"targeting {unique_targets} unique victims")
        score += 35
    if total_deauths > 100:
        indicators.append(f"{total_deauths} total deauths/min")
        score += 30

    # Marauder firmware indicator: check for concurrent beacon spam + deauth
    if is_espressif and indicators:
        ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
        if ssid_count > 3:
            # Both beacon creation and deauth from same OUI = strong Marauder signature
            indicators.append(f"{ssid_count} beacons + deauths (Marauder indicator)")
            score += 25

    # Only report if we have Espressif OUI match AND strong behavioral indicators
    if is_espressif and score >= 40 and indicators:
        tool_hint = " (ESP8266 deauther)" if oui in ESP8266_OUIS else (" (ESP32/Marauder)" if oui in ESP32_OUIS else "")
        return True, f"Deauth tool active{tool_hint}: {', '.join(indicators)} from {bssid} (score={score})"

    return False, ""
