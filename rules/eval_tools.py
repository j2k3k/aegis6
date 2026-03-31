"""
Threat tool signature detection rules.
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Known Attack Tool OUI Prefixes
# ═══════════════════════════════════════════════════════════════════

# NOTE: Hak5 WiFi Pineapple uses various chipsets and doesn't have a dedicated OUI.
# 00:C0:CA = ALFA Inc (legitimate adapter vendor, NOT Hak5).
# Detection relies on behavioral indicators (karma/beacon flood), not OUI alone.
# These are OUIs commonly seen on Pineapple hardware (MediaTek, Ralink):
HAK5_OUIS = {"00:0c:43", "00:17:7c"}  # Ralink, MediaTek — common Pineapple chipsets
ESP32_OUIS = {"24:0a:c4", "24:6f:28", "24:62:ab", "30:ae:a4",
              "a4:cf:12", "ac:67:b2", "b4:e6:2d", "c8:c9:a3"}
ESP8266_OUIS = {"18:fe:34", "2c:3a:e8", "5c:cf:7f", "60:01:94",
                "84:f3:eb", "a0:20:a6", "dc:4f:22"}
REALTEK_OUIS = {"00:e0:4c", "48:02:86", "50:2b:73", "80:26:89"}
ESPRESSIF_ALL = ESP32_OUIS | ESP8266_OUIS


def _get_oui(mac: str) -> str:
    """Extract OUI prefix (first 3 octets) from a MAC address."""
    return mac.lower()[:8] if mac and len(mac) >= 8 else ""


def _eval_pineapple(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect WiFi Pineapple or similar karma/PineAP attack platform.

    Detection is purely behavioral — OUI matching alone is security theater
    because Hak5 OUIs (MediaTek/Ralink chipsets) appear on millions of
    legitimate consumer routers, and any attacker can `macchanger` in seconds.

    Behavioral signals:
      - SSID pool: single BSSID beaconing many different SSIDs (PineAP mode)
      - Karma: responding to probe requests for many different SSIDs
      - OUI: Hak5-associated chipset OUI lowers the behavioral threshold
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    is_hak5 = oui in HAK5_OUIS

    # Check SSID pool: device beaconing many different SSIDs
    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0

    # Check probe response tracker: device responding to many different SSIDs
    with state.lock:
        response_ssids = len(state.probe_response_tracker.get(bssid, set()))

    # Behavioral thresholds — Hak5 OUI lowers the bar but never fires alone.
    # Without Hak5 OUI: need >10 SSIDs or >10 probe responses (strong signal)
    # With Hak5 OUI: need >5 SSIDs or >5 probe responses (moderate signal)
    ssid_threshold = 5 if is_hak5 else 10
    karma_threshold = 5 if is_hak5 else 10

    oui_note = f" [Hak5-associated OUI {oui}]" if is_hak5 else ""

    if ssid_count > ssid_threshold:
        return True, (
            f"SSID pool attack: {ssid_count} SSIDs beaconed from {bssid} "
            f"(vendor: {ctx.get('vendor', '?')}){oui_note}"
        )

    if response_ssids > karma_threshold:
        return True, (
            f"Karma attack: {bssid} responded to {response_ssids} different "
            f"probe SSIDs (vendor: {ctx.get('vendor', '?')}){oui_note}"
        )

    return False, ""


def _eval_flipper(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect Flipper Zero WiFi activity (ESP32-based).

    Context: Espressif has shipped 1B+ ESP32/ESP8266 chips (espressif.com,
    2023). ESP32 holds ~40% of the IoT WiFi MCU market. At any conference,
    dozens of ESP32 devices will be present (badges, IoT demos, dev boards).
    OUI alone is meaningless — behavioral signals are required.

    Scoring:
      - Flipper Zero OUI (0c:fa:22): +50 (unique to Flipper hardware)
      - Deauth activity >5/min: +40
      - Beacon flooding >5 SSIDs: +30
      - Just appeared + high frame rate: +20
      - Stable device >10 min: -20 (dampener — attack tools are transient)

    Threshold: 40 points with at least one behavioral indicator.
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    FLIPPER_OUI = "0c:fa:22"
    is_flipper_oui = (oui == FLIPPER_OUI)
    if oui not in ESP32_OUIS and not is_flipper_oui:
        return False, ""

    indicators = []
    score = 0
    now = time.time()

    # Flipper-specific OUI is a strong indicator by itself
    if is_flipper_oui:
        indicators.append(f"Flipper Zero OUI ({FLIPPER_OUI})")
        score += 50

    # Check for deauth activity from this device
    with state.lock:
        deauth_entries = state.deauth_source_tracker.get(bssid, [])
        recent_deauths = sum(1 for ts, _ in deauth_entries if now - ts < 60)
        if recent_deauths > 5:
            indicators.append(f"{recent_deauths} deauths/min")
            score += 40

    # Check for rapid SSID changes (beacon flooding)
    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
    if ssid_count > 5:
        indicators.append(f"{ssid_count} SSIDs")
        score += 30

    # Check for very short device age with high frame count (just appeared, blasting)
    age = now - dev.first_seen if dev.first_seen else 0
    if age < 60 and dev.frame_count > 50:
        indicators.append(f"{dev.frame_count} frames in {age:.0f}s")
        score += 20

    # ── Stability dampener ──────────────────────────────────────────
    # ESP32 IoT devices (smart bulbs, sensors, badges) are stable and long-lived.
    # Attack tools are transient — they appear, blast, and disappear.
    # A device present >10 min with consistent RSSI is likely benign IoT.
    if age > 600:
        sigs = list(dev.signal_history)
        if len(sigs) >= 10:
            import numpy as _np
            sig_std = float(_np.std(sigs[-20:]))
            if sig_std < 6.0:
                score -= 20
                indicators.append(f"stable {age / 60:.0f}min (dampener)")

    if score >= 40 and indicators:
        return True, (
            f"ESP32 ({oui}) with attack indicators: {', '.join(indicators)} "
            f"(score={score})"
        )

    return False, ""


def _eval_evil_twin_tool(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect automated evil twin attack tooling (hostapd-mana, wifiphisher).
    Extends basic evil twin detection with tool-specific signatures.
    """
    if not dev:
        return False, ""

    # hostapd-mana: responds to ALL probe requests with matching SSID
    with state.lock:
        response_ssids = state.probe_response_tracker.get(bssid, set())
        response_count = len(response_ssids)

    if response_count > 5:
        return True, (
            f"MANA-style karma: {bssid} responded to {response_count} "
            f"different probe SSIDs (automated attack infrastructure)"
        )

    # wifiphisher: deauth target + clone AP within 30s
    ssid = ctx.get("ssid", "")
    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            # Check if there was a recent deauth flood on an AP with same SSID
            known_pairs = state.ssid_bssid_map.get(ssid, set())
            for known_bssid, _ in known_pairs:
                if known_bssid == bssid:
                    continue
                # Check if the other AP saw deauth activity recently
                deauth_entries = state.deauth_source_tracker.get(known_bssid, [])
                now = time.time()
                recent = sum(1 for ts, _ in deauth_entries if now - ts < 30)
                if recent > 10:
                    # Deauth on other BSSID + new clone = wifiphisher pattern
                    age = now - dev.first_seen if dev.first_seen else 999
                    if age < 60:
                        return True, (
                            f"Wifiphisher pattern: deauths on {known_bssid} + "
                            f"new clone AP {bssid} for SSID '{ssid}' "
                            f"(appeared {age:.0f}s ago)"
                        )

    return False, ""


def _eval_rogue_adapter(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect rogue USB WiFi adapter / O.MG cable / USB implant.
    Requires: very close range + Espressif/Realtek OUI + data-only (no probes).
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    if oui not in (ESPRESSIF_ALL | REALTEK_OUIS):
        return False, ""

    # Must be close range — USB implants are within a few meters
    # -50 dBm ≈ 1-3 meters; -30 was too strict and missed nearby-desk implants
    rogue_adapter_rssi = CONFIG.get("rogue_adapter_rssi_threshold", -50)
    signal = ctx.get("signal_dbm", -100)
    if signal < rogue_adapter_rssi:
        return False, ""

    # Must be sending data frames but never seen probe requests
    with state.lock:
        probed_ssids = state.probe_tracker.get(bssid, set())
        has_probes = len(probed_ssids) > 0

    if has_probes:
        return False, ""

    # Must have data frame activity
    if dev.frame_count < 10:
        return False, ""

    frame_type = ctx.get("frame_type", "")
    if frame_type == "DATA" or dev.frame_count > 20:
        return True, (
            f"Possible USB implant: {oui} OUI, signal={signal} dBm "
            f"(very close), {dev.frame_count} data frames, no probes"
        )

    return False, ""


def _eval_deauth_tool(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect dedicated deauth tool (ESP8266/ESP32 deauther, aireplay-ng).
    Requires: >50 deauths/min to broadcast OR >5 unique targets in 60s.
    """
    now = time.time()
    with state.lock:
        entries = state.deauth_source_tracker.get(bssid, [])
        recent = [(ts, target) for ts, target in entries if now - ts < 60]

    if not recent:
        return False, ""

    total_deauths = len(recent)
    broadcast_deauths = sum(
        1 for _, target in recent
        if target == "ff:ff:ff:ff:ff:ff" or target == ""
    )
    unique_targets = len(set(target for _, target in recent if target))

    indicators = []

    if broadcast_deauths > 50:
        indicators.append(f"{broadcast_deauths} broadcast deauths/min")
    if unique_targets > 5:
        indicators.append(f"targeting {unique_targets} unique victims")
    if total_deauths > 100:
        indicators.append(f"{total_deauths} total deauths/min")

    if indicators:
        oui = _get_oui(bssid)
        tool_hint = ""
        if oui in ESP8266_OUIS:
            tool_hint = " (ESP8266 deauther)"
        elif oui in ESP32_OUIS:
            tool_hint = " (ESP32 deauther)"

        return True, (
            f"Deauth tool active{tool_hint}: {', '.join(indicators)} from {bssid}"
        )

    return False, ""
