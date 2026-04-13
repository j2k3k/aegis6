"""Threat tool signature detection rules."""

import time
import logging
from typing import Tuple
from collections import defaultdict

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

# Pwnagotchi: Raspberry Pi Foundation OUIs
RASPBERRY_PI_OUIS = {"b8:27:eb", "dc:a6:32", "e4:5f:01", "d8:3a:dd"}

# HackRF/SDR: Many implementations use Realtek or generic OUIs
# Detection relies on clock skew patterns rather than OUI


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
            deauth_entries: list = list(state.deauth_source_tracker.get(bssid) or [])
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
        deauth_entries = list(state.deauth_source_tracker.get(bssid) or [])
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
                deauth_entries: list = list(state.deauth_source_tracker.get(known_bssid) or [])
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
        entries: list = list(state.deauth_source_tracker.get(bssid) or [])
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


def _eval_pwnagotchi(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect Pwnagotchi (Raspberry Pi Zero + bettercap + AI WIDS).

    Indicators:
    - OUI: Raspberry Pi Foundation
    - Deauth pattern: regular ~30s intervals per channel (AI-driven behavior)
    - Probe requests with empty SSID + specific cadence
    - Monitor-mode probes pattern
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    if oui not in RASPBERRY_PI_OUIS:
        return False, ""

    indicators = []
    score = 20  # Base score for Raspberry Pi OUI

    now = time.time()
    with state.lock:
        deauth_entries: list = list(state.deauth_source_tracker.get(bssid) or [])
        recent_deauths = [(ts, target) for ts, target in deauth_entries if now - ts < 300]

    # Analyze deauth timing pattern for regularity (AI characteristic)
    if len(recent_deauths) >= 3:
        deauth_times = sorted([ts for ts, _ in recent_deauths])
        intervals = [deauth_times[i+1] - deauth_times[i] for i in range(len(deauth_times)-1)]

        # Pwnagotchi: regular ~30s intervals (or channel-based multiples)
        if intervals:
            avg_interval = sum(intervals) / len(intervals)
            std_dev = (sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)) ** 0.5

            # High regularity (low coefficient of variation) indicates AI/automated behavior
            if avg_interval > 20 and std_dev < 8:  # ~30s intervals with tight jitter
                indicators.append(f"regular deauth pattern ({avg_interval:.1f}s ±{std_dev:.1f}s)")
                score += 25

    # Monitor for empty SSID probes (bettercap scanning)
    with state.lock:
        probed_ssids = state.probe_tracker.get(bssid, set())
        empty_ssid_probes = sum(1 for ssid in probed_ssids if ssid == "" or ssid == "<HIDDEN>")

    if empty_ssid_probes > 0:
        indicators.append(f"empty SSID probes ({empty_ssid_probes})")
        score += 15

    # Check for rapid channel switching (bettercap's channel hopping)
    if hasattr(dev, 'channels_seen') and len(dev.channels_seen) >= 4:
        indicators.append(f"multi-channel activity ({len(dev.channels_seen)} channels)")
        score += 10

    # Persistent presence but low data traffic (monitoring, not client)
    age = now - dev.first_seen if dev.first_seen else 0
    data_frames = ctx.get("frame_count", 0)
    if age > 120 and data_frames < 20:
        indicators.append(f"monitoring profile (age={age:.0f}s, minimal frames)")
        score += 10

    if score >= 50 and indicators:
        return True, (f"Pwnagotchi detected: Raspberry Pi {oui} with bettercap behavioral signatures: "
                      f"{', '.join(indicators)} (score={score})")

    return False, ""


def _eval_esp32_marauder_enhanced(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Enhanced ESP32 Marauder detection via beacon spam + deauth combo + AP scanner.

    Marauder firmware (firmware-level attack tool):
    - Rapid beacon creation (100+ unique SSIDs in 60s)
    - Concurrent deauth flooding
    - AP scanner: responds to probes from different SSIDs via single MAC
    - Lacks WPA3, has specific default settings
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    if oui not in ESP32_OUIS:
        return False, ""

    now = time.time()
    indicators = []
    score = 0

    # Signature 1: Rapid beacon spam (100+ unique SSIDs in 60s)
    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
    age = now - dev.first_seen if dev.first_seen else 999

    if age < 60 and ssid_count > 100:
        indicators.append(f"rapid beacon spam ({ssid_count} SSIDs in {age:.0f}s)")
        score += 45

    # Signature 2: Concurrent deauth + beacon spam combo (Marauder hallmark)
    with state.lock:
        deauth_entries: list = list(state.deauth_source_tracker.get(bssid) or [])
        recent_deauths = sum(1 for ts, _ in deauth_entries if now - ts < 60)

    if recent_deauths > 20 and ssid_count > 5:
        indicators.append(f"deauth+beacon combo ({recent_deauths} deauths + {ssid_count} SSIDs/min)")
        score += 35

    # Signature 3: AP scanner behavior — many probe responses from single MAC
    with state.lock:
        response_ssids = len(state.probe_response_tracker.get(bssid, set()))

    if response_ssids > 10:
        indicators.append(f"responds to {response_ssids} different SSIDs (AP scanner)")
        score += 30

    # Signature 4: High frame density with minimal age
    if age < 120 and dev.frame_count > 200:
        indicators.append(f"{dev.frame_count} frames in {age:.0f}s (density={dev.frame_count/max(1,age):.1f}/s)")
        score += 20

    # WPA3 absence on recent device (Marauder doesn't implement WPA3)
    if not ctx.get("he_capable") and age < 300:
        indicators.append("no WPA3/HE capability (Marauder default)")
        score += 10

    if score >= 50 and indicators:
        return True, (f"ESP32 Marauder firmware active: {', '.join(indicators)} "
                      f"from {bssid} (score={score})")

    return False, ""


def _eval_hackrf_sdr(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect HackRF/SDR characteristics via clock skew patterns.

    SDR indicators vs legitimate WiFi hardware:
    - Clock skew near 0.0 PPM (perfect oscillators are suspicious)
    - Sub-microsecond frame timing precision (real crystals have jitter)
    - Abnormal timestamp sequences (no natural drift)
    """
    if not dev:
        return False, ""

    with state.lock:
        clock_skew_data = state.clock_skew_cache.get(bssid)

    if not clock_skew_data:
        return False, ""

    skew_ppm = clock_skew_data.get("skew_ppm", None)
    if skew_ppm is None:
        return False, ""

    indicators = []
    score = 0

    # Signature 1: Clock skew suspiciously close to 0 PPM
    abs_skew = abs(skew_ppm)
    sdr_threshold = CONFIG.get("sdr_clock_skew_threshold", 1.5)  # Typical WiFi hardware: 5-100 PPM

    if abs_skew < sdr_threshold:
        indicators.append(f"near-zero clock skew ({skew_ppm:.2f} PPM)")
        score += 35

    # Signature 2: Examine timestamp consistency
    # (SDR with software clock shows tighter variance than crystal oscillators)
    if dev.times and len(dev.times) >= 10:
        times = list(dev.times)[-20:]  # Last 20 frames
        if len(times) >= 3:
            diffs = [times[i+1] - times[i] for i in range(len(times)-1)]
            try:
                import numpy as _np
                time_variance = float(_np.var(diffs))
                # Legitimate WiFi has natural jitter; SDR can be too precise
                if time_variance < 0.00001:  # Sub-microsecond precision
                    indicators.append(f"sub-μs timing precision (var={time_variance:.2e})")
                    score += 25
            except (ImportError, ValueError):
                pass

    # Signature 3: Combine with behavioral indicators
    # (SDR often has mismatched behavior: random channel, odd signal patterns)
    if dev.channels_seen and len(dev.channels_seen) > 8:
        indicators.append(f"random channel hopping ({len(dev.channels_seen)} channels)")
        score += 15

    # Signature 4: Look for abnormal frame patterns
    # (SDR can have artificially uniform frame spacing vs natural jitter)
    age = time.time() - dev.first_seen if dev.first_seen else 0
    if age > 60 and dev.frame_count > 10:
        frame_rate = dev.frame_count / max(1, age)
        if frame_rate > 50:  # Very high rate is suspicious
            indicators.append(f"high frame rate ({frame_rate:.1f}/s)")
            score += 10

    if score >= 40 and indicators:
        return True, (f"HackRF/SDR characteristics detected: {', '.join(indicators)} "
                      f"from {bssid} (score={score})")

    return False, ""


def _eval_hostapd_fingerprint(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Fingerprint hostapd evil twin via sequence numbers and behavioral patterns.

    Hostapd (open-source AP) behavioral signatures:
    - Sequence numbers reset to 0 on each restart (not typical in hardware APs)
    - Beacon timing jitter pattern different from hardware (software scheduling)
    - Missing vendor-specific IEs that hardware APs typically include
    - Different capability negotiation (no vendor extensions)
    """
    if not dev:
        return False, ""

    with state.lock:
        # Check mac_seq_tracker for SN anomaly count (reset pattern proxy).
        # mac_seq_tracker tracks per-MAC anomalies: each anomaly is a SN
        # discontinuity that could indicate a hostapd restart.
        seq_info = state.mac_seq_tracker.get(bssid, {})
        sn_anomaly_count = seq_info.get("anomalies", 0) if seq_info else 0
        sn_anomaly_times = list(seq_info.get("sn_anomaly_times", [])) if seq_info else []

    indicators = []
    score = 0

    # Signature 1: Sequence number anomalies suggest software AP
    # (hostapd resets SN on restart; hardware APs maintain state)
    # Multiple SN discontinuities in a short window = likely restart pattern
    if sn_anomaly_count >= 3:
        # Check if anomalies are clustered (multiple resets in short time)
        if len(sn_anomaly_times) >= 3:
            import bisect
            now = time.time()
            window = 600  # 10-minute window
            idx = bisect.bisect_left(sn_anomaly_times, now - window)
            recent_anomalies = len(sn_anomaly_times) - idx
        else:
            recent_anomalies = sn_anomaly_count

        if recent_anomalies >= 3:
            indicators.append(f"{recent_anomalies} SN discontinuities (hostapd restart pattern)")
            score += 30

    # Signature 2: Missing vendor-specific IEs
    # (check IE fingerprint database)
    ie_fp = ctx.get("ie_fingerprint", "")
    if ie_fp and "vendor_ie_count" in ctx:
        vendor_ie_count = ctx.get("vendor_ie_count", 0)
        if vendor_ie_count == 0:
            indicators.append("no vendor-specific IEs (hostapd default)")
            score += 15

    # Signature 3: Age + restart pattern
    age = time.time() - dev.first_seen if dev.first_seen else 0
    if age < 300 and len(indicators) > 0:
        indicators.append(f"recent creation ({age:.0f}s, suggests restart)")
        score += 10

    # Signature 4: Check frame timing regularity (software scheduling)
    # (hostapd beacon loop has very consistent timing vs hardware jitter)
    if age > 60 and dev.frame_count > 10 and dev.times:
        if len(dev.times) >= 10:
            try:
                import numpy as _np
                frame_times = list(dev.times)[-20:]
                if len(frame_times) >= 3:
                    diffs = [frame_times[i+1] - frame_times[i] for i in range(len(frame_times)-1)]
                    timing_variance = float(_np.var(diffs))
                    # Software loops have very tight variance; hardware has natural jitter
                    if timing_variance < 1e-6:
                        indicators.append("suspicious frame timing regularity (software loop)")
                        score += 15
            except (ImportError, ValueError):
                pass

    # Signature 5: Beacon-to-total frame ratio
    # (hostapd: beacon-heavy; hardware APs: mixed management/beacon)
    beacon_count = ctx.get("beacon_count", 0)
    if dev.frame_count > 50 and beacon_count > 0:
        beacon_ratio = beacon_count / dev.frame_count
        if beacon_ratio > 0.7:  # Very beacon-heavy suggests software loop
            indicators.append(f"beacon-heavy ({beacon_ratio:.1%} beacons)")
            score += 10

    if score >= 40 and indicators:
        return True, (f"hostapd evil twin detected: {', '.join(indicators)} "
                      f"from {bssid} (score={score})")

    return False, ""
