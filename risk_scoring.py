"""
Aegis-6 Risk Scoring Engine
Assigns a composite risk score to every device based on multiple
signals. Higher score = higher priority for investigation.

Score ranges:
  0-19   : Normal — no action needed
  20-39  : Watch  — monitor for changes
  40-59  : Elevated — warrants attention
  60-79  : High — investigate soon
  80-100 : Critical — investigate immediately
"""

from __future__ import annotations

import math
import time
import logging
import numpy as np
from typing import Dict, List, Tuple
from collections import defaultdict

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)

# ── Scoring Weights ───────────────────────────────────────────────
# Each factor returns (points, reason_string)

def _score_newness(bssid: str, dev) -> Tuple[int, str]:
    """New devices are inherently suspicious."""
    age = time.time() - dev.first_seen
    if age < 60:
        return 15, "Appeared less than 1 minute ago"
    if age < 300:
        return 10, "Appeared less than 5 minutes ago"
    if age < 900:
        return 5, "Appeared less than 15 minutes ago"
    return 0, ""


def _score_baseline(bssid: str, dev) -> Tuple[int, str]:
    """Not in baseline = suspicious."""
    if not state.active_baseline:
        return 0, ""
    baseline_devs = state.active_baseline.get("devices", {})
    if bssid not in baseline_devs:
        return 20, "Not in baseline — new since last known-good scan"
    # Check if security changed
    old = baseline_devs[bssid]
    if old.get("security") != dev.security:
        return 25, f"Security changed: {old.get('security')} → {dev.security}"
    return 0, ""


def _score_security(bssid: str, dev) -> Tuple[int, str]:
    """Weak or open security increases risk."""
    if dev.security == "OPEN":
        return 15, "Open (unsecured) network"
    if dev.security == "WEP":
        return 20, "WEP encryption — trivially broken"
    if dev.security == "WPA":
        return 10, "WPA (legacy) — upgrade to WPA2/3"
    if not dev.mfp_capable and dev.security not in ("OPEN", "WEP", "N/A"):
        return 5, "No Management Frame Protection (802.11w)"
    return 0, ""


def _score_alerts(bssid: str, alerts_by_device: Dict[str, list] = None) -> Tuple[int, str]:
    """Recent alerts against this device.

    FIX #8: Accept pre-indexed alerts dict to avoid O(devices × alerts) pattern.
    When alerts_by_device is provided, lookup is O(1) per device instead of O(alerts).
    """
    points = 0
    reasons = []

    # Use provided alerts index if available (batch-loaded), otherwise fallback to old method
    if alerts_by_device is not None:
        alerts = alerts_by_device.get(bssid, [])
    else:
        with state.lock:
            alerts = [alert for alert in state.recent_alerts if alert.bssid == bssid]

    for alert in alerts:
        if alert.severity == "CRITICAL":
            points += 15
            reasons.append(f"CRITICAL: {alert.anomaly_type}")
        elif alert.severity == "HIGH":
            points += 10
            reasons.append(f"HIGH: {alert.anomaly_type}")
        elif alert.severity == "MEDIUM":
            points += 5
            reasons.append(f"MEDIUM: {alert.anomaly_type}")
        elif alert.severity == "LOW":
            points += 2
            reasons.append(f"LOW: {alert.anomaly_type}")

    # Cap alert score at 25
    points = min(points, 25)
    reason = "; ".join(reasons[:3]) if reasons else ""
    return points, reason


def _score_signal_anomaly(bssid: str, dev) -> Tuple[int, str]:
    """Sudden signal jumps indicate movement or spoofing."""
    sigs = list(getattr(dev, 'signals', []))
    if len(sigs) < 10:
        return 0, ""
    recent = sigs[-5:]
    older = sigs[-20:-5]
    if not older:
        return 0, ""
    diff = abs(np.mean(recent) - np.mean(older))
    if diff > 25:
        return 15, f"Signal jumped {diff:.0f}dBm — possible device swap or relocation"
    if diff > 15:
        return 8, f"Signal shifted {diff:.0f}dBm"
    return 0, ""


def _score_ssid_count(bssid: str, dev) -> Tuple[int, str]:
    """Multiple SSIDs from one BSSID = Karma/MANA attack."""
    ssids = getattr(dev, 'ssids', set())
    count = len(ssids) if ssids else 0
    if count > 5:
        return 25, f"Responding to {count} different SSIDs — likely Karma/MANA"
    if count > 2:
        return 10, f"Seen with {count} SSIDs"
    return 0, ""


def _score_chain_involvement(bssid: str) -> Tuple[int, str]:
    """Part of a detected relay chain."""
    with state.lock:
        for _key, cand in state.chain_candidates.items():
            if bssid in cand.devices:
                return 15, f"Part of {len(cand.devices)}-hop relay chain (corr: {cand.correlation_score:.2f})"
    return 0, ""


def _score_p2p(bssid: str) -> Tuple[int, str]:
    """Active P2P/WiFi Direct connections."""
    with state.lock:
        peers = state.p2p_graph.get(bssid, set())
    if len(peers) >= 3:
        return 15, f"P2P connections to {len(peers)} devices"
    if len(peers) >= 1:
        return 5, f"P2P connection to {len(peers)} device(s)"
    return 0, ""


def _score_unauthorized(bssid: str) -> Tuple[int, str]:
    """Authorized devices get a reduction."""
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return -15, "Authorized device"
    return 0, ""


def _score_longevity(bssid: str, dev) -> Tuple[int, str]:
    """Long-lived stable devices are less suspicious.

    Neighbor APs that have been seen for minutes with stable signals
    are almost certainly legitimate infrastructure, not attack tools.
    """
    age = time.time() - dev.first_seen
    sigs = list(getattr(dev, 'signals', []))

    # Need some history to judge stability
    if age < 60 or len(sigs) < 5:
        return 0, ""

    # Check signal stability (low std = stable = legit infrastructure)
    sig_std = float(np.std(sigs[-20:])) if len(sigs) >= 20 else float(np.std(sigs))
    stable = sig_std < 6.0  # < 6dBm std is very stable

    if age > 1800 and stable:  # 30+ min, stable
        return -20, "Stable device (30+ min, low signal variance)"
    if age > 600 and stable:   # 10+ min, stable
        return -15, "Established device (10+ min, stable signal)"
    if age > 300:              # 5+ min
        return -10, "Seen for 5+ minutes"
    if age > 120:              # 2+ min
        return -5, "Seen for 2+ minutes"
    return 0, ""


# ── AirSnitch Attack Scoring ─────────────────────────────────────

def _score_mac_spoofing(bssid: str) -> Tuple[int, str]:
    """Score based on SN/RSSI anomalies indicating MAC spoofing."""
    with state.lock:
        tracker = state.mac_seq_tracker.get(bssid)
        if not tracker:
            # Also check if this BSSID appears in mac_bssid_map values
            for mac, bssids in state.mac_bssid_map.items():
                if bssid in bssids:
                    tracker = state.mac_seq_tracker.get(mac)
                    if tracker:
                        break
        if not tracker:
            return 0, ""

        sn_count = tracker.get("anomalies", 0)
        rssi_count = tracker.get("rssi_jumps", 0)

    if sn_count >= 10 or rssi_count >= 10:
        return 25, f"MAC spoofing: {sn_count} SN anomalies, {rssi_count} RSSI jumps"
    if sn_count >= 5 or rssi_count >= 5:
        return 15, f"Possible MAC spoofing: {sn_count} SN anomalies, {rssi_count} RSSI jumps"
    return 0, ""


def _score_port_stealing(bssid: str) -> Tuple[int, str]:
    """Score based on MAC appearing on multiple BSSIDs."""
    with state.lock:
        # Direct check
        bssid_set = state.mac_bssid_map.get(bssid, set())
        if len(bssid_set) > 1:
            return 20, f"Port stealing: MAC on {len(bssid_set)} BSSIDs"
        # Indirect: check if any tracked MAC is associated with this BSSID
        for mac, bssids in state.mac_bssid_map.items():
            if bssid in bssids and len(bssids) > 1:
                return 15, f"Port stealing: {mac} seen on {len(bssids)} BSSIDs including this one"
    return 0, ""


def _score_isolation_bypass(bssid: str) -> Tuple[int, str]:
    """Score GTK abuse, broadcast reflection, gateway bounce indicators."""
    points = 0
    reasons = []

    with state.lock:
        # GTK abuse: elevated broadcast rate from this BSSID
        rate_history = state.ap_broadcast_rate.get(bssid)
        if rate_history:
            now = time.time()
            recent = sum(1 for t in rate_history if now - t < 10)
            if recent > 30:
                points += 20
                reasons.append(f"GTK abuse: {recent} broadcast frames in 10s")

        # Broadcast reflection
        refl = state.broadcast_reflection_tracker.get(bssid)
        if refl:
            now = time.time()
            recent = sum(1 for t in refl if now - t < 60)
            if recent >= CONFIG.get("broadcast_reflection_threshold", 10):
                points += 15
                reasons.append(f"Broadcast reflection: {recent} ToDS→broadcast in 60s")

    points = min(points, 30)
    return points, "; ".join(reasons) if reasons else ""


def _score_mesh_detection(bssid: str) -> Tuple[int, str]:
    """Score mesh/WDS indicators (rogue mesh network)."""
    with state.lock:
        mesh = state.mesh_beacons.get(bssid)
        if mesh:
            return 10, f"Mesh beacon: ID={mesh.get('mesh_id', 'unknown')}"
        # Check mesh action frames from this source
        actions = state.mesh_action_sources.get(bssid, set())
        if actions:
            return 8, f"Mesh action frames: categories {actions}"
    return 0, ""


# ── Main Scoring Function ────────────────────────────────────────

def _score_temporal_entropy(bssid: str) -> Tuple[int, str]:
    """
    Temporal entropy scoring — legitimate devices are predictable (low
    entropy), attack devices are erratic (high entropy).

    Computes Shannon entropy over a feature vector of per-window
    behavioral observations: frame type distribution, probe rate,
    channel activity, and signal stability.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
    if not dev:
        return 0, ""

    now = time.time()
    # Need at least 60s of history
    if now - dev.first_seen < 60:
        return 0, ""

    # Build observation windows (10-second bins)
    if not dev.times or len(dev.times) < 10:
        return 0, ""

    # Compute inter-arrival time distribution
    times = sorted(dev.times)
    if len(times) < 5:
        return 0, ""

    intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
    if not intervals:
        return 0, ""

    # Bin intervals into buckets: <0.5s, 0.5-2s, 2-10s, 10-60s, >60s
    bins = [0, 0, 0, 0, 0]
    for iv in intervals:
        if iv < 0.5:
            bins[0] += 1
        elif iv < 2.0:
            bins[1] += 1
        elif iv < 10.0:
            bins[2] += 1
        elif iv < 60.0:
            bins[3] += 1
        else:
            bins[4] += 1

    total = sum(bins)
    if total == 0:
        return 0, ""

    # Shannon entropy
    entropy = 0.0
    for b in bins:
        if b > 0:
            p = b / total
            entropy -= p * math.log2(p)

    # Max entropy for 5 bins = log2(5) ≈ 2.32
    # Normal devices: entropy < 1.5 (predictable patterns)
    # Erratic devices: entropy > 2.0 (attack tools, scanners)
    if entropy < 1.5:
        return 0, ""

    # Also factor in channel entropy if device hops channels
    channel_count = len(getattr(dev, 'channels_seen', set()) or set())
    channel_bonus = min(5, channel_count - 1) if channel_count > 1 else 0

    if entropy > 2.0:
        pts = 15 + channel_bonus
        return pts, f"High temporal entropy ({entropy:.2f}) — erratic behavior"
    else:
        pts = 8 + channel_bonus
        return pts, f"Elevated temporal entropy ({entropy:.2f})"


def _score_cross_protocol(bssid: str) -> Tuple[int, str]:
    """
    Cross-protocol anomaly scoring.

    Boost risk if cross-protocol engine flagged anomalies for this device,
    or reduce risk if device has a confirmed cross-protocol link (legitimate).
    """
    if not hasattr(state, 'cross_protocol_engine') or not state.cross_protocol_engine:
        return 0, ""

    engine = state.cross_protocol_engine

    try:
        # Check if this device is part of a cross-protocol link
        cluster = engine.get_device_cluster(bssid)
        if cluster and isinstance(cluster, dict) and cluster.get("confidence", 0) > 0.6:
            # Device has a confirmed WiFi+BLE pair — slightly less suspicious
            # (legitimate consumer devices emit both)
            return -5, "Cross-protocol link confirmed (WiFi+BLE)"

        # Check for missing BLE signature anomaly
        if hasattr(engine, '_lock') and hasattr(engine, '_wifi'):
            with engine._lock:
                if bssid in engine._wifi:
                    if engine._is_expected_ble_emitter(bssid):
                        w = engine._wifi[bssid]
                        if time.time() - w.first_seen > 120:
                            if not engine._has_ble_link(bssid):
                                return 10, "Expected BLE signature missing — possible spoofed vendor"
    except Exception:
        pass

    return 0, ""


def _score_beacon_jitter(bssid: str, dev=None) -> Tuple[int, str]:
    """
    Beacon interval jitter scoring — detects software-based APs.

    Hardware APs maintain extremely stable beacon intervals (~102.4ms ± <0.5ms).
    Software APs (hostapd, WiFi Pineapple, Flipper Zero) exhibit >2ms jitter
    due to OS scheduling.
    """
    if not dev or len(dev.times) < 40:
        return 0, ""
    timestamps = list(dev.times)[-80:]

    if len(timestamps) < 30:
        return 0, ""

    try:
        intervals = []
        for i in range(1, len(timestamps)):
            dt = (timestamps[i] - timestamps[i - 1]) * 1000  # ms
            # Filter out gaps > 500ms (channel hopping / missed beacons)
            if 50 < dt < 500:
                intervals.append(dt)

        if len(intervals) < 20:
            return 0, ""

        import numpy as np
        arr = np.array(intervals)
        std_ms = float(np.std(arr))
        median_ms = float(np.median(arr))

        # Normal hardware AP: std < 0.5ms
        # Suspicious: std 2-5ms
        # Very suspicious: std > 5ms
        if std_ms > 5.0:
            return 15, f"High beacon jitter ({std_ms:.1f}ms σ) — likely software AP"
        elif std_ms > 2.0:
            return 8, f"Elevated beacon jitter ({std_ms:.1f}ms σ) — possible software AP"
        elif std_ms < 0.3 and median_ms > 80:
            # Suspiciously perfect — could be a well-configured attacker
            # but more likely just normal hardware. No penalty.
            pass
    except Exception:
        pass

    return 0, ""


def _score_bandit_device(bssid: str, dev=None) -> Tuple[int, str]:
    """
    Detect known attack tool signatures (Pwnagotchi, WiFi Pineapple, Flipper Zero).

    Each tool has characteristic OUI prefixes, SSID patterns, and behavioral
    fingerprints that distinguish it from legitimate devices.
    """
    if not dev:
        return 0, ""
    ssids = set(dev.ssids) if dev.ssids else set()
    he = dev.he_capable
    security = (dev.security or "").upper()
    frame_count = dev.frame_count

    mac_upper = bssid.upper()
    oui = mac_upper[:8]

    # ── Pwnagotchi signatures ──────────────────────────────────
    # Pwnagotchi uses brcmfmac (Raspberry Pi WiFi) or specific USB adapters
    # Default channel: 1, SSID pattern varies but often contains "pwn"
    PWNAGOTCHI_OUIS = {"DE:AD:BE", "DA:D0:0D"}
    for s in ssids:
        sl = s.lower()
        if "pwn" in sl or "pwnagotchi" in sl:
            return 25, f"Pwnagotchi detected: SSID='{s}'"

    if oui in PWNAGOTCHI_OUIS:
        return 20, f"Pwnagotchi OUI ({oui})"

    # ── WiFi Pineapple signatures ──────────────────────────────
    # Hak5 Pineapple uses specific OUIs and responds to many SSIDs (KARMA)
    # NOTE: 00:C0:CA = ALFA Inc (not Hak5). Pineapple uses Ralink/MediaTek chipsets.
    PINEAPPLE_OUIS = {"00:0C:43", "00:17:7C", "1C:BF:CE"}  # Ralink, MediaTek, Hak5
    if oui in PINEAPPLE_OUIS:
        return 25, f"WiFi Pineapple OUI ({oui})"

    # KARMA behavior: responding to many different SSIDs
    with state.lock:
        probe_resps = state.probe_response_tracker.get(bssid, set())
    if len(probe_resps) > 5:
        return 20, f"KARMA behavior: responding to {len(probe_resps)} SSIDs"

    # ── Flipper Zero ESP32 WiFi signatures ─────────────────────
    # ESP32 Marauder on Flipper uses Espressif OUIs
    ESPRESSIF_OUIS = {"24:0A:C4", "30:AE:A4", "24:62:AB", "A4:CF:12",
                      "AC:67:B2", "CC:50:E3", "84:CC:A8", "10:52:1C",
                      "7C:DF:A1", "D8:BF:C0", "F0:08:D1", "94:B9:7E",
                      "E8:DB:84", "DC:54:75", "34:86:5D", "B4:E6:2D",
                      "08:3A:F2", "3C:71:BF", "48:3F:DA", "EC:94:CB"}
    if oui in ESPRESSIF_OUIS:
        # ESP32 alone isn't conclusive, but combined with suspicious behavior...
        suspicious = 0
        if len(ssids) > 3:
            suspicious += 5  # Multiple SSIDs from an ESP32
        if security == "OPEN":
            suspicious += 3  # Open network from ESP32
        if not he:
            suspicious += 2  # ESP32 is not WiFi 6 capable
        if frame_count and frame_count < 20:
            suspicious += 2  # Low frame count = just appeared
        if suspicious >= 8:
            return suspicious, f"Possible Flipper/ESP32 attack device (OUI={oui})"
        elif suspicious >= 5:
            return suspicious, f"Suspicious ESP32 device ({oui})"

    # ── Alpha Network / Alfa adapters (common pentesting hardware) ──
    ALFA_OUIS = {"00:C0:CA", "F8:E4:3B"}
    if oui in ALFA_OUIS:
        suspicious = 5
        if not he:
            suspicious += 3
        if security == "OPEN":
            suspicious += 3
        if suspicious >= 8:
            return suspicious, f"Alfa Network adapter detected ({oui}) — common pentest hardware"

    # ── TP-Link / Atheros monitor-mode adapters ──────────────────
    # These are common in pentesting kits (TL-WN722N, AWUS036ACH)
    ATHEROS_PENTEST_OUIS = {"EC:08:6B", "F8:1A:67"}
    if oui in ATHEROS_PENTEST_OUIS and not obs_has_assoc(dev):
        return 8, f"Atheros adapter in likely monitor mode ({oui})"

    # ── HackRF / Software Defined Radio indicators ───────────────
    # No WiFi OUI (SDR-generated frames have unusual MACs)
    first_octet = 0
    try:
        first_octet = int(mac_upper.split(":")[0], 16)
    except (ValueError, IndexError):
        pass
    if first_octet & 0x02 and not he:
        # Locally-administered MAC + no WiFi 6 = possible SDR/injection
        with state.lock:
            no_probes = bssid not in state.probe_tracker or len(state.probe_tracker[bssid]) == 0
        if no_probes and len(ssids) <= 1:
            return 5, "Locally-administered MAC with no probes — possible SDR injection"

    return 0, ""


def obs_has_assoc(dev) -> bool:
    """Helper: check if device has any association activity."""
    with state.lock:
        return dev.bssid in state.association_map.values() if hasattr(dev, 'bssid') else False


def _score_adversarial(bssid: str, dev=None) -> Tuple[int, str]:
    """Score based on adversarial presence detection engine."""
    if not state.adversarial_detector:
        return 0, ""
    detections = state.adversarial_detector.get_detections()
    for d in detections:
        if d.get("mac") == bssid:
            score = min(20, d.get("score", 0) // 4)
            top_ind = d.get("indicators", [{}])[0].get("name", "unknown")
            return score, f"Adversarial monitoring indicators (top: {top_ind})"
    return 0, ""


def _score_rsn_changes(bssid: str, dev=None) -> Tuple[int, str]:
    """Score based on RSN IE changes (evil twin / downgrade detection)."""
    if not state.rsn_compare_engine:
        return 0, ""
    changes = state.rsn_compare_engine.get_changes(bssid)
    if not changes:
        return 0, ""
    latest = changes[-1]
    if latest.get("is_downgrade"):
        return 20, "RSN security downgrade detected — possible evil twin"
    if latest.get("similarity", 1.0) < 0.7:
        return 12, f"RSN fingerprint changed significantly (sim={latest['similarity']:.2f})"
    if latest.get("similarity", 1.0) < 0.9:
        return 5, "Minor RSN fingerprint change detected"
    return 0, ""


def _score_pmkid_sweep(bssid: str) -> Tuple[int, str]:
    """Score if this BSSID is targeted in a PMKID harvesting sweep."""
    with state.lock:
        for src_mac, targets in state.pmkid_sweep_tracker.items():
            bssid_upper = bssid.upper()
            if bssid_upper not in targets:
                continue
            target_list = targets.get(bssid_upper)
            if not target_list:
                continue
            recent = [t for t in target_list if time.time() - t < 120]
            if len(recent) >= 2:
                total_targets = sum(
                    1 for t_bssid, ts in targets.items()
                    if ts and any(time.time() - t < 120 for t in ts)
                )
                if total_targets >= 3:
                    return 15, f"Target of PMKID sweep ({src_mac[:8]}… hitting {total_targets} BSSIDs)"
    return 0, ""


def _score_vendor_risk(bssid: str, dev=None) -> Tuple[int, str]:
    """Score based on OUI vendor classification and risk baseline."""
    from oui import classify_device
    vendor = getattr(dev, 'vendor', 'Unknown') if dev else 'Unknown'
    cls_info = classify_device(bssid, vendor, dev)
    risk = cls_info.get("vendor_risk", 0)
    if risk <= 0:
        # Check custom tag for trust reduction
        tag = cls_info.get("oui_tag", {}).get("tag")
        if tag == "trusted":
            return -5, "Trusted vendor (operator-tagged)"
        return 0, ""
    dc = cls_info.get("device_class", "unknown")
    label = cls_info.get("device_class_label", "Unknown")
    tag = cls_info.get("oui_tag", {}).get("tag")
    if tag == "banned":
        return risk, f"Banned OUI (operator-tagged) — {label}"
    if tag == "suspicious":
        return risk, f"Suspicious OUI (operator-tagged) — {label}"
    if dc == "attack-tool":
        return risk, "Attack tool vendor — elevated baseline risk"
    return risk, f"Vendor risk baseline ({label})"


SCORE_FUNCTIONS = [
    _score_newness,
    _score_baseline,
    _score_security,
    _score_signal_anomaly,
    _score_ssid_count,
    _score_beacon_jitter,
    _score_bandit_device,
    _score_adversarial,
    _score_rsn_changes,
    _score_vendor_risk,
    _score_longevity,
]

SCORE_FUNCTIONS_NO_DEV = [
    _score_alerts,
    _score_chain_involvement,
    _score_p2p,
    _score_unauthorized,
    _score_mac_spoofing,
    _score_port_stealing,
    _score_isolation_bypass,
    _score_mesh_detection,
    _score_temporal_entropy,
    _score_cross_protocol,
    _score_pmkid_sweep,
]


def score_device(bssid: str, alerts_by_device: Dict[str, list] = None) -> Dict[str, any]:
    """
    Calculate composite risk score for a device.
    Returns dict with score, level, and itemized breakdown.

    FIX #8: Accepts pre-indexed alerts_by_device to avoid O(n) alert lookup per device.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
    if not dev:
        return {"score": 0, "level": "unknown", "factors": []}

    total = 0
    factors = []

    for fn in SCORE_FUNCTIONS:
        pts, reason = fn(bssid, dev)
        if pts != 0 and reason:
            total += pts
            factors.append({"points": pts, "reason": reason})

    for fn in SCORE_FUNCTIONS_NO_DEV:
        # Special handling for _score_alerts: pass pre-indexed alerts
        if fn.__name__ == "_score_alerts":
            pts, reason = fn(bssid, alerts_by_device)
        else:
            pts, reason = fn(bssid)
        if pts != 0 and reason:
            total += pts
            factors.append({"points": pts, "reason": reason})

    # Clamp
    total = max(0, min(100, total))

    if total >= 80:
        level = "critical"
    elif total >= 60:
        level = "high"
    elif total >= 40:
        level = "elevated"
    elif total >= 20:
        level = "watch"
    else:
        level = "normal"

    factors.sort(key=lambda f: abs(f["points"]), reverse=True)

    return {
        "bssid": bssid,
        "score": total,
        "level": level,
        "factors": factors,
    }


def score_all_devices() -> List[Dict]:
    """Score every tracked device and return sorted by risk (highest first).

    FIX #8: Batch-load and pre-index all alerts once instead of per-device lookups.
    This turns O(devices × alerts) into O(devices + alerts).
    """
    with state.lock:
        bssids = [b for b in state.device_history.keys()
                  if not b.startswith("deauth_")]
        # Pre-index alerts by device MAC to avoid O(alerts) lookup per device
        alerts_by_device: Dict[str, list] = defaultdict(list)
        for alert in state.recent_alerts:
            alerts_by_device[alert.bssid].append(alert)

    results = [score_device(b, alerts_by_device) for b in bssids]
    results.sort(key=lambda r: r["score"], reverse=True)
    return results


def get_top_risks(n: int = 10) -> List[Dict]:
    """Get the top N riskiest devices."""
    return score_all_devices()[:n]