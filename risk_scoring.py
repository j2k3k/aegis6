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

import time
import logging
import numpy as np
from typing import Dict, List, Tuple
from collections import defaultdict

from state import state
from config import CONFIG

logger = logging.getLogger("aegis6.risk")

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


def _score_alerts(bssid: str) -> Tuple[int, str]:
    """Recent alerts against this device."""
    points = 0
    reasons = []
    with state.lock:
        for alert in state.recent_alerts:
            if alert.bssid == bssid:
                if alert.severity == "CRITICAL":
                    points += 30
                    reasons.append(f"CRITICAL: {alert.anomaly_type}")
                elif alert.severity == "HIGH":
                    points += 20
                    reasons.append(f"HIGH: {alert.anomaly_type}")
                elif alert.severity == "MEDIUM":
                    points += 10
                    reasons.append(f"MEDIUM: {alert.anomaly_type}")
                elif alert.severity == "LOW":
                    points += 3
                    reasons.append(f"LOW: {alert.anomaly_type}")
    # Cap alert score at 50
    points = min(points, 50)
    reason = "; ".join(reasons[:3]) if reasons else ""
    return points, reason


def _score_signal_anomaly(bssid: str, dev) -> Tuple[int, str]:
    """Sudden signal jumps indicate movement or spoofing."""
    sigs = list(dev.signals)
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
    count = len(dev.ssids)
    if count > 5:
        return 25, f"Responding to {count} different SSIDs — likely Karma/MANA"
    if count > 2:
        return 10, f"Seen with {count} SSIDs"
    return 0, ""


def _score_chain_involvement(bssid: str) -> Tuple[int, str]:
    """Part of a detected relay chain."""
    with state.lock:
        for key, cand in state.chain_candidates.items():
            if bssid in cand.devices:
                return 30, f"Part of {len(cand.devices)}-hop relay chain (corr: {cand.correlation_score:.2f})"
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
    if bssid in state.authorized_devices:
        return -15, "Authorized device"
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
            return 20, f"Mesh beacon: ID={mesh.get('mesh_id', 'unknown')}"
        # Check mesh action frames from this source
        actions = state.mesh_action_sources.get(bssid, set())
        if actions:
            return 15, f"Mesh action frames: categories {actions}"
    return 0, ""


# ── Main Scoring Function ────────────────────────────────────────

SCORE_FUNCTIONS = [
    _score_newness,
    _score_baseline,
    _score_security,
    _score_signal_anomaly,
    _score_ssid_count,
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
]


def score_device(bssid: str) -> Dict:
    """
    Calculate composite risk score for a device.
    Returns dict with score, level, and itemized breakdown.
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
    """Score every tracked device and return sorted by risk (highest first)."""
    with state.lock:
        bssids = [b for b in state.device_history.keys()
                  if not b.startswith("deauth_")]
    results = [score_device(b) for b in bssids]
    results.sort(key=lambda r: r["score"], reverse=True)
    return results


def get_top_risks(n: int = 10) -> List[Dict]:
    """Get the top N riskiest devices."""
    return score_all_devices()[:n]