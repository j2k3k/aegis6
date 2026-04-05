from __future__ import annotations

import logging
from typing import Any, Dict, Optional
from state import state
from config import CONFIG, typed_config
from utils.validation import validate_mac, sanitize_ssid, validate_timestamp

import numpy as np

logger = logging.getLogger(__name__)


# ── Threat Checks ─────────────────────────────────────────────────

def check_evil_twin(bssid: str, ssid: str, security: str) -> bool:
    """
    Detect evil twin networks (multiple BSSIDs with same SSID, different security).

    Args:
        bssid: BSSID (MAC address of access point)
        ssid: SSID (network name)
        security: Security protocol (WPA2, WPA3, Open, etc.)

    Returns:
        True if evil twin detected, False otherwise
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_evil_twin: {e}")
        return False

    if not ssid or ssid == "<HIDDEN>":
        return False

    try:
        ssid = sanitize_ssid(ssid)
    except ValueError as e:
        logger.warning(f"Invalid SSID in check_evil_twin: {e}")
        return False

    with state.lock:
        bssids_for_ssid = state.ssid_bssid_map.get(ssid, set())
        if len(bssids_for_ssid) < 2:
            return False
        # Multiple BSSIDs with same SSID — check for security mismatch
        for other_bssid, other_security in bssids_for_ssid:
            if other_bssid != bssid and other_security != security:
                return True
    return False


def check_karma_attack(bssid: str, ssid: str) -> bool:
    """
    Detect AP responding to many different SSIDs (karma/MANA attack).

    Args:
        bssid: BSSID (MAC address of access point)
        ssid: SSID (network name)

    Returns:
        True if karma/MANA attack detected (>5 different SSIDs), False otherwise
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_karma_attack: {e}")
        return False

    try:
        ssid = sanitize_ssid(ssid)
    except ValueError as e:
        logger.warning(f"Invalid SSID in check_karma_attack: {e}")
        return False

    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return False
        dev.ssids.add(ssid)
        return len(dev.ssids) > 5


def check_signal_anomaly(bssid: str, signal_dbm: int) -> bool:
    """
    Detect sudden signal strength changes (device moved or spoofed).

    Args:
        bssid: BSSID (MAC address)
        signal_dbm: Signal strength in dBm

    Returns:
        True if signal anomaly detected (>20 dBm change), False otherwise
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_signal_anomaly: {e}")
        return False

    try:
        from utils.validation import validate_rssi
        signal_dbm = validate_rssi(signal_dbm)
    except ValueError as e:
        logger.warning(f"Invalid RSSI in check_signal_anomaly: {e}")
        return False

    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev or len(dev.signal_history) < 5:
            return False
        avg = np.mean(list(dev.signal_history)[-20:])
        return abs(signal_dbm - avg) > 20


# ═══════════════════════════════════════════════════════════════════
#  Feature 4: Adaptive Thresholds / Slow-Burn Accumulator
#  Tracks near-miss scores to catch attackers staying just under limits.
# ═══════════════════════════════════════════════════════════════════

def record_near_miss(bssid: str, score: int, threshold: int,
                     timestamp: float) -> None:
    """
    Record a rogue mesh evaluation that didn't quite trigger.
    Repeated near-misses over time indicate an attacker deliberately
    staying below the detection threshold.

    Args:
        bssid: BSSID (MAC address)
        score: Detection score
        threshold: Detection threshold
        timestamp: Event timestamp (epoch seconds)
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in record_near_miss: {e}")
        return

    try:
        timestamp = validate_timestamp(timestamp, caller="record_near_miss")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in record_near_miss: {e}")
        return

    if score < threshold * 0.4:
        return  # Too low to be interesting
    with state.lock:
        state.near_miss_tracker[bssid].append((timestamp, score))


def check_slow_burn(bssid: str, timestamp: float) -> Optional[str]:
    """
    Detect devices that repeatedly almost-trigger detection.
    If a device scores near the threshold N+ times in a window,
    escalate to an alert even though no single evaluation crossed.

    Args:
        bssid: BSSID (MAC address)
        timestamp: Current timestamp (epoch seconds)

    Returns:
        Alert message if slow-burn detected, None otherwise
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_slow_burn: {e}")
        return None

    try:
        timestamp = validate_timestamp(timestamp, caller="check_slow_burn")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in check_slow_burn: {e}")
        return None

    # Note: slow_burn_window and slow_burn_min_hits are not in typed schema, use CONFIG
    burn_window = CONFIG.get("slow_burn_window", 600)  # 10 min
    burn_min_hits = CONFIG.get("slow_burn_min_hits", 3)

    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return None

    with state.lock:
        misses = state.near_miss_tracker.get(bssid)
        if not misses or len(misses) < burn_min_hits:
            return None

        cutoff = timestamp - burn_window
        recent = [(t, s) for t, s in misses if t >= cutoff]

        if len(recent) >= burn_min_hits:
            avg_score = sum(s for _, s in recent) / len(recent)
            return (
                f"Slow-burn: {bssid} scored near-threshold "
                f"{len(recent)} times in {burn_window}s "
                f"(avg score={avg_score:.0f}) — possible threshold evasion"
            )
    return None


# ═══════════════════════════════════════════════════════════════════
#  Feature 5: Suspicion Sticky Bit (Survives Eviction)
#  Persistent suspicion flag that outlives normal state eviction.
# ═══════════════════════════════════════════════════════════════════

def flag_suspicion(mac: str, reason: str, score: int,
                   timestamp: float) -> None:
    """
    Mark a device as suspicious. This flag survives state eviction —
    even if the attacker goes quiet, the suspicion persists so future
    activity from this MAC is evaluated more aggressively.

    Args:
        mac: MAC address to flag
        reason: Reason for suspicion
        score: Suspicion score
        timestamp: Timestamp when flagged (epoch seconds)
    """
    try:
        mac = validate_mac(mac)
    except ValueError as e:
        logger.warning(f"Invalid MAC in flag_suspicion: {e}")
        return

    try:
        timestamp = validate_timestamp(timestamp, caller="flag_suspicion")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in flag_suspicion: {e}")
        return

    mac_upper = mac.upper()
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(mac_upper):
        return
    with state.lock:
        if mac_upper not in state.suspicion_tracker:
            state.suspicion_tracker[mac_upper] = {
                "score": 0,
                "reasons": set(),
                "first_flagged": timestamp,
                "last_flagged": timestamp,
                "near_miss_count": 0,
            }
        entry = state.suspicion_tracker[mac_upper]
        entry["score"] = max(entry["score"], score)
        entry["reasons"].add(reason)
        entry["last_flagged"] = timestamp


def get_suspicion_bonus(mac: str) -> int:
    """
    Return bonus scoring points for previously-suspicious devices.
    Used by the rules engine to lower the effective threshold for
    devices that have been flagged before.
    """
    mac_upper = mac.upper()
    with state.lock:
        entry = state.suspicion_tracker.get(mac_upper)
        if not entry:
            return 0
        # Scale bonus based on how many reasons and how recently flagged
        reason_count = len(entry["reasons"])
        return min(reason_count * 5, 20)  # Max +20 bonus


# ═══════════════════════════════════════════════════════════════════
#  Feature 6: Cross-Detection Alert Correlation
#  Compound multiple independent signals on the same device.
# ═══════════════════════════════════════════════════════════════════

def record_detection_hit(mac: str, detection_type: str,
                         timestamp: float) -> None:
    """
    Record that a specific detection type fired for this device.
    When multiple independent detectors flag the same MAC in a window,
    the compound evidence is much stronger than any single signal.

    Args:
        mac: MAC address that triggered detection
        detection_type: Type of detection (string identifier)
        timestamp: Timestamp when hit occurred (epoch seconds)
    """
    try:
        mac = validate_mac(mac)
    except ValueError as e:
        logger.warning(f"Invalid MAC in record_detection_hit: {e}")
        return

    try:
        timestamp = validate_timestamp(timestamp, caller="record_detection_hit")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in record_detection_hit: {e}")
        return

    mac_upper = mac.upper()
    with state.lock:
        state.detection_hits[mac_upper][detection_type] = timestamp


def check_cross_detection(mac: str, timestamp: float) -> Optional[str]:
    """
    Check if multiple independent detection types have fired for
    the same device within a correlation window. 3+ independent
    detections = high-confidence compound alert.

    Args:
        mac: MAC address to check
        timestamp: Current timestamp (epoch seconds)

    Returns:
        Alert message if cross-detection alert triggered, None otherwise
    """
    try:
        mac = validate_mac(mac)
    except ValueError as e:
        logger.warning(f"Invalid MAC in check_cross_detection: {e}")
        return None

    try:
        timestamp = validate_timestamp(timestamp, caller="check_cross_detection")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in check_cross_detection: {e}")
        return None

    # Note: cross_detection_window and cross_detection_min_types are not in typed schema, use CONFIG
    corr_window = CONFIG.get("cross_detection_window", 300)
    corr_min_types = CONFIG.get("cross_detection_min_types", 3)
    cutoff = timestamp - corr_window

    mac_upper = mac.upper()

    # Skip authorized devices and their mesh siblings (LA-bit variants, etc.)
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(mac_upper):
        return None

    with state.lock:
        hits = state.detection_hits.get(mac_upper)
        if not hits:
            return None

        recent_types = [dt for dt, ts in hits.items() if ts >= cutoff]

        if len(recent_types) >= corr_min_types:
            return (
                f"Cross-detection compound: {mac} flagged by "
                f"{len(recent_types)} independent detectors "
                f"({', '.join(sorted(recent_types))}) — high confidence"
            )
    return None


# ═══════════════════════════════════════════════════════════════════
#  PHASE 3C: Covert Channel Indicators
# ═══════════════════════════════════════════════════════════════════

def check_beacon_timing_anomaly(bssid: str) -> Optional[str]:
    """
    Check for covert channels encoded in beacon inter-arrival timing.
    Normal: ~1-2ms jitter. Covert channel: >10ms structured variation.

    Args:
        bssid: BSSID (MAC address) to check

    Returns:
        Alert message if covert channel timing detected, None otherwise
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_beacon_timing_anomaly: {e}")
        return None

    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev or len(dev.times) < 30:
            return None
        timestamps = list(dev.times)[-50:]

    if len(timestamps) < 2:
        return None

    intervals = np.diff(timestamps) * 1000  # convert to ms
    if len(intervals) < 20:
        return None

    std_dev = float(np.std(intervals))
    # Note: covert_beacon_jitter_threshold is not in typed schema, use CONFIG
    threshold = CONFIG.get("covert_beacon_jitter_threshold", 10.0)

    if std_dev > threshold:
        # Check for structured pattern (not just random noise)
        # Autocorrelation test: if periodic, lag-1 correlation will be high
        mean_centered = intervals - np.mean(intervals)
        autocorr = np.correlate(mean_centered, mean_centered, mode='full')
        autocorr = autocorr[len(autocorr)//2:]
        if len(autocorr) > 1 and autocorr[0] > 0:
            normalized = autocorr / autocorr[0]
            # Check for periodic peaks
            peaks = [i for i in range(2, min(len(normalized), 20))
                     if normalized[i] > 0.3]
            if peaks:
                return (
                    f"Beacon timing anomaly on {bssid}: std_dev={std_dev:.1f}ms "
                    f"(normal <2ms), periodic peaks at lags {peaks[:5]}"
                )
    return None


def compute_beacon_interval_stats(bssid: str) -> Optional[Dict[str, float]]:
    """
    Compute inter-beacon timing distribution for a BSSID.

    Each AP's oscillator produces a unique jitter signature (mean, std, CV)
    that persists across MAC rotations — usable as a hardware fingerprint.

    Reference: Bratus et al., ACM TOSN — "Client-agnostic wireless fingerprints"

    Returns dict with {mean_ms, std_ms, cv, n_samples} or None if insufficient data.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev or len(dev.times) < 20:
            return None
        timestamps = list(dev.times)[-100:]

    intervals = np.diff(timestamps) * 1000  # ms
    if len(intervals) < 10:
        return None

    mean_ms = float(np.mean(intervals))
    std_ms = float(np.std(intervals))
    cv = std_ms / mean_ms if mean_ms > 0 else 0.0

    return {
        "mean_ms": round(mean_ms, 3),
        "std_ms": round(std_ms, 3),
        "cv": round(cv, 4),
        "n_samples": len(intervals),
    }


def check_duration_nav_anomaly(pkt: Any) -> Optional[str]:
    """
    Check Duration/ID field for covert channel encoding.
    Normal values follow RTS/CTS/Data conventions.
    Unusual values may encode data in the NAV field.
    """
    try:
        from scapy.layers.dot11 import Dot11
        if not pkt.haslayer(Dot11):
            return None
        dot11 = pkt[Dot11]
        duration = dot11.ID  # Duration/ID field

        # Normal Duration/ID values:
        # - 0: no NAV
        # - 1-32767: duration in microseconds
        # - 32768-49151: reserved
        # - 49152-65535: AID (PS-Poll)
        # Values > 10000μs for non-RTS frames are suspicious
        frame_type = dot11.type
        frame_subtype = dot11.subtype

        # Data frames shouldn't have very large Duration/ID
        if frame_type == 2 and duration > 10000:
            return f"Unusual Duration/ID={duration}μs on data frame (subtype={frame_subtype})"

        # Reserved range is always suspicious
        if 32768 <= duration <= 49151:
            return f"Reserved Duration/ID range: {duration} — possible covert channel"

    except (AttributeError, ImportError, TypeError) as e:
        logger.debug(f"Duration/ID anomaly check failed: {e}")
    return None
