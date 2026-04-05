from __future__ import annotations

import logging
from typing import Any, Dict, Optional
from state import state
from config import CONFIG, typed_config
from utils.validation import validate_mac, sanitize_ssid, validate_timestamp

import numpy as np

logger = logging.getLogger(__name__)


def check_evil_twin(bssid: str, ssid: str, security: str) -> bool:
    """Detect evil twin networks (multiple BSSIDs with same SSID, different security)."""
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
        for other_bssid, other_security in bssids_for_ssid:
            if other_bssid != bssid and other_security != security:
                return True
    return False


def check_karma_attack(bssid: str, ssid: str) -> bool:
    """Detect AP responding to many different SSIDs (karma/MANA attack)."""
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
    """Detect sudden signal strength changes (device moved or spoofed)."""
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


def record_near_miss(bssid: str, score: int, threshold: int, timestamp: float) -> None:
    """Record rogue mesh evaluation that didn't trigger; track deliberate threshold evasion."""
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
        return
    with state.lock:
        state.near_miss_tracker[bssid].append((timestamp, score))


def check_slow_burn(bssid: str, timestamp: float) -> Optional[str]:
    """Detect devices that repeatedly almost-trigger detection."""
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

    burn_window = CONFIG.get("slow_burn_window", 600)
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
                f"Slow-burn: {bssid} scored near-threshold {len(recent)} times "
                f"in {burn_window}s (avg score={avg_score:.0f}) — possible threshold evasion"
            )
    return None


def flag_suspicion(mac: str, reason: str, score: int, timestamp: float) -> None:
    """Mark device as suspicious; flag survives state eviction."""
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
                "score": 0, "reasons": set(), "first_flagged": timestamp,
                "last_flagged": timestamp, "near_miss_count": 0,
            }
        entry = state.suspicion_tracker[mac_upper]
        entry["score"] = max(entry["score"], score)
        entry["reasons"].add(reason)
        entry["last_flagged"] = timestamp


def get_suspicion_bonus(mac: str) -> int:
    """Return bonus scoring points for previously-suspicious devices."""
    mac_upper = mac.upper()
    with state.lock:
        entry = state.suspicion_tracker.get(mac_upper)
        if not entry:
            return 0
        reason_count = len(entry["reasons"])
        return min(reason_count * 5, 20)


def record_detection_hit(mac: str, detection_type: str, timestamp: float) -> None:
    """Record specific detection type fired for device; multiple hits = compound evidence."""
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
    """Check if 3+ independent detection types fired for same device within correlation window."""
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

    corr_window = CONFIG.get("cross_detection_window", 300)
    corr_min_types = CONFIG.get("cross_detection_min_types", 3)
    cutoff = timestamp - corr_window
    mac_upper = mac.upper()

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
                f"Cross-detection compound: {mac} flagged by {len(recent_types)} "
                f"independent detectors ({', '.join(sorted(recent_types))}) — high confidence"
            )
    return None


def check_beacon_timing_anomaly(bssid: str) -> Optional[str]:
    """Check for covert channels encoded in beacon inter-arrival timing."""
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

    intervals = np.diff(timestamps) * 1000
    if len(intervals) < 20:
        return None

    std_dev = float(np.std(intervals))
    threshold = CONFIG.get("covert_beacon_jitter_threshold", 10.0)

    if std_dev > threshold:
        mean_centered = intervals - np.mean(intervals)
        autocorr = np.correlate(mean_centered, mean_centered, mode='full')
        autocorr = autocorr[len(autocorr)//2:]
        if len(autocorr) > 1 and autocorr[0] > 0:
            normalized = autocorr / autocorr[0]
            peaks = [i for i in range(2, min(len(normalized), 20)) if normalized[i] > 0.3]
            if peaks:
                return (
                    f"Beacon timing anomaly on {bssid}: std_dev={std_dev:.1f}ms "
                    f"(normal <2ms), periodic peaks at lags {peaks[:5]}"
                )
    return None


def compute_beacon_interval_stats(bssid: str) -> Optional[Dict[str, float]]:
    """Compute inter-beacon timing distribution for BSSID (hardware fingerprint)."""
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev or len(dev.times) < 20:
            return None
        timestamps = list(dev.times)[-100:]

    intervals = np.diff(timestamps) * 1000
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
    """Check Duration/ID field for covert channel encoding."""
    try:
        from scapy.layers.dot11 import Dot11
        if not pkt.haslayer(Dot11):
            return None
        dot11 = pkt[Dot11]
        duration = dot11.ID

        frame_type = dot11.type
        frame_subtype = dot11.subtype

        if frame_type == 2 and duration > 10000:
            return f"Unusual Duration/ID={duration}μs on data frame (subtype={frame_subtype})"

        if 32768 <= duration <= 49151:
            return f"Reserved Duration/ID range: {duration} — possible covert channel"

    except (AttributeError, ImportError, TypeError) as e:
        logger.debug(f"Duration/ID anomaly check failed: {e}")
    return None
