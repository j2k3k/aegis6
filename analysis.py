"""
Aegis-6 Analysis — core device analysis, channel tables, MAC clustering,
timing analysis, learning mode, and clock skew.

Detection, parsing, and utility functions have been extracted to:
  parsers/wifi6.py    — HE capabilities, radiotap, trigger frames
  parsers/rsn.py      — RSN/security/MFP parsing
  parsers/ie.py       — IE fingerprinting, beacon element hashing, SSID
  detection/mesh.py   — Mesh network detection (vendor cluster, heartbeat, etc.)
  detection/exfil.py  — Exfiltration and sustained flow detection
  detection/deauth.py — Deauth flood detection and statistics
  detection/airsnitch.py — Layer 2 attacks (GTK, port steal, gateway bounce, etc.)
  detection/anomaly.py   — Evil twin, karma, signal, slow burn, cross-detection
  utils/distance.py      — FSPL distance estimation

All extracted functions are re-exported here for backward compatibility.
"""
from __future__ import annotations

import time
import logging
import numpy as np
from typing import Tuple, List, Dict, Any
from scapy.layers.dot11 import Dot11Elt

from config import CONFIG
from state import state
from models import MACFingerprint

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Re-exports (backward compatibility — all consumers can still do
#  `from analysis import <anything>`)
# ═══════════════════════════════════════════════════════════════════

# parsers
from parsers.wifi6 import (  # noqa: F401
    parse_he_capabilities, parse_he_operation, parse_twt_info,
    parse_he_capabilities_full, parse_radiotap_he,
    parse_trigger_frame, track_trigger_patterns,
    check_twt_anomaly, track_bss_color,
)
from parsers.rsn import parse_mfp, parse_security, parse_rsn_details  # noqa: F401
from parsers.ie import (  # noqa: F401
    get_ssid, ie_fingerprint_hash, beacon_element_hash, extract_wps_uuid,
)

# detection
from detection.mesh import (  # noqa: F401
    check_mesh_beacon, check_mesh_action_frame,
    _MESH_PLATFORM_OUIS, _KNOWN_MESH_IE_OUIS,
    _get_oui_prefix, is_known_mesh_oui,
    track_vendor_cluster, check_vendor_cluster,
    track_broadcast_relay, check_broadcast_relay_pattern,
    check_mesh_vendor_ie, check_esp_mesh_vendor_ie,
    check_coordinated_heartbeat, track_periodic_frame,
    track_dual_role, check_dual_role_device,
    check_ie_fingerprint_mesh, track_new_ap, check_multi_channel_mesh,
    track_frame_size, check_frame_size_bimodal,
    detect_easymesh_ie, build_mesh_clusters, eval_suspicious_mesh,
    check_rssi_spatial_consistency,
)
from detection.exfil import (  # noqa: F401
    check_exfil_pattern, track_sustained_flow, check_sustained_flow,
)
from detection.deauth import check_deauth_flood, get_deauth_statistics  # noqa: F401
from detection.airsnitch import (  # noqa: F401
    _SEQ_ANOMALY_WINDOW,
    update_seq_tracker, check_gtk_abuse, check_port_stealing,
    check_gateway_bounce, check_broadcast_reflection, check_mac_spoofing,
    check_sn_continuity, check_sn_gap_pattern, check_sn_monotonicity,
)
from detection.anomaly import (  # noqa: F401
    check_evil_twin, check_karma_attack, check_signal_anomaly,
    check_beacon_timing_anomaly, check_duration_nav_anomaly,
    compute_beacon_interval_stats,
    record_near_miss, check_slow_burn,
    flag_suspicion, get_suspicion_bonus,
    record_detection_hit, check_cross_detection,
)

# utils
from utils.distance import calculate_distance, estimate_distance_ft  # noqa: F401


# ═══════════════════════════════════════════════════════════════════
#  Channel Tables
# ═══════════════════════════════════════════════════════════════════

CHANNELS_6GHZ = [
    # UNII-5: 1-93 (step 4)
    1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 65, 69, 73, 77, 81, 85, 89, 93,
    # UNII-6: 97-113 (step 4)
    97, 101, 105, 109, 113,
    # UNII-7: 117-149 (step 4)
    117, 121, 125, 129, 133, 137, 141, 145, 149,
    # UNII-8: 153-233 (step 4)
    153, 157, 161, 165, 169, 173, 177, 181, 185, 189, 193, 197,
    201, 205, 209, 213, 217, 221, 225, 229, 233,
]

CHANNELS_5GHZ = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]

CHANNELS_2G = list(range(1, 14))

ALL_CHANNELS = CHANNELS_2G + CHANNELS_5GHZ + CHANNELS_6GHZ


def get_discovery_channels(band: str = "all") -> List[int]:
    """Return channel list for a discovery sweep."""
    if band == "6ghz":
        return CHANNELS_6GHZ
    elif band == "5ghz":
        return CHANNELS_5GHZ
    elif band == "2ghz":
        return CHANNELS_2G
    return ALL_CHANNELS


# ═══════════════════════════════════════════════════════════════════
#  Frequency Mapping
# ═══════════════════════════════════════════════════════════════════

FREQ_MAP_2G = {i: 2407 + i * 5 for i in range(1, 14)}
FREQ_MAP_2G[14] = 2484


def get_frequency_from_channel(ch: int) -> int:
    if ch <= 14:
        return FREQ_MAP_2G.get(ch, 2412)
    elif ch <= 177:
        return 5000 + ch * 5
    else:
        return 5950 + ch * 5


# ═══════════════════════════════════════════════════════════════════
#  Device Serialization
# ═══════════════════════════════════════════════════════════════════

def serialize_device(bssid: str, dev, now: float, authorized_set: set) -> Dict[str, Any]:
    """Build a device dict from a DeviceState for API/SSE output.

    Provides a single source of truth so routes.py and events.py
    don't drift. Callers may add extra fields (custom_name, etc.).
    """
    ssid = ""
    if hasattr(dev, "last_ssid") and dev.last_ssid:
        ssid = dev.last_ssid
    elif dev.ssids_probed:
        try:
            ssid = next(iter(dev.ssids_probed))
        except StopIteration:
            pass

    signal_dbm = list(dev.signal_history)[-1] if dev.signal_history else -100

    # OUI classification
    from oui import classify_device
    cls_info = classify_device(bssid, dev.vendor, dev)

    return {
        "bssid": bssid,
        "ssid": ssid,
        "vendor": dev.vendor if dev.vendor and dev.vendor != "Unknown" else "",
        "signal_dbm": signal_dbm,
        "dist_ft": estimate_distance_ft(signal_dbm),
        "channel": list(dev.channels_seen)[-1] if dev.channels_seen else 0,
        "first_seen": dev.first_seen,
        "last_seen": dev.last_seen,
        "security": getattr(dev, "security", "OPEN"),
        "he_capable": getattr(dev, "he_capable", False),
        "bss_color": getattr(dev, "bss_color", 0),
        "twt_info": getattr(dev, "twt_info", None) or {},
        "he_fingerprint": getattr(dev, "he_fingerprint", None) or {},
        "frame_count": getattr(dev, "frame_count", 0),
        "device_type": getattr(dev, "device_type", "WIFI"),
        "anomaly_type": getattr(dev, "last_anomaly", "") or "STABLE",
        "authorized": bssid in authorized_set,
        "beacon_seen": getattr(dev, "beacon_seen", False),
        "age_sec": round(now - dev.last_seen, 1),
        "device_class": cls_info["device_class"],
        "device_class_label": cls_info["device_class_label"],
        "vendor_risk": cls_info["vendor_risk"],
        "oui_tag": cls_info["oui_tag"].get("tag") if cls_info["oui_tag"] else None,
        # Direction finding (Sprint 3)
        "bearing_deg": getattr(dev, "bearing_deg", None),
        "bearing_confidence": getattr(dev, "bearing_confidence", 0.0),
        "bearing_method": getattr(dev, "bearing_method", ""),
        "bearing_timestamp": getattr(dev, "bearing_timestamp", 0.0),
        "estimated_pos": getattr(dev, "estimated_pos", None),
        # Signal track analysis (Sprint 4) — only if enough history
        "signal_tracks": _get_signal_tracks(dev) if len(dev.signal_history) >= 15 else None,
    }


def _get_signal_tracks(dev) -> dict:
    """Lazy signal track analysis for device serialization."""
    try:
        from signal_analysis.signal_tracks import analyze_signal_tracks
        return analyze_signal_tracks(list(dev.signal_history))
    except Exception:
        return None


def normalize_oui_prefix(mac: str) -> str:
    """Normalize a MAC to its 6-char uppercase OUI prefix (no separators).

    Example: 'aa:bb:cc:dd:ee:ff' → 'AABBCC'
    """
    return mac.upper().replace(':', '').replace('-', '')[:6]


# ═══════════════════════════════════════════════════════════════════
#  Entropy
# ═══════════════════════════════════════════════════════════════════

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.zeros(256, dtype=np.int64)
    for b in data:
        counts[b] += 1
    probs = counts[counts > 0] / len(data)
    return float(-np.sum(probs * np.log2(probs)))


# ═══════════════════════════════════════════════════════════════════
#  MAC Fingerprinting & Clustering
# ═══════════════════════════════════════════════════════════════════

def extract_mac_fingerprint(pkt) -> MACFingerprint:
    """
    Build a fingerprint from IEs in a probe request/response.
    Used to cluster randomized MACs to physical devices.
    """
    rates = ()
    ht = None
    vht = None
    he = None
    vendor_ies = []

    elt = pkt.getlayer(Dot11Elt)
    while elt:
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""

        if eid == 1:  # Supported rates
            rates = tuple(info)
        elif eid == 50:  # Extended supported rates
            rates = rates + tuple(info)
        elif eid == 45:  # HT Capabilities
            ht = bytes(info[:26]) if len(info) >= 26 else bytes(info)
        elif eid == 191:  # VHT Capabilities
            vht = bytes(info[:12]) if len(info) >= 12 else bytes(info)
        elif eid == 255 and len(info) > 0 and info[0] == 35:  # HE Capabilities
            he = bytes(info)
        elif eid == 221:  # Vendor-specific
            if len(info) >= 3:
                oui = bytes(info[:3])
                vendor_ies.append((oui, bytes(info[3:])))

        elt = elt.payload.getlayer(Dot11Elt)

    return MACFingerprint(
        supported_rates=rates,
        ht_capabilities=ht,
        vht_capabilities=vht,
        he_capabilities=he,
        vendor_ies=tuple(vendor_ies),
    )


def cluster_mac(mac: str, fp: MACFingerprint, threshold: float = 0.8):
    """
    Try to cluster a randomized MAC with known fingerprints.
    If a match is found, both MACs are added to the same cluster.

    Two-phase lookup:
    1. O(1) hash index check for exact fingerprint matches (common case)
    2. O(N) similarity scan fallback for partial matches (rare)

    Uses snapshot-read-release pattern to minimize lock hold time.
    """
    fp_hash = fp.composite_hash

    # Phase 1: store fingerprint + check hash index under lock
    with state.lock:
        state.mac_fingerprints[mac] = fp
        state.fp_hash_index[fp_hash].add(mac)

        # O(1) exact-match: other MACs with identical composite hash
        hash_candidates = state.fp_hash_index[fp_hash] - {mac}
        if hash_candidates:
            best_match = next(iter(hash_candidates))
            # Exact hash match → skip O(N) scan, go straight to clustering
            existing_cluster = None
            for cid, members in state.mac_clusters.items():
                if best_match in members:
                    existing_cluster = cid
                    break
            if existing_cluster:
                state.mac_clusters[existing_cluster].add(mac)
            else:
                state.mac_clusters[best_match].update({best_match, mac})
            return

        # Snapshot for O(N) partial-match fallback
        fp_snapshot = dict(state.mac_fingerprints)

    # Phase 2: O(N) similarity computation — no lock held (partial matches only)
    best_match = None
    best_score = 0.0
    for known_mac, known_fp in fp_snapshot.items():
        if known_mac == mac:
            continue
        score = fp.similarity(known_fp)
        if score > best_score and score >= threshold:
            best_score = score
            best_match = known_mac

    # Phase 3: update clusters under lock
    if best_match:
        with state.lock:
            existing_cluster = None
            for cid, members in state.mac_clusters.items():
                if best_match in members:
                    existing_cluster = cid
                    break

            if existing_cluster:
                state.mac_clusters[existing_cluster].add(mac)
            else:
                state.mac_clusters[best_match].update({best_match, mac})


# ═══════════════════════════════════════════════════════════════════
#  Timing Analysis
# ═══════════════════════════════════════════════════════════════════

def analyze_timing(bssid: str, timestamp: float) -> Tuple[float, str]:
    """Analyze inter-frame timing for anomalies."""
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return 0.0, "NORMAL"

        dev.times.append(timestamp)

        if len(dev.times) < 3:
            return 0.0, "NORMAL"

        intervals = np.diff(list(dev.times)[-50:])
        if len(intervals) == 0:
            return 0.0, "NORMAL"

        jitter = float(np.std(intervals) * 1000)

        # Burst detection: many frames in short window
        burst_window = CONFIG["exfil_timing_burst_window"]
        burst_threshold = CONFIG["exfil_timing_burst_count"]
        recent = [t for t in dev.burst_frames if timestamp - t < burst_window]
        if len(recent) >= burst_threshold:
            return jitter, "BURST_EXFIL"

        if jitter > CONFIG["jitter_threshold"]:
            return jitter, "HIGH_JITTER"

        return jitter, "NORMAL"


# ═══════════════════════════════════════════════════════════════════
#  MAC Randomization Detection
# ═══════════════════════════════════════════════════════════════════

def is_mac_randomized(mac: str) -> bool:
    """Check if a MAC is locally administered (randomized).

    Delegates to oui.is_randomized_mac — single source of truth for LAA detection.
    """
    from oui import is_randomized_mac
    return is_randomized_mac(mac)


# ═══════════════════════════════════════════════════════════════════
#  Authorized / Mesh Sibling Helpers
# ═══════════════════════════════════════════════════════════════════

def _la_bit_variant(mac: str) -> str:
    """Return the MAC with the locally-administered bit toggled (bit 1 of byte 0).

    Ubiquiti (and others) create mesh-backhaul virtual BSSIDs by flipping
    or changing the first byte while keeping bytes 1-5 identical.
    E.g. 8C:30:66:80:7F:49 (global) ↔ 92:30:66:80:7F:49 (local).
    """
    parts = mac.upper().replace("-", ":").split(":")
    if len(parts) != 6:
        return ""
    try:
        byte0 = int(parts[0], 16)
    except ValueError:
        return ""
    byte0 ^= 0x02  # toggle LA bit
    parts[0] = f"{byte0:02X}"
    return ":".join(parts)


def is_authorized_or_mesh_sibling(bssid: str) -> bool:
    """Check if a BSSID is authorized OR a sibling of an authorized device.

    Sibling recognition:
      1. Direct authorization check
      2. LA-bit variant (same suffix, toggled locally-administered bit)
      3. Sequential MAC within ±16 of any authorized same-OUI device
    """
    bssid_upper = bssid.upper()
    with state.lock:
        authorized = set(state.authorized_devices)

    # Direct check
    if bssid_upper in authorized:
        return True

    # LA-bit variant
    la_variant = _la_bit_variant(bssid_upper)
    if la_variant and la_variant in authorized:
        return True

    # Sequential MAC: same OUI (bytes 1-2 match after ignoring LA bit),
    # suffix within ±16
    try:
        b = bytes.fromhex(bssid_upper.replace(":", ""))
        # Use bytes 1-2 as OUI core (byte 0 may differ by LA bit)
        core = b[1:3]
        suffix = int.from_bytes(b[3:], "big")
        for auth_mac in authorized:
            ab = bytes.fromhex(auth_mac.replace(":", ""))
            if ab[1:3] == core:
                auth_suffix = int.from_bytes(ab[3:], "big")
                if abs(suffix - auth_suffix) <= 16:
                    return True
    except (ValueError, IndexError):
        pass

    return False


# ═══════════════════════════════════════════════════════════════════
#  Vendor Cluster Info (API helper)
# ═══════════════════════════════════════════════════════════════════

def get_vendor_cluster_info() -> List[dict]:
    """Return active vendor clusters for API/dashboard."""
    with state.lock:
        return [
            {
                "oui": oui,
                "vendor": info.get("vendor") or "unknown",
                "known_mesh": info.get("known_mesh", False),
                "device_count": len(info["macs"]),
                "macs": sorted(info["macs"]),
                "first_seen": info["first_seen"],
                "last_seen": info["last_seen"],
                "age_sec": time.time() - info["first_seen"],
            }
            for oui, info in state.vendor_cluster_tracker.items()
            if len(info["macs"]) >= 2
        ]


# ═══════════════════════════════════════════════════════════════════
#  Learning Mode
# ═══════════════════════════════════════════════════════════════════

def start_learning_mode(duration: float = 300.0):
    """
    Begin learning phase. During this period, all observed devices
    are recorded as 'normal' environment. After the duration,
    devices that remained stable are auto-whitelisted for reduced
    false positives.
    """
    global _learn_calls_total, _learn_calls_skipped, _learn_calls_recorded, _learn_last_bssids
    # Reset diagnostic counters at start
    _learn_calls_total = 0
    _learn_calls_skipped = 0
    _learn_calls_recorded = 0
    _learn_last_bssids.clear()
    with state.lock:
        state._operator.learning_mode = True
        state._operator.learning_start = time.time()
        state._operator.learning_duration = duration
        state._operator.learned_devices.clear()
    logger.info(f"Learning mode started ({duration}s), "
                f"monitor={getattr(state, 'monitor_mode_active', 'unknown')}, "
                f"device_history={len(state.device_history)}")


# Diagnostic counters for learning mode debugging (thread-safe via GIL for ints)
_learn_calls_total = 0
_learn_calls_skipped = 0
_learn_calls_recorded = 0
_learn_last_bssids = []  # last 5 BSSIDs seen (guarded by state.lock)


def get_learn_diagnostics() -> dict:
    """Return learning mode diagnostic counters."""
    with state.lock:
        return {
            "calls_total": _learn_calls_total,
            "calls_skipped": _learn_calls_skipped,
            "calls_recorded": _learn_calls_recorded,
            "learning_mode": state._operator.learning_mode,
            "learned_count": len(state._operator.learned_devices),
            "last_bssids": list(_learn_last_bssids),
        }


def learn_device(bssid: str, ssid: str, vendor: str,
                 security: str, he_capable: bool, channel: int,
                 timestamp: float, signal_dbm: int = -100,
                 frequency: int = 2437):
    """Record a device observation during learning mode.
    Tracks RSSI samples + frequency for distance estimation."""
    global _learn_calls_total, _learn_calls_skipped, _learn_calls_recorded
    _learn_calls_total += 1
    # Fast path: skip lock acquisition if not learning
    # Read directly from domain to avoid instance-dict shadowing issues
    if not state._operator.learning_mode:
        _learn_calls_skipped += 1
        return
    with state.lock:
        if not state._operator.learning_mode:
            _learn_calls_skipped += 1
            return
        _learn_calls_recorded += 1
        # Track last 5 BSSIDs for debugging
        _learn_last_bssids.append(bssid)
        if len(_learn_last_bssids) > 5:
            _learn_last_bssids.pop(0)
        if bssid not in state._operator.learned_devices:
            state._operator.learned_devices[bssid] = {
                "ssid": ssid,
                "vendor": vendor,
                "security": security,
                "he_capable": he_capable,
                "channels": {channel},
                "first_seen": timestamp,
                "last_seen": timestamp,
                "beacon_count": 1,
                "rssi_samples": [signal_dbm],
                "frequency": frequency,
            }
        else:
            dev = state._operator.learned_devices[bssid]
            dev["last_seen"] = timestamp
            dev["beacon_count"] += 1
            dev["channels"].add(channel)
            dev["rssi_samples"].append(signal_dbm)
            if len(dev["rssi_samples"]) > 200:
                dev["rssi_samples"] = dev["rssi_samples"][-200:]
            if frequency:
                dev["frequency"] = frequency
            if ssid and ssid != "<HIDDEN>":
                dev["ssid"] = ssid


def finish_learning() -> List[str]:
    """
    End learning phase. Devices seen consistently throughout the
    learning period (beacon_count >= 10) are considered stable
    and eligible for auto-whitelist.

    Returns list of BSSIDs that are recommended for authorization.
    """
    stable_threshold = CONFIG.get("learning_stable_beacons", 10)
    recommendations = []

    with state.lock:
        state._operator.learning_mode = False
        for bssid, profile in state._operator.learned_devices.items():
            if bssid in state.authorized_devices:
                continue
            if profile["beacon_count"] >= stable_threshold:
                recommendations.append(bssid)

    total_learned = len(state._operator.learned_devices)
    logger.info(
        f"Learning complete: {total_learned} devices seen, "
        f"{len(recommendations)} stable (>={stable_threshold} beacons), "
        f"learn_device called {_learn_calls_total}x "
        f"(recorded={_learn_calls_recorded}, skipped={_learn_calls_skipped})"
    )
    return recommendations


def is_learned_device(bssid: str) -> bool:
    """Check if a device was seen during learning phase."""
    with state.lock:
        return bssid in state._operator.learned_devices


# ═══════════════════════════════════════════════════════════════════
#  Clock Skew (TSF-based fingerprinting)
# ═══════════════════════════════════════════════════════════════════

def record_tsf(bssid: str, recv_time: float, tsf_value: int):
    """Append a TSF measurement for clock skew computation."""
    with state.lock:
        state.tsf_tracker[bssid].append((recv_time, tsf_value))


def compute_clock_skew(bssid: str) -> dict:
    """
    Compute clock drift in PPM via linear regression on TSF timestamps.
    Needs ~50-100 beacons (~10s of observation at 10 beacons/s).

    Returns dict with:
      skew_ppm      — clock drift in parts per million
      r_squared     — goodness of linear fit (>0.95 = confident)
      intercept     — x-intercept of fitted line (µs). Real APs have small
                       intercepts; spoofed APs show large absolute values due
                       to TSF sync artifacts (Arackaparambil et al., WiSec 2010)
      jitter        — mean absolute successive difference of clock offsets (µs).
                       Real APs have smooth offsets; spoofers show periodic dips
                       from the sync process, producing elevated jitter.
      sample_count  — number of beacon samples used

    The intercept and jitter parameters are critical for detecting clock skew
    spoofing attacks where a fake AP continuously syncs its TSF from the real
    AP's beacons, making skew_ppm nearly identical but leaving telltale
    artifacts in the offset trace.
    """
    min_samples = CONFIG.get("clock_skew_min_samples", 50)

    with state.lock:
        # Check cache freshness
        cached = state.clock_skew_cache.get(bssid)
        if cached and time.time() - cached.get("computed_at", 0) < 10:
            return cached

        samples = list(state.tsf_tracker.get(bssid, []))

    if len(samples) < min_samples:
        return {}

    recv_times = np.array([s[0] for s in samples])
    tsf_values = np.array([s[1] for s in samples], dtype=np.float64)

    # TSF is in microseconds; convert to seconds for regression
    tsf_sec = tsf_values / 1e6

    # Handle TSF wraparound (64-bit counter wraps at ~584,942 years, unlikely
    # but handle discontinuities from AP restarts)
    diffs = np.diff(tsf_sec)
    if np.any(diffs < -1e6):  # large backward jump = restart
        # Use only data after last restart
        restart_idx = np.where(diffs < -1e6)[0][-1] + 1
        recv_times = recv_times[restart_idx:]
        tsf_sec = tsf_sec[restart_idx:]
        if len(recv_times) < min_samples:
            return {}

    # Normalize to avoid numerical issues
    t0 = recv_times[0]
    tsf0 = tsf_sec[0]
    dt = recv_times - t0
    dtsf = tsf_sec - tsf0

    # Linear regression: dtsf = slope * dt + intercept
    # slope should be ~1.0 for a perfect clock; deviation = skew
    if len(dt) < 2 or np.ptp(dt) < 1.0:
        return {}

    try:
        coeffs = np.polyfit(dt, dtsf, 1)
        slope = coeffs[0]
        intercept_sec = coeffs[1]
    except (np.linalg.LinAlgError, ValueError):
        return {}

    # R² (goodness of fit)
    predicted = np.polyval(coeffs, dt)
    residuals = dtsf - predicted
    ss_res = np.sum(residuals ** 2)
    ss_tot = np.sum((dtsf - np.mean(dtsf)) ** 2)
    if ss_tot <= 0:
        return {}
    r_squared = 1 - (ss_res / ss_tot)

    # Clock skew in PPM: (slope - 1.0) * 1e6
    skew_ppm = (slope - 1.0) * 1e6

    # ── Anti-spoof parameters (Arackaparambil et al., WiSec 2010) ──
    #
    # Line intercept c: In an ideal measurement the fitted line passes
    # through the origin, so |c| ≈ 0. A spoofed AP that syncs its TSF
    # from the real AP introduces offset artifacts, inflating |c|.
    # We report in microseconds for interpretability.
    intercept_us = intercept_sec * 1e6

    # Jitter γ: mean absolute successive difference of clock offsets.
    #   γ = (1/(n-1)) * Σ|y_{i+1} - y_i|
    # where y_i are the clock offset points (in µs).
    # Real APs produce smooth linear offsets (low γ). Spoofed APs show
    # periodic dips from the TSF sync process, producing elevated γ.
    # Convert offsets to microseconds for the jitter calculation.
    offsets_us = (dtsf - dt) * 1e6  # clock offset = TSF drift - real time
    jitter = 0.0
    if len(offsets_us) >= 2:
        diffs = np.diff(offsets_us)
        if len(diffs) > 0:
            jitter = float(np.mean(np.abs(diffs)))

    result = {
        "skew_ppm": round(skew_ppm, 3),
        "r_squared": round(r_squared, 6),
        "intercept_us": round(intercept_us, 3),
        "jitter_us": round(jitter, 3),
        "sample_count": len(recv_times),
        "computed_at": time.time(),
    }

    with state.lock:
        state.clock_skew_cache[bssid] = result

    return result


def compare_clock_skew(bssid_a: str, bssid_b: str) -> float:
    """
    Compare clock skew of two BSSIDs. Returns similarity 0-1.

    Uses three parameters per Arackaparambil et al. (WiSec 2010):
      1. skew_ppm delta  — different crystals = different drift
      2. intercept_us    — spoofed APs show inflated line intercept
      3. jitter_us ratio — spoofed APs show elevated jitter from sync dips

    A sophisticated attacker can match skew_ppm by continuously syncing
    their TSF timer from the real AP's beacons, but the sync process
    leaves artifacts detectable via intercept and jitter.

    Two radios on the same physical AP share one oscillator AND one
    timer source, so all three parameters will be very similar.
    """
    skew_a = compute_clock_skew(bssid_a)
    skew_b = compute_clock_skew(bssid_b)

    if not skew_a or not skew_b:
        return 0.0

    confidence = CONFIG.get("clock_skew_confidence_threshold", 0.95)
    if skew_a["r_squared"] < confidence or skew_b["r_squared"] < confidence:
        return 0.0  # Not enough confidence

    # ── Check 1: PPM delta (primary) ──────────────────────────────
    threshold_ppm = CONFIG.get("clock_skew_similarity_ppm", 0.5)
    delta_ppm = abs(skew_a["skew_ppm"] - skew_b["skew_ppm"])

    if delta_ppm > threshold_ppm * 5:
        return 0.0  # Clearly different hardware

    if delta_ppm <= threshold_ppm:
        ppm_score = 1.0
    else:
        ppm_score = max(0.0, 1.0 - (delta_ppm / (threshold_ppm * 5)))

    # ── Check 2: Intercept comparison (anti-spoof) ────────────────
    # Two BSSIDs on the same radio will have similar intercepts because
    # they share the same timer source. A spoofed AP syncing from beacons
    # shows inflated |intercept| due to the sync offset artifacts.
    # Arackaparambil Table 4: real intercept ~0.5µs, fake ~-1.5µs.
    intercept_a = skew_a.get("intercept_us", 0)
    intercept_b = skew_b.get("intercept_us", 0)
    intercept_delta = abs(intercept_a - intercept_b)
    # Siblings on same hardware: intercept delta should be < 5µs
    # Spoofed: typically 10-70µs delta (Tables 4-5 in the paper)
    intercept_penalty = 0.0
    if intercept_delta > 20:
        intercept_penalty = 0.5  # Strong spoofing indicator
    elif intercept_delta > 5:
        intercept_penalty = 0.2 * (intercept_delta - 5) / 15  # Linear ramp

    # ── Check 3: Jitter comparison (anti-spoof) ───────────────────
    # Real same-hardware siblings will have similar jitter. A spoofed AP
    # shows periodic dips (Figures 3, 5 in paper) producing much higher
    # jitter than the real AP.
    jitter_a = skew_a.get("jitter_us", 0)
    jitter_b = skew_b.get("jitter_us", 0)
    jitter_penalty = 0.0
    if jitter_a > 0 and jitter_b > 0:
        min_jitter = min(jitter_a, jitter_b)
        if min_jitter > 0.001:  # Avoid division by near-zero
            jitter_ratio = max(jitter_a, jitter_b) / min_jitter
            # Same hardware: ratio ~1.0. Spoofed: ratio >> 3 (Table 6 shows
            # γ-Fake/γ-Real ratios of 3-6x depending on beacon interval)
            if jitter_ratio > 5:
                jitter_penalty = 0.4
            elif jitter_ratio > 2:
                jitter_penalty = 0.15 * (jitter_ratio - 2) / 3  # Linear ramp

    # ── Combine ───────────────────────────────────────────────────
    similarity = max(0.0, ppm_score - intercept_penalty - jitter_penalty)
    return round(similarity, 3)
