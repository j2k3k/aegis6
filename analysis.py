"""
Aegis-6 Analysis — anomaly detection, signal analysis, WiFi6 parsing.

Key fix: exfil detection is now traffic-pattern-based (volume spikes,
burst timing, unassociated data frames) rather than payload entropy,
which is useless on encrypted networks.
"""

from __future__ import annotations

import math
import time
import struct
import hashlib
import logging
import numpy as np
from collections import defaultdict, deque
from typing import Tuple, Optional, List, Dict
from scapy.layers.dot11 import Dot11Elt

from config import CONFIG
from state import state
from models import DeviceState, AlertRecord, MACFingerprint

logger = logging.getLogger("aegis6.analysis")

# ── 6 GHz Channel Table (UNII-5 through UNII-8) ─────────────────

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

# ── Frequency / Distance ─────────────────────────────────────────

FREQ_MAP_2G = {i: 2407 + i * 5 for i in range(1, 14)}
FREQ_MAP_2G[14] = 2484

def get_frequency_from_channel(ch: int) -> int:
    if ch <= 14:
        return FREQ_MAP_2G.get(ch, 2412)
    elif ch <= 177:
        return 5000 + ch * 5
    else:
        return 5950 + ch * 5


def calculate_distance(signal_dbm, freq_mhz: int,
                       antenna_gain: float = None) -> float:
    """Free-space path loss → distance in feet, adjusted for antenna gain."""
    if signal_dbm is None or freq_mhz is None:
        return 0.0
    if signal_dbm >= 0 or freq_mhz <= 0:
        return 0.0
    if antenna_gain is None:
        antenna_gain = CONFIG.get("antenna_gain_dbi", 5.0)
    try:
        # Subtract antenna gain from the path loss equation
        adjusted_signal = signal_dbm + antenna_gain
        exp = (27.55 - (20 * math.log10(freq_mhz)) + abs(adjusted_signal)) / 20.0
        return round(10 ** exp * 3.281, 1)
    except (ValueError, OverflowError):
        return 0.0


def estimate_distance_ft(signal_dbm: int, freq_mhz: int = 2437) -> Optional[float]:
    """Simple FSPL distance estimate in feet. No antenna gain adjustment.

    Used by dashboard endpoints that don't have per-device frequency data.
    For the full version with antenna gain, use calculate_distance().
    """
    try:
        dist_m = 10 ** ((27.55 - 20 * math.log10(freq_mhz) + abs(signal_dbm)) / 20)
        return round(dist_m * 3.281, 1)
    except (ValueError, ZeroDivisionError):
        return None


def serialize_device(bssid: str, dev, now: float, authorized_set: set) -> Dict[str, any]:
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

    return {
        "bssid": bssid,
        "ssid": ssid,
        "vendor": dev.vendor or "",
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
        "age_sec": round(now - dev.last_seen, 1),
    }


def normalize_oui_prefix(mac: str) -> str:
    """Normalize a MAC to its 6-char uppercase OUI prefix (no separators).

    Example: 'aa:bb:cc:dd:ee:ff' → 'AABBCC'
    """
    return mac.upper().replace(':', '').replace('-', '')[:6]


# ── Entropy (still useful for unencrypted traffic) ────────────────

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.zeros(256, dtype=np.int64)
    for b in data:
        counts[b] += 1
    probs = counts[counts > 0] / len(data)
    return float(-np.sum(probs * np.log2(probs)))


# ── WiFi 6 (HE) Parsing ──────────────────────────────────────────

def parse_he_capabilities(pkt) -> bool:
    """Check for HE Capabilities IE (Element ID 255, Extension 35)."""
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 0:
            if elt.info[0] == 35:
                return True
        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return False


def parse_he_operation(pkt) -> Dict[str, any]:
    """Parse HE Operation IE (Extension 36). Returns empty dict if not found."""
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 1:
            if elt.info[0] == 36 and len(elt.info) >= 7:
                params = elt.info[1]
                return {
                    "default_pe_duration": params & 0x07,
                    "twt_required": bool(params & 0x08),
                    "bss_color": (elt.info[4] & 0x3F) if len(elt.info) > 4 else 0,
                }
        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return {}


def parse_twt_info(pkt) -> Optional[dict]:
    """Parse TWT (Target Wake Time) element if present."""
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 0:
            if elt.info[0] == 39 and len(elt.info) >= 3:  # TWT extension
                ctrl = elt.info[1]
                return {
                    "ndp_paging": bool(ctrl & 0x01),
                    "responder_pm": bool(ctrl & 0x02),
                    "negotiation_type": (ctrl >> 2) & 0x03,
                    "info_length": len(elt.info) - 2,
                }
        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return None


# ── 802.11w MFP Detection ────────────────────────────────────────

def parse_mfp(pkt) -> bool:
    """
    Check RSN IE for Management Frame Protection (802.11w).
    RSN IE is Element ID 48. MFP Required is bit 6, MFP Capable is bit 7
    of the RSN Capabilities field.
    """
    elt = pkt.getlayer(Dot11Elt, ID=48)
    if not elt or not hasattr(elt, "info") or len(elt.info) < 12:
        return False
    try:
        # RSN Capabilities is at the end, after version(2), group cipher(4),
        # pairwise count(2), pairwise cipher(4*n), akm count(2), akm suite(4*n)
        info = elt.info
        idx = 2  # skip version
        idx += 4  # skip group cipher
        if idx + 2 > len(info):
            return False
        pw_count = struct.unpack("<H", info[idx:idx+2])[0]
        idx += 2 + pw_count * 4
        if idx + 2 > len(info):
            return False
        akm_count = struct.unpack("<H", info[idx:idx+2])[0]
        idx += 2 + akm_count * 4
        if idx + 2 > len(info):
            return False
        rsn_caps = struct.unpack("<H", info[idx:idx+2])[0]
        mfp_capable = bool(rsn_caps & 0x0080)
        return mfp_capable
    except Exception as e:
        logger.debug(f"MFP parsing failed: {e}")
        return False


# ── Security Parsing ──────────────────────────────────────────────

def parse_security(pkt) -> str:
    """Determine security type from beacon/probe response IEs."""
    rsn = pkt.getlayer(Dot11Elt, ID=48)
    wpa = None
    elt = pkt.getlayer(Dot11Elt, ID=221)
    while elt:
        if hasattr(elt, "info") and elt.info[:4] == b"\x00\x50\xf2\x01":
            wpa = elt
            break
        elt = elt.payload.getlayer(Dot11Elt, ID=221)

    if rsn:
        info = rsn.info if hasattr(rsn, "info") else b""
        # Check for SAE (WPA3)
        if b"\x00\x0f\xac\x08" in info:
            return "WPA3-SAE"
        if b"\x00\x0f\xac\x04" in info:
            return "WPA2"
        return "WPA2"
    if wpa:
        return "WPA"
    # Check for WEP via capability field
    cap = pkt.cap if hasattr(pkt, "cap") else 0
    if isinstance(cap, int) and (cap & 0x0010):
        return "WEP"
    return "OPEN"


def get_ssid(pkt) -> str:
    elt = pkt.getlayer(Dot11Elt, ID=0)
    if elt and hasattr(elt, "info"):
        try:
            ssid = elt.info.decode("utf-8", errors="replace")
            return ssid if ssid else "<HIDDEN>"
        except Exception as e:
            logger.debug(f"SSID decode failed: {e}")
            return "<HIDDEN>"
    return "<HIDDEN>"


# ── MAC Fingerprinting ───────────────────────────────────────────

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


# ── Timing / Anomaly Analysis ────────────────────────────────────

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


# ── Traffic-Pattern Exfil Detection (replaces entropy approach) ───

def check_exfil_pattern(bssid: str, timestamp: float,
                        frame_size: int) -> Optional[str]:
    """
    Detect exfiltration based on traffic patterns, not payload entropy.
    Returns anomaly type string or None.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return None

        dev.data_bytes.append((timestamp, frame_size))
        dev.burst_frames.append(timestamp)

        # 1. Volume spike: too much data in window
        vol_window = CONFIG["exfil_volume_window"]
        vol_thresh = CONFIG["exfil_volume_threshold"]
        total = sum(sz for t, sz in dev.data_bytes if timestamp - t < vol_window)
        if total > vol_thresh:
            return "VOLUME_EXFIL"

        # 2. Burst: many frames in short window
        burst_window = CONFIG["exfil_timing_burst_window"]
        burst_thresh = CONFIG["exfil_timing_burst_count"]
        recent = [t for t in dev.burst_frames if timestamp - t < burst_window]
        if len(recent) >= burst_thresh:
            return "BURST_EXFIL"

        # 3. Unusual timing regularity (machine-generated, not human)
        if len(dev.times) >= 20:
            intervals = np.diff(list(dev.times)[-30:])
            cv = float(np.std(intervals) / max(np.mean(intervals), 0.001))
            if cv < 0.05:  # very regular = automated
                return "REGULAR_TIMING_EXFIL"

    return None


# ── Threat Checks ─────────────────────────────────────────────────

def check_evil_twin(bssid: str, ssid: str, security: str) -> bool:
    if not ssid or ssid == "<HIDDEN>":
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


def check_deauth_flood(bssid: str, timestamp: float) -> bool:
    """Detect deauth frame floods."""
    key = f"deauth_{bssid}"
    with state.lock:
        if key not in state.device_history:
            state.device_history[key] = DeviceState(
                first_seen=timestamp, last_seen=timestamp
            )
        dev = state.device_history[key]
        dev.times.append(timestamp)
        dev.last_seen = timestamp

        window = CONFIG["deauth_window"]
        threshold = CONFIG["deauth_threshold"]
        recent = [t for t in dev.times if timestamp - t < window]
        return len(recent) >= threshold


def get_deauth_statistics(bssid: str) -> Dict[str, any]:
    """
    Enhanced deauth statistics with sliding windows and trend analysis.

    Returns:
        dict with keys: total, rate_1m, rate_5m, rate_15m, targets,
                        unique_targets, is_targeted, is_broadcast
    """
    src_key = bssid.lower()
    now = time.time()
    result = {
        "total": 0, "rate_1m": 0.0, "rate_5m": 0.0, "rate_15m": 0.0,
        "targets": [], "unique_targets": 0,
        "is_targeted": False, "is_broadcast": False,
    }

    with state.lock:
        tracker = state.deauth_source_tracker.get(src_key, None)
        if not tracker or len(tracker) == 0:
            return result

        events = list(tracker)  # list of (timestamp, target_mac)
        result["total"] = len(events)

        # Sliding window rates
        count_1m = sum(1 for ts, _ in events if now - ts < 60)
        count_5m = sum(1 for ts, _ in events if now - ts < 300)
        count_15m = sum(1 for ts, _ in events if now - ts < 900)
        result["rate_1m"] = count_1m / 1.0   # per minute
        result["rate_5m"] = count_5m / 5.0
        result["rate_15m"] = count_15m / 15.0

        # Target analysis
        targets = set()
        broadcast_count = 0
        for _, tgt in events:
            if tgt and tgt.lower() != "ff:ff:ff:ff:ff:ff":
                targets.add(tgt)
            else:
                broadcast_count += 1

        result["unique_targets"] = len(targets)
        result["targets"] = list(targets)[:20]  # cap for API response
        result["is_broadcast"] = broadcast_count > len(events) * 0.5
        result["is_targeted"] = len(targets) == 1 and len(events) > 3

    return result


def check_karma_attack(bssid: str, ssid: str) -> bool:
    """Detect AP responding to many different SSIDs (karma/MANA)."""
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return False
        dev.ssids.add(ssid)
        return len(dev.ssids) > 5


def check_signal_anomaly(bssid: str, signal_dbm: int) -> bool:
    """Detect sudden signal strength changes (device moved or spoofed)."""
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev or len(dev.signals) < 5:
            return False
        avg = np.mean(list(dev.signals)[-20:])
        return abs(signal_dbm - avg) > 20


def check_twt_anomaly(twt_info: Optional[dict]) -> bool:
    """Flag suspicious TWT configurations."""
    if not twt_info:
        return False
    return twt_info.get("negotiation_type", 0) == 3


# ── AirSnitch Attack Detection ────────────────────────────────────

_SEQ_ANOMALY_WINDOW = 120  # seconds — only count anomalies within this window


def update_seq_tracker(src_mac: str, seq: int, rssi: int,
                       timestamp: float) -> Dict[str, any]:
    """
    Centralized SN/RSSI tracker update. Called ONCE per frame before
    any detector that reads the tracker. Returns the tracker dict
    with updated anomaly counts.

    Uses time-windowed deques so anomaly counts naturally decay:
    only events within the last _SEQ_ANOMALY_WINDOW seconds are counted.
    This prevents legitimate roaming events from permanently flagging
    a device.
    """
    with state.lock:
        tracker = state.mac_seq_tracker.get(src_mac)
        if not tracker:
            state.mac_seq_tracker[src_mac] = {
                "last_seq": seq, "last_rssi": rssi,
                "last_time": timestamp,
                "anomalies": 0, "rssi_jumps": 0,
                # Time-windowed event logs for decay
                "sn_anomaly_times": deque(maxlen=200),
                "rssi_jump_times": deque(maxlen=200),
            }
            return state.mac_seq_tracker[src_mac]

        last_seq = tracker["last_seq"]
        last_rssi = tracker["last_rssi"]

        # Ensure deques exist (backward compat with old tracker entries)
        if "sn_anomaly_times" not in tracker:
            tracker["sn_anomaly_times"] = deque(maxlen=200)
        if "rssi_jump_times" not in tracker:
            tracker["rssi_jump_times"] = deque(maxlen=200)

        # Sequence number backward jump detection
        if last_seq >= 0:
            gap = (seq - last_seq) % 4096
            if gap > 2048:  # backward jump (more than half SN space)
                tracker["sn_anomaly_times"].append(timestamp)

        # RSSI jump detection (>15 dBm between consecutive frames)
        if rssi and last_rssi and last_rssi != -100 and rssi != -100:
            rssi_delta = abs(rssi - last_rssi)
            if rssi_delta > 15:
                tracker["rssi_jump_times"].append(timestamp)

        # Recompute windowed counts (only events in last N seconds)
        cutoff = timestamp - _SEQ_ANOMALY_WINDOW
        tracker["anomalies"] = sum(
            1 for t in tracker["sn_anomaly_times"] if t > cutoff
        )
        tracker["rssi_jumps"] = sum(
            1 for t in tracker["rssi_jump_times"] if t > cutoff
        )

        # Update state for next frame
        tracker["last_seq"] = seq
        tracker["last_rssi"] = rssi
        tracker["last_time"] = timestamp

        return tracker


def check_gtk_abuse(bssid: str, addr1: str, addr2: str, addr3: str,
                    key_id: int, seq: int, rssi: int,
                    from_ds: bool, to_ds: bool, is_protected: bool) -> Optional[str]:
    """
    Detect GTK abuse: attacker uses GTK to send broadcast frames that
    mimic AP-originated traffic but come from a different physical location.

    Indicators: FromDS=1, ToDS=0, addr1=broadcast, CCMP key_id=1|2,
    with RSSI mismatch from AP baseline or SN discontinuity.
    """
    if not (from_ds and not to_ds and is_protected):
        return None
    if not addr1 or addr1.lower() != "ff:ff:ff:ff:ff:ff":
        return None
    if key_id not in (1, 2):
        return None

    ap_bssid = addr2  # claimed BSSID
    now = time.time()
    reasons = []

    with state.lock:
        # Track broadcast rate per AP BSSID
        state.ap_broadcast_rate[ap_bssid].append(now)

        # Rate anomaly: check if broadcast rate exceeds 3x rolling average
        rate_history = state.ap_broadcast_rate[ap_bssid]
        recent_count = sum(1 for t in rate_history if now - t < 5)
        older_count = sum(1 for t in rate_history if 5 <= now - t < 30)
        avg_rate_per_5s = older_count / 5.0 if older_count > 0 else 2.0
        if recent_count > max(avg_rate_per_5s * 3, 10):
            reasons.append(f"broadcast burst: {recent_count} frames in 5s (baseline ~{avg_rate_per_5s:.1f}/5s)")

        # RSSI mismatch from AP baseline
        # Only add to baseline if RSSI is within range — prevents attacker poisoning
        rssi_history = list(state.ap_rssi_baseline[ap_bssid])
        if len(rssi_history) >= 10:
            avg_rssi = float(np.mean(rssi_history))
            if abs(rssi - avg_rssi) > 15:
                reasons.append(f"RSSI mismatch: frame={rssi}dBm, AP baseline={avg_rssi:.0f}dBm")
            else:
                state.ap_rssi_baseline[ap_bssid].append(rssi)
        else:
            # Bootstrap phase: accept all values until we have enough samples
            state.ap_rssi_baseline[ap_bssid].append(rssi)

        # Sequence number discontinuity in AP broadcast stream
        sn_history = state.ap_broadcast_baseline[ap_bssid]
        if sn_history:
            last_sn = sn_history[-1][1]
            gap = (seq - last_sn) % 4096
            if gap > 2048:  # backward jump
                reasons.append(f"SN discontinuity: seq={seq}, last={last_sn}, gap={gap}")
        sn_history.append((now, seq))

        # Address 3 anomaly: unfamiliar SA in broadcast frame
        if addr3 and addr3.lower() != ap_bssid.lower():
            dev = state.device_history.get(ap_bssid)
            if dev:
                # addr3 should typically be AP's own MAC or known upstream
                known_sas = {ap_bssid.lower()}
                for gw in state.known_gateways:
                    known_sas.add(gw.lower())
                if addr3.lower() not in known_sas:
                    reasons.append(f"unexpected SA in broadcast: addr3={addr3}")

    if reasons:
        return f"GTK abuse indicators on {ap_bssid}: {'; '.join(reasons)}"
    return None


def check_port_stealing(src_mac: str, bssid: str, dest_mac: str,
                        timestamp: float) -> Optional[str]:
    """
    Detect port stealing: attacker spoofs victim/gateway MAC on a different BSSID.

    Indicators: same MAC on multiple BSSIDs, rapid ToDS bursts,
    sequence number collisions from two physical transmitters.

    NOTE: SN/RSSI tracking is handled by update_seq_tracker() — this
    function only reads the tracker, never writes to it.
    """
    reasons = []

    with state.lock:
        # Track MAC → BSSID associations
        state.mac_bssid_map[src_mac].add(bssid)
        if len(state.mac_bssid_map[src_mac]) > 1:
            bssids = set(state.mac_bssid_map[src_mac])  # snapshot for string formatting
            reasons.append(
                f"MAC {src_mac} on multiple BSSIDs: {bssids}"
            )

        # Rapid ToDS burst detection
        state.tods_burst_tracker[src_mac].append(timestamp)
        burst_window = state.tods_burst_tracker[src_mac]
        recent_frames = sum(1 for t in burst_window if timestamp - t < 2.0)
        if recent_frames > CONFIG.get("port_steal_burst_threshold", 100):
            reasons.append(f"rapid ToDS burst: {recent_frames} frames in 2s")

        # Read-only check on SN tracker (updated by update_seq_tracker)
        tracker = state.mac_seq_tracker.get(src_mac, {})
        anomalies = tracker.get("anomalies", 0)
        if anomalies >= 3:
            reasons.append(f"SN collisions: {anomalies} backward jumps")
        rssi_jumps = tracker.get("rssi_jumps", 0)
        if rssi_jumps >= 3:
            reasons.append(f"RSSI oscillation: {rssi_jumps} jumps >15dBm")

    if reasons:
        return f"Port stealing indicators: {'; '.join(reasons)}"
    return None


def check_gateway_bounce(src_mac: str, dest_mac: str, bssid: str,
                         from_ds: bool, to_ds: bool,
                         timestamp: float, frame_size: int) -> Optional[str]:
    """
    Detect gateway bouncing: attacker sends ToDS frames to gateway MAC,
    gateway routes to victim at L3, producing correlated ToDS↔FromDS pairs.

    Indicators: time-correlated frame pairs through gateway with <5ms RTT.
    """
    with state.lock:
        gateways = state.known_gateways
        if not gateways:
            return None

        # Build lowered gateway set once per call instead of per-branch
        gw_set = {g.lower() for g in gateways}

        if to_ds and not from_ds:
            # Client → AP: check if targeting gateway
            if dest_mac and dest_mac.lower() in gw_set:
                state.gateway_to_ds_events.append({
                    "client": src_mac,
                    "timestamp": timestamp,
                    "frame_size": frame_size,
                    "bssid": bssid,
                })

        elif from_ds and not to_ds:
            # AP → Client: check if sourced from gateway
            if dest_mac and src_mac:
                # In FromDS: addr3=SA, addr1=DA(victim)
                # We need to check if this correlates with a recent ToDS event
                victim_mac = dest_mac  # addr1 in FromDS
                gateway_sa = src_mac   # addr3 in FromDS (reusing param name)

                if gateway_sa.lower() in gw_set:
                    # Look for correlated ToDS events within 5ms
                    # Scan in reverse (newest first) and break early when
                    # events are too old — avoids scanning the full 1000-entry deque.
                    correlations = 0
                    correlation_window = CONFIG.get("gateway_bounce_correlation_window", 0.005)
                    for evt in reversed(state.gateway_to_ds_events):
                        time_delta = timestamp - evt["timestamp"]
                        if time_delta > 1.0:
                            break  # everything older is irrelevant
                        if abs(time_delta) < correlation_window and evt["client"] != victim_mac:
                            size_ratio = min(frame_size, evt["frame_size"]) / max(frame_size, evt["frame_size"], 1)
                            if size_ratio > 0.8:
                                correlations += 1

                    if correlations >= 3:
                        return (
                            f"Gateway bounce pattern: {correlations} correlated "
                            f"ToDS→FromDS pairs through gateway to {victim_mac}"
                        )
    return None


def check_broadcast_reflection(src_mac: str, addr3: str,
                               to_ds: bool, from_ds: bool,
                               timestamp: float) -> Optional[str]:
    """
    Detect broadcast reflection: client sends ToDS=1 frame with
    addr3=FF:FF:FF:FF:FF:FF, AP re-broadcasts to all clients.

    This is the cleanest detection — almost never legitimate at high rates.
    """
    if not (to_ds and not from_ds):
        return None
    if not addr3 or addr3.lower() != "ff:ff:ff:ff:ff:ff":
        return None

    with state.lock:
        state.broadcast_reflection_tracker[src_mac].append(timestamp)
        recent = state.broadcast_reflection_tracker[src_mac]
        # Count broadcasts in last 60 seconds
        count = sum(1 for t in recent if timestamp - t < 60)

    # Threshold: >10 per minute is highly anomalous
    threshold = CONFIG.get("broadcast_reflection_threshold", 10)
    if count > threshold:
        return (
            f"Broadcast reflection attack: {src_mac} sent {count} "
            f"broadcast-dest data frames in 60s (threshold: {threshold})"
        )
    return None


def check_mac_spoofing(src_mac: str) -> Optional[str]:
    """
    Detect MAC spoofing via sequence number analysis and RSSI fingerprinting.
    Two physical devices sharing one MAC produce interleaved SN counters
    with backward jumps and RSSI oscillation.

    NOTE: SN/RSSI tracking is handled by update_seq_tracker() — this
    function only reads the tracker, never writes to it.
    """
    with state.lock:
        tracker = state.mac_seq_tracker.get(src_mac)
        if not tracker:
            return None

        reasons = []

        # Need sustained anomalies to trigger (avoid false positives)
        sn_threshold = CONFIG.get("mac_spoof_sn_threshold", 5)
        rssi_threshold = CONFIG.get("mac_spoof_rssi_threshold", 5)

        sn_anomalies = tracker.get("anomalies", 0)
        rssi_jumps = tracker.get("rssi_jumps", 0)

        if sn_anomalies >= sn_threshold:
            reasons.append(f"SN backward jumps: {sn_anomalies}")
        if rssi_jumps >= rssi_threshold:
            reasons.append(f"RSSI jumps >15dBm: {rssi_jumps}")

        # Check cross-BSSID presence
        bssid_count = len(state.mac_bssid_map.get(src_mac, set()))
        if bssid_count > 1:
            reasons.append(f"present on {bssid_count} BSSIDs simultaneously")

    if len(reasons) >= 2:  # Need at least 2 independent indicators
        return f"MAC spoofing detected ({src_mac}): {'; '.join(reasons)}"
    return None


def check_mesh_beacon(bssid: str, pkt) -> Optional[str]:
    """
    Detect unauthorized mesh networks via beacon IEs:
    - Mesh Configuration (Element ID 113)
    - Mesh ID (Element ID 114)
    """
    elt = pkt.getlayer(Dot11Elt)
    mesh_config = False
    mesh_id = None
    mesh_id_hidden = False

    while elt:
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""

        if eid == 113:  # Mesh Configuration
            mesh_config = True
        elif eid == 114:  # Mesh ID
            if len(info) == 0:
                mesh_id_hidden = True
                mesh_id = "(hidden)"
            else:
                mesh_id = info.decode('utf-8', errors='replace')

        next_elt = elt.payload
        elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None

    if mesh_config:
        with state.lock:
            is_authorized = bssid in state.authorized_devices
            state.mesh_beacons[bssid] = {
                "mesh_config": True,
                "mesh_id": mesh_id or "",
                "hidden": mesh_id_hidden,
            }

        if not is_authorized:
            hidden_str = " (hidden mesh ID)" if mesh_id_hidden else f" mesh_id='{mesh_id}'"
            return f"802.11s mesh beacon from {bssid}{hidden_str}"
    return None


def check_mesh_action_frame(src_mac: str, dst_mac: str,
                            category: int, timestamp: float) -> Optional[str]:
    """
    Detect mesh-specific action frames:
    Category 13 = Mesh path selection (HWMP)
    Category 14 = Multihop
    Category 15 = Self-Protected (mesh peering)
    """
    if category not in (13, 14, 15):
        return None

    cat_names = {13: "Mesh Path Selection", 14: "Multihop", 15: "Self-Protected (Peering)"}

    with state.lock:
        state.mesh_action_sources[src_mac].add(category)
        is_authorized = src_mac in state.authorized_devices

    if not is_authorized:
        return (
            f"Mesh action frame from {src_mac}: "
            f"Category {category} ({cat_names.get(category, 'Unknown')})"
        )
    return None


# ═══════════════════════════════════════════════════════════════════
#  Rogue Mesh / ESP-MESH-LITE Detection
#  Methodology-based: vendor clustering, broadcast relay patterns,
#  Espressif vendor IEs, coordinated periodic heartbeats.
# ═══════════════════════════════════════════════════════════════════

# Known IoT/mesh platform OUI prefixes — used as BONUS signal, not gatekeeper.
# Detection is methodology-based and works without OUI match; known OUIs
# simply increase confidence.  Kept for enrichment / alert detail.
_MESH_PLATFORM_OUIS = {
    "18:FE:34": "Espressif", "24:0A:C4": "Espressif",
    "24:6F:28": "Espressif", "24:B2:DE": "Espressif",
    "30:AE:A4": "Espressif", "3C:61:05": "Espressif",
    "3C:71:BF": "Espressif", "40:22:D8": "Espressif",
    "48:3F:DA": "Espressif", "4C:11:AE": "Espressif",
    "54:32:04": "Espressif", "58:BF:25": "Espressif",
    "68:67:25": "Espressif", "70:04:1D": "Espressif",
    "7C:9E:BD": "Espressif", "7C:DF:A1": "Espressif",
    "84:0D:8E": "Espressif", "84:CC:A8": "Espressif",
    "84:F3:EB": "Espressif", "8C:AA:B5": "Espressif",
    "90:38:0C": "Espressif", "94:B5:55": "Espressif",
    "94:B9:7E": "Espressif", "98:A3:16": "Espressif",
    "98:CD:AC": "Espressif", "A0:20:A6": "Espressif",
    "A4:CF:12": "Espressif", "AC:67:B2": "Espressif",
    "B4:E6:2D": "Espressif", "BC:DD:C2": "Espressif",
    "BC:FF:4D": "Espressif", "C4:4F:33": "Espressif",
    "C4:DD:57": "Espressif", "C8:2B:96": "Espressif",
    "CC:50:E3": "Espressif", "D8:A0:1D": "Espressif",
    "D8:BF:C0": "Espressif", "DC:4F:22": "Espressif",
    "E0:98:06": "Espressif", "E8:68:E7": "Espressif",
    "EC:94:CB": "Espressif", "F0:08:D1": "Espressif",
    "F4:CF:A2": "Espressif", "FC:F5:C4": "Espressif",
    # Nordic Semiconductor (nRF52 mesh kits)
    "E7:B0:1A": "Nordic", "F8:F0:05": "Nordic",
    # Texas Instruments (SimpleLink mesh)
    "04:A3:16": "TI", "98:07:2D": "TI",
    # Silicon Labs (Thread/Zigbee mesh)
    "00:0B:57": "SiLabs", "58:8E:81": "SiLabs",
}

# Known vendor OUI bytes for IE 221 — bonus signal for vendor IE detection.
# Detection also flags ANY repeated unknown vendor IEs across co-located APs.
_KNOWN_MESH_IE_OUIS = {
    b'\x18\xfe\x34',  # Espressif old
    b'\xe0\x98\x06',  # Espressif
    b'\xcc\x50\xe3',  # Espressif
}


def _get_oui_prefix(mac: str) -> str:
    """Extract the OUI prefix (first 3 octets) from a MAC address."""
    return mac.upper().replace("-", ":").rsplit(":", 3)[0] if mac else ""


def is_known_mesh_oui(oui: str) -> bool:
    """Check if an OUI belongs to a known mesh platform vendor."""
    return oui in _MESH_PLATFORM_OUIS


# ── Vendor-agnostic OUI cluster tracking ───────────────────────────

def track_vendor_cluster(mac: str, timestamp: float):
    """
    Track ALL devices by OUI for cluster detection — not just known vendors.
    Any group of 2+ same-OUI unauthorized devices is suspicious.
    Known mesh vendor OUIs get a scoring bonus in the rules engine.
    """
    oui = _get_oui_prefix(mac)
    if not oui:
        return

    with state.lock:
        if oui not in state.vendor_cluster_tracker:
            vendor_name = _MESH_PLATFORM_OUIS.get(oui, None)
            state.vendor_cluster_tracker[oui] = {
                "macs": set(),
                "first_seen": timestamp,
                "last_seen": timestamp,
                "vendor": vendor_name,          # None for unknown vendors
                "known_mesh": vendor_name is not None,
            }
        cluster = state.vendor_cluster_tracker[oui]
        cluster["macs"].add(mac.upper())
        cluster["last_seen"] = timestamp


def check_vendor_cluster(mac: str, timestamp: float) -> Optional[str]:
    """
    Detect multiple devices from the SAME OUI appearing in a short window.
    Works for ANY vendor — the attacker can swap hardware and this still
    catches the methodology (multiple same-manufacturer devices co-located).
    Known mesh platform OUIs are noted in the alert for enrichment.
    """
    oui = _get_oui_prefix(mac)
    if not oui:
        return None

    cluster_window = CONFIG.get("vendor_cluster_window", 300)

    with state.lock:
        cluster = state.vendor_cluster_tracker.get(oui)
        if not cluster:
            return None

        macs = cluster["macs"]
        age = timestamp - cluster["first_seen"]

        if len(macs) < 2 or age > cluster_window:
            return None

        unauthorized = [m for m in macs if m not in state.authorized_devices]
        if not unauthorized:
            return None

    vendor = cluster.get("vendor") or "unknown vendor"
    known_tag = " (known mesh platform)" if cluster.get("known_mesh") else ""
    mac_list = ", ".join(sorted(macs)[:5])
    extra = f" (+{len(macs) - 5} more)" if len(macs) > 5 else ""
    return (
        f"OUI cluster: {len(macs)} same-vendor{known_tag} devices "
        f"({vendor}) within {age:.0f}s. MACs: {mac_list}{extra}"
    )


# ── Broadcast relay detection (pure behavior, no vendor gate) ──────

def track_broadcast_relay(mac: str, timestamp: float,
                          is_broadcast: bool, frame_size: int):
    """
    Track broadcast vs unicast frame patterns per device.
    Mesh relay nodes both receive unicast from peers AND transmit
    broadcast (mesh forwarding). This ratio is distinctive.
    """
    with state.lock:
        state.broadcast_relay_tracker[mac].append(
            (timestamp, is_broadcast, frame_size))


def check_broadcast_relay_pattern(mac: str, timestamp: float) -> Optional[str]:
    """
    Detect mesh relay behavior: devices that both send unicast AND
    broadcast in coordinated patterns. Normal clients rarely send
    broadcast data frames; mesh relay nodes do so regularly.

    Vendor-agnostic — triggers on behavior alone. If the device also
    appears in an OUI cluster, the rules engine gives bonus points.
    """
    relay_window = CONFIG.get("broadcast_relay_window", 60)

    with state.lock:
        frames = state.broadcast_relay_tracker.get(mac)
        if not frames or len(frames) < 10:
            return None

        cutoff = timestamp - relay_window
        recent = [(t, bc, sz) for t, bc, sz in frames if t >= cutoff]

        if len(recent) < 10:
            return None

        bc_count = sum(1 for _, bc, _ in recent if bc)
        uc_count = len(recent) - bc_count
        bc_ratio = bc_count / len(recent) if recent else 0

        is_authorized = mac in state.authorized_devices

    if is_authorized:
        return None

    bc_threshold = CONFIG.get("broadcast_relay_bc_threshold", 5)
    uc_threshold = CONFIG.get("broadcast_relay_uc_threshold", 5)

    # Pure behavior: significant broadcast AND unicast from same device
    if bc_count >= bc_threshold and uc_count >= uc_threshold:
        return (
            f"Broadcast relay pattern: {mac} sent {bc_count} broadcast + "
            f"{uc_count} unicast data frames in {relay_window}s "
            f"(ratio={bc_ratio:.1%}) — mesh forwarding behavior"
        )
    return None


# ── Vendor IE detection (broadened beyond Espressif) ───────────────

def check_mesh_vendor_ie(bssid: str, pkt) -> Optional[str]:
    """
    Detect vendor-specific IEs (Element ID 221) in beacons that indicate
    proprietary mesh coordination. Catches:
    1. Known mesh vendor OUIs (Espressif, etc.) — immediate flag
    2. Unknown vendor IEs that appear on MULTIPLE co-located APs —
       indicates coordinated infrastructure using custom IEs.

    This catches mesh networks that don't use standard 802.11s IEs
    (113/114) but instead use proprietary vendor extensions.
    """
    elt = pkt.getlayer(Dot11Elt)
    vendor_ies_found = []

    while elt:
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""

        if eid == 221 and len(info) >= 4:
            oui = bytes(info[:3])
            subtype = info[3] if len(info) > 3 else 0
            is_known_mesh = oui in _KNOWN_MESH_IE_OUIS
            vendor_ies_found.append((oui.hex(), subtype, is_known_mesh))

        next_elt = elt.payload
        elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None

    if not vendor_ies_found:
        return None

    with state.lock:
        for oui_hex, subtype, _ in vendor_ies_found:
            state.esp_vendor_ies[bssid].add((oui_hex, subtype))
        is_authorized = bssid in state.authorized_devices

    if is_authorized:
        return None

    # Check 1: Known mesh vendor IEs — immediate alert
    known_hits = [(oh, st) for oh, st, km in vendor_ies_found if km]
    if known_hits:
        ie_desc = ", ".join(f"OUI={oh} sub={st}" for oh, st in known_hits)
        return (
            f"Known mesh vendor IE in beacon from {bssid}: {ie_desc} — "
            f"possible proprietary mesh coordination frame"
        )

    # Check 2: Unknown vendor IEs shared across multiple unauthorized APs
    # If the same (OUI, subtype) appears on 2+ different BSSIDs, that's
    # coordinated infrastructure (normal APs don't share custom IEs)
    with state.lock:
        for oui_hex, subtype, _ in vendor_ies_found:
            sig = (oui_hex, subtype)
            sharing_count = sum(
                1 for other_bssid, ie_set in state.esp_vendor_ies.items()
                if other_bssid != bssid and sig in ie_set
                and other_bssid not in state.authorized_devices
            )
            if sharing_count >= 1:  # Same IE on 2+ APs (this + 1 other)
                return (
                    f"Shared vendor IE across {sharing_count + 1} APs "
                    f"(OUI={oui_hex} sub={subtype}) from {bssid} — "
                    f"coordinated mesh infrastructure"
                )

    return None

# Keep old name as alias for backward compat in tests/imports
check_esp_mesh_vendor_ie = check_mesh_vendor_ie


# ── Coordinated heartbeat (vendor-agnostic) ────────────────────────

def check_coordinated_heartbeat(timestamp: float) -> List[str]:
    """
    Detect synchronized periodic frames from multiple co-located devices
    sharing the same OUI. Works for ANY vendor — not just known mesh
    platforms. Mesh nodes send health/keepalive messages at regular
    intervals (typically 5-10s). When multiple same-OUI devices all
    exhibit periodic traffic with similar intervals, it indicates
    coordinated infrastructure.
    """
    heartbeat_min_devices = CONFIG.get("heartbeat_min_devices", 2)
    heartbeat_window = CONFIG.get("heartbeat_window", 120)
    heartbeat_tolerance = CONFIG.get("heartbeat_tolerance", 0.3)

    alerts = []
    cutoff = timestamp - heartbeat_window

    with state.lock:
        # Group ALL tracked devices by OUI — not just known mesh vendors
        oui_groups: Dict[str, List[str]] = defaultdict(list)
        for mac, frames in state.periodic_frame_tracker.items():
            if len(frames) < 5:
                continue
            oui = _get_oui_prefix(mac)
            if oui:
                oui_groups[oui].append(mac)

        for oui, macs in oui_groups.items():
            if len(macs) < heartbeat_min_devices:
                continue

            periodic_macs = []
            intervals_by_mac = {}

            for mac in macs:
                frames = state.periodic_frame_tracker[mac]
                recent = [t for t, _ in frames if t >= cutoff]
                if len(recent) < 4:
                    continue

                deltas = [recent[i+1] - recent[i] for i in range(len(recent)-1)]
                if not deltas:
                    continue

                mean_interval = sum(deltas) / len(deltas)
                if mean_interval < 1.0 or mean_interval > 30.0:
                    continue

                variance = sum((d - mean_interval)**2 for d in deltas) / len(deltas)
                cv = (variance ** 0.5) / mean_interval if mean_interval > 0 else 999

                if cv < heartbeat_tolerance:
                    periodic_macs.append(mac)
                    intervals_by_mac[mac] = mean_interval

            if len(periodic_macs) >= heartbeat_min_devices:
                intervals = list(intervals_by_mac.values())
                mean_all = sum(intervals) / len(intervals)
                spread = max(intervals) - min(intervals)

                if spread < max(2.0, mean_all * 0.5):
                    vendor = _MESH_PLATFORM_OUIS.get(oui, "unknown")
                    known_tag = " (known mesh)" if oui in _MESH_PLATFORM_OUIS else ""
                    mac_list = ", ".join(sorted(periodic_macs)[:4])
                    unauthorized = [m for m in periodic_macs
                                    if m not in state.authorized_devices]
                    if unauthorized:
                        alerts.append(
                            f"Coordinated heartbeat: {len(periodic_macs)} "
                            f"{vendor}{known_tag} devices with "
                            f"~{mean_all:.1f}s interval (spread={spread:.1f}s). "
                            f"MACs: {mac_list}"
                        )

    return alerts


def track_periodic_frame(mac: str, timestamp: float, frame_size: int):
    """Record a frame for periodic heartbeat analysis."""
    with state.lock:
        state.periodic_frame_tracker[mac].append((timestamp, frame_size))


# ── Dual-role detection (SoftAP + STA combo) ──────────────────────

def track_dual_role(mac: str, timestamp: float, role: str):
    """
    Track whether a MAC appears in both AP role (sends beacons) AND
    client role (sends data as addr2 to a different BSSID).
    This is the core ESP-MESH-LITE methodology: each node runs as
    SoftAP + STA simultaneously. Normal devices are one or the other.

    role: "ap" (beacon sender) or "client" (data frame src to foreign BSSID)
    """
    mac_upper = mac.upper()
    with state.lock:
        if mac_upper not in state.dual_role_tracker:
            state.dual_role_tracker[mac_upper] = {
                "ap_seen": False, "client_seen": False,
                "ap_first": 0.0, "client_first": 0.0,
                "ap_count": 0, "client_count": 0,
                "last_seen": timestamp,
            }
        entry = state.dual_role_tracker[mac_upper]
        entry["last_seen"] = timestamp
        if role == "ap":
            if not entry["ap_seen"]:
                entry["ap_first"] = timestamp
            entry["ap_seen"] = True
            entry["ap_count"] += 1
        elif role == "client":
            if not entry["client_seen"]:
                entry["client_first"] = timestamp
            entry["client_seen"] = True
            entry["client_count"] += 1


def check_dual_role_device(mac: str, timestamp: float) -> Optional[str]:
    """
    Detect devices acting as both AP and client simultaneously.
    Normal APs don't also appear as clients; normal clients don't send
    beacons. A device doing both is running SoftAP+STA — the defining
    methodology of ESP-MESH-LITE and similar proprietary mesh systems.
    """
    mac_upper = mac.upper()
    with state.lock:
        entry = state.dual_role_tracker.get(mac_upper)
        if not entry:
            return None
        if not (entry["ap_seen"] and entry["client_seen"]):
            return None
        # Need meaningful activity in both roles (not just 1 stray frame)
        if entry["ap_count"] < 3 or entry["client_count"] < 3:
            return None
        if mac_upper in state.authorized_devices:
            return None

    return (
        f"Dual-role device: {mac} acting as both AP ({entry['ap_count']} beacons) "
        f"and client ({entry['client_count']} data frames) — "
        f"SoftAP+STA combo indicative of proprietary mesh node"
    )


# ── Sustained data flow detection (streaming) ─────────────────────

def track_sustained_flow(src: str, dst: str, timestamp: float,
                         frame_size: int):
    """
    Track sustained data flows between device pairs.
    Streaming over mesh creates persistent high-throughput flows
    with consistent frame sizes — unlike normal bursty web traffic.
    """
    if not src or not dst or dst.lower() == "ff:ff:ff:ff:ff:ff":
        return
    pair = (src.upper(), dst.upper())
    with state.lock:
        state.sustained_flow_tracker[pair].append((timestamp, frame_size))


def check_sustained_flow(src: str, timestamp: float) -> Optional[str]:
    """
    Detect sustained high-throughput data flows characteristic of
    streaming over mesh. Looks for:
    - Persistent flow duration (>30s of continuous traffic)
    - High frame rate (>10 frames/sec sustained)
    - Consistent frame sizes (low variance = CBR streaming)
    """
    flow_window = CONFIG.get("sustained_flow_window", 60)
    flow_min_frames = CONFIG.get("sustained_flow_min_frames", 50)
    flow_min_rate = CONFIG.get("sustained_flow_min_rate", 10)  # frames/sec

    src_upper = src.upper()
    cutoff = timestamp - flow_window
    alerts_for_src = []

    with state.lock:
        if src_upper in state.authorized_devices:
            return None

        for pair, frames in state.sustained_flow_tracker.items():
            if pair[0] != src_upper:
                continue
            recent = [(t, sz) for t, sz in frames if t >= cutoff]
            if len(recent) < flow_min_frames:
                continue

            duration = recent[-1][0] - recent[0][0]
            if duration < 10:
                continue

            rate = len(recent) / duration
            if rate < flow_min_rate:
                continue

            # Check frame size consistency (streaming = CBR = low variance)
            sizes = [sz for _, sz in recent]
            mean_sz = sum(sizes) / len(sizes)
            if mean_sz < 50:
                continue  # Too small to be streaming
            variance = sum((s - mean_sz)**2 for s in sizes) / len(sizes)
            cv = (variance ** 0.5) / mean_sz if mean_sz > 0 else 999

            dst = pair[1]
            return (
                f"Sustained data flow: {src} → {dst}, "
                f"{len(recent)} frames in {duration:.0f}s "
                f"({rate:.1f} fps, avg {mean_sz:.0f}B, cv={cv:.2f}) — "
                f"possible mesh streaming"
            )

    return None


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
#  Feature 1: IE Fingerprint Clustering (MAC Randomization Evasion)
#  Uses existing mac_clusters to detect mesh nodes with random MACs.
# ═══════════════════════════════════════════════════════════════════

def check_ie_fingerprint_mesh(bssid: str, timestamp: float) -> Optional[str]:
    """
    Detect mesh nodes hiding behind MAC randomization by clustering
    identical IE fingerprints. Even with random MACs, mesh nodes
    running the same firmware produce identical beacon IE ordering
    and content. If 2+ randomized MACs share the same fingerprint
    AND show other mesh indicators, flag as coordinated mesh.
    """
    with state.lock:
        # Find cluster containing this BSSID
        for cluster_id, members in state.mac_clusters.items():
            if bssid not in members:
                continue
            if len(members) < 2:
                continue

            # Count unauthorized members with hidden SSIDs or mesh indicators
            suspicious = []
            for m in members:
                if m in state.authorized_devices:
                    continue
                is_hidden = m in state.hidden_ssid_map
                has_relay = m in state.broadcast_relay_tracker
                has_dual = m in state.dual_role_tracker
                if is_hidden or has_relay or has_dual:
                    suspicious.append(m)

            if len(suspicious) >= 2:
                mac_list = ", ".join(sorted(suspicious)[:4])
                return (
                    f"IE fingerprint cluster: {len(suspicious)} devices share "
                    f"identical fingerprint (possible MAC randomization). "
                    f"MACs: {mac_list}"
                )
    return None


# ═══════════════════════════════════════════════════════════════════
#  Feature 2: Multi-Channel Mesh Detection
#  Detects simultaneous new/hidden APs appearing on different channels.
# ═══════════════════════════════════════════════════════════════════

def track_new_ap(bssid: str, channel: int, timestamp: float,
                 is_hidden: bool, he_capable: bool):
    """Track newly appeared APs for multi-channel mesh detection."""
    with state.lock:
        if bssid in state.authorized_devices:
            return
        if bssid not in state.new_ap_tracker:
            state.new_ap_tracker[bssid] = {
                "channel": channel,
                "first_seen": timestamp,
                "is_hidden": is_hidden,
                "he_capable": he_capable,
            }
        else:
            entry = state.new_ap_tracker[bssid]
            entry["channel"] = channel


def check_multi_channel_mesh(bssid: str, timestamp: float) -> Optional[str]:
    """
    Detect mesh deployments that spread nodes across multiple channels.
    If 2+ new hidden/unauthorized APs appear on different channels
    within a short window, it's likely a multi-channel mesh deployment.
    Normal rogue APs typically operate on a single channel.
    """
    mc_window = CONFIG.get("multi_channel_window", 300)
    cutoff = timestamp - mc_window

    with state.lock:
        entry = state.new_ap_tracker.get(bssid)
        if not entry:
            return None

        # Find other new APs that appeared in the same window
        peer_channels = {}  # channel → [bssids]
        for other_bssid, other in state.new_ap_tracker.items():
            if other_bssid == bssid:
                continue
            if other["first_seen"] < cutoff:
                continue
            if other_bssid in state.authorized_devices:
                continue
            ch = other["channel"]
            if ch not in peer_channels:
                peer_channels[ch] = []
            peer_channels[ch].append(other_bssid)

        # Need APs on 2+ DIFFERENT channels (including this one's channel)
        my_channel = entry["channel"]
        other_ch_count = sum(1 for ch in peer_channels if ch != my_channel)
        total_aps = sum(len(v) for v in peer_channels.values()) + 1

        if other_ch_count >= 1 and total_aps >= 3:
            channels = sorted(set([my_channel] + list(peer_channels.keys())))
            return (
                f"Multi-channel deployment: {total_aps} new APs across "
                f"channels {channels} within {mc_window}s — "
                f"possible distributed mesh"
            )
    return None


# ═══════════════════════════════════════════════════════════════════
#  Feature 3: Frame Size Entropy / Bimodal Distribution
#  Mesh forwarding creates bimodal size distribution (control + data).
# ═══════════════════════════════════════════════════════════════════

def track_frame_size(mac: str, frame_size: int):
    """Record frame sizes for distribution analysis."""
    with state.lock:
        state.frame_size_tracker[mac].append(frame_size)


def check_frame_size_bimodal(mac: str) -> Optional[str]:
    """
    Detect bimodal frame size distributions characteristic of mesh
    forwarding. Mesh nodes produce two distinct frame size clusters:
    - Small frames (28-100 bytes): heartbeat/control/keepalive
    - Large frames (500+ bytes): forwarded data payloads
    Normal clients show unimodal or noisy distributions.
    """
    min_frames = CONFIG.get("bimodal_min_frames", 50)

    with state.lock:
        sizes = state.frame_size_tracker.get(mac)
        if not sizes or len(sizes) < min_frames:
            return None
        if mac in state.authorized_devices:
            return None
        size_list = list(sizes)

    # Split into small (<200B) and large (>400B) buckets
    small = [s for s in size_list if s < 200]
    large = [s for s in size_list if s > 400]
    total = len(size_list)

    # Bimodal: meaningful presence in both buckets with a gap in the middle
    small_ratio = len(small) / total
    large_ratio = len(large) / total

    # Need at least 15% in each bucket
    if small_ratio >= 0.15 and large_ratio >= 0.15:
        mid = [s for s in size_list if 200 <= s <= 400]
        mid_ratio = len(mid) / total

        # Gap in the middle: mid bucket should be sparse relative to both ends
        if mid_ratio < 0.20:
            avg_small = sum(small) / len(small) if small else 0
            avg_large = sum(large) / len(large) if large else 0
            return (
                f"Bimodal frame sizes: {mac} has {len(small)} small "
                f"(avg {avg_small:.0f}B) + {len(large)} large "
                f"(avg {avg_large:.0f}B) frames with sparse middle — "
                f"control+data pattern (mesh forwarding)"
            )
    return None


# ═══════════════════════════════════════════════════════════════════
#  Feature 4: Adaptive Thresholds / Slow-Burn Accumulator
#  Tracks near-miss scores to catch attackers staying just under limits.
# ═══════════════════════════════════════════════════════════════════

def record_near_miss(bssid: str, score: int, threshold: int,
                     timestamp: float):
    """
    Record a rogue mesh evaluation that didn't quite trigger.
    Repeated near-misses over time indicate an attacker deliberately
    staying below the detection threshold.
    """
    if score < threshold * 0.4:
        return  # Too low to be interesting
    with state.lock:
        state.near_miss_tracker[bssid].append((timestamp, score))


def check_slow_burn(bssid: str, timestamp: float) -> Optional[str]:
    """
    Detect devices that repeatedly almost-trigger detection.
    If a device scores near the threshold N+ times in a window,
    escalate to an alert even though no single evaluation crossed.
    """
    burn_window = CONFIG.get("slow_burn_window", 600)  # 10 min
    burn_min_hits = CONFIG.get("slow_burn_min_hits", 3)

    with state.lock:
        misses = state.near_miss_tracker.get(bssid)
        if not misses or len(misses) < burn_min_hits:
            return None
        if bssid in state.authorized_devices:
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
                   timestamp: float):
    """
    Mark a device as suspicious. This flag survives state eviction —
    even if the attacker goes quiet, the suspicion persists so future
    activity from this MAC is evaluated more aggressively.
    """
    mac_upper = mac.upper()
    with state.lock:
        if mac_upper in state.authorized_devices:
            return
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
                         timestamp: float):
    """
    Record that a specific detection type fired for this device.
    When multiple independent detectors flag the same MAC in a window,
    the compound evidence is much stronger than any single signal.
    """
    mac_upper = mac.upper()
    with state.lock:
        state.detection_hits[mac_upper][detection_type] = timestamp


def check_cross_detection(mac: str, timestamp: float) -> Optional[str]:
    """
    Check if multiple independent detection types have fired for
    the same device within a correlation window. 3+ independent
    detections = high-confidence compound alert.
    """
    corr_window = CONFIG.get("cross_detection_window", 300)
    corr_min_types = CONFIG.get("cross_detection_min_types", 3)
    cutoff = timestamp - corr_window

    mac_upper = mac.upper()
    with state.lock:
        hits = state.detection_hits.get(mac_upper)
        if not hits:
            return None
        if mac_upper in state.authorized_devices:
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
#  Feature 7: Baseline Learning / Auto-Whitelist
#  Learn normal environment, auto-whitelist stable devices.
# ═══════════════════════════════════════════════════════════════════

def start_learning_mode(duration: float = 300.0):
    """
    Begin learning phase. During this period, all observed devices
    are recorded as 'normal' environment. After the duration,
    devices that remained stable are auto-whitelisted for reduced
    false positives.
    """
    with state.lock:
        state.learning_mode = True
        state.learning_start = time.time()
        state.learned_devices.clear()
    logger.info(f"Learning mode started ({duration}s)")


def learn_device(bssid: str, ssid: str, vendor: str,
                 security: str, he_capable: bool, channel: int,
                 timestamp: float):
    """Record a device observation during learning mode."""
    with state.lock:
        if not state.learning_mode:
            return
        if bssid not in state.learned_devices:
            state.learned_devices[bssid] = {
                "ssid": ssid,
                "vendor": vendor,
                "security": security,
                "he_capable": he_capable,
                "channels": {channel},
                "first_seen": timestamp,
                "last_seen": timestamp,
                "beacon_count": 1,
            }
        else:
            dev = state.learned_devices[bssid]
            dev["last_seen"] = timestamp
            dev["beacon_count"] += 1
            dev["channels"].add(channel)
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
        state.learning_mode = False
        for bssid, profile in state.learned_devices.items():
            if bssid in state.authorized_devices:
                continue
            if profile["beacon_count"] >= stable_threshold:
                recommendations.append(bssid)

    if recommendations:
        logger.info(
            f"Learning complete: {len(recommendations)} stable devices "
            f"recommended for whitelist"
        )
    return recommendations


def is_learned_device(bssid: str) -> bool:
    """Check if a device was seen during learning phase."""
    with state.lock:
        return bssid in state.learned_devices


def track_bss_color(bssid: str, color: int):
    """Track BSS color assignments; collisions may indicate spoofing."""
    if color == 0:
        return
    collision_bssids = None
    with state.lock:
        state.bss_colors[color].add(bssid)
        if len(state.bss_colors[color]) > 1:
            collision_bssids = set(state.bss_colors[color])  # snapshot

    # Emit alerts OUTSIDE the lock to avoid deadlock (emit_alert acquires state.lock)
    if collision_bssids:
        for b in collision_bssids:
            state.emit_alert(
                "BSS_COLOR_COLLISION", b, "MEDIUM",
                f"Color {color} shared by {collision_bssids}",
                cooldown=120.0,
            )

# NOTE: run_discovery_scan() lives in wifi_handler.py (single canonical location)


# ═══════════════════════════════════════════════════════════════════
#  PHASE 1A: Full HE Capability Extraction
# ═══════════════════════════════════════════════════════════════════

def parse_he_capabilities_full(pkt) -> dict:
    """
    Parse HE Capabilities IE (Element ID 255, Extension 35) into full
    MAC capability bits (6 bytes) + PHY capability bits (11 bytes) +
    MCS/NSS set. Returns empty dict if HE IE not found.
    """
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 0 and elt.info[0] == 35:
            info = elt.info[1:]  # skip extension ID byte
            result = {}

            # HE MAC Capabilities (6 bytes = 48 bits)
            if len(info) >= 6:
                mac_bytes = info[:6]
                mac_val = int.from_bytes(mac_bytes, 'little')
                result["mac_cap_raw"] = mac_bytes.hex()
                result["twt_req"] = bool(mac_val & (1 << 1))
                result["twt_resp"] = bool(mac_val & (1 << 2))
                result["fragmentation_level"] = (mac_val >> 3) & 0x03
                result["max_msdu_fragments"] = (mac_val >> 5) & 0x07
                result["trigger_frame_mac_padding"] = (mac_val >> 8) & 0x03
                result["multi_tid_agg_rx"] = (mac_val >> 10) & 0x07
                result["broadcast_twt"] = bool(mac_val & (1 << 16))
                result["ofdma_ra"] = bool(mac_val & (1 << 18))
                result["amsdu_frag"] = bool(mac_val & (1 << 19))
                result["bsr_support"] = bool(mac_val & (1 << 22))
                result["om_control"] = bool(mac_val & (1 << 28))
                result["mac_cap_hash"] = hashlib.sha256(mac_bytes).hexdigest()[:16]

            # HE PHY Capabilities (11 bytes = 88 bits)
            if len(info) >= 17:
                phy_bytes = info[6:17]
                phy_val = int.from_bytes(phy_bytes, 'little')
                result["phy_cap_raw"] = phy_bytes.hex()
                result["chan_width_set"] = phy_val & 0x7F
                result["preamble_puncturing"] = (phy_val >> 7) & 0x0F
                result["device_class"] = (phy_val >> 11) & 0x01
                result["ldpc_coding"] = bool(phy_val & (1 << 12))
                result["stbc_tx_leq_80"] = bool(phy_val & (1 << 14))
                result["stbc_rx_leq_80"] = bool(phy_val & (1 << 15))
                result["doppler_tx"] = bool(phy_val & (1 << 16))
                result["doppler_rx"] = bool(phy_val & (1 << 17))
                result["su_beamformer"] = bool(phy_val & (1 << 22))
                result["su_beamformee"] = bool(phy_val & (1 << 23))
                result["mu_beamformer"] = bool(phy_val & (1 << 24))
                result["max_nsts"] = (phy_val >> 30) & 0x07
                result["phy_cap_hash"] = hashlib.sha256(phy_bytes).hexdigest()[:16]

            # MCS/NSS Set (variable length, after PHY caps)
            if len(info) >= 21:
                mcs_bytes = info[17:]
                result["mcs_nss_raw"] = mcs_bytes[:4].hex()
                # Decode Rx/Tx MCS map for spatial streams
                if len(mcs_bytes) >= 4:
                    rx_mcs = struct.unpack("<H", mcs_bytes[0:2])[0]
                    tx_mcs = struct.unpack("<H", mcs_bytes[2:4])[0]
                    result["rx_mcs_map"] = rx_mcs
                    result["tx_mcs_map"] = tx_mcs

            return result

        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return {}


# ═══════════════════════════════════════════════════════════════════
#  PHASE 1B: Radiotap HE Field Parsing
# ═══════════════════════════════════════════════════════════════════

def parse_radiotap_he(pkt) -> dict:
    """
    Extract per-frame WiFi 6 PHY metadata from radiotap HE headers.
    Works on data frames (not just beacons) for per-frame device profiling.
    """
    result = {}

    # Try scapy's parsed radiotap HE fields
    try:
        if hasattr(pkt, 'RadiotapHE') or pkt.haslayer('RadioTapExtHE'):
            he_layer = pkt['RadioTapExtHE'] if pkt.haslayer('RadioTapExtHE') else None
            if he_layer:
                result["bss_color"] = getattr(he_layer, 'BSS_Color', 0)
                result["mcs_index"] = getattr(he_layer, 'data_MCS', -1)
                result["bandwidth"] = getattr(he_layer, 'data_BW_RU', -1)
                result["gi"] = getattr(he_layer, 'GI', -1)
                result["nsts"] = getattr(he_layer, 'NSTS', 0)
                result["coding"] = getattr(he_layer, 'coding', -1)
                return result
    except Exception as e:
        logger.debug(f"HE layer parsing failed: {e}")

    # Fallback: parse raw radiotap bytes for HE information field
    # Radiotap HE field ID = 23 in the present flags
    try:
        raw = bytes(pkt)
        if len(raw) < 8:
            return result

        # Radiotap header length
        rt_len = struct.unpack("<H", raw[2:4])[0]
        if rt_len < 12 or rt_len > len(raw):
            return result

        # Scan radiotap fields for HE data (field ID 23)
        # Look for data3 which contains BSS color at bits 0-5
        # This is a simplified parser — full radiotap HE parsing is complex
        # We try to find the HE info field by looking for known patterns
        # after the standard radiotap header fields
        present = struct.unpack("<I", raw[4:8])[0]
        he_present = bool(present & (1 << 23))  # bit 23 = HE information

        if he_present and rt_len >= 24:
            # Attempt to extract BSS color from HE data3 field
            # data3 bits 0-5 = BSS color
            # This offset varies based on which fields are present before it
            # so we scan for a reasonable range
            for offset in range(8, min(rt_len - 2, 64), 2):
                potential_color = raw[offset] & 0x3F
                if 1 <= potential_color <= 63:
                    result["bss_color"] = potential_color
                    break
    except Exception as e:
        logger.debug(f"Radiotap HE parsing failed: {e}")

    return result


# ═══════════════════════════════════════════════════════════════════
#  PHASE 1C: Clock Skew Fingerprinting
# ═══════════════════════════════════════════════════════════════════

def record_tsf(bssid: str, recv_time: float, tsf_value: int):
    """Append a TSF measurement for clock skew computation."""
    with state.lock:
        state.tsf_tracker[bssid].append((recv_time, tsf_value))


def compute_clock_skew(bssid: str) -> dict:
    """
    Compute clock drift in PPM via linear regression on TSF timestamps.
    Needs ~50-100 beacons (~10s of observation at 10 beacons/s).
    Returns {skew_ppm, r_squared, sample_count} or empty dict if insufficient data.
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

    coeffs = np.polyfit(dt, dtsf, 1)
    slope = coeffs[0]

    # R² (goodness of fit)
    predicted = np.polyval(coeffs, dt)
    ss_res = np.sum((dtsf - predicted) ** 2)
    ss_tot = np.sum((dtsf - np.mean(dtsf)) ** 2)
    r_squared = 1 - (ss_res / max(ss_tot, 1e-20))

    # Clock skew in PPM: (slope - 1.0) * 1e6
    skew_ppm = (slope - 1.0) * 1e6

    result = {
        "skew_ppm": round(skew_ppm, 3),
        "r_squared": round(r_squared, 6),
        "sample_count": len(recv_times),
        "computed_at": time.time(),
    }

    with state.lock:
        state.clock_skew_cache[bssid] = result

    return result


def compare_clock_skew(bssid_a: str, bssid_b: str) -> float:
    """
    Compare clock skew of two BSSIDs. Returns similarity 0-1.
    Two BSSIDs with same skew_ppm (within threshold) = same physical radio.
    Different skew = different hardware = possible evil twin.
    """
    skew_a = compute_clock_skew(bssid_a)
    skew_b = compute_clock_skew(bssid_b)

    if not skew_a or not skew_b:
        return 0.0

    confidence = CONFIG.get("clock_skew_confidence_threshold", 0.95)
    if skew_a["r_squared"] < confidence or skew_b["r_squared"] < confidence:
        return 0.0  # Not enough confidence

    threshold_ppm = CONFIG.get("clock_skew_similarity_ppm", 0.5)
    delta = abs(skew_a["skew_ppm"] - skew_b["skew_ppm"])

    if delta <= threshold_ppm:
        return 1.0  # Same physical radio
    elif delta <= threshold_ppm * 5:
        return max(0.0, 1.0 - (delta / (threshold_ppm * 5)))
    else:
        return 0.0  # Different hardware


# ═══════════════════════════════════════════════════════════════════
#  PHASE 2A: IE Fingerprint Hash + Sequence Number Continuity
# ═══════════════════════════════════════════════════════════════════

def ie_fingerprint_hash(pkt) -> int:
    """
    Compute a hash of all IEs in a probe request for de-randomization.
    More granular than MACFingerprint.similarity() — exact IE ordering/content.
    """
    ie_tuples = []
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""
        ie_tuples.append((eid, len(info), hashlib.md5(info).digest()[:8]))
        elt = elt.payload.getlayer(Dot11Elt)
    return hash(tuple(ie_tuples))


def check_sn_continuity(mac: str, seq: int, timestamp: float,
                         fp_hash: int) -> Optional[str]:
    """
    Check if a new MAC with a matching IE fingerprint hash shows SN continuity
    with a previously seen MAC — indicating same physical device after MAC rotation.
    Returns the previous MAC if continuity is detected, else None.
    """
    with state.lock:
        state.ie_fingerprint_to_macs[fp_hash].add(mac)

        cand = state.sn_continuity_candidates.get(fp_hash)
        if cand and cand["last_mac"] != mac:
            # Different MAC with same fingerprint — check SN continuity
            # Handle 12-bit SN wraparound (0-4095)
            raw_delta = (seq - cand["last_seq"]) & 0xFFF
            seq_delta = raw_delta if raw_delta <= 2048 else 4096 - raw_delta
            time_delta = timestamp - cand["last_time"]
            # SN within 64 and time within 500s = same physical device
            if seq_delta <= 64 and time_delta <= 500:
                prev_mac = cand["last_mac"]
                # Update candidate to track new MAC going forward
                cand["last_mac"] = mac
                cand["last_seq"] = seq
                cand["last_time"] = timestamp
                return prev_mac

        # Update or create candidate entry
        state.sn_continuity_candidates[fp_hash] = {
            "last_mac": mac,
            "last_seq": seq,
            "last_time": timestamp,
        }
    return None


# ═══════════════════════════════════════════════════════════════════
#  PHASE 2B: Locally-Administered MAC Flagging
# ═══════════════════════════════════════════════════════════════════

def is_mac_randomized(mac: str) -> bool:
    """
    Check if a MAC is locally administered (randomized).
    Bit 1 of first octet = locally administered flag.
    Cross-references OUI database for known vendor prefixes.
    """
    try:
        first_octet = int(mac.split(":")[0], 16)
        if first_octet & 0x02:  # Locally administered bit set
            return True
        # Also check if OUI is unknown (no vendor = likely randomized)
        oui = mac[:8].upper().replace(":", "")
        if oui not in state.oui_db and not (first_octet & 0x01):
            return False  # Unknown unicast OUI is suspicious but not definitive
    except (ValueError, IndexError):
        pass
    return False


# ═══════════════════════════════════════════════════════════════════
#  PHASE 2C: WPS UUID-E Extraction
# ═══════════════════════════════════════════════════════════════════

def extract_wps_uuid(pkt) -> Optional[bytes]:
    """
    Extract WPS UUID-E from Vendor Specific IE (221) with WPS OUI.
    UUID-E persists across MAC changes — strong de-randomization signal.
    """
    elt = pkt.getlayer(Dot11Elt, ID=221)
    while elt:
        info = elt.info if hasattr(elt, "info") else b""
        # WPS OUI = 00:50:F2:04
        if len(info) >= 4 and info[:4] == b"\x00\x50\xf2\x04":
            wps_data = info[4:]
            # Scan TLV attributes for UUID-E (type 0x1047)
            idx = 0
            while idx + 4 <= len(wps_data):
                attr_type = struct.unpack(">H", wps_data[idx:idx+2])[0]
                attr_len = struct.unpack(">H", wps_data[idx+2:idx+4])[0]
                if attr_type == 0x1047 and attr_len == 16 and idx + 4 + 16 <= len(wps_data):
                    return wps_data[idx+4:idx+4+16]
                # Validate attr_len doesn't exceed remaining buffer
                if idx + 4 + attr_len > len(wps_data):
                    break  # Malformed TLV — stop parsing
                idx += 4 + attr_len
        elt = elt.payload.getlayer(Dot11Elt, ID=221)
    return None


# ═══════════════════════════════════════════════════════════════════
#  PHASE 3B: Trigger Frame Analysis
# ═══════════════════════════════════════════════════════════════════

def parse_trigger_frame(pkt) -> dict:
    """
    Parse WiFi 6 Trigger frames (Control frame, subtype 2).
    Extracts trigger type, per-user RU allocations, and client count.
    Trigger frames are broadcast, unencrypted — rich source of AP intel.
    """
    result = {}
    try:
        raw = bytes(pkt)
        # Trigger frame: FC (2) + Duration (2) + RA (6) + TA (6) = 16 byte header
        # Then: Common Info (variable) + User Info List
        if len(raw) < 24:
            return result

        # Common Info field starts at byte 16
        # Trigger Type is bits 0-3 of the first byte of Common Info
        common_start = 16
        if len(raw) > common_start:
            trigger_type = raw[common_start] & 0x0F
            trigger_names = {
                0: "Basic", 1: "BFRP", 2: "MU-BAR",
                3: "MU-RTS", 4: "BSRP", 5: "GCR-MU-BAR",
                6: "BQRP", 7: "NFRP",
            }
            result["trigger_type"] = trigger_type
            result["trigger_name"] = trigger_names.get(trigger_type, f"Unknown({trigger_type})")

            # UL Length (bits 4-15 of common info bytes 0-1)
            if len(raw) > common_start + 1:
                ul_length = ((raw[common_start] >> 4) | (raw[common_start + 1] << 4)) & 0xFFF
                result["ul_length"] = ul_length

        # User Info fields start after Common Info (typically byte 24+)
        # Each User Info field is 5 bytes:
        #   AID12 (bits 0-11), RU Allocation (bits 12-19),
        #   Coding Type (bit 20), MCS (bits 21-24), etc.
        user_info_start = common_start + 8  # Common Info is typically 8 bytes
        users = []
        idx = user_info_start
        while idx + 5 <= len(raw):
            # User Info field is 5 bytes (40 bits). Read all 5 bytes.
            user_bytes = raw[idx:idx+5]
            user_word = int.from_bytes(user_bytes, 'little')
            aid12 = user_word & 0xFFF
            if aid12 == 0xFFF:  # Padding/end marker
                break
            ru_alloc = (user_word >> 12) & 0xFF
            coding = (user_word >> 20) & 0x01
            mcs = (user_word >> 21) & 0x0F
            target_rssi = (user_word >> 25) & 0x7F  # 7-bit target RSSI (byte 5)
            users.append({
                "aid12": aid12,
                "ru_allocation": ru_alloc,
                "coding": "LDPC" if coding else "BCC",
                "mcs": mcs,
                "target_rssi": target_rssi,
            })
            idx += 5
            if len(users) >= 64:  # safety cap
                break

        result["user_count"] = len(users)
        result["users"] = users[:16]  # cap stored detail

    except Exception as e:
        logger.debug(f"Trigger frame parse error: {e}")

    return result


def track_trigger_patterns(bssid: str, trigger_info: dict):
    """Store trigger frame scheduling patterns per AP for vendor fingerprinting."""
    if not trigger_info:
        return
    with state.lock:
        stats = state.trigger_frame_stats[bssid]
        stats.append({
            "timestamp": time.time(),
            "trigger_type": trigger_info.get("trigger_type", -1),
            "user_count": trigger_info.get("user_count", 0),
        })
        # Cap at 200 entries
        if len(stats) > 200:
            state.trigger_frame_stats[bssid] = stats[-200:]


# ═══════════════════════════════════════════════════════════════════
#  PHASE 3C: Covert Channel Indicators
# ═══════════════════════════════════════════════════════════════════

def check_beacon_timing_anomaly(bssid: str) -> Optional[str]:
    """
    Check for covert channels encoded in beacon inter-arrival timing.
    Normal: ~1-2ms jitter. Covert channel: >10ms structured variation.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev or len(dev.times) < 30:
            return None
        timestamps = list(dev.times)[-50:]

    intervals = np.diff(timestamps) * 1000  # convert to ms
    if len(intervals) < 20:
        return None

    std_dev = float(np.std(intervals))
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


def check_duration_nav_anomaly(pkt) -> Optional[str]:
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

    except Exception as e:
        logger.debug(f"Duration/ID anomaly check failed: {e}")
    return None


def check_sn_gap_pattern(bssid: str) -> Optional[str]:
    """
    Check for data encoded in sequence number gaps.
    Normal: sequential SNs with occasional small gaps (retransmits).
    Covert: structured non-random gap patterns.
    """
    with state.lock:
        tracker = state.mac_seq_tracker.get(bssid)
        if not tracker:
            return None
        sn_times = tracker.get("sn_anomaly_times")
        if not sn_times or len(sn_times) < CONFIG.get("covert_sn_gap_min_pattern", 5):
            return None
        times = list(sn_times)

    if len(times) < 5:
        return None

    # Check if gaps are regularly spaced (structured encoding)
    intervals = np.diff(times)
    if len(intervals) < 4:
        return None

    cv = float(np.std(intervals) / max(np.mean(intervals), 0.001))
    # Very regular gap pattern (CV < 0.3) = likely encoded data
    if cv < 0.3 and len(intervals) >= 5:
        return (
            f"Structured SN gap pattern on {bssid}: {len(times)} gaps, "
            f"CV={cv:.2f} (regular interval ~{np.mean(intervals):.2f}s)"
        )
    return None


# ═══════════════════════════════════════════════════════════════════
#  PHASE 4A: Beacon Hash Fingerprinting
# ═══════════════════════════════════════════════════════════════════

def beacon_element_hash(pkt) -> str:
    """
    SHA256 hash of ordered (IE_id, IE_length, IE_content) for all elements.
    Detects beacon content changes (firmware update, AP replacement, evil twin).
    """
    ie_data = []
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""
        ie_data.append(struct.pack("<BH", eid, len(info)) + info)
        elt = elt.payload.getlayer(Dot11Elt)

    if not ie_data:
        return ""
    combined = b"".join(ie_data)
    return hashlib.sha256(combined).hexdigest()


# ═══════════════════════════════════════════════════════════════════
#  PHASE 4B: RSN IE Deep Comparison
# ═══════════════════════════════════════════════════════════════════

def parse_rsn_details(pkt) -> dict:
    """
    Full RSN IE extraction: group cipher, pairwise ciphers, AKM suites,
    RSN capabilities (MFP, pre-auth, replay counters), PMKID count.
    Used for precise rogue AP downgrade detection (SAE→PSK, CCMP→TKIP).
    """
    elt = pkt.getlayer(Dot11Elt, ID=48)
    if not elt or not hasattr(elt, "info"):
        return {}

    info = elt.info
    if len(info) < 8:
        return {}

    result = {}
    cipher_map = {
        b"\x00\x0f\xac\x00": "USE_GROUP",
        b"\x00\x0f\xac\x01": "WEP-40",
        b"\x00\x0f\xac\x02": "TKIP",
        b"\x00\x0f\xac\x04": "CCMP-128",
        b"\x00\x0f\xac\x05": "WEP-104",
        b"\x00\x0f\xac\x06": "BIP-CMAC-128",
        b"\x00\x0f\xac\x08": "GCMP-128",
        b"\x00\x0f\xac\x09": "GCMP-256",
        b"\x00\x0f\xac\x0a": "CCMP-256",
    }
    akm_map = {
        b"\x00\x0f\xac\x01": "802.1X",
        b"\x00\x0f\xac\x02": "PSK",
        b"\x00\x0f\xac\x03": "FT-802.1X",
        b"\x00\x0f\xac\x04": "FT-PSK",
        b"\x00\x0f\xac\x06": "802.1X-SHA256",
        b"\x00\x0f\xac\x08": "SAE",
        b"\x00\x0f\xac\x09": "FT-SAE",
        b"\x00\x0f\xac\x12": "OWE",
    }

    try:
        idx = 0
        # Version (2 bytes)
        result["version"] = struct.unpack("<H", info[idx:idx+2])[0]
        idx += 2

        # Group Cipher Suite (4 bytes)
        if idx + 4 <= len(info):
            gc = info[idx:idx+4]
            result["group_cipher"] = cipher_map.get(bytes(gc), gc.hex())
            idx += 4

        # Pairwise Cipher Suite Count + Suites
        if idx + 2 <= len(info):
            pw_count = struct.unpack("<H", info[idx:idx+2])[0]
            idx += 2
            result["pairwise_ciphers"] = []
            for _ in range(pw_count):
                if idx + 4 <= len(info):
                    pc = info[idx:idx+4]
                    result["pairwise_ciphers"].append(
                        cipher_map.get(bytes(pc), pc.hex()))
                    idx += 4

        # AKM Suite Count + Suites
        if idx + 2 <= len(info):
            akm_count = struct.unpack("<H", info[idx:idx+2])[0]
            idx += 2
            result["akm_suites"] = []
            for _ in range(akm_count):
                if idx + 4 <= len(info):
                    akm = info[idx:idx+4]
                    result["akm_suites"].append(
                        akm_map.get(bytes(akm), akm.hex()))
                    idx += 4

        # RSN Capabilities (2 bytes)
        if idx + 2 <= len(info):
            caps = struct.unpack("<H", info[idx:idx+2])[0]
            result["rsn_capabilities"] = {
                "pre_auth": bool(caps & 0x0001),
                "no_pairwise": bool(caps & 0x0002),
                "ptksa_replay_counters": (caps >> 2) & 0x03,
                "gtksa_replay_counters": (caps >> 4) & 0x03,
                "mfp_required": bool(caps & 0x0040),
                "mfp_capable": bool(caps & 0x0080),
                "joint_multi_band_rsna": bool(caps & 0x0100),
                "peerkey_enabled": bool(caps & 0x0200),
            }
            idx += 2

        # PMKID Count
        if idx + 2 <= len(info):
            result["pmkid_count"] = struct.unpack("<H", info[idx:idx+2])[0]

    except Exception as e:
        logger.debug(f"RSN IE parse error: {e}")

    return result