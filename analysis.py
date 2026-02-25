"""
Aegis-6 Analysis — anomaly detection, signal analysis, WiFi6 parsing.

Key fix: exfil detection is now traffic-pattern-based (volume spikes,
burst timing, unassociated data frames) rather than payload entropy,
which is useless on encrypted networks.
"""

import math
import time
import struct
import logging
import numpy as np
from collections import defaultdict
from typing import Tuple, Optional, List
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


def get_discovery_channels(band: str = "all") -> list:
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


def calculate_distance(signal_dbm: int, freq_mhz: int, 
                       antenna_gain: float = None) -> float:
    """Free-space path loss → distance in feet, adjusted for antenna gain."""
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


def parse_he_operation(pkt) -> Optional[dict]:
    """Parse HE Operation IE (Extension 36)."""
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
    return None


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
    except Exception:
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
            return elt.info.decode("utf-8", errors="replace")
        except Exception:
            return "<hidden>"
    return "<hidden>"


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
    """
    best_match = None
    best_score = 0.0

    with state.lock:
        state.mac_fingerprints[mac] = fp

        for known_mac, known_fp in state.mac_fingerprints.items():
            if known_mac == mac:
                continue
            score = fp.similarity(known_fp)
            if score > best_score and score >= threshold:
                best_score = score
                best_match = known_mac

        if best_match:
            # Find or create cluster
            existing_cluster = None
            for cid, members in state.mac_clusters.items():
                if best_match in members:
                    existing_cluster = cid
                    break

            if existing_cluster:
                state.mac_clusters[existing_cluster].add(mac)
            else:
                cluster_id = best_match  # use first MAC as cluster ID
                state.mac_clusters[cluster_id].update({best_match, mac})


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


def track_bss_color(bssid: str, color: int):
    """Track BSS color assignments; collisions may indicate spoofing."""
    if color == 0:
        return
    with state.lock:
        state.bss_colors[color].add(bssid)
        if len(state.bss_colors[color]) > 1:
            for b in state.bss_colors[color]:
                state.emit_alert(
                    "BSS_COLOR_COLLISION", b, "MEDIUM",
                    f"Color {color} shared by {state.bss_colors[color]}",
                    cooldown=120.0,
                )

# ── Discovery Scan (#5/#6) ────────────────────────────────────────

def run_discovery_scan(interface: str = None, band: str = "all",
                       dwell_ms: int = 150):
    """
    Full-spectrum discovery sweep across all channels (including 6 GHz).
    Dwells briefly on each channel to catch hidden/quiet devices.
    Called periodically and on-demand via API.
    """
    from analysis import get_discovery_channels

    if not interface:
        interface = CONFIG.get("wifi_interface", "wlan0")

    channels = get_discovery_channels(band)
    logger.info(f"Discovery scan: {len(channels)} channels ({band}), "
                f"dwell={dwell_ms}ms on {interface}")

    state.last_discovery_scan = time.time()
    original_channel = state.current_channel

    for ch in channels:
        if state.shutdown.is_set():
            break

        try:
            # Set channel via iw (Linux)
            import subprocess
            freq = get_frequency_from_channel(ch)
            # Use iw to set frequency directly (works for 6 GHz)
            result = subprocess.run(
                ["iw", "dev", interface, "set", "freq", str(freq)],
                capture_output=True, timeout=2,
            )
            if result.returncode != 0:
                # Fallback to channel number
                subprocess.run(
                    ["iw", "dev", interface, "set", "channel", str(ch)],
                    capture_output=True, timeout=2,
                )
            state.current_channel = ch
            time.sleep(dwell_ms / 1000.0)
        except Exception as e:
            logger.debug(f"Discovery scan: failed to set channel {ch}: {e}")
            continue

    # Restore original channel
    try:
        import subprocess
        subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(original_channel)],
            capture_output=True, timeout=2,
        )
        state.current_channel = original_channel
    except Exception:
        pass

    logger.info(f"Discovery scan complete: swept {len(channels)} channels")
    return {"channels_scanned": len(channels), "band": band}