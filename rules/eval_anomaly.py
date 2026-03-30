"""
Anomaly and policy detection rules.
"""

import time
import logging
import numpy as np
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


def _eval_signal_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect sudden RSSI variance indicating spoofing or rapid movement."""
    if not dev or len(dev.signal_history) < 5:
        return False, ""

    # FIX #2: numpy imported at top level
    window = CONFIG.get("signal_history_window", 10)
    recent = list(dev.signal_history)[-window:]
    variance = float(np.var(recent))

    # Variance >150 fires on normal multipath fading / body blocking.
    # 250+ dBm² indicates >15dBm swings — consistent with two transmitters
    # (evil twin) or rapid physical relocation, not normal indoor propagation.
    signal_variance_threshold = CONFIG.get("signal_variance_threshold", 250)
    if variance > signal_variance_threshold:
        return True, f"Signal variance {variance:.0f} dBm² (last 10 readings: {recent[-3:]})"
    return False, ""


def _eval_burst_exfil(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect high-entropy burst traffic suggesting encrypted exfiltration."""
    if not dev:
        return False, ""

    now = time.time()
    if not hasattr(dev, 'burst_bytes'):
        return False, ""

    recent_bytes = sum(b for t, b in getattr(dev, 'burst_log', []) if now - t < 5)
    # 55KB (original) = 88Kbps — fires on any normal web browsing.
    # 5000KB (5MB) in 5s = 8Mbps burst — flags genuine high-volume exfil
    # while ignoring normal streaming/downloads.
    burst_kb = CONFIG.get("burst_threshold", 5000)
    if recent_bytes > burst_kb * 1000:
        return True, f"{recent_bytes / 1000:.0f}KB burst in 5s window (threshold: {burst_kb}KB)"
    return False, ""


def _eval_unauthorized_device(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Flag new devices not in the authorized list."""
    if not dev:
        return False, ""

    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    age = time.time() - dev.first_seen
    if age < 60:
        vendor = ctx.get("vendor", "Unknown")
        ssid = ctx.get("ssid", "")
        return True, f"New unauthorized device: {vendor} SSID='{ssid}'"
    return False, ""


def _eval_rapid_channel_hop(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect device rapidly switching channels — potential scanner/attacker.

    Suppress during/after discovery scans — our own channel sweep makes every
    AP appear to hop channels rapidly.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    if not dev or not hasattr(dev, 'channel_history'):
        return False, ""

    # Suppress if a discovery scan ran recently (scan causes apparent channel hops)
    last_scan = getattr(state, 'last_discovery_scan_end', 0)
    if time.time() - last_scan < 30:
        return False, ""

    ch_hist = getattr(dev, 'channel_history', [])
    if len(ch_hist) < 5:
        return False, ""

    # Require sustained hopping: 8+ unique channels over >5s window.
    # Short bursts (5 channels in <3s) can be DFS channel switches or
    # normal AP band steering. Sustained scanning across many channels
    # indicates airodump-ng or similar reconnaissance tool.
    min_channels = CONFIG.get("rapid_hop_min_channels", 8)
    min_window = CONFIG.get("rapid_hop_min_window", 5)
    max_window = CONFIG.get("rapid_hop_max_window", 30)

    recent = ch_hist[-20:]  # look at more history for sustained pattern
    unique_channels = len(set(ch for _, ch in recent))
    time_span = recent[-1][0] - recent[0][0] if len(recent) > 1 else 999

    if unique_channels >= min_channels and min_window < time_span < max_window:
        return True, f"{unique_channels} channels in {time_span:.1f}s (sustained scanning)"
    return False, ""


def _eval_unexpected_channel(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Alert when a known SSID appears on a channel not in its expected set.
    Requires channel_analyzer with learned expected channels (from baseline).
    """
    analyzer = getattr(state, 'channel_analyzer', None)
    if not analyzer:
        return False, ""
    ssid = getattr(dev, 'last_ssid', '') or ''
    if not ssid:
        return False, ""
    # Get current channel
    ch_hist = getattr(dev, 'channel_history', [])
    if ch_hist:
        current_ch = ch_hist[-1][1]
    elif dev.channels_seen:
        current_ch = list(dev.channels_seen)[-1]
    else:
        return False, ""

    anomaly = analyzer.check_unexpected_channel(ssid, current_ch)
    if anomaly:
        expected = anomaly["expected_channels"]
        return True, (
            f"SSID '{ssid}' seen on channel {current_ch}, "
            f"expected on {expected}"
        )
    return False, ""


def _eval_multi_signal_track(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect multiple distinct signal sources for a single BSSID.

    Uses 1D DBSCAN clustering on RSSI history. 2+ clusters with >10dBm
    separation strongly indicates an evil twin or spoofed BSSID —
    two transmitters at different distances produce bimodal RSSI.
    """
    if not dev or len(dev.signal_history) < 15:
        return False, ""

    try:
        from signal_analysis.signal_tracks import analyze_signal_tracks
        result = analyze_signal_tracks(list(dev.signal_history))
        if result["is_multi_track"]:
            clusters = result["clusters"]
            sep = result["max_separation"]
            c_desc = ", ".join(f"{c['center']}dBm ({c['size']} samples)" for c in clusters[:3])
            return True, (
                f"{result['track_count']} signal tracks detected "
                f"({sep:.0f}dBm separation): {c_desc}"
            )
    except (KeyError, IndexError, TypeError) as e:
        logger.debug(f"Multi-track analysis error for {bssid}: {e}")

    return False, ""


def _eval_open_network(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Policy: flag open (unencrypted) networks.

    Only alert for SSIDs that don't also have a secured BSSID — open guest
    networks alongside WPA2/WPA3 are intentional.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    security = ctx.get("security", "OPEN")
    if security == "OPEN":
        ssid = ctx.get("ssid", "")
        if ssid and ssid not in ("", "<hidden>", "<HIDDEN>"):
            # Check if the same SSID exists on a secured BSSID
            with state.lock:
                known = state.ssid_bssid_map.get(ssid, set())
                has_secured = any(sec != "OPEN" for _, sec in known)
            if has_secured:
                # Intentional open+secured dual-BSSID setup (captive portal, etc.)
                return False, ""
            return True, f"Open network '{ssid}' detected"
    return False, ""


def _eval_wep_network(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Policy: flag WEP networks (trivially crackable)."""
    security = ctx.get("security", "OPEN")
    if "WEP" in security:
        ssid = ctx.get("ssid", "")
        return True, f"WEP network '{ssid}' — trivially crackable"
    return False, ""


def _eval_unassociated_data(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Flag devices that send data frames but never associate to any known AP.
    Relay nodes in a rogue mesh may operate this way.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    with state.lock:
        if bssid not in state.unassociated_data_devices:
            return False, ""
        first_data = state.data_only_devices.get(bssid, 0)

    min_age = CONFIG.get("unassociated_data_min_age", 60)
    age = time.time() - first_data
    if age < min_age:
        return False, ""

    # Require substantial frame count — mesh relay nodes legitimately send
    # unassociated data. Low counts are normal for backhaul traffic.
    frame_count = getattr(dev, 'frame_count', 0)
    if frame_count < 50:
        return False, ""

    vendor = ctx.get("vendor", "Unknown")
    he = ctx.get("he_capable", False)
    extra = " (WiFi 6)" if he else ""
    return True, f"Data-only device{extra}: {vendor}, no AP association after {age:.0f}s ({frame_count} frames)"


def _eval_distributed_burst(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check if device is part of a distributed burst pattern.

    Tuned to reduce false positives from Ubiquiti/mesh coordinated transmissions:
    - Requires 4+ devices (up from 2) to trigger
    - Same-vendor clusters with known mesh OUIs are exempted
    - Severity dynamically set based on device count + byte volume
    """
    if not state.burst_detector:
        return False, ""

    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    result = state.burst_detector.check_device(bssid)
    if result and result.get('triggered'):
        total = result.get('total_bytes', 0)
        devices = result.get('device_count', 0)

        # Require 4+ devices for distributed burst (mesh APs often coordinate in 2-3)
        min_devices = CONFIG.get("distributed_burst_min_devices", 4)
        if devices < min_devices:
            return False, ""

        # Exempt same-vendor clusters (legitimate mesh coordinated TX)
        burst_bssids = result.get('bssids', [])
        if burst_bssids and len(burst_bssids) >= 2:
            ouis = set(b[:8].upper() for b in burst_bssids if len(b) >= 8)
            if len(ouis) == 1:
                # All same vendor — check if it's a known mesh/AP vendor
                from analysis import is_known_mesh_oui
                single_oui = next(iter(ouis))
                if is_known_mesh_oui(single_oui):
                    return False, ""  # Exempt known mesh vendor coordinated TX

        return True, f"Distributed burst: {total / 1000:.0f}KB across {devices} devices"
    return False, ""


def _eval_covert_channel(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 3C: Detect covert channels via beacon timing anomalies,
    SN gap patterns, or Duration/NAV encoding.

    NOTE: Each individual indicator has a high false-positive rate (>50%).
    Beacon jitter is normal (power-save, AP load), SN gaps occur with
    retransmissions, and NAV values vary with contention. We require 2+
    independent indicators to fire, significantly reducing FP rate.
    """
    from analysis import check_beacon_timing_anomaly, check_sn_gap_pattern

    indicators = []

    # Beacon timing anomaly
    timing_result = check_beacon_timing_anomaly(bssid)
    if timing_result:
        indicators.append(timing_result)

    # Sequence number gap pattern
    sn_result = check_sn_gap_pattern(bssid)
    if sn_result:
        indicators.append(sn_result)

    # Duration/NAV anomaly hits (accumulated per-frame in data handler)
    with state.lock:
        nav_hits = state.nav_anomaly_hits.get(bssid)
        if nav_hits:
            now = time.time()
            recent = sum(1 for t in nav_hits if now - t < 60)
            if recent >= 5:  # raised from 3 to reduce noise
                indicators.append(f"Duration/NAV anomalies: {recent} in last 60s")

    # Require 2+ independent indicators to reduce false positive rate
    min_indicators = CONFIG.get("covert_channel_min_indicators", 2)
    if len(indicators) >= min_indicators:
        return True, f"Covert channel indicators ({len(indicators)}): {'; '.join(indicators)}"
    return False, ""


def _eval_trigger_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 3B: Detect anomalous trigger frame patterns.
    Unusual trigger types or very high client counts may indicate rogue AP.
    """
    with state.lock:
        stats = state.trigger_frame_stats.get(bssid, [])
        if len(stats) < 10:
            return False, ""
        recent = [s for s in stats if time.time() - s["timestamp"] < 60]

    if len(recent) < 5:
        return False, ""

    # Check for unusual trigger types
    types_seen = set(s["trigger_type"] for s in recent)
    # BFRP (1) and BSRP (4) are normal. Others at high rate are suspicious.
    unusual = types_seen - {0, 1, 4}
    if unusual:
        return True, (
            f"Unusual trigger frame types from {bssid}: {unusual} "
            f"({len(recent)} triggers in 60s)"
        )

    # Check for inconsistent client counts (sudden changes)
    counts = [s["user_count"] for s in recent if s["user_count"] > 0]
    if len(counts) >= 5:
        cv = float(np.std(counts) / max(np.mean(counts), 1))
        if cv > 1.0:
            return True, (
                f"Trigger frame client count variance on {bssid}: "
                f"CV={cv:.2f}, counts={counts[-5:]}"
            )

    return False, ""


def _eval_mac_derand_cluster(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 2: Alert when multiple randomized MACs are clustered to the same
    physical device, especially if combined with SN continuity evidence.
    """
    with state.lock:
        # Check if this MAC is part of a fingerprint cluster
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members and len(members) >= 4:
                # Also check IE fingerprint linkage
                linked_fps = 0
                for fp_hash, macs in state.ie_fingerprint_to_macs.items():
                    if bssid in macs and len(macs) >= 2:
                        linked_fps += 1
                return True, (
                    f"MAC de-randomization: {len(members)} MACs clustered "
                    f"to same physical device (cluster={cluster_id[:8]}…, "
                    f"IE fingerprint links={linked_fps})"
                )
    return False, ""
