"""Anomaly and policy detection rules."""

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
    """Detect extreme RSSI variance indicating two transmitters.

    RSSI variance >500 dBm² with 10+ samples strongly indicates two physical
    transmitters sharing one BSSID (evil twin or AP spoofing).
    Normal single-AP variance: 50-200 dBm².
    """
    min_samples = CONFIG.get("signal_anomaly_min_samples", 10)
    if not dev or len(dev.signal_history) < min_samples:
        return False, ""

    window = CONFIG.get("signal_history_window", 30)
    recent = list(dev.signal_history)[-window:]
    if len(recent) < min_samples:
        return False, ""

    variance = float(np.var(recent))
    signal_variance_threshold = CONFIG.get("signal_variance_threshold", 500)
    if variance > signal_variance_threshold:
        std_dev = float(np.std(recent))
        return True, (
            f"Extreme signal variance {variance:.0f} dBm² (σ={std_dev:.1f} dBm) "
            f"over {len(recent)} readings — possible two transmitters on one BSSID"
        )
    return False, ""


def _eval_burst_exfil(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect sustained high-throughput burst from a single device."""
    if not dev or not hasattr(dev, 'burst_log'):
        return False, ""

    now = time.time()
    recent_bytes = sum(b for t, b in getattr(dev, 'burst_log', []) if now - t < 5)
    burst_kb = CONFIG.get("burst_threshold", 50000)
    if burst_kb <= 0:
        return False, ""
    if recent_bytes > burst_kb * 1000:
        mbps = (recent_bytes * 8) / (5 * 1_000_000)
        return True, (
            f"{recent_bytes / 1_000_000:.1f}MB burst in 5s ({mbps:.0f} Mbps) "
            f"from single device (threshold: {burst_kb / 1000:.0f}MB)"
        )
    return False, ""


def _eval_unauthorized_device(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Flag new devices not in the authorized list."""
    if not dev or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    age = time.time() - dev.first_seen
    if age < 60:
        vendor = ctx.get("vendor", "Unknown")
        ssid = ctx.get("ssid", "")
        return True, f"New unauthorized device: {vendor} SSID='{ssid}'"
    return False, ""


def _eval_rapid_channel_hop(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect device rapidly switching channels — potential scanner/attacker.

    Full 2.4GHz band scan covers 11-14 channels in <5s. Rapid hopping across
    10+ channels outside normal scan windows indicates reconnaissance tool.
    """
    if is_authorized_or_mesh_sibling(bssid) or not dev or not hasattr(dev, 'channel_history'):
        return False, ""

    last_scan = getattr(state, 'last_discovery_scan_end', 0)
    if time.time() - last_scan < 30:
        return False, ""

    ch_hist = getattr(dev, 'channel_history', [])
    if len(ch_hist) < 5:
        return False, ""

    min_channels = CONFIG.get("rapid_hop_min_channels", 10)
    min_window = CONFIG.get("rapid_hop_min_window", 5)
    max_window = CONFIG.get("rapid_hop_max_window", 30)

    recent = ch_hist[-20:]
    unique_channels = len(set(ch for _, ch in recent))
    time_span = recent[-1][0] - recent[0][0] if len(recent) > 1 else 999

    if unique_channels >= min_channels and min_window < time_span < max_window:
        return True, f"{unique_channels} channels in {time_span:.1f}s (sustained scanning)"
    return False, ""


def _eval_unexpected_channel(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when a known SSID appears on unexpected channel."""
    analyzer = getattr(state, 'channel_analyzer', None)
    if not analyzer:
        return False, ""
    ssid = getattr(dev, 'last_ssid', '') or ''
    if not ssid:
        return False, ""

    ch_hist = getattr(dev, 'channel_history', [])
    current_ch = ch_hist[-1][1] if ch_hist else (list(dev.channels_seen)[-1] if dev.channels_seen else None)
    if not current_ch:
        return False, ""

    anomaly = analyzer.check_unexpected_channel(ssid, current_ch)
    if anomaly:
        expected = anomaly["expected_channels"]
        return True, (
            f"SSID '{ssid}' seen on channel {current_ch}, expected on {expected}"
        )
    return False, ""


def _eval_multi_signal_track(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect multiple distinct signal sources for a single BSSID."""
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
    """Policy: flag open (unencrypted) networks."""
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    security = ctx.get("security", "OPEN")
    if security == "OPEN":
        ssid = ctx.get("ssid", "")
        if ssid and ssid not in ("", "<hidden>", "<HIDDEN>"):
            with state.lock:
                known = state.ssid_bssid_map.get(ssid, set())
                has_secured = any(sec != "OPEN" for _, sec in known)
            if has_secured:
                return False, ""

            if dev:
                age = time.time() - dev.first_seen
                if age > 1800:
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
    """Flag devices that send data frames but never associate to any known AP."""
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

    frame_count = getattr(dev, 'frame_count', 0)
    if frame_count < 50:
        return False, ""

    vendor = ctx.get("vendor", "Unknown")
    he = ctx.get("he_capable", False)
    extra = " (WiFi 6)" if he else ""
    return True, f"Data-only device{extra}: {vendor}, no AP association after {age:.0f}s ({frame_count} frames)"


def _eval_distributed_burst(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check if device is part of a distributed burst pattern."""
    if not state.burst_detector or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    result = state.burst_detector.check_device(bssid)
    if result and result.get('triggered'):
        total = result.get('total_bytes', 0)
        devices = result.get('device_count', 0)
        min_devices = CONFIG.get("distributed_burst_min_devices", 4)
        if devices < min_devices:
            return False, ""

        burst_bssids = result.get('bssids', [])
        if burst_bssids and len(burst_bssids) >= 2:
            ouis = set(b[:8].upper() for b in burst_bssids if len(b) >= 8)
            if len(ouis) == 1:
                from analysis import is_known_mesh_oui
                single_oui = next(iter(ouis))
                if is_known_mesh_oui(single_oui):
                    return False, ""

        return True, f"Distributed burst: {total / 1000:.0f}KB across {devices} devices"
    return False, ""


def _eval_covert_channel(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect covert channels via beacon timing, SN gaps, or Duration/NAV.

    Three known 802.11 covert channel techniques:
    (1) Beacon timing modulation — jitter encodes data
    (2) SN gap encoding — deliberate gaps carry bits
    (3) Duration/NAV abuse — invalid values carry data
    Requiring 3+ indicators minimizes false positives.
    """
    from analysis import check_beacon_timing_anomaly, check_sn_gap_pattern

    indicators = []

    timing_result = check_beacon_timing_anomaly(bssid)
    if timing_result:
        indicators.append(timing_result)

    sn_result = check_sn_gap_pattern(bssid)
    if sn_result:
        indicators.append(sn_result)

    with state.lock:
        nav_hits = state.nav_anomaly_hits.get(bssid)
        if nav_hits:
            now = time.time()
            recent = sum(1 for t in nav_hits if now - t < 60)
            if recent >= 10:
                indicators.append(f"Duration/NAV anomalies: {recent} in last 60s")

    min_indicators = CONFIG.get("covert_channel_min_indicators", 3)
    if len(indicators) >= min_indicators:
        return True, f"Covert channel indicators ({len(indicators)}): {'; '.join(indicators)}"
    return False, ""


def _eval_trigger_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect anomalous trigger frame patterns.

    802.11ax trigger frame types:
    0=Basic, 1=BFRP (Beamforming Report Poll), 2=MU-RTS, 3=BSRP,
    4=MU-BAR, 5=GCR MU-BAR, 6=BQRP, 7=NFRP.
    Types 0,1,2,3,4 are common; others may indicate fuzzing or injection.
    """
    with state.lock:
        stats: list = list(state.trigger_frame_stats.get(bssid) or [])
        if len(stats) < 10:
            return False, ""
        recent = [s for s in stats if time.time() - s["timestamp"] < 60]

    if len(recent) < 5:
        return False, ""

    types_seen = set(s["trigger_type"] for s in recent)
    unusual = types_seen - {0, 1, 2, 3, 4}
    if unusual:
        return True, (
            f"Unusual trigger frame types from {bssid}: {unusual} "
            f"({len(recent)} triggers in 60s)"
        )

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
    """Alert when multiple randomized MACs are clustered to same physical device.

    iOS 14+ and Android 10+ use per-network MAC randomization. A cluster of 4+
    MACs with identical IE fingerprints but different addresses likely indicates
    the same physical device across network changes.
    """
    with state.lock:
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members and len(members) >= 4:
                linked_fps = 0
                for _fp_hash, macs in state.ie_fingerprint_to_macs.items():
                    if bssid in macs and len(macs) >= 2:
                        linked_fps += 1
                return True, (
                    f"MAC de-randomization: {len(members)} MACs clustered "
                    f"to same physical device (cluster={cluster_id[:8]}…, "
                    f"IE fingerprint links={linked_fps})"
                )
    return False, ""


def _eval_probe_burst(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect probe request burst — rapid-fire probing across many SSIDs.

    Reconnaissance tools (airodump-ng, WiFi Pineapple, wifite, kismet active scan)
    send bursts of 15-50+ probe requests in a few seconds, targeting many different
    SSIDs to discover networks. Normal devices probe 1-3 known SSIDs infrequently.

    This complements _eval_rapid_channel_hop: channel hopping detects scanning
    at the receiver side, while probe bursts detect it at the transmitter side.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not state.probe_intel_engine:
        return False, ""

    result = state.probe_intel_engine.check_probe_burst(bssid)
    if result:
        return True, (
            f"Probe burst: {bssid} sent {result['probe_count']} probes "
            f"for {result['unique_ssids']} SSIDs in {result['window_sec']}s "
            f"(avg interval {result['avg_interval_ms']}ms, "
            f"rate {result['burst_rate']}/s)"
        )
    return False, ""
