"""Active attack detection rules."""

import time
import logging
from typing import Tuple, Any

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


def _eval_deauth_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect deauthentication flood attacks.

    Real attack tools (mdk3/mdk4, aireplay-ng) generate 100-400+ deauths/sec.
    Threshold of 20/60s balances detection of low-and-slow attacks with
    false positive reduction. A threshold of 10 is too sensitive and triggers
    on normal roaming and AP-initiated disconnects.
    """
    key = f"deauth_{bssid}"
    now = time.time()
    window = CONFIG.get("deauth_window", 60)
    threshold = CONFIG.get("deauth_threshold", 20)

    with state.lock:
        deauth_dev = state.device_history.get(key)
        if not deauth_dev:
            return False, ""
        recent = [t for t in deauth_dev.times if now - t < window]

    count = len(recent)
    if count >= threshold:
        elapsed = now - min(recent) if recent else window
        rate = count / max(elapsed, 0.1)
        return True, f"{count} deauths in {elapsed:.1f}s ({rate:.0f}/s)"
    return False, ""


def _eval_deauth_slow(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect persistent low-rate deauth attacks using EWMA.

    Catches "low-and-slow" DoS attacks that stay below the burst threshold
    but maintain steady deauth rate over extended period (hours). This rule
    fires when EWMA-tracked deauth rate exceeds baseline by configured multiplier
    after learning period.

    The EWMA detector runs in check_deauth_flood() and emits real-time
    DEAUTH_SLOW alerts. This rule serves as a periodic confirmation check.
    """
    from detection.deauth import get_deauth_ewma_stats

    stats = get_deauth_ewma_stats(bssid)
    if not stats:
        return False, ""

    # Skip during learning phase
    if stats.get("learning_phase", False):
        return False, ""

    # Only fire if EWMA exceeds threshold
    if stats.get("ewma_rate", 0) > stats.get("threshold", 0):
        rate = stats.get("deauths_per_min", 0)
        baseline = stats.get("baseline", 0)
        return True, f"Sustained deauth rate {rate:.1f}/min (baseline {baseline:.4f}/s)"

    return False, ""


def _eval_pmkid_harvest(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect PMKID credential harvesting.

    Tools like hcxdumptool rotate source MACs during PMKID harvesting to avoid
    detection. PMKID harvesting only needs ONE successful capture for offline
    cracking, making it a low-signal attack. Detection is stronger when
    3+ unique source MACs hit the same target BSSID within the sweep window.
    """
    now = time.time()
    with state.lock:
        attempts = state.pmkid_attempts.get(bssid, 0)
        sweep = getattr(state, 'pmkid_sweep_tracker', {}).copy()
        sweep_sources = []

        # Track unique source MACs hitting this BSSID within 60s window
        unique_sources_this_bssid = set()
        for src_mac, targets in sweep.items():
            recent_targets = {
                t_bssid for t_bssid, ts_list in targets.items()
                if any(now - t < 60 for t in ts_list)
            }
            if bssid in recent_targets:
                unique_sources_this_bssid.add(src_mac)
            if len(recent_targets) >= 3:
                sweep_sources.append((src_mac, len(recent_targets)))

    # Strong indicator: 3+ unique MACs targeting the same BSSID
    if len(unique_sources_this_bssid) >= 3:
        return True, (f"PMKID harvest: {len(unique_sources_this_bssid)} unique source MACs "
                      f"targeting {bssid} in 60s")

    if sweep_sources:
        src, count = sweep_sources[0]
        return True, (f"PMKID sweep: {src[:8]}… hit {count} BSSIDs "
                      f"with incomplete handshakes in 60s")

    pmkid_threshold = CONFIG.get("pmkid_attempt_threshold", 5)
    if attempts > pmkid_threshold:
        return True, f"{attempts} incomplete EAPOL exchanges — possible PMKID harvest"

    return False, ""


def _has_recent_realtime_alert(anomaly_type: str, bssid: str, window: float = 60) -> bool:
    """Check if a real-time alert already fired recently for this type+bssid."""
    now = time.time()
    with state.alert_lock:
        alerts_snapshot = list(state.recent_alerts)
    for alert in alerts_snapshot:
        if (alert.anomaly_type == anomaly_type and
                alert.bssid == bssid and
                now - alert.timestamp < window):
            return True
    return False


def _eval_gtk_abuse(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect GTK abuse via anomalous broadcast rates and RSSI mismatches."""
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    with state.lock:
        if _has_recent_realtime_alert("GTK_ABUSE", bssid):
            return False, ""

        bssid_oui = bssid[:8].upper()
        ssid = ctx.get("ssid", "")
        if ssid and ssid != "<hidden>":
            same_oui_peers = set(state.ssid_bssid_map.get(ssid, set()))
            has_authorized_peer = any(
                peer_bssid[:8].upper() == bssid_oui and peer_bssid in state.authorized_devices
                for peer_bssid, _ in same_oui_peers
                if peer_bssid != bssid
            )
            if has_authorized_peer:
                return False, ""

        rate_history = state.ap_broadcast_rate.get(bssid)
        rate_min = CONFIG.get("broadcast_rate_history_min", 10)
        if not rate_history or len(rate_history) < rate_min:
            return False, ""

        now = time.time()
        recent_count = sum(1 for t in rate_history if now - t < 5)
        older_count = sum(1 for t in rate_history if 5 <= now - t < 30)
        avg_rate = older_count / 5.0 if older_count > 0 else 2.0
        multiplier = CONFIG.get("gtk_abuse_rate_multiplier", 3.0)
        gtk_abuse_floor = CONFIG.get("gtk_abuse_floor", 100)

        if recent_count > max(avg_rate * multiplier, gtk_abuse_floor):
            sn_history = state.ap_broadcast_baseline.get(bssid)
            sn_gaps = 0
            if sn_history and len(sn_history) >= 2:
                sn_mod = CONFIG.get("sn_gap_modulo", 4096)
                sn_back = CONFIG.get("sn_gap_backward_threshold", 2048)
                for i in range(1, len(sn_history)):
                    gap = (sn_history[i][1] - sn_history[i-1][1]) % sn_mod
                    if gap > sn_back:
                        sn_gaps += 1

            details = f"Broadcast burst: {recent_count}/5s (baseline ~{avg_rate:.1f}/5s)"
            if sn_gaps > 0:
                details += f", {sn_gaps} SN discontinuities"
            return True, details

    return False, ""


def _eval_port_stealing(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect MAC address conflict / multi-BSSID spoofing."""
    sn_threshold = CONFIG.get("port_steal_sn_threshold", 15)
    min_bssids = 3

    with state.lock:
        if _has_recent_realtime_alert("PORT_STEALING", bssid):
            return False, ""

        bssid_set = state.mac_bssid_map.get(bssid, set())
        if len(bssid_set) >= min_bssids:
            tracker = state.mac_seq_tracker.get(bssid, {})
            anomalies = tracker.get("anomalies", 0)

            if anomalies < sn_threshold:
                return False, ""

            details = f"MAC {bssid} on {len(bssid_set)} BSSIDs simultaneously, {anomalies} SN backward jumps"
            return True, details

        for mac, bssids in state.mac_bssid_map.items():
            if bssid in bssids and len(bssids) >= min_bssids:
                tracker = state.mac_seq_tracker.get(mac, {})
                anomalies = tracker.get("anomalies", 0)

                if anomalies < sn_threshold:
                    continue

                details = f"Client {mac} on {len(bssids)} BSSIDs simultaneously, {anomalies} SN backward jumps"
                return True, details

    return False, ""


def _eval_gateway_bounce(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect gateway bouncing via accumulated real-time alerts."""
    with state.lock:
        if not state.known_gateways:
            return False, ""

        recent_bounces = 0
        now = time.time()
        for alert in state.recent_alerts:
            if (alert.anomaly_type == "GATEWAY_BOUNCE" and
                    alert.bssid == bssid and
                    now - alert.timestamp < 60):
                recent_bounces += 1

    if recent_bounces >= 2:
        return True, f"{recent_bounces} gateway bounce patterns detected in 60s"
    return False, ""


def _eval_broadcast_reflection(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect broadcast reflection and GTK abuse via suspicious broadcast frames.

    Research shows no standard "broadcast reflection" attack in 802.11 literature.
    This detection identifies suspicious broadcast frames from client MACs directed
    at AP infrastructure (ToDS=1, addr3=FF:FF:FF:FF:FF:FF), which may indicate
    GTK (Group Temporal Key) abuse, injection attempts, or other malicious
    broadcast frame forgery.
    """
    with state.lock:
        if _has_recent_realtime_alert("BROADCAST_REFLECTION", bssid):
            return False, ""

        threshold = CONFIG.get("broadcast_reflection_threshold", 10)
        now = time.time()

        history = state.broadcast_reflection_tracker.get(bssid)
        if history:
            count = sum(1 for t in history if now - t < 60)
            if count > threshold:
                return True, (
                    f"Client {bssid} sent {count} broadcast-dest data frames in 60s "
                    f"(ToDS=1, addr3=ff:ff:ff:ff:ff:ff) — possible GTK abuse or broadcast injection"
                )

    return False, ""


def _eval_mac_spoofing(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect MAC spoofing via sequence number analysis and RSSI fingerprinting.

    The 802.11 frame header contains a 12-bit sequence number field (0-4095).
    Legitimate wrap-around occurs when the counter rolls from 4095 to 0, which
    must be excluded from spoofing detection. Backward jumps are detected when
    the previous sequence number is > 4000 and current < 100, indicating a
    legitimate wrap-around rather than spoofing activity.
    """
    with state.lock:
        if _has_recent_realtime_alert("MAC_SPOOFING", bssid):
            return False, ""

        sn_thresh = CONFIG.get("mac_spoof_sn_threshold", 10)
        rssi_thresh = CONFIG.get("mac_spoof_rssi_threshold", 8)

        tracker = state.mac_seq_tracker.get(bssid, {})
        sn_anomalies = tracker.get("anomalies", 0)
        rssi_jumps = tracker.get("rssi_jumps", 0)
        multi_bssid = len(state.mac_bssid_map.get(bssid, set())) > 1

        # Note: sn_anomalies counter should exclude wrap-around cases where prev_sn > 4000
        # and curr_sn < 100, as these are legitimate 12-bit sequence number rollovers,
        # not evidence of spoofing. Only count true backward jumps (prev < 4000 and
        # curr < prev, or prev > 4000 and curr > 4000 and curr < prev).

        indicators = []
        if sn_anomalies >= sn_thresh:
            indicators.append(f"SN backward jumps: {sn_anomalies}")
        if rssi_jumps >= rssi_thresh:
            rssi_jump_dbm = CONFIG.get("mac_spoof_rssi_jump_dbm", 20)
            indicators.append(f"RSSI jumps >{rssi_jump_dbm}dBm: {rssi_jumps}")
        if multi_bssid:
            indicators.append("present on multiple BSSIDs")

        if len(indicators) >= 2:
            return True, f"MAC spoofing on {bssid}: {'; '.join(indicators)}"

    return False, ""


import threading as _threading
_mesh_cluster_hashes: dict[str, Any] = {}
_mesh_cluster_lock = _threading.Lock()


def _eval_mesh_beacon(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect unauthorized 802.11s mesh networks via beacon IEs."""
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    with state.lock:
        if _has_recent_realtime_alert("MESH_BEACON", bssid):
            return False, ""

        mesh_info = state.mesh_beacons.get(bssid)
        mesh_actions = state.mesh_action_sources.get(bssid, set())

    indicators = []
    if mesh_info:
        if mesh_info.get("hidden"):
            indicators.append("hidden mesh beacon (IE 113/114)")
        else:
            mesh_id = mesh_info.get("mesh_id", "")
            indicators.append(f"mesh beacon (mesh_id='{mesh_id}')")

    if mesh_actions:
        cat_names = {13: "Mesh Path", 14: "Multihop", 15: "Self-Protected"}
        cats = [cat_names.get(c, str(c)) for c in mesh_actions]
        indicators.append(f"mesh action frames: {', '.join(cats)}")

    if indicators:
        import hashlib
        cluster_members = set()
        with state.lock:
            for ob, mi in state.mesh_beacons.items():
                if mi:
                    cluster_members.add(ob)
            for ob in state.mesh_action_sources:
                cluster_members.add(ob)
        cluster_hash = hashlib.md5(",".join(sorted(cluster_members)).encode()).hexdigest()[:12]
        with _mesh_cluster_lock:
            prev_hash = _mesh_cluster_hashes.get(bssid)
            if prev_hash == cluster_hash:
                return False, ""
            _mesh_cluster_hashes[bssid] = cluster_hash
        return True, f"Unauthorized mesh network: {'; '.join(indicators)} [cluster={len(cluster_members)} nodes]"
    return False, ""


def _eval_flood(bssid: str, tracker_attr: str, threshold_key: str,
                 window_key: str, label: str,
                 default_threshold: int = 50, default_window: int = 10) -> Tuple[bool, str]:
    """Shared flood detection logic for assoc/disassoc/deauth floods."""
    now = time.time()
    window = CONFIG.get(window_key, default_window)
    threshold = CONFIG.get(threshold_key, default_threshold)

    with state.lock:
        tracker = getattr(state, tracker_attr, {}).get(bssid)
        if not tracker:
            return False, ""
        recent = [t for t in tracker if now - t < window]

    count = len(recent)
    if count >= threshold:
        elapsed = now - min(recent) if recent else window
        rate = count / max(elapsed, 0.1)
        return True, f"{count} {label} in {elapsed:.1f}s ({rate:.0f}/s)"
    return False, ""


def _eval_assoc_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect association request flood attacks.

    Professional tools like mdk3/mdk4 can generate 100+ association requests per
    second. A threshold of 50 in 10 seconds catches moderate attacks while
    filtering out normal roaming bursts and legitimate client behavior.
    """
    return _eval_flood(bssid, "assoc_flood_tracker",
                       "assoc_flood_threshold", "assoc_flood_window",
                       "association requests")


def _eval_disassoc_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect disassociation flood attacks.

    Professional tools like mdk3/mdk4 can generate 100+ disassociation frames per
    second. A threshold of 50 in 10 seconds catches moderate attacks while
    filtering out roaming bursts and legitimate network transitions.
    """
    return _eval_flood(bssid, "disassoc_flood_tracker",
                       "disassoc_flood_threshold", "disassoc_flood_window",
                       "disassociations")
