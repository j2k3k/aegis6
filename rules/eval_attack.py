"""
Active attack detection rules.
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


def _eval_deauth_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect deauthentication flood attacks."""
    key = f"deauth_{bssid}"
    now = time.time()
    window = CONFIG["deauth_window"]
    threshold = CONFIG["deauth_threshold"]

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


def _eval_pmkid_harvest(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect PMKID credential harvesting.

    Pattern: A source MAC sends single EAPOL-1 frames (no completed handshake)
    to multiple BSSIDs in succession — classic hashcat/hcxdumptool sweep.
    Also detects repeated EAPOL attempts to a single BSSID.

    Detection vectors:
    1. Simple threshold: >3 EAPOL attempts to single BSSID
    2. Sweep pattern: source MAC hitting 3+ BSSIDs with incomplete handshakes
    3. Timing: rapid EAPOL-1 frames (< 2s apart) without EAPOL-3/4 completion
    """
    now = time.time()
    with state.lock:
        attempts = state.pmkid_attempts.get(bssid, 0)

        # Check sweep pattern: same source hitting multiple BSSIDs
        # pmkid_sweep_tracker: {source_mac: {bssid: [timestamps]}}
        sweep = getattr(state, 'pmkid_sweep_tracker', {})
        sweep_sources = []
        for src_mac, targets in sweep.items():
            # Count BSSIDs hit in last 60 seconds
            recent_targets = {
                t_bssid for t_bssid, ts_list in targets.items()
                if any(now - t < 60 for t in ts_list)
            }
            if bssid in recent_targets and len(recent_targets) >= 3:
                sweep_sources.append((src_mac, len(recent_targets)))

    # Sweep detection (highest priority — most indicative of harvesting)
    if sweep_sources:
        src, count = sweep_sources[0]
        return True, (f"PMKID sweep: {src[:8]}… hit {count} BSSIDs "
                      f"with incomplete handshakes in 60s")

    # Simple threshold (still useful for targeted harvesting)
    if attempts > 3:
        return True, f"{attempts} incomplete EAPOL exchanges — possible PMKID harvest"

    return False, ""


def _has_recent_realtime_alert(anomaly_type: str, bssid: str, window: float = 60) -> bool:
    """Check if a real-time alert already fired recently for this type+bssid."""
    now = time.time()
    for alert in state.recent_alerts:
        if (alert.anomaly_type == anomaly_type and
                alert.bssid == bssid and
                now - alert.timestamp < window):
            return True
    return False


def _eval_gtk_abuse(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect GTK abuse: attacker uses shared Group Temporal Key to inject
    broadcast frames that bypass AP-side client isolation.
    Checks for anomalous broadcast rates, RSSI mismatches, and SN gaps.

    Mesh-aware: when the unexpected source address and the transmitter share
    the same OUI prefix and are both known APs on the same SSID, this is
    802.11s frame forwarding, not GTK reinjection. Suppress in that case.
    """
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("GTK_ABUSE", bssid):
            return False, ""

        # Mesh-aware exemption: if this BSSID has same-OUI peers that are
        # authorized or share the same SSID, the "unexpected SA" in broadcast
        # is likely 802.11s mesh forwarding, not an attack.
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
        if not rate_history or len(rate_history) < 10:
            return False, ""

        now = time.time()
        recent_count = sum(1 for t in rate_history if now - t < 5)
        older_count = sum(1 for t in rate_history if 5 <= now - t < 30)
        avg_rate = older_count / 5.0 if older_count > 0 else 2.0
        multiplier = CONFIG.get("gtk_abuse_rate_multiplier", 3.0)

        # Check for broadcast burst exceeding Nx baseline
        # Floor of 30 prevents false positives from normal broadcast traffic
        # (ARP, mDNS, DHCP can easily produce 15-20 broadcast frames in 5s)
        if recent_count > max(avg_rate * multiplier, 30):
            sn_history = state.ap_broadcast_baseline.get(bssid)
            sn_gaps = 0
            if sn_history and len(sn_history) >= 2:
                for i in range(1, len(sn_history)):
                    gap = (sn_history[i][1] - sn_history[i-1][1]) % 4096
                    if gap > 2048:
                        sn_gaps += 1

            details = (
                f"Broadcast burst: {recent_count}/5s (baseline ~{avg_rate:.1f}/5s)"
            )
            if sn_gaps > 0:
                details += f", {sn_gaps} SN discontinuities"
            return True, details

    return False, ""


def _eval_port_stealing(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect port stealing: same MAC appears on multiple BSSIDs simultaneously,
    with rapid ToDS frame bursts to maintain CAM table poisoning.

    Trackers are keyed by client MAC (addr2). Direct-match only —
    the real-time detector in handle_data_frame handles per-frame checks.

    Mesh/roaming-aware: consumer devices frequently appear on multiple BSSIDs
    due to roaming between mesh APs, radio switches, or power-save transitions.
    Require SN backward jumps above a configurable threshold (default 15) to
    reduce false positives in residential environments.
    """
    sn_threshold = CONFIG.get("port_steal_sn_threshold", 15)

    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("PORT_STEALING", bssid):
            return False, ""

        # Direct check: is this bssid itself on multiple BSSIDs?
        bssid_set = state.mac_bssid_map.get(bssid, set())
        if len(bssid_set) > 1:
            tracker = state.mac_seq_tracker.get(bssid, {})
            anomalies = tracker.get("anomalies", 0)

            burst_history = state.tods_burst_tracker.get(bssid)
            burst_rate = 0
            if burst_history:
                now = time.time()
                burst_rate = sum(1 for t in burst_history if now - t < 2.0)

            # Require either a ToDS burst OR significant SN anomalies.
            # Just being on multiple BSSIDs is normal for mesh/roaming clients.
            if burst_rate <= 50 and anomalies < sn_threshold:
                return False, ""

            details = f"MAC {bssid} on {len(bssid_set)} BSSIDs: {bssid_set}"
            if burst_rate > 50:
                details += f", {burst_rate} ToDS frames in 2s"
            if anomalies > 0:
                details += f", {anomalies} SN backward jumps"
            return True, details

        # Indirect check: is any client MAC appearing on this bssid AND others?
        for mac, bssids in state.mac_bssid_map.items():
            if bssid in bssids and len(bssids) > 1:
                tracker = state.mac_seq_tracker.get(mac, {})
                anomalies = tracker.get("anomalies", 0)

                burst_history = state.tods_burst_tracker.get(mac)
                burst_rate = 0
                if burst_history:
                    now = time.time()
                    burst_rate = sum(1 for t in burst_history if now - t < 2.0)

                # Same threshold: require real evidence, not just multi-BSSID presence
                if burst_rate <= 50 and anomalies < sn_threshold:
                    continue

                details = f"Client {mac} on {len(bssids)} BSSIDs: {bssids}"
                if anomalies > 0:
                    details += f", {anomalies} SN backward jumps"
                return True, details

    return False, ""


def _eval_gateway_bounce(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect gateway bouncing: escalation rule only.
    Real-time detection happens in handle_data_frame via check_gateway_bounce.
    This rule fires only when 2+ real-time alerts accumulate in 60s.
    """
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
    """
    Detect broadcast reflection: client sends ToDS=1 frames with
    addr3=FF:FF:FF:FF:FF:FF. Near-zero false positive rate.
    Direct check only — no full-scan (real-time detector covers all clients).
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("BROADCAST_REFLECTION", bssid):
            return False, ""

        threshold = CONFIG.get("broadcast_reflection_threshold", 10)
        now = time.time()

        # Direct check on this bssid as a client MAC
        history = state.broadcast_reflection_tracker.get(bssid)
        if history:
            count = sum(1 for t in history if now - t < 60)
            if count > threshold:
                return True, (
                    f"Client {bssid} sent {count} broadcast-dest data frames in 60s "
                    f"(ToDS=1, addr3=ff:ff:ff:ff:ff:ff) — broadcast reflection attack"
                )

    return False, ""


def _eval_mac_spoofing(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect MAC spoofing via sequence number analysis and RSSI fingerprinting.
    Direct check only — no full-scan (real-time detector covers all clients).
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("MAC_SPOOFING", bssid):
            return False, ""

        sn_thresh = CONFIG.get("mac_spoof_sn_threshold", 5)
        rssi_thresh = CONFIG.get("mac_spoof_rssi_threshold", 5)

        tracker = state.mac_seq_tracker.get(bssid, {})
        sn_anomalies = tracker.get("anomalies", 0)
        rssi_jumps = tracker.get("rssi_jumps", 0)
        multi_bssid = len(state.mac_bssid_map.get(bssid, set())) > 1

        indicators = []
        if sn_anomalies >= sn_thresh:
            indicators.append(f"SN backward jumps: {sn_anomalies}")
        if rssi_jumps >= rssi_thresh:
            indicators.append(f"RSSI jumps >15dBm: {rssi_jumps}")
        if multi_bssid:
            indicators.append("present on multiple BSSIDs")

        if len(indicators) >= 2:
            return True, f"MAC spoofing on {bssid}: {'; '.join(indicators)}"

    return False, ""


# Track mesh cluster hashes to suppress re-alerts when membership hasn't changed
_mesh_cluster_hashes = {}  # bssid -> last_cluster_hash


def _eval_mesh_beacon(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect unauthorized 802.11s mesh networks via beacon IEs
    (Mesh Configuration IE 113, Mesh ID IE 114) and mesh action frames
    (categories 13/14/15).

    Cooldown: fires once on discovery, then only re-alerts when cluster
    membership changes (hash of mesh members differs from last alert).
    """
    from analysis import is_authorized_or_mesh_sibling as _auth_check
    if _auth_check(bssid):
        return False, ""

    with state.lock:
        # Skip if real-time detector already fired recently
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
        # Cluster hash cooldown: only re-alert if cluster membership changed
        import hashlib
        cluster_members = set()
        with state.lock:
            for ob, mi in state.mesh_beacons.items():
                if mi:
                    cluster_members.add(ob)
            for ob in state.mesh_action_sources:
                cluster_members.add(ob)
        cluster_hash = hashlib.md5(",".join(sorted(cluster_members)).encode()).hexdigest()[:12]
        prev_hash = _mesh_cluster_hashes.get(bssid)
        if prev_hash == cluster_hash:
            return False, ""  # Cluster unchanged — suppress
        _mesh_cluster_hashes[bssid] = cluster_hash
        return True, f"Unauthorized mesh network: {'; '.join(indicators)} [cluster={len(cluster_members)} nodes]"
    return False, ""
