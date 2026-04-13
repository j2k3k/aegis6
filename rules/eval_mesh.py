"""Mesh detection rules."""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


def _set_rogue_mesh_severity(level: str):
    """Dynamically set ROGUE_MESH severity based on score."""
    try:
        from engines.rules_engine import Severity
        if hasattr(state, 'rules_engine') and state.rules_engine:
            rule = state.rules_engine.rules.get("ROGUE_MESH")
            if rule:
                rule.severity = Severity(level)
    except Exception as e:
        logger.debug(f"Mesh rule evaluation failed: {e}")


def _mesh_standard_indicators(bssid: str, dev: DeviceState,
                               is_hidden: bool, he_capable: bool) -> Tuple[int, list]:
    """Score standard 802.11s mesh indicators."""
    score = 0
    evidence = []

    if is_hidden:
        score += 25
        evidence.append("hidden SSID")

    if he_capable:
        score += 20
        evidence.append("WiFi 6 (HE)")

    with state.lock:
        chains = getattr(state, 'detected_chains', [])
    for chain in chains:
        if bssid in chain.get('devices', []):
            chain_size = len(chain['devices'])
            corr = chain.get('correlation_score', 0)
            score += 30
            evidence.append(f"in {chain_size}-device chain (r={corr:.2f})")
            break

    with state.lock:
        for _cluster_id, members in state.mac_clusters.items():
            if bssid in members:
                hidden_in_cluster = sum(
                    1 for m in members
                    if m in state.hidden_ssid_map or m == bssid)
                if hidden_in_cluster >= 2:
                    score += 25
                    evidence.append(f"fingerprint cluster ({hidden_in_cluster} hidden)")
                break

    from detection.airsnitch import check_sn_monotonicity
    sn_violations, sn_transitions = check_sn_monotonicity(bssid)
    sn_trans_min = CONFIG.get("sn_transition_min", 10)
    if sn_violations > 0 and sn_transitions >= sn_trans_min:
        score += 25
        evidence.append(f"SN non-monotonic ({sn_violations}/{sn_transitions} backward)")

    with state.lock:
        is_data_only = bssid in state.unassociated_data_devices
    if is_data_only:
        score += 20
        evidence.append("unassociated data relay")

    wds_peers: set[str] = getattr(dev, 'wds_peers', set()) if dev else set()
    if wds_peers:
        score += 30
        evidence.append(f"WDS/4-addr frames to {len(wds_peers)} peers")

    hidden_he_nearby = 0
    with state.lock:
        for other_bssid in state.hidden_ssid_map:
            if other_bssid != bssid:
                other_dev = state.device_history.get(other_bssid)
                if other_dev and getattr(other_dev, 'he_capable', False):
                    hidden_he_nearby += 1
    if hidden_he_nearby >= 2:
        score += 15
        evidence.append(f"{hidden_he_nearby} other hidden WiFi 6 APs nearby")

    return score, evidence


def _mesh_proprietary_indicators(bssid: str, oui: str) -> Tuple[int, list]:
    """Score proprietary mesh indicators."""
    from analysis import _get_oui_prefix, _KNOWN_MESH_IE_OUIS
    score = 0
    evidence = []

    with state.lock:
        cluster = state.vendor_cluster_tracker.get(oui)
        if cluster and len(cluster["macs"]) >= 2:
            n = len(cluster["macs"])
            vendor = cluster.get("vendor") or "unknown"
            is_known = cluster.get("known_mesh", False)
            score += 25
            evidence.append(f"OUI cluster: {n} {vendor} devices")
            if is_known:
                score += 10
                evidence.append("known mesh vendor OUI")
            if n >= 3:
                score += 15
                evidence.append(f"{n}-node topology")

    with state.lock:
        vie_set = state.esp_vendor_ies.get(bssid)
        if vie_set:
            known_ie = any(
                bytes.fromhex(oh) in _KNOWN_MESH_IE_OUIS
                for oh, _ in vie_set if len(oh) == 6
            )
            if known_ie:
                score += 25
                evidence.append(f"known mesh vendor IEs ({len(vie_set)} types)")
            else:
                shared = any(
                    not vie_set.isdisjoint(ie_s)
                    for ob, ie_s in state.esp_vendor_ies.items()
                    if ob != bssid and ie_s
                )
                if shared:
                    score += 20
                    evidence.append("shared vendor IEs across APs")

    with state.lock:
        relay_frames = state.broadcast_relay_tracker.get(bssid)
        if relay_frames and len(relay_frames) >= 10:
            now = relay_frames[-1][0]
            recent = [(t, bc, sz) for t, bc, sz in relay_frames if now - t < 60]
            if len(recent) >= 10:
                bc = sum(1 for _, b, _ in recent if b)
                uc = len(recent) - bc
                if bc >= 5 and uc >= 5:
                    score += 25
                    evidence.append(f"broadcast relay ({bc} bc + {uc} uc in 60s)")

    with state.lock:
        dr = state.dual_role_tracker.get(bssid.upper())
        if dr and dr["ap_seen"] and dr["client_seen"]:
            if dr["ap_count"] >= 3 and dr["client_count"] >= 3:
                score += 30
                evidence.append(
                    f"dual-role AP+client ({dr['ap_count']} beacons, "
                    f"{dr['client_count']} data frames)")

    with state.lock:
        for pair, frames in state.sustained_flow_tracker.items():
            if pair[0] == bssid.upper() and len(frames) >= 50:
                dur = frames[-1][0] - frames[0][0]
                if dur >= 10:
                    rate = len(frames) / dur
                    if rate >= 10:
                        score += 20
                        evidence.append(f"sustained flow ({rate:.0f} fps for {dur:.0f}s)")
                        break

    with state.lock:
        periodic_peers = 0
        for mac, frames in state.periodic_frame_tracker.items():
            from analysis import _get_oui_prefix
            if _get_oui_prefix(mac) == oui and len(frames) >= 5:
                recent_ts = [t for t, _ in frames][-10:]
                if len(recent_ts) >= 4:
                    deltas = [recent_ts[i+1] - recent_ts[i] for i in range(len(recent_ts)-1)]
                    mean_d = sum(deltas) / len(deltas) if deltas else 0
                    if 1.0 < mean_d < 30.0:
                        var = sum((d - mean_d)**2 for d in deltas) / len(deltas)
                        cv = (var ** 0.5) / mean_d if mean_d else 999
                        if cv < 0.3:
                            periodic_peers += 1
        if periodic_peers >= 2:
            score += 20
            evidence.append(f"coordinated heartbeat ({periodic_peers} periodic devices)")

    return score, evidence


def _mesh_advanced_indicators(bssid: str) -> Tuple[int, list]:
    """Score advanced detection layers."""
    score = 0
    evidence = []

    with state.lock:
        for _cluster_id, members in state.mac_clusters.items():
            if bssid in members and len(members) >= 2:
                from detection.mesh import _is_authorized_inline
                unauth_members = [m for m in members if not _is_authorized_inline(m)]
                hidden_members = [m for m in unauth_members if m in state.hidden_ssid_map]
                if len(hidden_members) >= 2:
                    score += 20
                    evidence.append(
                        f"IE fingerprint cluster ({len(members)} MACs, "
                        f"{len(hidden_members)} hidden)")
                break

    with state.lock:
        entry = state.new_ap_tracker.get(bssid)
        if entry:
            my_ch = entry["channel"]
            peer_channels = set()
            mc_cutoff = time.time() - 300
            for ob, oe in state.new_ap_tracker.items():
                if ob != bssid and oe["first_seen"] >= mc_cutoff:
                    from detection.mesh import _is_authorized_inline
                    if not _is_authorized_inline(ob):
                        peer_channels.add(oe["channel"])
            if my_ch in peer_channels:
                peer_channels.discard(my_ch)
            if len(peer_channels) >= 1:
                n_ch = len(peer_channels) + 1
                score += 15
                evidence.append(f"multi-channel ({n_ch} channels)")

    with state.lock:
        sizes = state.frame_size_tracker.get(bssid)
        if sizes and len(sizes) >= 50:
            size_list = list(sizes)
            sz_small = CONFIG.get("mesh_frame_size_small", 200)
            sz_large = CONFIG.get("mesh_frame_size_large", 400)
            small = sum(1 for s in size_list if s < sz_small)
            large = sum(1 for s in size_list if s > sz_large)
            mid = sum(1 for s in size_list if sz_small <= s <= sz_large)
            total = len(size_list)
            if (small / total >= 0.15 and large / total >= 0.15 and mid / total < 0.20):
                score += 15
                evidence.append("bimodal frame sizes (control+data)")

    from analysis import get_suspicion_bonus
    suspicion_bonus = get_suspicion_bonus(bssid)
    if suspicion_bonus > 0:
        score += suspicion_bonus
        evidence.append(f"prior suspicion (+{suspicion_bonus})")

    with state.lock:
        hits = state.detection_hits.get(bssid.upper())
        if hits:
            cd_cutoff = time.time() - 300
            recent_types = [dt for dt, ts in hits.items() if ts >= cd_cutoff]
            if len(recent_types) >= 2:
                score += len(recent_types) * 5
                evidence.append(f"cross-detection ({len(recent_types)} types)")

    return score, evidence


def _commercial_mesh_reduction(bssid: str, oui: str, evidence: list) -> Tuple[int, str]:
    """Reduce score for known commercial mesh vendors (eero, Orbi, Deco, etc.)
    that show no exfiltration indicators.

    Returns a negative adjustment (up to -40) and a reason string.
    """
    if not CONFIG.get("commercial_mesh_reduction_enabled", True):
        return 0, ""

    from detection.mesh import _COMMERCIAL_MESH_VENDORS
    vendor = _COMMERCIAL_MESH_VENDORS.get(oui)
    if not vendor:
        return 0, ""

    # Check for exfiltration indicators — if present, don't reduce
    exfil_keywords = ("exfil", "sustained flow", "relay", "unassociated data")
    has_exfil = any(
        any(kw in e.lower() for kw in exfil_keywords)
        for e in evidence
    )
    if has_exfil:
        return 0, ""

    # Known commercial vendor with no exfil chains → reduce
    reduction = -40
    return reduction, f"Commercial mesh vendor ({vendor}) — no exfil indicators"


def _eval_rogue_mesh(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Composite rule: detect rogue mesh networks."""
    if not dev or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    he_capable = ctx.get("he_capable", False) or getattr(dev, 'he_capable', False)
    ssid = ctx.get("ssid", "")
    is_hidden = ssid in ("", "<hidden>", "<HIDDEN>")
    if not is_hidden:
        with state.lock:
            is_hidden = bssid in state.hidden_ssid_map

    from analysis import _get_oui_prefix
    oui = _get_oui_prefix(bssid)

    s1, e1 = _mesh_standard_indicators(bssid, dev, is_hidden, he_capable)
    s2, e2 = _mesh_proprietary_indicators(bssid, oui)
    s3, e3 = _mesh_advanced_indicators(bssid)

    from detection.esp_mesh import score_esp_mesh_lite
    s4, e4 = score_esp_mesh_lite(bssid, time.time())

    score = s1 + s2 + s3 + s4
    evidence = e1 + e2 + e3 + e4

    # Commercial mesh vendors: suppress entirely unless exfiltration indicators present
    s_cm, e_cm = _commercial_mesh_reduction(bssid, oui, evidence)
    if s_cm != 0:
        # Full suppression — known commercial vendor with no exfil
        return False, ""

    threshold = CONFIG.get("rogue_mesh_threshold", 50)

    if score >= threshold:
        from analysis import flag_suspicion
        flag_suspicion(bssid, "rogue_mesh_trigger", score, time.time())

        has_chain = any("chain" in e.lower() for e in evidence)
        has_relay = any("relay" in e.lower() or "dual-role" in e.lower() for e in evidence)
        if score > 100 and (has_chain or has_relay):
            _set_rogue_mesh_severity("CRITICAL")
        elif score > 75:
            _set_rogue_mesh_severity("HIGH")
        else:
            _set_rogue_mesh_severity("MEDIUM")

        return True, f"Rogue mesh indicators (score={score}): {', '.join(evidence)}"

    if score >= threshold * 0.4:
        from analysis import record_near_miss, flag_suspicion
        record_near_miss(bssid, score, threshold, time.time())
        if score >= threshold * 0.6:
            flag_suspicion(bssid, "near_miss", score, time.time())

    return False, ""


def _eval_chain_correlation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check if device is part of a detected timing-correlated chain."""
    if not state.correlation_engine or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    min_chain_size = CONFIG.get("chain_alert_min_devices", 4)

    with state.lock:
        chains = getattr(state, 'detected_chains', [])

    for chain in chains:
        if bssid in chain.get('devices', []):
            score = chain.get('correlation_score', 0)
            devices = chain['devices']
            size = len(devices)
            if all(is_authorized_or_mesh_sibling(d) for d in devices):
                continue
            # Same-vendor chains are normal ISP infrastructure (e.g. 6 Cox
            # gateways on the same channel with identical firmware/beacon timing).
            # Only alert if the chain has mixed vendors.
            from analysis import _get_oui_prefix
            ouis = {_get_oui_prefix(d) for d in devices}
            if len(ouis) <= 1:
                continue  # Single-vendor chain — ISP infrastructure, not attack
            if size >= min_chain_size and score >= 0.9:
                return True, f"Part of {size}-device chain (r={score:.2f})"
    return False, ""


def _eval_p2p_activity(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Flag devices involved in WiFi Direct P2P sessions."""
    with state.lock:
        peers = state.p2p_graph.get(bssid, set())

    if len(peers) >= 3:
        return True, f"P2P connections to {len(peers)} devices: {', '.join(list(peers)[:3])}"
    return False, ""


def _eval_external_mesh(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect external (neighbor) mesh networks."""
    if not dev or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    from detection.mesh import eval_external_mesh
    result = eval_external_mesh(bssid, time.time())
    if result:
        return True, result
    return False, ""


def _eval_suspicious_mesh(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect suspicious mesh networks (same SSID as authorized, all nodes unauthorized)."""
    if not dev or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    from detection.mesh import eval_suspicious_mesh
    result = eval_suspicious_mesh(bssid, time.time())
    if result:
        return True, result
    return False, ""
