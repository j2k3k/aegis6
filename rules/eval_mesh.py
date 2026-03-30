"""
Mesh detection rules.
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


def _set_rogue_mesh_severity(level: str):
    """Dynamically set ROGUE_MESH severity based on score decomposition."""
    try:
        from rules_engine import Severity
        if hasattr(state, 'rules_engine') and state.rules_engine:
            rule = state.rules_engine.rules.get("ROGUE_MESH")
            if rule:
                rule.severity = Severity(level)
    except Exception:
        pass


def _mesh_standard_indicators(bssid: str, dev: DeviceState,
                               is_hidden: bool, he_capable: bool) -> Tuple[int, list]:
    """Score standard 802.11s mesh indicators. Returns (points, evidence)."""
    score = 0
    evidence = []

    if is_hidden:
        score += 25
        evidence.append("hidden SSID")

    if he_capable:
        score += 20
        evidence.append("WiFi 6 (HE)")

    # Timing correlation chain
    with state.lock:
        chains = getattr(state, 'detected_chains', [])
    for chain in chains:
        if bssid in chain.get('devices', []):
            chain_size = len(chain['devices'])
            corr = chain.get('correlation_score', 0)
            score += 30
            evidence.append(f"in {chain_size}-device chain (r={corr:.2f})")
            break

    # Fingerprint cluster with other hidden devices
    with state.lock:
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members:
                hidden_in_cluster = sum(
                    1 for m in members
                    if m in state.hidden_ssid_map or m == bssid)
                if hidden_in_cluster >= 2:
                    score += 25
                    evidence.append(f"fingerprint cluster ({hidden_in_cluster} hidden)")
                break

    # SN monotonicity violation (two physical transmitters on same BSSID)
    from detection.airsnitch import check_sn_monotonicity
    sn_violations, sn_transitions = check_sn_monotonicity(bssid)
    if sn_violations > 0 and sn_transitions >= 10:
        score += 25
        evidence.append(f"SN non-monotonic ({sn_violations}/{sn_transitions} backward)")

    # Unassociated data activity (relay behavior)
    with state.lock:
        is_data_only = bssid in state.unassociated_data_devices
    if is_data_only:
        score += 20
        evidence.append("unassociated data relay")

    # WDS/4-addr frames
    wds_peers = getattr(dev, 'wds_peers', set()) if dev else set()
    if wds_peers:
        score += 30
        evidence.append(f"WDS/4-addr frames to {len(wds_peers)} peers")

    # Nearby hidden HE devices
    hidden_he_nearby = 0
    with state.lock:
        for other_bssid in state.hidden_ssid_map:
            if other_bssid == bssid:
                continue
            other_dev = state.device_history.get(other_bssid)
            if other_dev and getattr(other_dev, 'he_capable', False):
                hidden_he_nearby += 1
    if hidden_he_nearby >= 2:
        score += 15
        evidence.append(f"{hidden_he_nearby} other hidden WiFi 6 APs nearby")

    return score, evidence


def _mesh_proprietary_indicators(bssid: str, oui: str) -> Tuple[int, list]:
    """Score proprietary mesh indicators (vendor-agnostic). Returns (points, evidence)."""
    from analysis import (_get_oui_prefix, _MESH_PLATFORM_OUIS,
                          is_known_mesh_oui, _KNOWN_MESH_IE_OUIS)
    score = 0
    evidence = []

    # OUI cluster: multiple same-OUI devices (any vendor)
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

    # Vendor IEs in beacons
    with state.lock:
        vie_set = state.esp_vendor_ies.get(bssid)
        if vie_set:
            known_ie = any(
                bytes.fromhex(oh) in _KNOWN_MESH_IE_OUIS
                for oh, _ in vie_set
                if len(oh) == 6
            ) if vie_set else False
            if known_ie:
                score += 25
                evidence.append(f"known mesh vendor IEs ({len(vie_set)} types)")
            else:
                shared = False
                for sig in vie_set:
                    count = sum(
                        1 for ob, ie_s in state.esp_vendor_ies.items()
                        if ob != bssid and sig in ie_s
                    )
                    if count >= 1:
                        shared = True
                        break
                if shared:
                    score += 20
                    evidence.append(f"shared vendor IEs across APs")

    # Broadcast relay pattern (mesh forwarding behavior)
    with state.lock:
        relay_frames = state.broadcast_relay_tracker.get(bssid)
        if relay_frames and len(relay_frames) >= 10:
            now = relay_frames[-1][0]
            recent = [(t, bc, sz) for t, bc, sz in relay_frames
                      if now - t < 60]
            if len(recent) >= 10:
                bc = sum(1 for _, b, _ in recent if b)
                uc = len(recent) - bc
                if bc >= 5 and uc >= 5:
                    score += 25
                    evidence.append(
                        f"broadcast relay ({bc} bc + {uc} uc in 60s)")

    # Dual-role device (SoftAP + STA combo)
    with state.lock:
        dr = state.dual_role_tracker.get(bssid.upper())
        if dr and dr["ap_seen"] and dr["client_seen"]:
            if dr["ap_count"] >= 3 and dr["client_count"] >= 3:
                score += 30
                evidence.append(
                    f"dual-role AP+client ({dr['ap_count']} beacons, "
                    f"{dr['client_count']} data frames)")

    # Sustained data flow (streaming behavior)
    with state.lock:
        for pair, frames in state.sustained_flow_tracker.items():
            if pair[0] != bssid.upper():
                continue
            if len(frames) >= 50:
                recent = [(t, sz) for t, sz in frames]
                if recent:
                    dur = recent[-1][0] - recent[0][0]
                    if dur >= 10:
                        rate = len(recent) / dur
                        if rate >= 10:
                            score += 20
                            evidence.append(
                                f"sustained flow ({rate:.0f} fps for {dur:.0f}s)")
                            break

    # Coordinated periodic heartbeat
    with state.lock:
        periodic_peers = 0
        for mac, frames in state.periodic_frame_tracker.items():
            if _get_oui_prefix(mac) == oui and len(frames) >= 5:
                recent = [t for t, _ in frames][-10:]
                if len(recent) >= 4:
                    deltas = [recent[i+1] - recent[i]
                              for i in range(len(recent)-1)]
                    mean_d = sum(deltas) / len(deltas) if deltas else 0
                    if 1.0 < mean_d < 30.0:
                        var = sum((d - mean_d)**2 for d in deltas) / len(deltas)
                        cv = (var ** 0.5) / mean_d if mean_d else 999
                        if cv < 0.3:
                            periodic_peers += 1

        if periodic_peers >= 2:
            score += 20
            evidence.append(
                f"coordinated heartbeat ({periodic_peers} periodic devices)")

    return score, evidence


def _mesh_advanced_indicators(bssid: str) -> Tuple[int, list]:
    """Score advanced detection layers (Features 1-6). Returns (points, evidence)."""
    score = 0
    evidence = []

    # Feature 1: IE fingerprint cluster (MAC randomization evasion)
    with state.lock:
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members and len(members) >= 2:
                from detection.mesh import _is_authorized_inline
                unauth_members = [m for m in members
                                  if not _is_authorized_inline(m)]
                hidden_members = [m for m in unauth_members
                                  if m in state.hidden_ssid_map]
                if len(hidden_members) >= 2:
                    score += 20
                    evidence.append(
                        f"IE fingerprint cluster ({len(members)} MACs, "
                        f"{len(hidden_members)} hidden)")
                break

    # Feature 2: Multi-channel deployment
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

    # Feature 3: Bimodal frame size distribution
    with state.lock:
        sizes = state.frame_size_tracker.get(bssid)
        if sizes and len(sizes) >= 50:
            size_list = list(sizes)
            small = sum(1 for s in size_list if s < 200)
            large = sum(1 for s in size_list if s > 400)
            mid = sum(1 for s in size_list if 200 <= s <= 400)
            total = len(size_list)
            if (small / total >= 0.15 and large / total >= 0.15
                    and mid / total < 0.20):
                score += 15
                evidence.append("bimodal frame sizes (control+data)")

    # Feature 5: Suspicion sticky bit bonus
    from analysis import get_suspicion_bonus
    suspicion_bonus = get_suspicion_bonus(bssid)
    if suspicion_bonus > 0:
        score += suspicion_bonus
        evidence.append(f"prior suspicion (+{suspicion_bonus})")

    # Feature 6: Cross-detection compound
    with state.lock:
        hits = state.detection_hits.get(bssid.upper())
        if hits:
            cd_cutoff = time.time() - 300
            recent_types = [dt for dt, ts in hits.items() if ts >= cd_cutoff]
            if len(recent_types) >= 2:
                score += len(recent_types) * 5
                evidence.append(
                    f"cross-detection ({len(recent_types)} types)")

    return score, evidence


def _eval_rogue_mesh(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Composite rule: detect rogue mesh networks including ESP-MESH-LITE.

    Triggers when multiple indicators converge. Covers both standard
    802.11s mesh AND proprietary mesh platforms (ESP-MESH-LITE, etc.)
    that hide as normal SoftAP+STA combos.

    Scoring is split into three sub-evaluators:
      _mesh_standard_indicators   — hidden SSID, HE, chains, clusters, WDS
      _mesh_proprietary_indicators — OUI clusters, vendor IEs, relay, dual-role
      _mesh_advanced_indicators   — fingerprint clusters, multi-channel, bimodal
    """
    if not dev:
        return False, ""

    # Must not be authorized (or a sibling of an authorized device)
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    he_capable = ctx.get("he_capable", False) or getattr(dev, 'he_capable', False)

    ssid = ctx.get("ssid", "")
    is_hidden = ssid in ("", "<hidden>", "<HIDDEN>")
    if not is_hidden:
        with state.lock:
            is_hidden = bssid in state.hidden_ssid_map

    from analysis import _get_oui_prefix
    oui = _get_oui_prefix(bssid)

    # Accumulate scores from all indicator groups
    s1, e1 = _mesh_standard_indicators(bssid, dev, is_hidden, he_capable)
    s2, e2 = _mesh_proprietary_indicators(bssid, oui)
    s3, e3 = _mesh_advanced_indicators(bssid)

    # ESP-Mesh-Lite specific scoring (Gaps 1-5)
    from detection.esp_mesh import score_esp_mesh_lite
    s4, e4 = score_esp_mesh_lite(bssid, time.time())

    score = s1 + s2 + s3 + s4
    evidence = e1 + e2 + e3 + e4

    # ── Threshold evaluation ───────────────────────────────────────
    threshold = CONFIG.get("rogue_mesh_threshold", 50)

    if score >= threshold:
        # Flag suspicion for future evaluations (Feature 5)
        from analysis import flag_suspicion
        flag_suspicion(bssid, "rogue_mesh_trigger", score, time.time())

        # Dynamic severity: only CRITICAL when score > 100 AND chain/active relay present
        has_chain = any("chain" in e.lower() for e in evidence)
        has_relay = any("relay" in e.lower() or "dual-role" in e.lower() for e in evidence)
        if score > 100 and (has_chain or has_relay):
            _set_rogue_mesh_severity("CRITICAL")
        elif score > 75:
            _set_rogue_mesh_severity("HIGH")
        else:
            _set_rogue_mesh_severity("MEDIUM")

        return True, f"Rogue mesh indicators (score={score}): {', '.join(evidence)}"

    # Feature 4: Record near-miss for slow-burn detection
    if score >= threshold * 0.4:
        from analysis import record_near_miss, flag_suspicion
        record_near_miss(bssid, score, threshold, time.time())
        # Also flag light suspicion for near-misses
        if score >= threshold * 0.6:
            flag_suspicion(bssid, "near_miss", score, time.time())

    return False, ""


def _eval_chain_correlation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check if device is part of a detected timing-correlated chain.

    Only alert on chains of 3+ devices with very high correlation — 2-device
    correlations are common in normal mesh/AP traffic.
    """
    if not state.correlation_engine:
        return False, ""

    # Skip authorized devices and their mesh siblings
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    min_chain_size = CONFIG.get("chain_alert_min_devices", 4)

    with state.lock:
        chains = getattr(state, 'detected_chains', [])

    for chain in chains:
        if bssid in chain.get('devices', []):
            score = chain.get('correlation_score', 0)
            size = len(chain['devices'])
            # If all devices in this chain are authorized/siblings, skip
            if all(is_authorized_or_mesh_sibling(d) for d in chain['devices']):
                continue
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
    """
    Detect external (neighbor) mesh networks.

    An external mesh is a cluster of 2+ BSSIDs sharing:
      - Same SSID (not matching any authorized network)
      - Same OUI prefix (same vendor hardware)
      - All nodes unauthorized

    Distinguished from ROGUE_MESH by intent: external meshes are
    legitimate neighbor networks bleeding into our airspace, not
    attacker-deployed infrastructure. Lower severity (MEDIUM vs HIGH).

    Relies on build_mesh_clusters() having run recently (called from
    beacon handler or rules engine periodic cycle).
    """
    if not dev:
        return False, ""

    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    from detection.mesh import eval_external_mesh
    result = eval_external_mesh(bssid, time.time())
    if result:
        return True, result
    return False, ""


def _eval_suspicious_mesh(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect suspicious mesh networks (same SSID as authorized, all nodes unauthorized).

    Higher severity than external mesh — potential evil twin mesh attack.
    """
    if not dev:
        return False, ""

    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    from detection.mesh import eval_suspicious_mesh
    result = eval_suspicious_mesh(bssid, time.time())
    if result:
        return True, result
    return False, ""
