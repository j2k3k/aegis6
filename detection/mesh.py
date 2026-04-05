from __future__ import annotations

import logging
import numpy as np
from collections import defaultdict
from typing import Any, Optional, List, Dict, Set, Tuple
from scapy.layers.dot11 import Dot11Elt
from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


def _is_authorized_inline(mac: str) -> bool:
    m = mac.upper()
    if m in state.authorized_devices:
        return True
    parts = m.split(":")
    if len(parts) == 6:
        try:
            first_byte = int(parts[0], 16) ^ 0x02
            sibling = f"{first_byte:02X}:{':'.join(parts[1:])}"
            if sibling in state.authorized_devices:
                return True
        except ValueError as e:
            logger.debug(f"Failed to parse MAC address parts for sibling lookup: {e}")
    return False


_EASYMESH_OUI = b'\x50\x6f\x9a'
_EASYMESH_MULTIAP_TYPE = 0x1B

_COMMERCIAL_MESH_VENDORS = {
    "F0:72:EA": "eero", "34:D2:70": "eero", "50:DC:E7": "eero",
    "20:A6:CD": "Orbi", "A0:40:A0": "Orbi", "B0:B9:8A": "Orbi",
    "54:AF:97": "Deco", "30:DE:4B": "Deco", "60:32:B1": "Deco",
    "74:AC:B9": "UniFi", "FC:EC:DA": "UniFi", "78:8A:20": "UniFi",
    "68:D7:9A": "Nest WiFi", "48:D6:D5": "Nest WiFi", "F4:F5:D8": "Nest WiFi",
    "58:CB:52": "Velop", "C0:56:27": "Velop",
    "18:3A:2D": "SmartThings",
}

_MESH_PLATFORM_OUIS = {
    "18:FE:34": "Espressif", "24:0A:C4": "Espressif", "24:6F:28": "Espressif",
    "24:B2:DE": "Espressif", "30:AE:A4": "Espressif", "3C:61:05": "Espressif",
    "3C:71:BF": "Espressif", "40:22:D8": "Espressif", "48:3F:DA": "Espressif",
    "4C:11:AE": "Espressif", "54:32:04": "Espressif", "58:BF:25": "Espressif",
    "68:67:25": "Espressif", "70:04:1D": "Espressif", "7C:9E:BD": "Espressif",
    "7C:DF:A1": "Espressif", "84:0D:8E": "Espressif", "84:CC:A8": "Espressif",
    "84:F3:EB": "Espressif", "8C:AA:B5": "Espressif", "90:38:0C": "Espressif",
    "94:B5:55": "Espressif", "94:B9:7E": "Espressif", "98:A3:16": "Espressif",
    "98:CD:AC": "Espressif", "A0:20:A6": "Espressif", "A4:CF:12": "Espressif",
    "AC:67:B2": "Espressif", "B4:E6:2D": "Espressif", "BC:DD:C2": "Espressif",
    "BC:FF:4D": "Espressif", "C4:4F:33": "Espressif", "C4:DD:57": "Espressif",
    "C8:2B:96": "Espressif", "CC:50:E3": "Espressif", "D8:A0:1D": "Espressif",
    "D8:BF:C0": "Espressif", "DC:4F:22": "Espressif", "E0:98:06": "Espressif",
    "E8:68:E7": "Espressif", "EC:94:CB": "Espressif", "F0:08:D1": "Espressif",
    "F4:CF:A2": "Espressif", "FC:F5:C4": "Espressif",
    "E7:B0:1A": "Nordic", "F8:F0:05": "Nordic",
    "04:A3:16": "TI", "98:07:2D": "TI",
    "00:0B:57": "SiLabs", "58:8E:81": "SiLabs",
}

_KNOWN_MESH_IE_OUIS = {b'\x18\xfe\x34', b'\xe0\x98\x06', b'\xcc\x50\xe3'}

_STANDARD_VENDOR_IE_OUIS = {
    b'\x00\x50\xf2', b'\x00\x10\x18', b'\x00\x90\x4c', b'\x50\x6f\x9a',
    b'\x00\x17\xf2', b'\x00\x03\x7f', b'\x00\x40\x96', b'\x8c\xfd\xf0',
}


def _get_oui_prefix(mac: str) -> str:
    return mac.upper().replace("-", ":").rsplit(":", 3)[0] if mac else ""


def is_known_mesh_oui(oui: str) -> bool:
    return oui in _MESH_PLATFORM_OUIS


def _extract_iota_from_packet(pkt: Any) -> List[Tuple[int, bytes]]:
    """Extract all IE elements from packet."""
    ies = []
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        eid = getattr(elt, "ID", -1)
        info = getattr(elt, "info", b"")
        ies.append((eid, info))
        next_elt = getattr(elt, "payload", None)
        elt = next_elt.getlayer(Dot11Elt) if next_elt and hasattr(next_elt, 'getlayer') else None
    return ies


def check_mesh_beacon(bssid: str, pkt: Any) -> Optional[str]:
    """Detect unauthorized mesh networks via beacon IEs (113=config, 114=id)."""
    ies = _extract_iota_from_packet(pkt)
    mesh_config = False
    mesh_id = None
    mesh_id_hidden = False

    for eid, info in ies:
        if eid == 113:
            mesh_config = True
        elif eid == 114:
            if len(info) == 0:
                mesh_id_hidden = True
                mesh_id = "(hidden)"
            else:
                mesh_id = info.decode('utf-8', errors='replace')

    if mesh_config:
        from analysis import is_authorized_or_mesh_sibling
        is_authorized = is_authorized_or_mesh_sibling(bssid)
        with state.lock:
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
    """Detect mesh-specific action frames (category 13/14/15)."""
    if category not in (13, 14, 15):
        return None

    cat_names = {13: "Mesh Path Selection", 14: "Multihop", 15: "Self-Protected (Peering)"}
    from analysis import is_authorized_or_mesh_sibling
    is_authorized = is_authorized_or_mesh_sibling(src_mac)
    with state.lock:
        state.mesh_action_sources[src_mac].add(category)

    if not is_authorized:
        return (
            f"Mesh action frame from {src_mac}: "
            f"Category {category} ({cat_names.get(category, 'Unknown')})"
        )
    return None


def track_vendor_cluster(mac: str, timestamp: float) -> None:
    """Track devices by OUI for cluster detection."""
    oui = _get_oui_prefix(mac)
    if not oui:
        return

    with state.lock:
        if oui not in state.vendor_cluster_tracker:
            vendor_name = _MESH_PLATFORM_OUIS.get(oui)
            state.vendor_cluster_tracker[oui] = {
                "macs": set(), "first_seen": timestamp, "last_seen": timestamp,
                "vendor": vendor_name, "known_mesh": vendor_name is not None,
            }
        cluster = state.vendor_cluster_tracker[oui]
        cluster["macs"].add(mac.upper())
        cluster["last_seen"] = timestamp


def check_vendor_cluster(mac: str, timestamp: float) -> Optional[str]:
    """Detect multiple devices from same OUI appearing in short window."""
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

        unauthorized = [m for m in macs if not _is_authorized_inline(m)]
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


def track_broadcast_relay(mac: str, timestamp: float,
                          is_broadcast: bool, frame_size: int) -> None:
    """Track broadcast vs unicast frame patterns per device."""
    with state.lock:
        state.broadcast_relay_tracker[mac].append((timestamp, is_broadcast, frame_size))


def check_broadcast_relay_pattern(mac: str, timestamp: float) -> Optional[str]:
    """Detect mesh relay behavior (coordinated broadcast+unicast)."""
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
        is_authorized = _is_authorized_inline(mac)

    if is_authorized:
        return None

    bc_threshold = CONFIG.get("broadcast_relay_bc_threshold", 5)
    uc_threshold = CONFIG.get("broadcast_relay_uc_threshold", 5)

    if bc_count >= bc_threshold and uc_count >= uc_threshold:
        return (
            f"Broadcast relay pattern: {mac} sent {bc_count} broadcast + "
            f"{uc_count} unicast data frames in {relay_window}s "
            f"(ratio={bc_ratio:.1%}) — mesh forwarding behavior"
        )
    return None


def check_mesh_vendor_ie(bssid: str, pkt: Any) -> Optional[str]:
    """Detect vendor-specific IEs (221) indicating proprietary mesh coordination."""
    ies = _extract_iota_from_packet(pkt)
    vendor_ies_found = []

    for eid, info in ies:
        if eid == 221 and len(info) >= 4:
            oui = bytes(info[:3])
            subtype = info[3] if len(info) > 3 else 0
            is_known_mesh = oui in _KNOWN_MESH_IE_OUIS
            if not is_known_mesh and oui in _STANDARD_VENDOR_IE_OUIS:
                continue
            vendor_ies_found.append((oui.hex(), subtype, is_known_mesh))

    if not vendor_ies_found:
        return None

    from analysis import is_authorized_or_mesh_sibling
    is_authorized = is_authorized_or_mesh_sibling(bssid)
    with state.lock:
        for oui_hex, subtype, _ in vendor_ies_found:
            state.esp_vendor_ies[bssid].add((oui_hex, subtype))

    if is_authorized:
        return None

    known_hits = [(oh, st) for oh, st, km in vendor_ies_found if km]
    if known_hits:
        ie_desc = ", ".join(f"OUI={oh} sub={st}" for oh, st in known_hits)
        return (
            f"Known mesh vendor IE in beacon from {bssid}: {ie_desc} — "
            f"possible proprietary mesh coordination frame"
        )

    with state.lock:
        for oui_hex, subtype, _ in vendor_ies_found:
            sig = (oui_hex, subtype)
            sharing_count = sum(
                1 for other_bssid, ie_set in state.esp_vendor_ies.items()
                if other_bssid != bssid and sig in ie_set
                and not _is_authorized_inline(other_bssid)
            )
            if sharing_count >= 3:
                return (
                    f"Shared vendor IE across {sharing_count + 1} APs "
                    f"(OUI={oui_hex} sub={subtype}) from {bssid} — "
                    f"coordinated mesh infrastructure"
                )

    return None


check_esp_mesh_vendor_ie = check_mesh_vendor_ie


def check_coordinated_heartbeat(timestamp: float) -> List[str]:
    """Detect synchronized periodic frames from multiple same-OUI devices."""
    heartbeat_min_devices = CONFIG.get("heartbeat_min_devices", 2)
    heartbeat_window = CONFIG.get("heartbeat_window", 120)
    heartbeat_tolerance = CONFIG.get("heartbeat_tolerance", 0.3)

    alerts = []
    cutoff = timestamp - heartbeat_window

    with state.lock:
        oui_groups = defaultdict(list)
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
                    unauthorized = [m for m in periodic_macs if not _is_authorized_inline(m)]
                    if unauthorized:
                        alerts.append(
                            f"Coordinated heartbeat: {len(periodic_macs)} "
                            f"{vendor}{known_tag} devices with "
                            f"~{mean_all:.1f}s interval (spread={spread:.1f}s). "
                            f"MACs: {mac_list}"
                        )

    return alerts


def track_periodic_frame(mac: str, timestamp: float, frame_size: int) -> None:
    """Record a frame for periodic heartbeat analysis."""
    with state.lock:
        state.periodic_frame_tracker[mac].append((timestamp, frame_size))


def track_dual_role(mac: str, timestamp: float, role: str) -> None:
    """Track AP and client role appearances."""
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
    """Detect devices acting as both AP and client (SoftAP+STA)."""
    mac_upper = mac.upper()
    with state.lock:
        entry = state.dual_role_tracker.get(mac_upper)
        if not entry:
            return None
        if not (entry["ap_seen"] and entry["client_seen"]):
            return None
        if entry["ap_count"] < 3 or entry["client_count"] < 3:
            return None
        if _is_authorized_inline(mac_upper):
            return None

    return (
        f"Dual-role device: {mac} acting as both AP ({entry['ap_count']} beacons) "
        f"and client ({entry['client_count']} data frames) — "
        f"SoftAP+STA combo indicative of proprietary mesh node"
    )


def check_ie_fingerprint_mesh(bssid: str, timestamp: float) -> Optional[str]:
    """Detect mesh nodes hiding behind MAC randomization via IE fingerprinting."""
    with state.lock:
        for _cluster_id, members in state.mac_clusters.items():
            if bssid not in members:
                continue
            if len(members) < 2:
                continue

            suspicious = []
            for m in members:
                if _is_authorized_inline(m):
                    continue
                if (m in state.hidden_ssid_map or
                    m in state.broadcast_relay_tracker or
                    m in state.dual_role_tracker):
                    suspicious.append(m)

            if len(suspicious) >= 2:
                mac_list = ", ".join(sorted(suspicious)[:4])
                return (
                    f"IE fingerprint cluster: {len(suspicious)} devices share "
                    f"identical fingerprint (possible MAC randomization). "
                    f"MACs: {mac_list}"
                )
    return None


def track_new_ap(bssid: str, channel: int, timestamp: float,
                  is_hidden: bool, he_capable: bool) -> None:
    """Track newly appeared APs for multi-channel mesh detection."""
    with state.lock:
        if _is_authorized_inline(bssid):
            return
        if bssid not in state.new_ap_tracker:
            state.new_ap_tracker[bssid] = {
                "channel": channel, "first_seen": timestamp,
                "is_hidden": is_hidden, "he_capable": he_capable,
            }
        else:
            state.new_ap_tracker[bssid]["channel"] = channel


def check_multi_channel_mesh(bssid: str, timestamp: float) -> Optional[str]:
    """Detect mesh deployments spread across multiple channels."""
    mc_window = CONFIG.get("multi_channel_window", 300)
    cutoff = timestamp - mc_window

    with state.lock:
        entry = state.new_ap_tracker.get(bssid)
        if not entry:
            return None

        peer_channels = {}
        for other_bssid, other in state.new_ap_tracker.items():
            if other_bssid == bssid:
                continue
            if other["first_seen"] < cutoff:
                continue
            if _is_authorized_inline(other_bssid):
                continue
            ch = other["channel"]
            if ch not in peer_channels:
                peer_channels[ch] = []
            peer_channels[ch].append(other_bssid)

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


def track_frame_size(mac: str, frame_size: int) -> None:
    """Record frame sizes for distribution analysis."""
    with state.lock:
        state.frame_size_tracker[mac].append(frame_size)


def check_frame_size_bimodal(mac: str) -> Optional[str]:
    """Detect bimodal frame size distributions (control + data forwarding)."""
    min_frames = CONFIG.get("bimodal_min_frames", 50)

    with state.lock:
        sizes = state.frame_size_tracker.get(mac)
        if not sizes or len(sizes) < min_frames:
            return None
        if _is_authorized_inline(mac):
            return None
        size_list = list(sizes)

    small = [s for s in size_list if s < 200]
    large = [s for s in size_list if s > 400]
    total = len(size_list)

    small_ratio = len(small) / total
    large_ratio = len(large) / total

    if small_ratio >= 0.15 and large_ratio >= 0.15:
        mid = [s for s in size_list if 200 <= s <= 400]
        mid_ratio = len(mid) / total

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


def detect_easymesh_ie(bssid: str, pkt: Any) -> Optional[str]:
    """Parse Wi-Fi Alliance EasyMesh / Multi-AP vendor IE (OUI 50:6F:9A, subtype 0x1B)."""
    ies = _extract_iota_from_packet(pkt)
    multiap_role = None

    for eid, info in ies:
        if eid == 221 and len(info) >= 5:
            oui = bytes(info[:3])
            subtype = info[3]
            if oui == _EASYMESH_OUI and subtype == _EASYMESH_MULTIAP_TYPE:
                role_byte = info[4]
                roles = []
                if role_byte & 0x20:
                    roles.append("backhaul-STA")
                if role_byte & 0x40:
                    roles.append("backhaul-BSS")
                if role_byte & 0x80:
                    roles.append("fronthaul-BSS")
                multiap_role = "+".join(roles) if roles else f"0x{role_byte:02x}"

                with state.lock:
                    state.esp_vendor_ies[bssid].add(
                        (_EASYMESH_OUI.hex(), _EASYMESH_MULTIAP_TYPE))
                break

    if multiap_role is None:
        return None

    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return None

    return (
        f"EasyMesh Multi-AP IE from {bssid}: role={multiap_role} — "
        f"Wi-Fi Alliance mesh node (OUI 50:6F:9A)"
    )


def _get_authorized_ssids() -> set[str]:
    """Collect SSIDs advertised by authorized devices."""
    ssids = set()
    with state.lock:
        for auth_bssid in state.authorized_devices:
            dev = state.device_history.get(auth_bssid)
            if dev:
                last = getattr(dev, 'last_ssid', '')
                if last and last != "<HIDDEN>":
                    ssids.add(last)
    return ssids


def build_mesh_clusters(timestamp: float) -> dict[str, dict]:
    """Aggregate BSSIDs into mesh clusters using existing state."""
    authorized_ssids = _get_authorized_ssids()
    clusters = {}

    with state.lock:
        for ssid, bssid_set in state.ssid_bssid_map.items():
            if not ssid or ssid == "<HIDDEN>":
                continue

            oui_groups = defaultdict(list)
            for bssid, security in bssid_set:
                oui = _get_oui_prefix(bssid)
                if oui:
                    oui_groups[oui].append((bssid, security))

            for oui, members in oui_groups.items():
                if len(members) < 2:
                    continue

                bssids = [b for b, _ in members]
                cluster_id = f"{ssid}::{oui}"

                hashes = {
                    b: state.beacon_hash_baseline[b]
                    for b in bssids if b in state.beacon_hash_baseline
                }
                unique_hashes = len(set(hashes.values())) if hashes else 0

                has_802_11s = any(b in state.mesh_beacons for b in bssids)
                has_easymesh = any(
                    state.esp_vendor_ies.get(b) and any(
                        oh == _EASYMESH_OUI.hex() and st == _EASYMESH_MULTIAP_TYPE
                        for oh, st in state.esp_vendor_ies[b]
                    ) for b in bssids
                )

                auth_count = sum(1 for b in bssids if _is_authorized_inline(b))
                all_auth = auth_count == len(bssids)
                any_auth = auth_count > 0

                vendor = (_COMMERCIAL_MESH_VENDORS.get(oui) or
                          _MESH_PLATFORM_OUIS.get(oui))

                if all_auth:
                    classification = "authorized"
                elif any_auth:
                    classification = "partial"
                elif ssid in authorized_ssids:
                    classification = "suspicious"
                else:
                    classification = "external"

                clusters[cluster_id] = {
                    "ssid": ssid, "oui": oui, "vendor": vendor,
                    "bssids": set(bssids), "node_count": len(bssids),
                    "beacon_hashes": hashes, "unique_hashes": unique_hashes,
                    "is_802_11s": has_802_11s, "is_easymesh": has_easymesh,
                    "auth_count": auth_count, "classification": classification,
                    "timestamp": timestamp,
                }

    with state.lock:
        state.mesh_clusters = clusters

    return clusters


def _eval_cluster_by_classification(bssid: str, classification: str,
                                      label: str) -> Optional[str]:
    """Check if bssid belongs to a mesh cluster with given classification."""
    with state.lock:
        clusters = getattr(state, 'mesh_clusters', {})

    for _cid, cluster in clusters.items():
        if cluster["classification"] != classification:
            continue
        if bssid not in cluster["bssids"]:
            continue

        vendor_str = cluster["vendor"] or "unknown vendor"
        mesh_type = []
        if cluster["is_802_11s"]:
            mesh_type.append("802.11s")
        if cluster["is_easymesh"]:
            mesh_type.append("EasyMesh")
        if not mesh_type:
            mesh_type.append("commercial")

        bssid_list = ", ".join(sorted(cluster["bssids"])[:4])
        extra = (f" (+{cluster['node_count'] - 4} more)"
                 if cluster["node_count"] > 4 else "")

        hash_note = ""
        if cluster["unique_hashes"] == 1 and cluster["beacon_hashes"]:
            hash_note = " [identical beacon fingerprints]"

        return (
            f"{label}: SSID='{cluster['ssid']}' "
            f"({', '.join(mesh_type)}, {vendor_str}) — "
            f"{cluster['node_count']} nodes{hash_note}. "
            f"BSSIDs: {bssid_list}{extra}"
        )

    return None


def eval_external_mesh(bssid: str, timestamp: float) -> Optional[str]:
    """Check if bssid belongs to an external (neighbor) mesh cluster."""
    return _eval_cluster_by_classification(bssid, "external", "External mesh")


def eval_suspicious_mesh(bssid: str, timestamp: float) -> Optional[str]:
    """Check if bssid belongs to a suspicious mesh cluster."""
    return _eval_cluster_by_classification(bssid, "suspicious", "Suspicious mesh")


def check_rssi_spatial_consistency(cluster_id: str) -> Optional[dict[str, Any]]:
    """Check RSSI spatial consistency within a mesh cluster."""
    with state.lock:
        cluster = state.mesh_clusters.get(cluster_id)
        if not cluster:
            return None
        bssids = list(cluster.get("bssids", set()))

    if len(bssids) < 2:
        return None

    node_rssi = {}
    with state.lock:
        for bssid in bssids:
            baseline = state.ap_rssi_baseline.get(bssid)
            if baseline and len(baseline) >= 5:
                vals = sorted(baseline)
                mid = len(vals) // 2
                node_rssi[bssid] = vals[mid]

    if len(node_rssi) < 2:
        return None

    values = list(node_rssi.values())
    mean_rssi = float(np.mean(values))
    std_rssi = float(np.std(values))
    spread = max(values) - min(values)
    co_located = spread <= 10

    return {
        "cluster_id": cluster_id,
        "node_rssi": node_rssi,
        "mean_rssi": round(mean_rssi, 1),
        "std_rssi": round(std_rssi, 1),
        "min_rssi": min(values),
        "max_rssi": max(values),
        "spread": spread,
        "co_located": co_located,
    }
