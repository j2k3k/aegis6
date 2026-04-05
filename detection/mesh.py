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
    """Check authorized status + LA-bit sibling WITHOUT acquiring state.lock.
    Safe to call inside `with state.lock:` blocks.
    Caller MUST already hold state.lock.
    """
    m = mac.upper()
    if m in state.authorized_devices:
        return True
    # Check LA-bit variant (toggle bit 1 of first octet)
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


# ═══════════════════════════════════════════════════════════════════
#  EasyMesh / Wi-Fi Alliance Multi-AP constants
# ═══════════════════════════════════════════════════════════════════
_EASYMESH_OUI = b'\x50\x6f\x9a'
_EASYMESH_MULTIAP_TYPE = 0x1B  # Wi-Fi Alliance Multi-AP IE subtype

# Commercial mesh product OUI prefixes → product family.
# Used for enrichment / alert detail, NOT as detection gatekeeper.
_COMMERCIAL_MESH_VENDORS: Dict[str, str] = {
    # Amazon eero
    "F0:72:EA": "eero", "34:D2:70": "eero", "50:DC:E7": "eero",
    # NETGEAR Orbi
    "20:A6:CD": "Orbi", "A0:40:A0": "Orbi", "B0:B9:8A": "Orbi",
    # TP-Link Deco
    "54:AF:97": "Deco", "30:DE:4B": "Deco", "60:32:B1": "Deco",
    # Ubiquiti UniFi
    "74:AC:B9": "UniFi", "FC:EC:DA": "UniFi", "78:8A:20": "UniFi",
    # Google Nest WiFi
    "68:D7:9A": "Nest WiFi", "48:D6:D5": "Nest WiFi", "F4:F5:D8": "Nest WiFi",
    # Linksys Velop
    "58:CB:52": "Velop", "C0:56:27": "Velop",
    # Samsung SmartThings
    "18:3A:2D": "SmartThings",
}


def check_mesh_beacon(bssid: str, pkt: Any) -> Optional[str]:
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
    """
    Detect mesh-specific action frames:
    Category 13 = Mesh path selection (HWMP)
    Category 14 = Multihop
    Category 15 = Self-Protected (mesh peering)
    """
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

# Standard vendor IEs that appear on virtually all APs — NOT mesh indicators.
# These must be excluded from the "shared vendor IE" heuristic (Check 2).
_STANDARD_VENDOR_IE_OUIS = {
    b'\x00\x50\xf2',  # Microsoft: WMM/WME (sub=2), WPS (sub=4), OWE (sub=8)
    b'\x00\x10\x18',  # Broadcom: common in consumer routers
    b'\x00\x90\x4c',  # Broadcom (alt): HT/VHT capabilities
    b'\x50\x6f\x9a',  # Wi-Fi Alliance: P2P, NAN, MBO, OCE, Wi-Fi Direct
    b'\x00\x17\xf2',  # Apple: Airplay, AWDL
    b'\x00\x03\x7f',  # Atheros/Qualcomm: common in enterprise APs
    b'\x00\x40\x96',  # Cisco/Aironet: CCX, Aironet IEs
    b'\x8c\xfd\xf0',  # Qualcomm: QCA vendor IEs
}


def _get_oui_prefix(mac: str) -> str:
    """Extract the OUI prefix (first 3 octets) from a MAC address.
    """
    return mac.upper().replace("-", ":").rsplit(":", 3)[0] if mac else ""


def is_known_mesh_oui(oui: str) -> bool:
    """Check if an OUI belongs to a known mesh platform vendor."""
    return oui in _MESH_PLATFORM_OUIS


# ── Vendor-agnostic OUI cluster tracking ───────────────────────────

def track_vendor_cluster(mac: str, timestamp: float) -> None:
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


# ── Broadcast relay detection (pure behavior, no vendor gate) ──────

def track_broadcast_relay(mac: str, timestamp: float,
                          is_broadcast: bool, frame_size: int) -> None:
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

        is_authorized = _is_authorized_inline(mac)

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

def check_mesh_vendor_ie(bssid: str, pkt: Any) -> Optional[str]:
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
            # Skip standard vendor IEs (WMM, WPS, Broadcom, etc.) — every AP has these
            if not is_known_mesh and oui in _STANDARD_VENDOR_IE_OUIS:
                elt = elt.payload.getlayer(Dot11Elt) if hasattr(elt.payload, 'getlayer') else None
                continue
            vendor_ies_found.append((oui.hex(), subtype, is_known_mesh))

        next_elt = elt.payload
        elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None

    if not vendor_ies_found:
        return None

    from analysis import is_authorized_or_mesh_sibling
    is_authorized = is_authorized_or_mesh_sibling(bssid)
    with state.lock:
        for oui_hex, subtype, _ in vendor_ies_found:
            state.esp_vendor_ies[bssid].add((oui_hex, subtype))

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
                and not _is_authorized_inline(other_bssid)
            )
            if sharing_count >= 3:  # Same IE on 4+ APs (this + 3 others)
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
                                    if not _is_authorized_inline(m)]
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


# ── Dual-role detection (SoftAP + STA combo) ──────────────────────

def track_dual_role(mac: str, timestamp: float, role: str) -> None:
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
        if _is_authorized_inline(mac_upper):
            return None

    return (
        f"Dual-role device: {mac} acting as both AP ({entry['ap_count']} beacons) "
        f"and client ({entry['client_count']} data frames) — "
        f"SoftAP+STA combo indicative of proprietary mesh node"
    )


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
        for _cluster_id, members in state.mac_clusters.items():
            if bssid not in members:
                continue
            if len(members) < 2:
                continue

            # Count unauthorized members with hidden SSIDs or mesh indicators
            suspicious = []
            for m in members:
                if _is_authorized_inline(m):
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
                 is_hidden: bool, he_capable: bool) -> None:
    """Track newly appeared APs for multi-channel mesh detection."""
    with state.lock:
        if _is_authorized_inline(bssid):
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
            if _is_authorized_inline(other_bssid):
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

def track_frame_size(mac: str, frame_size: int) -> None:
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
        if _is_authorized_inline(mac):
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
#  External Mesh Network Detection
#  Classifies mesh clusters as authorized / external / suspicious.
#  Layers on top of existing ssid_bssid_map, vendor_cluster_tracker,
#  beacon_hash_baseline, and authorized_devices — no new detection
#  primitives, just aggregation + classification.
# ═══════════════════════════════════════════════════════════════════

def detect_easymesh_ie(bssid: str, pkt: Any) -> Optional[str]:
    """
    Parse Wi-Fi Alliance EasyMesh / Multi-AP vendor IE (OUI 50:6F:9A,
    subtype 0x1B) from beacons. Stores in esp_vendor_ies for cluster
    correlation. Returns alert detail if found on unauthorized device.

    Multi-AP IE payload byte 0 encodes role:
      bit 5: backhaul STA, bit 6: backhaul BSS, bit 7: fronthaul BSS
    """
    elt = pkt.getlayer(Dot11Elt)
    multiap_role = None

    while elt:
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""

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

                # Store in existing vendor IE tracker for cluster correlation
                with state.lock:
                    state.esp_vendor_ies[bssid].add(
                        (_EASYMESH_OUI.hex(), _EASYMESH_MULTIAP_TYPE))
                break

        next_elt = elt.payload
        elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None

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
    """Collect SSIDs advertised by authorized devices. Caller holds NO lock."""
    ssids = set()
    with state.lock:
        for auth_bssid in state.authorized_devices:
            dev = state.device_history.get(auth_bssid)
            if not dev:
                continue
            last = getattr(dev, 'last_ssid', '')
            if last and last != "<HIDDEN>":
                ssids.add(last)
    return ssids


def build_mesh_clusters(timestamp: float) -> dict[str, dict]:
    """
    Aggregate BSSIDs into mesh clusters using existing state.

    Clustering: same SSID + same OUI prefix + 2+ different BSSIDs.
    Classification:
      - authorized  : all nodes in authorized_devices
      - partial      : some nodes authorized (expansion of known mesh?)
      - suspicious   : SSID matches a known network but nodes aren't authorized
      - external     : SSID unknown, all nodes unauthorized (neighbor mesh)

    Reads: ssid_bssid_map, beacon_hash_baseline, mesh_beacons,
           esp_vendor_ies, authorized_devices, device_history.
    Writes: state.mesh_clusters (atomic swap).
    """
    authorized_ssids = _get_authorized_ssids()
    clusters: Dict[str, dict] = {}

    with state.lock:
        for ssid, bssid_set in state.ssid_bssid_map.items():
            if not ssid or ssid == "<HIDDEN>":
                continue

            # Group BSSIDs by OUI within this SSID
            oui_groups: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
            for bssid, security in bssid_set:
                oui = _get_oui_prefix(bssid)
                if oui:
                    oui_groups[oui].append((bssid, security))

            for oui, members in oui_groups.items():
                if len(members) < 2:
                    continue  # single AP, not a mesh

                bssids = [b for b, _ in members]
                cluster_id = f"{ssid}::{oui}"

                # Beacon hash similarity — same firmware → identical or near hash
                hashes = {
                    b: state.beacon_hash_baseline[b]
                    for b in bssids if b in state.beacon_hash_baseline
                }
                unique_hashes = len(set(hashes.values())) if hashes else 0

                # 802.11s or EasyMesh markers
                has_802_11s = any(b in state.mesh_beacons for b in bssids)
                has_easymesh = any(
                    state.esp_vendor_ies.get(b)
                    and any(
                        oh == _EASYMESH_OUI.hex() and st == _EASYMESH_MULTIAP_TYPE
                        for oh, st in state.esp_vendor_ies[b]
                    )
                    for b in bssids
                )

                # Authorization status
                auth_count = sum(1 for b in bssids if _is_authorized_inline(b))
                all_auth = auth_count == len(bssids)
                any_auth = auth_count > 0

                # Vendor enrichment
                vendor = (_COMMERCIAL_MESH_VENDORS.get(oui)
                          or _MESH_PLATFORM_OUIS.get(oui))

                # ── Classification ──────────────────────────────────
                if all_auth:
                    classification = "authorized"
                elif any_auth:
                    classification = "partial"
                elif ssid in authorized_ssids:
                    classification = "suspicious"
                else:
                    classification = "external"

                clusters[cluster_id] = {
                    "ssid": ssid,
                    "oui": oui,
                    "vendor": vendor,
                    "bssids": set(bssids),
                    "node_count": len(bssids),
                    "beacon_hashes": hashes,
                    "unique_hashes": unique_hashes,
                    "is_802_11s": has_802_11s,
                    "is_easymesh": has_easymesh,
                    "auth_count": auth_count,
                    "classification": classification,
                    "timestamp": timestamp,
                }

    # Atomic swap — readers get a consistent snapshot
    with state.lock:
        state.mesh_clusters = clusters

    return clusters


def _eval_cluster_by_classification(bssid: str, classification: str,
                                     label: str) -> Optional[str]:
    """
    Check if bssid belongs to a mesh cluster with the given classification.
    Shared by external and suspicious mesh rule evaluators.

    Returns alert detail string or None.
    """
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
    """Check if bssid belongs to a suspicious mesh cluster (same SSID as authorized)."""
    return _eval_cluster_by_classification(bssid, "suspicious", "Suspicious mesh")


def check_rssi_spatial_consistency(cluster_id: str) -> Optional[dict[str, Any]]:
    """
    Check RSSI spatial consistency within a mesh cluster.

    Co-located mesh nodes (real neighbor mesh) should have similar RSSI from
    our monitoring position. Large RSSI variance suggests non-co-located nodes
    (potential rogue deployment with one node placed closer to the target).

    Returns dict with {mean_rssi, std_rssi, min_rssi, max_rssi, spread,
    co_located: bool} or None if insufficient data.
    """
    with state.lock:
        cluster = state.mesh_clusters.get(cluster_id)
        if not cluster:
            return None
        bssids = list(cluster.get("bssids", set()))

    if len(bssids) < 2:
        return None

    # Collect median RSSI per node from ap_rssi_baseline
    node_rssi = {}
    with state.lock:
        for bssid in bssids:
            baseline = state.ap_rssi_baseline.get(bssid)
            if baseline and len(baseline) >= 5:
                vals = sorted(baseline)
                mid = len(vals) // 2
                node_rssi[bssid] = vals[mid]  # median

    if len(node_rssi) < 2:
        return None

    values = list(node_rssi.values())
    mean_rssi = float(np.mean(values))
    std_rssi = float(np.std(values))
    spread = max(values) - min(values)

    # Co-located threshold: real mesh nodes typically within 10dB of each other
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
