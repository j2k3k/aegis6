"""
Aegis-6 ESP-Mesh-Lite Detection Engine
=======================================
Passive wireless detection of Espressif ESP-Mesh-Lite deployments.
Designed for a monitor NOT on the mesh network.

Detection layers:
  1. ESP32 hardware fingerprint (HT-only, no VHT/HE, Espressif OUI)
  2. Vendor IE payload parsing (layer depth, child count, mesh version)
  3. Association chain tracking (parent→child tree from data frames)
  4. Re-parenting detection (STA switching parent AP)
  5. Topology reconstruction (tree building + role classification)
"""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from typing import Any, Optional
from scapy.layers.dot11 import Dot11Elt

from state import state

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Constants
# ═══════════════════════════════════════════════════════════════════

# Espressif assigned OUI prefixes (bytes 0-2)
_ESPRESSIF_OUIS = {
    "18:FE:34", "24:0A:C4", "24:6F:28", "24:B2:DE",
    "30:AE:A4", "3C:61:05", "3C:71:BF", "40:22:D8",
    "48:3F:DA", "4C:11:AE", "54:32:04", "58:BF:25",
    "68:67:25", "70:04:1D", "7C:9E:BD", "7C:DF:A1",
    "84:0D:8E", "84:CC:A8", "84:F3:EB", "8C:AA:B5",
    "90:38:0C", "94:B5:55", "94:B9:7E", "98:A3:16",
    "98:CD:AC", "A0:20:A6", "A4:CF:12", "AC:67:B2",
    "B4:E6:2D", "BC:DD:C2", "BC:FF:4D", "C4:4F:33",
    "C4:DD:57", "C8:2B:96", "CC:50:E3", "D8:A0:1D",
    "D8:BF:C0", "DC:4F:22", "E0:98:06", "E8:68:E7",
    "EC:94:CB", "F0:08:D1", "F4:CF:A2", "FC:F5:C4",
}

# Espressif vendor IE OUI bytes (for IE 221 payload parsing)
_ESPRESSIF_IE_OUI_BYTES = [
    b'\x18\xfe\x34',  # Espressif legacy
    b'\xe0\x98\x06',  # Espressif
    b'\xcc\x50\xe3',  # Espressif
    b'\x24\x0a\xc4',  # Espressif
    b'\x30\xae\xa4',  # Espressif
]

# Mesh-Lite vendor IE subtypes (discovered via firmware analysis)
# Subtype 0x04 is the most common mesh-lite coordination IE
_MESH_LITE_IE_SUBTYPES = {0x04, 0x05, 0x06}


# ═══════════════════════════════════════════════════════════════════
#  Gap 4: ESP32 Hardware Fingerprint
# ═══════════════════════════════════════════════════════════════════

def parse_phy_capabilities(pkt: Any) -> dict[str, Any]:
    """Parse HT/VHT/HE Information Elements from a beacon packet.

    Returns dict with:
        has_ht:  bool   — 802.11n HT Capabilities IE present
        has_vht: bool   — 802.11ac VHT Capabilities IE present
        has_he:  bool   — 802.11ax HE Capabilities IE present
        ht_cap:  int    — HT capability field (2 bytes) or 0
        ht_info: bytes  — Raw HT Capabilities IE info or b""
        channel_width_set: int — Supported channel width set from HT cap
    """
    result = {
        "has_ht": False,
        "has_vht": False,
        "has_he": False,
        "ht_cap": 0,
        "ht_info": b"",
        "channel_width_set": 0,
    }

    try:
        elt = pkt.getlayer(Dot11Elt)
    except Exception:
        return result

    max_iter = 100  # Safety: prevent infinite loops on mocked packets
    count = 0
    while elt and count < max_iter:
        count += 1
        try:
            eid = elt.ID if hasattr(elt, "ID") else -1
            info = elt.info if hasattr(elt, "info") else b""

            # Sanity check: eid should be an int, info should be bytes-like
            if not isinstance(eid, int) or not isinstance(info, (bytes, bytearray)):
                break

            if eid == 45 and len(info) >= 2:   # HT Capabilities
                result["has_ht"] = True
                result["ht_cap"] = int.from_bytes(info[:2], 'little')
                result["ht_info"] = bytes(info)
                result["channel_width_set"] = (result["ht_cap"] >> 1) & 1

            elif eid == 191 and len(info) >= 4:  # VHT Capabilities
                result["has_vht"] = True

            elif eid == 255:  # Extended element
                if len(info) >= 1:
                    ext_id = info[0]
                    if ext_id == 35:  # HE Capabilities
                        result["has_he"] = True

            next_elt = elt.payload
            elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None
        except Exception:
            break

    return result


def is_espressif_oui(mac: str) -> bool:
    """Check if MAC address has an Espressif OUI prefix."""
    oui = mac.upper().replace("-", ":")[:8]
    return oui in _ESPRESSIF_OUIS


def score_esp32_fingerprint(bssid: str, phy: dict[str, Any]) -> tuple[int, str]:
    """Score how likely a device is an ESP32 based on PHY capabilities.

    ESP32 characteristics:
      - 2.4GHz only (no 5GHz support)
      - 802.11b/g/n (HT) but NOT 802.11ac (VHT) or 802.11ax (HE)
      - Espressif OUI
      - 20MHz channel width typical (no 40MHz on many ESP32 configs)

    Returns (score, evidence_string).
    Score 0-100 where higher = more likely ESP32.
    """
    score = 0
    evidence = []

    # Espressif OUI — strong signal
    if is_espressif_oui(bssid):
        score += 40
        evidence.append("Espressif OUI")

    # HT present but no VHT/HE — characteristic of ESP32
    if phy["has_ht"] and not phy["has_vht"] and not phy["has_he"]:
        score += 35
        evidence.append("HT-only (no VHT/HE)")
    elif phy["has_ht"] and not phy["has_vht"]:
        score += 20  # HT + HE but no VHT is unusual but possible
        evidence.append("HT+HE (no VHT)")

    # 20MHz-only channel width — common ESP32 SoftAP config
    if phy["has_ht"] and phy["channel_width_set"] == 0:
        score += 15
        evidence.append("20MHz-only")

    # No HT at all — not ESP32 (or broken beacon)
    if not phy["has_ht"]:
        score = max(0, score - 20)

    return min(score, 100), ", ".join(evidence) if evidence else ""


# ═══════════════════════════════════════════════════════════════════
#  Gap 1: Vendor IE Payload Parsing
# ═══════════════════════════════════════════════════════════════════

def parse_mesh_lite_vendor_ie(pkt: Any) -> Optional[dict[str, Any]]:
    """Parse ESP-Mesh-Lite vendor IEs from beacon.

    ESP-Mesh-Lite embeds coordination metadata in vendor-specific IEs
    (Element ID 221). The payload structure after the OUI:
        byte 0: subtype (0x04 = mesh-lite coordination)
        byte 1: version/flags
        byte 2: layer (0=root, 1+=child depth)
        byte 3: child_count (current number of connected children)
        byte 4: max_children (capacity)
        byte 5+: optional (SSID length + SSID bytes for mesh network name)

    Note: The exact byte layout may vary across firmware versions.
    We detect ANY Espressif vendor IE with mesh-lite characteristics
    and extract what we can.

    Returns dict with parsed fields or None if no mesh-lite IE found.
    """
    try:
        elt = pkt.getlayer(Dot11Elt)
    except Exception:
        return None

    max_iter = 100
    count = 0
    while elt and count < max_iter:
        count += 1
        try:
            eid = elt.ID if hasattr(elt, "ID") else -1
            info = elt.info if hasattr(elt, "info") else b""

            if not isinstance(eid, int) or not isinstance(info, (bytes, bytearray)):
                break

            if eid == 221 and len(info) >= 7:  # Vendor-specific IE
                oui = bytes(info[:3])

                if oui in _ESPRESSIF_IE_OUI_BYTES:
                    subtype = info[3] if len(info) > 3 else 0

                    # Parse mesh-lite coordination IE
                    if subtype in _MESH_LITE_IE_SUBTYPES and len(info) >= 7:
                        version = info[4]
                        layer = info[5]
                        child_count = info[6]
                        max_children = info[7] if len(info) > 7 else 0

                        # Optional: mesh network name
                        mesh_ssid = ""
                        if len(info) > 8:
                            ssid_len = info[8]
                            if len(info) > 9 + ssid_len:
                                mesh_ssid = info[9:9+ssid_len].decode(
                                    'utf-8', errors='replace')

                        return {
                            "oui": oui.hex(),
                            "subtype": subtype,
                            "version": version,
                            "layer": layer,
                            "child_count": child_count,
                            "max_children": max_children,
                            "mesh_ssid": mesh_ssid,
                            "raw_ie": bytes(info),
                        }

                    # Even without mesh-lite subtype, ANY Espressif vendor IE
                    # with structured payload is worth recording
                    elif len(info) >= 5:
                        return {
                            "oui": oui.hex(),
                            "subtype": subtype,
                            "version": info[4] if len(info) > 4 else 0,
                            "layer": -1,         # unknown
                            "child_count": -1,   # unknown
                            "max_children": -1,
                            "mesh_ssid": "",
                            "raw_ie": bytes(info),
                        }

            next_elt = elt.payload
            elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None
        except Exception:
            break

    return None


# ═══════════════════════════════════════════════════════════════════
#  Gap 2: Association Chain Tracking
# ═══════════════════════════════════════════════════════════════════

def track_mesh_association(src: str, dst: str, bssid: str,
                           to_ds: int, from_ds: int,
                           timestamp: float) -> None:
    """Track parent→child relationships from data frame addressing.

    In ESP-Mesh-Lite:
      - A leaf node's STA interface sends data frames with:
        addr1=parent_AP_bssid (ToDS=1), addr2=own_STA_mac
      - A relay node's SoftAP sends data frames with:
        addr1=client_STA_mac (FromDS=1), addr2=own_AP_bssid

    We can reconstruct the parent→child tree by observing:
      ToDS frames:  src (child STA) is associated to bssid (parent AP)
      FromDS frames: dst (child STA) is receiving from bssid (parent AP)

    The critical insight: if a MAC appears as BOTH an AP (beacon sender)
    AND a STA (sends ToDS to another AP), that MAC is a mesh node and
    the AP it's sending to is its parent.
    """
    if not src or not bssid:
        return

    src_upper = src.upper()
    bssid_upper = bssid.upper()

    if src_upper == bssid_upper:
        return  # Self-traffic, skip

    with state.lock:
        ml_nodes = getattr(state, 'mesh_lite_nodes', {})
        ml_tree = getattr(state, 'mesh_lite_tree', None)
        if ml_tree is None:
            return
        # ToDS=1, FromDS=0: src is a STA sending to bssid (the AP)
        # This tells us src's parent is bssid
        if to_ds == 1 and from_ds == 0:
            # Only interesting if src is also a known AP (dual-role = mesh node)
            dual_tracker = getattr(state, 'dual_role_tracker', {})
            is_dual = src_upper in dual_tracker
            if is_dual or src_upper in ml_nodes:
                _record_parent_child(bssid_upper, src_upper, timestamp)

        # ToDS=1, FromDS=1: WDS/4-addr frame — mesh backhaul traffic
        elif to_ds == 1 and from_ds == 1:
            # Both endpoints are mesh nodes
            if src_upper != bssid_upper:
                _record_parent_child(bssid_upper, src_upper, timestamp)


def _record_parent_child(parent: str, child: str, timestamp: float) -> None:
    """Record a parent→child mesh link. Caller must hold state.lock."""
    tree = getattr(state, 'mesh_lite_tree', None)
    if tree is None:
        return

    old_parent = tree.get("child_to_parent", {}).get(child)

    if "child_to_parent" not in tree:
        tree["child_to_parent"] = {}
    if "parent_to_children" not in tree:
        tree["parent_to_children"] = defaultdict(set)
    if "link_timestamps" not in tree:
        tree["link_timestamps"] = {}
    if "reparent_history" not in tree:
        tree["reparent_history"] = defaultdict(list)

    # Detect re-parenting (Gap 3)
    if old_parent and old_parent != parent:
        tree["reparent_history"][child].append({
            "from_parent": old_parent,
            "to_parent": parent,
            "timestamp": timestamp,
        })
        # Remove from old parent's children set
        if old_parent in tree["parent_to_children"]:
            tree["parent_to_children"][old_parent].discard(child)
        logger.info(
            f"ESP-Mesh re-parent: {child} moved from {old_parent} → {parent}")

    tree["child_to_parent"][child] = parent
    tree["parent_to_children"][parent].add(child)
    tree["link_timestamps"][(parent, child)] = timestamp


# ═══════════════════════════════════════════════════════════════════
#  Gap 3: Re-parenting Detection
# ═══════════════════════════════════════════════════════════════════

def track_disassoc_event(src: str, dst: str, reason: int,
                         timestamp: float, frame_subtype: int) -> None:
    """Track deauth/disassoc events for re-parenting correlation.

    frame_subtype: 10=disassoc, 12=deauth (from Dot11 type/subtype)
    """
    src_upper = src.upper() if src else ""
    dst_upper = dst.upper() if dst else ""

    with state.lock:
        tree = getattr(state, 'mesh_lite_tree', None)
        if tree is None:
            return
        # Record the disconnection event
        if "disassoc_events" not in tree:
            tree["disassoc_events"] = deque(maxlen=500)
        tree["disassoc_events"].append({
            "src": src_upper,
            "dst": dst_upper,
            "reason": reason,
            "subtype": frame_subtype,
            "timestamp": timestamp,
        })


def check_reparenting(bssid: str, timestamp: float) -> Optional[str]:
    """Check if a device has re-parented recently.

    Returns alert detail string or None.
    A re-parenting event proves the network has mesh self-healing,
    which is a defining characteristic of ESP-Mesh-Lite.
    """
    with state.lock:
        tree = getattr(state, 'mesh_lite_tree', {})
        history = tree.get("reparent_history", {}).get(bssid, [])

        if not history:
            return None

        # Look for recent re-parenting (within last 5 minutes)
        cutoff = timestamp - 300
        recent = [e for e in history if e["timestamp"] >= cutoff]

        if not recent:
            return None

        latest = recent[-1]
        return (
            f"Mesh re-parenting detected: {bssid} switched parent "
            f"from {latest['from_parent']} → {latest['to_parent']} "
            f"({len(recent)} re-parent events in 5min) — "
            f"self-healing mesh topology"
        )


# ═══════════════════════════════════════════════════════════════════
#  Gap 1 continued: Record mesh-lite metadata from beacons
# ═══════════════════════════════════════════════════════════════════

def record_mesh_lite_beacon(bssid: str, pkt: Any, timestamp: float,
                             phy: dict[str, Any]) -> Optional[str]:
    """Process a beacon for ESP-Mesh-Lite indicators.

    Combines:
      - Vendor IE parsing (layer, child count)
      - ESP32 hardware fingerprint
      - Records into mesh_lite_nodes state

    Returns alert detail string if new mesh-lite node detected, else None.
    """
    bssid_upper = bssid.upper()

    # Parse vendor IE
    vie = parse_mesh_lite_vendor_ie(pkt)

    # Score ESP32 fingerprint
    esp_score, esp_evidence = score_esp32_fingerprint(bssid, phy)

    # Determine if this looks like a mesh-lite node
    is_mesh_lite = False
    evidence_parts = []

    if vie and vie["layer"] >= 0:
        is_mesh_lite = True
        evidence_parts.append(
            f"mesh-lite IE (layer={vie['layer']}, "
            f"children={vie['child_count']}/{vie['max_children']})")
    elif vie:
        evidence_parts.append(f"Espressif vendor IE (subtype=0x{vie['subtype']:02x})")

    if esp_score >= 60:
        evidence_parts.append(f"ESP32 fingerprint ({esp_evidence}, score={esp_score})")
        if vie:
            is_mesh_lite = True

    # Single lock acquisition: check dual-role + record node
    with state.lock:
        # Check dual-role (already tracked by existing detection)
        dual_tracker = getattr(state, 'dual_role_tracker', {})
        is_dual = bssid_upper in dual_tracker
        dual_entry = dual_tracker.get(bssid_upper, {})
        if is_dual and dual_entry.get("ap_seen") and dual_entry.get("client_seen"):
            evidence_parts.append("dual-role (SoftAP+STA)")
            if esp_score >= 40:
                is_mesh_lite = True

        if not is_mesh_lite:
            return None

        # Record in mesh_lite_nodes
        ml_nodes = getattr(state, 'mesh_lite_nodes', None)
        if ml_nodes is None:
            return None
        node = ml_nodes.get(bssid_upper, {})
        node["bssid"] = bssid_upper
        node["last_seen"] = timestamp
        node["esp32_score"] = esp_score
        node["esp32_evidence"] = esp_evidence
        if vie:
            node["layer"] = vie["layer"]
            node["child_count"] = vie["child_count"]
            node["max_children"] = vie["max_children"]
            node["mesh_ssid"] = vie["mesh_ssid"]
            node["ie_version"] = vie["version"]
            node["ie_subtype"] = vie["subtype"]
        node["phy"] = {
            "has_ht": phy["has_ht"],
            "has_vht": phy["has_vht"],
            "has_he": phy["has_he"],
        }
        node["evidence"] = evidence_parts

        if bssid_upper not in ml_nodes:
            node["first_seen"] = timestamp
            ml_nodes[bssid_upper] = node
            layer_str = f"layer={vie['layer']}" if vie and vie['layer'] >= 0 else "layer=?"
            return (
                f"ESP-Mesh-Lite node detected: {bssid_upper} "
                f"({layer_str}) — {', '.join(evidence_parts)}"
            )
        else:
            ml_nodes[bssid_upper] = node

    return None


# ═══════════════════════════════════════════════════════════════════
#  Gap 5: Topology Reconstruction
# ═══════════════════════════════════════════════════════════════════

def reconstruct_mesh_topology(timestamp: float) -> Optional[dict[str, Any]]:
    """Reconstruct the full ESP-Mesh-Lite tree topology.

    Uses:
      - mesh_lite_nodes: per-node metadata (layer, child_count, ESP32 score)
      - mesh_lite_tree: parent→child links from association tracking
      - dual_role_tracker: SoftAP+STA confirmation

    Returns topology dict:
    {
        "timestamp": float,
        "node_count": int,
        "max_depth": int,
        "is_rootless": bool,
        "nodes": {
            bssid: {
                "role": "relay" | "leaf" | "edge_client" | "root",
                "layer": int,
                "parent": str or None,
                "children": [str, ...],
                "child_count": int,
                "esp32_score": int,
                "reparent_count": int,
            }
        },
        "edges": [
            {"parent": str, "child": str, "type": "primary" | "observed"},
        ],
        "evidence_summary": str,
    }
    """
    with state.lock:
        nodes_data = dict(getattr(state, 'mesh_lite_nodes', {}))
        raw_tree = getattr(state, 'mesh_lite_tree', {})
        # Deep-copy tree: parent_to_children values are sets that other
        # threads may mutate. Snapshot them to avoid RuntimeError.
        tree = {
            "child_to_parent": dict(raw_tree.get("child_to_parent", {})),
            "parent_to_children": {
                k: set(v) for k, v in raw_tree.get("parent_to_children", {}).items()
            },
            "reparent_history": dict(raw_tree.get("reparent_history", {})),
        }
        dual_roles = dict(getattr(state, 'dual_role_tracker', {}))

    if not nodes_data:
        return None

    child_to_parent = tree.get("child_to_parent", {})
    parent_to_children = tree.get("parent_to_children", {})
    reparent_history = tree.get("reparent_history", {})

    topology_nodes = {}
    edges = []

    # Classify each known mesh-lite node
    for bssid, node in nodes_data.items():
        layer = node.get("layer", -1)
        children = list(parent_to_children.get(bssid, set()))
        parent = child_to_parent.get(bssid)
        is_dual = (bssid in dual_roles and
                   dual_roles[bssid].get("ap_seen") and
                   dual_roles[bssid].get("client_seen"))

        # Role classification
        if layer == 0:
            role = "root"
        elif layer == 1 or (is_dual and len(children) > 0):
            role = "relay"
        elif layer >= 2 or (is_dual and len(children) == 0):
            role = "leaf"
        elif not is_dual and parent:
            role = "edge_client"
        else:
            role = "relay" if len(children) > 0 else "leaf"

        reparent_count = len(reparent_history.get(bssid, []))

        topology_nodes[bssid] = {
            "role": role,
            "layer": layer if layer >= 0 else _infer_layer(bssid, child_to_parent),
            "parent": parent,
            "children": children,
            "child_count": node.get("child_count", len(children)),
            "esp32_score": node.get("esp32_score", 0),
            "reparent_count": reparent_count,
            "evidence": node.get("evidence", []),
        }

        if parent:
            edges.append({
                "parent": parent,
                "child": bssid,
                "type": "primary",
            })

    # Detect rootless topology: no layer-0 node, all relays are peers
    roots = [b for b, n in topology_nodes.items() if n["role"] == "root"]
    relays = [b for b, n in topology_nodes.items() if n["role"] == "relay"]
    is_rootless = len(roots) == 0 and len(relays) >= 2

    # If rootless, reclassify: relays with no parent are tier-1
    if is_rootless:
        for _bssid, node in topology_nodes.items():
            if node["role"] == "relay" and node["parent"] is None:
                node["layer"] = 1  # Top-tier relay

    max_depth = max((n["layer"] for n in topology_nodes.values()
                     if n["layer"] >= 0), default=0)

    total_reparents = sum(n["reparent_count"] for n in topology_nodes.values())

    evidence_parts = [
        f"{len(topology_nodes)} nodes",
        f"max depth={max_depth}",
        f"{'rootless' if is_rootless else 'rooted'}",
    ]
    if total_reparents > 0:
        evidence_parts.append(f"{total_reparents} re-parent events (self-healing)")
    if relays:
        evidence_parts.append(f"{len(relays)} relay nodes (SoftAP+STA)")

    topology = {
        "timestamp": timestamp,
        "node_count": len(topology_nodes),
        "max_depth": max_depth,
        "is_rootless": is_rootless,
        "nodes": topology_nodes,
        "edges": edges,
        "evidence_summary": "; ".join(evidence_parts),
    }

    # Store in state (safe for mock environments)
    try:
        with state.lock:
            state.mesh_lite_topology = topology
    except AttributeError as e:
        logger.debug(f"Failed to store mesh_lite_topology in state (mock environment?): {e}")

    return topology


def _infer_layer(bssid: str, child_to_parent: dict[str, str]) -> int:
    """Infer layer depth by walking up the parent chain."""
    depth = 0
    current = bssid
    visited = set()
    while current in child_to_parent and depth < 10:
        if current in visited:
            break  # Cycle detected
        visited.add(current)
        current = child_to_parent[current]
        depth += 1
    return depth


# ═══════════════════════════════════════════════════════════════════
#  Composite Scoring for Rules Engine
# ═══════════════════════════════════════════════════════════════════

def score_esp_mesh_lite(bssid: str, timestamp: float) -> tuple[int, list[str]]:
    """Composite ESP-Mesh-Lite detection score for rules engine integration.

    Returns (score, [evidence_strings]).
    Score thresholds:
      >= 80: HIGH confidence ESP-Mesh-Lite node
      >= 50: MEDIUM confidence
      >= 30: LOW / suspicious
    """
    score = 0
    evidence = []
    bssid_upper = bssid.upper()

    with state.lock:
        # All state reads inside lock to avoid race conditions
        ml_nodes = getattr(state, 'mesh_lite_nodes', None)
        if not ml_nodes:
            return 0, []

        node = ml_nodes.get(bssid_upper)
        if not node:
            return 0, []

        # ESP32 hardware fingerprint
        esp_score = node.get("esp32_score", 0)
        if esp_score >= 60:
            score += 25
            evidence.append(f"ESP32 hw ({node.get('esp32_evidence', '')})")
        elif esp_score >= 40:
            score += 10
            evidence.append(f"possible ESP32 (score={esp_score})")

        # Mesh-Lite vendor IE with layer info
        layer = node.get("layer", -1)
        if layer >= 0:
            score += 30
            evidence.append(
                f"mesh-lite IE layer={layer} "
                f"children={node.get('child_count', '?')}")
        elif node.get("ie_subtype") is not None:
            score += 15
            evidence.append("Espressif vendor IE (unclassified)")

        # Dual-role confirmation (getattr guard for mock safety)
        dual_tracker = getattr(state, 'dual_role_tracker', {})
        dual = dual_tracker.get(bssid_upper, {})
        if dual.get("ap_seen") and dual.get("client_seen"):
            score += 20
            evidence.append(
                f"dual-role ({dual.get('ap_count', 0)} beacons + "
                f"{dual.get('client_count', 0)} data)")

        # Parent→child link established
        tree = getattr(state, 'mesh_lite_tree', {})
        has_parent = bssid_upper in tree.get("child_to_parent", {})
        has_children = bool(tree.get("parent_to_children", {}).get(bssid_upper))
        if has_parent:
            score += 10
            parent = tree["child_to_parent"][bssid_upper]
            evidence.append(f"parent={parent}")
        if has_children:
            score += 10
            children = tree["parent_to_children"][bssid_upper]
            evidence.append(f"{len(children)} children")

        # Re-parenting observed — very strong signal
        reparent_count = len(
            tree.get("reparent_history", {}).get(bssid_upper, []))
        if reparent_count > 0:
            score += 15
            evidence.append(f"{reparent_count} re-parent events")

    return min(score, 100), evidence


def get_mesh_lite_summary() -> dict[str, Any]:
    """Get summary of all detected ESP-Mesh-Lite activity for dashboard."""
    with state.lock:
        nodes = dict(getattr(state, 'mesh_lite_nodes', {}))
        topology = getattr(state, 'mesh_lite_topology', None)
        tree = dict(getattr(state, 'mesh_lite_tree', {}))

    if not nodes:
        return {"detected": False, "node_count": 0}

    roles = defaultdict(int)
    for bssid, _node in nodes.items():
        if topology and bssid in topology.get("nodes", {}):
            roles[topology["nodes"][bssid]["role"]] += 1
        else:
            roles["unknown"] += 1

    total_reparents = sum(
        len(events) for events in tree.get("reparent_history", {}).values()
    )

    return {
        "detected": True,
        "node_count": len(nodes),
        "roles": dict(roles),
        "is_rootless": topology["is_rootless"] if topology else None,
        "max_depth": topology["max_depth"] if topology else None,
        "total_reparent_events": total_reparents,
        "topology_timestamp": topology["timestamp"] if topology else None,
    }
