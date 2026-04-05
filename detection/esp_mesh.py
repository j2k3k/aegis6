"""Passive detection of Espressif ESP-Mesh-Lite deployments."""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from typing import Any, Optional
from scapy.layers.dot11 import Dot11Elt

from state import state

logger = logging.getLogger(__name__)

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

_ESPRESSIF_IE_OUI_BYTES = [
    b'\x18\xfe\x34', b'\xe0\x98\x06', b'\xcc\x50\xe3',
    b'\x24\x0a\xc4', b'\x30\xae\xa4',
]

_MESH_LITE_IE_SUBTYPES = {0x04, 0x05, 0x06}


def _iterate_ies(pkt: Any, max_iter: int = 100) -> list[tuple[int, bytes]]:
    """Extract all Information Elements from packet."""
    ies = []
    try:
        elt = pkt.getlayer(Dot11Elt)
    except Exception:
        return ies

    count = 0
    while elt and count < max_iter:
        count += 1
        try:
            eid = elt.ID if hasattr(elt, "ID") else -1
            info = elt.info if hasattr(elt, "info") else b""
            if not isinstance(eid, int) or not isinstance(info, (bytes, bytearray)):
                break
            ies.append((eid, bytes(info)))
            next_elt = elt.payload
            elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None
        except Exception:
            break

    return ies


def parse_phy_capabilities(pkt: Any) -> dict[str, Any]:
    """Extract HT/VHT/HE capabilities from beacon."""
    result = {
        "has_ht": False, "has_vht": False, "has_he": False,
        "ht_cap": 0, "ht_info": b"", "channel_width_set": 0,
    }

    for eid, info in _iterate_ies(pkt):
        if eid == 45 and len(info) >= 2:
            result["has_ht"] = True
            result["ht_cap"] = int.from_bytes(info[:2], 'little')
            result["ht_info"] = info
            result["channel_width_set"] = (result["ht_cap"] >> 1) & 1
        elif eid == 191 and len(info) >= 4:
            result["has_vht"] = True
        elif eid == 255 and len(info) >= 1 and info[0] == 35:
            result["has_he"] = True

    return result


def is_espressif_oui(mac: str) -> bool:
    """Check if MAC address has Espressif OUI."""
    oui = mac.upper().replace("-", ":")[:8]
    return oui in _ESPRESSIF_OUIS


def score_esp32_fingerprint(bssid: str, phy: dict[str, Any]) -> tuple[int, str]:
    """Score likelihood of ESP32 based on PHY capabilities (0-100)."""
    score = 0
    evidence = []

    if is_espressif_oui(bssid):
        score += 40
        evidence.append("Espressif OUI")

    if phy["has_ht"] and not phy["has_vht"] and not phy["has_he"]:
        score += 35
        evidence.append("HT-only (no VHT/HE)")
    elif phy["has_ht"] and not phy["has_vht"]:
        score += 20
        evidence.append("HT+HE (no VHT)")

    if phy["has_ht"] and phy["channel_width_set"] == 0:
        score += 15
        evidence.append("20MHz-only")

    if not phy["has_ht"]:
        score = max(0, score - 20)

    return min(score, 100), ", ".join(evidence) if evidence else ""


def parse_mesh_lite_vendor_ie(pkt: Any) -> Optional[dict[str, Any]]:
    """Parse ESP-Mesh-Lite vendor IE (Element ID 221) from beacon."""
    for eid, info in _iterate_ies(pkt):
        if eid == 221 and len(info) >= 7:
            oui = info[:3]
            if oui in _ESPRESSIF_IE_OUI_BYTES:
                subtype = info[3]

                if subtype in _MESH_LITE_IE_SUBTYPES and len(info) >= 7:
                    version, layer, child_count = info[4], info[5], info[6]
                    max_children = info[7] if len(info) > 7 else 0

                    mesh_ssid = ""
                    if len(info) > 8:
                        ssid_len = info[8]
                        if len(info) > 9 + ssid_len:
                            mesh_ssid = info[9:9+ssid_len].decode('utf-8', errors='replace')

                    return {
                        "oui": oui.hex(), "subtype": subtype, "version": version,
                        "layer": layer, "child_count": child_count,
                        "max_children": max_children, "mesh_ssid": mesh_ssid,
                        "raw_ie": bytes(info),
                    }

                elif len(info) >= 5:
                    return {
                        "oui": oui.hex(), "subtype": subtype,
                        "version": info[4] if len(info) > 4 else 0,
                        "layer": -1, "child_count": -1, "max_children": -1,
                        "mesh_ssid": "", "raw_ie": bytes(info),
                    }

    return None


def track_mesh_association(src: str, dst: str, bssid: str,
                           to_ds: int, from_ds: int,
                           timestamp: float) -> None:
    """Track parent->child relationships from data frame addressing."""
    if not src or not bssid:
        return

    src_upper = src.upper()
    bssid_upper = bssid.upper()

    if src_upper == bssid_upper:
        return

    with state.lock:
        ml_tree = getattr(state, 'mesh_lite_tree', None)
        if ml_tree is None:
            return

        if to_ds == 1 and from_ds == 0:
            dual_tracker = getattr(state, 'dual_role_tracker', {})
            if src_upper in dual_tracker or src_upper in getattr(state, 'mesh_lite_nodes', {}):
                _record_parent_child(bssid_upper, src_upper, timestamp)
        elif to_ds == 1 and from_ds == 1 and src_upper != bssid_upper:
            _record_parent_child(bssid_upper, src_upper, timestamp)


def _record_parent_child(parent: str, child: str, timestamp: float) -> None:
    """Record a parent->child mesh link. Caller must hold state.lock."""
    tree = getattr(state, 'mesh_lite_tree', None)
    if tree is None:
        return

    old_parent = tree.get("child_to_parent", {}).get(child)

    for key in ["child_to_parent", "link_timestamps", "reparent_history"]:
        if key not in tree:
            tree[key] = defaultdict(list) if key == "reparent_history" else {}
    if "parent_to_children" not in tree:
        tree["parent_to_children"] = defaultdict(set)

    if old_parent and old_parent != parent:
        tree["reparent_history"][child].append({
            "from_parent": old_parent, "to_parent": parent, "timestamp": timestamp,
        })
        if old_parent in tree["parent_to_children"]:
            tree["parent_to_children"][old_parent].discard(child)
        logger.info(f"ESP-Mesh re-parent: {child} moved from {old_parent} -> {parent}")

    tree["child_to_parent"][child] = parent
    tree["parent_to_children"][parent].add(child)
    tree["link_timestamps"][(parent, child)] = timestamp


def track_disassoc_event(src: str, dst: str, reason: int,
                         timestamp: float, frame_subtype: int) -> None:
    """Track deauth/disassoc events for re-parenting correlation."""
    src_upper = src.upper() if src else ""
    dst_upper = dst.upper() if dst else ""

    with state.lock:
        tree = getattr(state, 'mesh_lite_tree', None)
        if tree is None:
            return
        if "disassoc_events" not in tree:
            tree["disassoc_events"] = deque(maxlen=500)
        tree["disassoc_events"].append({
            "src": src_upper, "dst": dst_upper, "reason": reason,
            "subtype": frame_subtype, "timestamp": timestamp,
        })


def check_reparenting(bssid: str, timestamp: float) -> Optional[str]:
    """Check if a device has re-parented recently (within 5 minutes)."""
    with state.lock:
        tree = getattr(state, 'mesh_lite_tree', {})
        history = tree.get("reparent_history", {}).get(bssid, [])

        if not history:
            return None

        cutoff = timestamp - 300
        recent = [e for e in history if e["timestamp"] >= cutoff]

        if not recent:
            return None

        latest = recent[-1]
        return (
            f"Mesh re-parenting detected: {bssid} switched parent "
            f"from {latest['from_parent']} -> {latest['to_parent']} "
            f"({len(recent)} re-parent events in 5min) — self-healing mesh topology"
        )


def record_mesh_lite_beacon(bssid: str, pkt: Any, timestamp: float,
                             phy: dict[str, Any]) -> Optional[str]:
    """Process beacon for ESP-Mesh-Lite indicators."""
    bssid_upper = bssid.upper()

    vie = parse_mesh_lite_vendor_ie(pkt)
    esp_score, esp_evidence = score_esp32_fingerprint(bssid, phy)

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

    with state.lock:
        dual_tracker = getattr(state, 'dual_role_tracker', {})
        dual_entry = dual_tracker.get(bssid_upper, {})
        if dual_entry.get("ap_seen") and dual_entry.get("client_seen"):
            evidence_parts.append("dual-role (SoftAP+STA)")
            if esp_score >= 40:
                is_mesh_lite = True

        if not is_mesh_lite:
            return None

        ml_nodes = getattr(state, 'mesh_lite_nodes', None)
        if ml_nodes is None:
            return None

        node = ml_nodes.get(bssid_upper, {})
        node.update({
            "bssid": bssid_upper, "last_seen": timestamp,
            "esp32_score": esp_score, "esp32_evidence": esp_evidence,
            "phy": {
                "has_ht": phy["has_ht"], "has_vht": phy["has_vht"],
                "has_he": phy["has_he"],
            },
            "evidence": evidence_parts,
        })

        if vie:
            node.update({
                "layer": vie["layer"], "child_count": vie["child_count"],
                "max_children": vie["max_children"], "mesh_ssid": vie["mesh_ssid"],
                "ie_version": vie["version"], "ie_subtype": vie["subtype"],
            })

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


def _infer_layer(bssid: str, child_to_parent: dict[str, str]) -> int:
    """Infer layer depth by walking up the parent chain."""
    depth = 0
    current = bssid
    visited = set()
    while current in child_to_parent and depth < 10:
        if current in visited:
            break
        visited.add(current)
        current = child_to_parent[current]
        depth += 1
    return depth


def reconstruct_mesh_topology(timestamp: float) -> Optional[dict[str, Any]]:
    """Reconstruct the full ESP-Mesh-Lite tree topology."""
    with state.lock:
        nodes_data = dict(getattr(state, 'mesh_lite_nodes', {}))
        raw_tree = getattr(state, 'mesh_lite_tree', {})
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

    for bssid, node in nodes_data.items():
        layer = node.get("layer", -1)
        children = list(parent_to_children.get(bssid, set()))
        parent = child_to_parent.get(bssid)
        is_dual = (bssid in dual_roles and
                   dual_roles[bssid].get("ap_seen") and
                   dual_roles[bssid].get("client_seen"))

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
            "parent": parent, "children": children,
            "child_count": node.get("child_count", len(children)),
            "esp32_score": node.get("esp32_score", 0),
            "reparent_count": reparent_count,
            "evidence": node.get("evidence", []),
        }

        if parent:
            edges.append({"parent": parent, "child": bssid, "type": "primary"})

    roots = [b for b, n in topology_nodes.items() if n["role"] == "root"]
    relays = [b for b, n in topology_nodes.items() if n["role"] == "relay"]
    is_rootless = len(roots) == 0 and len(relays) >= 2

    if is_rootless:
        for _bssid, node in topology_nodes.items():
            if node["role"] == "relay" and node["parent"] is None:
                node["layer"] = 1

    max_depth = max((n["layer"] for n in topology_nodes.values()
                     if n["layer"] >= 0), default=0)

    total_reparents = sum(n["reparent_count"] for n in topology_nodes.values())

    evidence_parts = [
        f"{len(topology_nodes)} nodes", f"max depth={max_depth}",
        f"{'rootless' if is_rootless else 'rooted'}",
    ]
    if total_reparents > 0:
        evidence_parts.append(f"{total_reparents} re-parent events (self-healing)")
    if relays:
        evidence_parts.append(f"{len(relays)} relay nodes (SoftAP+STA)")

    topology = {
        "timestamp": timestamp, "node_count": len(topology_nodes),
        "max_depth": max_depth, "is_rootless": is_rootless,
        "nodes": topology_nodes, "edges": edges,
        "evidence_summary": "; ".join(evidence_parts),
    }

    try:
        with state.lock:
            state.mesh_lite_topology = topology
    except AttributeError as e:
        logger.debug(f"Failed to store mesh_lite_topology in state: {e}")

    return topology


def score_esp_mesh_lite(bssid: str, timestamp: float) -> tuple[int, list[str]]:
    """Composite ESP-Mesh-Lite detection score (0-100)."""
    score = 0
    evidence = []
    bssid_upper = bssid.upper()

    with state.lock:
        ml_nodes = getattr(state, 'mesh_lite_nodes', None)
        if not ml_nodes:
            return 0, []

        node = ml_nodes.get(bssid_upper)
        if not node:
            return 0, []

        esp_score = node.get("esp32_score", 0)
        if esp_score >= 60:
            score += 25
            evidence.append(f"ESP32 hw ({node.get('esp32_evidence', '')})")
        elif esp_score >= 40:
            score += 10
            evidence.append(f"possible ESP32 (score={esp_score})")

        layer = node.get("layer", -1)
        if layer >= 0:
            score += 30
            evidence.append(
                f"mesh-lite IE layer={layer} "
                f"children={node.get('child_count', '?')}")
        elif node.get("ie_subtype") is not None:
            score += 15
            evidence.append("Espressif vendor IE (unclassified)")

        dual_tracker = getattr(state, 'dual_role_tracker', {})
        dual = dual_tracker.get(bssid_upper, {})
        if dual.get("ap_seen") and dual.get("client_seen"):
            score += 20
            evidence.append(
                f"dual-role ({dual.get('ap_count', 0)} beacons + "
                f"{dual.get('client_count', 0)} data)")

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

        reparent_count = len(tree.get("reparent_history", {}).get(bssid_upper, []))
        if reparent_count > 0:
            score += 15
            evidence.append(f"{reparent_count} re-parent events")

    return min(score, 100), evidence


def get_mesh_lite_summary() -> dict[str, Any]:
    """Get summary of all detected ESP-Mesh-Lite activity."""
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
        "detected": True, "node_count": len(nodes), "roles": dict(roles),
        "is_rootless": topology["is_rootless"] if topology else None,
        "max_depth": topology["max_depth"] if topology else None,
        "total_reparent_events": total_reparents,
        "topology_timestamp": topology["timestamp"] if topology else None,
    }
