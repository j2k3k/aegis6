"""Mesh visualization API endpoints for topology, timeline, and scoring."""
import time
import logging
from copy import deepcopy
from flask import jsonify, request as req

from state import state
from config import CONFIG
from web.middleware import require_confirmation
from web.responses import json_error
from analysis import _get_oui_prefix

logger = logging.getLogger(__name__)


def _require_mesh_viz_enabled(fn):
    """Return 403 if mesh_viz_enabled is false."""
    import functools
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not CONFIG.get("mesh_viz_enabled", False):
            return json_error("Mesh visualization is disabled", 403)
        return fn(*args, **kwargs)
    return wrapper


def _build_node(mac, dev, now):
    """Build topology node dict for a device."""
    node = {
        "id": mac,
        "indicators": [],
        "is_hidden": False,
        "he_capable": False,
        "signal_dbm": -100,
        "last_seen": 0,
        "age_sec": 0,
        "authorized": False,
    }
    if dev:
        sigs = getattr(dev, 'signal_history', [])
        node.update({
            "is_hidden": getattr(dev, 'last_ssid', '') in ('', '<HIDDEN>'),
            "he_capable": getattr(dev, 'he_capable', False),
            "signal_dbm": sigs[-1] if sigs else -100,
            "last_seen": getattr(dev, 'last_seen', 0),
            "ssid": getattr(dev, 'last_ssid', '') or "<hidden>",
            "vendor_name": getattr(dev, 'vendor', '') or "",
            "security": getattr(dev, 'security', '') or "",
        })
        node["age_sec"] = round(now - node["last_seen"], 1)
    from detection.mesh import _is_authorized_inline
    node["authorized"] = _is_authorized_inline(mac)
    return node


def _compute_gateway_scores(nodes: dict, edges: list) -> dict:
    """Score each node's likelihood of being a mesh gateway (0.0-1.0).

    Heuristic: peer_ratio * 0.4 + signal_rank * 0.3 + is_ap * 0.2 + channel_diversity * 0.1

    ESP-Mesh-Lite override: if state has a known root node, it gets score 1.0.
    """
    if not nodes:
        return {}

    # Count peers per node from edges
    peer_count = {}
    for edge in edges:
        for mac in (edge["source"], edge["target"]):
            peer_count[mac] = peer_count.get(mac, 0) + 1

    max_peers = max(peer_count.values(), default=1)

    # Signal strength ranking (stronger = more likely gateway)
    signals = {mac: n.get("signal_dbm", -100) for mac, n in nodes.items()}
    sorted_by_signal = sorted(signals.keys(), key=lambda m: signals[m], reverse=True)
    signal_ranks = {mac: i for i, mac in enumerate(sorted_by_signal)}
    n_nodes = len(nodes) or 1

    # Channel diversity from edges
    node_channels = {}
    for edge in edges:
        etype = edge.get("type", "")
        for mac in (edge["source"], edge["target"]):
            if mac not in node_channels:
                node_channels[mac] = set()
            node_channels[mac].add(etype)

    scores = {}
    for mac, node in nodes.items():
        peers = peer_count.get(mac, 0)
        peer_ratio = peers / max_peers if max_peers > 0 else 0

        rank = signal_ranks.get(mac, n_nodes - 1)
        signal_rank = 1.0 - (rank / n_nodes)

        is_ap = 1.0 if not node.get("is_hidden", False) and node.get("he_capable", False) else 0.0

        ch_types = node_channels.get(mac, set())
        channel_div = min(1.0, len(ch_types) / 3.0)

        gw = (peer_ratio * 0.4 + signal_rank * 0.3 + is_ap * 0.2 + channel_div * 0.1)
        scores[mac] = round(gw, 3)

    # ESP-Mesh-Lite override: root node = definite gateway
    with state.lock:
        for node_id, ml_node in getattr(state, 'mesh_lite_nodes', {}).items():
            root_mac = ml_node.get("root_mac")
            if root_mac and root_mac in scores:
                scores[root_mac] = 1.0

    return scores


@_require_mesh_viz_enabled
def mesh_viz_topology():
    """Return nodes and edges for mesh topology graph."""
    now = time.time()
    nodes = {}
    edges = []

    with state.lock:
        # Collect nodes from trackers
        for oui, cluster in state.vendor_cluster_tracker.items():
            for mac in cluster["macs"]:
                if mac not in nodes:
                    nodes[mac] = _build_node(mac, state.device_history.get(mac), now)
                nodes[mac].update({
                    "indicators": nodes[mac]["indicators"] + ["oui_cluster"],
                    "oui": oui,
                    "vendor": cluster.get("vendor") or "unknown",
                    "known_mesh": cluster.get("known_mesh", False),
                })

        for mac, dr in state.dual_role_tracker.items():
            if dr["ap_seen"] and dr["client_seen"]:
                if mac not in nodes:
                    nodes[mac] = _build_node(mac, state.device_history.get(mac), now)
                nodes[mac].update({
                    "indicators": nodes[mac]["indicators"] + ["dual_role"],
                    "ap_count": dr["ap_count"],
                    "client_count": dr["client_count"],
                })

        for mac, frames in state.broadcast_relay_tracker.items():
            if len(frames) >= 10:
                recent = [(t, bc, sz) for t, bc, sz in frames if now - t < 60]
                bc = sum(1 for _, b, _ in recent if b)
                uc = len(recent) - bc
                if bc >= 5 and uc >= 5:
                    if mac not in nodes:
                        nodes[mac] = _build_node(mac, state.device_history.get(mac), now)
                    nodes[mac].update({
                        "indicators": nodes[mac]["indicators"] + ["broadcast_relay"],
                        "bc_count": bc,
                        "uc_count": uc,
                    })

        for mac, susp in state.suspicion_tracker.items():
            if mac in nodes:
                nodes[mac]["suspicion"] = {
                    "score": susp["score"],
                    "reasons": list(susp["reasons"]),
                    "first_flagged": susp["first_flagged"],
                }

        for mac, hits in state.detection_hits.items():
            if mac in nodes:
                nodes[mac]["detection_hits"] = {dt: ts for dt, ts in hits.items() if now - ts < 300}

        # Build edges — each edge carries a confidence score [0.0-1.0]
        for oui, cluster in state.vendor_cluster_tracker.items():
            macs = sorted(cluster["macs"])
            is_known = cluster.get("known_mesh", False)
            conf = 0.8 if is_known else 0.6
            for i in range(len(macs)):
                for j in range(i + 1, len(macs)):
                    edges.append({
                        "source": macs[i], "target": macs[j],
                        "type": "oui_cluster", "label": f"OUI {oui}",
                        "confidence": conf,
                    })

        for (src, dst), frames in state.sustained_flow_tracker.items():
            if len(frames) >= 20:
                recent = [(t, sz) for t, sz in frames if now - t < 60]
                if len(recent) >= 10:
                    dur = recent[-1][0] - recent[0][0]
                    if dur > 5:
                        rate = len(recent) / dur
                        conf = min(1.0, len(recent) / 50)
                        for mac in (src, dst):
                            if mac not in nodes:
                                nodes[mac] = _build_node(mac, state.device_history.get(mac), now)
                        edges.append({
                            "source": src, "target": dst, "type": "sustained_flow",
                            "label": f"{rate:.1f} fps", "rate": round(rate, 1),
                            "confidence": round(conf, 2),
                        })

        for _cluster_id, members in state.mac_clusters.items():
            if len(members) < 2:
                continue
            member_list = sorted(members)
            suspicious = [m for m in member_list if m in state.hidden_ssid_map or m in state.dual_role_tracker or m in state.broadcast_relay_tracker]
            if len(suspicious) >= 2:
                for i in range(len(suspicious)):
                    for j in range(i + 1, len(suspicious)):
                        for m in (suspicious[i], suspicious[j]):
                            if m not in nodes:
                                nodes[m] = _build_node(m, state.device_history.get(m), now)
                        edges.append({
                            "source": suspicious[i], "target": suspicious[j],
                            "type": "fingerprint_cluster", "label": "same IE fingerprint",
                            "confidence": 0.7,
                        })

        for chain in state.detected_chains:
            devices = chain.get("devices", [])
            corr = chain.get("correlation_score", 0)
            if any(d in nodes or d in nodes for d in devices[:-1] + devices[1:]):
                for d in devices:
                    if d not in nodes:
                        nodes[d] = _build_node(d, state.device_history.get(d), now)
                for i in range(len(devices) - 1):
                    edges.append({
                        "source": devices[i], "target": devices[i + 1],
                        "type": "timing_chain", "label": f"r={corr:.2f}",
                        "confidence": round(corr, 2),
                    })

        # Compute gateway scores for all topology nodes
        gateway_scores = _compute_gateway_scores(nodes, edges)

    # Merge gateway scores into node dicts
    for mac, gw in gateway_scores.items():
        if mac in nodes:
            nodes[mac]["gateway_score"] = gw

    return jsonify({"nodes": list(nodes.values()), "edges": edges, "timestamp": now})


@_require_mesh_viz_enabled
def mesh_viz_timeline():
    """Return detection events over time for timeline chart."""
    now = time.time()
    window = float(CONFIG.get("viz_timeline_window", 3600))
    cutoff = now - window
    events = []

    with state.lock:
        for alert in state.recent_alerts:
            ts = getattr(alert, 'timestamp', 0)
            if ts >= cutoff:
                events.append({
                    "timestamp": ts,
                    "type": alert.anomaly_type,
                    "severity": alert.severity,
                    "bssid": alert.bssid,
                    "details": alert.details[:200],
                })

        for mac, misses in state.near_miss_tracker.items():
            for ts, score in misses:
                if ts >= cutoff:
                    events.append({
                        "timestamp": ts,
                        "type": "NEAR_MISS",
                        "severity": "INFO",
                        "bssid": mac,
                        "details": f"Score {score}",
                    })

        for mac, susp in state.suspicion_tracker.items():
            if susp["last_flagged"] >= cutoff:
                events.append({
                    "timestamp": susp["last_flagged"],
                    "type": "SUSPICION_FLAG",
                    "severity": "MEDIUM",
                    "bssid": mac,
                    "details": ", ".join(susp["reasons"]),
                })

    events.sort(key=lambda e: e["timestamp"])
    return jsonify({"events": events, "window_sec": window})


@_require_mesh_viz_enabled
def mesh_viz_scores():
    """Return per-device scoring breakdown for scoring panel."""
    now = time.time()
    devices = []

    with state.lock:
        candidates = set()
        candidates.update(state.suspicion_tracker.keys())
        candidates.update(state.dual_role_tracker.keys())
        candidates.update(mac for _, cl in state.vendor_cluster_tracker.items() if len(cl["macs"]) >= 2 for mac in cl["macs"])
        candidates.update(state.broadcast_relay_tracker.keys())

        from detection.mesh import _is_authorized_inline
        for mac in candidates:
            if _is_authorized_inline(mac):
                continue
            dev = state.device_history.get(mac)
            breakdown = {}

            if mac in state.hidden_ssid_map:
                breakdown["hidden_ssid"] = 25

            if dev and getattr(dev, 'he_capable', False):
                breakdown["wifi6_he"] = 20

            oui = _get_oui_prefix(mac)
            cl = state.vendor_cluster_tracker.get(oui)
            if cl and len(cl["macs"]) >= 2:
                breakdown["oui_cluster"] = 25
                if cl.get("known_mesh"):
                    breakdown["known_mesh_oui"] = 10
                if len(cl["macs"]) >= 3:
                    breakdown["3plus_topology"] = 15

            vie = state.esp_vendor_ies.get(mac)
            if vie:
                from analysis import _KNOWN_MESH_IE_OUIS
                known = any(bytes.fromhex(oh) in _KNOWN_MESH_IE_OUIS for oh, _ in vie if len(oh) == 6)
                breakdown["vendor_ie"] = 25 if known else 20

            frames = state.broadcast_relay_tracker.get(mac)
            if frames and len(frames) >= 10:
                recent = [(t, bc, sz) for t, bc, sz in frames if now - t < 60]
                if len(recent) >= 10:
                    bc = sum(1 for _, b, _ in recent if b)
                    uc = len(recent) - bc
                    if bc >= 5 and uc >= 5:
                        breakdown["broadcast_relay"] = 25

            dr = state.dual_role_tracker.get(mac)
            if dr and dr["ap_seen"] and dr["client_seen"] and dr["ap_count"] >= 3 and dr["client_count"] >= 3:
                breakdown["dual_role"] = 30

            for pair, fl in state.sustained_flow_tracker.items():
                if pair[0] == mac and len(fl) >= 50:
                    breakdown["sustained_flow"] = 20
                    break

            for _cid, members in state.mac_clusters.items():
                if mac in members and len(members) >= 2:
                    hidden = sum(1 for m in members if m in state.hidden_ssid_map)
                    if hidden >= 2:
                        breakdown["ie_fp_cluster"] = 20
                    break

            susp = state.suspicion_tracker.get(mac)
            if susp:
                bonus = min(len(susp["reasons"]) * 5, 20)
                if bonus > 0:
                    breakdown["suspicion_bonus"] = bonus

            hits = state.detection_hits.get(mac)
            if hits:
                recent_types = [dt for dt, ts in hits.items() if now - ts < 300]
                if len(recent_types) >= 2:
                    breakdown["cross_detection"] = len(recent_types) * 5

            total = sum(breakdown.values())
            if total > 0:
                devices.append({
                    "mac": mac,
                    "total_score": total,
                    "threshold": CONFIG.get("rogue_mesh_threshold", 50),
                    "triggered": total >= CONFIG.get("rogue_mesh_threshold", 50),
                    "breakdown": breakdown,
                    "vendor": cl.get("vendor") if cl else None,
                    "known_mesh": cl.get("known_mesh") if cl else False,
                    "suspicion": {
                        "reasons": list(susp["reasons"]),
                        "score": susp["score"],
                    } if susp else None,
                })

        devices.sort(key=lambda d: d["total_score"], reverse=True)

    return jsonify({"devices": devices[:50], "timestamp": now})


def mesh_viz_status():
    """Check if mesh visualization is installed and enabled."""
    enabled = CONFIG.get("mesh_viz_enabled", False)
    return jsonify({
        "installed": True,
        "available": enabled,
        "reason": None if enabled else "Mesh Viz installed but not enabled",
    })


@require_confirmation
def mesh_viz_enable():
    """Enable or disable mesh visualization."""
    from config import get_user_overrides, restore_config_state, save_config
    data = req.get_json(silent=True) or {}
    enabled = bool(data.get("enabled", True))
    snapshot = deepcopy(CONFIG)
    user_overrides = get_user_overrides()
    CONFIG["mesh_viz_enabled"] = enabled
    if not save_config(CONFIG):
        restore_config_state(snapshot, user_overrides)
        return json_error("Failed to persist mesh visualization setting", 500)
    return jsonify({"mesh_viz_enabled": enabled})


@_require_mesh_viz_enabled
def mesh_esp_lite_topology():
    """Return ESP-Mesh-Lite detected topology for dashboard."""
    from detection.esp_mesh import get_mesh_lite_summary, reconstruct_mesh_topology

    with state.lock:
        has_nodes = bool(state.mesh_lite_nodes)
    topo = reconstruct_mesh_topology(time.time()) if has_nodes else None
    summary = get_mesh_lite_summary()
    return jsonify({"summary": summary, "topology": topo})


def register_mesh_viz(app):
    """Register mesh visualization API routes."""
    routes = [
        ("/api/mesh/viz/topology", mesh_viz_topology, ["GET"]),
        ("/api/mesh/viz/timeline", mesh_viz_timeline, ["GET"]),
        ("/api/mesh/viz/scores", mesh_viz_scores, ["GET"]),
        ("/api/mesh/viz/status", mesh_viz_status, ["GET"]),
        ("/api/mesh/viz/enable", mesh_viz_enable, ["POST"]),
        ("/api/mesh/esp-lite", mesh_esp_lite_topology, ["GET"]),
    ]
    for path, fn, methods in routes:
        app.add_url_rule(path, fn.__name__, fn, methods=methods)
    logger.debug("Mesh visualization API endpoints registered")
