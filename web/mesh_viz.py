"""
Optional mesh visualization API endpoints.

Provides rich data for the React mesh topology dashboard.
Register with: register_mesh_viz(app)
"""
import time
import logging
from copy import deepcopy
from flask import jsonify

from state import state
from config import CONFIG
from web.middleware import require_confirmation
from web.responses import json_error
from analysis import (
    _get_oui_prefix,
)

logger = logging.getLogger(__name__)


def _require_mesh_viz_enabled(fn):
    """Return 403 if mesh_viz_enabled is false, so the disable flag is enforced."""
    import functools
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not CONFIG.get("mesh_viz_enabled", False):
            return json_error("Mesh visualization is disabled", 403)
        return fn(*args, **kwargs)
    return wrapper


@_require_mesh_viz_enabled
def mesh_viz_topology():
    """
    Return nodes and edges for the mesh topology graph.
    Nodes: devices with mesh indicators.
    Edges: OUI cluster links, dual-role connections, relay paths,
           sustained flows, IE fingerprint clusters.
    """
    now = time.time()
    nodes = {}
    edges = []

    with state.lock:
        # ── Collect nodes from various trackers ──────────────
        # Vendor cluster devices
        for oui, cluster in state.vendor_cluster_tracker.items():
            for mac in cluster["macs"]:
                if mac not in nodes:
                    dev = state.device_history.get(mac)
                    nodes[mac] = _build_node(mac, dev, now)
                nodes[mac]["indicators"].append("oui_cluster")
                nodes[mac]["oui"] = oui
                nodes[mac]["vendor"] = cluster.get("vendor") or "unknown"
                nodes[mac]["known_mesh"] = cluster.get("known_mesh", False)

        # Dual-role devices
        for mac, dr in state.dual_role_tracker.items():
            if dr["ap_seen"] and dr["client_seen"]:
                if mac not in nodes:
                    dev = state.device_history.get(mac)
                    nodes[mac] = _build_node(mac, dev, now)
                nodes[mac]["indicators"].append("dual_role")
                nodes[mac]["ap_count"] = dr["ap_count"]
                nodes[mac]["client_count"] = dr["client_count"]

        # Broadcast relay devices
        for mac, frames in state.broadcast_relay_tracker.items():
            if len(frames) >= 10:
                recent = [(t, bc, sz) for t, bc, sz in frames
                          if now - t < 60]
                bc = sum(1 for _, b, _ in recent if b)
                uc = len(recent) - bc
                if bc >= 5 and uc >= 5:
                    if mac not in nodes:
                        dev = state.device_history.get(mac)
                        nodes[mac] = _build_node(mac, dev, now)
                    nodes[mac]["indicators"].append("broadcast_relay")
                    nodes[mac]["bc_count"] = bc
                    nodes[mac]["uc_count"] = uc

        # Suspicion tracker
        for mac, susp in state.suspicion_tracker.items():
            if mac in nodes:
                nodes[mac]["suspicion"] = {
                    "score": susp["score"],
                    "reasons": list(susp["reasons"]),
                    "first_flagged": susp["first_flagged"],
                }

        # Detection hits
        for mac, hits in state.detection_hits.items():
            if mac in nodes:
                nodes[mac]["detection_hits"] = {
                    dt: ts for dt, ts in hits.items()
                    if now - ts < 300
                }

        # ── Build edges ──────────────────────────────────────

        # OUI cluster edges (same OUI = connected)
        for oui, cluster in state.vendor_cluster_tracker.items():
            macs = sorted(cluster["macs"])
            for i in range(len(macs)):
                for j in range(i + 1, len(macs)):
                    edges.append({
                        "source": macs[i], "target": macs[j],
                        "type": "oui_cluster",
                        "label": f"OUI {oui}",
                    })

        # Sustained flow edges
        for (src, dst), frames in state.sustained_flow_tracker.items():
            if len(frames) >= 20:
                recent = [(t, sz) for t, sz in frames if now - t < 60]
                if len(recent) >= 10:
                    dur = recent[-1][0] - recent[0][0]
                    if dur > 5:
                        rate = len(recent) / dur
                        if src not in nodes:
                            dev = state.device_history.get(src)
                            nodes[src] = _build_node(src, dev, now)
                        if dst not in nodes:
                            dev = state.device_history.get(dst)
                            nodes[dst] = _build_node(dst, dev, now)
                        edges.append({
                            "source": src, "target": dst,
                            "type": "sustained_flow",
                            "label": f"{rate:.1f} fps",
                            "rate": round(rate, 1),
                        })

        # IE fingerprint cluster edges
        for _cluster_id, members in state.mac_clusters.items():
            if len(members) < 2:
                continue
            member_list = sorted(members)
            # Only include clusters with suspicious members
            suspicious = [m for m in member_list
                          if m in state.hidden_ssid_map
                          or m in state.dual_role_tracker
                          or m in state.broadcast_relay_tracker]
            if len(suspicious) >= 2:
                for i in range(len(suspicious)):
                    for j in range(i + 1, len(suspicious)):
                        if suspicious[i] not in nodes:
                            dev = state.device_history.get(suspicious[i])
                            nodes[suspicious[i]] = _build_node(
                                suspicious[i], dev, now)
                        if suspicious[j] not in nodes:
                            dev = state.device_history.get(suspicious[j])
                            nodes[suspicious[j]] = _build_node(
                                suspicious[j], dev, now)
                        edges.append({
                            "source": suspicious[i],
                            "target": suspicious[j],
                            "type": "fingerprint_cluster",
                            "label": "same IE fingerprint",
                        })

        # Timing chain edges
        for chain in state.detected_chains:
            devices = chain.get("devices", [])
            corr = chain.get("correlation_score", 0)
            for i in range(len(devices) - 1):
                if devices[i] in nodes or devices[i + 1] in nodes:
                    for d in devices:
                        if d not in nodes:
                            dev = state.device_history.get(d)
                            nodes[d] = _build_node(d, dev, now)
                    edges.append({
                        "source": devices[i],
                        "target": devices[i + 1],
                        "type": "timing_chain",
                        "label": f"r={corr:.2f}",
                    })

    return jsonify({
        "nodes": list(nodes.values()),
        "edges": edges,
        "timestamp": now,
    })


@_require_mesh_viz_enabled
def mesh_viz_timeline():
    """
    Return detection events over time for the timeline chart.
    Groups by detection type with timestamps.
    """
    now = time.time()
    window = float(CONFIG.get("viz_timeline_window", 3600))
    cutoff = now - window
    events = []

    with state.lock:
        # Recent alerts
        for alert in state.recent_alerts:
            ts = alert.timestamp if hasattr(alert, 'timestamp') else 0
            if ts < cutoff:
                continue
            events.append({
                "timestamp": ts,
                "type": alert.anomaly_type,
                "severity": alert.severity,
                "bssid": alert.bssid,
                "details": alert.details[:200],
            })

        # Near-miss history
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

        # Suspicion flag events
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
    """
    Return per-device scoring breakdown for the scoring panel.
    Shows which rules contributed how many points.
    """
    now = time.time()
    devices = []

    with state.lock:
        # Build score breakdown for every tracked suspicious device
        candidates = set()
        for mac in state.suspicion_tracker:
            candidates.add(mac)
        for mac in state.dual_role_tracker:
            candidates.add(mac)
        for _oui, cl in state.vendor_cluster_tracker.items():
            if len(cl["macs"]) >= 2:
                candidates.update(cl["macs"])
        for mac in state.broadcast_relay_tracker:
            candidates.add(mac)

        from detection.mesh import _is_authorized_inline
        for mac in candidates:
            if _is_authorized_inline(mac):
                continue
            dev = state.device_history.get(mac)
            breakdown = {}

            # Hidden SSID
            if mac in state.hidden_ssid_map:
                breakdown["hidden_ssid"] = 25

            # WiFi 6
            if dev and getattr(dev, 'he_capable', False):
                breakdown["wifi6_he"] = 20

            # OUI cluster
            oui = _get_oui_prefix(mac)
            cl = state.vendor_cluster_tracker.get(oui)
            if cl and len(cl["macs"]) >= 2:
                breakdown["oui_cluster"] = 25
                if cl.get("known_mesh"):
                    breakdown["known_mesh_oui"] = 10
                if len(cl["macs"]) >= 3:
                    breakdown["3plus_topology"] = 15

            # Vendor IEs
            vie = state.esp_vendor_ies.get(mac)
            if vie:
                from analysis import _KNOWN_MESH_IE_OUIS
                known = any(
                    bytes.fromhex(oh) in _KNOWN_MESH_IE_OUIS
                    for oh, _ in vie if len(oh) == 6
                )
                breakdown["vendor_ie"] = 25 if known else 20

            # Broadcast relay
            frames = state.broadcast_relay_tracker.get(mac)
            if frames and len(frames) >= 10:
                recent = [(t, bc, sz) for t, bc, sz in frames
                          if now - t < 60]
                if len(recent) >= 10:
                    bc = sum(1 for _, b, _ in recent if b)
                    uc = len(recent) - bc
                    if bc >= 5 and uc >= 5:
                        breakdown["broadcast_relay"] = 25

            # Dual role
            dr = state.dual_role_tracker.get(mac)
            if dr and dr["ap_seen"] and dr["client_seen"]:
                if dr["ap_count"] >= 3 and dr["client_count"] >= 3:
                    breakdown["dual_role"] = 30

            # Sustained flow
            for pair, fl in state.sustained_flow_tracker.items():
                if pair[0] == mac and len(fl) >= 50:
                    breakdown["sustained_flow"] = 20
                    break

            # IE fingerprint cluster
            for _cid, members in state.mac_clusters.items():
                if mac in members and len(members) >= 2:
                    hidden = sum(1 for m in members
                                 if m in state.hidden_ssid_map)
                    if hidden >= 2:
                        breakdown["ie_fp_cluster"] = 20
                    break

            # Suspicion bonus
            susp = state.suspicion_tracker.get(mac)
            if susp:
                bonus = min(len(susp["reasons"]) * 5, 20)
                if bonus > 0:
                    breakdown["suspicion_bonus"] = bonus

            # Cross-detection
            hits = state.detection_hits.get(mac)
            if hits:
                recent_types = [dt for dt, ts in hits.items()
                                if now - ts < 300]
                if len(recent_types) >= 2:
                    breakdown["cross_detection"] = len(recent_types) * 5

            total = sum(breakdown.values())
            if total > 0:
                devices.append({
                    "mac": mac,
                    "total_score": total,
                    "threshold": CONFIG.get("rogue_mesh_threshold", 50),
                    "triggered": total >= CONFIG.get(
                        "rogue_mesh_threshold", 50),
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
        "reason": None if enabled else "Mesh Viz is installed but not enabled",
    })


@require_confirmation
def mesh_viz_enable():
    """Enable or disable mesh visualization."""
    from flask import request as req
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


def register_mesh_viz(app):
    """Register mesh visualization API routes. Call from dashboard setup."""
    app.add_url_rule("/api/mesh/viz/topology", "mesh_viz_topology",
                     mesh_viz_topology, methods=["GET"])
    app.add_url_rule("/api/mesh/viz/timeline", "mesh_viz_timeline",
                     mesh_viz_timeline, methods=["GET"])
    app.add_url_rule("/api/mesh/viz/scores", "mesh_viz_scores",
                     mesh_viz_scores, methods=["GET"])
    app.add_url_rule("/api/mesh/viz/status", "mesh_viz_status",
                     mesh_viz_status, methods=["GET"])
    app.add_url_rule("/api/mesh/viz/enable", "mesh_viz_enable",
                     mesh_viz_enable, methods=["POST"])
    app.add_url_rule("/api/mesh/esp-lite", "mesh_esp_lite_topology",
                     mesh_esp_lite_topology, methods=["GET"])
    logger.debug("Mesh visualization API endpoints registered")


@_require_mesh_viz_enabled
def mesh_esp_lite_topology():
    """Return ESP-Mesh-Lite detected topology for dashboard rendering."""
    from detection.esp_mesh import get_mesh_lite_summary, reconstruct_mesh_topology
    import time

    # Rebuild topology fresh
    with state.lock:
        has_nodes = bool(state.mesh_lite_nodes)
    if has_nodes:
        topo = reconstruct_mesh_topology(time.time())
    else:
        topo = None

    summary = get_mesh_lite_summary()

    return jsonify({
        "summary": summary,
        "topology": topo,
    })


def _build_node(mac, dev, now):
    """Build a topology node dict for a device."""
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
        node["is_hidden"] = bool(
            getattr(dev, 'last_ssid', '') in ('', '<HIDDEN>'))
        node["he_capable"] = getattr(dev, 'he_capable', False)
        sigs = getattr(dev, 'signal_history', [])
        node["signal_dbm"] = sigs[-1] if sigs else -100
        node["last_seen"] = getattr(dev, 'last_seen', 0)
        node["age_sec"] = round(now - node["last_seen"], 1)
        node["ssid"] = getattr(dev, 'last_ssid', '') or "<hidden>"
        node["vendor_name"] = getattr(dev, 'vendor', '') or ""
        node["security"] = getattr(dev, 'security', '') or ""
    # Note: caller must hold state.lock already
    from detection.mesh import _is_authorized_inline
    node["authorized"] = _is_authorized_inline(mac)
    return node
