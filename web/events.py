"""Aegis-6 Server-Sent Events (SSE) - Background emitter thread pushes real-time data to clients via /api/stream."""
import json
import time
import logging
import threading
from queue import Queue, Empty

from flask import Response

from state import state
from system_control import get_system_status
from database import db_read
from oui import get_vendor, resolve_vendor
from analysis import normalize_oui_prefix, serialize_device
from engines.risk_scoring import get_top_risks

logger = logging.getLogger(__name__)

_clients: list = []
_clients_lock = threading.Lock()

_ip_connection_count: dict = {}
MAX_CONNECTIONS_PER_IP = 4      # was 10 — typically only 1-2 tabs open per client
SSE_QUEUE_MAXSIZE = 100         # per-client SSE message queue depth
SSE_DEFAULT_QUERY_LIMIT = 50    # default LIMIT for SSE database queries
SSE_SIGNALS_QUERY_LIMIT = 100   # signals query is larger due to high volume
SSE_MAX_SSIDS_PER_PROBE = 10    # cap SSIDs shown per probe client
_last_hunt_telemetry_active = False

INTERVALS = {
    "status": 2.0, "devices": 3.0, "ble": 3.0, "alerts": 2.0, "signals": 5.0,
    "probes": 5.0, "chains": 5.0, "services": 10.0, "notes": 10.0,
    "agent_findings": 15.0, "p2p_sessions": 5.0, "risk_scores": 10.0,
    "airsnitch": 10.0, "mesh_status": 10.0, "identities": 10.0,
    "live_alerts": 5.0, "channel_stats": 15.0, "hunt_telemetry": 0.5,
    "cross_protocol": 10.0, "attack_chains": 5.0, "probe_intel": 10.0,
    "ble_clusters": 10.0, "autoencoder": 30.0, "adversarial": 15.0,
    "rsn_changes": 10.0, "deauth_baselines": 30.0, "btrpa_live": 3.0,
    "rpa_resolutions": 10.0, "investigations": 10.0,
}


def _broadcast(event: str, data):
    """Send SSE event to all connected clients, remove dead queues immediately."""
    # Serialize JSON outside the lock to avoid holding it during expensive work
    msg = f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
    # Copy-then-release: snapshot client list under lock, then push without it
    with _clients_lock:
        clients_snapshot = list(_clients)
    dead = []
    for q in clients_snapshot:
        try:
            q.put_nowait(msg)
        except Exception:
            dead.append(q)
    if dead:
        with _clients_lock:
            for q in dead:
                try:
                    _clients.remove(q)
                except ValueError:
                    pass


def register_sse(app):
    """Register the /api/stream SSE endpoint on the Flask app."""

    MAX_SSE_CLIENTS = 20  # was 50 — keep headroom for HTTP requests (32 Waitress threads)

    @app.route("/api/stream")
    def sse_stream():
        from flask import request as flask_request, jsonify as _jf

        client_ip = flask_request.remote_addr

        with _clients_lock:
            if len(_clients) >= MAX_SSE_CLIENTS:
                return _jf({"error": "Too many SSE connections"}), 429

            ip_count = _ip_connection_count.get(client_ip, 0)
            if ip_count >= MAX_CONNECTIONS_PER_IP:
                logger.warning(f"Per-IP SSE limit exceeded for {client_ip} ({ip_count} connections)")
                return _jf({"error": "Too many connections from this IP"}), 429

            _ip_connection_count[client_ip] = ip_count + 1

        q = Queue(maxsize=SSE_QUEUE_MAXSIZE)
        with _clients_lock:
            _clients.append(q)

        def generate():
            try:
                yield f"event: status\ndata: {json.dumps(get_system_status(), default=str)}\n\n"
                while True:
                    try:
                        msg = q.get(timeout=30)
                        yield msg
                    except Empty:
                        yield ": keepalive\n\n"
            except GeneratorExit as e:
                logger.debug(f"SSE stream generator exit: {e}")
            finally:
                with _clients_lock:
                    if q in _clients:
                        _clients.remove(q)
                    if client_ip in _ip_connection_count:
                        _ip_connection_count[client_ip] -= 1
                        if _ip_connection_count[client_ip] <= 0:
                            del _ip_connection_count[client_ip]

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )


def _init_emission_timers():
    """Initialize last-emit time dict for all event types."""
    return {k: 0.0 for k in INTERVALS}


def _should_emit(event_type: str, now: float, last: dict) -> bool:
    """Check if enough time has passed to emit an event type."""
    return now - last[event_type] >= INTERVALS[event_type]


def _emit_all_events(now: float, last: dict):
    """Check and dispatch all event emitters based on timing."""
    emitters = [
        ("status", _emit_status), ("devices", _emit_devices), ("ble", _emit_ble),
        ("alerts", _emit_alerts), ("signals", _emit_signals), ("probes", _emit_probes),
        ("services", _emit_services), ("notes", _emit_notes),
        ("agent_findings", _emit_agent_findings), ("p2p_sessions", _emit_p2p_sessions),
        ("chains", _emit_chains), ("risk_scores", _emit_risk_scores),
        ("airsnitch", _emit_airsnitch), ("mesh_status", _emit_mesh_status),
        ("identities", _emit_identities), ("live_alerts", _emit_live_alerts),
        ("channel_stats", _emit_channel_stats), ("hunt_telemetry", _emit_hunt_telemetry),
        ("cross_protocol", _emit_cross_protocol), ("attack_chains", _emit_attack_chains),
        ("probe_intel", _emit_probe_intel), ("ble_clusters", _emit_ble_clusters),
        ("autoencoder", _emit_autoencoder), ("adversarial", _emit_adversarial),
        ("rsn_changes", _emit_rsn_changes), ("deauth_baselines", _emit_deauth_baselines),
        ("btrpa_live", _emit_btrpa_live), ("rpa_resolutions", _emit_rpa_resolutions),
        ("investigations", _emit_investigations),
    ]

    for event_type, emitter_func in emitters:
        if _should_emit(event_type, now, last):
            emitter_func()
            last[event_type] = now


def _run_emitter_loop():
    """Main emission loop - repeatedly dispatch events until shutdown."""
    logger.debug("SSE emitter thread started")
    last = _init_emission_timers()

    while not state.shutdown.is_set():
        try:
            now = time.time()
            _emit_all_events(now, last)
        except Exception as e:
            logger.error(f"Emitter error: {e}")

        state.shutdown.wait(0.5)

    logger.info("SSE emitter thread stopped")


def start_emitter():
    """Start the background emitter thread."""
    t = threading.Thread(target=_run_emitter_loop, daemon=True, name="SSE-Emitter")
    t.start()
    return t


def _emit_status():
    """Push system status (counts, uptime, monitor state)."""
    try:
        data = get_system_status()
        _broadcast("status", data)
    except Exception as e:
        logger.debug(f"Status emit error: {e}")


def _emit_devices():
    """Push WiFi device table. Lock is released before sort+broadcast to reduce contention."""
    try:
        now = time.time()
        devices = []
        muted_ouis = getattr(state, 'muted_ouis', set())
        muted_ssids = getattr(state, 'muted_ssids', set())
        custom_names = getattr(state, 'custom_device_names', {})
        with state.lock:
            for bssid, dev in state.device_history.items():
                if bssid.startswith("deauth_"):
                    continue
                if normalize_oui_prefix(bssid) in muted_ouis:
                    continue
                if muted_ssids:
                    dev_ssid = getattr(dev, 'last_ssid', '')
                    dev_ssids = getattr(dev, 'ssids', set())
                    if dev_ssid and dev_ssid in muted_ssids:
                        continue
                    if dev_ssids and dev_ssids & muted_ssids:
                        continue
                d = serialize_device(bssid, dev, now, state.authorized_devices)
                d["vendor"] = resolve_vendor(d.get("vendor", ""), bssid)
                d["custom_name"] = custom_names.get(bssid.upper(), "")
                devices.append(d)
        # Sort and broadcast outside state.lock to reduce contention
        devices.sort(key=lambda d: d["last_seen"], reverse=True)
        _broadcast("devices", devices)
    except Exception as e:
        logger.debug(f"Device emit error: {e}")


def _emit_ble():
    """Push BLE device table."""
    try:
        now = time.time()
        devs = []
        muted_ouis = getattr(state, 'muted_ouis', set())
        with state.lock:
            for mac, d in state.ble_devices.items():
                if normalize_oui_prefix(mac) in muted_ouis:
                    continue
                devs.append({
                    "mac": mac, "name": d.name or "", "vendor": d.vendor or "",
                    "rssi": d.rssi, "distance_m": d.distance_m, "is_rpa": d.is_rpa,
                    "resolved_identity": d.resolved_identity or None,
                    "identity_address": d.identity_address or None,
                    "last_seen": getattr(d, 'last_seen', 0),
                    "age_sec": round(now - getattr(d, 'last_seen', now), 1),
                    "btrpa_managed": getattr(d, 'btrpa_managed', False),
                    "rpa_resolve_count": getattr(d, 'rpa_resolve_count', 0),
                })
        _broadcast("ble_devices", devs)
    except Exception as e:
        logger.debug(f"BLE emit error: {e}")


def _emit_alerts():
    """Push recent alerts with vendor names + dedup group counts."""
    try:
        rows = db_read(
            "SELECT timestamp, bssid, anomaly_type, severity, details "
            "FROM alerts ORDER BY timestamp DESC LIMIT 30"
        )
        alerts = [{
            "timestamp": str(r[0]), "bssid": r[1],
            "vendor": get_vendor(r[1]) if r[1] else "Unknown",
            "anomaly_type": r[2], "severity": r[3], "details": r[4],
        } for r in rows]

        if not alerts and hasattr(state, 'recent_alerts') and state.recent_alerts:
            from datetime import datetime
            mem_alerts = list(state.recent_alerts)[-30:]
            mem_alerts.reverse()
            alerts = [{
                "timestamp": str(datetime.fromtimestamp(a.timestamp)),
                "bssid": a.bssid,
                "vendor": get_vendor(a.bssid) if a.bssid else "Unknown",
                "anomaly_type": a.anomaly_type, "severity": a.severity, "details": a.details,
            } for a in mem_alerts]

        try:
            from alerts.dedup import alert_dedup
            active_groups = alert_dedup.get_active_groups()
            if active_groups:
                group_map = {}
                for g in active_groups:
                    key = (g['anomaly_type'], g['bssid'])
                    group_map[key] = g['count']
                for a in alerts:
                    key = (a['anomaly_type'], a['bssid'])
                    if key in group_map:
                        a['dedup_count'] = group_map[key]
        except Exception as e:
            logger.debug(f"Alert dedup calculation failed: {e}", exc_info=True)

        sev_rows = db_read("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")
        sev_counts = {r[0]: r[1] for r in (sev_rows or [])}

        if not sev_counts and hasattr(state, 'recent_alerts') and state.recent_alerts:
            from collections import Counter
            sev_counts = dict(Counter(a.severity for a in state.recent_alerts))

        _broadcast("alerts", {"items": alerts, "severity_counts": sev_counts})
    except Exception as e:
        logger.debug(f"Alert emit error: {e}")


def _emit_signals():
    """Push signal chart data."""
    try:
        rows = db_read(
            "SELECT timestamp, signal_dbm, jitter_ms "
            "FROM signals ORDER BY timestamp DESC LIMIT ?",
            [SSE_SIGNALS_QUERY_LIMIT]
        )
        data = [{"timestamp": str(r[0]), "signal_dbm": r[1], "jitter_ms": r[2]} for r in rows]
        _broadcast("signals", data)
    except Exception as e:
        logger.debug(f"Signal emit error: {e}")


def _emit_probes():
    """Push probe request data."""
    try:
        probes = []
        with state.lock:
            for client, ssids in list(state.probe_tracker.items())[:SSE_DEFAULT_QUERY_LIMIT]:
                probes.append({"client": client, "ssids": list(ssids)[:SSE_MAX_SSIDS_PER_PROBE]})
        _broadcast("probes", probes)
    except Exception as e:
        logger.debug(f"Probe emit error: {e}")


def _emit_chains():
    """Push chain detection data."""
    try:
        chains = []
        if state.correlation_engine:
            raw = state.correlation_engine.get_chains()
            if raw:
                chains = raw
        _broadcast("chains", chains)
    except Exception as e:
        logger.debug(f"Chain emit error: {e}")


def _emit_services():
    """Push service health status."""
    try:
        data = state.get_service_status_snapshot()
        _broadcast("services", data)
    except Exception as e:
        logger.debug(f"Service emit error: {e}")


def _emit_notes():
    """Push mission notes (non-deleted, most recent batch)."""
    try:
        rows = db_read(
            "SELECT id, timestamp, operator, title, note, deleted, mission, tag, investigation_id "
            "FROM mission_notes WHERE deleted = false "
            "ORDER BY timestamp DESC LIMIT ?",
            [SSE_DEFAULT_QUERY_LIMIT]
        )
        if rows:
            data = [{
                "id": r[0], "timestamp": str(r[1]), "operator": r[2],
                "title": r[3], "note": r[4], "deleted": r[5],
                "mission": r[6], "tag": r[7],
                "investigation_id": r[8] if len(r) > 8 else "",
            } for r in rows]
            _broadcast("notes_data", data)
            return
        _broadcast("notes_data", [])
    except Exception:
        try:
            rows = db_read(
                "SELECT id, timestamp, operator, note, deleted, mission "
                "FROM mission_notes WHERE deleted = false "
                "ORDER BY timestamp DESC LIMIT ?",
                [SSE_DEFAULT_QUERY_LIMIT]
            )
            data = [{
                "id": r[0], "timestamp": str(r[1]), "operator": r[2],
                "title": "", "note": r[3], "deleted": r[4],
                "mission": r[5], "tag": "", "investigation_id": "",
            } for r in rows]
            _broadcast("notes_data", data)
        except Exception as e:
            logger.debug(f"Notes emit error: {e}")


def _emit_agent_findings():
    """Push AI agent findings if agent is active."""
    try:
        agent = state.agent
        if agent and agent.available:
            findings = agent.get_findings(limit=20)
            _broadcast("agent_findings", findings)
    except Exception as e:
        logger.debug(f"Agent findings emit error: {e}")


def _emit_p2p_sessions():
    """Push P2P session data."""
    try:
        rows = db_read(
            "SELECT timestamp, device_a, device_b, action_type, duration_sec "
            "FROM p2p_sessions ORDER BY timestamp DESC LIMIT ?",
            [SSE_DEFAULT_QUERY_LIMIT]
        )
        sessions = [{
            "timestamp": str(r[0]), "device_a": r[1], "device_b": r[2],
            "action_type": r[3], "duration_sec": r[4],
        } for r in rows]
        _broadcast("p2p_sessions", sessions)
    except Exception as e:
        logger.debug(f"P2P sessions emit error: {e}")


def _emit_risk_scores():
    """Push top risk scores for device enrichment."""
    try:
        top = get_top_risks(20)
        _broadcast("risk_scores", top)
    except Exception as e:
        logger.debug(f"Risk score emit error: {e}")


def _emit_airsnitch():
    """Push aggregated AirSnitch attack indicators."""
    try:
        now = time.time()
        with state.lock:
            seq_data = []
            for mac, tracker in state.mac_seq_tracker.items():
                if tracker.get("anomalies", 0) > 0 or tracker.get("rssi_jumps", 0) > 0:
                    seq_data.append({
                        "mac": mac,
                        "sn_anomalies": tracker.get("anomalies", 0),
                        "rssi_jumps": tracker.get("rssi_jumps", 0),
                    })
            seq_data.sort(key=lambda r: r["sn_anomalies"] + r["rssi_jumps"], reverse=True)

            multi_bssid = {
                mac: list(bssids)
                for mac, bssids in state.mac_bssid_map.items()
                if len(bssids) > 1
            }

            rates = {}
            for bssid, history in state.ap_broadcast_rate.items():
                recent_60s = sum(1 for t in history if now - t < 60)
                if recent_60s > 10:
                    rates[bssid] = recent_60s

            mesh_count = len(state.mesh_beacons)

        _broadcast("airsnitch", {
            "seq_anomalies": seq_data[:20],
            "multi_bssid": multi_bssid,
            "broadcast_rates": rates,
            "mesh_beacon_count": mesh_count,
        })
    except Exception as e:
        logger.debug(f"AirSnitch emit error: {e}")


def _emit_mesh_status():
    """Push mesh detection status with gateway scores."""
    try:
        with state.lock:
            hidden_he = sum(
                1 for b in state.hidden_ssid_map
                if state.device_history.get(b) and
                getattr(state.device_history.get(b), 'he_capable', False)
            )
            clusters = {k: list(v) for k, v in state.mac_clusters.items() if len(v) >= 2}
            chains = list(state.detected_chains)

            # Lightweight gateway scoring: peer ratio from chain membership only.
            # The topology API (_compute_gateway_scores) uses a richer heuristic
            # (signal strength, AP status, channel diversity). This is intentionally
            # simpler to keep SSE emission cheap on the Pi.
            gateway_scores = {}
            peer_count = {}
            chain_macs = set()
            for chain in chains:
                devs = chain.get("devices", [])
                for d in devs:
                    chain_macs.add(d)
                    peer_count[d] = peer_count.get(d, 0) + len(devs) - 1
            if peer_count:
                max_peers = max(peer_count.values()) or 1
                for mac in chain_macs:
                    gateway_scores[mac] = round(peer_count.get(mac, 0) / max_peers, 3)
            # ESP-Mesh-Lite root override
            for _nid, ml in getattr(state, 'mesh_lite_nodes', {}).items():
                root = ml.get("root_mac")
                if root:
                    gateway_scores[root] = 1.0

        _broadcast("mesh_status", {
            "hidden_wifi6_aps": hidden_he,
            "fingerprint_clusters": clusters,
            "detected_chains": chains,
            "gateway_scores": gateway_scores,
        })
    except Exception as e:
        logger.debug(f"Mesh status emit error: {e}")


def _emit_identities():
    """Push top device identities sorted by last_seen desc."""
    try:
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return
        identities = engine.get_all_identities()
        identities.sort(key=lambda i: i.last_seen, reverse=True)
        data = [engine.to_dict(i) for i in identities[:SSE_DEFAULT_QUERY_LIMIT]]
        _broadcast("identities", data)
    except Exception as e:
        logger.debug(f"Identity emit error: {e}")


def _emit_live_alerts():
    """Push active (non-resolved) alerts from the lifecycle manager."""
    try:
        lm = getattr(state, 'alert_lifecycle', None)
        if not lm:
            return
        data = lm.get_active_alerts()
        _broadcast("live_alerts", data)
    except Exception as e:
        logger.debug(f"Live alerts emit error: {e}")


def _emit_channel_stats():
    """Push per-channel MAB statistics + full channel analysis state."""
    try:
        data = {}
        sched = getattr(state, 'channel_scheduler', None)
        if sched:
            data["mab"] = sched.get_stats()
        analyzer = getattr(state, 'channel_analyzer', None)
        if analyzer:
            analysis = analyzer.compute_state()
            data["channels"] = analysis.get("channels", [])
            data["band_summary"] = analysis.get("band_summary", {})
            data["unexpected_channels"] = analysis.get("unexpected_channels", [])
            data["dfs_events"] = analysis.get("dfs_events", [])
            data["congestion_heatmap"] = analysis.get("congestion_heatmap", {})
            data["total_channels_active"] = analysis.get("total_channels_active", 0)
        if data:
            _broadcast("channel_stats", data)
    except Exception as e:
        logger.debug(f"Channel stats emit error: {e}")


def _emit_hunt_telemetry():
    """Push hunt mode telemetry at high rate (0.5s) when active."""
    global _last_hunt_telemetry_active
    try:
        hm = getattr(state, 'hunt_mode', None)
        if not hm:
            if _last_hunt_telemetry_active:
                _broadcast("hunt_telemetry", {"state": "idle"})
                _last_hunt_telemetry_active = False
            return
        data = hm.get_telemetry_dict()
        if not hm.active:
            if _last_hunt_telemetry_active:
                _broadcast("hunt_telemetry", data)
                _last_hunt_telemetry_active = False
            return
        _broadcast("hunt_telemetry", data)
        _last_hunt_telemetry_active = True
    except Exception as e:
        logger.debug(f"Hunt telemetry emit error: {e}")


def _emit_cross_protocol():
    """Push cross-protocol WiFi×BLE correlation links."""
    try:
        engine = getattr(state, 'cross_protocol_engine', None)
        if not engine:
            return
        links = engine.get_links()
        stats = engine.get_statistics()
        _broadcast("cross_protocol", {"links": links[:SSE_DEFAULT_QUERY_LIMIT], "stats": stats})
    except Exception as e:
        logger.debug(f"Cross-protocol emit error: {e}")


def _emit_attack_chains():
    """Push attack chain detections."""
    try:
        engine = getattr(state, 'attack_chain_engine', None)
        if not engine:
            return
        active = engine.get_active_chains()
        stats = engine.get_statistics()
        _broadcast("attack_chains_data", {"chains": active[:30], "stats": stats})
    except Exception as e:
        logger.debug(f"Attack chains emit error: {e}")


def _emit_probe_intel():
    """Push probe request intelligence data."""
    try:
        engine = getattr(state, 'probe_intel_engine', None)
        if not engine:
            return
        clusters = engine.get_clusters()
        rotations = engine.get_rotations(limit=20)
        stats = engine.get_statistics()
        _broadcast("probe_intel", {
            "clusters": clusters[:20],
            "rotations": rotations,
            "stats": stats,
        })
    except Exception as e:
        logger.debug(f"Probe intel emit error: {e}")


def _emit_ble_clusters():
    """Push BLE identity clustering data, enriched with btrpa resolutions."""
    try:
        engine = getattr(state, 'ble_cluster_engine', None)
        if not engine:
            return
        clusters = engine.get_clusters()
        stats = engine.get_statistics()

        with state.lock:
            for cluster in clusters[:30]:
                members = cluster.get("members", [])
                for member in members:
                    mac = member.get("mac", "")
                    ble_dev = state.ble_devices.get(mac)
                    if ble_dev:
                        member["resolved_identity"] = ble_dev.resolved_identity or None
                        member["distance_m"] = getattr(ble_dev, 'distance_m', 0.0)
                        member["btrpa_managed"] = getattr(ble_dev, 'btrpa_managed', False)

        _broadcast("ble_clusters", {"clusters": clusters[:30], "stats": stats})
    except Exception as e:
        logger.debug(f"BLE clusters emit error: {e}")


def _emit_autoencoder():
    """Push autoencoder anomaly detection status."""
    try:
        engine = getattr(state, 'autoencoder_engine', None)
        if not engine:
            return
        stats = engine.get_statistics()
        _broadcast("autoencoder", stats)
    except Exception as e:
        logger.debug(f"Autoencoder emit error: {e}")


def _emit_adversarial():
    """Push adversarial presence detection data."""
    try:
        detector = getattr(state, 'adversarial_detector', None)
        if not detector:
            return
        detections = detector.get_detections()
        stats = detector.get_statistics()
        _broadcast("adversarial", {
            "detections": detections[-10:],
            "stats": stats,
        })
    except Exception as e:
        logger.debug(f"Adversarial emit error: {e}")


def _emit_rsn_changes():
    """Push RSN IE change data."""
    try:
        engine = getattr(state, 'rsn_compare_engine', None)
        if not engine:
            return
        changes = engine.get_all_changes()
        stats = engine.get_statistics()
        trimmed = {b: c[-5:] for b, c in changes.items() if c}
        _broadcast("rsn_changes", {"changes": trimmed, "stats": stats})
    except Exception as e:
        logger.debug(f"RSN changes emit error: {e}")


def _emit_deauth_baselines():
    """Push deauth statistical baseline data."""
    try:
        engine = getattr(state, 'deauth_baseline', None)
        if not engine:
            return
        _broadcast("deauth_baselines", engine.get_statistics())
    except Exception as e:
        logger.debug(f"Deauth baselines emit error: {e}")


def _emit_btrpa_live():
    """Push btrpa live scanner devices with distance + GPS + resolution data."""
    try:
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge or not bridge.live_scanner.running:
            return
        devices = bridge.live_scanner.get_devices()
        status = bridge.live_scanner.get_status()
        _broadcast("btrpa_live", {
            "devices": devices[-SSE_SIGNALS_QUERY_LIMIT:],
            "scanner": {
                "running": status["running"],
                "devices_ingested": status["devices_ingested"],
                "uptime": status["uptime"],
                "gui_url": status["gui_url"],
            },
        })
    except Exception as e:
        logger.debug(f"btrpa live emit error: {e}")


def _emit_rpa_resolutions():
    """Push recent RPA resolution log entries."""
    try:
        with state.lock:
            entries = list(state.rpa_resolve_log)[-SSE_DEFAULT_QUERY_LIMIT:]
        if entries:
            _broadcast("rpa_resolutions", entries)
    except Exception as e:
        logger.debug(f"RPA resolutions emit error: {e}")


def _emit_investigations():
    """Push investigation summaries (open + in_progress, most recent 30). Also runs auto-creation check."""
    try:
        from web.routes_investigations import check_auto_investigations
        check_auto_investigations()
    except Exception as e:
        logger.debug(f"Auto-investigation check error: {e}")
    try:
        rows = db_read(
            "SELECT i.id, i.title, i.status, i.severity, i.operator, "
            "i.created_at, i.updated_at, i.auto_created, i.tags, "
            "COALESCE(ic.cnt, 0) AS item_count "
            "FROM investigations i "
            "LEFT JOIN (SELECT investigation_id, count(*) AS cnt "
            "           FROM investigation_items GROUP BY investigation_id) ic "
            "  ON ic.investigation_id = i.id "
            "WHERE i.status != 'closed' "
            "ORDER BY i.updated_at DESC LIMIT 30"
        )
        data = [{
            "id": r[0], "title": r[1], "status": r[2], "severity": r[3],
            "operator": r[4], "created_at": str(r[5]), "updated_at": str(r[6]),
            "auto_created": r[7], "tags": r[8], "item_count": r[9],
        } for r in rows]
        _broadcast("investigations", data)
    except Exception as e:
        logger.debug(f"Investigations emit error: {e}")
