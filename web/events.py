"""
Aegis-6 Server-Sent Events (SSE)
Background emitter thread pushes real-time data to all connected clients
via the /api/stream endpoint. Replaces the old SocketIO emitter.
"""
import json
import time
import logging
import threading
from queue import Queue, Empty

from flask import Response

from state import state
from system_control import get_system_status
from database import db_read
from oui import get_vendor
from analysis import estimate_distance_ft, normalize_oui_prefix, serialize_device
from risk_scoring import get_top_risks

logger = logging.getLogger("aegis6.events")

# ── Per-client SSE queues ─────────────────────────────────────────
_clients: list = []       # List of Queue objects, one per connected client
_clients_lock = threading.Lock()

# How often to push each data type (seconds)
INTERVALS = {
    "status": 2.0,
    "devices": 3.0,
    "ble": 3.0,
    "alerts": 2.0,
    "signals": 5.0,
    "probes": 5.0,
    "chains": 5.0,
    "services": 10.0,
    "notes": 10.0,
    "agent_findings": 15.0,
    "p2p_sessions": 5.0,
    "risk_scores": 10.0,
    "airsnitch": 10.0,
    "mesh_status": 10.0,
    "identities": 10.0,
    "live_alerts": 5.0,
    "channel_stats": 15.0,
    "hunt_telemetry": 0.5,
    "cross_protocol": 10.0,
    "attack_chains": 5.0,
    "probe_intel": 10.0,
    "ble_clusters": 10.0,
}


# ── SSE helpers ───────────────────────────────────────────────────

def _broadcast(event: str, data):
    """Send an SSE event to all connected clients."""
    msg = f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
    dead = []
    with _clients_lock:
        for q in _clients:
            try:
                q.put_nowait(msg)
            except Exception:
                dead.append(q)
        for q in dead:
            _clients.remove(q)


def register_sse(app):
    """Register the /api/stream SSE endpoint on the Flask app."""

    MAX_SSE_CLIENTS = 50

    @app.route("/api/stream")
    def sse_stream():
        with _clients_lock:
            if len(_clients) >= MAX_SSE_CLIENTS:
                from flask import jsonify as _jf
                return _jf({"error": "Too many SSE connections"}), 429
        q = Queue(maxsize=100)
        with _clients_lock:
            _clients.append(q)

        def generate():
            try:
                # Send initial burst
                yield f"event: status\ndata: {json.dumps(get_system_status(), default=str)}\n\n"
                while True:
                    try:
                        msg = q.get(timeout=30)
                        yield msg
                    except Empty:
                        # Send keepalive comment to prevent timeout
                        yield ": keepalive\n\n"
            except GeneratorExit:
                pass
            finally:
                with _clients_lock:
                    if q in _clients:
                        _clients.remove(q)

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )


# ── Background Emitter Thread ─────────────────────────────────────

def start_emitter():
    """
    Start the background emitter thread.
    Called from main.py after app creation — no args needed (SSE).
    """
    def _emitter_loop():
        logger.info("SSE emitter thread started")
        last = {k: 0.0 for k in INTERVALS}

        while not state.shutdown.is_set():
            try:
                now = time.time()

                if now - last["status"] >= INTERVALS["status"]:
                    _emit_status()
                    last["status"] = now

                if now - last["devices"] >= INTERVALS["devices"]:
                    _emit_devices()
                    last["devices"] = now

                if now - last["ble"] >= INTERVALS["ble"]:
                    _emit_ble()
                    last["ble"] = now

                if now - last["alerts"] >= INTERVALS["alerts"]:
                    _emit_alerts()
                    last["alerts"] = now

                if now - last["signals"] >= INTERVALS["signals"]:
                    _emit_signals()
                    last["signals"] = now

                if now - last["probes"] >= INTERVALS["probes"]:
                    _emit_probes()
                    last["probes"] = now

                if now - last["services"] >= INTERVALS["services"]:
                    _emit_services()
                    last["services"] = now

                if now - last["notes"] >= INTERVALS["notes"]:
                    _emit_notes()
                    last["notes"] = now

                if now - last["agent_findings"] >= INTERVALS["agent_findings"]:
                    _emit_agent_findings()
                    last["agent_findings"] = now

                if now - last["p2p_sessions"] >= INTERVALS["p2p_sessions"]:
                    _emit_p2p_sessions()
                    last["p2p_sessions"] = now

                if now - last["chains"] >= INTERVALS["chains"]:
                    _emit_chains()
                    last["chains"] = now

                if now - last["risk_scores"] >= INTERVALS["risk_scores"]:
                    _emit_risk_scores()
                    last["risk_scores"] = now

                if now - last["airsnitch"] >= INTERVALS["airsnitch"]:
                    _emit_airsnitch()
                    last["airsnitch"] = now

                if now - last["mesh_status"] >= INTERVALS["mesh_status"]:
                    _emit_mesh_status()
                    last["mesh_status"] = now

                if now - last["identities"] >= INTERVALS["identities"]:
                    _emit_identities()
                    last["identities"] = now

                if now - last["live_alerts"] >= INTERVALS["live_alerts"]:
                    _emit_live_alerts()
                    last["live_alerts"] = now

                if now - last["channel_stats"] >= INTERVALS["channel_stats"]:
                    _emit_channel_stats()
                    last["channel_stats"] = now

                if now - last["hunt_telemetry"] >= INTERVALS["hunt_telemetry"]:
                    _emit_hunt_telemetry()
                    last["hunt_telemetry"] = now

                if now - last["cross_protocol"] >= INTERVALS["cross_protocol"]:
                    _emit_cross_protocol()
                    last["cross_protocol"] = now

                if now - last["attack_chains"] >= INTERVALS["attack_chains"]:
                    _emit_attack_chains()
                    last["attack_chains"] = now

                if now - last["probe_intel"] >= INTERVALS["probe_intel"]:
                    _emit_probe_intel()
                    last["probe_intel"] = now

                if now - last["ble_clusters"] >= INTERVALS["ble_clusters"]:
                    _emit_ble_clusters()
                    last["ble_clusters"] = now

            except Exception as e:
                logger.error(f"Emitter error: {e}")

            state.shutdown.wait(0.5)

        logger.info("SSE emitter thread stopped")

    t = threading.Thread(target=_emitter_loop, daemon=True, name="SSE-Emitter")
    t.start()
    return t


# ═══════════════════════════════════════════════════════════════════
#  Individual emitters
# ═══════════════════════════════════════════════════════════════════

def _emit_status():
    """Push system status (counts, uptime, monitor state)."""
    try:
        data = get_system_status()
        _broadcast("status", data)
    except Exception as e:
        logger.debug(f"Status emit error: {e}")


def _emit_devices():
    """Push WiFi device table."""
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
                # Skip muted OUI prefixes
                if normalize_oui_prefix(bssid) in muted_ouis:
                    continue
                # Skip devices whose SSID is muted
                if muted_ssids:
                    dev_ssid = getattr(dev, 'last_ssid', '')
                    dev_ssids = getattr(dev, 'ssids', set())
                    if dev_ssid and dev_ssid in muted_ssids:
                        continue
                    if dev_ssids and dev_ssids & muted_ssids:
                        continue
                d = serialize_device(bssid, dev, now, state.authorized_devices)
                d["vendor"] = d["vendor"] or get_vendor(bssid)
                d["custom_name"] = custom_names.get(bssid.upper(), "")
                devices.append(d)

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
                # Skip muted OUI prefixes
                if normalize_oui_prefix(mac) in muted_ouis:
                    continue
                devs.append({
                    "mac": mac,
                    "name": d.name or "",
                    "vendor": d.vendor or "",
                    "rssi": d.rssi,
                    "distance_m": d.distance_m,
                    "is_rpa": d.is_rpa,
                    "resolved_identity": d.resolved_identity or None,
                    "identity_address": d.identity_address or None,
                    "last_seen": getattr(d, 'last_seen', 0),
                    "age_sec": round(now - getattr(d, 'last_seen', now), 1),
                })
        _broadcast("ble_devices", devs)
    except Exception as e:
        logger.debug(f"BLE emit error: {e}")


def _emit_alerts():
    """Push recent alerts with vendor names."""
    try:
        rows = db_read(
            "SELECT timestamp, bssid, anomaly_type, severity, details "
            "FROM alerts ORDER BY timestamp DESC LIMIT 30"
        )
        alerts = [{
            "timestamp": str(r[0]), "bssid": r[1],
            "vendor": get_vendor(r[1]) if r[1] else "Unknown",
            "anomaly_type": r[2], "severity": r[3],
            "details": r[4],
        } for r in rows]
        _broadcast("alerts", alerts)
    except Exception as e:
        logger.debug(f"Alert emit error: {e}")


def _emit_signals():
    """Push signal chart data."""
    try:
        rows = db_read(
            "SELECT timestamp, signal_dbm, jitter_ms "
            "FROM signals ORDER BY timestamp DESC LIMIT 100"
        )
        data = [{
            "timestamp": str(r[0]),
            "signal_dbm": r[1],
            "jitter_ms": r[2],
        } for r in rows]
        _broadcast("signals", data)
    except Exception as e:
        logger.debug(f"Signal emit error: {e}")


def _emit_probes():
    """Push probe request data."""
    try:
        probes = []
        with state.lock:
            for client, ssids in list(state.probe_tracker.items())[:50]:
                probes.append({
                    "client": client,
                    "ssids": list(ssids)[:10],
                })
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
    """Push mission notes (non-deleted, most recent 50)."""
    try:
        rows = db_read(
            "SELECT id, timestamp, operator, note, deleted, mission "
            "FROM mission_notes WHERE deleted = false "
            "ORDER BY timestamp DESC LIMIT 50"
        )
        data = [{
            "id": r[0], "timestamp": str(r[1]), "operator": r[2],
            "note": r[3], "deleted": r[4], "mission": r[5],
        } for r in rows]
        _broadcast("notes_data", data)
    except Exception as e:
        logger.debug(f"Notes emit error: {e}")


def _emit_agent_findings():
    """Push AI agent findings if agent is active."""
    try:
        agent = getattr(state, "agent", None)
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
            "FROM p2p_sessions ORDER BY timestamp DESC LIMIT 50"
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
            # SN/RSSI anomalies (top 20)
            seq_data = []
            for mac, tracker in state.mac_seq_tracker.items():
                if tracker.get("anomalies", 0) > 0 or tracker.get("rssi_jumps", 0) > 0:
                    seq_data.append({
                        "mac": mac,
                        "sn_anomalies": tracker.get("anomalies", 0),
                        "rssi_jumps": tracker.get("rssi_jumps", 0),
                    })
            seq_data.sort(key=lambda r: r["sn_anomalies"] + r["rssi_jumps"], reverse=True)

            # Multi-BSSID MACs
            multi_bssid = {
                mac: list(bssids)
                for mac, bssids in state.mac_bssid_map.items()
                if len(bssids) > 1
            }

            # Broadcast rates (elevated only)
            rates = {}
            for bssid, history in state.ap_broadcast_rate.items():
                recent_60s = sum(1 for t in history if now - t < 60)
                if recent_60s > 10:
                    rates[bssid] = recent_60s

            # Mesh beacons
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
    """Push mesh detection status."""
    try:
        with state.lock:
            hidden_he = sum(
                1 for b in state.hidden_ssid_map
                if state.device_history.get(b) and
                getattr(state.device_history.get(b), 'he_capable', False)
            )
            clusters = {k: list(v) for k, v in state.mac_clusters.items() if len(v) >= 2}
            chains = list(state.detected_chains)
        _broadcast("mesh_status", {
            "hidden_wifi6_aps": hidden_he,
            "fingerprint_clusters": clusters,
            "detected_chains": chains,
        })
    except Exception as e:
        logger.debug(f"Mesh status emit error: {e}")


def _emit_identities():
    """Push top 50 device identities sorted by last_seen desc."""
    try:
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return
        identities = engine.get_all_identities()
        identities.sort(key=lambda i: i.last_seen, reverse=True)
        data = [engine.to_dict(i) for i in identities[:50]]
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
    """Push per-channel MAB statistics."""
    try:
        sched = getattr(state, 'channel_scheduler', None)
        if not sched:
            return
        data = sched.get_stats()
        _broadcast("channel_stats", data)
    except Exception as e:
        logger.debug(f"Channel stats emit error: {e}")


def _emit_hunt_telemetry():
    """Push hunt mode telemetry at high rate (0.5s) when active."""
    try:
        hm = getattr(state, 'hunt_mode', None)
        if not hm or not hm.active:
            return
        data = hm.get_telemetry_dict()
        _broadcast("hunt_telemetry", data)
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
        _broadcast("cross_protocol", {"links": links[:50], "stats": stats})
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
    """Push BLE identity clustering data."""
    try:
        engine = getattr(state, 'ble_cluster_engine', None)
        if not engine:
            return
        clusters = engine.get_clusters()
        stats = engine.get_statistics()
        _broadcast("ble_clusters", {"clusters": clusters[:30], "stats": stats})
    except Exception as e:
        logger.debug(f"BLE clusters emit error: {e}")