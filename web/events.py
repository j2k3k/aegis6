"""
Aegis-6 SocketIO Events
Background emitter thread pushes real-time data to all connected clients.
Replaces the 2.5s polling loop in the old dashboard JS.
"""
import time
import logging
import threading
from flask_socketio import SocketIO, emit

from state import state
from system_control import get_system_status
from database import get_read_connection
from oui import get_vendor
from risk_scoring import score_all_devices

logger = logging.getLogger("aegis6.events")

# How often to push each data type (seconds)
INTERVALS = {
    "status": 2.0,
    "devices": 3.0,
    "ble": 3.0,
    "alerts": 2.0,
    "signals": 5.0,
    "probes": 5.0,
    "services": 10.0,
    "notes": 10.0,
    "agent_findings": 15.0,
}


def register_events(sio: SocketIO):
    """Register SocketIO connection handlers."""

    @sio.on("connect")
    def handle_connect():
        logger.debug("Client connected via WebSocket")
        # Send initial data burst on connect
        _emit_status(sio)
        _emit_devices(sio)
        _emit_ble(sio)
        _emit_alerts(sio)
        _emit_services(sio)
        _emit_notes(sio)

    @sio.on("disconnect")
    def handle_disconnect():
        logger.debug("Client disconnected")

    @sio.on("request_rules")
    def handle_request_rules():
        """Client requests rules data (on-demand, not pushed)."""
        if state.rules_engine:
            emit("rules_data", state.rules_engine.get_rules_status())

    @sio.on("request_chains")
    def handle_request_chains():
        """Client requests chain detection data."""
        _emit_chains(sio, broadcast=False)

    @sio.on("request_signals")
    def handle_request_signals():
        """Client requests chart signal data."""
        _emit_signals(sio, broadcast=False)

    @sio.on("request_notes")
    def handle_request_notes():
        """Client requests notes refresh."""
        _emit_notes(sio, broadcast=False)

    @sio.on("agent_chat")
    def handle_agent_chat(data):
        """Client sends chat message to agent via SocketIO."""
        if not state.agent or not state.agent.available:
            emit("agent_reply", {"error": "Agent not available"})
            return
        message = data.get("message", "").strip()
        if not message:
            return
        reply = state.agent.chat(message)
        emit("agent_reply", {"reply": reply, "timestamp": time.time()})


def start_emitter(sio: SocketIO):
    """
    Start the background emitter thread.
    Call this after the app is fully initialized.
    """
    def _emitter_loop():
        logger.info("SocketIO emitter thread started")
        last = {k: 0.0 for k in INTERVALS}

        while not state.shutdown.is_set():
            try:
                now = time.time()

                if now - last["status"] >= INTERVALS["status"]:
                    _emit_status(sio)
                    last["status"] = now

                if now - last["devices"] >= INTERVALS["devices"]:
                    _emit_devices(sio)
                    last["devices"] = now

                if now - last["ble"] >= INTERVALS["ble"]:
                    _emit_ble(sio)
                    last["ble"] = now

                if now - last["alerts"] >= INTERVALS["alerts"]:
                    _emit_alerts(sio)
                    last["alerts"] = now

                if now - last["signals"] >= INTERVALS["signals"]:
                    _emit_signals(sio)
                    last["signals"] = now

                if now - last["probes"] >= INTERVALS["probes"]:
                    _emit_probes(sio)
                    last["probes"] = now

                if now - last["services"] >= INTERVALS["services"]:
                    _emit_services(sio)
                    last["services"] = now

                if now - last["notes"] >= INTERVALS["notes"]:
                    _emit_notes(sio)
                    last["notes"] = now

                if now - last["agent_findings"] >= INTERVALS["agent_findings"]:
                    _emit_agent_findings(sio)
                    last["agent_findings"] = now

            except Exception as e:
                logger.error(f"Emitter error: {e}")

            state.shutdown.wait(0.5)

        logger.info("SocketIO emitter thread stopped")

    t = threading.Thread(target=_emitter_loop, daemon=True, name="SocketIO-Emitter")
    t.start()
    return t


# ═══════════════════════════════════════════════════════════════════
#  Individual emitters
# ═══════════════════════════════════════════════════════════════════

def _emit_status(sio: SocketIO):
    """Push system status (counts, uptime, monitor state)."""
    try:
        data = get_system_status()
        sio.emit("status", data)
    except Exception as e:
        logger.debug(f"Status emit error: {e}")


def _emit_devices(sio: SocketIO):
    """Push WiFi device table."""
    try:
        now = time.time()
        devices = []
        with state.lock:
            for bssid, dev in state.device_history.items():
                if bssid.startswith("deauth_"):
                    continue
                ssid = ""
                if hasattr(dev, "last_ssid") and dev.last_ssid:
                    ssid = dev.last_ssid
                elif hasattr(dev, "ssids_probed") and dev.ssids_probed:
                    ssid = next(iter(dev.ssids_probed))
                elif hasattr(dev, "ssids") and dev.ssids:
                    ssid = next(iter(dev.ssids))

                devices.append({
                    "bssid": bssid,
                    "ssid": ssid,
                    "vendor": getattr(dev, "vendor", "Unknown"),
                    "signal_dbm": getattr(dev, "last_signal", -100),
                    "dist_ft": getattr(dev, "last_distance", 0),
                    "channel": getattr(dev, "channel", 0),
                    "security": getattr(dev, "security", ""),
                    "he_capable": getattr(dev, "he_capable", False),
                    "anomaly_type": getattr(dev, "last_anomaly", "STABLE"),
                    "authorized": getattr(dev, "authorized", False),
                    "last_seen": getattr(dev, "last_seen", 0),
                    "age": round(now - getattr(dev, "last_seen", now)),
                })

        # Sort by last_seen descending
        devices.sort(key=lambda d: d["last_seen"], reverse=True)
        sio.emit("devices", devices)
    except Exception as e:
        logger.debug(f"Device emit error: {e}")


def _emit_ble(sio: SocketIO):
    """Push BLE device table."""
    try:
        devs = []
        with state.lock:
            for mac, d in state.ble_devices.items():
                devs.append({
                    "mac": mac,
                    "name": getattr(d, "name", "") or "",
                    "vendor": getattr(d, "vendor", "") or "",
                    "rssi": getattr(d, "rssi", -100),
                    "distance_m": getattr(d, "distance_m", None),
                    "is_rpa": getattr(d, "is_rpa", False),
                    "resolved_identity": getattr(d, "resolved_identity", None),
                    "identity_address": getattr(d, "identity_address", None),
                })
        sio.emit("ble_devices", devs)
    except Exception as e:
        logger.debug(f"BLE emit error: {e}")


def _emit_alerts(sio: SocketIO):
    """Push recent alerts."""
    try:
        con = get_read_connection()
        try:
            rows = con.execute(
                "SELECT timestamp, bssid, anomaly_type, severity, details "
                "FROM alerts ORDER BY timestamp DESC LIMIT 30"
            ).fetchall()
            alerts = [{
                "timestamp": str(r[0]), "bssid": r[1],
                "anomaly_type": r[2], "severity": r[3],
                "details": r[4],
            } for r in rows]
        finally:
            con.close()
        sio.emit("alerts", alerts)
    except Exception as e:
        logger.debug(f"Alert emit error: {e}")


def _emit_signals(sio: SocketIO, broadcast=True):
    """Push signal chart data."""
    try:
        con = get_read_connection()
        try:
            rows = con.execute(
                "SELECT timestamp, signal_dbm, jitter_ms "
                "FROM signals ORDER BY timestamp DESC LIMIT 100"
            ).fetchall()
            data = [{
                "timestamp": str(r[0]),
                "signal_dbm": r[1],
                "jitter_ms": r[2],
            } for r in rows]
        finally:
            con.close()

        if broadcast:
            sio.emit("signals", data)
        else:
            emit("signals", data)
    except Exception as e:
        logger.debug(f"Signal emit error: {e}")


def _emit_probes(sio: SocketIO):
    """Push probe request data."""
    try:
        probes = []
        with state.lock:
            for client, ssids in list(state.probe_tracker.items())[:50]:
                probes.append({
                    "client": client,
                    "ssids": list(ssids)[:10],
                })
        sio.emit("probes", probes)
    except Exception as e:
        logger.debug(f"Probe emit error: {e}")


def _emit_chains(sio: SocketIO, broadcast=True):
    """Push chain detection data."""
    try:
        chains = []
        if state.correlation_engine:
            raw = state.correlation_engine.get_chains()
            if raw:
                chains = raw
        if broadcast:
            sio.emit("chains", chains)
        else:
            emit("chains", chains)
    except Exception as e:
        logger.debug(f"Chain emit error: {e}")


def _emit_services(sio: SocketIO):
    """Push service health status."""
    try:
        with state.lock:
            data = dict(state.service_status)
        sio.emit("services", data)
    except Exception as e:
        logger.debug(f"Service emit error: {e}")


def _emit_notes(sio: SocketIO, broadcast=True):
    """Push mission notes."""
    try:
        con = get_read_connection()
        try:
            rows = con.execute(
                "SELECT id, timestamp, operator, note, deleted, mission "
                "FROM mission_notes WHERE deleted = false "
                "ORDER BY timestamp DESC LIMIT 50"
            ).fetchall()
            data = [{
                "id": r[0], "timestamp": str(r[1]), "operator": r[2],
                "note": r[3], "deleted": r[4], "mission": r[5],
            } for r in rows]
        finally:
            con.close()
        if broadcast:
            sio.emit("notes_data", data)
        else:
            emit("notes_data", data)
    except Exception as e:
        logger.debug(f"Notes emit error: {e}")


def _emit_agent_findings(sio: SocketIO):
    """Push agent findings if agent is active."""
    if not state.agent:
        return
    try:
        findings = state.agent.get_findings(10)
        if findings:
            sio.emit("agent_findings", findings)
    except Exception as e:
        logger.debug(f"Agent findings emit error: {e}")