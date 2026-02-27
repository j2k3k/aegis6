"""
Aegis-6 SSE Events
Background emitter thread pushes real-time data to all connected clients
via Server-Sent Events. Replaces Flask-SocketIO.

Architecture:
  - One background thread builds JSON payloads on intervals
  - Payloads are pushed to a list of per-client queues
  - The /api/stream SSE endpoint yields from the client's queue
"""
import json
import time
import logging
import threading
from queue import Queue, Empty
from flask import Response, request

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
}

# Connected client queues — each SSE client gets its own Queue
_clients: list[Queue] = []
_clients_lock = threading.Lock()


def _broadcast(event: str, data):
    """Push an SSE event to all connected clients."""
    payload = f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
    dead = []
    with _clients_lock:
        for q in _clients:
            try:
                # Non-blocking; drop if client is too slow (queue full)
                q.put_nowait(payload)
            except Exception:
                dead.append(q)
        for q in dead:
            _clients.remove(q)


def register_sse(app):
    """Register the SSE stream endpoint on the Flask app."""

    @app.route("/api/stream")
    def sse_stream():
        q = Queue(maxsize=200)

        # Register this client
        with _clients_lock:
            _clients.append(q)

        def generate():
            try:
                # Send initial burst
                for payload in _build_initial_burst():
                    yield payload

                # Then stream from queue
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
                "Connection": "keep-alive",
            },
        )


def _build_initial_burst() -> list[str]:
    """Build SSE payloads for initial data burst on connect."""
    burst = []
    for event, fn in [
        ("status", _get_status),
        ("devices", _get_devices),
        ("ble_devices", _get_ble),
        ("alerts", _get_alerts),
        ("services", _get_services),
    ]:
        try:
            data = fn()
            burst.append(f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n")
        except Exception as e:
            logger.debug(f"Initial burst error ({event}): {e}")
    return burst


def start_emitter():
    """
    Start the background emitter thread.
    Call this after the app is fully initialized.
    """
    def _emitter_loop():
        logger.info("SSE emitter thread started")
        last = {k: 0.0 for k in INTERVALS}

        while not state.shutdown.is_set():
            try:
                now = time.time()

                if now - last["status"] >= INTERVALS["status"]:
                    _broadcast("status", _get_status())
                    last["status"] = now

                if now - last["devices"] >= INTERVALS["devices"]:
                    _broadcast("devices", _get_devices())
                    last["devices"] = now

                if now - last["ble"] >= INTERVALS["ble"]:
                    _broadcast("ble_devices", _get_ble())
                    last["ble"] = now

                if now - last["alerts"] >= INTERVALS["alerts"]:
                    _broadcast("alerts", _get_alerts())
                    last["alerts"] = now

                if now - last["signals"] >= INTERVALS["signals"]:
                    _broadcast("signals", _get_signals())
                    last["signals"] = now

                if now - last["probes"] >= INTERVALS["probes"]:
                    _broadcast("probes", _get_probes())
                    last["probes"] = now

                if now - last["services"] >= INTERVALS["services"]:
                    _broadcast("services", _get_services())
                    last["services"] = now

            except Exception as e:
                logger.error(f"Emitter error: {e}")

            state.shutdown.wait(0.5)

        logger.info("SSE emitter thread stopped")

    t = threading.Thread(target=_emitter_loop, daemon=True, name="SSE-Emitter")
    t.start()
    return t


# ═══════════════════════════════════════════════════════════════════
#  Data getters (return dicts/lists, no emit)
# ═══════════════════════════════════════════════════════════════════

def _get_status():
    return get_system_status()


def _get_devices():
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
    devices.sort(key=lambda d: d["last_seen"], reverse=True)
    return devices


def _get_ble():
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
    return devs


def _get_alerts():
    try:
        con = get_read_connection()
        try:
            rows = con.execute(
                "SELECT timestamp, bssid, anomaly_type, severity, details "
                "FROM alerts ORDER BY timestamp DESC LIMIT 30"
            ).fetchall()
            return [{
                "timestamp": str(r[0]), "bssid": r[1],
                "anomaly_type": r[2], "severity": r[3],
                "details": r[4],
            } for r in rows]
        finally:
            con.close()
    except Exception as e:
        logger.debug(f"Alert data error: {e}")
        return []


def _get_signals():
    try:
        con = get_read_connection()
        try:
            rows = con.execute(
                "SELECT timestamp, signal_dbm, jitter_ms "
                "FROM signals ORDER BY timestamp DESC LIMIT 100"
            ).fetchall()
            return [{
                "timestamp": str(r[0]),
                "signal_dbm": r[1],
                "jitter_ms": r[2],
            } for r in rows]
        finally:
            con.close()
    except Exception as e:
        logger.debug(f"Signal data error: {e}")
        return []


def _get_probes():
    probes = []
    with state.lock:
        for client, ssids in list(state.probe_tracker.items())[:50]:
            probes.append({
                "client": client,
                "ssids": list(ssids)[:10],
            })
    return probes


def _get_services():
    with state.lock:
        return dict(state.service_status)