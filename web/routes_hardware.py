"""
Aegis-6 Hardware Routes — monitor mode, BLE, antenna, service status, diagnostics.

Endpoints:
  - Hardware detection: status, WiFi, BLE, GPS
  - Monitor/BLE control: start/stop
  - Setup wizard: detect, complete, ingest mode
  - Antenna profiles: list, active, set
  - Service status & diagnostics
  - Auth filter toggle
  - Auto setup
"""
import os
import logging
import subprocess as _sp
import time
import uuid
from copy import deepcopy
from flask import jsonify, request

from config import CONFIG
from web.middleware import require_confirmation
from state import state
from web.responses import json_error, json_status
from web.validators import _valid_iface, _sanitize_error, require_live_mode
from system_control import (
    stop_monitor_mode, stop_ble, get_system_status,
    start_pcap_capture, stop_pcap_capture,
)
from hardware_detect import (
    start_monitor_mode, start_ble,
    get_hardware_status, detect_wifi_adapters, detect_ble_interfaces,
    detect_gps_device, get_antenna_profiles, set_antenna_profile,
    get_active_antenna, run_auto_setup,
)

logger = logging.getLogger(__name__)


def _snapshot_config_state():
    from config import get_user_overrides
    return deepcopy(CONFIG), get_user_overrides()


def _save_config_or_rollback(snapshot, user_overrides, message):
    from config import restore_config_state, save_config
    if save_config(CONFIG):
        return None
    restore_config_state(snapshot, user_overrides)
    return json_error(message, 500)


# ── System Status ──────────────────────────────────────────────

def api_system_status():
    try:
        return jsonify(get_system_status())
    except Exception:
        request_id = str(uuid.uuid4())
        logger.error("system_status crashed [request_id=%s]", request_id, exc_info=True)
        response = jsonify({"error": "System status unavailable"})
        response.headers["X-Request-Id"] = request_id
        return response, 500


# ── Monitor Mode ───────────────────────────────────────────────

@require_confirmation
@require_live_mode
def api_monitor_start():
    data = request.get_json(silent=True) or {}
    iface = data.get('interface')
    if iface and not _valid_iface(iface):
        return json_error("Invalid interface name", 400)
    ok, msg = start_monitor_mode(iface)
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


@require_confirmation
@require_live_mode
def api_monitor_stop():
    ok, msg = stop_monitor_mode()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


# ── BLE Control ───────────────────────────────────────────────

@require_confirmation
@require_live_mode
def api_ble_start():
    data = request.get_json(silent=True) or {}
    iface = data.get('interface')
    if iface and not _valid_iface(iface):
        return json_error("Invalid interface name", 400)
    ok, msg = start_ble(iface)
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


@require_confirmation
@require_live_mode
def api_ble_stop():
    ok, msg = stop_ble()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


# ── Auth Filter Toggle ────────────────────────────────────────

@require_confirmation
def toggle_auth_filter():
    try:
        from wifi_handler import set_ignore_authorized, get_ignore_authorized
        current = get_ignore_authorized()
        set_ignore_authorized(not current)
        return jsonify({"ignore_authorized": not current})
    except Exception as e:
        return json_error("WiFi handler not available", 503, exc=e)


# ── Hardware Detection ─────────────────────────────────────────

def api_hardware_status():
    return jsonify(get_hardware_status())


def api_hardware_wifi():
    return jsonify(detect_wifi_adapters())


def api_hardware_ble():
    return jsonify(detect_ble_interfaces())


def api_hardware_gps():
    return jsonify(detect_gps_device())


@require_confirmation
def api_auto_setup():
    return jsonify(run_auto_setup())


# ── Setup Wizard ───────────────────────────────────────────────

def api_setup_detect():
    return jsonify({
        "wifi": detect_wifi_adapters(),
        "ble": detect_ble_interfaces(),
        "gps": detect_gps_device(),
    })


@require_confirmation
def api_setup_complete():
    from config import config_update
    snapshot, user_overrides = _snapshot_config_state()
    config_update("setup_complete", True)
    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist setup state",
    )
    if persist_error:
        return persist_error

    ingest_mode = CONFIG.get("ingest_mode", "live")

    if ingest_mode == "pcap":
        # PCAP mode: skip hardware services — replay is started via /api/pcap/replay/start
        svc_result = {"status": "ok", "message": "PCAP mode — upload a file to begin", "mode": "pcap"}
    else:
        # Live mode: start hardware services
        try:
            from main import start_deferred_services
            svc_result = start_deferred_services()
            svc_result["mode"] = "live"
        except Exception as e:
            logger.error(f"Failed to start deferred services: {e}", exc_info=True)
            svc_result = {"status": "error", "message": _sanitize_error(e), "mode": "live"}

    return jsonify({
        "status": "ok",
        "message": "Setup complete — " + ("PCAP replay mode" if ingest_mode == "pcap" else "services starting"),
        "services": svc_result,
    })


@require_confirmation
def api_ingest_mode_set():
    """Set the ingest mode (live or pcap). Called by setup wizard."""
    from config import config_update
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "")
    if mode not in ("live", "pcap"):
        return json_error("mode must be 'live' or 'pcap'", 400)
    snapshot, user_overrides = _snapshot_config_state()
    config_update("ingest_mode", mode)
    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist ingest mode",
    )
    if persist_error:
        return persist_error
    return json_status("ok", ingest_mode=mode)


# ── Antenna Profiles ───────────────────────────────────────────

def api_antenna_profiles():
    return jsonify(get_antenna_profiles())


def api_antenna_active():
    return jsonify(get_active_antenna())


@require_confirmation
def api_antenna_set():
    data = request.get_json(silent=True) or {}
    profile_id = data.get('profile')
    custom_gain = data.get('gain_dbi')
    if not profile_id:
        return json_error("profile required", 400)
    result = set_antenna_profile(profile_id, custom_gain)
    if "error" in result:
        return json_error(result["error"], result.get("status_code", 400))
    return jsonify(result)


# ── Service Status ─────────────────────────────────────────────

def api_service_status():
    with state.lock:
        return jsonify(dict(state.service_status))


# ── Diagnostics ────────────────────────────────────────────────

_diag_cache = {"data": None, "ts": 0}
_DIAG_TTL = 5


def api_system_diagnostics():
    now = time.time()
    if _diag_cache["data"] and (now - _diag_cache["ts"]) < _DIAG_TTL:
        return jsonify(_diag_cache["data"])
    diag = _build_diagnostics(_sp, now)
    _diag_cache["data"] = diag
    _diag_cache["ts"] = now
    return jsonify(diag)


def _diag_wifi_2g5g(_sp, now):
    """Diagnose 2.4/5GHz WiFi interface status."""
    wifi_iface = CONFIG.get("wifi_interface", "")
    wifi_diag = {
        "interface": wifi_iface,
        "monitor_mode": getattr(state, "monitor_mode_active", False),
        "current_channel": getattr(state, "current_channel", 0),
        "status": "not_configured",
    }
    if wifi_iface and _valid_iface(wifi_iface):
        try:
            r = _sp.run(["iw", "dev", wifi_iface, "info"], capture_output=True, text=True, timeout=3)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("type "):
                        wifi_diag["hw_mode"] = line.split("type ", 1)[1]
                    elif line.startswith("channel "):
                        wifi_diag["hw_channel"] = line.split("channel ", 1)[1]
                wifi_diag["status"] = "monitor" if wifi_diag.get("hw_mode") == "monitor" else "managed"
            else:
                wifi_diag["status"] = "missing"
                wifi_diag["error"] = r.stderr.strip()[:200]
        except Exception as e:
            wifi_diag["status"] = "error"
            logger.debug(f"WiFi diag error: {e}")
            wifi_diag["error"] = "Diagnostic check failed"
        try:
            r = _sp.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=3)
            if "Soft blocked: yes" in r.stdout or "Hard blocked: yes" in r.stdout:
                wifi_diag["rfkill_blocked"] = True
                wifi_diag["status"] = "blocked"
        except Exception as e:
            logger.debug(f"rfkill check failed: {e}", exc_info=True)
    elif wifi_iface:
        wifi_diag["status"] = "error"
        wifi_diag["error"] = f"Invalid interface name: {wifi_iface[:20]}"
    with state.lock:
        svc = dict(state.service_status.get("WiFiSniffer", {}))
    wifi_diag["service_status"] = svc.get("status", "unknown")
    wifi_diag["service_detail"] = svc.get("detail", "")
    return wifi_diag


def _diag_wifi_6g():
    """Diagnose 6GHz WiFi interface status."""
    wifi6g_iface = CONFIG.get("wifi_interface_6g", "")
    wifi6g_diag = {
        "interface": wifi6g_iface or "(none)",
        "monitor_mode": getattr(state, "monitor_mode_6g_active", False),
        "current_channel": getattr(state, "current_channel_6g", 0),
    }
    with state.lock:
        svc6 = dict(state.service_status.get("WiFiSniffer6G", {}))
    wifi6g_diag["service_status"] = svc6.get("status", "not_configured" if not wifi6g_iface else "unknown")
    return wifi6g_diag


def _diag_ble(_sp):
    """Diagnose BLE interface status."""
    ble_iface = CONFIG.get("ble_interface", "hci0")
    with state.lock:
        ble_dev_count = len(getattr(state, "ble_devices", {}))
    ble_diag = {
        "interface": ble_iface,
        "active": getattr(state, "ble_active", False),
        "devices_seen": ble_dev_count,
        "status": "unknown",
    }
    if _valid_iface(ble_iface):
        try:
            r = _sp.run(["btmgmt", "info"], capture_output=True, text=True, timeout=3)
            if r.returncode == 0:
                ble_diag["status"] = "available"
                if "current settings: powered" in r.stdout.lower():
                    ble_diag["powered"] = True
            else:
                ble_diag["status"] = "unavailable"
        except FileNotFoundError:
            ble_diag["status"] = "btmgmt_missing"
        except Exception as e:
            logger.debug(f"BLE diag error: {e}")
            ble_diag["error"] = "Diagnostic check failed"
    with state.lock:
        svc_ble = dict(state.service_status.get("BLEScanner", {}))
    ble_diag["service_status"] = svc_ble.get("status", "unknown")
    return ble_diag


def _diag_gps(_sp, now):
    """Diagnose GPS status."""
    with state.lock:
        gps = state.gps_cache.copy()
        gps_track_len = len(state.gps_track)
    gps_diag = {
        "lat": gps.get("lat", 0), "lon": gps.get("lon", 0),
        "mode": gps.get("mode", 0),
        "mode_label": {0: "No Fix", 1: "No Fix", 2: "2D Fix", 3: "3D Fix"}.get(gps.get("mode", 0), "Unknown"),
        "last_update_ago": round(now - gps.get("timestamp", 0), 1) if gps.get("timestamp") else None,
        "track_points": gps_track_len,
        "speed": gps.get("speed", 0), "altitude": gps.get("alt", 0),
        "satellites_seen": gps.get("satellites_seen", 0),
        "satellites_used": gps.get("satellites_used", 0),
    }
    with state.lock:
        svc_gps = dict(state.service_status.get("GPS", {}))
    gps_diag["service_status"] = svc_gps.get("status", "unknown")
    gps_diag["service_detail"] = svc_gps.get("detail", "")
    try:
        r = _sp.run(["pgrep", "-x", "gpsd"], capture_output=True, timeout=2)
        gps_diag["gpsd_running"] = r.returncode == 0
    except Exception as e:
        logger.debug(f"gpsd process check failed: {e}", exc_info=True)
        gps_diag["gpsd_running"] = None
    return gps_diag


def _diag_subsystems():
    """Diagnose subsystem status (correlation, rules, identity, etc.)."""
    with state.lock:
        chains_detected = len(state.reported_chains)
        chain_candidates = len(state.chain_candidates)
        identity_count = len(state.mac_to_identity)

    subsystems = {
        "database": {
            "active": True,
            "write_queue_size": state.write_queue.qsize(),
            "write_queue_max": state.write_queue.maxsize,
        },
        "correlation": {
            "active": state.correlation_engine is not None,
            "chains_detected": chains_detected,
            "chain_candidates": chain_candidates,
        },
        "rules_engine": {"active": state.rules_engine is not None},
        "agent": {"active": state.agent is not None},
        "identity_engine": {
            "active": state.identity_engine is not None,
            "identities": identity_count,
        },
        "pcap": {
            "active": getattr(state, "pcap_active", False),
            "file": getattr(state, "pcap_file", None),
        },
    }

    if state.rules_engine:
        try:
            rs = state.rules_engine.get_rules_status()
            subsystems["rules_engine"]["rules_loaded"] = rs.get("total_rules", 0)
            subsystems["rules_engine"]["trigger_counts"] = rs.get("trigger_counts", {})
        except Exception as e:
            logger.debug(f"Rules engine status fetch failed: {e}", exc_info=True)

    return subsystems


def _build_diagnostics(_sp, now):
    """Build the full diagnostics dict.

    Redacts internal details (interface names, GPS coordinates) to avoid
    information disclosure to unauthenticated clients.
    """
    sensor_data = {
        "wifi_2g5g": _diag_wifi_2g5g(_sp, now),
        "wifi_6g": _diag_wifi_6g(),
        "ble": _diag_ble(_sp),
        "gps": _diag_gps(_sp, now),
    }

    # Redact interface names — attackers don't need to know iface layout
    for key in ("wifi_2g5g", "wifi_6g", "ble"):
        section = sensor_data.get(key)
        if isinstance(section, dict):
            section.pop("interface", None)
            section.pop("device", None)

    # Redact precise GPS coordinates — expose only status/mode
    gps = sensor_data.get("gps")
    if isinstance(gps, dict):
        for field in ("lat", "lon", "altitude", "speed", "last_update_ago",
                       "track_points", "satellites_seen", "satellites_used"):
            gps.pop(field, None)

    diag = {
        "sensors": sensor_data,
        "subsystems": _diag_subsystems(),
        "config": {
            "setup_complete": CONFIG.get("setup_complete", False),
        },
    }
    return diag


# ── PCAP Capture ───────────────────────────────────────────────

@require_confirmation
@require_live_mode
def api_pcap_start():
    ok, result = start_pcap_capture()
    if not ok:
        return json_status("error", 400, message=result)
    return json_status("recording", file=result)


@require_confirmation
@require_live_mode
def api_pcap_stop():
    ok, result = stop_pcap_capture()
    if not ok:
        return json_status("error", 400, message=result)
    return json_status("stopped", file=result)


# ── Route Registration ─────────────────────────────────────────

def register_hardware_routes(app):
    """Register all hardware route handlers with the Flask app."""
    app.add_url_rule('/api/system/status', 'api_system_status', api_system_status)
    app.add_url_rule('/api/system/monitor/start', 'api_monitor_start', api_monitor_start, methods=['POST'])
    app.add_url_rule('/api/system/monitor/stop', 'api_monitor_stop', api_monitor_stop, methods=['POST'])
    app.add_url_rule('/api/system/ble/start', 'api_ble_start', api_ble_start, methods=['POST'])
    app.add_url_rule('/api/system/ble/stop', 'api_ble_stop', api_ble_stop, methods=['POST'])
    app.add_url_rule('/api/auth_filter/toggle', 'toggle_auth_filter', toggle_auth_filter, methods=['POST'])
    app.add_url_rule('/api/hardware/status', 'api_hardware_status', api_hardware_status)
    app.add_url_rule('/api/hardware/wifi', 'api_hardware_wifi', api_hardware_wifi)
    app.add_url_rule('/api/hardware/ble', 'api_hardware_ble', api_hardware_ble)
    app.add_url_rule('/api/hardware/gps', 'api_hardware_gps', api_hardware_gps)
    app.add_url_rule('/api/hardware/auto_setup', 'api_auto_setup', api_auto_setup, methods=['POST'])
    app.add_url_rule('/api/setup/detect', 'api_setup_detect', api_setup_detect)
    app.add_url_rule('/api/setup/complete', 'api_setup_complete', api_setup_complete, methods=['POST'])
    app.add_url_rule('/api/setup/ingest-mode', 'api_ingest_mode_set', api_ingest_mode_set, methods=['POST'])
    app.add_url_rule('/api/antenna/profiles', 'api_antenna_profiles', api_antenna_profiles)
    app.add_url_rule('/api/antenna/active', 'api_antenna_active', api_antenna_active)
    app.add_url_rule('/api/antenna/set', 'api_antenna_set', api_antenna_set, methods=['POST'])
    app.add_url_rule('/api/system/services', 'api_service_status', api_service_status)
    app.add_url_rule('/api/system/diagnostics', 'api_system_diagnostics', api_system_diagnostics)
    app.add_url_rule('/api/pcap/start', 'api_pcap_start', api_pcap_start, methods=['POST'])
    app.add_url_rule('/api/pcap/stop', 'api_pcap_stop', api_pcap_stop, methods=['POST'])
