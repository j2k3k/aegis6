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
import logging
import subprocess as _sp
import time
import uuid
from flask import jsonify, request

from config import CONFIG, typed_config
from web.middleware import require_confirmation
from state import state
from web.responses import json_error, json_status, json_ok
from web.validators import _valid_iface, _sanitize_error, require_live_mode
from web.config_helpers import snapshot_config_state as _snapshot_config_state, save_config_or_rollback as _save_config_or_rollback
from web.route_constants import (
    DIAG_CACHE_TTL, CMD_TIMEOUT, ERROR_MSG_TRUNCATE, IFACE_NAME_TRUNCATE,
)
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


# ── System Status ──────────────────────────────────────────────

def api_system_status():
    try:
        return json_ok(get_system_status())
    except Exception as exc:
        logger.error("System status failed: %s", exc, exc_info=True)
        return json_error("System status unavailable", 500)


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
        return json_ok({"ignore_authorized": not current})
    except (ImportError, ModuleNotFoundError, AttributeError) as e:
        return json_error("WiFi handler not available", 503, exc=e)


# ── GPS Source Configuration ───────────────────────────────────

def api_gps_source():
    """GET: return current GPS source config. PUT/POST: change GPS source."""
    from gps_handler import get_gps
    if request.method == 'GET':
        gps = get_gps()
        configured = CONFIG.get("gps_source", "both")
        return json_ok({
            "source": configured,
            "configured_source": configured,
            "mode": gps.get("mode", 0),
            "lat": gps.get("lat", 0),
            "lon": gps.get("lon", 0),
            "accuracy": gps.get("accuracy", 0),
            "gps_source_label": gps.get("source", "unknown"),
            "timestamp": gps.get("timestamp", 0),
            "satellites_seen": gps.get("satellites_seen", 0),
            "satellites_used": gps.get("satellites_used", 0),
        })
    # PUT — change source
    data = request.get_json(silent=True) or {}
    new_source = data.get("source", "").lower()
    if new_source not in ("both", "gps", "wifi"):
        return json_error("source must be 'both', 'gps', or 'wifi'", 400)
    from config import config_update
    config_update("gps_source", new_source)
    # Signal GPS poller to restart with new config (no app restart needed)
    state.gps_reload.set()
    logger.info("GPS source changed to: %s (hot-reload signalled)", new_source)
    return json_ok({"source": new_source, "configured_source": new_source})


# ── Hardware Detection ─────────────────────────────────────────

def api_hardware_status():
    return json_ok(get_hardware_status())


def api_hardware_wifi():
    return json_ok(detect_wifi_adapters())


def api_hardware_ble():
    return json_ok(detect_ble_interfaces())


def api_hardware_gps():
    return json_ok(detect_gps_device())


@require_confirmation
def api_auto_setup():
    return json_ok(run_auto_setup())


# ── Setup Wizard ───────────────────────────────────────────────

def api_setup_detect():
    return json_ok({
        "wifi": detect_wifi_adapters(),
        "ble": detect_ble_interfaces(),
        "gps": detect_gps_device(),
    })


@require_confirmation
def api_setup_complete():
    from config import config_update
    tc = typed_config()
    snapshot, user_overrides = _snapshot_config_state()
    config_update("setup_complete", True)
    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist setup state",
    )
    if persist_error:
        return persist_error

    ingest_mode = tc.setup.ingest_mode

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

    return json_ok({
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
    return json_ok(get_antenna_profiles())


def api_antenna_active():
    return json_ok(get_active_antenna())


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
    return json_ok(result)


# ── Service Status ─────────────────────────────────────────────

def api_service_status():
    with state.lock:
        return json_ok(dict(state.service_status))


# ── Service Install ───────────────────────────────────────────

# Allowlisted install commands — only these exact prefixes are permitted
_ALLOWED_INSTALL_PREFIXES = (
    "git clone https://github.com/HackingDave/btrpa-scan",
    "pip install --break-system-packages ",
    "pip install ",
)


def api_system_install():
    """Install an optional service dependency. Only allowlisted commands."""
    data = request.get_json(silent=True) or {}
    service = data.get("service", "")
    command = data.get("command", "")

    if not service or not command:
        return json_error("Missing 'service' and 'command'", 400)

    # Validate against allowlist
    if not any(command.startswith(prefix) for prefix in _ALLOWED_INSTALL_PREFIXES):
        logger.warning("Install rejected — command not allowlisted: %s", command[:100])
        return json_error("Command not permitted", 403)

    # Split compound commands (&&) and validate each part
    parts = [p.strip() for p in command.split("&&")]
    for part in parts:
        if not any(part.startswith(prefix) for prefix in _ALLOWED_INSTALL_PREFIXES):
            logger.warning("Install rejected — sub-command not allowlisted: %s", part[:100])
            return json_error("Command not permitted", 403)

    # For git clone: if destination already exists, do a pull instead
    clone_part = parts[0] if parts[0].startswith("git clone ") else None
    if clone_part:
        import os
        # Extract repo dir from the clone URL (first part only), not the full compound command
        repo_dir = clone_part.rstrip("/").split("/")[-1].replace(".git", "")
        clone_path = f"/tmp/{repo_dir}"
        if os.path.isdir(clone_path):
            logger.info("Install: %s already exists — pulling latest", clone_path)
            # Replace only the clone part; keep remaining commands (pip install, etc.)
            parts[0] = f"git -C {clone_path} pull"
            command = " && ".join(parts)

    logger.info("Installing %s: %s", service, command)
    try:
        result = _sp.run(
            command, shell=True, capture_output=True, text=True,
            timeout=120, cwd="/tmp"
        )
        # If clone failed because dir exists (race or missed check), retry with pull + remaining parts
        if result.returncode == 128 and "already exists" in (result.stderr or ""):
            clone_cmd = parts[0] if parts[0].startswith("git clone ") or parts[0].startswith("git -C ") else parts[0]
            repo_dir = clone_cmd.rstrip("/").split("/")[-1].replace(".git", "")
            pull_path = f"/tmp/{repo_dir}"
            logger.info("Clone conflict — falling back to pull in %s", pull_path)
            retry_parts = [f"git -C {pull_path} pull"] + parts[1:]
            retry_cmd = " && ".join(retry_parts)
            result = _sp.run(
                retry_cmd, shell=True, capture_output=True,
                text=True, timeout=120, cwd="/tmp"
            )
        if result.returncode == 0:
            state.set_service_status(service, {
                "status": "unavailable",
                "reason": "Installed — restart Aegis-6 to activate",
            })
            return json_ok({"message": "Installed — restart Aegis-6 to activate", "output": result.stdout[-500:]})
        else:
            return json_error(
                f"Install failed (exit {result.returncode}): {result.stderr[-300:]}",
                500
            )
    except _sp.TimeoutExpired:
        return json_error("Install timed out (120s)", 500)
    except Exception as e:
        logger.error("Install error for %s: %s", service, e)
        return json_error(str(e), 500)


# ── Diagnostics ────────────────────────────────────────────────

_diag_cache = {"data": None, "ts": 0}


def api_system_diagnostics():
    now = time.time()
    if _diag_cache["data"] and (now - _diag_cache["ts"]) < DIAG_CACHE_TTL:
        return json_ok(_diag_cache["data"])
    diag = _build_diagnostics(_sp, now)
    _diag_cache["data"] = diag
    _diag_cache["ts"] = now
    return json_ok(diag)


def _diag_wifi_2g5g(_sp, now):
    """Diagnose 2.4/5GHz WiFi interface status."""
    tc = typed_config()
    wifi_iface = tc.wifi.interface
    wifi_diag = {
        "interface": wifi_iface,
        "monitor_mode": state.monitor_mode_active,
        "current_channel": state.current_channel,
        "status": "not_configured",
    }
    if wifi_iface and _valid_iface(wifi_iface):
        try:
            r = _sp.run(["iw", "dev", wifi_iface, "info"], capture_output=True, text=True, timeout=CMD_TIMEOUT)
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
                wifi_diag["error"] = r.stderr.strip()[:ERROR_MSG_TRUNCATE]
        except (OSError, TimeoutError, FileNotFoundError) as e:
            wifi_diag["status"] = "error"
            logger.debug(f"WiFi diag error: {e}")
            wifi_diag["error"] = "Diagnostic check failed"
        try:
            r = _sp.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=CMD_TIMEOUT)
            if "Soft blocked: yes" in r.stdout or "Hard blocked: yes" in r.stdout:
                wifi_diag["rfkill_blocked"] = True
                wifi_diag["status"] = "blocked"
        except (OSError, TimeoutError, FileNotFoundError) as e:
            logger.debug(f"rfkill check failed: {e}", exc_info=True)
    elif wifi_iface:
        wifi_diag["status"] = "error"
        wifi_diag["error"] = f"Invalid interface name: {wifi_iface[:IFACE_NAME_TRUNCATE]}"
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
        "monitor_mode": state.monitor_mode_6g_active,
        "current_channel": state.current_channel_6g,
    }
    with state.lock:
        svc6 = dict(state.service_status.get("WiFiSniffer6G", {}))
    wifi6g_diag["service_status"] = svc6.get("status", "not_configured" if not wifi6g_iface else "unknown")
    return wifi6g_diag


def _diag_ble(_sp):
    """Diagnose BLE interface status."""
    ble_iface = CONFIG.get("ble_interface", "hci0")
    with state.lock:
        ble_dev_count = len(state.ble_devices)
    ble_diag = {
        "interface": ble_iface,
        "active": state.ble_active,
        "devices_seen": ble_dev_count,
        "status": "unknown",
    }
    if _valid_iface(ble_iface):
        try:
            r = _sp.run(["btmgmt", "info"], capture_output=True, text=True, timeout=CMD_TIMEOUT)
            if r.returncode == 0:
                ble_diag["status"] = "available"
                if "current settings: powered" in r.stdout.lower():
                    ble_diag["powered"] = True
            else:
                ble_diag["status"] = "unavailable"
        except FileNotFoundError:
            ble_diag["status"] = "btmgmt_missing"
        except (OSError, TimeoutError) as e:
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
    except (OSError, TimeoutError, FileNotFoundError) as e:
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
            "active": state.pcap_active,
            "file": state.pcap_file,
        },
    }

    if state.rules_engine:
        try:
            rs = state.rules_engine.get_rules_status()
            subsystems["rules_engine"]["rules_loaded"] = rs.get("total_rules", 0)
            subsystems["rules_engine"]["trigger_counts"] = rs.get("trigger_counts", {})
        except (AttributeError, TypeError, KeyError) as e:
            logger.debug(f"Rules engine status fetch failed: {e}", exc_info=True)

    return subsystems


def _build_diagnostics(_sp, now):
    """Build the full diagnostics dict.

    Redacts internal details (interface names, GPS coordinates) to avoid
    information disclosure to unauthenticated clients.
    """
    tc = typed_config()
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
            "setup_complete": tc.setup.complete,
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

def api_alert_pcap_toggle():
    """Get or set alert_pcap_enabled. GET returns current state, POST toggles/sets."""
    from config import CONFIG, config_update
    if request.method == 'GET':
        return jsonify({"enabled": CONFIG.get("alert_pcap_enabled", False)})
    data = request.get_json(silent=True) or {}
    enabled = bool(data.get("enabled", not CONFIG.get("alert_pcap_enabled", False)))
    snapshot, user_overrides = _snapshot_config_state()
    config_update("alert_pcap_enabled", enabled)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist alert PCAP setting")
    if persist_error:
        return persist_error
    # Update the live singleton
    try:
        from engines.pcap_on_alert import alert_pcap
        alert_pcap._enabled = enabled
    except Exception as e:
        logger.debug(f"Failed to update alert_pcap singleton: {e}")
    return jsonify({"enabled": enabled})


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
    app.add_url_rule('/api/gps/source', 'api_gps_source', api_gps_source, methods=['GET', 'PUT', 'POST'])
    app.add_url_rule('/api/hardware/auto_setup', 'api_auto_setup', api_auto_setup, methods=['POST'])
    app.add_url_rule('/api/setup/detect', 'api_setup_detect', api_setup_detect)
    app.add_url_rule('/api/setup/complete', 'api_setup_complete', api_setup_complete, methods=['POST'])
    app.add_url_rule('/api/setup/ingest-mode', 'api_ingest_mode_set', api_ingest_mode_set, methods=['POST'])
    app.add_url_rule('/api/antenna/profiles', 'api_antenna_profiles', api_antenna_profiles)
    app.add_url_rule('/api/antenna/active', 'api_antenna_active', api_antenna_active)
    app.add_url_rule('/api/antenna/set', 'api_antenna_set', api_antenna_set, methods=['POST'])
    app.add_url_rule('/api/system/services', 'api_service_status', api_service_status)
    app.add_url_rule('/api/system/install', 'api_system_install', api_system_install, methods=['POST'])
    app.add_url_rule('/api/system/diagnostics', 'api_system_diagnostics', api_system_diagnostics)
    app.add_url_rule('/api/pcap/start', 'api_pcap_start', api_pcap_start, methods=['POST'])
    app.add_url_rule('/api/pcap/stop', 'api_pcap_stop', api_pcap_stop, methods=['POST'])
    app.add_url_rule('/api/pcap/alert-capture', 'api_alert_pcap_toggle', api_alert_pcap_toggle, methods=['GET', 'POST'])
