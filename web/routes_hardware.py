"""Aegis-6 Hardware Routes — monitor mode, BLE, antenna, service status, diagnostics."""
import logging, subprocess as _sp, time, uuid
from typing import Any
from flask import jsonify, request
from config import CONFIG, typed_config
from web.middleware import require_confirmation
from state import state
from web.responses import json_error, json_status, json_ok
from web.validators import _valid_iface, _sanitize_error, require_live_mode
from web.config_helpers import snapshot_config_state as _snapshot_config_state, save_config_or_rollback as _save_config_or_rollback
from web.route_constants import (DIAG_CACHE_TTL, CMD_TIMEOUT, ERROR_MSG_TRUNCATE, IFACE_NAME_TRUNCATE)
from system_control import (stop_monitor_mode, stop_ble, get_system_status, start_pcap_capture, stop_pcap_capture)
from hardware_detect import (start_monitor_mode, start_ble, get_hardware_status, detect_wifi_adapters, detect_ble_interfaces, detect_gps_device, get_antenna_profiles, set_antenna_profile, get_active_antenna, run_auto_setup)

logger = logging.getLogger(__name__)

# ── System Status ──────────────────────────────────────

def api_system_status():
    try:
        return json_ok(get_system_status())
    except Exception as exc:
        logger.error("System status failed: %s", exc, exc_info=True)
        return json_error("System status unavailable", 500)

# ── Monitor Mode ───────────────────────────────────────

@require_confirmation
@require_live_mode
def api_monitor_start():
    data = request.get_json(silent=True) or {}
    iface = data.get('interface')
    if iface and not _valid_iface(iface): return json_error("Invalid interface name", 400)
    ok, msg = start_monitor_mode(iface)
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)

@require_confirmation
@require_live_mode
def api_monitor_stop():
    ok, msg = stop_monitor_mode()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)

# ── BLE Control ────────────────────────────────────────

@require_confirmation
@require_live_mode
def api_ble_start():
    data = request.get_json(silent=True) or {}
    iface = data.get('interface')
    if iface and not _valid_iface(iface): return json_error("Invalid interface name", 400)
    ok, msg = start_ble(iface)
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)

@require_confirmation
@require_live_mode
def api_ble_stop():
    ok, msg = stop_ble()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)

# ── Auth Filter Toggle ────────────────────────────────

@require_confirmation
def toggle_auth_filter():
    try:
        from wifi_handler import set_ignore_authorized, get_ignore_authorized
        current = get_ignore_authorized()
        set_ignore_authorized(not current)
        return json_ok({"ignore_authorized": not current})
    except (ImportError, ModuleNotFoundError, AttributeError) as e:
        return json_error("WiFi handler not available", 503, exc=e)

# ── GPS Source Configuration ───────────────────────────

def api_gps_source():
    from gps_handler import get_gps
    if request.method == 'GET':
        gps = get_gps()
        configured = CONFIG.get("gps_source", "both")
        return json_ok({"source": configured, "configured_source": configured, "mode": gps.get("mode", 0), "lat": gps.get("lat", 0), "lon": gps.get("lon", 0), "accuracy": gps.get("accuracy", 0), "gps_source_label": gps.get("source", "unknown"), "timestamp": gps.get("timestamp", 0), "satellites_seen": gps.get("satellites_seen", 0), "satellites_used": gps.get("satellites_used", 0)})
    data = request.get_json(silent=True) or {}
    new_source = data.get("source", "").lower()
    if new_source not in ("both", "gps", "wifi"): return json_error("source must be 'both', 'gps', or 'wifi'", 400)
    from config import config_update
    config_update("gps_source", new_source, persist=True)
    state.gps_reload.set()
    logger.info("GPS source changed to: %s", new_source)
    return json_ok({"source": new_source, "configured_source": new_source})

# ── Hardware Detection ─────────────────────────────────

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

# ── Setup Wizard ───────────────────────────────────────

def api_setup_detect():
    return json_ok({"wifi": detect_wifi_adapters(), "ble": detect_ble_interfaces(), "gps": detect_gps_device()})

@require_confirmation
def api_setup_complete():
    from config import config_update
    snapshot, user_overrides = _snapshot_config_state()
    config_update("setup_complete", True)
    config_update("collection_armed", True)          # arm collection on initial setup
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist setup state")
    if persist_error: return persist_error
    ingest_mode = typed_config().setup.ingest_mode
    if ingest_mode == "pcap":
        svc_result = {"status": "ok", "message": "PCAP mode — upload a file to begin", "mode": "pcap"}
    else:
        try:
            from main import start_deferred_services
            svc_result = start_deferred_services()
            svc_result["mode"] = "live"
        except Exception as e:
            logger.error(f"Failed to start deferred services: {e}", exc_info=True)
            svc_result = {"status": "error", "message": _sanitize_error(e), "mode": "live"}

    svc_ok = svc_result.get("status") not in ("error",)
    overall_status = "ok" if svc_ok else "partial"
    msg = "Setup complete — " + ("PCAP replay mode" if ingest_mode == "pcap" else "services starting")
    if not svc_ok:
        msg = "Setup saved but service startup failed — check hardware and retry"
    return json_ok({"status": overall_status, "message": msg, "services": svc_result})

@require_confirmation
def api_ingest_mode_set():
    from config import config_update
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "")
    if mode not in ("live", "pcap"): return json_error("mode must be 'live' or 'pcap'", 400)
    snapshot, user_overrides = _snapshot_config_state()
    config_update("ingest_mode", mode)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist ingest mode")
    return persist_error if persist_error else json_status("ok", ingest_mode=mode)


# ── Collection Arming ─────────────────────────────────

def api_collection_status():
    """Return whether collection is armed and setup is complete."""
    return json_ok({
        "collection_armed": CONFIG.get("collection_armed", False),
        "setup_complete": CONFIG.get("setup_complete", False),
    })


@require_confirmation
def api_arm_collection():
    """Re-arm collection after a restart. Sets collection_armed=True and starts deferred services."""
    from config import config_update
    if not CONFIG.get("setup_complete", False):
        return json_error("Setup wizard must be completed first", 400)
    data = request.get_json(silent=True) or {}
    # Optionally apply ingestion filter preset or custom filters
    filters = data.get("ingestion_filters")
    preset = data.get("preset")
    if preset and preset in _INGESTION_PRESETS:
        config_update("ingestion_filters", dict(_INGESTION_PRESETS[preset]))
    elif filters and isinstance(filters, dict):
        current = dict(CONFIG.get("ingestion_filters", {}))
        for section in ("frame_types", "device_classes"):
            if section in filters and isinstance(filters[section], dict):
                if section not in current:
                    current[section] = {}
                current[section].update(filters[section])
        if "ble_enabled" in filters:
            current["ble_enabled"] = bool(filters["ble_enabled"])
        config_update("ingestion_filters", current)
    config_update("collection_armed", True)
    ingest_mode = typed_config().setup.ingest_mode
    if ingest_mode == "pcap":
        return json_ok({"status": "ok", "message": "Collection armed — PCAP mode", "mode": "pcap"})
    try:
        from main import start_deferred_services
        svc_result = start_deferred_services()
        svc_result["mode"] = "live"
    except Exception as e:
        logger.error(f"Failed to start deferred services on re-arm: {e}", exc_info=True)
        svc_result = {"status": "error", "message": _sanitize_error(e), "mode": "live"}
    return json_ok({"status": "ok", "message": "Collection armed — services starting", "services": svc_result})


# ── Ingestion Filters ─────────────────────────────────

from config_schema import INGESTION_PRESETS as _INGESTION_PRESETS


def api_ingestion_filters_get():
    return json_ok(CONFIG.get("ingestion_filters", {}))


@require_confirmation
def api_ingestion_filters_set():
    from config import config_update
    data = request.get_json(silent=True) or {}
    current = dict(CONFIG.get("ingestion_filters", {}))
    # Merge provided keys into current filters
    for section in ("frame_types", "device_classes"):
        if section in data and isinstance(data[section], dict):
            if section not in current:
                current[section] = {}
            current[section].update(data[section])
    if "ble_enabled" in data:
        current["ble_enabled"] = bool(data["ble_enabled"])
    snapshot, user_overrides = _snapshot_config_state()
    config_update("ingestion_filters", current)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist ingestion filters")
    return persist_error if persist_error else json_ok(current)


def api_ingestion_preset():
    data = request.get_json(silent=True) or {}
    preset_name = data.get("preset", "")
    if preset_name not in _INGESTION_PRESETS:
        return json_error(f"Unknown preset: {preset_name}. Available: {', '.join(_INGESTION_PRESETS)}", 400)
    return json_ok(_INGESTION_PRESETS[preset_name])


@require_confirmation
def api_ingestion_preset_apply():
    from config import config_update
    from copy import deepcopy
    data = request.get_json(silent=True) or {}
    preset_name = data.get("preset", "")
    if preset_name not in _INGESTION_PRESETS:
        return json_error(f"Unknown preset: {preset_name}. Available: {', '.join(_INGESTION_PRESETS)}", 400)
    filters = deepcopy(_INGESTION_PRESETS[preset_name])
    snapshot, user_overrides = _snapshot_config_state()
    config_update("ingestion_filters", filters)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist ingestion preset")
    return persist_error if persist_error else json_ok({"preset": preset_name, "filters": filters})


# ── Antenna Profiles ───────────────────────────────────

def api_antenna_profiles():
    return json_ok(get_antenna_profiles())

def api_antenna_active():
    return json_ok(get_active_antenna())

@require_confirmation
def api_antenna_set():
    data = request.get_json(silent=True) or {}
    profile_id, custom_gain = data.get('profile'), data.get('gain_dbi')
    if not profile_id: return json_error("profile required", 400)
    result = set_antenna_profile(profile_id, custom_gain)
    if "error" in result: return json_error(result["error"], result.get("status_code", 400))
    return json_ok(result)

# ── Service Status ─────────────────────────────────────

def api_service_status():
    with state.lock.read():
        return json_ok(dict(state.service_status))

# ── Service Install ───────────────────────────────────

import os as _os
import re as _re

# Strict allowlist: only known-safe install commands (no shell=True)
_ALLOWED_REPO_URL = "https://github.com/HackingDave/btrpa-scan"
_SAFE_REPO_DIR_RE = _re.compile(r'^[a-zA-Z0-9_-]+$')  # alphanumeric repo dirs only

def _run_cmd(args: list, timeout: int = 120) -> '_sp.CompletedProcess':
    """Run a command as argument list (never shell=True)."""
    return _sp.run(args, capture_output=True, text=True, timeout=timeout, cwd="/tmp")

@require_confirmation
def api_system_install():
    data = request.get_json(silent=True) or {}
    service, command = data.get("service", ""), data.get("command", "")
    if not service or not command:
        return json_error("service and command required", 400)

    # Fixed allowlist of installable packages — pip install runs setup.py
    # which is arbitrary code execution, so we restrict to known-good packages.
    _ALLOWED_PACKAGES = frozenset({
        "btrpa-scan", "gpsd-py3", "pynmea2", "bleak",
    })

    # Parse and validate each sub-command against strict allowlist
    parts = [p.strip() for p in command.split("&&")]
    cmd_sequences = []  # list of arg-lists to run in order

    for part in parts:
        tokens = part.split()
        if not tokens:
            return json_error("Empty sub-command", 400)

        if tokens[0] == "git" and len(tokens) >= 3 and tokens[1] == "clone":
            # Only allow cloning our known repo
            url = tokens[2]
            if url.rstrip("/").rstrip(".git") != _ALLOWED_REPO_URL.rstrip("/").rstrip(".git"):
                logger.warning("Install rejected: unauthorized repo %s", url[:100])
                return json_error("Only btrpa-scan repo is permitted", 403)
            repo_dir = url.rstrip("/").split("/")[-1].replace(".git", "")
            if not _SAFE_REPO_DIR_RE.match(repo_dir):
                return json_error("Invalid repository name", 400)
            clone_path = f"/tmp/{repo_dir}"
            if _os.path.isdir(clone_path):
                logger.info("Install: %s exists — pulling latest", clone_path)
                cmd_sequences.append(["git", "-C", clone_path, "pull"])
            else:
                cmd_sequences.append(["git", "clone", _ALLOWED_REPO_URL, clone_path])

        elif tokens[0] == "pip" and "install" in tokens:
            # Only allow known-good packages — pip install runs arbitrary setup.py
            safe_tokens = ["pip", "install", "--break-system-packages"]
            rejected = []
            for tok in tokens[2:]:
                if tok.startswith("-") and tok not in ("--break-system-packages", "--user", "--upgrade", "-U"):
                    continue
                if tok == "install":
                    continue
                # Strip version specifiers for allowlist check
                pkg_name = _re.split(r'[><=!]', tok)[0].lower()
                if pkg_name in _ALLOWED_PACKAGES:
                    safe_tokens.append(tok)
                else:
                    rejected.append(tok)
            if rejected:
                logger.warning("Install rejected: unauthorized packages %s", rejected)
                return json_error(f"Package(s) not in allowlist: {', '.join(rejected)}", 403)
            if len(safe_tokens) <= 3:
                return json_error("No valid packages specified", 400)
            cmd_sequences.append(safe_tokens)

        else:
            logger.warning("Install rejected: unrecognized command %s", part[:100])
            return json_error("Command not permitted", 403)

    logger.info("Installing %s: %s", service, [" ".join(c) for c in cmd_sequences])
    try:
        last_result = None
        for args in cmd_sequences:
            last_result = _run_cmd(args)
            if last_result.returncode == 128 and "already exists" in (last_result.stderr or ""):
                # Clone conflict — fall back to pull
                repo_dir = args[-1].rstrip("/").split("/")[-1]
                pull_path = f"/tmp/{repo_dir}"
                logger.info("Clone conflict — falling back to pull in %s", pull_path)
                last_result = _run_cmd(["git", "-C", pull_path, "pull"])
            if last_result.returncode != 0:
                return json_error(
                    f"Install failed ({last_result.returncode}): {last_result.stderr[-300:]}", 500)
        state.set_service_status(service, {"status": "unavailable", "reason": "Installed — restart Aegis-6"})
        try:
            from engines.audit_log import audit_log
            from web.routes_ops_auth import _current_operator
            audit_log.log("SYSTEM", "PACKAGE_INSTALLED", operator=_current_operator(), target=service, details=command[:200])
        except Exception:
            pass
        stdout = last_result.stdout[-500:] if last_result else ""
        return json_ok({"message": "Installed — restart Aegis-6 to activate", "output": stdout})
    except _sp.TimeoutExpired:
        return json_error("Install timed out (120s)", 500)
    except Exception as e:
        logger.error("Install error for %s: %s", service, e)
        return json_error(str(e), 500)

# ── Diagnostics ────────────────────────────────────────

_diag_cache: dict[str, Any] = {"data": None, "ts": 0.0}

def api_system_diagnostics():
    now = time.time()
    if _diag_cache["data"] and (now - float(_diag_cache["ts"])) < DIAG_CACHE_TTL:
        return json_ok(_diag_cache["data"])
    diag = _build_diagnostics(_sp, now)
    _diag_cache["data"], _diag_cache["ts"] = diag, now
    return json_ok(diag)

def _diag_wifi_2g5g(_sp, now):
    tc = typed_config()
    wifi_iface, wifi_diag = tc.wifi.interface, {"interface": tc.wifi.interface, "monitor_mode": state.monitor_mode_active, "current_channel": state.current_channel, "status": "not_configured"}
    if wifi_iface and _valid_iface(wifi_iface):
        try:
            r = _sp.run(["iw", "dev", wifi_iface, "info"], capture_output=True, text=True, timeout=CMD_TIMEOUT)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("type "): wifi_diag["hw_mode"] = line.split("type ", 1)[1]
                    elif line.startswith("channel "): wifi_diag["hw_channel"] = line.split("channel ", 1)[1]
                wifi_diag["status"] = "monitor" if wifi_diag.get("hw_mode") == "monitor" else "managed"
            else:
                wifi_diag["status"], wifi_diag["error"] = "missing", r.stderr.strip()[:ERROR_MSG_TRUNCATE]
        except (OSError, TimeoutError, FileNotFoundError) as e:
            wifi_diag["status"], wifi_diag["error"] = "error", "Diagnostic check failed"
            logger.debug(f"WiFi diag: {e}")
        try:
            r = _sp.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=CMD_TIMEOUT)
            if "Soft blocked: yes" in r.stdout or "Hard blocked: yes" in r.stdout:
                wifi_diag["rfkill_blocked"], wifi_diag["status"] = True, "blocked"
        except (OSError, TimeoutError, FileNotFoundError) as e:
            logger.debug(f"rfkill check: {e}")
    elif wifi_iface:
        wifi_diag["status"], wifi_diag["error"] = "error", f"Invalid interface: {wifi_iface[:IFACE_NAME_TRUNCATE]}"
    with state.lock:
        svc = dict(state.service_status.get("WiFiSniffer", {}))
    wifi_diag["service_status"], wifi_diag["service_detail"] = svc.get("status", "unknown"), svc.get("detail", "")
    return wifi_diag

def _diag_wifi_6g():
    wifi6g_iface = CONFIG.get("wifi_interface_6g", "")
    wifi6g_diag = {"interface": wifi6g_iface or "(none)", "monitor_mode": state.monitor_mode_6g_active, "current_channel": state.current_channel_6g}
    with state.lock:
        svc6 = dict(state.service_status.get("WiFiSniffer6G", {}))
    wifi6g_diag["service_status"] = svc6.get("status", "not_configured" if not wifi6g_iface else "unknown")
    return wifi6g_diag

def _diag_ble(_sp):
    ble_iface = CONFIG.get("ble_interface", "hci0")
    with state.lock:
        ble_dev_count = len(state.ble_devices)
    ble_diag = {"interface": ble_iface, "active": state.ble_active, "devices_seen": ble_dev_count, "status": "unknown"}
    if _valid_iface(ble_iface):
        try:
            r = _sp.run(["btmgmt", "info"], capture_output=True, text=True, timeout=CMD_TIMEOUT)
            if r.returncode == 0:
                ble_diag["status"] = "available"
                if "current settings: powered" in r.stdout.lower(): ble_diag["powered"] = True
            else:
                ble_diag["status"] = "unavailable"
        except FileNotFoundError:
            ble_diag["status"] = "btmgmt_missing"
        except (OSError, TimeoutError) as e:
            ble_diag["error"] = "Diagnostic check failed"
            logger.debug(f"BLE diag: {e}")
    with state.lock:
        svc_ble = dict(state.service_status.get("BLEScanner", {}))
    ble_diag["service_status"] = svc_ble.get("status", "unknown")
    return ble_diag

def _diag_gps(_sp, now):
    with state.lock:
        gps, gps_track_len = state.gps_cache.copy(), len(state.gps_track)
    gps_diag = {"lat": gps.get("lat", 0), "lon": gps.get("lon", 0), "mode": gps.get("mode", 0), "mode_label": {0: "No Fix", 1: "No Fix", 2: "2D Fix", 3: "3D Fix"}.get(gps.get("mode", 0), "Unknown"), "last_update_ago": round(now - gps.get("timestamp", 0), 1) if gps.get("timestamp") else None, "track_points": gps_track_len, "speed": gps.get("speed", 0), "altitude": gps.get("alt", 0), "satellites_seen": gps.get("satellites_seen", 0), "satellites_used": gps.get("satellites_used", 0)}
    with state.lock:
        svc_gps = dict(state.service_status.get("GPS", {}))
    gps_diag["service_status"], gps_diag["service_detail"] = svc_gps.get("status", "unknown"), svc_gps.get("detail", "")
    return gps_diag

def _diag_subsystems():
    with state.lock:
        chains_detected, chain_candidates, identity_count = len(state.reported_chains), len(state.chain_candidates), len(state.mac_to_identity)
    subsystems: dict[str, dict[str, Any]] = {"database": {"active": True, "write_queue_size": state.write_queue.qsize(), "write_queue_max": state.write_queue.maxsize}, "correlation": {"active": state.correlation_engine is not None, "chains_detected": chains_detected, "chain_candidates": chain_candidates}, "rules_engine": {"active": state.rules_engine is not None}, "agent": {"active": state.agent is not None}, "identity_engine": {"active": state.identity_engine is not None, "identities": identity_count}, "pcap": {"active": state.pcap_active, "file": state.pcap_file}}
    if state.rules_engine:
        try:
            rs = state.rules_engine.get_rules_status()
            subsystems["rules_engine"]["rules_loaded"], subsystems["rules_engine"]["trigger_counts"] = rs.get("total_rules", 0), rs.get("trigger_counts", {})
        except (AttributeError, TypeError, KeyError) as e:
            logger.debug(f"Rules engine status: {e}")
    return subsystems

def _build_diagnostics(_sp, now):
    tc = typed_config()
    sensor_data = {"wifi_2g5g": _diag_wifi_2g5g(_sp, now), "wifi_6g": _diag_wifi_6g(), "ble": _diag_ble(_sp), "gps": _diag_gps(_sp, now)}
    for key in ("wifi_2g5g", "wifi_6g", "ble"):
        section = sensor_data.get(key)
        if isinstance(section, dict):
            section.pop("interface", None)
            section.pop("device", None)
    gps = sensor_data.get("gps")
    if isinstance(gps, dict):
        for field in ("lat", "lon", "altitude", "speed", "last_update_ago", "track_points", "satellites_seen", "satellites_used"):
            gps.pop(field, None)
    return {"sensors": sensor_data, "subsystems": _diag_subsystems(), "config": {"setup_complete": tc.setup.complete}}

# ── PCAP Capture ───────────────────────────────────────

@require_confirmation
@require_live_mode
def api_pcap_start():
    ok, result = start_pcap_capture()
    return json_status("recording", file=result) if ok else json_status("error", 400, message=result)

@require_confirmation
@require_live_mode
def api_pcap_stop():
    ok, result = stop_pcap_capture()
    return json_status("stopped", file=result) if ok else json_status("error", 400, message=result)

# ── Route Registration ─────────────────────────────────

def api_alert_pcap_toggle():
    from config import CONFIG, config_update
    if request.method == 'GET':
        return jsonify({"enabled": CONFIG.get("alert_pcap_enabled", False)})
    data = request.get_json(silent=True) or {}
    enabled = bool(data.get("enabled", not CONFIG.get("alert_pcap_enabled", False)))
    snapshot, user_overrides = _snapshot_config_state()
    config_update("alert_pcap_enabled", enabled)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist alert PCAP")
    if persist_error: return persist_error
    try:
        from engines.pcap_on_alert import alert_pcap
        alert_pcap._enabled = enabled
    except Exception as e:
        logger.debug(f"Failed to update alert_pcap: {e}")
    return jsonify({"enabled": enabled})

def api_system_metrics():
    """Return lightweight lock contention and engine cycle time metrics."""
    try:
        from utils.metrics import get_metrics_snapshot
        return json_ok(get_metrics_snapshot())
    except ImportError:
        return json_error("Metrics module not available", 503)


def register_hardware_routes(app):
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
    app.add_url_rule('/api/setup/collection-status', 'api_collection_status', api_collection_status, methods=['GET'])
    app.add_url_rule('/api/setup/arm-collection', 'api_arm_collection', api_arm_collection, methods=['POST'])
    app.add_url_rule('/api/ingestion-filters', 'api_ingestion_filters_get', api_ingestion_filters_get, methods=['GET'])
    app.add_url_rule('/api/ingestion-filters', 'api_ingestion_filters_set', api_ingestion_filters_set, methods=['PATCH', 'POST'])
    app.add_url_rule('/api/ingestion-preset', 'api_ingestion_preset', api_ingestion_preset, methods=['GET'])
    app.add_url_rule('/api/ingestion-preset/apply', 'api_ingestion_preset_apply', api_ingestion_preset_apply, methods=['POST'])
    app.add_url_rule('/api/antenna/profiles', 'api_antenna_profiles', api_antenna_profiles)
    app.add_url_rule('/api/antenna/active', 'api_antenna_active', api_antenna_active)
    app.add_url_rule('/api/antenna/set', 'api_antenna_set', api_antenna_set, methods=['POST'])
    app.add_url_rule('/api/system/services', 'api_service_status', api_service_status)
    app.add_url_rule('/api/system/install', 'api_system_install', api_system_install, methods=['POST'])
    app.add_url_rule('/api/system/diagnostics', 'api_system_diagnostics', api_system_diagnostics)
    app.add_url_rule('/api/pcap/start', 'api_pcap_start', api_pcap_start, methods=['POST'])
    app.add_url_rule('/api/pcap/stop', 'api_pcap_stop', api_pcap_stop, methods=['POST'])
    app.add_url_rule('/api/pcap/alert-capture', 'api_alert_pcap_toggle', api_alert_pcap_toggle, methods=['GET', 'POST'])
    app.add_url_rule('/api/system/metrics', 'api_system_metrics', api_system_metrics)
