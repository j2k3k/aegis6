"""
Aegis-6 System Routes — hardware, setup, monitor, BLE, OUI, antenna, diagnostics, PCAP, export.
"""
import os
import csv
import time
import logging
from datetime import datetime
from flask import jsonify, request, send_file

from config import CONFIG
from state import state
from database import db_read
from analysis import normalize_oui_prefix, start_learning_mode, finish_learning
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

logger = logging.getLogger("aegis6.routes.system")

# ── Input validation (shared) ────────────────────────────────────
from web.validators import _valid_iface, _clamp_int, _sanitize_error


# ──────────────────────────────────────────────────────────────────────────
# MODULE-LEVEL ROUTE HANDLERS
# ──────────────────────────────────────────────────────────────────────────

def api_system_status():
    return jsonify(get_system_status())


def api_monitor_start():
    iface = request.json.get('interface') if request.json else None
    if iface and not _valid_iface(iface):
        return jsonify({"error": "Invalid interface name"}), 400
    ok, msg = start_monitor_mode(iface)
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def api_monitor_stop():
    ok, msg = stop_monitor_mode()
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def api_ble_start():
    iface = request.json.get('interface') if request.json else None
    if iface and not _valid_iface(iface):
        return jsonify({"error": "Invalid interface name"}), 400
    ok, msg = start_ble(iface)
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def api_ble_stop():
    ok, msg = stop_ble()
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def toggle_auth_filter():
    from wifi_handler import set_ignore_authorized, get_ignore_authorized
    current = get_ignore_authorized()
    set_ignore_authorized(not current)
    return jsonify({"ignore_authorized": not current})


# ── OUI ───────────────────────────────────────────────────────

def api_oui_download():
    from system_control import download_oui_database
    ok, msg = download_oui_database()
    return jsonify({"status": "ok" if ok else "error", "message": msg})


def api_oui_status():
    path = CONFIG["oui_path"]
    if os.path.exists(path):
        stat = os.stat(path)
        return jsonify({
            "found": True, "path": path,
            "size_kb": round(stat.st_size / 1024, 1),
            "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
            "loaded": len(state.oui_db),
        })
    return jsonify({"found": False, "loaded": len(state.oui_db)})


def api_oui_reload():
    from oui import load_oui_database
    try:
        load_oui_database()
        return jsonify({"status": "ok", "message": f"Loaded {len(state.oui_db)} vendors"})
    except Exception:
        return jsonify({"status": "error", "message": "Internal server error"}), 500


def api_oui_search():
    q = request.args.get('q', '').strip().upper()
    if len(q) < 2:
        return jsonify([])
    results = []
    for prefix, vendor in list(state.oui_db.items()):
        if q in prefix or q in vendor.upper():
            results.append({"prefix": prefix, "vendor": vendor})
            if len(results) >= 25:
                break
    return jsonify(results)


def api_oui_muted():
    return jsonify(sorted(getattr(state, 'muted_ouis', set())))


def api_oui_mute():
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    if len(prefix) < 6:
        return jsonify({"error": "OUI prefix must be 6 hex chars"}), 400
    if not hasattr(state, 'muted_ouis'):
        state.muted_ouis = set()
    state.muted_ouis.add(prefix)
    return jsonify({"status": "muted", "prefix": prefix, "count": len(state.muted_ouis)})


def api_oui_unmute():
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    getattr(state, 'muted_ouis', set()).discard(prefix)
    return jsonify({"status": "unmuted", "prefix": prefix})


# ── SSID Muting ───────────────────────────────────────────────

def api_ssid_muted():
    return jsonify(sorted(state.muted_ssids))


def api_ssid_mute():
    data = request.get_json(silent=True) or {}
    ssid = data.get('ssid', '').strip()
    if not ssid:
        return jsonify({"error": "ssid required"}), 400
    state.muted_ssids.add(ssid)
    authorized_count = 0
    with state.lock:
        bssid_set = state.ssid_bssid_map.get(ssid, set())
        for bssid, _sec in bssid_set:
            if bssid not in state.authorized_devices:
                state.authorized_devices.add(bssid)
                authorized_count += 1
    return jsonify({"status": "muted", "ssid": ssid,
                    "muted_count": len(state.muted_ssids),
                    "authorized_bssids": authorized_count})


def api_ssid_unmute():
    data = request.get_json(silent=True) or {}
    ssid = data.get('ssid', '').strip()
    state.muted_ssids.discard(ssid)
    return jsonify({"status": "unmuted", "ssid": ssid})


# ── Hardware Detection ────────────────────────────────────────

def api_hardware_status():
    return jsonify(get_hardware_status())


def api_hardware_wifi():
    return jsonify(detect_wifi_adapters())


def api_hardware_ble():
    return jsonify(detect_ble_interfaces())


def api_hardware_gps():
    return jsonify(detect_gps_device())


def api_auto_setup():
    return jsonify(run_auto_setup())


# ── Setup Wizard ──────────────────────────────────────────────

def api_setup_detect():
    return jsonify({
        "wifi": detect_wifi_adapters(),
        "ble": detect_ble_interfaces(),
        "gps": detect_gps_device(),
    })


def api_setup_complete():
    from config import save_config
    CONFIG["setup_complete"] = True
    saved = save_config(CONFIG)
    svc_result = {}
    try:
        from main import start_deferred_services
        svc_result = start_deferred_services()
    except Exception as e:
        logger.error(f"Failed to start deferred services: {e}")
        svc_result = {"status": "error", "message": _sanitize_error(e)}
    return jsonify({
        "status": "ok" if saved else "warning",
        "message": "Setup complete — services starting"
                   + ("" if saved else " (config not persisted to disk)"),
        "services": svc_result,
    })


# ── Setup Wizard — Infrastructure Learning ───────────────────

def api_infra_learn_start():
    """Start learning mode: observe environment for N seconds, record all APs."""
    data = request.get_json(silent=True) or {}
    duration = _clamp_int(data.get("duration", 120), 30, 600, 120)
    with state.lock:
        if state.learning_mode:
            return jsonify({"error": "Learning already in progress"}), 409
    start_learning_mode(float(duration))
    return jsonify({"status": "learning", "duration": duration})


def api_infra_learn_stop():
    """Force-stop learning early."""
    with state.lock:
        if not state.learning_mode:
            return jsonify({"error": "Not in learning mode"}), 409
        state.learning_mode = False
    return jsonify({"status": "stopped"})


def api_infra_learn_status():
    """Return learning progress. Auto-stops when duration expires."""
    with state.lock:
        active = state.learning_mode
        start_t = getattr(state, "learning_start", 0)
        duration = getattr(state, "learning_duration", 120)
        device_count = len(state.learned_devices)

    elapsed = time.time() - start_t if start_t else 0

    # Auto-stop when timer expires
    if active and elapsed >= duration:
        with state.lock:
            state.learning_mode = False
        active = False
        logger.info(f"Learning mode auto-stopped after {duration}s ({device_count} devices)")

    return jsonify({
        "active": active,
        "elapsed": round(min(elapsed, duration), 1),
        "duration": duration,
        "devices_found": device_count,
        "authorized_count": len(state.authorized_devices),
    })


def api_infra_learn_results():
    """
    End learning and return grouped results for user review.
    Groups devices by OUI prefix + SSID so mesh APs cluster together.
    """
    with state.lock:
        if state.learning_mode:
            state.learning_mode = False
        devices = dict(state.learned_devices)

    # Build stable list (beacon_count >= threshold)
    stable_threshold = CONFIG.get("learning_stable_beacons", 10)
    groups = {}  # key = (oui, ssid) → list of device dicts

    for bssid, profile in devices.items():
        if bssid in state.authorized_devices:
            continue  # already authorized
        if profile["beacon_count"] < stable_threshold:
            continue  # not stable enough

        oui = bssid[:8].upper()
        ssid = profile.get("ssid", "<HIDDEN>")
        key = (oui, ssid)

        vendor = profile.get("vendor", "")
        if not vendor and oui.replace(":", "") in state.oui_db:
            vendor = state.oui_db.get(oui.replace(":", ""), "")

        if key not in groups:
            groups[key] = {
                "oui": oui,
                "ssid": ssid,
                "vendor": vendor,
                "devices": [],
            }

        groups[key]["devices"].append({
            "bssid": bssid,
            "security": profile.get("security", ""),
            "channels": sorted(profile.get("channels", set())),
            "beacon_count": profile["beacon_count"],
            "he_capable": profile.get("he_capable", False),
        })

    # Sort groups: most devices first (likely your real infrastructure)
    result = sorted(groups.values(), key=lambda g: len(g["devices"]), reverse=True)
    return jsonify({
        "groups": result,
        "total_stable": sum(len(g["devices"]) for g in result),
        "total_seen": len(devices),
        "already_authorized": len(state.authorized_devices),
    })


def api_infra_approve():
    """
    Approve specific BSSIDs from the learning results.
    Body: {"bssids": ["AA:BB:CC:DD:EE:FF", ...]}
    Only BSSIDs that were actually seen during learning can be approved.
    """
    data = request.get_json(silent=True) or {}
    bssids = data.get("bssids", [])
    if not bssids or not isinstance(bssids, list):
        return jsonify({"error": "bssids list required"}), 400

    approved = 0
    skipped = 0
    with state.lock:
        learned = set(state.learned_devices.keys())

    for bssid in bssids:
        bssid = bssid.strip().upper()
        if bssid not in learned:
            skipped += 1
            continue  # refuse to authorize devices not seen during learning
        if bssid in state.authorized_devices:
            skipped += 1
            continue

        profile = state.learned_devices.get(bssid, {})
        state.write_queue.put(("authorize", {
            "bssid": bssid,
            "vendor": profile.get("vendor", ""),
            "ssid": profile.get("ssid", ""),
        }))
        approved += 1

    return jsonify({
        "approved": approved,
        "skipped": skipped,
        "total_authorized": len(state.authorized_devices) + approved,
    })


def api_infra_needs_setup():
    """Check if the user should be prompted to run the setup wizard."""
    auth_count = len(state.authorized_devices)
    setup_done = CONFIG.get("baseline_setup_complete", False)
    return jsonify({
        "needs_setup": auth_count < 3 and not setup_done,
        "authorized_count": auth_count,
        "setup_complete": setup_done,
    })


def api_infra_complete_setup():
    """Mark baseline setup as complete so we stop prompting."""
    from config import save_config
    CONFIG["baseline_setup_complete"] = True
    save_config(CONFIG)
    return jsonify({"status": "ok"})


# ── Antenna Profiles ──────────────────────────────────────────

def api_antenna_profiles():
    return jsonify(get_antenna_profiles())


def api_antenna_active():
    return jsonify(get_active_antenna())


def api_antenna_set():
    data = request.json or {}
    profile_id = data.get('profile')
    custom_gain = data.get('gain_dbi')
    if not profile_id:
        return jsonify({"error": "profile required"}), 400
    result = set_antenna_profile(profile_id, custom_gain)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)


# ── System Services & Diagnostics ─────────────────────────────

def api_service_status():
    with state.lock:
        return jsonify(dict(state.service_status))


_diag_cache = {"data": None, "ts": 0}
_DIAG_TTL = 5


def api_system_diagnostics():
    import subprocess as _sp
    now = time.time()
    if _diag_cache["data"] and (now - _diag_cache["ts"]) < _DIAG_TTL:
        return jsonify(_diag_cache["data"])
    diag = _build_diagnostics(_sp, now)
    _diag_cache["data"] = diag
    _diag_cache["ts"] = now
    return jsonify(diag)


# ── PCAP ──────────────────────────────────────────────────────

def api_pcap_start():
    ok, result = start_pcap_capture()
    if not ok:
        return jsonify({"status": "error", "message": result}), 400
    return jsonify({"status": "recording", "file": result})


def api_pcap_stop():
    ok, result = stop_pcap_capture()
    if not ok:
        return jsonify({"status": "error", "message": result}), 400
    return jsonify({"status": "stopped", "file": result})


# ── Export ────────────────────────────────────────────────────

def export_csv_route():
    try:
        cols = [
            "timestamp", "bssid", "ssid", "vendor", "signal_dbm", "dist_ft",
            "jitter_ms", "entropy", "anomaly_type", "lat", "lon", "channel",
            "frequency", "frame_type", "he_capable", "security", "device_type",
            "mfp_capable", "is_randomized_mac",
        ]
        limit = _clamp_int(request.args.get('limit', 50000), 1, 100000, 50000)
        rows = db_read(f"SELECT {','.join(cols)} FROM signals ORDER BY timestamp DESC LIMIT ?", [limit])
        if not rows:
            return jsonify({"error": "No signal data yet"}), 404
    except Exception as e:
        logger.error(f"Export CSV query failed: {e}")
        return jsonify({"error": "Database query failed"}), 500

    capture_dir = os.path.abspath(CONFIG["pcap_dir"])
    os.makedirs(capture_dir, exist_ok=True)
    filename = f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = os.path.join(capture_dir, filename)
    with open(filepath, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(cols)
        w.writerows(rows)
    return send_file(filepath, as_attachment=True)


def export_pcap():
    pcap_dir = os.path.abspath(CONFIG.get("pcap_dir", "captures"))
    if os.path.exists(pcap_dir):
        pcaps = sorted(
            [f for f in os.listdir(pcap_dir) if f.endswith('.pcap')],
            reverse=True
        )
        if pcaps:
            safe_pcap = os.path.basename(pcaps[0])
            pcap_path = os.path.join(pcap_dir, safe_pcap)
            if not os.path.isfile(pcap_path) or os.path.islink(pcap_path):
                return jsonify({"error": "PCAP not accessible"}), 404
            return send_file(pcap_path, as_attachment=True)
    return jsonify({"error": "No captures available"}), 404


def register_system_routes(app):
    """Wiring function: register all system route handlers with the Flask app."""
    app.add_url_rule('/api/system/status', 'api_system_status', api_system_status)
    app.add_url_rule('/api/system/monitor/start', 'api_monitor_start', api_monitor_start, methods=['POST'])
    app.add_url_rule('/api/system/monitor/stop', 'api_monitor_stop', api_monitor_stop, methods=['POST'])
    app.add_url_rule('/api/system/ble/start', 'api_ble_start', api_ble_start, methods=['POST'])
    app.add_url_rule('/api/system/ble/stop', 'api_ble_stop', api_ble_stop, methods=['POST'])
    app.add_url_rule('/api/auth_filter/toggle', 'toggle_auth_filter', toggle_auth_filter, methods=['POST'])
    app.add_url_rule('/api/system/oui/download', 'api_oui_download', api_oui_download, methods=['POST'])
    app.add_url_rule('/api/system/oui/status', 'api_oui_status', api_oui_status)
    app.add_url_rule('/api/system/oui/reload', 'api_oui_reload', api_oui_reload, methods=['POST'])
    app.add_url_rule('/api/oui/search', 'api_oui_search', api_oui_search)
    app.add_url_rule('/api/oui/muted', 'api_oui_muted', api_oui_muted, methods=['GET'])
    app.add_url_rule('/api/oui/mute', 'api_oui_mute', api_oui_mute, methods=['POST'])
    app.add_url_rule('/api/oui/unmute', 'api_oui_unmute', api_oui_unmute, methods=['POST'])
    app.add_url_rule('/api/ssid/muted', 'api_ssid_muted', api_ssid_muted, methods=['GET'])
    app.add_url_rule('/api/ssid/mute', 'api_ssid_mute', api_ssid_mute, methods=['POST'])
    app.add_url_rule('/api/ssid/unmute', 'api_ssid_unmute', api_ssid_unmute, methods=['POST'])
    app.add_url_rule('/api/hardware/status', 'api_hardware_status', api_hardware_status)
    app.add_url_rule('/api/hardware/wifi', 'api_hardware_wifi', api_hardware_wifi)
    app.add_url_rule('/api/hardware/ble', 'api_hardware_ble', api_hardware_ble)
    app.add_url_rule('/api/hardware/gps', 'api_hardware_gps', api_hardware_gps)
    app.add_url_rule('/api/hardware/auto_setup', 'api_auto_setup', api_auto_setup, methods=['POST'])
    app.add_url_rule('/api/setup/detect', 'api_setup_detect', api_setup_detect)
    app.add_url_rule('/api/setup/complete', 'api_setup_complete', api_setup_complete, methods=['POST'])
    # Infrastructure Setup Wizard
    app.add_url_rule('/api/infrastructure/learn/start', 'api_infra_learn_start', api_infra_learn_start, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/stop', 'api_infra_learn_stop', api_infra_learn_stop, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/status', 'api_infra_learn_status', api_infra_learn_status)
    app.add_url_rule('/api/infrastructure/learn/results', 'api_infra_learn_results', api_infra_learn_results)
    app.add_url_rule('/api/infrastructure/approve', 'api_infra_approve', api_infra_approve, methods=['POST'])
    app.add_url_rule('/api/infrastructure/needs-setup', 'api_infra_needs_setup', api_infra_needs_setup)
    app.add_url_rule('/api/infrastructure/complete-setup', 'api_infra_complete_setup', api_infra_complete_setup, methods=['POST'])

    app.add_url_rule('/api/antenna/profiles', 'api_antenna_profiles', api_antenna_profiles)
    app.add_url_rule('/api/antenna/active', 'api_antenna_active', api_antenna_active)
    app.add_url_rule('/api/antenna/set', 'api_antenna_set', api_antenna_set, methods=['POST'])
    app.add_url_rule('/api/system/services', 'api_service_status', api_service_status)
    app.add_url_rule('/api/system/diagnostics', 'api_system_diagnostics', api_system_diagnostics)
    app.add_url_rule('/api/pcap/start', 'api_pcap_start', api_pcap_start, methods=['POST'])
    app.add_url_rule('/api/pcap/stop', 'api_pcap_stop', api_pcap_stop, methods=['POST'])
    app.add_url_rule('/api/export/csv', 'export_csv_route', export_csv_route)
    app.add_url_rule('/api/export/pcap', 'export_pcap', export_pcap)


def _build_diagnostics(_sp, now):
    """Build the full diagnostics dict. Extracted from register_routes to reduce nesting."""
    diag = {"sensors": {}, "subsystems": {}, "config": {}}

    wifi_iface = CONFIG.get("wifi_interface", "")
    wifi_diag = {
        "interface": wifi_iface,
        "monitor_mode": getattr(state, "monitor_mode_active", False),
        "current_channel": getattr(state, "current_channel", 0),
        "status": "not_configured",
    }
    if wifi_iface and _valid_iface(wifi_iface):
        try:
            r = _sp.run(["iw", "dev", wifi_iface, "info"],
                        capture_output=True, text=True, timeout=3)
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
        except Exception:
            pass
    elif wifi_iface:
        wifi_diag["status"] = "error"
        wifi_diag["error"] = f"Invalid interface name: {wifi_iface[:20]}"

    with state.lock:
        svc = dict(state.service_status.get("WiFiSniffer", {}))
    wifi_diag["service_status"] = svc.get("status", "unknown")
    wifi_diag["service_detail"] = svc.get("detail", "")
    diag["sensors"]["wifi_2g5g"] = wifi_diag

    # 6GHz
    wifi6g_iface = CONFIG.get("wifi_interface_6g", "")
    wifi6g_diag = {
        "interface": wifi6g_iface or "(none)",
        "monitor_mode": getattr(state, "monitor_mode_6g_active", False),
        "current_channel": getattr(state, "current_channel_6g", 0),
    }
    with state.lock:
        svc6 = dict(state.service_status.get("WiFiSniffer6G", {}))
    wifi6g_diag["service_status"] = svc6.get("status", "not_configured" if not wifi6g_iface else "unknown")
    diag["sensors"]["wifi_6g"] = wifi6g_diag

    # BLE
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
    diag["sensors"]["ble"] = ble_diag

    # GPS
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
    except Exception:
        gps_diag["gpsd_running"] = None
    diag["sensors"]["gps"] = gps_diag

    # Subsystems
    with state.lock:
        chains_detected = len(state.reported_chains)
        chain_candidates = len(state.chain_candidates)
        identity_count = len(state.mac_to_identity)

    diag["subsystems"]["database"] = {
        "active": True,
        "write_queue_size": state.write_queue.qsize(),
        "write_queue_max": state.write_queue.maxsize,
    }
    diag["subsystems"]["correlation"] = {
        "active": state.correlation_engine is not None,
        "chains_detected": chains_detected,
        "chain_candidates": chain_candidates,
    }
    diag["subsystems"]["rules_engine"] = {"active": state.rules_engine is not None}
    if state.rules_engine:
        try:
            rs = state.rules_engine.get_rules_status()
            diag["subsystems"]["rules_engine"]["rules_loaded"] = rs.get("total_rules", 0)
            diag["subsystems"]["rules_engine"]["trigger_counts"] = rs.get("trigger_counts", {})
        except Exception:
            pass
    diag["subsystems"]["agent"] = {"active": state.agent is not None}
    diag["subsystems"]["identity_engine"] = {
        "active": state.identity_engine is not None,
        "identities": identity_count,
    }
    diag["subsystems"]["pcap"] = {
        "active": getattr(state, "pcap_active", False),
        "file": getattr(state, "pcap_file", None),
    }
    diag["config"] = {
        "setup_complete": CONFIG.get("setup_complete", False),
        "wifi_interface": wifi_iface,
        "wifi_interface_6g": wifi6g_iface,
        "ble_interface": ble_iface,
    }
    return diag
