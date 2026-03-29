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
from analysis import normalize_oui_prefix, start_learning_mode, finish_learning, get_frequency_from_channel
from utils.distance import calculate_distance
from rules.eval_tools import HAK5_OUIS, ESPRESSIF_ALL, REALTEK_OUIS


def _channel_to_band(ch: int) -> str:
    """Map WiFi channel number to band label."""
    if ch <= 14:
        return "2.4GHz"
    elif ch <= 177:
        return "5GHz"
    return "6GHz"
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

# ── Input validation (shared) ────────────────────────────────────
from web.validators import _valid_iface, _clamp_int, _sanitize_error, require_live_mode


# ──────────────────────────────────────────────────────────────────────────
# MODULE-LEVEL ROUTE HANDLERS
# ──────────────────────────────────────────────────────────────────────────

def api_system_status():
    return jsonify(get_system_status())


@require_live_mode
def api_monitor_start():
    iface = request.json.get('interface') if request.json else None
    if iface and not _valid_iface(iface):
        return jsonify({"error": "Invalid interface name"}), 400
    ok, msg = start_monitor_mode(iface)
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


@require_live_mode
def api_monitor_stop():
    ok, msg = stop_monitor_mode()
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


@require_live_mode
def api_ble_start():
    iface = request.json.get('interface') if request.json else None
    if iface and not _valid_iface(iface):
        return jsonify({"error": "Invalid interface name"}), 400
    ok, msg = start_ble(iface)
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


@require_live_mode
def api_ble_stop():
    ok, msg = stop_ble()
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def toggle_auth_filter():
    try:
        from wifi_handler import set_ignore_authorized, get_ignore_authorized
        current = get_ignore_authorized()
        set_ignore_authorized(not current)
        return jsonify({"ignore_authorized": not current})
    except Exception as e:
        logger.error(f"Auth filter toggle error: {e}")
        return jsonify({"error": "WiFi handler not available"}), 503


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
    except Exception as e:
        logger.error(f"OUI reload failed: {e}", exc_info=True)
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
    with state.lock:
        if not hasattr(state, 'muted_ouis'):
            state.muted_ouis = set()
        state.muted_ouis.add(prefix)
        count = len(state.muted_ouis)
    return jsonify({"status": "muted", "prefix": prefix, "count": count})


def api_oui_unmute():
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    with state.lock:
        getattr(state, 'muted_ouis', set()).discard(prefix)
    return jsonify({"status": "unmuted", "prefix": prefix})


# ── OUI Classification (Sprint 1) ────────────────────────────

def api_oui_stats():
    """Return OUI/vendor statistics: distribution, class breakdown, tags, new vendors."""
    from oui import get_oui_stats
    return jsonify(get_oui_stats())


def api_oui_classify(mac):
    """Classify a single device by MAC address."""
    from oui import classify_device, get_vendor
    vendor = get_vendor(mac)
    dev = state.get_device(mac)
    cls_info = classify_device(mac, vendor, dev)
    cls_info["vendor"] = vendor
    cls_info["mac"] = mac
    return jsonify(cls_info)


def api_oui_tags():
    """Return all custom OUI tags."""
    from oui import get_all_oui_tags
    return jsonify(get_all_oui_tags())


def api_oui_tag_set():
    """Set a custom tag on an OUI prefix."""
    from oui import set_oui_tag
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    tag = data.get('tag', '').strip()
    note = data.get('note', '').strip()
    if not prefix:
        return jsonify({"error": "prefix required"}), 400
    if tag not in ("trusted", "suspicious", "banned"):
        return jsonify({"error": "tag must be trusted, suspicious, or banned"}), 400
    set_oui_tag(prefix, tag, note)
    return jsonify({"status": "tagged", "prefix": prefix, "tag": tag})


def api_oui_tag_remove():
    """Remove a custom tag from an OUI prefix."""
    from oui import remove_oui_tag
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    if not prefix:
        return jsonify({"error": "prefix required"}), 400
    remove_oui_tag(prefix)
    return jsonify({"status": "removed", "prefix": prefix})


# ── SSID Muting ───────────────────────────────────────────────

def api_ssid_muted():
    return jsonify(sorted(state.muted_ssids))


def api_ssid_mute():
    data = request.get_json(silent=True) or {}
    ssid = data.get('ssid', '').strip()
    if not ssid:
        return jsonify({"error": "ssid required"}), 400
    authorized_count = 0
    with state.lock:
        state.muted_ssids.add(ssid)
        bssid_set = state.ssid_bssid_map.get(ssid, set())
        for bssid, _sec in bssid_set:
            if bssid not in state.authorized_devices:
                state.authorized_devices.add(bssid)
                authorized_count += 1
        muted_count = len(state.muted_ssids)
    return jsonify({"status": "muted", "ssid": ssid,
                    "muted_count": muted_count,
                    "authorized_bssids": authorized_count})


def api_ssid_unmute():
    data = request.get_json(silent=True) or {}
    ssid = data.get('ssid', '').strip()
    with state.lock:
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
    from config import save_config, config_update
    config_update("setup_complete", True)
    saved = save_config(CONFIG)
    svc_result = {}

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
            logger.error(f"Failed to start deferred services: {e}")
            svc_result = {"status": "error", "message": _sanitize_error(e), "mode": "live"}

    return jsonify({
        "status": "ok" if saved else "warning",
        "message": "Setup complete — " + ("PCAP replay mode" if ingest_mode == "pcap" else "services starting")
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


def _classify_threat_oui(oui_lower: str):
    """Check if an OUI matches known attack tool vendors.
    Returns (threat_level, tool_name) or (None, None)."""
    if oui_lower in HAK5_OUIS:
        return "critical", "Hak5 WiFi Pineapple"
    if oui_lower in ESPRESSIF_ALL:
        return "warning", "Espressif (ESP32/ESP8266) — common in Flipper/Marauder"
    if oui_lower in REALTEK_OUIS:
        return "warning", "Realtek — common in USB implant adapters"
    return None, None


def _estimate_distance(profile: dict) -> dict:
    """Compute median distance from RSSI samples captured during learning."""
    samples = profile.get("rssi_samples", [])
    freq = profile.get("frequency", 2437)
    if not samples:
        return {"dist_ft": 0, "rssi_avg": -100, "rssi_min": -100, "rssi_max": -100}
    s = sorted(samples)
    median_rssi = s[len(s) // 2]
    return {
        "dist_ft": calculate_distance(median_rssi, freq),
        "rssi_avg": round(sum(s) / len(s), 1),
        "rssi_min": s[0],
        "rssi_max": s[-1],
    }


def _compile_infra_results(devices):
    """
    Compile infrastructure learning results: groups by OUI+SSID,
    detects threats, computes security summary.

    Returns:
        dict with keys: groups, total_stable, total_seen, already_authorized,
        threat_flags, posture_summary
    """
    # Build stable list (beacon_count >= threshold)
    stable_threshold = CONFIG.get("learning_stable_beacons", 10)
    groups = {}  # key = (oui, ssid) → list of device dicts
    threat_flags = []

    for bssid, profile in devices.items():
        if bssid in state.authorized_devices:
            continue  # already authorized
        if profile["beacon_count"] < stable_threshold:
            continue  # not stable enough

        oui = bssid[:8].upper()
        oui_lower = bssid[:8].lower()
        ssid = profile.get("ssid", "<HIDDEN>")
        key = (oui, ssid)

        vendor = profile.get("vendor", "")
        if not vendor and oui.replace(":", "") in state.oui_db:
            vendor = state.oui_db.get(oui.replace(":", ""), "")

        # Threat tool OUI check
        threat_level, tool_name = _classify_threat_oui(oui_lower)

        if key not in groups:
            groups[key] = {
                "oui": oui,
                "ssid": ssid,
                "vendor": vendor,
                "devices": [],
                "threat_level": threat_level,
                "threat_tool": tool_name,
            }
        # Escalate group threat to worst device
        if threat_level == "critical":
            groups[key]["threat_level"] = "critical"
            groups[key]["threat_tool"] = tool_name

        dist = _estimate_distance(profile)
        groups[key]["devices"].append({
            "bssid": bssid,
            "security": profile.get("security", ""),
            "channels": sorted(profile.get("channels", set())),
            "beacon_count": profile["beacon_count"],
            "he_capable": profile.get("he_capable", False),
            "dist_ft": dist["dist_ft"],
            "rssi_avg": dist["rssi_avg"],
            "rssi_min": dist["rssi_min"],
            "rssi_max": dist["rssi_max"],
            "threat_level": threat_level,
            "threat_tool": tool_name,
        })

        if threat_level:
            threat_flags.append({
                "bssid": bssid, "oui": oui, "vendor": vendor,
                "level": threat_level, "tool": tool_name,
            })

    # Sort: flagged threats first (so they're visible), then by device count
    def _sort_key(g):
        t = 0 if g.get("threat_level") == "critical" else 1 if g.get("threat_level") else 2
        return (t, -len(g["devices"]))

    result = sorted(groups.values(), key=_sort_key)

    # Security posture summary from scanned devices
    sec_counts = {}
    he_count = 0
    total_devices = 0
    for g in result:
        for d in g["devices"]:
            total_devices += 1
            sec = d.get("security", "OPEN") or "OPEN"
            sec_counts[sec] = sec_counts.get(sec, 0) + 1
            if d.get("he_capable"):
                he_count += 1

    return {
        "groups": result,
        "total_stable": sum(len(g["devices"]) for g in result),
        "total_seen": len(devices),
        "already_authorized": len(state.authorized_devices),
        "threat_flags": threat_flags,
        "posture_summary": {
            "security_breakdown": sec_counts,
            "wifi6_count": he_count,
            "total_devices": total_devices,
        },
    }


def api_infra_learn_results():
    """
    End learning and return grouped results for user review.
    Groups devices by OUI prefix + SSID so mesh APs cluster together.
    Includes distance estimation and attacker tool OUI flagging.
    """
    with state.lock:
        if state.learning_mode:
            state.learning_mode = False
        devices = dict(state.learned_devices)

    results = _compile_infra_results(devices)
    return jsonify(results)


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
    """Check if the user should be prompted to run the unified setup wizard.
    Triggers when either hardware or infrastructure setup is incomplete."""
    auth_count = len(state.authorized_devices)
    infra_done = CONFIG.get("baseline_setup_complete", False)
    hw_done = CONFIG.get("setup_complete", False)
    needs_infra = auth_count < 3 and not infra_done
    needs_hw = not hw_done
    return jsonify({
        "needs_setup": needs_infra or needs_hw,
        "needs_hardware": needs_hw,
        "needs_infrastructure": needs_infra,
        "authorized_count": auth_count,
        "hardware_complete": hw_done,
        "infrastructure_complete": infra_done,
    })


def api_infra_complete_setup():
    """Mark baseline setup as complete so we stop prompting."""
    from config import save_config, config_update
    config_update("baseline_setup_complete", True)
    save_config(CONFIG)
    return jsonify({"status": "ok"})


_ENVIRONMENT_PRESETS = {
    "secure_facility": {
        "description": "Zero tolerance — alert on everything. Expect OT/ICS and possibly existing WIDS sensors.",
        "deauth_threshold": 10,
        "burst_threshold": 20,
        "jitter_threshold": 5.0,
        "alert_cooldown": 10,
    },
    "corporate": {
        "description": "Standard office — balanced thresholds for typical enterprise WiFi.",
        "deauth_threshold": 50,
        "burst_threshold": 55,
        "jitter_threshold": 12.0,
        "alert_cooldown": 30,
    },
    "conference": {
        "description": "High-noise — many APs and clients expected. Raised thresholds to reduce noise.",
        "deauth_threshold": 150,
        "burst_threshold": 120,
        "jitter_threshold": 25.0,
        "alert_cooldown": 60,
    },
    "field_ops": {
        "description": "Tactical / mobile — aggressive detection, short cooldowns.",
        "deauth_threshold": 20,
        "burst_threshold": 30,
        "jitter_threshold": 8.0,
        "alert_cooldown": 15,
    },
    "home_lab": {
        "description": "Development / testing — relaxed thresholds, longer cooldowns.",
        "deauth_threshold": 100,
        "burst_threshold": 100,
        "jitter_threshold": 20.0,
        "alert_cooldown": 60,
    },
}


def api_infra_environment_apply():
    """Apply an environment profile preset to runtime CONFIG.
    Body: {"profile": "secure_facility" | "corporate" | "conference" | "field_ops" | "home_lab"}
    """
    from config import save_config

    data = request.get_json(silent=True) or {}
    profile_key = data.get("profile", "")
    preset = _ENVIRONMENT_PRESETS.get(profile_key)
    if not preset:
        return jsonify({"error": f"Unknown profile: {profile_key}",
                        "available": list(_ENVIRONMENT_PRESETS.keys())}), 400

    from config import config_update
    for k, v in preset.items():
        if k != "description":
            config_update(k, v)
    save_config(CONFIG)

    logger.info(f"Environment profile applied: {profile_key}")
    return jsonify({
        "status": "ok",
        "profile": profile_key,
        "description": preset["description"],
        "applied": {k: v for k, v in preset.items() if k != "description"},
    })


def api_infra_channel_survey():
    """Return channel usage from all currently known devices for the setup wizard.
    Useful for helping the operator understand their RF environment before scanning."""
    channel_data = {}  # channel → {count, ssids, bands}

    with state.lock:
        devices = dict(state.device_history)

    for bssid, dev in devices.items():
        channels = list(getattr(dev, 'channels', set()) or set())
        ssid = getattr(dev, 'last_ssid', '') or ''
        for ch in channels:
            if ch not in channel_data:
                channel_data[ch] = {"count": 0, "ssids": set()}
            channel_data[ch]["count"] += 1
            if ssid and ssid != '<HIDDEN>':
                channel_data[ch]["ssids"].add(ssid)

    # Build response with band labels
    result = []
    for ch, info in sorted(channel_data.items()):
        result.append({
            "channel": ch,
            "band": _channel_to_band(ch),
            "ap_count": info["count"],
            "ssids": sorted(info["ssids"])[:5],
        })

    # Current configured channels
    configured = {
        "channels_2g": CONFIG.get("channels_2g", [1, 6, 11]),
        "channels_5g": CONFIG.get("channels_5g", []),
        "channels_6g": CONFIG.get("channels_6g", []),
        "enable_6g": CONFIG.get("enable_6g", False),
    }

    return jsonify({
        "channels": result,
        "total_channels_active": len(result),
        "configured": configured,
    })


def api_infra_save_mission():
    """Save current setup as a named mission profile.
    Body: {"name": "...", "description": "..."}
    """
    from missions import save_current_as_mission

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"error": "Mission name required"}), 400
    description = data.get("description", "")

    ok = save_current_as_mission(name, description)
    if ok:
        return jsonify({"status": "ok", "name": name})
    return jsonify({"error": "Failed to save mission"}), 500


def _compute_security_posture(devices):
    """
    Compute comprehensive security posture from device history.

    Returns:
        dict with keys: score, total_aps, authorized_count, unauthorized_count,
        security_breakdown, mfp_count, wifi6_count, band_distribution,
        channel_usage, open_networks, wep_networks, hidden_ssids,
        top_vendors, distance_map, threat_devices, warnings
    """
    sec_counts = {}       # security type → count
    mfp_count = 0
    he_count = 0
    open_aps = []
    wep_aps = []
    hidden_ssid_aps = []
    channel_usage = {}    # channel → count
    band_counts = {"2.4GHz": 0, "5GHz": 0, "6GHz": 0}
    total_aps = 0
    seen_authorized_count = 0
    vendor_counts = {}
    distance_data = []    # (bssid, ssid, dist_ft, rssi_avg)
    threat_devices = []

    unclassified_count = 0  # devices with no beacon (clients/data-only)

    for bssid, dev in devices.items():
        if not hasattr(dev, 'security'):
            continue

        # Only count beacon-confirmed devices as APs
        if not getattr(dev, 'beacon_seen', False):
            unclassified_count += 1
            continue

        total_aps += 1
        if bssid.upper() in state.authorized_devices:
            seen_authorized_count += 1

        sec = getattr(dev, 'security', 'OPEN') or 'OPEN'
        sec_counts[sec] = sec_counts.get(sec, 0) + 1

        if getattr(dev, 'mfp_capable', False):
            mfp_count += 1
        if getattr(dev, 'he_capable', False):
            he_count += 1

        ssid = getattr(dev, 'last_ssid', '') or ''
        vendor = getattr(dev, 'vendor', '') or ''

        if sec == 'OPEN':
            open_aps.append({"bssid": bssid, "ssid": ssid, "vendor": vendor})
        if sec == 'WEP':
            wep_aps.append({"bssid": bssid, "ssid": ssid, "vendor": vendor})
        if not ssid or ssid == '<HIDDEN>':
            hidden_ssid_aps.append({"bssid": bssid, "vendor": vendor})

        # Channel + band
        channels = list(getattr(dev, 'channels_seen', set()) or set())
        for ch in channels:
            channel_usage[ch] = channel_usage.get(ch, 0) + 1
            band_counts[_channel_to_band(ch)] += 1

        # Vendor
        if vendor:
            vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1

        # Distance from RSSI
        sigs = [s for s in getattr(dev, 'signal_history', []) if s is not None]
        if sigs:
            s_sorted = sorted(sigs)
            median_rssi = s_sorted[len(s_sorted) // 2]
            freq_mhz = get_frequency_from_channel(channels[0]) if channels else 2437
            dist = calculate_distance(median_rssi, freq_mhz)
            distance_data.append({
                "bssid": bssid, "ssid": ssid,
                "dist_ft": dist, "rssi_avg": round(sum(sigs) / len(sigs), 1),
                "authorized": bssid in state.authorized_devices,
            })

        # Threat OUI check
        oui_lower = bssid[:8].lower()
        threat_level, tool_name = _classify_threat_oui(oui_lower)
        if threat_level:
            threat_devices.append({
                "bssid": bssid, "ssid": ssid, "vendor": vendor,
                "level": threat_level, "tool": tool_name,
                "authorized": bssid in state.authorized_devices,
            })

    # Sort distance data by dist_ft descending (farthest first)
    distance_data.sort(key=lambda d: d["dist_ft"], reverse=True)

    # Top vendors
    top_vendors = sorted(vendor_counts.items(), key=lambda x: -x[1])[:10]

    # Compute security score (simple heuristic: 100 base, penalties)
    score = 100
    if total_aps > 0:
        open_pct = len(open_aps) / total_aps
        wep_pct = len(wep_aps) / total_aps
        mfp_pct = mfp_count / total_aps
        score -= int(open_pct * 40)   # -40 for all-open
        score -= int(wep_pct * 30)    # -30 for all-WEP
        score -= int((1 - mfp_pct) * 15)  # -15 for no MFP
        if seen_authorized_count < 3:
            score -= 15  # not set up yet

    # Environment warnings
    warnings = []
    if open_aps:
        warnings.append(f"{len(open_aps)} open (unencrypted) network{'s' if len(open_aps) != 1 else ''} detected")
    if wep_aps:
        warnings.append(f"{len(wep_aps)} WEP network{'s' if len(wep_aps) != 1 else ''} — trivially crackable encryption")
    if he_count == 0 and total_aps > 0:
        warnings.append("No WiFi 6 (802.11ax) capable APs detected")
    if mfp_count == 0 and total_aps > 0:
        warnings.append("No APs support Management Frame Protection (802.11w)")
    if seen_authorized_count == 0 and len(state.authorized_devices) == 0:
        warnings.append("No authorized infrastructure — setup wizard not completed")
    if threat_devices:
        warnings.append(f"{len(threat_devices)} device{'s' if len(threat_devices) != 1 else ''} matched attack tool OUI signatures")
    # OT/ICS / existing WIDS warning
    espressif_count = sum(1 for d in devices.values()
                         if (getattr(d, 'vendor', '') or '').lower().startswith('espressif'))
    if espressif_count > 3:
        warnings.append(f"{espressif_count} Espressif devices — may indicate OT/ICS/IoT equipment or existing WIDS sensors. Verify before classifying as threats")

    # Add context to warnings about unclassified devices
    if unclassified_count > 0:
        warnings.append(f"{unclassified_count} device{'s' if unclassified_count != 1 else ''} seen in data frames only (no beacon — likely clients, not APs)")

    return {
        "score": max(0, min(100, score)),
        "total_aps": total_aps,
        "unclassified_devices": unclassified_count,
        "authorized_count": seen_authorized_count,
        "unauthorized_count": max(0, total_aps - seen_authorized_count),
        "security_breakdown": sec_counts,
        "mfp_count": mfp_count,
        "wifi6_count": he_count,
        "band_distribution": band_counts,
        "channel_usage": channel_usage,
        "open_networks": open_aps,
        "wep_networks": wep_aps,
        "hidden_ssids": hidden_ssid_aps,
        "top_vendors": [{"vendor": v, "count": c} for v, c in top_vendors],
        "distance_map": distance_data[:50],
        "threat_devices": threat_devices,
        "warnings": warnings,
    }


def api_security_posture():
    """
    Comprehensive security posture dashboard from all known devices.
    Aggregates security types, MFP adoption, WiFi 6 usage, open networks,
    authorized vs unauthorized breakdown, distance estimates, and warnings.
    """
    with state.lock:
        devices = dict(state.device_history)

    posture = _compute_security_posture(devices)
    return jsonify(posture)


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

@require_live_mode
def api_pcap_start():
    ok, result = start_pcap_capture()
    if not ok:
        return jsonify({"status": "error", "message": result}), 400
    return jsonify({"status": "recording", "file": result})


@require_live_mode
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
    pcap_dir = os.path.realpath(os.path.abspath(CONFIG.get("pcap_dir", "captures")))
    if os.path.exists(pcap_dir):
        pcaps = sorted(
            [f for f in os.listdir(pcap_dir) if f.endswith('.pcap')],
            reverse=True
        )
        if pcaps:
            safe_pcap = os.path.basename(pcaps[0])
            pcap_path = os.path.join(pcap_dir, safe_pcap)
            canonical = os.path.realpath(pcap_path)
            if not canonical.startswith(pcap_dir + os.sep) and canonical != pcap_dir:
                return jsonify({"error": "Invalid path"}), 403
            if not os.path.isfile(canonical) or os.path.islink(pcap_path):
                return jsonify({"error": "PCAP not accessible"}), 404
            return send_file(canonical, as_attachment=True)
    return jsonify({"error": "No captures available"}), 404


def export_alerts():
    """Export alerts as CSV or JSON. Supports time-range filtering for post-replay tuning."""
    fmt = request.args.get('format', 'csv').lower()
    limit = _clamp_int(request.args.get('limit', 100000), 1, 500000, 100000)

    # Optional time range filter (unix timestamps)
    after = request.args.get('after')    # e.g. replay start_time
    before = request.args.get('before')  # e.g. replay finish_time

    cols = ["timestamp", "bssid", "anomaly_type", "severity", "details"]
    where_clauses = []
    params = []
    if after:
        where_clauses.append("timestamp >= ?")
        params.append(float(after))
    if before:
        where_clauses.append("timestamp <= ?")
        params.append(float(before))

    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    query = f"SELECT {','.join(cols)} FROM alerts{where_sql} ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    try:
        rows = db_read(query, params)
        if not rows:
            return jsonify({"error": "No alerts found"}), 404
    except Exception as e:
        logger.error(f"Export alerts query failed: {e}")
        return jsonify({"error": "Database query failed"}), 500

    if fmt == 'json':
        data = [dict(zip(cols, r)) for r in rows]
        # Convert timestamps to ISO strings
        for d in data:
            try:
                d["timestamp"] = datetime.fromtimestamp(float(str(d["timestamp"]).replace(" ", "T").split(".")[0] if isinstance(d["timestamp"], str) else d["timestamp"])).isoformat() if d["timestamp"] else None
            except Exception as e:
                logger.debug(f"Timestamp conversion failed: {e}", exc_info=True)
                d["timestamp"] = str(d["timestamp"])
        return jsonify({"count": len(data), "alerts": data})

    # CSV download
    capture_dir = os.path.abspath(CONFIG["pcap_dir"])
    os.makedirs(capture_dir, exist_ok=True)
    filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = os.path.join(capture_dir, filename)
    with open(filepath, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(cols)
        w.writerows(rows)
    return send_file(filepath, as_attachment=True)


def api_clear_events():
    """Clear all alerts, signals, and in-memory event state. Used when resetting PCAP replay."""
    from database import get_read_connection
    # Clear DB tables synchronously (read connections are read-write on Windows)
    try:
        con = get_read_connection()
        for table in ("alerts", "signals", "chain_detections", "rule_hits",
                      "adversarial_detections", "rsn_changes"):
            try:
                con.execute(f"DELETE FROM {table}")
            except Exception as e:
                logger.debug(f"Could not clear table {table}: {e}", exc_info=True)  # table may not exist
        logger.info("Cleared event tables from DB")
    except Exception as e:
        logger.warning(f"DB clear failed (will retry via queue): {e}")
        # Fallback to async queue
        state.write_queue.put(("clear_events", {
            "tables": ["alerts", "signals", "chain_detections", "rule_hits",
                        "adversarial_detections", "rsn_changes"]
        }))
    # Clear in-memory state immediately
    with state.lock:
        state.device_history.clear()
        state.ble_devices.clear()
        state.probe_tracker.clear()
        state.deauth_tracker.clear()
    state.recent_alerts.clear()
    state._alert_cooldowns.clear()
    # Drain the alert queue so pending alerts don't get re-inserted
    while not state.alert_queue.empty():
        try:
            state.alert_queue.get_nowait()
        except Exception as e:
            logger.debug(f"Alert queue drain failed: {e}", exc_info=True)
            break
    logger.info("Cleared in-memory event state")
    return jsonify({"status": "ok"})


# ── PCAP Replay (ingest_mode=pcap) ──────────────────────────

def _sniff_pcap_traffic_type(path: str, max_packets: int = 200) -> dict:
    """Scan first N packets of a PCAP to classify traffic type.

    Returns dict with:
      has_wifi: bool   — True if any 802.11 (Dot11) frames found
      has_ethernet: bool — True if Ethernet/IP frames found
      packets_sampled: int
      wifi_frames: int
      warning: str | None — human-readable warning if no WiFi frames
    """
    try:
        from scapy.all import PcapReader, Dot11
    except ImportError:
        return {"has_wifi": None, "has_ethernet": None, "warning": None, "packets_sampled": 0, "wifi_frames": 0}

    wifi_count = 0
    eth_count = 0
    sampled = 0
    try:
        reader = PcapReader(path)
        for pkt in reader:
            sampled += 1
            if pkt.haslayer(Dot11):
                wifi_count += 1
            else:
                eth_count += 1
            if sampled >= max_packets:
                break
        reader.close()
    except Exception as e:
        logger.warning(f"PCAP sniff failed for {path}: {e}")
        return {"has_wifi": None, "has_ethernet": None, "warning": None, "packets_sampled": 0, "wifi_frames": 0}

    has_wifi = wifi_count > 0
    has_eth = eth_count > 0
    warning = None
    if sampled > 0 and not has_wifi:
        warning = f"No 802.11 WiFi frames detected in first {sampled} packets. This appears to be Ethernet/IP traffic — Aegis won't generate devices or alerts from it."

    return {
        "has_wifi": has_wifi,
        "has_ethernet": has_eth,
        "packets_sampled": sampled,
        "wifi_frames": wifi_count,
        "warning": warning,
    }


def api_pcap_upload():
    """Accept a PCAP file upload for replay mode."""
    from werkzeug.utils import secure_filename

    if 'file' not in request.files:
        return jsonify({"error": "No file in request"}), 400
    f = request.files['file']
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400

    # Sanitize filename first (werkzeug handles unicode, path separators, dot-files)
    safe_name = secure_filename(f.filename)
    if not safe_name:
        return jsonify({"error": "Invalid filename"}), 400

    # Validate extension on the sanitized name
    name_lower = safe_name.lower()
    if not any(name_lower.endswith(ext) for ext in ('.pcap', '.pcapng', '.cap')):
        return jsonify({"error": "File must be .pcap, .pcapng, or .cap"}), 400

    upload_dir = os.path.abspath(CONFIG.get("pcap_upload_dir", "uploads"))
    os.makedirs(upload_dir, exist_ok=True)

    # Avoid overwriting existing files
    dest = os.path.join(upload_dir, safe_name)
    if os.path.exists(dest):
        base, ext = os.path.splitext(safe_name)
        safe_name = f"{base}_{int(time.time())}{ext}"
        dest = os.path.join(upload_dir, safe_name)

    f.save(dest)

    size_kb = round(os.path.getsize(dest) / 1024, 1)
    logger.info(f"PCAP uploaded: {safe_name} ({size_kb} KB)")

    # Sniff first N packets to detect traffic type (WiFi vs Ethernet-only)
    traffic_info = _sniff_pcap_traffic_type(dest)

    # Return only the filename — never expose absolute server paths
    return jsonify({
        "status": "ok",
        "filename": safe_name,
        "size_kb": size_kb,
        **traffic_info,
    })


def api_pcap_list():
    """List uploaded PCAP files in the upload directory."""
    upload_dir = os.path.abspath(CONFIG.get("pcap_upload_dir", "uploads"))
    if not os.path.isdir(upload_dir):
        return jsonify({"files": []})
    VALID_EXT = ('.pcap', '.pcapng', '.cap')
    files = []
    for name in sorted(os.listdir(upload_dir)):
        if not name.lower().endswith(VALID_EXT):
            continue
        path = os.path.join(upload_dir, name)
        if not os.path.isfile(path):
            continue
        traffic_info = _sniff_pcap_traffic_type(path)
        files.append({
            "filename": name,
            "size_kb": round(os.path.getsize(path) / 1024, 1),
            **traffic_info,
        })
    return jsonify({"files": files})


def api_pcap_delete():
    """Delete one or all uploaded PCAP files."""
    from werkzeug.utils import secure_filename
    data = request.get_json(silent=True) or {}
    upload_dir = os.path.abspath(CONFIG.get("pcap_upload_dir", "uploads"))

    # Delete all
    if data.get("all"):
        if not os.path.isdir(upload_dir):
            return jsonify({"status": "ok", "deleted": 0})
        VALID_EXT = ('.pcap', '.pcapng', '.cap')
        count = 0
        for name in os.listdir(upload_dir):
            if name.lower().endswith(VALID_EXT):
                path = os.path.join(upload_dir, name)
                if os.path.isfile(path):
                    os.remove(path)
                    count += 1
        logger.info(f"Deleted all uploaded PCAPs ({count} files)")
        return jsonify({"status": "ok", "deleted": count})

    # Delete single file
    filename = data.get("filename", "")
    if not filename:
        return jsonify({"error": "No filename specified"}), 400
    safe = secure_filename(filename)
    if not safe:
        return jsonify({"error": "Invalid filename"}), 400
    path = os.path.join(upload_dir, safe)
    real = os.path.normcase(os.path.realpath(path))
    upload_norm = os.path.normcase(upload_dir + os.sep)
    if not real.startswith(upload_norm):
        return jsonify({"error": "File not in upload directory"}), 403
    if not os.path.isfile(path):
        return jsonify({"error": "File not found"}), 404
    os.remove(path)
    logger.info(f"Deleted uploaded PCAP: {safe}")
    return jsonify({"status": "ok", "filename": safe})


def _resolve_pcap_path(filename: str):
    """Resolve and security-check a PCAP filename. Returns (path, error_response)."""
    from werkzeug.utils import secure_filename as _sf
    upload_dir = os.path.abspath(CONFIG.get("pcap_upload_dir", "uploads"))
    pcap_dir = os.path.abspath(CONFIG.get("pcap_dir", "captures"))

    safe = _sf(filename)
    if not safe:
        return None, (jsonify({"error": "Invalid filename"}), 400)
    resolved = os.path.join(upload_dir, safe)
    real = os.path.normcase(os.path.realpath(resolved))
    upload_norm = os.path.normcase(upload_dir + os.sep)
    pcap_norm = os.path.normcase(pcap_dir + os.sep)
    if not (real.startswith(upload_norm) or real.startswith(pcap_norm)):
        logger.warning(f"PCAP path containment failed: {real}")
        return None, (jsonify({"error": "PCAP must be in uploads or captures directory"}), 403)
    return real, None


def api_pcap_replay_start():
    """Start replaying an uploaded PCAP file (single or queue of files)."""
    from pcap_replay import replay_engine

    data = request.get_json(silent=True) or {}

    # Support both single filename and list of filenames
    filenames = data.get("filenames") or []
    if not filenames:
        # Backwards compat: single filename field
        single = data.get("filename", "")
        if single:
            filenames = [single]
    if not filenames:
        return jsonify({"error": "No PCAP filename(s) specified"}), 400

    # Resolve all paths
    resolved_paths = []
    for fn in filenames:
        path, err = _resolve_pcap_path(fn)
        if err:
            return err
        if not os.path.isfile(path):
            return jsonify({"error": f"File not found: {fn}"}), 404
        resolved_paths.append(path)

    speed = float(data.get("speed", CONFIG.get("pcap_replay_speed", 0)))
    loop = bool(data.get("loop", CONFIG.get("pcap_replay_loop", False)))

    ok, msg = replay_engine.start_queue(resolved_paths, speed=speed, loop=loop)
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def api_pcap_replay_stop():
    """Stop the current PCAP replay."""
    from pcap_replay import replay_engine
    ok, msg = replay_engine.stop()
    return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400


def api_pcap_replay_status():
    """Get current replay progress."""
    from pcap_replay import replay_engine
    return jsonify(replay_engine.get_status())


def api_ingest_mode_set():
    """Set the ingest mode (live or pcap). Called by setup wizard."""
    from config import config_update
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "")
    if mode not in ("live", "pcap"):
        return jsonify({"error": "mode must be 'live' or 'pcap'"}), 400
    config_update("ingest_mode", mode)
    return jsonify({"status": "ok", "ingest_mode": mode})


# ── Monitored Networks (Sprint 5) ─────────────────────────────────────────


def api_monitored_networks():
    """List all monitored networks."""
    from monitored_networks import get_all_networks
    return jsonify(get_all_networks())


def api_monitored_network_add():
    """Add or update a monitored network definition."""
    from monitored_networks import add_network
    data = request.get_json(silent=True) or {}
    result = add_network(data)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)


def api_monitored_network_remove():
    """Remove a monitored network."""
    from monitored_networks import remove_network
    data = request.get_json(silent=True) or {}
    ssid = data.get("ssid", "")
    if not ssid:
        return jsonify({"error": "ssid required"}), 400
    remove_network(ssid)
    return jsonify({"status": "removed", "ssid": ssid})


def api_monitored_network_update():
    """Partial update to a monitored network."""
    from monitored_networks import update_network
    data = request.get_json(silent=True) or {}
    ssid = data.pop("ssid", "")
    if not ssid:
        return jsonify({"error": "ssid required"}), 400
    result = update_network(ssid, data)
    if not result:
        return jsonify({"error": "Network not found"}), 404
    return jsonify(result)


def api_monitored_network_discover():
    """Auto-discover networks from current scan state."""
    from monitored_networks import discover_networks
    return jsonify(discover_networks())


def api_monitored_network_status():
    """Get compliance status of all monitored networks."""
    from monitored_networks import get_network_status
    return jsonify(get_network_status())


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
    # PCAP Replay
    app.add_url_rule('/api/pcap/upload', 'api_pcap_upload', api_pcap_upload, methods=['POST'])
    app.add_url_rule('/api/pcap/list', 'api_pcap_list', api_pcap_list)
    app.add_url_rule('/api/pcap/delete', 'api_pcap_delete', api_pcap_delete, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/start', 'api_pcap_replay_start', api_pcap_replay_start, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/stop', 'api_pcap_replay_stop', api_pcap_replay_stop, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/status', 'api_pcap_replay_status', api_pcap_replay_status)
    app.add_url_rule('/api/setup/ingest-mode', 'api_ingest_mode_set', api_ingest_mode_set, methods=['POST'])
    # Infrastructure Setup Wizard
    app.add_url_rule('/api/infrastructure/learn/start', 'api_infra_learn_start', api_infra_learn_start, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/stop', 'api_infra_learn_stop', api_infra_learn_stop, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/status', 'api_infra_learn_status', api_infra_learn_status)
    app.add_url_rule('/api/infrastructure/learn/results', 'api_infra_learn_results', api_infra_learn_results)
    app.add_url_rule('/api/infrastructure/approve', 'api_infra_approve', api_infra_approve, methods=['POST'])
    app.add_url_rule('/api/infrastructure/needs-setup', 'api_infra_needs_setup', api_infra_needs_setup)
    app.add_url_rule('/api/infrastructure/complete-setup', 'api_infra_complete_setup', api_infra_complete_setup, methods=['POST'])
    app.add_url_rule('/api/infrastructure/environment', 'api_infra_environment_apply', api_infra_environment_apply, methods=['POST'])
    app.add_url_rule('/api/infrastructure/channels', 'api_infra_channel_survey', api_infra_channel_survey)
    app.add_url_rule('/api/infrastructure/save-mission', 'api_infra_save_mission', api_infra_save_mission, methods=['POST'])
    app.add_url_rule('/api/security/posture', 'api_security_posture', api_security_posture)

    app.add_url_rule('/api/antenna/profiles', 'api_antenna_profiles', api_antenna_profiles)
    app.add_url_rule('/api/antenna/active', 'api_antenna_active', api_antenna_active)
    app.add_url_rule('/api/antenna/set', 'api_antenna_set', api_antenna_set, methods=['POST'])
    app.add_url_rule('/api/system/services', 'api_service_status', api_service_status)
    app.add_url_rule('/api/system/diagnostics', 'api_system_diagnostics', api_system_diagnostics)
    app.add_url_rule('/api/pcap/start', 'api_pcap_start', api_pcap_start, methods=['POST'])
    app.add_url_rule('/api/pcap/stop', 'api_pcap_stop', api_pcap_stop, methods=['POST'])
    app.add_url_rule('/api/export/csv', 'export_csv_route', export_csv_route)
    app.add_url_rule('/api/export/alerts', 'export_alerts', export_alerts)
    app.add_url_rule('/api/events/clear', 'api_clear_events', api_clear_events, methods=['POST'])
    app.add_url_rule('/api/export/pcap', 'export_pcap', export_pcap)
    # OUI Classification (Sprint 1)
    app.add_url_rule('/api/oui/stats', 'api_oui_stats', api_oui_stats)
    app.add_url_rule('/api/oui/classify/<mac>', 'api_oui_classify', api_oui_classify)
    app.add_url_rule('/api/oui/tags', 'api_oui_tags', api_oui_tags, methods=['GET'])
    app.add_url_rule('/api/oui/tag', 'api_oui_tag_set', api_oui_tag_set, methods=['POST'])
    app.add_url_rule('/api/oui/tag/remove', 'api_oui_tag_remove', api_oui_tag_remove, methods=['POST'])

    # Monitored Networks (Sprint 5)
    app.add_url_rule('/api/networks/monitored', 'api_monitored_networks', api_monitored_networks)
    app.add_url_rule('/api/networks/monitored/add', 'api_monitored_network_add', api_monitored_network_add, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/remove', 'api_monitored_network_remove', api_monitored_network_remove, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/update', 'api_monitored_network_update', api_monitored_network_update, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/discover', 'api_monitored_network_discover', api_monitored_network_discover)
    app.add_url_rule('/api/networks/monitored/status', 'api_monitored_network_status', api_monitored_network_status)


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
    """Build the full diagnostics dict."""
    wifi_iface = CONFIG.get("wifi_interface", "")
    wifi6g_iface = CONFIG.get("wifi_interface_6g", "")
    ble_iface = CONFIG.get("ble_interface", "hci0")

    diag = {
        "sensors": {
            "wifi_2g5g": _diag_wifi_2g5g(_sp, now),
            "wifi_6g": _diag_wifi_6g(),
            "ble": _diag_ble(_sp),
            "gps": _diag_gps(_sp, now),
        },
        "subsystems": _diag_subsystems(),
        "config": {
            "setup_complete": CONFIG.get("setup_complete", False),
            "wifi_interface": wifi_iface,
            "wifi_interface_6g": wifi6g_iface,
            "ble_interface": ble_iface,
        },
    }
    return diag
