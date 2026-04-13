"""Aegis-6 System Routes — infrastructure learning, environment profiles, thresholds, security posture."""
import logging, os, time
from flask import jsonify, request
from config import CONFIG, typed_config
from state import state
from analysis import start_learning_mode, get_frequency_from_channel
from utils.distance import calculate_distance
from rules.eval_tools import HAK5_OUIS, ESPRESSIF_ALL, REALTEK_OUIS
from web.responses import json_error, json_status, json_ok
from web.validators import _clamp_int
from web.middleware import require_confirmation
from web.config_helpers import snapshot_config_state as _snapshot_config_state, save_config_or_rollback as _save_config_or_rollback
from web.route_constants import (LEARNING_DURATION_DEFAULT, LEARNING_DURATION_MIN, LEARNING_DURATION_MAX, FT_TO_METERS, DEFAULT_FREQ_2G_MHZ,
    TOP_VENDORS_DISPLAY, DISTANCE_MAP_DISPLAY, SECURITY_SCORE_BASE, SECURITY_SCORE_MIN, SECURITY_SCORE_MAX, PENALTY_OPEN_NETWORK,
    PENALTY_WEP_NETWORK, PENALTY_NO_MFP, PENALTY_NO_SETUP, MIN_AUTHORIZED_FOR_SETUP, THRESHOLD_VALUE_MIN, THRESHOLD_VALUE_MAX,
    WIFI_2G_CHANNEL_MAX, WIFI_5G_CHANNEL_MAX)

logger = logging.getLogger(__name__)

def _ensure_scan_services():
    """Ensure WiFi/BLE sniffers are running for the infrastructure scan.

    The wizard triggers this *before* setup is marked complete, but
    start_deferred_services() requires collection_armed=True.  We
    temporarily arm collection so the sniffers start, then let the
    wizard's final 'complete' step persist it properly.
    """
    import platform
    IS_WINDOWS, IS_ROOT = platform.system() == "Windows", not (platform.system() == "Windows") and (os.getuid() == 0 if hasattr(os, 'getuid') else False)
    if IS_WINDOWS or not IS_ROOT: return "skipped (not root or Windows)"
    mon_msg = "already active"
    if not state.monitor_mode_active:
        try:
            from hardware_detect import start_monitor_mode
            ok, msg = start_monitor_mode()
            mon_msg = msg if ok else f"failed: {msg}"
            if ok: logger.info(f"Monitor mode enabled: {msg}")
            else: logger.warning(f"Monitor mode failed: {msg}")
        except (ImportError, ModuleNotFoundError, RuntimeError) as e:
            mon_msg = f"error: {e}"
            logger.warning(f"Could not enable monitor mode: {e}", exc_info=True)
    try:
        from config import config_update
        # Temporarily arm collection so start_deferred_services() proceeds.
        # The wizard's complete step will persist this properly afterward.
        if not CONFIG.get("collection_armed", False):
            config_update("collection_armed", True)
            logger.info("Collection temporarily armed for infrastructure scan")
        from main import start_deferred_services
        svc = start_deferred_services()
        if svc.get("started"): logger.info(f"Started scan services: {svc['started']}")
    except (ImportError, ModuleNotFoundError, RuntimeError) as e:
        logger.warning(f"Could not start scan services: {e}", exc_info=True)
    return mon_msg

# ── Infrastructure Learning ──────────────────────────────

@require_confirmation
def api_infra_learn_start():
    data = request.get_json(silent=True) or {}
    duration = _clamp_int(data.get("duration", LEARNING_DURATION_DEFAULT), LEARNING_DURATION_MIN, LEARNING_DURATION_MAX, LEARNING_DURATION_DEFAULT)
    with state.lock.read():
        if state.learning_mode: return json_error("Learning already in progress", 409)
    mon_msg = _ensure_scan_services()
    start_learning_mode(float(duration))
    return json_status("learning", duration=duration, monitor=mon_msg)

@require_confirmation
def api_infra_learn_stop():
    with state.lock:
        if not state.learning_mode: return json_error("Not in learning mode", 409)
        state.learning_mode = False
    return json_status("stopped")

def api_infra_learn_status():
    stable_threshold = CONFIG.get("learning_stable_beacons", 10)
    with state.lock.read():
        active = state.learning_mode
        start_t = state.learning_start
        duration = state.learning_duration
        total_seen = len(state.learned_devices)
        # During active scan: count anything with 2+ beacons (confirmed real, not single-frame noise)
        # After scan: count only devices meeting the full stable threshold for results
        min_beacons = 2 if active else stable_threshold
        confirmed_count = sum(1 for d in state.learned_devices.values()
                              if d["beacon_count"] >= min_beacons)
    elapsed = time.time() - start_t if start_t else 0
    if active and elapsed >= duration:
        with state.lock:
            state.learning_mode = False
        active = False
        logger.info(f"Learning auto-stopped after {duration}s ({confirmed_count} confirmed / {total_seen} total)")
    return json_ok({"active": active, "elapsed": round(min(elapsed, duration), 1), "duration": duration, "devices_found": confirmed_count, "total_seen": total_seen, "authorized_count": len(state.authorized_devices)})

def _classify_threat_oui(oui_lower: str):
    if oui_lower in HAK5_OUIS: return "critical", "Hak5 WiFi Pineapple"
    if oui_lower in ESPRESSIF_ALL: return "warning", "Espressif (ESP32/ESP8266)"
    if oui_lower in REALTEK_OUIS: return "warning", "Realtek"
    return None, None

def _estimate_distance(profile: dict) -> dict:
    samples = profile.get("rssi_samples", [])
    freq = profile.get("frequency", 2437)
    if not samples: return {"dist_ft": 0, "rssi_avg": -100, "rssi_min": -100, "rssi_max": -100}
    s = sorted(samples)
    median_rssi = s[len(s) // 2]
    return {"dist_ft": calculate_distance(median_rssi, freq), "rssi_avg": round(sum(s) / len(s), 1), "rssi_min": s[0], "rssi_max": s[-1]}

def _compile_infra_results(devices):
    stable_threshold = CONFIG.get("learning_stable_beacons", 10)
    groups, threat_flags = {}, []
    for bssid, profile in devices.items():
        if bssid in state.authorized_devices or profile["beacon_count"] < stable_threshold: continue
        oui, oui_lower, ssid = bssid[:8].upper(), bssid[:8].lower(), profile.get("ssid", "<HIDDEN>")
        key = (oui, ssid)
        vendor = profile.get("vendor", "") or state.oui_db.get(oui.replace(":", ""), "")
        threat_level, tool_name = _classify_threat_oui(oui_lower)
        if key not in groups:
            groups[key] = {"oui": oui, "ssid": ssid, "vendor": vendor, "devices": [], "threat_level": threat_level, "threat_tool": tool_name}
        if threat_level == "critical": groups[key]["threat_level"] = "critical"; groups[key]["threat_tool"] = tool_name
        dist = _estimate_distance(profile)
        groups[key]["devices"].append({"bssid": bssid, "vendor": vendor, "security": profile.get("security", ""), "channels": sorted(profile.get("channels", set())), "beacon_count": profile["beacon_count"], "he_capable": profile.get("he_capable", False), "dist_ft": dist["dist_ft"], "rssi_avg": dist["rssi_avg"], "rssi_min": dist["rssi_min"], "rssi_max": dist["rssi_max"], "signal_strength": dist["rssi_avg"], "threat_level": threat_level, "threat_tool": tool_name})
        if threat_level: threat_flags.append({"bssid": bssid, "oui": oui, "vendor": vendor, "level": threat_level, "tool": tool_name})
    result = sorted(groups.values(), key=lambda g: (0 if g.get("threat_level") == "critical" else 1 if g.get("threat_level") else 2, -len(g["devices"])))
    for g in result:
        sec_set, wpa3, dist_estimates = set(), 0, []
        for d in g["devices"]:
            sec = d.get("security", "OPEN") or "OPEN"
            sec_set.add(sec)
            if "WPA3" in sec or "SAE" in sec: wpa3 += 1
            if d.get("dist_ft") and d["dist_ft"] > 0: dist_estimates.append(round(d["dist_ft"] * FT_TO_METERS, 1))
        g["security_types"] = sorted(sec_set)
        g["wpa3_count"] = wpa3
        g["distance_estimate"] = round(sum(dist_estimates) / len(dist_estimates), 1) if dist_estimates else None
    sec_counts: dict[str, int] = {}
    he_count, total_devices = 0, 0
    for g in result:
        for d in g["devices"]:
            total_devices += 1
            sec = d.get("security", "OPEN") or "OPEN"
            sec_counts[sec] = sec_counts.get(sec, 0) + 1
            if d.get("he_capable"): he_count += 1
    return {"groups": result, "total_stable": sum(len(g["devices"]) for g in result), "total_seen": len(devices), "already_authorized": len(state.authorized_devices), "threat_flags": threat_flags, "posture_summary": {"security_breakdown": sec_counts, "wifi6_count": he_count, "total_devices": total_devices}}

def api_infra_learn_results():
    with state.lock:
        if state.learning_mode: state.learning_mode = False
        devices = dict(state.learned_devices)
    return json_ok(_compile_infra_results(devices))

@require_confirmation
def api_infra_approve():
    data = request.get_json(silent=True) or {}
    bssids = data.get("bssids", [])
    if not bssids or not isinstance(bssids, list): return json_error("bssids list required", 400)
    approved, skipped = 0, 0
    with state.lock:
        learned = {k.upper(): v for k, v in state.learned_devices.items()}
    for bssid in bssids:
        bssid = bssid.strip().upper()
        if bssid not in learned or bssid in state.authorized_devices: skipped += 1; continue
        profile = learned.get(bssid, {})
        state.write_queue.put(("authorize", {"bssid": bssid, "vendor": profile.get("vendor", ""), "ssid": profile.get("ssid", "")}))
        with state.lock:
            state.authorized_devices.add(bssid)
        approved += 1
    return json_ok({"approved": approved, "skipped": skipped, "total_authorized": len(state.authorized_devices)})

def api_infra_needs_setup():
    tc = typed_config()
    auth_count, infra_done, hw_done = len(state.authorized_devices), CONFIG.get("baseline_setup_complete", False), tc.setup.complete
    needs_infra, needs_hw = auth_count < 3 and not infra_done, not hw_done
    # Always prompt wizard on app start — users can skip if they want
    return json_ok({"needs_setup": True, "needs_hardware": needs_hw, "needs_infrastructure": needs_infra, "authorized_count": auth_count, "hardware_complete": hw_done, "infrastructure_complete": infra_done})

@require_confirmation
def api_infra_complete_setup():
    from config import config_update
    snapshot, user_overrides = _snapshot_config_state()
    config_update("baseline_setup_complete", True)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist infrastructure setup")
    return persist_error if persist_error else json_status("ok")

# ── Environment Profiles & Thresholds ─────────────────────

_ENVIRONMENT_DESCRIPTIONS = {"secure_facility": "Zero tolerance — alert on everything.", "corporate": "Standard office — balanced thresholds.", "conference": "High-noise — raised thresholds.", "field_ops": "Tactical — aggressive detection.", "home_lab": "Development — relaxed thresholds."}
_VALID_ENVIRONMENTS = set(_ENVIRONMENT_DESCRIPTIONS.keys())

@require_confirmation
def api_infra_environment_apply():
    from config import config_update, resolve_thresholds
    from engines.threshold_resolver import ENV_MULTIPLIERS
    data = request.get_json(silent=True) or {}
    profile_key = data.get("profile", "")
    if profile_key not in _VALID_ENVIRONMENTS: return json_error(f"Unknown profile: {profile_key}", 400)
    snapshot, user_overrides = _snapshot_config_state()
    config_update("deployment_environment", profile_key)
    baseline = getattr(state, 'active_baseline', None)
    provenance = resolve_thresholds(baseline)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist environment profile")
    if persist_error: return persist_error
    try:
        from engines.threshold_resolver import log_resolution_snapshot, compute_baseline_context
        from config import DEFAULTS
        ctx = compute_baseline_context(baseline)
        log_resolution_snapshot(CONFIG, DEFAULTS, profile_key, ctx, trigger="environment_change")
    except (ImportError, ModuleNotFoundError, ValueError, KeyError) as e:
        logger.debug(f"Resolution snapshot failed: {e}")
    logger.info(f"Environment profile: {profile_key}, {sum(1 for s in provenance.values() if s != 'default')} thresholds adjusted")
    return json_ok({"status": "ok", "profile": profile_key, "description": _ENVIRONMENT_DESCRIPTIONS[profile_key], "multipliers": ENV_MULTIPLIERS.get(profile_key, {}), "thresholds_adjusted": sum(1 for s in provenance.values() if s != "default"), "provenance_summary": {src: sum(1 for s in provenance.values() if s == src) for src in set(provenance.values())}})

def api_thresholds_list():
    tc = typed_config()
    from config import DEFAULTS
    from engines.threshold_resolver import get_all_threshold_details
    details = get_all_threshold_details(CONFIG, DEFAULTS)
    return json_ok({"environment": tc.setup.environment, "baseline_active": getattr(state, 'active_baseline', None) is not None, "thresholds": details})

def api_thresholds_detail(key):
    from config import DEFAULTS
    from engines.threshold_resolver import get_threshold_detail, THRESHOLD_REGISTRY
    if key not in THRESHOLD_REGISTRY: return json_error(f"Unknown threshold: {key}", 404)
    return json_ok(get_threshold_detail(key, CONFIG, DEFAULTS))

@require_confirmation
def api_thresholds_override(key):
    from config import config_update
    from engines.threshold_resolver import THRESHOLD_REGISTRY
    if key not in THRESHOLD_REGISTRY: return json_error(f"Unknown threshold: {key}", 404)
    data = request.get_json(silent=True) or {}
    value = data.get("value")
    if value is None: return json_error("Missing 'value'", 400)
    _, dtype = THRESHOLD_REGISTRY[key]
    try:
        value = dtype(value)
    except (ValueError, TypeError):
        return json_error(f"Invalid type, expected {dtype.__name__}", 400)
    if dtype in (int, float) and isinstance(value, (int, float)):
        value = max(THRESHOLD_VALUE_MIN, min(value, THRESHOLD_VALUE_MAX))
    snapshot, user_overrides = _snapshot_config_state()
    config_update(key, value, is_user=True)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist threshold override")
    return persist_error if persist_error else json_status("ok", key=key, value=value, source="user")

@require_confirmation
def api_thresholds_reset(key):
    from config import clear_user_override, resolve_thresholds
    from engines.threshold_resolver import THRESHOLD_REGISTRY
    if key not in THRESHOLD_REGISTRY: return json_error(f"Unknown threshold: {key}", 404)
    snapshot, user_overrides = _snapshot_config_state()
    clear_user_override(key)
    baseline = getattr(state, 'active_baseline', None)
    resolve_thresholds(baseline)
    persist_error = _save_config_or_rollback(snapshot, user_overrides, "Failed to persist threshold reset")
    return persist_error if persist_error else jsonify({"key": key, "value": CONFIG.get(key), "source": "computed"})

def api_thresholds_preview():
    from config import DEFAULTS
    from engines.threshold_resolver import preview_environment, compute_baseline_context
    env = request.args.get("env", "corporate")
    if env not in _ENVIRONMENT_DESCRIPTIONS: return json_error(f"Unknown environment: {env}", 400)
    baseline = getattr(state, 'active_baseline', None)
    ctx = compute_baseline_context(baseline)
    preview = preview_environment(DEFAULTS, env, ctx)
    return json_ok({"environment": env, "baseline_active": baseline is not None, "thresholds": preview})

def api_thresholds_snapshot():
    tc = typed_config()
    from config import DEFAULTS
    from engines.threshold_resolver import resolution_snapshot, compute_baseline_context
    baseline = getattr(state, 'active_baseline', None)
    ctx = compute_baseline_context(baseline)
    env = tc.setup.environment
    snap = resolution_snapshot(CONFIG, DEFAULTS, env, ctx)
    snap["trigger"] = "api_request"
    return json_ok(snap)

# ── Security Posture ───────────────────────────────────────

def _compute_security_posture(devices):
    sec_counts: dict[str, int] = {}
    mfp_count, he_count = 0, 0
    open_aps: list[dict] = []
    wep_aps: list[dict] = []
    hidden_ssid_aps: list[dict] = []
    channel_usage: dict[int, int] = {}
    band_counts = {"2.4GHz": 0, "5GHz": 0, "6GHz": 0}
    total_aps, seen_authorized_count = 0, 0
    vendor_counts: dict[str, int] = {}
    distance_data: list[dict] = []
    threat_devices: list[dict] = []
    unclassified_count = 0

    def _channel_to_band(ch: int) -> str:
        return "2.4GHz" if ch <= WIFI_2G_CHANNEL_MAX else "5GHz" if ch <= WIFI_5G_CHANNEL_MAX else "6GHz"

    for bssid, dev in devices.items():
        if not hasattr(dev, 'security'): continue
        if not getattr(dev, 'beacon_seen', False): unclassified_count += 1; continue
        total_aps += 1
        if bssid.upper() in state.authorized_devices: seen_authorized_count += 1
        sec = getattr(dev, 'security', 'OPEN') or 'OPEN'
        sec_counts[sec] = sec_counts.get(sec, 0) + 1
        if getattr(dev, 'mfp_capable', False): mfp_count += 1
        if getattr(dev, 'he_capable', False): he_count += 1
        ssid, vendor = getattr(dev, 'last_ssid', '') or '', getattr(dev, 'vendor', '') or ''
        if sec == 'OPEN': open_aps.append({"bssid": bssid, "ssid": ssid, "vendor": vendor})
        if sec == 'WEP': wep_aps.append({"bssid": bssid, "ssid": ssid, "vendor": vendor})
        if not ssid or ssid == '<HIDDEN>': hidden_ssid_aps.append({"bssid": bssid, "vendor": vendor})
        for ch in (list(getattr(dev, 'channels_seen', set()) or set())):
            channel_usage[ch] = channel_usage.get(ch, 0) + 1
            band_counts[_channel_to_band(ch)] += 1
        if vendor: vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1
        sigs = [s for s in getattr(dev, 'signal_history', []) if s is not None]
        if sigs:
            s_sorted = sorted(sigs)
            median_rssi = s_sorted[len(s_sorted) // 2]
            channels = list(getattr(dev, 'channels_seen', set()) or set())
            freq_mhz = get_frequency_from_channel(channels[0]) if channels else DEFAULT_FREQ_2G_MHZ
            dist = calculate_distance(median_rssi, freq_mhz)
            distance_data.append({"bssid": bssid, "ssid": ssid, "dist_ft": dist, "rssi_avg": round(sum(sigs) / len(sigs), 1), "authorized": bssid in state.authorized_devices})
        oui_lower = bssid[:8].lower()
        threat_level, tool_name = _classify_threat_oui(oui_lower)
        if threat_level: threat_devices.append({"bssid": bssid, "ssid": ssid, "vendor": vendor, "level": threat_level, "tool": tool_name, "authorized": bssid in state.authorized_devices})

    distance_data.sort(key=lambda d: d["dist_ft"], reverse=True)
    top_vendors = sorted(vendor_counts.items(), key=lambda x: -x[1])[:TOP_VENDORS_DISPLAY]
    score = SECURITY_SCORE_BASE
    if total_aps > 0:
        open_pct, wep_pct, mfp_pct = len(open_aps) / total_aps, len(wep_aps) / total_aps, mfp_count / total_aps
        score -= int(open_pct * PENALTY_OPEN_NETWORK) + int(wep_pct * PENALTY_WEP_NETWORK) + int((1 - mfp_pct) * PENALTY_NO_MFP)
        if seen_authorized_count < MIN_AUTHORIZED_FOR_SETUP: score -= PENALTY_NO_SETUP

    warnings = []
    if open_aps: warnings.append(f"{len(open_aps)} open network{'s' if len(open_aps) != 1 else ''}")
    if wep_aps: warnings.append(f"{len(wep_aps)} WEP network{'s' if len(wep_aps) != 1 else ''}")
    if he_count == 0 and total_aps > 0: warnings.append("No WiFi 6 capable APs")
    if mfp_count == 0 and total_aps > 0: warnings.append("No APs support MFP")
    if seen_authorized_count == 0 and len(state.authorized_devices) == 0: warnings.append("No authorized infrastructure")
    if threat_devices: warnings.append(f"{len(threat_devices)} device{'s' if len(threat_devices) != 1 else ''} matched attack tool OUIs")
    espressif_count = sum(1 for d in devices.values() if (getattr(d, 'vendor', '') or '').lower().startswith('espressif'))
    if espressif_count > 3: warnings.append(f"{espressif_count} Espressif devices — may be OT/ICS/WIDS")
    if unclassified_count > 0: warnings.append(f"{unclassified_count} device{'s' if unclassified_count != 1 else ''} in data frames only")

    return {"score": max(SECURITY_SCORE_MIN, min(SECURITY_SCORE_MAX, score)), "total_aps": total_aps, "unclassified_devices": unclassified_count, "authorized_count": seen_authorized_count, "unauthorized_count": max(0, total_aps - seen_authorized_count), "security_breakdown": sec_counts, "mfp_count": mfp_count, "wifi6_count": he_count, "band_distribution": band_counts, "channel_usage": channel_usage, "open_networks": open_aps, "wep_networks": wep_aps, "hidden_ssids": hidden_ssid_aps, "top_vendors": [{"vendor": v, "count": c} for v, c in top_vendors], "distance_map": distance_data[:DISTANCE_MAP_DISPLAY], "threat_devices": threat_devices, "warnings": warnings}

def api_security_posture():
    with state.lock.read():
        devices = dict(state.device_history)
    return json_ok(_compute_security_posture(devices))

# ── Save Mission ─────────────────────────────────────────

@require_confirmation
def api_infra_save_mission():
    from missions import save_current_as_mission
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name: return json_error("Mission name required", 400)
    description = data.get("description", "")
    ok = save_current_as_mission(name, description)
    return json_status("ok", name=name) if ok else json_error("Failed to save mission", 500)

def register_system_routes(app):
    app.add_url_rule('/api/infrastructure/learn/start', 'api_infra_learn_start', api_infra_learn_start, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/stop', 'api_infra_learn_stop', api_infra_learn_stop, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/status', 'api_infra_learn_status', api_infra_learn_status)
    app.add_url_rule('/api/infrastructure/learn/results', 'api_infra_learn_results', api_infra_learn_results)
    app.add_url_rule('/api/infrastructure/approve', 'api_infra_approve', api_infra_approve, methods=['POST'])
    app.add_url_rule('/api/infrastructure/needs-setup', 'api_infra_needs_setup', api_infra_needs_setup)
    app.add_url_rule('/api/infrastructure/complete-setup', 'api_infra_complete_setup', api_infra_complete_setup, methods=['POST'])
    app.add_url_rule('/api/infrastructure/environment', 'api_infra_environment_apply', api_infra_environment_apply, methods=['POST'])
    app.add_url_rule('/api/thresholds', 'api_thresholds_list', api_thresholds_list)
    app.add_url_rule('/api/thresholds/preview', 'api_thresholds_preview', api_thresholds_preview)
    app.add_url_rule('/api/thresholds/<key>', 'api_thresholds_detail', api_thresholds_detail)
    app.add_url_rule('/api/thresholds/<key>', 'api_thresholds_override', api_thresholds_override, methods=['PUT'])
    app.add_url_rule('/api/thresholds/<key>/reset', 'api_thresholds_reset', api_thresholds_reset, methods=['DELETE'])
    app.add_url_rule('/api/thresholds/snapshot', 'api_thresholds_snapshot', api_thresholds_snapshot)
    app.add_url_rule('/api/security/posture', 'api_security_posture', api_security_posture)
    app.add_url_rule('/api/infrastructure/save-mission', 'api_infra_save_mission', api_infra_save_mission, methods=['POST'])
