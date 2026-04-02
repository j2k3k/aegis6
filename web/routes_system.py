"""
Aegis-6 System Routes — infrastructure setup wizard, threshold resolution, security posture, save-mission.

Endpoints:
  - Infrastructure learning: start, stop, status, results, approve, needs_setup, complete_setup
  - Environment profiles: apply, channel survey
  - Threshold resolution: list, detail, override, reset, preview, snapshot
  - Security posture: comprehensive dashboard
  - Save mission: save current setup as profile
"""
import logging
import os
import time
from copy import deepcopy
from flask import jsonify, request

from config import CONFIG
from state import state
from analysis import start_learning_mode, get_frequency_from_channel, get_learn_diagnostics
from utils.distance import calculate_distance
from rules.eval_tools import HAK5_OUIS, ESPRESSIF_ALL, REALTEK_OUIS
from web.responses import json_error, json_status, json_ok
from web.validators import _clamp_int
from web.middleware import require_confirmation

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


def _ensure_scan_services():
    """Ensure monitor mode is active and WiFi sniffer is running.

    Called before infrastructure learning so the scan can actually capture
    beacon frames. Without this, learning mode sets flags but nothing
    captures packets (sniffer threads normally start after setup completes).
    """
    import platform
    IS_WINDOWS = platform.system() == "Windows"
    IS_ROOT = not IS_WINDOWS and (os.getuid() == 0 if hasattr(os, 'getuid') else False)

    if IS_WINDOWS or not IS_ROOT:
        return "skipped (not root or Windows)"

    # 1. Enable monitor mode on the configured WiFi interface
    mon_msg = "already active"
    if not state.monitor_mode_active:
        try:
            from hardware_detect import start_monitor_mode
            ok, msg, _diag = start_monitor_mode()
            mon_msg = msg if ok else f"failed: {msg}"
            if ok:
                logger.info(f"Monitor mode enabled for infrastructure scan: {msg}")
            else:
                logger.warning(f"Monitor mode failed for infrastructure scan: {msg}")
        except Exception as e:
            mon_msg = f"error: {e}"
            logger.warning(f"Could not enable monitor mode: {e}")

    # 2. Start sniffer + channel hopper if not already running
    try:
        from main import start_deferred_services
        svc = start_deferred_services()
        if svc.get("started"):
            logger.info(f"Started scan services: {svc['started']}")
    except Exception as e:
        logger.warning(f"Could not start scan services: {e}")

    return mon_msg


# ── Infrastructure Learning (Setup Wizard) ────────────────────

@require_confirmation
def api_infra_learn_start():
    """Start learning mode: observe environment for N seconds, record all APs.

    Ensures monitor mode and WiFi sniffer are running before starting the
    learning phase so that beacon frames are actually captured.
    """
    data = request.get_json(silent=True) or {}
    duration = _clamp_int(data.get("duration", 120), 30, 600, 120)
    with state.lock:
        if state._operator.learning_mode:
            return json_error("Learning already in progress", 409)

    # Ensure monitor mode + sniffer are active before learning
    mon_msg = _ensure_scan_services()

    start_learning_mode(float(duration))
    return json_status("learning", duration=duration, monitor=mon_msg)


@require_confirmation
def api_infra_learn_stop():
    """Force-stop learning early."""
    with state.lock:
        if not state._operator.learning_mode:
            return json_error("Not in learning mode", 409)
        state._operator.learning_mode = False
    return json_status("stopped")


def api_infra_learn_status():
    """Return learning progress. Auto-stops when duration expires."""
    with state.lock:
        active = state._operator.learning_mode
        start_t = state._operator.learning_start
        duration = state._operator.learning_duration
        device_count = len(state._operator.learned_devices)

    elapsed = time.time() - start_t if start_t else 0

    # Auto-stop when timer expires
    if active and elapsed >= duration:
        with state.lock:
            state._operator.learning_mode = False
        active = False
        logger.info(f"Learning mode auto-stopped after {duration}s ({device_count} devices)")

    return json_ok({
        "active": active,
        "elapsed": round(min(elapsed, duration), 1),
        "duration": duration,
        "devices_found": device_count,
        "authorized_count": len(state.authorized_devices),
    })


def api_infra_learn_debug():
    """Return learning diagnostics for operator troubleshooting."""
    diag = get_learn_diagnostics()
    # Include capture-path state to diagnose why learning may appear idle.
    diag["authorized_count"] = len(state.authorized_devices)
    diag["device_history_count"] = len(state.device_history)
    diag["monitor_mode_active"] = getattr(state, 'monitor_mode_active', False)
    try:
        from handlers.beacon import get_beacon_diagnostics
        beacon_diag = get_beacon_diagnostics()
        diag["beacon_calls"] = beacon_diag["calls"]
        diag["beacon_errors"] = beacon_diag["errors"]
        diag["beacon_last_error"] = beacon_diag["last_error"]
    except ImportError:
        diag["beacon_calls"] = "import_error"
    except Exception as e:
        diag["beacon_calls"] = "unavailable"
        diag["beacon_diag_error"] = f"{type(e).__name__}: {e}"
    try:
        from handlers.pipeline import get_packet_diagnostics
        packet_diag = get_packet_diagnostics()
        diag["pkt_total"] = packet_diag["total"]
        diag["pkt_beacon"] = packet_diag["beacon"]
        diag["pkt_probe_req"] = packet_diag["probe_req"]
        diag["pkt_probe_resp"] = packet_diag["probe_resp"]
        diag["pkt_deauth"] = packet_diag["deauth"]
        diag["pkt_data"] = packet_diag["data"]
        diag["pkt_other"] = packet_diag["other"]
        diag["pkt_no_dot11"] = packet_diag["no_dot11"]
        diag["pkt_last_non_dot11"] = packet_diag["last_non_dot11"]
    except ImportError:
        diag["pkt_total"] = "import_error"
    except Exception as e:
        diag["pkt_total"] = "unavailable"
        diag["packet_diag_error"] = f"{type(e).__name__}: {e}"
    # Count devices with beacon_seen flag
    with state.lock:
        beacon_devs = sum(1 for d in state.device_history.values()
                         if getattr(d, 'beacon_seen', False))
    diag["beacon_seen_devices"] = beacon_devs
    # Configured interface
    diag["wifi_interface"] = CONFIG.get("wifi_interface", "unknown")
    return json_ok(diag)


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
            "vendor": vendor,
            "security": profile.get("security", ""),
            "channels": sorted(profile.get("channels", set())),
            "beacon_count": profile["beacon_count"],
            "he_capable": profile.get("he_capable", False),
            "dist_ft": dist["dist_ft"],
            "rssi_avg": dist["rssi_avg"],
            "rssi_min": dist["rssi_min"],
            "rssi_max": dist["rssi_max"],
            "signal_strength": dist["rssi_avg"],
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

    # Compute per-group summary fields for frontend display
    for g in result:
        sec_set = set()
        wpa3 = 0
        dist_estimates = []
        for d in g["devices"]:
            sec = d.get("security", "OPEN") or "OPEN"
            sec_set.add(sec)
            if "WPA3" in sec or "SAE" in sec:
                wpa3 += 1
            if d.get("dist_ft") and d["dist_ft"] > 0:
                dist_estimates.append(round(d["dist_ft"] * 0.3048, 1))  # ft → meters
        g["security_types"] = sorted(sec_set)
        g["wpa3_count"] = wpa3
        g["distance_estimate"] = round(sum(dist_estimates) / len(dist_estimates), 1) if dist_estimates else None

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
        if state._operator.learning_mode:
            state._operator.learning_mode = False
        devices = dict(state._operator.learned_devices)

    results = _compile_infra_results(devices)
    return json_ok(results)


@require_confirmation
def api_infra_approve():
    """
    Approve specific BSSIDs from the learning results.
    Body: {"bssids": ["AA:BB:CC:DD:EE:FF", ...]}
    Only BSSIDs that were actually seen during learning can be approved.
    """
    data = request.get_json(silent=True) or {}
    bssids = data.get("bssids", [])
    if not bssids or not isinstance(bssids, list):
        return json_error("bssids list required", 400)

    approved = 0
    skipped = 0
    with state.lock:
        learned = set(state._operator.learned_devices.keys())

    for bssid in bssids:
        bssid = bssid.strip().upper()
        if bssid not in learned:
            skipped += 1
            continue  # refuse to authorize devices not seen during learning
        if bssid in state.authorized_devices:
            skipped += 1
            continue

        profile = state._operator.learned_devices.get(bssid, {})
        state.write_queue.put(("authorize", {
            "bssid": bssid,
            "vendor": profile.get("vendor", ""),
            "ssid": profile.get("ssid", ""),
        }))
        approved += 1

    return json_ok({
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
    return json_ok({
        "needs_setup": needs_infra or needs_hw,
        "needs_hardware": needs_hw,
        "needs_infrastructure": needs_infra,
        "authorized_count": auth_count,
        "hardware_complete": hw_done,
        "infrastructure_complete": infra_done,
    })


@require_confirmation
def api_infra_complete_setup():
    """Mark baseline setup as complete so we stop prompting."""
    from config import config_update
    snapshot, user_overrides = _snapshot_config_state()
    config_update("baseline_setup_complete", True)
    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist infrastructure setup state",
    )
    if persist_error:
        return persist_error
    return json_status("ok")


# ── Environment Profiles & Threshold Resolution ────────────────

_ENVIRONMENT_DESCRIPTIONS = {
    "secure_facility": "Zero tolerance — alert on everything. Expect OT/ICS and possibly existing WIDS sensors.",
    "corporate": "Standard office — balanced thresholds for typical enterprise WiFi.",
    "conference": "High-noise — many APs and clients expected. Raised thresholds to reduce noise.",
    "field_ops": "Tactical / mobile — aggressive detection, short cooldowns.",
    "home_lab": "Development / testing — relaxed thresholds, longer cooldowns.",
}

_VALID_ENVIRONMENTS = set(_ENVIRONMENT_DESCRIPTIONS.keys())


@require_confirmation
def api_infra_environment_apply():
    """Apply a deployment environment profile.

    Uses the adaptive threshold resolver (threshold_resolver.py) to compute
    all detection thresholds from category-based multipliers × baseline context,
    rather than hardcoding a few raw values.

    Body: {"profile": "secure_facility" | "corporate" | "conference" | "field_ops" | "home_lab"}
    """
    from config import config_update, resolve_thresholds
    from threshold_resolver import ENV_MULTIPLIERS

    data = request.get_json(silent=True) or {}
    profile_key = data.get("profile", "")

    if profile_key not in _VALID_ENVIRONMENTS:
        return jsonify({
            "error": f"Unknown profile: {profile_key}",
            "available": sorted(_VALID_ENVIRONMENTS),
        }), 400

    snapshot, user_overrides = _snapshot_config_state()

    # Store the selected environment (this is system-managed, not a user override)
    config_update("deployment_environment", profile_key)

    # Resolve all thresholds using the new environment + any active baseline
    from state import state
    baseline = getattr(state, 'active_baseline', None)
    provenance = resolve_thresholds(baseline)

    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist environment profile",
    )
    if persist_error:
        return persist_error

    # Field validation snapshot
    try:
        from threshold_resolver import log_resolution_snapshot, compute_baseline_context
        ctx = compute_baseline_context(baseline)
        from config import DEFAULTS
        log_resolution_snapshot(CONFIG, DEFAULTS, profile_key, ctx, trigger="environment_change")
    except Exception as e:
        logger.debug(f"Resolution snapshot failed: {e}", exc_info=True)

    logger.info(f"Environment profile applied: {profile_key} "
                f"({sum(1 for s in provenance.values() if s != 'default')} thresholds adjusted)")

    return json_ok({
        "status": "ok",
        "profile": profile_key,
        "description": _ENVIRONMENT_DESCRIPTIONS[profile_key],
        "multipliers": ENV_MULTIPLIERS.get(profile_key, {}),
        "thresholds_adjusted": sum(1 for s in provenance.values() if s != "default"),
        "provenance_summary": {
            src: sum(1 for s in provenance.values() if s == src)
            for src in set(provenance.values())
        },
    })


def api_thresholds_list():
    """Return all detection thresholds with effective values and provenance."""
    from config import DEFAULTS
    from threshold_resolver import get_all_threshold_details
    details = get_all_threshold_details(CONFIG, DEFAULTS)
    return json_ok({
        "environment": CONFIG.get("deployment_environment", "corporate"),
        "baseline_active": getattr(state, 'active_baseline', None) is not None,
        "thresholds": details,
    })


def api_thresholds_detail(key):
    """Return detail for a single threshold."""
    from config import DEFAULTS
    from threshold_resolver import get_threshold_detail, THRESHOLD_REGISTRY
    if key not in THRESHOLD_REGISTRY:
        return json_error(f"Unknown threshold: {key}", 404)
    detail = get_threshold_detail(key, CONFIG, DEFAULTS)
    return json_ok(detail)


@require_confirmation
def api_thresholds_override(key):
    """Set a user override for a threshold.
    Body: {"value": <int|float>}
    """
    from config import config_update
    from threshold_resolver import THRESHOLD_REGISTRY
    if key not in THRESHOLD_REGISTRY:
        return json_error(f"Unknown threshold: {key}", 404)

    data = request.get_json(silent=True) or {}
    value = data.get("value")
    if value is None:
        return json_error("Missing 'value' field", 400)

    _, dtype = THRESHOLD_REGISTRY[key]
    try:
        value = dtype(value)
    except (ValueError, TypeError):
        return json_error(f"Invalid value type, expected {dtype.__name__}", 400)

    # Apply numeric range validation (clamp to reasonable bounds)
    if dtype in (int, float):
        if isinstance(value, (int, float)):
            # For count-based thresholds: 1-10000
            # For time-based thresholds (typically seconds): 1-86400 (24 hours)
            # Use a conservative range that covers most use cases
            if value < 1:
                value = 1
            elif value > 86400:
                value = 86400

    snapshot, user_overrides = _snapshot_config_state()
    config_update(key, value, is_user=True)
    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist threshold override",
    )
    if persist_error:
        return persist_error
    return json_status("ok", key=key, value=value, source="user")


@require_confirmation
def api_thresholds_reset(key):
    """Remove a user override, reverting to computed value.
    Body: (none)
    """
    from config import clear_user_override, resolve_thresholds
    from threshold_resolver import THRESHOLD_REGISTRY
    if key not in THRESHOLD_REGISTRY:
        return json_error(f"Unknown threshold: {key}", 404)

    snapshot, user_overrides = _snapshot_config_state()
    clear_user_override(key)
    baseline = getattr(state, 'active_baseline', None)
    resolve_thresholds(baseline)
    persist_error = _save_config_or_rollback(
        snapshot,
        user_overrides,
        "Failed to persist threshold reset",
    )
    if persist_error:
        return persist_error
    return jsonify({"key": key, "value": CONFIG.get(key), "source": "computed"})


def api_thresholds_preview():
    """Preview thresholds for a different environment without applying.
    Query: ?env=secure_facility
    """
    from config import DEFAULTS
    from threshold_resolver import preview_environment, compute_baseline_context

    env = request.args.get("env", "corporate")
    if env not in _ENVIRONMENT_DESCRIPTIONS:
        return json_error(f"Unknown environment: {env}", 400)

    baseline = getattr(state, 'active_baseline', None)
    ctx = compute_baseline_context(baseline)
    preview = preview_environment(DEFAULTS, env, ctx)
    return json_ok({
        "environment": env,
        "baseline_active": baseline is not None,
        "thresholds": preview,
    })


def api_thresholds_snapshot():
    """Return a field validation snapshot of all threshold state.

    Includes per-threshold ratios, baseline metrics, category summaries,
    and provenance breakdown. Useful for tuning multiplier values.
    """
    from config import DEFAULTS
    from threshold_resolver import resolution_snapshot, compute_baseline_context

    baseline = getattr(state, 'active_baseline', None)
    ctx = compute_baseline_context(baseline)
    env = CONFIG.get("deployment_environment", "corporate")
    snap = resolution_snapshot(CONFIG, DEFAULTS, env, ctx)
    snap["trigger"] = "api_request"
    return json_ok(snap)


# ── Security Posture ──────────────────────────────────────────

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

    def _channel_to_band(ch: int) -> str:
        """Map WiFi channel number to band label."""
        if ch <= 14:
            return "2.4GHz"
        elif ch <= 177:
            return "5GHz"
        return "6GHz"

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
    return json_ok(posture)


# ── Save Mission ───────────────────────────────────────────────

@require_confirmation
def api_infra_save_mission():
    """Save current setup as a named mission profile.
    Body: {"name": "...", "description": "..."}
    """
    from missions import save_current_as_mission

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return json_error("Mission name required", 400)
    description = data.get("description", "")

    ok = save_current_as_mission(name, description)
    if ok:
        return json_status("ok", name=name)
    return json_error("Failed to save mission", 500)


# ── Route Registration ─────────────────────────────────────────

def register_system_routes(app):
    """Wiring function: register all system route handlers with the Flask app."""
    # Infrastructure Setup Wizard
    app.add_url_rule('/api/infrastructure/learn/start', 'api_infra_learn_start', api_infra_learn_start, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/stop', 'api_infra_learn_stop', api_infra_learn_stop, methods=['POST'])
    app.add_url_rule('/api/infrastructure/learn/status', 'api_infra_learn_status', api_infra_learn_status)
    app.add_url_rule('/api/infrastructure/learn/debug', 'api_infra_learn_debug', api_infra_learn_debug)
    app.add_url_rule('/api/infrastructure/learn/results', 'api_infra_learn_results', api_infra_learn_results)
    app.add_url_rule('/api/infrastructure/approve', 'api_infra_approve', api_infra_approve, methods=['POST'])
    app.add_url_rule('/api/infrastructure/needs-setup', 'api_infra_needs_setup', api_infra_needs_setup)
    app.add_url_rule('/api/infrastructure/complete-setup', 'api_infra_complete_setup', api_infra_complete_setup, methods=['POST'])
    app.add_url_rule('/api/infrastructure/environment', 'api_infra_environment_apply', api_infra_environment_apply, methods=['POST'])

    # Threshold resolution API
    app.add_url_rule('/api/thresholds', 'api_thresholds_list', api_thresholds_list)
    app.add_url_rule('/api/thresholds/preview', 'api_thresholds_preview', api_thresholds_preview)
    app.add_url_rule('/api/thresholds/<key>', 'api_thresholds_detail', api_thresholds_detail)
    app.add_url_rule('/api/thresholds/<key>', 'api_thresholds_override', api_thresholds_override, methods=['PUT'])
    app.add_url_rule('/api/thresholds/<key>/reset', 'api_thresholds_reset', api_thresholds_reset, methods=['DELETE'])
    app.add_url_rule('/api/thresholds/snapshot', 'api_thresholds_snapshot', api_thresholds_snapshot)

    # Security posture & missions
    app.add_url_rule('/api/security/posture', 'api_security_posture', api_security_posture)
    app.add_url_rule('/api/infrastructure/save-mission', 'api_infra_save_mission', api_infra_save_mission, methods=['POST'])
