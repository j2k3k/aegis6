"""
Aegis-6 Core Routes — health, devices, signals, alerts, GPS, probes, risk, rules, chains.
"""
import re
import time
import threading
import logging
from datetime import datetime
from flask import jsonify, request

from config import CONFIG
from state import state
from database import db_read
from oui import get_vendor, resolve_vendor
from analysis import serialize_device, normalize_oui_prefix
from engines.risk_scoring import score_all_devices, get_top_risks
from web.responses import json_error, json_status, json_page
from web.middleware import require_confirmation
from web.route_constants import (
    MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT,
    BLE_REF_RSSI, BLE_PATH_LOSS_EXP, MAX_SERVICES_DISPLAY,
    WRITE_QUEUE_DEGRADED_THRESHOLD,
)

logger = logging.getLogger(__name__)


def _parse_pagination(default_limit=DEFAULT_PAGINATION_LIMIT):
    """Parse and validate limit/offset from query string. Returns (limit, offset)."""
    limit = request.args.get('limit', default_limit, type=int)
    offset = request.args.get('offset', 0, type=int)
    limit = max(1, min(limit, MAX_PAGINATION_LIMIT))
    offset = max(0, offset)
    return limit, offset




# ── Health Check ──────────────────────────────────────────────

def api_health():
    """Minimal liveness check — no operational telemetry."""
    status = "ok"

    try:
        db_read("SELECT 1")
    except Exception as e:
        logger.warning(f"Database health check failed: {e}", exc_info=True)
        status = "degraded"

    write_queue_depth = state.write_queue.qsize()
    if write_queue_depth > WRITE_QUEUE_DEGRADED_THRESHOLD:
        status = "degraded"

    return jsonify({
        'status': status,
        'timestamp': datetime.now().isoformat(),
    })


def api_diagnostics():
    """Rich operational telemetry — auth-gated, not for public consumption."""
    now = time.time()
    uptime = int(now - state.start_time)
    status = "ok"

    db_ok = False
    try:
        db_read("SELECT 1")
        db_ok = True
    except Exception as e:
        logger.warning(f"Database health check failed: {e}", exc_info=True)

    write_queue_depth = state.write_queue.qsize()
    if write_queue_depth > WRITE_QUEUE_DEGRADED_THRESHOLD:
        status = "degraded"

    running_threads = {}
    try:
        from main import _tracked_threads
        for name, t in _tracked_threads:
            running_threads[name] = t.is_alive()
            if not t.is_alive():
                status = "degraded"
    except ImportError:
        expected = {'rules', 'batch', 'scanner', 'ble', 'channel', 'pruner'}
        thread_names = {t.name for t in threading.enumerate()}
        for exp in expected:
            found = any(exp.lower() in n.lower() for n in thread_names)
            running_threads[exp] = found
            if not found:
                status = "degraded"

    services = state.get_service_status_snapshot()
    with state.lock:
        gps_fix = state.gps_cache.get("mode", 0) >= 1
        device_count = len(state.device_history)
        ble_count = len(state.ble_devices)
        probe_count = len(state.probe_tracker)

    with state.alert_lock:
        alert_cooldown_count = len(state._alert_cooldowns)

    return jsonify({
        'status': status,
        'uptime': uptime,
        'timestamp': datetime.now().isoformat(),
        'db_ok': db_ok,
        'devices_tracked': device_count,
        'ble_devices_tracked': ble_count,
        'alerts_queued': state.alert_queue.qsize(),
        'write_queue_depth': write_queue_depth,
        'gps_fix': gps_fix,
        'memory': {
            'device_history': device_count,
            'ble_devices': ble_count,
            'probe_tracker': probe_count,
            'alert_cooldowns': alert_cooldown_count,
            'write_queue': write_queue_depth,
        },
        'threads': running_threads,
        'services': services,
    })


# ── Live device data ──────────────────────────────────────────

def api_devices():
    now = time.time()
    devices = []
    muted_ouis = getattr(state, 'muted_ouis', set())
    muted_ssids = getattr(state, 'muted_ssids', set())
    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue
            if normalize_oui_prefix(bssid) in muted_ouis:
                continue
            if muted_ssids:
                dev_ssid = getattr(dev, 'last_ssid', '')
                if dev_ssid and dev_ssid in muted_ssids:
                    continue
            d = serialize_device(bssid, dev, now, state.authorized_devices)
            d["vendor"] = resolve_vendor(d.get("vendor", ""), bssid)
            devices.append(d)
    return jsonify(devices)


def api_signals():
    limit, offset = _parse_pagination(100)

    count_result = db_read("SELECT COUNT(*) FROM signals")
    total = count_result[0][0] if count_result else 0

    rows = db_read("""
        SELECT timestamp, bssid, ssid, vendor, signal_dbm, dist_ft,
               jitter_ms, entropy, anomaly_type, lat, lon, channel,
               frequency, frame_type, he_capable, security, device_type
        FROM signals ORDER BY timestamp DESC LIMIT ? OFFSET ?
    """, [limit, offset])

    data = [{
        "timestamp": str(r[0]), "bssid": r[1], "ssid": r[2],
        "vendor": r[3], "signal_dbm": r[4], "dist_ft": r[5],
        "jitter_ms": r[6], "entropy": r[7], "anomaly_type": r[8],
        "lat": r[9], "lon": r[10], "channel": r[11],
        "frequency": r[12], "frame_type": r[13], "he_capable": r[14],
        "security": r[15], "device_type": r[16]
    } for r in rows]

    return json_page(data, limit, offset, total)


def api_alerts():
    limit, offset = _parse_pagination(100)

    count_result = db_read("SELECT COUNT(*) FROM alerts")
    total = count_result[0][0] if count_result else 0

    rows = db_read(
        "SELECT timestamp, bssid, anomaly_type, severity, details "
        "FROM alerts ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        [limit, offset]
    )
    data = [{
        "timestamp": str(r[0]), "bssid": r[1],
        "vendor": get_vendor(r[1]) if r[1] else "Unknown",
        "anomaly_type": r[2], "severity": r[3], "details": r[4]
    } for r in rows]

    # Fallback: if DuckDB has no alerts yet, serve from in-memory recent_alerts
    if not data and hasattr(state, 'recent_alerts') and state.recent_alerts:
        from datetime import datetime
        mem_alerts = list(state.recent_alerts)
        total = len(mem_alerts)
        mem_alerts.reverse()  # newest first
        page = mem_alerts[offset:offset + limit]
        data = [{
            "timestamp": str(datetime.fromtimestamp(a.timestamp)),
            "bssid": a.bssid,
            "vendor": get_vendor(a.bssid) if a.bssid else "Unknown",
            "anomaly_type": a.anomaly_type,
            "severity": a.severity,
            "details": a.details,
        } for a in page]

    return json_page(data, limit, offset, total)


def api_probes():
    limit, offset = _parse_pagination(50)

    with state.lock:
        all_probes = list(state.probe_tracker.items())
        total = len(all_probes)
        probes_slice = all_probes[offset:offset + limit]
        probes = [
            {"client": mac, "ssids": list(ssids)[:10]}
            for mac, ssids in probes_slice
        ]

    return json_page(probes, limit, offset, total)


def api_ble_devices():
    with state.lock:
        devs = []
        for d in state.ble_devices.values():
            try:
                distance_m = round(10 ** ((BLE_REF_RSSI - d.rssi) / BLE_PATH_LOSS_EXP), 1)
            except (ValueError, ZeroDivisionError):
                distance_m = None
            devs.append({
                "mac": d.mac, "name": d.name, "vendor": d.vendor,
                "rssi": d.rssi, "distance_m": distance_m,
                "first_seen": d.first_seen,
                "last_seen": d.last_seen, "services": d.services[:MAX_SERVICES_DISPLAY],
                "is_rpa": d.is_rpa,
                "resolved_identity": d.resolved_identity,
                "identity_address": d.identity_address,
            })
    return jsonify(devs)


def api_gps_status():
    with state.lock:
        data = state.gps_cache.copy()
    # Include configured source mode so UI can display it
    data["configured_source"] = CONFIG.get("gps_source", "both")
    return jsonify(data)


def api_gps_track():
    limit, offset = _parse_pagination(100)

    if state.gps_track:
        all_tracks = list(state.gps_track)
        total = len(all_tracks)
        tracks_slice = all_tracks[offset:offset + limit]
        data = [
            {"lat": tp.lat, "lon": tp.lon, "alt": tp.alt,
             "speed": tp.speed, "heading": tp.heading, "timestamp": tp.timestamp}
            for tp in tracks_slice
        ]
        return json_page(data, limit, offset, total)

    try:
        count_result = db_read("SELECT COUNT(*) FROM gps_track")
        total = count_result[0][0] if count_result else 0

        rows = db_read(
            "SELECT timestamp, lat, lon, alt, speed, heading "
            "FROM gps_track ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            [limit, offset]
        )
        data = [
            {"lat": r[1], "lon": r[2], "alt": r[3],
             "speed": r[4], "heading": r[5], "timestamp": str(r[0])}
            for r in reversed(rows)
        ]
        return json_page(data, limit, offset, total)
    except Exception as e:
        logger.error(f"gps_track query failed: {e}", exc_info=True)
        return json_page([], limit, offset, 0)


def api_p2p_sessions():
    limit, offset = _parse_pagination(50)

    count_result = db_read("SELECT COUNT(*) FROM p2p_sessions")
    total = count_result[0][0] if count_result else 0

    rows = db_read(
        "SELECT timestamp, device_a, device_b, action_type, duration_sec "
        "FROM p2p_sessions ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        [limit, offset]
    )
    data = [{
        "timestamp": str(r[0]), "device_a": r[1], "device_b": r[2],
        "action_type": r[3], "duration_sec": r[4]
    } for r in rows]

    return json_page(data, limit, offset, total)


# ── Risk Scoring ──────────────────────────────────────────────

def api_risk_scores():
    return jsonify(score_all_devices())


def api_risk_top():
    n = request.args.get('n', 10, type=int)
    return jsonify(get_top_risks(n))


# ── Rules Engine ──────────────────────────────────────────────

def api_rules():
    if not state.rules_engine:
        return jsonify([])
    return jsonify(state.rules_engine.get_rules_status())


@require_confirmation
def api_toggle_rule(rule_id):
    if not state.rules_engine:
        return json_error("Rules engine not initialized", 500)
    return jsonify(state.rules_engine.toggle_rule(rule_id))


def api_rule_hits():
    limit, offset = _parse_pagination(100)

    count_result = db_read("SELECT COUNT(*) FROM rule_hits")
    total = count_result[0][0] if count_result else 0

    rows = db_read(
        "SELECT timestamp, rule_id, rule_name, bssid, severity, details "
        "FROM rule_hits ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        [limit, offset]
    )
    data = [{
        "timestamp": str(r[0]), "rule_id": r[1], "rule_name": r[2],
        "bssid": r[3], "severity": r[4], "details": r[5]
    } for r in rows]

    return json_page(data, limit, offset, total)


@require_confirmation
def api_reset_cooldowns():
    if not state.rules_engine:
        return json_error("Rules engine not initialized", 500)
    state.rules_engine.reset_cooldowns()
    return json_status("cooldowns_reset")


# ── Chain Detection ───────────────────────────────────────────

def api_chains():
    chains = []
    with state.lock:
        for key in state.reported_chains:
            devices = list(key)
            cand = state.chain_candidates.get(key)
            if cand:
                chains.append({
                    "type": "RELAY_CHAIN",
                    "score": round(cand.correlation_score, 2),
                    "devices": ", ".join(cand.devices),
                    "count": cand.event_count,
                    "first": str(cand.first_detected),
                })
            else:
                chains.append({
                    "type": "P2P_CHAIN", "score": 0,
                    "devices": ", ".join(devices), "count": 1, "first": "",
                })
    return jsonify(chains)


# ── Unified Search ─────────────────────────────────────────────────────────
#
# NOTE: The frontend CommandPalette performs its own client-side search using
# Zustand store snapshots for instant (<120ms debounce) results.  This
# server-side endpoint mirrors the same auto-detection logic for use by
# external API consumers (agent, CLI, integrations).  If you update the
# search fields or auto-detection rules, update BOTH paths.

_MAC_PARTIAL_RE = re.compile(r'^([0-9a-f]{2}[:\-]){1,5}[0-9a-f]{0,2}$', re.IGNORECASE)
_ALERT_CODE_RE = re.compile(r'^[A-Z][A-Z_]{2,}$')


def api_unified_search():
    """Server-side unified search across devices, BLE, alerts, investigations.

    Query params:
        q: search string (min 2 chars)
        limit: max results (default 15, max 50)

    Auto-detects query type:
        MAC pattern → prioritise BSSID/MAC match
        UPPER_SNAKE → prioritise alert type
        Otherwise → full-text across all fields
    """
    q = request.args.get('q', '').strip()
    limit = min(request.args.get('limit', 15, type=int), 50)

    if len(q) < 2:
        return jsonify([])

    ql = q.lower()
    is_mac = bool(_MAC_PARTIAL_RE.match(q))
    is_alert_code = bool(_ALERT_CODE_RE.match(q))

    results = []
    now = time.time()

    # ── WiFi devices ────────────────────────────────────────
    with state.lock:
        authorized_set = set(state.authorized_devices)
        device_snapshot = list(state.device_history.items())

    for bssid, dev in device_snapshot:
        if bssid.startswith("deauth_"):
            continue
        d = serialize_device(bssid, dev, now, authorized_set)
        match = False
        if is_mac:
            match = ql in bssid.lower()
        else:
            match = (
                ql in bssid.lower() or
                ql in (d.get('ssid') or '').lower() or
                ql in (d.get('vendor') or '').lower() or
                ql in (d.get('device_subtype_label') or '').lower() or
                ql in (d.get('device_class_label') or '').lower()
            )
        if match:
            results.append({
                "type": "device",
                "id": bssid,
                "label": d.get('ssid') or bssid,
                "sub": ' · '.join(filter(None, [d.get('vendor'), d.get('device_subtype_label'), bssid])),
            })
        if len(results) >= limit:
            break

    # ── BLE devices ─────────────────────────────────────────
    if len(results) < limit:
        with state.lock:
            ble_snapshot = list(state.ble_devices.items())
        for mac, ble in ble_snapshot:
            name = getattr(ble, 'name', '') or ''
            vendor = getattr(ble, 'vendor', '') or ''
            resolved = getattr(ble, 'resolved_identity', '') or ''
            match = False
            if is_mac:
                match = ql in mac.lower()
            else:
                match = (
                    ql in mac.lower() or
                    ql in name.lower() or
                    ql in vendor.lower() or
                    ql in resolved.lower()
                )
            if match:
                results.append({
                    "type": "ble",
                    "id": mac,
                    "label": name or mac,
                    "sub": ' · '.join(filter(None, [vendor, resolved, mac])),
                })
            if len(results) >= limit:
                break

    # ── Alerts (server-side filter via parameterized LIKE) ──
    if len(results) < limit:
        remaining = limit - len(results)
        # Escape LIKE wildcards so user input is treated literally
        ql_escaped = ql.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pat = f"%{ql_escaped}%"
        if is_alert_code:
            rows = db_read(
                "SELECT timestamp, bssid, anomaly_type, severity, details "
                "FROM alerts WHERE anomaly_type LIKE ? ESCAPE '\\' "
                "ORDER BY timestamp DESC LIMIT ?",
                (like_pat, remaining),
            )
        else:
            rows = db_read(
                "SELECT timestamp, bssid, anomaly_type, severity, details "
                "FROM alerts WHERE bssid LIKE ? ESCAPE '\\' "
                "OR anomaly_type LIKE ? ESCAPE '\\' "
                "OR details LIKE ? ESCAPE '\\' "
                "ORDER BY timestamp DESC LIMIT ?",
                (like_pat, like_pat, like_pat, remaining),
            )
        for r in rows:
            ts, bssid, atype, sev, details = r
            results.append({
                "type": "alert",
                "id": bssid,
                "label": atype,
                "sub": ' · '.join(filter(None, [sev, (details or '')[:60], bssid])),
            })

    return jsonify(results)


# ── Audit Log Routes ─────────────────────────────────────────

def api_audit_log():
    """Query audit log entries."""
    from engines.audit_log import audit_log
    entries = audit_log.query(
        category=request.args.get("category", ""),
        action=request.args.get("action", ""),
        operator=request.args.get("operator", ""),
        target=request.args.get("target", ""),
        limit=int(request.args.get("limit", 100)),
    )
    return jsonify({"entries": entries, "count": len(entries)})


def api_audit_verify():
    """Verify audit log hash chain integrity."""
    from engines.audit_log import audit_log
    result = audit_log.verify_chain()
    return jsonify(result)


# ── Privacy Routes ───────────────────────────────────────────

def api_privacy_config():
    """Get or update privacy configuration."""
    from engines.privacy import privacy_manager

    if request.method == "GET":
        return jsonify(privacy_manager.get_config())

    data = request.get_json(force=True)
    privacy_manager.update_config(
        mac_hashing=data.get("mac_hashing"),
        retention=data.get("retention"),
    )
    return jsonify({"ok": True, "config": privacy_manager.get_config()})


def api_privacy_enforce_retention():
    """Manually trigger retention enforcement."""
    from engines.privacy import privacy_manager
    result = privacy_manager.enforce_retention()
    return jsonify({"deleted": result})


# ── Coverage Routes ──────────────────────────────────────────

def api_coverage():
    """Get monitoring coverage analysis."""
    from engines.coverage_analysis import coverage_analyzer
    return jsonify(coverage_analyzer.get_coverage_report())


# ── Memory Monitoring ─────────────────────────────────────────

def api_memory():
    """Get memory pressure status and tracker sizes."""
    return jsonify(state.check_memory_pressure())


def register_core_routes(app):
    """Register core routes using app.add_url_rule()."""
    # Health Check (minimal liveness) + Diagnostics (auth-gated telemetry)
    app.add_url_rule('/api/health', 'api_health', api_health)
    app.add_url_rule('/api/diagnostics', 'api_diagnostics', api_diagnostics)

    # Live device data
    app.add_url_rule('/api/devices', 'api_devices', api_devices)
    app.add_url_rule('/api/signals', 'api_signals', api_signals)
    app.add_url_rule('/api/alerts', 'api_alerts', api_alerts)
    app.add_url_rule('/api/probes', 'api_probes', api_probes)
    app.add_url_rule('/api/ble_devices', 'api_ble_devices', api_ble_devices)
    app.add_url_rule('/api/gps_status', 'api_gps_status', api_gps_status)
    app.add_url_rule('/api/gps_track', 'api_gps_track', api_gps_track)
    app.add_url_rule('/api/p2p_sessions', 'api_p2p_sessions', api_p2p_sessions)

    # Risk Scoring
    app.add_url_rule('/api/risk/scores', 'api_risk_scores', api_risk_scores)
    app.add_url_rule('/api/risk/top', 'api_risk_top', api_risk_top)

    # Rules Engine
    app.add_url_rule('/api/rules', 'api_rules', api_rules)
    app.add_url_rule('/api/rules/<rule_id>/toggle', 'api_toggle_rule', api_toggle_rule, methods=['POST'])
    app.add_url_rule('/api/rules/hits', 'api_rule_hits', api_rule_hits)
    app.add_url_rule('/api/rules/reset_cooldowns', 'api_reset_cooldowns', api_reset_cooldowns, methods=['POST'])

    # Unified Search
    app.add_url_rule('/api/search', 'api_unified_search', api_unified_search)

    # Chain Detection
    app.add_url_rule('/api/chains', 'api_chains', api_chains)

    # Audit Log
    app.add_url_rule('/api/audit/log', 'api_audit_log', api_audit_log)
    app.add_url_rule('/api/audit/verify', 'api_audit_verify', api_audit_verify)

    # Privacy
    app.add_url_rule('/api/privacy/config', 'api_privacy_config', api_privacy_config, methods=['GET', 'PUT'])
    app.add_url_rule('/api/privacy/retention/enforce', 'api_privacy_enforce_retention', api_privacy_enforce_retention, methods=['POST'])

    # Coverage
    app.add_url_rule('/api/coverage', 'api_coverage', api_coverage)

    # Memory Monitoring
    app.add_url_rule('/api/memory', 'api_memory', api_memory)
