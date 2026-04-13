"""Aegis-6 Core Routes — health, devices, signals, alerts, GPS, probes, risk, rules, chains."""
import re, time, threading, logging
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
from web.route_constants import (MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT, BLE_REF_RSSI, BLE_PATH_LOSS_EXP, MAX_SERVICES_DISPLAY, WRITE_QUEUE_DEGRADED_THRESHOLD)

logger = logging.getLogger(__name__)

def _parse_pagination(default_limit=DEFAULT_PAGINATION_LIMIT):
    limit = request.args.get('limit', default_limit, type=int)
    offset = request.args.get('offset', 0, type=int)
    return max(1, min(limit, MAX_PAGINATION_LIMIT)), max(0, offset)

# ── Health Check ───────────────────────────────────────

def api_health():
    status = "ok"
    try:
        db_read("SELECT 1")
    except Exception as e:
        logger.warning(f"Database health check failed: {e}", exc_info=True)
        status = "degraded"
    if state.write_queue.qsize() > WRITE_QUEUE_DEGRADED_THRESHOLD: status = "degraded"
    return jsonify({'status': status, 'timestamp': datetime.now().isoformat()})

def api_diagnostics():
    now = time.time()
    uptime, status = int(now - state.start_time), "ok"
    db_ok = False
    try:
        db_read("SELECT 1")
        db_ok = True
    except Exception as e:
        logger.warning(f"Database health check failed: {e}", exc_info=True)
    if state.write_queue.qsize() > WRITE_QUEUE_DEGRADED_THRESHOLD: status = "degraded"
    running_threads = {}
    try:
        from main import _tracked_threads
        for name, t in _tracked_threads:
            running_threads[name] = t.is_alive()
            if not t.is_alive(): status = "degraded"
    except ImportError:
        expected = {'rules', 'batch', 'scanner', 'ble', 'channel', 'pruner'}
        thread_names = {t.name for t in threading.enumerate()}
        for exp in expected:
            found = any(exp.lower() in n.lower() for n in thread_names)
            running_threads[exp] = found
            if not found: status = "degraded"
    services = state.get_service_status_snapshot()
    with state.lock.read():
        gps_fix, device_count, ble_count, probe_count = state.gps_cache.get("mode", 0) >= 1, len(state.device_history), len(state.ble_devices), len(state.probe_tracker)
    with state.alert_lock:
        alert_cooldown_count = len(state._alert_cooldowns)
    return jsonify({'status': status, 'uptime': uptime, 'timestamp': datetime.now().isoformat(), 'db_ok': db_ok, 'devices_tracked': device_count, 'ble_devices_tracked': ble_count, 'alerts_queued': state.alert_queue.qsize(), 'write_queue_depth': state.write_queue.qsize(), 'gps_fix': gps_fix, 'memory': {'device_history': device_count, 'ble_devices': ble_count, 'probe_tracker': probe_count, 'alert_cooldowns': alert_cooldown_count, 'write_queue': state.write_queue.qsize()}, 'threads': running_threads, 'services': services})

# ── Live device data ───────────────────────────────────

def api_devices():
    now = time.time()
    devices: list[dict] = []
    muted_ouis: set[str] = getattr(state, 'muted_ouis', set())
    muted_ssids: set[str] = getattr(state, 'muted_ssids', set())
    with state.lock.read():
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_") or normalize_oui_prefix(bssid) in muted_ouis: continue
            if muted_ssids and (dev_ssid := getattr(dev, 'last_ssid', '')) and dev_ssid in muted_ssids: continue
            d = serialize_device(bssid, dev, now, state.authorized_devices)
            d["vendor"] = resolve_vendor(d.get("vendor", ""), bssid)
            devices.append(d)
    return jsonify(devices)

def api_signals():
    limit, offset = _parse_pagination(100)
    total = (c := db_read("SELECT COUNT(*) FROM signals")) and c[0][0] or 0
    rows = db_read("SELECT timestamp, bssid, ssid, vendor, signal_dbm, dist_ft, jitter_ms, entropy, anomaly_type, lat, lon, channel, frequency, frame_type, he_capable, security, device_type FROM signals ORDER BY timestamp DESC LIMIT ? OFFSET ?", [limit, offset])
    data = [{"timestamp": str(r[0]), "bssid": r[1], "ssid": r[2], "vendor": r[3], "signal_dbm": r[4], "dist_ft": r[5], "jitter_ms": r[6], "entropy": r[7], "anomaly_type": r[8], "lat": r[9], "lon": r[10], "channel": r[11], "frequency": r[12], "frame_type": r[13], "he_capable": r[14], "security": r[15], "device_type": r[16]} for r in rows]
    return json_page(data, limit, offset, total)

def api_alerts():
    limit, offset = _parse_pagination(100)
    total = (c := db_read("SELECT COUNT(*) FROM alerts")) and c[0][0] or 0
    rows = db_read("SELECT timestamp, bssid, anomaly_type, severity, details FROM alerts ORDER BY timestamp DESC LIMIT ? OFFSET ?", [limit, offset])
    data = [{"timestamp": str(r[0]), "bssid": r[1], "vendor": get_vendor(r[1]) if r[1] else "Unknown", "anomaly_type": r[2], "severity": r[3], "details": r[4]} for r in rows]
    if not data and hasattr(state, 'recent_alerts'):
        with state.alert_lock:
            mem_alerts = list(state.recent_alerts)
        if mem_alerts:
            total, mem_alerts = len(mem_alerts), mem_alerts[::-1]
            page = mem_alerts[offset:offset + limit]
            data = [{"timestamp": str(datetime.fromtimestamp(a.timestamp)), "bssid": a.bssid, "vendor": get_vendor(a.bssid) if a.bssid else "Unknown", "anomaly_type": a.anomaly_type, "severity": a.severity, "details": a.details} for a in page]
    return json_page(data, limit, offset, total)

def api_probes():
    limit, offset = _parse_pagination(50)
    with state.lock.read():
        all_probes, total = list(state.probe_tracker.items()), len(state.probe_tracker)
        probes_slice = all_probes[offset:offset + limit]
        probes = [{"client": mac, "ssids": list(ssids)[:10]} for mac, ssids in probes_slice]
    return json_page(probes, limit, offset, total)

def api_ble_devices():
    with state.lock.read():
        devs = []
        for d in state.ble_devices.values():
            try:
                distance_m = round(10 ** ((BLE_REF_RSSI - d.rssi) / BLE_PATH_LOSS_EXP), 1)
            except (ValueError, ZeroDivisionError):
                distance_m = None
            devs.append({"mac": d.mac, "name": d.name, "vendor": d.vendor, "rssi": d.rssi, "distance_m": distance_m, "first_seen": d.first_seen, "last_seen": d.last_seen, "services": d.services[:MAX_SERVICES_DISPLAY], "is_rpa": d.is_rpa, "resolved_identity": d.resolved_identity, "identity_address": d.identity_address})
    return jsonify(devs)

def api_gps_status():
    with state.lock.read():
        data = state.gps_cache.copy()
    data["configured_source"] = CONFIG.get("gps_source", "both")
    return jsonify(data)

def api_gps_track():
    limit, offset = _parse_pagination(100)
    if state.gps_track:
        all_tracks = list(state.gps_track)
        total, tracks_slice = len(all_tracks), all_tracks[offset:offset + limit]
        data = [{"lat": tp.lat, "lon": tp.lon, "alt": tp.alt, "speed": tp.speed, "heading": tp.heading, "timestamp": tp.timestamp} for tp in tracks_slice]
        return json_page(data, limit, offset, total)
    try:
        total = (c := db_read("SELECT COUNT(*) FROM gps_track")) and c[0][0] or 0
        rows = db_read("SELECT timestamp, lat, lon, alt, speed, heading FROM gps_track ORDER BY timestamp DESC LIMIT ? OFFSET ?", [limit, offset])
        data = [{"lat": r[1], "lon": r[2], "alt": r[3], "speed": r[4], "heading": r[5], "timestamp": str(r[0])} for r in reversed(rows)]
        return json_page(data, limit, offset, total)
    except Exception as e:
        logger.error(f"gps_track query failed: {e}", exc_info=True)
        return json_page([], limit, offset, 0)

def api_p2p_sessions():
    limit, offset = _parse_pagination(50)
    total = (c := db_read("SELECT COUNT(*) FROM p2p_sessions")) and c[0][0] or 0
    rows = db_read("SELECT timestamp, device_a, device_b, action_type, duration_sec FROM p2p_sessions ORDER BY timestamp DESC LIMIT ? OFFSET ?", [limit, offset])
    data = [{"timestamp": str(r[0]), "device_a": r[1], "device_b": r[2], "action_type": r[3], "duration_sec": r[4]} for r in rows]
    return json_page(data, limit, offset, total)

# ── Risk Scoring ───────────────────────────────────────

def api_risk_scores():
    return jsonify(score_all_devices())

def api_risk_top():
    n = request.args.get('n', 10, type=int)
    return jsonify(get_top_risks(n))

# ── Rules Engine ───────────────────────────────────────

def api_rules():
    return jsonify(state.rules_engine.get_rules_status() if state.rules_engine else [])

@require_confirmation
def api_toggle_rule(rule_id):
    if not state.rules_engine: return json_error("Rules engine not initialized", 500)
    return jsonify(state.rules_engine.toggle_rule(rule_id))

def api_rule_hits():
    limit, offset = _parse_pagination(100)
    total = (c := db_read("SELECT COUNT(*) FROM rule_hits")) and c[0][0] or 0
    rows = db_read("SELECT timestamp, rule_id, rule_name, bssid, severity, details FROM rule_hits ORDER BY timestamp DESC LIMIT ? OFFSET ?", [limit, offset])
    data = [{"timestamp": str(r[0]), "rule_id": r[1], "rule_name": r[2], "bssid": r[3], "severity": r[4], "details": r[5]} for r in rows]
    return json_page(data, limit, offset, total)

@require_confirmation
def api_reset_cooldowns():
    if not state.rules_engine: return json_error("Rules engine not initialized", 500)
    state.rules_engine.reset_cooldowns()
    return json_status("cooldowns_reset")

# ── Chain Detection ────────────────────────────────────

def api_chains():
    chains = []
    with state.lock.read():
        for key in state.reported_chains:
            devices = list(key)
            cand = state.chain_candidates.get(key)
            if cand:
                chains.append({"type": "RELAY_CHAIN", "score": round(cand.correlation_score, 2), "devices": ", ".join(cand.devices), "count": cand.event_count, "first": str(cand.first_detected)})
            else:
                chains.append({"type": "P2P_CHAIN", "score": 0, "devices": ", ".join(devices), "count": 1, "first": ""})
    return jsonify(chains)

# ── Unified Search ────────────────────────────────────

_MAC_PARTIAL_RE = re.compile(r'^([0-9a-f]{2}[:\-]){1,5}[0-9a-f]{0,2}$', re.IGNORECASE)
_ALERT_CODE_RE = re.compile(r'^[A-Z][A-Z_]{2,}$')

def api_unified_search():
    q = request.args.get('q', '').strip()
    limit = min(request.args.get('limit', 15, type=int), 50)
    if len(q) < 2: return jsonify([])
    ql, is_mac, is_alert_code = q.lower(), bool(_MAC_PARTIAL_RE.match(q)), bool(_ALERT_CODE_RE.match(q))
    results, now = [], time.time()
    with state.lock.read():
        authorized_set, device_snapshot = set(state.authorized_devices), list(state.device_history.items())
    for bssid, dev in device_snapshot:
        if bssid.startswith("deauth_"): continue
        d = serialize_device(bssid, dev, now, authorized_set)
        match = (ql in bssid.lower() if is_mac else ql in bssid.lower() or ql in (d.get('ssid') or '').lower() or ql in (d.get('vendor') or '').lower() or ql in (d.get('device_subtype_label') or '').lower() or ql in (d.get('device_class_label') or '').lower())
        if match:
            results.append({"type": "device", "id": bssid, "label": d.get('ssid') or bssid, "sub": ' · '.join(filter(None, [d.get('vendor'), d.get('device_subtype_label'), bssid]))})
        if len(results) >= limit: break
    if len(results) < limit:
        with state.lock.read():
            ble_snapshot = list(state.ble_devices.items())
        for mac, ble in ble_snapshot:
            name, vendor, resolved = getattr(ble, 'name', '') or '', getattr(ble, 'vendor', '') or '', getattr(ble, 'resolved_identity', '') or ''
            match = (ql in mac.lower() if is_mac else ql in mac.lower() or ql in name.lower() or ql in vendor.lower() or ql in resolved.lower())
            if match:
                results.append({"type": "ble", "id": mac, "label": name or mac, "sub": ' · '.join(filter(None, [vendor, resolved, mac]))})
            if len(results) >= limit: break
    if len(results) < limit:
        remaining, ql_escaped = limit - len(results), ql.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pat = f"%{ql_escaped}%"
        rows = db_read("SELECT timestamp, bssid, anomaly_type, severity, details FROM alerts WHERE anomaly_type LIKE ? ESCAPE '\\' ORDER BY timestamp DESC LIMIT ?" if is_alert_code else "SELECT timestamp, bssid, anomaly_type, severity, details FROM alerts WHERE bssid LIKE ? ESCAPE '\\' OR anomaly_type LIKE ? ESCAPE '\\' OR details LIKE ? ESCAPE '\\' ORDER BY timestamp DESC LIMIT ?", [like_pat, remaining] if is_alert_code else [like_pat, like_pat, like_pat, remaining])
        for r in rows:
            ts, bssid, atype, sev, details = r
            results.append({"type": "alert", "id": bssid, "label": atype, "sub": ' · '.join(filter(None, [sev, (details or '')[:60], bssid]))})
    return jsonify(results)

# ── Audit Log Routes ───────────────────────────────────

def api_audit_log():
    from engines.audit_log import audit_log
    try:
        limit = min(int(request.args.get("limit", 100)), 1000)
    except (TypeError, ValueError):
        limit = 100
    entries = audit_log.query(category=request.args.get("category", ""), action=request.args.get("action", ""), operator=request.args.get("operator", ""), target=request.args.get("target", ""), limit=limit)
    return jsonify({"entries": entries, "count": len(entries)})

def api_audit_verify():
    from engines.audit_log import audit_log
    return jsonify(audit_log.verify_chain())

# ── Privacy Routes ────────────────────────────────────

@require_confirmation
def api_privacy_config():
    from engines.privacy import privacy_manager
    if request.method == "GET": return jsonify(privacy_manager.get_config())
    data = request.get_json(silent=True) or {}
    privacy_manager.update_config(mac_hashing=data.get("mac_hashing"), retention=data.get("retention"))
    # Persist privacy config
    from config import config_update
    if "mac_hashing" in data:
        config_update("privacy_mac_hashing", data["mac_hashing"], persist=True)
    if "retention" in data:
        config_update("privacy_retention", data["retention"], persist=True)
    try:
        from engines.audit_log import audit_log
        from web.routes_ops_auth import _current_operator
        audit_log.log("CONFIG", "PRIVACY_CONFIG_UPDATED", operator=_current_operator(), details=str({k: v for k, v in data.items() if k in ("mac_hashing", "retention")}))
    except Exception:
        pass
    return jsonify({"ok": True, "config": privacy_manager.get_config()})

@require_confirmation
def api_privacy_enforce_retention():
    from engines.privacy import privacy_manager
    result = privacy_manager.enforce_retention()
    try:
        from engines.audit_log import audit_log
        from web.routes_ops_auth import _current_operator
        audit_log.log("SYSTEM", "RETENTION_ENFORCED", operator=_current_operator(), details=str(result))
    except Exception:
        pass
    return jsonify({"deleted": result})

# ── Coverage Routes ───────────────────────────────────

def api_coverage():
    from engines.coverage_analysis import coverage_analyzer
    return jsonify(coverage_analyzer.get_coverage_report())

# ── Memory Monitoring ─────────────────────────────────

def api_memory():
    return jsonify(state.check_memory_pressure())

def api_perf():
    """Return performance metrics: handler latency, lock contention, engine cycle times."""
    from utils.perf_metrics import perf
    from flask import jsonify, request as req

    threshold = float(req.args.get("slow_threshold", 1.0))
    return jsonify({
        "metrics": perf.snapshot(),
        "slow_operations": perf.get_slow_operations(threshold),
    })


# ── Device Search + Association Reveal ─────────────────

def api_device_search():
    """Search devices by MAC, OUI, vendor, or SSID with optional association reveal.

    Query params:
      q             - search term (required, min 2 chars)
      reveal_associations - 'true' to include devices communicating with matches
      limit         - max results (default 50, max 200)

    Search modes (auto-detected from q):
      mac:AA:BB:CC:DD:EE:FF  - exact MAC match
      oui:18:FE:34           - OUI prefix match
      vendor:espressif       - vendor substring match
      ssid:MeshNetwork       - SSID match
      (no prefix)            - fuzzy match on MAC, SSID, vendor
    """
    raw_q = request.args.get('q', '').strip()
    reveal = request.args.get('reveal_associations', '').lower() in ('true', '1', 'yes')
    limit = min(request.args.get('limit', 50, type=int), 200)

    if len(raw_q) < 2:
        return jsonify({"devices": [], "associations": [], "filtered_note": None})

    # Parse search mode
    mode, q = 'fuzzy', raw_q.lower()
    for prefix in ('mac:', 'oui:', 'vendor:', 'ssid:'):
        if raw_q.lower().startswith(prefix):
            mode = prefix[:-1]
            q = raw_q[len(prefix):].strip().lower()
            break

    now = time.time()
    matched_macs = set()
    devices = []
    ingestion_filters = CONFIG.get("ingestion_filters", {})
    device_class_filters = ingestion_filters.get("device_classes", {})

    # Search in-memory device history (live devices)
    with state.lock.read():
        authorized_set = set(state.authorized_devices)
        device_snapshot = list(state.device_history.items())

    for bssid, dev in device_snapshot:
        if bssid.startswith("deauth_"):
            continue
        bssid_lower = bssid.lower()
        match = False

        if mode == 'mac':
            match = bssid_lower == q or bssid_lower.replace(':', '') == q.replace(':', '')
        elif mode == 'oui':
            match = bssid_lower.startswith(q) or bssid_lower.replace(':', '').startswith(q.replace(':', ''))
        elif mode == 'vendor':
            vendor = (getattr(dev, 'vendor', '') or '').lower()
            if not vendor or vendor == 'unknown':
                vendor = get_vendor(bssid).lower()
            match = q in vendor
        elif mode == 'ssid':
            ssid = getattr(dev, 'last_ssid', '') or ''
            probed: set[str] = getattr(dev, 'ssids_probed', set()) or set()
            match = q in ssid.lower() or any(q in s.lower() for s in probed)
        else:  # fuzzy
            d_ssid = (getattr(dev, 'last_ssid', '') or '').lower()
            d_vendor = (getattr(dev, 'vendor', '') or '').lower()
            match = q in bssid_lower or q in d_ssid or q in d_vendor

        if match:
            d = serialize_device(bssid, dev, now, authorized_set)
            d["vendor"] = resolve_vendor(d.get("vendor", ""), bssid)
            d["_search_match"] = True
            # Check if this device's class is ingestion-filtered
            dc = d.get("device_class", "unknown")
            d["_ingestion_filtered"] = not device_class_filters.get(dc, True)
            devices.append(d)
            matched_macs.add(bssid.upper())
            if len(devices) >= limit:
                break

    # Also search BLE devices
    if len(devices) < limit:
        with state.lock.read():
            ble_snapshot = list(state.ble_devices.items())
        for mac, ble in ble_snapshot:
            mac_lower = mac.lower()
            match = False
            if mode == 'mac':
                match = mac_lower == q or mac_lower.replace(':', '') == q.replace(':', '')
            elif mode == 'oui':
                match = mac_lower.startswith(q) or mac_lower.replace(':', '').startswith(q.replace(':', ''))
            elif mode == 'vendor':
                match = q in (getattr(ble, 'vendor', '') or '').lower()
            elif mode == 'ssid':
                match = q in (getattr(ble, 'name', '') or '').lower()
            else:
                match = q in mac_lower or q in (getattr(ble, 'name', '') or '').lower() or q in (getattr(ble, 'vendor', '') or '').lower()

            if match:
                devices.append({
                    "bssid": mac, "ssid": getattr(ble, 'name', '') or '',
                    "vendor": getattr(ble, 'vendor', '') or '',
                    "signal_dbm": getattr(ble, 'rssi', -100),
                    "device_class": "mobile", "type": "ble",
                    "first_seen": getattr(ble, 'first_seen', 0),
                    "last_seen": getattr(ble, 'last_seen', 0),
                    "is_rpa": getattr(ble, 'is_rpa', False),
                    "_search_match": True, "_ingestion_filtered": False,
                })
                matched_macs.add(mac.upper())
                if len(devices) >= limit:
                    break

    # Association reveal — find devices that communicate with matched MACs
    associations = []
    if reveal and matched_macs:
        # Query p2p_sessions for any device that has communicated with a matched MAC
        associated_macs = set()
        placeholders = ','.join(['?' for _ in matched_macs])
        mac_list = list(matched_macs)
        rows = db_read(
            f"SELECT DISTINCT device_a, device_b, action_type "
            f"FROM p2p_sessions "
            f"WHERE device_a IN ({placeholders}) OR device_b IN ({placeholders}) "
            f"ORDER BY timestamp DESC LIMIT 500",
            mac_list + mac_list
        )
        for r in rows:
            dev_a, dev_b, action = r[0], r[1], r[2]
            associations.append({
                "device_a": dev_a, "device_b": dev_b,
                "action_type": action,
            })
            if dev_a.upper() not in matched_macs:
                associated_macs.add(dev_a.upper())
            if dev_b.upper() not in matched_macs:
                associated_macs.add(dev_b.upper())

        # Serialize associated devices that aren't already in results
        if associated_macs:
            for bssid, dev in device_snapshot:
                if bssid.upper() in associated_macs and bssid.upper() not in matched_macs:
                    d = serialize_device(bssid, dev, now, authorized_set)
                    d["vendor"] = resolve_vendor(d.get("vendor", ""), bssid)
                    d["_search_match"] = False
                    d["_association_reveal"] = True
                    dc = d.get("device_class", "unknown")
                    d["_ingestion_filtered"] = not device_class_filters.get(dc, True)
                    devices.append(d)
                    if len(devices) >= limit * 2:
                        break

    # Build filtered_note if any searched class is pipeline-filtered
    filtered_classes = [dc for dc, enabled in device_class_filters.items() if not enabled]
    filtered_note = None
    if filtered_classes:
        filtered_note = (
            f"Some device classes are filtered at ingestion level ({', '.join(filtered_classes)}). "
            f"Devices in those classes may not appear in results."
        )

    return jsonify({
        "devices": devices,
        "associations": associations,
        "filtered_note": filtered_note,
    })


def register_core_routes(app):
    app.add_url_rule('/api/perf', 'api_perf', api_perf)
    app.add_url_rule('/api/health', 'api_health', api_health)
    app.add_url_rule('/api/diagnostics', 'api_diagnostics', api_diagnostics)
    app.add_url_rule('/api/devices', 'api_devices', api_devices)
    app.add_url_rule('/api/signals', 'api_signals', api_signals)
    app.add_url_rule('/api/alerts', 'api_alerts', api_alerts)
    app.add_url_rule('/api/probes', 'api_probes', api_probes)
    app.add_url_rule('/api/ble_devices', 'api_ble_devices', api_ble_devices)
    app.add_url_rule('/api/gps_status', 'api_gps_status', api_gps_status)
    app.add_url_rule('/api/gps_track', 'api_gps_track', api_gps_track)
    app.add_url_rule('/api/p2p_sessions', 'api_p2p_sessions', api_p2p_sessions)
    app.add_url_rule('/api/risk/scores', 'api_risk_scores', api_risk_scores)
    app.add_url_rule('/api/risk/top', 'api_risk_top', api_risk_top)
    app.add_url_rule('/api/rules', 'api_rules', api_rules)
    app.add_url_rule('/api/rules/<rule_id>/toggle', 'api_toggle_rule', api_toggle_rule, methods=['POST'])
    app.add_url_rule('/api/rules/hits', 'api_rule_hits', api_rule_hits)
    app.add_url_rule('/api/rules/reset_cooldowns', 'api_reset_cooldowns', api_reset_cooldowns, methods=['POST'])
    app.add_url_rule('/api/search', 'api_unified_search', api_unified_search)
    app.add_url_rule('/api/chains', 'api_chains', api_chains)
    app.add_url_rule('/api/audit/log', 'api_audit_log', api_audit_log)
    app.add_url_rule('/api/audit/verify', 'api_audit_verify', api_audit_verify)
    app.add_url_rule('/api/privacy/config', 'api_privacy_config', api_privacy_config, methods=['GET', 'PUT'])
    app.add_url_rule('/api/privacy/retention/enforce', 'api_privacy_enforce_retention', api_privacy_enforce_retention, methods=['POST'])
    app.add_url_rule('/api/coverage', 'api_coverage', api_coverage)
    app.add_url_rule('/api/devices/search', 'api_device_search', api_device_search)
    app.add_url_rule('/api/memory', 'api_memory', api_memory)
