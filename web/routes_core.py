"""
Aegis-6 Core Routes — health, devices, signals, alerts, GPS, probes, risk, rules, chains.
"""
import time
import threading
import logging
from datetime import datetime
from flask import jsonify, request

from state import state
from database import db_read
from oui import get_vendor
from analysis import serialize_device, normalize_oui_prefix
from risk_scoring import score_all_devices, get_top_risks

logger = logging.getLogger("aegis6.routes.core")


# ── Health Check ──────────────────────────────────────────────

def api_health():
    now = time.time()
    uptime = int(now - state.start_time)
    status = "ok"

    db_ok = False
    try:
        db_read("SELECT 1")
        db_ok = True
    except Exception as e:
        logger.warning(f"Database health check failed: {e}")

    write_queue_depth = state.write_queue.qsize()
    if write_queue_depth > 1000:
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
        gps_fix = state.gps_cache.get("mode", 0) >= 1  # 1=WiFi, 2=2D, 3=3D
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
            d["vendor"] = d["vendor"] or get_vendor(bssid)
            devices.append(d)
    return jsonify(devices)


def api_signals():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    # Get total count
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

    return jsonify({
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


def api_alerts():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    # Get total count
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

    return jsonify({
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


def api_probes():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 50, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    with state.lock:
        all_probes = list(state.probe_tracker.items())
        total = len(all_probes)
        probes_slice = all_probes[offset:offset + limit]
        probes = [
            {"client": mac, "ssids": list(ssids)[:10]}
            for mac, ssids in probes_slice
        ]

    return jsonify({
        "data": probes,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


def api_ble_devices():
    with state.lock:
        devs = []
        for d in state.ble_devices.values():
            try:
                distance_m = round(10 ** ((-59 - d.rssi) / 20.0), 1)
            except (ValueError, ZeroDivisionError):
                distance_m = None
            devs.append({
                "mac": d.mac, "name": d.name, "vendor": d.vendor,
                "rssi": d.rssi, "distance_m": distance_m,
                "first_seen": d.first_seen,
                "last_seen": d.last_seen, "services": d.services[:5],
                "is_rpa": d.is_rpa,
                "resolved_identity": d.resolved_identity,
                "identity_address": d.identity_address,
            })
    return jsonify(devs)


def api_gps_status():
    with state.lock:
        return jsonify(state.gps_cache.copy())


def api_gps_track():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    if state.gps_track:
        all_tracks = list(state.gps_track)
        total = len(all_tracks)
        tracks_slice = all_tracks[offset:offset + limit]
        data = [
            {"lat": tp.lat, "lon": tp.lon, "alt": tp.alt,
             "speed": tp.speed, "heading": tp.heading, "timestamp": tp.timestamp}
            for tp in tracks_slice
        ]
        return jsonify({
            "data": data,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "total": total
            }
        })

    try:
        # Get total count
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
        return jsonify({
            "data": data,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "total": total
            }
        })
    except Exception as e:
        logger.error(f"gps_track query failed: {e}")
        return jsonify({
            "data": [],
            "pagination": {
                "limit": limit,
                "offset": offset,
                "total": 0
            }
        })


def api_p2p_sessions():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 50, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    # Get total count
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

    return jsonify({
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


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


def api_toggle_rule(rule_id):
    if not state.rules_engine:
        return jsonify({"error": "Rules engine not initialized"}), 500
    return jsonify(state.rules_engine.toggle_rule(rule_id))


def api_rule_hits():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    # Get total count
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

    return jsonify({
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


def api_reset_cooldowns():
    if not state.rules_engine:
        return jsonify({"error": "Rules engine not initialized"}), 500
    state.rules_engine.reset_cooldowns()
    return jsonify({"status": "cooldowns_reset"})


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


def register_core_routes(app):
    """Register core routes using app.add_url_rule()."""
    # Health Check
    app.add_url_rule('/api/health', 'api_health', api_health)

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

    # Chain Detection
    app.add_url_rule('/api/chains', 'api_chains', api_chains)
