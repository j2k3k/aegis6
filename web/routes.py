"""
Aegis-6 Web API Routes
All DB reads use read_only connections. All writes go through state.write_queue.
"""
import os
import re
import csv
import time
import uuid
import logging
import threading
from datetime import datetime
from flask import jsonify, request, send_file

# ── Input validation helpers ──────────────────────────────────────
_MAC_RE = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
_IFACE_RE = re.compile(r'^[a-zA-Z0-9_-]{1,20}(mon)?$')
_BASELINE_NAME_RE = re.compile(r'^[a-zA-Z0-9_\-]{1,64}$')


def _valid_mac(mac: str) -> bool:
    return bool(mac and _MAC_RE.match(mac))


def _valid_iface(iface: str) -> bool:
    return bool(iface and _IFACE_RE.match(iface))


def _valid_baseline_name(name: str) -> bool:
    return bool(name and _BASELINE_NAME_RE.match(name))


def _clamp_int(val, lo, hi, default=0) -> int:
    try:
        return max(lo, min(hi, int(val)))
    except (TypeError, ValueError):
        return default
from config import CONFIG
from state import state
from database import db_read
from oui import get_vendor
from analysis import estimate_distance_ft, normalize_oui_prefix, serialize_device
from risk_scoring import score_all_devices, get_top_risks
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

logger = logging.getLogger("aegis6.routes")


def register_routes(app):
    """Register all API routes on the Flask app."""

    # ── Health Check ──────────────────────────────────────────────

    @app.route('/api/health')
    def api_health():
        """
        System health check endpoint.

        Returns:
            - status: "ok" or "degraded"
            - uptime: seconds since startup
            - threads: dict of expected thread statuses
            - db_ok: database connectivity check
            - devices_tracked: count of tracked WiFi devices
            - ble_devices_tracked: count of tracked BLE devices
            - alerts_queued: pending alerts in queue
            - write_queue_depth: pending database writes
            - gps_fix: GPS data available
            - memory: approximate sizes of tracked objects
        """
        now = time.time()
        uptime = int(now - state.start_time)
        status = "ok"

        # Check database connectivity
        db_ok = False
        try:
            db_read("SELECT 1")
            db_ok = True
        except Exception as e:
            logger.warning(f"Database health check failed: {e}")

        # Get write queue depth (degradation threshold: 1000)
        write_queue_depth = state.write_queue.qsize()
        if write_queue_depth > 1000:
            status = "degraded"

        # Check tracked threads from main.py registry
        running_threads = {}
        try:
            from main import _tracked_threads
            for name, t in _tracked_threads:
                running_threads[name] = t.is_alive()
                if not t.is_alive():
                    status = "degraded"
        except ImportError:
            # Fallback: scan threading.enumerate() for known names
            expected = {'rules', 'batch', 'scanner', 'ble', 'channel', 'pruner'}
            thread_names = {t.name for t in threading.enumerate()}
            for exp in expected:
                found = any(exp.lower() in n.lower() for n in thread_names)
                running_threads[exp] = found
                if not found:
                    status = "degraded"

        # Service status snapshot
        services = state.get_service_status_snapshot()

        # Snapshot state under a single lock acquisition
        with state.lock:
            gps_fix = state.gps_cache.get("mode", 0) >= 2
            device_count = len(state.device_history)
            ble_count = len(state.ble_devices)
            probe_count = len(state.probe_tracker)
            alert_cooldown_count = 0

        with state.alert_lock:
            alert_cooldown_count = len(state._alert_cooldowns)

        memory_info = {
            'device_history': device_count,
            'ble_devices': ble_count,
            'probe_tracker': probe_count,
            'alert_cooldowns': alert_cooldown_count,
            'write_queue': write_queue_depth,
        }

        health_data = {
            'status': status,
            'uptime': uptime,
            'timestamp': datetime.now().isoformat(),
            'db_ok': db_ok,
            'devices_tracked': device_count,
            'ble_devices_tracked': ble_count,
            'alerts_queued': state.alert_queue.qsize(),
            'write_queue_depth': write_queue_depth,
            'gps_fix': gps_fix,
            'memory': memory_info,
            'threads': running_threads,
            'services': services,
        }

        return jsonify(health_data)

    # ── Live device data (from memory) ────────────────────────────

    @app.route('/api/devices')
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

    @app.route('/api/signals')
    def api_signals():
        rows = db_read("""
            SELECT timestamp, bssid, ssid, vendor, signal_dbm, dist_ft,
                   jitter_ms, entropy, anomaly_type, lat, lon, channel,
                   frequency, frame_type, he_capable, security, device_type
            FROM signals ORDER BY timestamp DESC LIMIT 500
        """)
        return jsonify([{
            "timestamp": str(r[0]), "bssid": r[1], "ssid": r[2],
            "vendor": r[3], "signal_dbm": r[4], "dist_ft": r[5],
            "jitter_ms": r[6], "entropy": r[7], "anomaly_type": r[8],
            "lat": r[9], "lon": r[10], "channel": r[11],
            "frequency": r[12], "frame_type": r[13], "he_capable": r[14],
            "security": r[15], "device_type": r[16]
        } for r in rows])

    @app.route('/api/alerts')
    def api_alerts():
        from oui import get_vendor
        rows = db_read(
            "SELECT timestamp, bssid, anomaly_type, severity, details "
            "FROM alerts ORDER BY timestamp DESC LIMIT 100"
        )
        return jsonify([{
            "timestamp": str(r[0]), "bssid": r[1],
            "vendor": get_vendor(r[1]) if r[1] else "Unknown",
            "anomaly_type": r[2], "severity": r[3], "details": r[4]
        } for r in rows])

    @app.route('/api/probes')
    def api_probes():
        with state.lock:
            probes = [
                {"client": mac, "ssids": list(ssids)[:10]}
                for mac, ssids in list(state.probe_tracker.items())[:50]
            ]
        return jsonify(probes)

    @app.route('/api/ble_devices')
    def api_ble_devices():
        with state.lock:
            devs = []
            for d in state.ble_devices.values():
                # BLE path-loss estimate: d = 10^((TX_POWER - RSSI) / (10 * n))
                # Assume TX_POWER = -59 dBm (1m ref), n = 2.0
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

    @app.route('/api/gps_status')
    def api_gps_status():
        with state.lock:
            return jsonify(state.gps_cache.copy())

    @app.route('/api/gps_track')
    def api_gps_track():
        if state.gps_track:
            return jsonify([
                {
                    "lat": tp.lat, "lon": tp.lon, "alt": tp.alt,
                    "speed": tp.speed, "heading": tp.heading,
                    "timestamp": tp.timestamp,
                }
                for tp in list(state.gps_track)
            ])
        try:
            rows = db_read(
                "SELECT timestamp, lat, lon, alt, speed, heading "
                "FROM gps_track ORDER BY timestamp DESC LIMIT 500"
            )
            return jsonify([
                {
                    "lat": r[1], "lon": r[2], "alt": r[3],
                    "speed": r[4], "heading": r[5],
                    "timestamp": str(r[0]),
                }
                for r in reversed(rows)
            ])
        except Exception as e:
            logger.error(f"gps_track query failed: {e}")
            return jsonify([])

    @app.route('/api/p2p_sessions')
    def api_p2p_sessions():
        rows = db_read(
            "SELECT timestamp, device_a, device_b, action_type, duration_sec "
            "FROM p2p_sessions ORDER BY timestamp DESC LIMIT 50"
        )
        return jsonify([{
            "timestamp": str(r[0]), "device_a": r[1], "device_b": r[2],
            "action_type": r[3], "duration_sec": r[4]
        } for r in rows])

    # ── Scoring & Risk ────────────────────────────────────────────

    @app.route('/api/risk/scores')
    def api_risk_scores():
        return jsonify(score_all_devices())

    @app.route('/api/risk/top')
    def api_risk_top():
        n = request.args.get('n', 10, type=int)
        return jsonify(get_top_risks(n))

    # ── Rules Engine ──────────────────────────────────────────────

    @app.route('/api/rules')
    def api_rules():
        if not state.rules_engine:
            return jsonify([])
        return jsonify(state.rules_engine.get_rules_status())

    @app.route('/api/rules/<rule_id>/toggle', methods=['POST'])
    def api_toggle_rule(rule_id):
        if not state.rules_engine:
            return jsonify({"error": "Rules engine not initialized"}), 500
        result = state.rules_engine.toggle_rule(rule_id)
        return jsonify(result)

    @app.route('/api/rules/hits')
    def api_rule_hits():
        rows = db_read(
            "SELECT timestamp, rule_id, rule_name, bssid, severity, details "
            "FROM rule_hits ORDER BY timestamp DESC LIMIT 100"
        )
        return jsonify([{
            "timestamp": str(r[0]), "rule_id": r[1], "rule_name": r[2],
            "bssid": r[3], "severity": r[4], "details": r[5]
        } for r in rows])

    @app.route('/api/rules/reset_cooldowns', methods=['POST'])
    def api_reset_cooldowns():
        if not state.rules_engine:
            return jsonify({"error": "Rules engine not initialized"}), 500
        state.rules_engine.reset_cooldowns()
        return jsonify({"status": "cooldowns_reset"})

    # ── Chain Detection ───────────────────────────────────────────

    @app.route('/api/chains')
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
                        "type": "P2P_CHAIN",
                        "score": 0,
                        "devices": ", ".join(devices),
                        "count": 1,
                        "first": "",
                    })
        return jsonify(chains)

    # ── Mission Notes (CRUD) ──────────────────────────────────────

    @app.route('/api/notes', methods=['GET'])
    def api_notes_list():
        """List mission notes. ?all=true includes soft-deleted. ?tag=X filters by tag."""
        show_all = request.args.get('all', 'false').lower() == 'true'
        tag_filter = request.args.get('tag', '').strip()
        valid_tags = {'observation', 'threat', 'action', 'follow-up'}
        if tag_filter and tag_filter not in valid_tags:
            tag_filter = ''
        if show_all and not tag_filter:
            query = "SELECT id, timestamp, operator, note, deleted, mission, tag FROM mission_notes ORDER BY timestamp DESC"
        elif show_all and tag_filter:
            query = f"SELECT id, timestamp, operator, note, deleted, mission, tag FROM mission_notes WHERE tag = '{tag_filter}' ORDER BY timestamp DESC"
        elif not show_all and not tag_filter:
            query = "SELECT id, timestamp, operator, note, deleted, mission, tag FROM mission_notes WHERE deleted = false ORDER BY timestamp DESC"
        else:
            query = f"SELECT id, timestamp, operator, note, deleted, mission, tag FROM mission_notes WHERE deleted = false AND tag = '{tag_filter}' ORDER BY timestamp DESC"
        try:
            rows = db_read(query)
            return jsonify([{
                "id": r[0], "timestamp": str(r[1]), "operator": r[2],
                "note": r[3], "deleted": r[4], "mission": r[5],
                "tag": r[6] if len(r) > 6 else "",
            } for r in rows])
        except Exception as e:
            logger.error(f"Notes list error: {e}")
            return jsonify([])

    @app.route('/api/notes', methods=['POST'])
    def api_notes_create():
        """Create a new mission note."""
        data = request.get_json(silent=True) or {}
        note_text = data.get('note', '').strip()
        if not note_text:
            return jsonify({"error": "note required"}), 400
        if len(note_text) > 10000:
            return jsonify({"error": "note too long (max 10000 chars)"}), 400

        operator = data.get('operator', '') or getattr(state, 'operator_name', '')
        tag = data.get('tag', '').strip()
        note_tags = {'observation', 'threat', 'action', 'follow-up'}
        if tag and tag not in note_tags:
            tag = ''
        mission = ''
        if state.active_mission:
            mission = state.active_mission.name

        note_id = uuid.uuid4().hex[:8]
        state.write_queue.put(("note_create", {
            "id": note_id,
            "timestamp": datetime.now(),
            "operator": operator,
            "note": note_text,
            "mission": mission,
            "tag": tag,
        }))
        return jsonify({"status": "created", "id": note_id})

    @app.route('/api/notes/<note_id>', methods=['PUT'])
    def api_notes_update(note_id):
        """Edit an existing note's text."""
        data = request.get_json(silent=True) or {}
        note_text = data.get('note', '').strip()
        if not note_text:
            return jsonify({"error": "note required"}), 400
        if len(note_text) > 10000:
            return jsonify({"error": "note too long (max 10000 chars)"}), 400

        tag = data.get('tag')
        note_tags = {'observation', 'threat', 'action', 'follow-up', ''}
        if tag is not None and tag not in note_tags:
            tag = None  # ignore invalid tag
        payload = {"id": note_id, "note": note_text}
        if tag is not None:
            payload["tag"] = tag
        state.write_queue.put(("note_update", payload))
        return jsonify({"status": "updated", "id": note_id})

    @app.route('/api/notes/<note_id>', methods=['DELETE'])
    def api_notes_delete(note_id):
        """Soft-delete a note. ?purge=true for hard delete."""
        purge = request.args.get('purge', 'false').lower() == 'true'
        if purge:
            state.write_queue.put(("note_purge", {"id": note_id}))
        else:
            state.write_queue.put(("note_delete", {"id": note_id}))
        return jsonify({"status": "deleted", "id": note_id})

    @app.route('/api/notes/<note_id>/restore', methods=['POST'])
    def api_notes_restore(note_id):
        """Restore a soft-deleted note."""
        state.write_queue.put(("note_restore", {"id": note_id}))
        return jsonify({"status": "restored", "id": note_id})

    # ── Operator Identity ─────────────────────────────────────────

    @app.route('/api/auth/whoami')
    def api_whoami():
        """Return current operator name. Future: auth provider integration."""
        return jsonify({
            "operator": getattr(state, 'operator_name', ''),
            "auth_provider": CONFIG.get("auth_provider", ""),
        })

    @app.route('/api/auth/set_operator', methods=['POST'])
    def api_set_operator():
        """Set operator name (standalone mode, no auth provider)."""
        data = request.get_json(silent=True) or {}
        name = data.get('name', '').strip()
        state.operator_name = name
        return jsonify({"status": "ok", "operator": name})

    # ── AI Agent ──────────────────────────────────────────────────

    @app.route('/api/agent/status')
    def agent_status():
        agent = getattr(state, 'agent', None)
        if not agent:
            return jsonify({
                "enabled": False, "available": False,
                "reason": state.service_status.get("Agent", {}).get("reason", "Not configured"),
            })
        cfg = CONFIG.get("agent", {})
        return jsonify({
            "enabled": True,
            "available": agent.available,
            "provider": cfg.get("provider"),
            "model": cfg.get("model"),
            "auto_review": cfg.get("auto_review", False),
        })

    @app.route('/api/agent/chat', methods=['POST'])
    def agent_chat():
        agent = getattr(state, 'agent', None)
        if not agent or not agent.available:
            return jsonify({"error": "Agent not available"}), 503
        message = (request.json or {}).get('message', '').strip()
        if not message:
            return jsonify({"error": "message required"}), 400
        reply = agent.chat(message)
        return jsonify({"reply": reply, "timestamp": time.time()})

    @app.route('/api/agent/findings')
    def agent_findings():
        agent = getattr(state, 'agent', None)
        if not agent:
            return jsonify([])
        limit = request.args.get('limit', 20, type=int)
        return jsonify(agent.get_findings(limit))

    @app.route('/api/agent/history')
    def agent_history():
        agent = getattr(state, 'agent', None)
        if not agent:
            return jsonify([])
        return jsonify(agent.get_chat_history())

    @app.route('/api/agent/clear', methods=['POST'])
    def agent_clear():
        agent = getattr(state, 'agent', None)
        if agent:
            agent.clear_history()
        return jsonify({"status": "ok"})

    # ── OUI Download ──────────────────────────────────────────────

    @app.route('/api/system/oui/download', methods=['POST'])
    def api_oui_download():
        from system_control import download_oui_database
        ok, msg = download_oui_database()
        return jsonify({"status": "ok" if ok else "error", "message": msg})

    @app.route('/api/system/oui/status')
    def api_oui_status():
        path = CONFIG["oui_path"]
        if os.path.exists(path):
            stat = os.stat(path)
            return jsonify({
                "found": True,
                "path": path,
                "size_kb": round(stat.st_size / 1024, 1),
                "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
                "loaded": len(state.oui_db),
            })
        return jsonify({"found": False, "loaded": len(state.oui_db)})

    @app.route('/api/system/oui/reload', methods=['POST'])
    def api_oui_reload():
        from oui import load_oui_database
        try:
            load_oui_database()
            return jsonify({"status": "ok", "message": f"Loaded {len(state.oui_db)} vendors"})
        except Exception as e:
            return jsonify({"status": "error", "message": "Internal server error"}), 500

    # ── Report Generation ─────────────────────────────────────────

    @app.route('/api/reports/generate', methods=['POST'])
    def api_generate_report():
        from reports import generate_report
        try:
            data = request.get_json(silent=True) or {}
            path = generate_report(
                title=data.get("title"),
                notes=data.get("notes", ""),
            )
            return jsonify({"status": "ok", "path": path})
        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            return jsonify({"error": "Report generation failed"}), 500

    @app.route('/api/reports')
    def api_list_reports():
        from reports import list_reports
        return jsonify(list_reports())
    
    @app.route('/api/reports/latest')
    def api_latest_report():
        from reports import list_reports
        reports = list_reports()
        if not reports:
            return jsonify({"error": "No reports available"}), 404
        latest = reports[0]  # Already sorted newest-first
        reports_dir = os.path.abspath(CONFIG["reports_dir"])
        safe_name = os.path.basename(latest["filename"])
        filepath = os.path.join(reports_dir, safe_name)
        if not os.path.abspath(filepath).startswith(reports_dir):
            return jsonify({"error": "Invalid filename"}), 400
        if not os.path.isfile(filepath) or os.path.islink(filepath):
            return jsonify({"error": "File not found"}), 404
        return send_file(filepath, mimetype="text/html")

    # ── Actions (all writes via queue) ────────────────────────────

    @app.route('/api/authorize', methods=['POST'])
    def authorize_device():
        bssid = request.json.get('bssid') if request.json else None
        if not bssid:
            return jsonify({"error": "bssid required"}), 400
        if not _valid_mac(bssid):
            return jsonify({"error": "Invalid MAC address format"}), 400
        # Support explicit authorized=false to un-authorize
        authorized = request.json.get('authorized', True)
        if authorized:
            state.write_queue.put(("authorize", {
                "bssid": bssid,
                "vendor": get_vendor(bssid),
                "ssid": request.json.get('ssid', ''),
            }))
            state.authorized_devices.add(bssid)
        else:
            state.authorized_devices.discard(bssid)
            state.write_queue.put(("unauthorize", {"bssid": bssid}))
        return jsonify({"status": "ok", "bssid": bssid, "authorized": authorized})

    @app.route('/api/mission_log', methods=['POST'])
    def save_mission_log():
        """Legacy endpoint — redirects to new notes system."""
        note = request.json.get('note', '') if request.json else ''
        if not note:
            return jsonify({"error": "note required"}), 400
        # Write to both legacy and new system for backward compat
        state.write_queue.put(("mission", note))
        note_id = uuid.uuid4().hex[:8]
        operator = getattr(state, 'operator_name', '')
        mission = state.active_mission.name if state.active_mission else ''
        state.write_queue.put(("note_create", {
            "id": note_id,
            "timestamp": datetime.now(),
            "operator": operator,
            "note": note,
            "mission": mission,
        }))
        return jsonify({"status": "saved", "id": note_id})

    @app.route('/api/cleanup', methods=['POST'])
    def cleanup():
        state.write_queue.put(("cleanup", None))
        with state.lock:
            state.chain_candidates.clear()
            state.reported_chains.clear()
        return jsonify({"status": "cleanup queued"})

    @app.route('/api/countermeasures/toggle', methods=['POST'])
    def toggle_countermeasures():
        with state.lock:
            state.countermeasures_active = not state.countermeasures_active
            active = state.countermeasures_active
        logger.info(f"Countermeasures: {'ACTIVE' if active else 'INACTIVE'}")
        return jsonify({"active": active})

    # ── PCAP ──────────────────────────────────────────────────────

    @app.route('/api/pcap/start', methods=['POST'])
    def api_pcap_start():
        ok, result = start_pcap_capture()
        if not ok:
            return jsonify({"status": "error", "message": result}), 400
        return jsonify({"status": "recording", "file": result})

    @app.route('/api/pcap/stop', methods=['POST'])
    def api_pcap_stop():
        ok, result = stop_pcap_capture()
        if not ok:
            return jsonify({"status": "error", "message": result}), 400
        return jsonify({"status": "stopped", "file": result})

    # ── Export (reads only) ───────────────────────────────────────

    @app.route('/api/export/csv')
    def export_csv():
        try:
            cols = [
                "timestamp", "bssid", "ssid", "vendor", "signal_dbm", "dist_ft",
                "jitter_ms", "entropy", "anomaly_type", "lat", "lon", "channel",
                "frequency", "frame_type", "he_capable", "security", "device_type",
            ]
            rows = db_read("SELECT * FROM signals ORDER BY timestamp DESC LIMIT 100000")
            if not rows:
                return jsonify({"error": "No signal data yet"}), 404
        except Exception as e:
            return jsonify({"error": f"Database query failed: {e}"}), 500

        capture_dir = os.path.abspath(CONFIG["pcap_dir"])
        os.makedirs(capture_dir, exist_ok=True)
        filename = f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        filepath = os.path.join(capture_dir, filename)

        with open(filepath, 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(cols)
            w.writerows(rows)

        return send_file(filepath, as_attachment=True)

    @app.route('/api/export/pcap')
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
                return send_file(
                    pcap_path,
                    as_attachment=True
                )
        return jsonify({"error": "No captures available"}), 404

    # ── System Control ────────────────────────────────────────────

    @app.route('/api/system/status')
    def api_system_status():
        return jsonify(get_system_status())

    @app.route('/api/system/monitor/start', methods=['POST'])
    def api_monitor_start():
        iface = request.json.get('interface') if request.json else None
        if iface and not _valid_iface(iface):
            return jsonify({"error": "Invalid interface name"}), 400
        ok, msg = start_monitor_mode(iface)
        return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400

    @app.route('/api/system/monitor/stop', methods=['POST'])
    def api_monitor_stop():
        ok, msg = stop_monitor_mode()
        return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400

    @app.route('/api/system/ble/start', methods=['POST'])
    def api_ble_start():
        iface = request.json.get('interface') if request.json else None
        if iface and not _valid_iface(iface):
            return jsonify({"error": "Invalid interface name"}), 400
        ok, msg = start_ble(iface)
        return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400

    @app.route('/api/system/ble/stop', methods=['POST'])
    def api_ble_stop():
        ok, msg = stop_ble()
        return jsonify({"status": "ok" if ok else "error", "message": msg}), 200 if ok else 400

    @app.route('/api/auth_filter/toggle', methods=['POST'])
    def toggle_auth_filter():
        from wifi_handler import set_ignore_authorized, get_ignore_authorized
        current = get_ignore_authorized()
        set_ignore_authorized(not current)
        return jsonify({"ignore_authorized": not current})

    # ── OUI Search ────────────────────────────────────────────

    @app.route('/api/oui/search')
    def api_oui_search():
        """Search OUI database by MAC prefix or vendor name."""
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

    # ── Composite Device Detail ───────────────────────────────

    @app.route('/api/device/<bssid>/detail')
    def api_device_detail(bssid):
        """Composite detail for a single device — risk, alerts, probes, chains, airsnitch."""
        bssid_upper = bssid.upper()
        result = {"bssid": bssid_upper}

        # Risk score
        all_scores = score_all_devices()
        result["risk"] = next((s for s in all_scores if s["bssid"].upper() == bssid_upper), None)

        # Recent alerts for this device
        try:
            alerts = db_read(
                "SELECT timestamp, anomaly_type, severity, details "
                "FROM alerts WHERE bssid = ? ORDER BY timestamp DESC LIMIT 20",
                [bssid]
            )
            result["alerts"] = [{"timestamp": str(r[0]), "anomaly_type": r[1],
                                 "severity": r[2], "details": r[3]} for r in alerts]
        except Exception as e:
            logger.error(f"alerts query for {bssid} failed: {e}")
            result["alerts"] = []

        # Probes
        with state.lock:
            result["probes"] = list(state.probe_tracker.get(bssid, set()))[:20]

            # Chain membership
            result["chains"] = []
            for key in state.reported_chains:
                if bssid in key:
                    cand = state.chain_candidates.get(key)
                    if cand:
                        result["chains"].append({
                            "devices": list(cand.devices),
                            "score": round(cand.correlation_score, 2),
                        })

            # AirSnitch indicators
            tracker = state.mac_seq_tracker.get(bssid, {})
            result["airsnitch"] = {
                "sn_anomalies": tracker.get("anomalies", 0),
                "rssi_jumps": tracker.get("rssi_jumps", 0),
                "multi_bssid": list(state.mac_bssid_map.get(bssid, set())),
                "broadcast_rate_60s": sum(
                    1 for t in state.ap_broadcast_rate.get(bssid, [])
                    if time.time() - t < 60
                ),
            }

            # Baseline deviation
            baseline = state.active_baseline
            if baseline and bssid in getattr(baseline, 'device_profiles', {}):
                result["baseline_match"] = True
            elif baseline:
                result["baseline_match"] = False
            else:
                result["baseline_match"] = None

            # Signal history (last 50 readings)
            dev = state.device_history.get(bssid)
            if dev:
                result["signal_history"] = list(dev.signal_history)[-50:]
                result["channels_seen"] = list(dev.channels_seen)
                result["ssids_probed"] = list(dev.ssids_probed)[:20]

                # Beacon jitter data
                beacon_times = list(getattr(dev, 'beacon_timestamps', []))[-100:]
                if len(beacon_times) >= 3:
                    intervals = [beacon_times[i+1] - beacon_times[i]
                                 for i in range(len(beacon_times)-1)]
                    import statistics
                    mean_int = statistics.mean(intervals) * 1000  # ms
                    std_int = statistics.stdev(intervals) * 1000 if len(intervals) > 1 else 0
                    result["beacon_jitter"] = {
                        "mean_interval_ms": round(mean_int, 2),
                        "std_dev_ms": round(std_int, 2),
                        "sample_count": len(intervals),
                        "intervals_ms": [round(iv * 1000, 2) for iv in intervals[-30:]],
                        "is_software_ap": std_int > 2.0,
                    }
                else:
                    result["beacon_jitter"] = None

                # Bandit device detection
                result["bandit"] = None
                oui6 = bssid.upper().replace(':', '').replace('-', '')[:6]
                ssid_lower = (ssid or '').lower() if (ssid := getattr(dev, 'last_ssid', '')) else ''
                if oui6 in ('DEADBE', 'DAD00D') or 'pwn' in ssid_lower:
                    result["bandit"] = {"type": "pwnagotchi", "confidence": 0.9}
                elif oui6 in ('00C0CA', '1CBFCE'):
                    result["bandit"] = {"type": "wifi_pineapple", "confidence": 0.9}
                elif oui6 in ('ACDD6F', 'DC5475', '240AC4', '3CE90E', 'BCDDC2',
                               '7CDFA1', 'A4CF12', 'ECFABC', 'C8F09E', 'CC50E3'):
                    # Espressif OUIs — potential Flipper Zero ESP32
                    result["bandit"] = {"type": "flipper_zero", "confidence": 0.5}
            else:
                result["signal_history"] = []
                result["channels_seen"] = []
                result["ssids_probed"] = []
                result["beacon_jitter"] = None
                result["bandit"] = None

        # Deauth stats (outside lock)
        try:
            from analysis import get_deauth_statistics
            result["deauth_stats"] = get_deauth_statistics(bssid_upper)
        except Exception:
            result["deauth_stats"] = None

        # Cross-protocol links
        try:
            engine = getattr(state, 'cross_protocol_engine', None)
            if engine:
                cluster = engine.get_cluster(bssid_upper)
                result["cross_protocol"] = cluster if isinstance(cluster, dict) else None
            else:
                result["cross_protocol"] = None
        except Exception:
            result["cross_protocol"] = None

        return jsonify(result)

    # ── OUI Mute / Whitelist ────────────────────────────────

    @app.route('/api/oui/muted', methods=['GET'])
    def api_oui_muted():
        """Return list of muted OUI prefixes."""
        muted = getattr(state, 'muted_ouis', set())
        return jsonify(sorted(muted))

    @app.route('/api/oui/mute', methods=['POST'])
    def api_oui_mute():
        """Mute an OUI prefix (hide from device lists)."""
        data = request.get_json(silent=True) or {}
        prefix = normalize_oui_prefix(data.get('prefix', ''))
        if len(prefix) < 6:
            return jsonify({"error": "OUI prefix must be 6 hex chars (e.g. 'AABBCC')"}), 400
        if not hasattr(state, 'muted_ouis'):
            state.muted_ouis = set()
        state.muted_ouis.add(prefix)
        return jsonify({"status": "muted", "prefix": prefix, "count": len(state.muted_ouis)})

    @app.route('/api/oui/unmute', methods=['POST'])
    def api_oui_unmute():
        """Unmute an OUI prefix."""
        data = request.get_json(silent=True) or {}
        prefix = normalize_oui_prefix(data.get('prefix', ''))
        muted = getattr(state, 'muted_ouis', set())
        muted.discard(prefix)
        return jsonify({"status": "unmuted", "prefix": prefix})

    # ── SSID Muting ───────────────────────────────────────────

    @app.route('/api/ssid/muted', methods=['GET'])
    def api_ssid_muted():
        """Return list of muted SSIDs."""
        return jsonify(sorted(state.muted_ssids))

    @app.route('/api/ssid/mute', methods=['POST'])
    def api_ssid_mute():
        """Mute an SSID (hide all devices broadcasting it)."""
        data = request.get_json(silent=True) or {}
        ssid = data.get('ssid', '').strip()
        if not ssid:
            return jsonify({"error": "ssid required"}), 400
        state.muted_ssids.add(ssid)
        # Also authorize all BSSIDs currently broadcasting this SSID
        # so rules engine stops alerting on them
        authorized_count = 0
        with state.lock:
            bssid_set = state.ssid_bssid_map.get(ssid, set())
            for bssid, _sec in bssid_set:
                if bssid not in state.authorized_devices:
                    state.authorized_devices.add(bssid)
                    authorized_count += 1
        return jsonify({
            "status": "muted", "ssid": ssid,
            "muted_count": len(state.muted_ssids),
            "authorized_bssids": authorized_count,
        })

    @app.route('/api/ssid/unmute', methods=['POST'])
    def api_ssid_unmute():
        """Unmute an SSID."""
        data = request.get_json(silent=True) or {}
        ssid = data.get('ssid', '').strip()
        state.muted_ssids.discard(ssid)
        return jsonify({"status": "unmuted", "ssid": ssid})

    # ── Custom Device Names ──────────────────────────────────

    @app.route('/api/device_names', methods=['GET'])
    def api_device_names():
        """Return all custom device names."""
        names = getattr(state, 'custom_device_names', {})
        return jsonify(names)

    @app.route('/api/device_names', methods=['POST'])
    def api_set_device_name():
        """Set a custom name for a device."""
        data = request.get_json(silent=True) or {}
        mac = data.get('mac', '').upper()
        name = data.get('name', '').strip()
        if not mac:
            return jsonify({"error": "mac required"}), 400
        if not hasattr(state, 'custom_device_names'):
            state.custom_device_names = {}
        if name:
            state.custom_device_names[mac] = name
        else:
            state.custom_device_names.pop(mac, None)
        return jsonify({"status": "ok", "mac": mac, "name": name})

    # ── Hardware Detection ────────────────────────────────────────

    @app.route('/api/hardware/status')
    def api_hardware_status():
        return jsonify(get_hardware_status())

    @app.route('/api/hardware/wifi')
    def api_hardware_wifi():
        return jsonify(detect_wifi_adapters())

    @app.route('/api/hardware/ble')
    def api_hardware_ble():
        return jsonify(detect_ble_interfaces())

    @app.route('/api/hardware/gps')
    def api_hardware_gps():
        return jsonify(detect_gps_device())

    @app.route('/api/hardware/auto_setup', methods=['POST'])
    def api_auto_setup():
        return jsonify(run_auto_setup())

    @app.route('/api/setup/detect')
    def api_setup_detect():
        """Wizard hardware detection — returns wifi, ble, gps in one call."""
        result = {
            "wifi": detect_wifi_adapters(),
            "ble": detect_ble_interfaces(),
            "gps": detect_gps_device(),
        }
        return jsonify(result)

    @app.route('/api/setup/complete', methods=['POST'])
    def api_setup_complete():
        """Mark first-run setup as complete, persist config, and start deferred services."""
        from config import save_config
        CONFIG["setup_complete"] = True
        saved = save_config(CONFIG)

        # Start hardware services that were deferred during first-run
        svc_result = {}
        try:
            from main import start_deferred_services
            svc_result = start_deferred_services()
        except Exception as e:
            logger.error(f"Failed to start deferred services: {e}")
            svc_result = {"status": "error", "message": str(e)}

        return jsonify({
            "status": "ok" if saved else "warning",
            "message": "Setup complete — services starting"
                       + ("" if saved else " (config not persisted to disk)"),
            "services": svc_result,
        })

    # ── Antenna Profiles ──────────────────────────────────────────

    @app.route('/api/antenna/profiles')
    def api_antenna_profiles():
        return jsonify(get_antenna_profiles())

    @app.route('/api/antenna/active')
    def api_antenna_active():
        return jsonify(get_active_antenna())

    @app.route('/api/antenna/set', methods=['POST'])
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

    # ── BLE RPA / IRK Management ──────────────────────────────────

    @app.route('/api/irk', methods=['GET'])
    def api_irk_list():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"error": "btrpa-scan bridge not enabled"}), 400
        return jsonify(bridge.get_all())

    @app.route('/api/irk', methods=['POST'])
    def api_irk_add():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"error": "btrpa-scan bridge not enabled"}), 400
        data = request.get_json()
        if not data:
            return jsonify({"error": "JSON body required"}), 400
        irk_hex = data.get("irk", "")
        label = data.get("label", "")
        identity = data.get("identity_address", "")
        if bridge.add_irk(irk_hex, label, identity):
            return jsonify({"status": "ok", "count": len(bridge.irks)})
        return jsonify({"error": "Invalid IRK (need 32 hex chars)"}), 400

    @app.route('/api/irk', methods=['DELETE'])
    def api_irk_remove():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"error": "btrpa-scan bridge not enabled"}), 400
        data = request.get_json()
        if not data:
            return jsonify({"error": "JSON body required"}), 400
        irk_hex = data.get("irk", "")
        if bridge.remove_irk(irk_hex):
            return jsonify({"status": "removed"})
        return jsonify({"error": "IRK not found"}), 404

    @app.route('/api/irk/resolve_log')
    def api_irk_resolve_log():
        with state.lock:
            return jsonify(list(state.rpa_resolve_log))

    @app.route('/api/btrpa/status')
    def api_btrpa_status():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"available": False, "reason": "bridge not initialized"})
        return jsonify(bridge.get_status())

    @app.route('/api/btrpa/scan', methods=['POST'])
    def api_btrpa_scan():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"error": "btrpa-scan bridge not enabled"}), 400
        data = request.get_json() or {}
        timeout = min(data.get("timeout", 30), 120)
        irk = data.get("irk")
        result = bridge.run_scan(timeout=timeout, irk_hex=irk)
        if result is None:
            return jsonify({"error": "btrpa-scan not found or failed"}), 500
        return jsonify(result)

    @app.route('/api/system/services')
    def api_service_status():
        with state.lock:
            return jsonify(dict(state.service_status))

    # ── Diagnostics cache (avoid shelling out on every 5s poll) ──
    _diag_cache = {"data": None, "ts": 0}
    _DIAG_TTL = 5  # seconds

    @app.route('/api/system/diagnostics')
    def api_system_diagnostics():
        """Detailed sensor/subsystem diagnostics for debug panel."""
        import subprocess as _sp

        now = time.time()
        if _diag_cache["data"] and (now - _diag_cache["ts"]) < _DIAG_TTL:
            return jsonify(_diag_cache["data"])

        diag = {
            "sensors": {},
            "subsystems": {},
            "config": {},
        }

        # ── WiFi sensor diagnostics ──
        wifi_iface = CONFIG.get("wifi_interface", "")
        wifi_diag = {
            "interface": wifi_iface,
            "monitor_mode": getattr(state, "monitor_mode_active", False),
            "current_channel": getattr(state, "current_channel", 0),
            "status": "not_configured",
        }
        if wifi_iface and _valid_iface(wifi_iface):
            # Check if interface exists and get mode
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
                wifi_diag["error"] = str(e)[:200]

            # Check rfkill
            try:
                r = _sp.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=3)
                if "Soft blocked: yes" in r.stdout or "Hard blocked: yes" in r.stdout:
                    wifi_diag["rfkill_blocked"] = True
                    wifi_diag["status"] = "blocked"
            except Exception as e:
                logger.error(f"Failed to check rfkill status in diagnostics: {e}")
        elif wifi_iface:
            wifi_diag["status"] = "error"
            wifi_diag["error"] = f"Invalid interface name: {wifi_iface[:20]}"

        # Service status from state (read under lock for thread safety)
        with state.lock:
            svc = dict(state.service_status.get("WiFiSniffer", {}))
        wifi_diag["service_status"] = svc.get("status", "unknown")
        wifi_diag["service_detail"] = svc.get("detail", "")
        diag["sensors"]["wifi_2g5g"] = wifi_diag

        # ── WiFi 6GHz sensor ──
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

        # ── BLE sensor ──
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
                ble_diag["error"] = str(e)[:200]
        with state.lock:
            svc_ble = dict(state.service_status.get("BLEScanner", {}))
        ble_diag["service_status"] = svc_ble.get("status", "unknown")
        diag["sensors"]["ble"] = ble_diag

        # ── GPS sensor ──
        with state.lock:
            gps = state.gps_cache.copy()
            gps_track_len = len(state.gps_track)
        gps_diag = {
            "lat": gps.get("lat", 0),
            "lon": gps.get("lon", 0),
            "mode": gps.get("mode", 0),
            "mode_label": {0: "No Fix", 1: "No Fix", 2: "2D Fix", 3: "3D Fix"}.get(gps.get("mode", 0), "Unknown"),
            "last_update_ago": round(now - gps.get("timestamp", 0), 1) if gps.get("timestamp") else None,
            "track_points": gps_track_len,
            "speed": gps.get("speed", 0),
            "altitude": gps.get("alt", 0),
            "satellites_seen": gps.get("satellites_seen", 0),
            "satellites_used": gps.get("satellites_used", 0),
        }
        with state.lock:
            svc_gps = dict(state.service_status.get("GPS", {}))
        gps_diag["service_status"] = svc_gps.get("status", "unknown")
        gps_diag["service_detail"] = svc_gps.get("detail", "")
        # Check if gpsd is running
        try:
            r = _sp.run(["pgrep", "-x", "gpsd"], capture_output=True, timeout=2)
            gps_diag["gpsd_running"] = r.returncode == 0
        except Exception as e:
            logger.error(f"gpsd check failed: {e}")
            gps_diag["gpsd_running"] = None
        diag["sensors"]["gps"] = gps_diag

        # ── Subsystem status (read under lock for thread safety) ──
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
        diag["subsystems"]["rules_engine"] = {
            "active": state.rules_engine is not None,
        }
        if state.rules_engine:
            try:
                rs = state.rules_engine.get_rules_status()
                diag["subsystems"]["rules_engine"]["rules_loaded"] = rs.get("total_rules", 0)
                diag["subsystems"]["rules_engine"]["trigger_counts"] = rs.get("trigger_counts", {})
            except Exception as e:
                logger.error(f"Failed to get rules engine status in diagnostics: {e}")
        diag["subsystems"]["agent"] = {
            "active": state.agent is not None,
        }
        diag["subsystems"]["identity_engine"] = {
            "active": state.identity_engine is not None,
            "identities": identity_count,
        }
        diag["subsystems"]["pcap"] = {
            "active": getattr(state, "pcap_active", False),
            "file": getattr(state, "pcap_file", None),
        }

        # ── Config summary ──
        diag["config"] = {
            "setup_complete": CONFIG.get("setup_complete", False),
            "wifi_interface": wifi_iface,
            "wifi_interface_6g": wifi6g_iface,
            "ble_interface": ble_iface,
        }

        _diag_cache["data"] = diag
        _diag_cache["ts"] = now
        return jsonify(diag)

    @app.route("/api/scan/discovery", methods=["POST"])
    def trigger_discovery_scan():
        band = request.json.get("band", "all") if request.is_json else "all"
        if band not in ("all", "2ghz", "5ghz", "6ghz"):
            return jsonify({"error": "Invalid band. Use: all, 2ghz, 5ghz, 6ghz"}), 400
        state.discovery_scan_requested = True
        return jsonify({
            "status": "queued", "band": band,
            "last_scan": state.last_discovery_scan,
        })

    @app.route("/api/scan/discovery/status", methods=["GET"])
    def discovery_scan_status():
        return jsonify({
            "last_scan": state.last_discovery_scan,
            "seconds_ago": time.time() - state.last_discovery_scan if state.last_discovery_scan else None,
            "interval": getattr(state, 'discovery_scan_interval', 300),
            "pending": state.discovery_scan_requested,
        })

    @app.route("/api/mesh/status", methods=["GET"])
    def mesh_detection_status():
        with state.lock:
            hidden_he_count = sum(
                1 for b in state.hidden_ssid_map
                if state.device_history.get(b) and
                getattr(state.device_history.get(b), 'he_capable', False)
            )
            clusters = {k: list(v) for k, v in state.mac_clusters.items() if len(v) >= 2}
            shared = {
                ssid: list(macs)
                for ssid, macs in state.shared_probe_ssids.items()
                if len(macs) >= 3 and ssid not in state.ssid_bssid_map
            }
            unassoc = list(state.unassociated_data_devices)
        return jsonify({
            "hidden_wifi6_aps": hidden_he_count,
            "fingerprint_clusters": clusters,
            "shared_probe_ssids": shared,
            "unassociated_data_devices": unassoc,
            "detected_chains": list(state.detected_chains),
        })

    # ── AirSnitch Attack State ───────────────────────────────────

    @app.route('/api/airsnitch/gateways')
    def api_airsnitch_gateways():
        """Auto-detected and configured gateway MACs."""
        with state.lock:
            return jsonify({
                "auto_detected": list(state.known_gateways),
                "configured": CONFIG.get("known_gateway_macs", []),
            })

    @app.route('/api/airsnitch/mac_bssid_map')
    def api_airsnitch_mac_bssid():
        """MACs seen on multiple BSSIDs (port stealing indicator)."""
        with state.lock:
            multi = {
                mac: list(bssids)
                for mac, bssids in state.mac_bssid_map.items()
                if len(bssids) > 1
            }
        return jsonify(multi)

    @app.route('/api/airsnitch/seq_tracker')
    def api_airsnitch_seq_tracker():
        """SN/RSSI anomaly stats for tracked MACs."""
        with state.lock:
            result = []
            for mac, tracker in state.mac_seq_tracker.items():
                if tracker.get("anomalies", 0) > 0 or tracker.get("rssi_jumps", 0) > 0:
                    result.append({
                        "mac": mac,
                        "sn_anomalies": tracker.get("anomalies", 0),
                        "rssi_jumps": tracker.get("rssi_jumps", 0),
                        "last_seq": tracker.get("last_seq", -1),
                        "last_rssi": tracker.get("last_rssi", -100),
                    })
            result.sort(key=lambda r: r["sn_anomalies"] + r["rssi_jumps"], reverse=True)
        return jsonify(result[:50])

    @app.route('/api/airsnitch/mesh')
    def api_airsnitch_mesh():
        """Detected mesh beacons and action frame sources."""
        with state.lock:
            beacons = [
                {"bssid": b, **info}
                for b, info in state.mesh_beacons.items()
            ]
            actions = {
                mac: list(cats)
                for mac, cats in state.mesh_action_sources.items()
            }
        return jsonify({"mesh_beacons": beacons, "mesh_action_sources": actions})

    @app.route('/api/airsnitch/broadcast_rates')
    def api_airsnitch_broadcast():
        """Current broadcast rates per AP (GTK abuse indicator)."""
        now = time.time()
        with state.lock:
            rates = {}
            for bssid, history in state.ap_broadcast_rate.items():
                recent_10s = sum(1 for t in history if now - t < 10)
                recent_60s = sum(1 for t in history if now - t < 60)
                if recent_60s > 0:
                    rates[bssid] = {
                        "frames_10s": recent_10s,
                        "frames_60s": recent_60s,
                    }
        return jsonify(rates)

    # ── btrpa-scan Live Scanner + GUI ─────────────────────────────

    @app.route('/api/btrpa/live/start', methods=['POST'])
    def api_btrpa_live_start():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"error": "btrpa-scan bridge not enabled"}), 400
        if bridge.live_scanner.running:
            return jsonify({
                "status": "already_running",
                "gui_url": bridge.live_scanner.gui_url,
            })
        data = request.get_json() or {}
        if bridge.live_scanner.start(irk_hex=data.get("irk"), target_mac=data.get("target_mac")):
            return jsonify({"status": "started", "gui_url": bridge.live_scanner.gui_url})
        return jsonify({"error": "Failed to start btrpa live scanner"}), 500

    @app.route('/api/btrpa/live/stop', methods=['POST'])
    def api_btrpa_live_stop():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"error": "btrpa-scan bridge not enabled"}), 400
        bridge.live_scanner.stop()
        return jsonify({"status": "stopped"})

    @app.route('/api/btrpa/live/status')
    def api_btrpa_live_status():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"available": False, "reason": "bridge not initialized"})
        return jsonify(bridge.live_scanner.get_status())

    @app.route('/api/btrpa/live/devices')
    def api_btrpa_live_devices():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify([])
        return jsonify(bridge.live_scanner.get_devices())

    @app.route('/api/btrpa/gui_url')
    def api_btrpa_gui_url():
        bridge = getattr(state, 'btrpa_bridge', None)
        if not bridge:
            return jsonify({"available": False})
        running = bridge.live_scanner.running
        return jsonify({
            "available": running,
            "url": bridge.live_scanner.gui_url if running else None,
            "is_primary": bridge.is_primary,
            "port": CONFIG.get("btrpa_gui_port", 8089),
        })

    # ── Device Identity Engine ────────────────────────────────────

    @app.route('/api/identities')
    def api_identities():
        """List all device identities with pagination."""
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return jsonify({"error": "Identity engine not available"}), 503
        limit = min(int(request.args.get('limit', 50)), 200)
        offset = int(request.args.get('offset', 0))
        identities = engine.get_all_identities()
        identities.sort(key=lambda i: i.last_seen, reverse=True)
        page = identities[offset:offset + limit]
        return jsonify({
            "total": len(identities),
            "offset": offset,
            "limit": limit,
            "identities": [engine.to_dict(i) for i in page],
        })

    @app.route('/api/identities/<identity_id>')
    def api_identity_detail(identity_id):
        """Single identity detail."""
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return jsonify({"error": "Identity engine not available"}), 503
        ident = engine.get_identity_by_id(identity_id)
        if not ident:
            return jsonify({"error": "Identity not found"}), 404
        return jsonify(engine.to_dict(ident))

    @app.route('/api/identities/<identity_id>/authorize', methods=['PUT'])
    def api_identity_authorize(identity_id):
        """Set authorization status for an identity."""
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return jsonify({"error": "Identity engine not available"}), 503
        data = request.get_json()
        if not data or 'status' not in data:
            return jsonify({"error": "JSON body with 'status' required"}), 400
        try:
            engine.set_authorization(identity_id, data['status'])
            return jsonify({"status": "ok"})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    @app.route('/api/identities/<identity_id>/tag', methods=['PUT'])
    def api_identity_tag(identity_id):
        """Add or remove tags on an identity."""
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return jsonify({"error": "Identity engine not available"}), 503
        data = request.get_json()
        if not data:
            return jsonify({"error": "JSON body required"}), 400
        if 'add' in data:
            engine.add_tag(identity_id, data['add'])
        if 'remove' in data:
            engine.remove_tag(identity_id, data['remove'])
        return jsonify({"status": "ok"})

    @app.route('/api/identities/<identity_id>/merge', methods=['POST'])
    def api_identity_merge(identity_id):
        """Merge another identity into this one."""
        engine = getattr(state, 'identity_engine', None)
        if not engine:
            return jsonify({"error": "Identity engine not available"}), 503
        data = request.get_json()
        if not data or 'target_id' not in data:
            return jsonify({"error": "JSON body with 'target_id' required"}), 400
        result = engine.merge_identities(identity_id, data['target_id'])
        if result:
            return jsonify(engine.to_dict(result))
        return jsonify({"error": "One or both identities not found"}), 404

    # ── Alert Lifecycle ───────────────────────────────────────────

    @app.route('/api/alerts/live')
    def api_live_alerts():
        """Active (non-resolved) alerts with lifecycle state."""
        lm = getattr(state, 'alert_lifecycle', None)
        if not lm:
            return jsonify({"error": "Alert lifecycle not available"}), 503
        return jsonify(lm.get_active_alerts())

    @app.route('/api/alerts/live/<alert_id>')
    def api_live_alert_detail(alert_id):
        """Single alert with full evidence chain."""
        lm = getattr(state, 'alert_lifecycle', None)
        if not lm:
            return jsonify({"error": "Alert lifecycle not available"}), 503
        alert = lm.get_alert(alert_id)
        if not alert:
            return jsonify({"error": "Alert not found"}), 404
        return jsonify(alert)

    @app.route('/api/alerts/live/<alert_id>/resolve', methods=['POST'])
    def api_resolve_alert(alert_id):
        """Operator resolves an alert."""
        lm = getattr(state, 'alert_lifecycle', None)
        if not lm:
            return jsonify({"error": "Alert lifecycle not available"}), 503
        data = request.get_json() or {}
        resolution = data.get("resolution", "operator_resolved")
        lm.resolve(alert_id, resolution)
        return jsonify({"status": "resolved"})

    @app.route('/api/alerts/identity/<identity_id>')
    def api_alerts_for_identity(identity_id):
        """All alerts for a specific device identity."""
        lm = getattr(state, 'alert_lifecycle', None)
        if not lm:
            return jsonify({"error": "Alert lifecycle not available"}), 503
        return jsonify(lm.get_alerts_for_identity(identity_id))

    @app.route('/api/alerts/lifecycle/stats')
    def api_lifecycle_stats():
        """Alert lifecycle statistics."""
        lm = getattr(state, 'alert_lifecycle', None)
        if not lm:
            return jsonify({"error": "Alert lifecycle not available"}), 503
        return jsonify(lm.get_stats())

    # ── Channel Scheduler (MAB) ───────────────────────────────────

    @app.route('/api/channels/stats')
    def api_channel_stats():
        """Per-channel MAB statistics."""
        sched = getattr(state, 'channel_scheduler', None)
        if not sched:
            return jsonify({"error": "Channel scheduler not available"}), 503
        return jsonify(sched.get_stats())

    @app.route('/api/channels/reset', methods=['POST'])
    def api_channel_reset():
        """Reset MAB channel statistics."""
        sched = getattr(state, 'channel_scheduler', None)
        if not sched:
            return jsonify({"error": "Channel scheduler not available"}), 503
        sched.reset()
        return jsonify({"status": "reset"})

    @app.route('/api/channels/priority')
    def api_channel_priority():
        """Top channels by reward rate."""
        sched = getattr(state, 'channel_scheduler', None)
        if not sched:
            return jsonify({"error": "Channel scheduler not available"}), 503
        n = _clamp_int(request.args.get('n', 10), 1, 100, 10)
        return jsonify(sched.get_priority_channels(n))

    # ── Zone Estimation + Geofencing ──────────────────────────────

    @app.route('/api/zones/summary')
    def api_zone_summary():
        """Device count per proximity zone."""
        ze = getattr(state, 'zone_engine', None)
        if not ze:
            return jsonify({"error": "Zone engine not available"}), 503
        return jsonify(ze.get_zone_summary())

    @app.route('/api/zones/geofences', methods=['GET'])
    def api_geofences_list():
        """List all geofences."""
        ze = getattr(state, 'zone_engine', None)
        if not ze:
            return jsonify({"error": "Zone engine not available"}), 503
        return jsonify(ze.get_geofences())

    @app.route('/api/zones/geofences', methods=['POST'])
    def api_geofences_add():
        """Add a geofence."""
        ze = getattr(state, 'zone_engine', None)
        if not ze:
            return jsonify({"error": "Zone engine not available"}), 503
        data = request.get_json()
        if not data or 'name' not in data or 'zone' not in data or 'policy' not in data:
            return jsonify({"error": "JSON body with name, zone, policy required"}), 400
        try:
            from zone_engine import Geofence, Zone
            zone = Zone(data['zone'])
            fence = Geofence(
                fence_id=data.get('fence_id', f"fence-{int(time.time())}"),
                name=data['name'],
                zone=zone,
                policy=data['policy'],
                authorized_identities=set(data.get('authorized_identities', [])),
            )
            ze.add_geofence(fence)
            return jsonify(fence.to_dict())
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    @app.route('/api/zones/geofences/<fence_id>', methods=['DELETE'])
    def api_geofences_remove(fence_id):
        """Remove a geofence."""
        ze = getattr(state, 'zone_engine', None)
        if not ze:
            return jsonify({"error": "Zone engine not available"}), 503
        if ze.remove_geofence(fence_id):
            return jsonify({"status": "removed"})
        return jsonify({"error": "Geofence not found"}), 404

    # ── Hunt Mode ─────────────────────────────────────────────────

    @app.route('/api/hunt/start', methods=['POST'])
    def api_hunt_start():
        """Start hunting a target device."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm:
            return jsonify({"error": "Hunt mode not available"}), 503
        data = request.get_json()
        if not data or 'mac' not in data:
            return jsonify({"error": "JSON body with 'mac' required"}), 400
        mac = data['mac'].strip().lower()
        if not _valid_mac(mac):
            return jsonify({"error": "Invalid MAC address format"}), 400
        channel = _clamp_int(data.get('channel', 0), 0, 233, 0)
        device_type = data.get('device_type', 'WIFI')
        if device_type not in ('WIFI', 'BLE'):
            device_type = 'WIFI'
        from hunt_mode import HuntTarget, lock_channel
        target = HuntTarget(
            mac=mac,
            channel=channel,
            device_type=device_type,
            ssid=str(data.get('ssid', ''))[:64],
            vendor=str(data.get('vendor', ''))[:64],
            identity_id=data.get('identity_id'),
            reason=str(data.get('reason', ''))[:128],
        )
        if target.channel and target.device_type == 'WIFI':
            iface = CONFIG.get("wifi_interface", "wlan1mon")
            if _valid_iface(iface):
                lock_channel(iface, target.channel)
        result = hm.start_hunt(target, enable_audio=bool(data.get('audio', True)))
        return jsonify(result)

    @app.route('/api/hunt/stop', methods=['POST'])
    def api_hunt_stop():
        """Stop the active hunt."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm:
            return jsonify({"error": "Hunt mode not available"}), 503
        return jsonify(hm.stop_hunt())

    @app.route('/api/hunt/status')
    def api_hunt_status():
        """Get current hunt telemetry."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm:
            return jsonify({"error": "Hunt mode not available"}), 503
        return jsonify(hm.get_telemetry_dict())

    @app.route('/api/hunt/bearing/start', methods=['POST'])
    def api_hunt_bearing_start():
        """Start a 360 degree bearing scan."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm or not hm.active:
            return jsonify({"error": "No active hunt"}), 400
        data = request.get_json() or {}
        return jsonify(hm.start_bearing_scan(data.get('antenna_mode', 'omni')))

    @app.route('/api/hunt/bearing/sample', methods=['POST'])
    def api_hunt_bearing_sample():
        """Feed a rotation angle during bearing scan."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm or not hm.active:
            return jsonify({"error": "No active hunt"}), 400
        data = request.get_json()
        if not data or 'angle' not in data:
            return jsonify({"error": "JSON body with 'angle' required"}), 400
        try:
            angle = float(data['angle']) % 360
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid angle"}), 400
        hm.feed_bearing_sample(angle)
        return jsonify({"status": "ok"})

    @app.route('/api/hunt/bearing/stop', methods=['POST'])
    def api_hunt_bearing_stop():
        """Stop bearing scan and get results."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm:
            return jsonify({"error": "No active hunt"}), 400
        return jsonify(hm.stop_bearing_scan())

    @app.route('/api/hunt/heatmap')
    def api_hunt_heatmap():
        """Get GPS heatmap trail for current hunt."""
        hm = getattr(state, 'hunt_mode', None)
        if not hm:
            return jsonify([])
        return jsonify(hm._heatmap.get_trail())

    # ── Baseline Management ────────────────────────────────────

    @app.route('/api/baselines')
    def api_baselines_list():
        """List all saved baselines."""
        from baseline import list_baselines
        return jsonify(list_baselines())

    @app.route('/api/baselines/capture', methods=['POST'])
    def api_baselines_capture():
        """Capture current environment as a new baseline."""
        from baseline import capture_baseline
        data = request.get_json(silent=True) or {}
        name = data.get('name', f'baseline-{int(time.time())}')
        if not _valid_baseline_name(name):
            return jsonify({"error": "Invalid baseline name (alphanumeric, hyphens, underscores only, max 64 chars)"}), 400
        ok = capture_baseline(name)
        if ok:
            return jsonify({"status": "captured", "name": name})
        return jsonify({"error": "Capture failed"}), 500

    @app.route('/api/baselines/<name>/activate', methods=['POST'])
    def api_baselines_activate(name):
        """Activate a baseline for comparison."""
        if not _valid_baseline_name(name):
            return jsonify({"error": "Invalid baseline name"}), 400
        from baseline import activate_baseline
        ok = activate_baseline(name)
        if ok:
            return jsonify({"status": "activated", "name": name})
        return jsonify({"error": "Baseline not found"}), 404

    @app.route('/api/baselines/deactivate', methods=['POST'])
    def api_baselines_deactivate():
        """Deactivate baseline comparison."""
        from baseline import deactivate_baseline
        deactivate_baseline()
        return jsonify({"status": "deactivated"})

    @app.route('/api/baselines/compare')
    def api_baselines_compare():
        """Compare current environment to active baseline."""
        from baseline import compare_to_baseline
        result = compare_to_baseline()
        if result is None:
            return jsonify({"error": "No active baseline"}), 400
        return jsonify(result)

    @app.route('/api/baselines/<name>', methods=['DELETE'])
    def api_baselines_delete(name):
        """Delete a saved baseline."""
        if not _valid_baseline_name(name):
            return jsonify({"error": "Invalid baseline name"}), 400
        from baseline import delete_baseline
        ok = delete_baseline(name)
        if ok:
            return jsonify({"status": "deleted"})
        return jsonify({"error": "Baseline not found"}), 404

    # ══════════════════════════════════════════════════════════════
    #  Cross-Protocol Correlation API
    # ══════════════════════════════════════════════════════════════

    @app.route('/api/cross_protocol/links')
    def api_cross_protocol_links():
        """Get cross-protocol WiFi×BLE correlation links."""
        if not state.cross_protocol_engine:
            return jsonify([])
        min_conf = request.args.get('min_confidence', 0.0, type=float)
        return jsonify(state.cross_protocol_engine.get_links(min_conf))

    @app.route('/api/cross_protocol/cluster/<mac>')
    def api_cross_protocol_cluster(mac):
        """Get cross-protocol device cluster for a MAC."""
        if not state.cross_protocol_engine:
            return jsonify({"error": "Engine not available"}), 503
        result = state.cross_protocol_engine.get_device_cluster(mac)
        if not result:
            return jsonify({"error": "No cluster found"}), 404
        return jsonify(result)

    # ══════════════════════════════════════════════════════════════
    #  Attack Chain API
    # ══════════════════════════════════════════════════════════════

    @app.route('/api/attack_chains')
    def api_attack_chains():
        """Get recent completed attack chains."""
        if not state.attack_chain_engine:
            return jsonify([])
        n = request.args.get('n', 20, type=int)
        return jsonify(state.attack_chain_engine.get_recent_chains(n))

    @app.route('/api/attack_chains/stats')
    def api_attack_chains_stats():
        """Get attack chain engine statistics."""
        if not state.attack_chain_engine:
            return jsonify({"templates": 0, "active_chains": 0, "completed_total": 0})
        return jsonify(state.attack_chain_engine.get_statistics())

    # ══════════════════════════════════════════════════════════════
    #  Probe Intelligence API
    # ══════════════════════════════════════════════════════════════

    @app.route('/api/probe_intel/profile/<mac>')
    def api_probe_intel_profile(mac):
        """Get probe profile for a device."""
        if not state.probe_intel_engine:
            return jsonify({"error": "Engine not available"}), 503
        profile = state.probe_intel_engine.get_profile(mac)
        if not profile:
            return jsonify({"error": "No profile found"}), 404
        return jsonify(profile)

    @app.route('/api/probe_intel/clusters')
    def api_probe_intel_clusters():
        """Get device clusters based on probe similarity."""
        if not state.probe_intel_engine:
            return jsonify([])
        return jsonify(state.probe_intel_engine.get_clusters())

    @app.route('/api/probe_intel/rotations')
    def api_probe_intel_rotations():
        """Get detected MAC rotation links."""
        if not state.probe_intel_engine:
            return jsonify([])
        return jsonify(state.probe_intel_engine.get_rotation_links())

    @app.route('/api/probe_intel/network/<ssid>')
    def api_probe_intel_network(ssid):
        """Get intelligence about a specific network SSID."""
        if not state.probe_intel_engine:
            return jsonify({"error": "Engine not available"}), 503
        return jsonify(state.probe_intel_engine.get_network_intel(ssid))

    # ══════════════════════════════════════════════════════════════
    #  Enhanced Deauth Statistics API
    # ══════════════════════════════════════════════════════════════

    @app.route('/api/deauth/stats/<mac>')
    def api_deauth_stats(mac):
        """Get enhanced deauth statistics for a source MAC."""
        from analysis import get_deauth_statistics
        return jsonify(get_deauth_statistics(mac))

    @app.route('/api/deauth/top_sources')
    def api_deauth_top_sources():
        """Get top deauth sources ranked by volume."""
        n = request.args.get('n', 10, type=int)
        from analysis import get_deauth_statistics
        sources = []
        with state.lock:
            all_srcs = list(state.deauth_source_tracker.keys())
        for src in all_srcs:
            stats = get_deauth_statistics(src)
            if stats["total"] > 0:
                stats["mac"] = src
                sources.append(stats)
        sources.sort(key=lambda x: x["total"], reverse=True)
        return jsonify(sources[:n])

    # ══════════════════════════════════════════════════════════════
    #  BLE Identity Clustering API
    # ══════════════════════════════════════════════════════════════

    @app.route('/api/ble_clusters')
    def api_ble_clusters():
        """Get all BLE identity clusters."""
        if not state.ble_cluster_engine:
            return jsonify([])
        return jsonify(state.ble_cluster_engine.get_clusters())

    @app.route('/api/ble_clusters/mac/<mac>')
    def api_ble_cluster_for_mac(mac):
        """Get BLE cluster for a specific MAC."""
        if not state.ble_cluster_engine:
            return jsonify({"error": "Engine not available"}), 503
        result = state.ble_cluster_engine.get_cluster_for_mac(mac)
        if not result:
            return jsonify({"error": "No cluster found"}), 404
        return jsonify(result)

    @app.route('/api/ble_clusters/stats')
    def api_ble_cluster_stats():
        """Get BLE clustering engine statistics."""
        if not state.ble_cluster_engine:
            return jsonify({"active_fingerprints": 0, "clusters": 0})
        return jsonify(state.ble_cluster_engine.get_statistics())