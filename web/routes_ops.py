"""
Aegis-6 Operations Routes — notes, auth, agent, reports, actions, baselines,
missions, btrpa, IRK, airsnitch, device detail, discovery, mesh, device names.
"""
import os
import time
import uuid
import logging
import statistics
from datetime import datetime
from flask import jsonify, request, send_file

from config import CONFIG
from state import state
from database import db_read
from oui import get_vendor
from risk_scoring import score_all_devices
from web.validators import _valid_mac, _valid_baseline_name, _clamp_int, _safe_int
from web.middleware import require_engine, require_bridge, get_json_body

logger = logging.getLogger(__name__)


# ── Mission Notes (CRUD) ──────────────────────────────────────

def api_notes_list():
    limit = _clamp_int(request.args.get('limit', 50), 1, 500, 50)
    mission = request.args.get('mission', '')
    if mission:
        rows = db_read(
            "SELECT id, timestamp, operator, note, mission, deleted "
            "FROM mission_notes WHERE deleted = FALSE AND mission = ? "
            "ORDER BY timestamp DESC LIMIT ?",
            [mission, limit]
        )
    else:
        rows = db_read(
            "SELECT id, timestamp, operator, note, mission, deleted "
            "FROM mission_notes WHERE deleted = FALSE "
            "ORDER BY timestamp DESC LIMIT ?",
            [limit]
        )
    return jsonify([{
        "id": r[0], "timestamp": str(r[1]), "operator": r[2],
        "note": r[3], "mission": r[4], "is_deleted": r[5],
    } for r in rows])


def api_notes_create():
    data = get_json_body()
    note = data.get('note', '').strip()
    if not note:
        return jsonify({"error": "note is required"}), 400
    note_id = uuid.uuid4().hex[:8]
    operator = getattr(state, 'operator_name', '')
    mission = state.active_mission.name if state.active_mission else ''
    state.write_queue.put(("note_create", {
        "id": note_id, "timestamp": datetime.now(),
        "operator": operator, "note": note, "mission": mission,
    }))
    return jsonify({"status": "created", "id": note_id})


def api_notes_update(note_id):
    data = get_json_body()
    note = data.get('note', '').strip()
    if not note:
        return jsonify({"error": "note is required"}), 400
    state.write_queue.put(("note_update", {"id": note_id, "note": note}))
    return jsonify({})


def api_notes_delete(note_id):
    state.write_queue.put(("note_delete", {"id": note_id}))
    return jsonify({})


def api_notes_restore(note_id):
    state.write_queue.put(("note_restore", {"id": note_id}))
    return jsonify({})


# ── Auth / Operator ───────────────────────────────────────────

def api_whoami():
    return jsonify({
        "operator": getattr(state, 'operator_name', ''),
        "auth_provider": CONFIG.get("auth_provider", ""),
    })


def api_set_operator():
    data = get_json_body()
    name = data.get('name', '').strip()
    state.operator_name = name
    return jsonify({"operator": name})


# ── AI Agent ──────────────────────────────────────────────────

def agent_status():
    cfg = CONFIG.get("agent", {})
    agent = getattr(state, 'agent', None)
    if not agent:
        return jsonify({
            "enabled": cfg.get("enabled", False), "available": False,
            "provider": cfg.get("provider", "ollama"),
            "model": cfg.get("model", "llama3.1:8b"),
            "reason": state.service_status.get("Agent", {}).get("reason", "Not configured"),
        })
    return jsonify({
        "enabled": True, "available": agent.available,
        "provider": cfg.get("provider"), "model": cfg.get("model"),
        "auto_review": cfg.get("auto_review", False),
    })


@require_engine('agent')
def agent_chat(agent):
    if not agent.available:
        return jsonify({"error": "Agent not available"}), 503
    message = (request.json or {}).get('message', '').strip()
    if not message:
        return jsonify({"error": "message required"}), 400
    reply = agent.chat(message)
    return jsonify({"reply": reply, "timestamp": time.time()})


@require_engine('agent', fallback=[])
def agent_findings(agent):
    limit = request.args.get('limit', 20, type=int)
    return jsonify(agent.get_findings(limit))


@require_engine('agent', fallback=[])
def agent_history(agent):
    return jsonify(agent.get_chat_history())


def agent_toggle():
    """Enable or disable the AI agent at runtime. Persists to config."""
    data = request.get_json(silent=True) or {}
    enable = data.get("enabled")
    if enable is None:
        # Toggle current state
        enable = not CONFIG.get("agent", {}).get("enabled", False)

    cfg = CONFIG.setdefault("agent", {})
    cfg["enabled"] = bool(enable)

    from config import save_config
    save_config(CONFIG)

    if enable:
        # Hot-start the agent
        try:
            from agent import AegisAgent
            state.agent = AegisAgent()
            if state.agent.available:
                try:
                    from agent_memory import SituationTracker
                    state.situation_tracker = SituationTracker()
                    state.situation_tracker.ensure_table()
                except Exception:
                    pass
                state.service_status["Agent"] = {"status": "up"}
                return jsonify({"enabled": True, "available": True,
                                "provider": cfg.get("provider"), "model": cfg.get("model")})
            else:
                state.service_status["Agent"] = {"status": "down", "reason": "Client init failed"}
                return jsonify({"enabled": True, "available": False,
                                "reason": "Client init failed — check Ollama is running"})
        except ImportError:
            state.agent = None
            state.service_status["Agent"] = {"status": "unavailable", "reason": "pip install openai"}
            return jsonify({"enabled": True, "available": False, "reason": "pip install openai"})
        except Exception as e:
            state.agent = None
            state.service_status["Agent"] = {"status": "down", "reason": str(e)}
            return jsonify({"enabled": True, "available": False, "reason": str(e)})
    else:
        # Shut down the agent
        state.agent = None
        state.service_status["Agent"] = {"status": "unavailable", "reason": "Disabled by operator"}
        return jsonify({"enabled": False, "available": False})


def agent_clear():
    agent = getattr(state, 'agent', None)
    if agent:
        agent.clear_history()
    return jsonify({})


@require_engine('agent')
def agent_chat_stream(agent):
    """SSE streaming chat — yields events as agent reasons.

    Mirrors the keepalive and connection-limit patterns from web/events.py:
    - Per-IP connection tracking (max 3 concurrent agent streams per IP)
    - Timeout wrapper to prevent infinite hangs
    - Keepalive comment after stream completes (proxy/browser compat)
    """
    import json as _json
    from flask import Response

    if not agent.available:
        return jsonify({"error": "Agent not available"}), 503

    message = (request.json or {}).get('message', '').strip()
    if not message:
        return jsonify({"error": "message required"}), 400

    # Connection limit — max 3 concurrent agent chat streams per IP
    client_ip = request.remote_addr
    _agent_stream_counts = getattr(agent_chat_stream, '_ip_counts', {})
    agent_chat_stream._ip_counts = _agent_stream_counts
    current = _agent_stream_counts.get(client_ip, 0)
    if current >= 3:
        return jsonify({"error": "Too many concurrent agent streams"}), 429
    _agent_stream_counts[client_ip] = current + 1

    cfg = CONFIG.get("agent", {})
    from agent import SYSTEM_PROMPT
    system = cfg.get("system_prompt") or SYSTEM_PROMPT

    with agent._lock:
        history = [
            {"role": m.role, "content": m.content}
            for m in agent._chat_history
        ]

    final_answer_ref = [None]

    def generate():
        try:
            from agent_stream import stream_chat

            for event_str in stream_chat(
                client=agent._client,
                model=agent._model,
                system_prompt=system,
                user_message=message,
                chat_history=history,
                on_done=lambda answer: final_answer_ref.__setitem__(0, answer),
            ):
                yield event_str

            answer_text = final_answer_ref[0] or ""
            if answer_text:
                from agent import ChatMessage
                with agent._lock:
                    agent._chat_history.append(
                        ChatMessage("user", message, time.time()))
                    agent._chat_history.append(
                        ChatMessage("assistant", answer_text, time.time()))

            # Final keepalive — ensures proxies flush the last event
            yield ": keepalive\n\n"

        except GeneratorExit:
            pass  # client disconnected
        except Exception as e:
            logger.error(f"Agent stream error: {e}")
            yield f"event: error\ndata: {_json.dumps({'error': str(e)})}\n\n"
        finally:
            # Decrement per-IP counter
            counts = getattr(agent_chat_stream, '_ip_counts', {})
            if client_ip in counts:
                counts[client_ip] -= 1
                if counts[client_ip] <= 0:
                    del counts[client_ip]

    return Response(generate(), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache',
                             'X-Accel-Buffering': 'no'})


# ── Hunt Advisor ──────────────────────────────────────────────

@require_engine('agent')
def agent_hunt_brief(agent):
    """On-demand tactical brief for the active hunt target."""
    if not agent.available:
        return jsonify({"error": "Agent not available"}), 503

    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return jsonify({"error": "No active hunt"}), 400

    brief = agent.hunt_brief()
    return jsonify({"brief": brief, "timestamp": time.time()})


# ── Situations ────────────────────────────────────────────────

@require_engine('situation_tracker', fallback={"situations": []})
def api_situations_list(tracker):
    """Get open situations sorted by severity."""
    include_resolved = request.args.get('include_resolved', '').lower() == 'true'
    limit = _clamp_int(request.args.get('limit', 50), 1, 200, 50)
    return jsonify({"situations": tracker.get_all(include_resolved=include_resolved, limit=limit)})


@require_engine('situation_tracker', fallback={"situations": []})
def api_situations_escalated(tracker):
    """Get escalated situations requiring operator attention."""
    return jsonify({"situations": tracker.get_escalated()})


@require_engine('situation_tracker')
def api_situation_resolve(tracker, sit_id):
    """Manually resolve a situation."""
    data = get_json_body()
    reason = data.get('reason', 'operator_resolved')
    result = tracker.resolve(sit_id, reason=reason)
    if not result:
        return jsonify({"error": "Situation not found"}), 404
    return jsonify({"resolved": True, "id": sit_id})


# ── Reports ───────────────────────────────────────────────────

def api_generate_report():
    from reports import generate_report
    try:
        data = get_json_body()
        path = generate_report(title=data.get("title"), notes=data.get("notes", ""))
        return jsonify({"path": path})
    except (ValueError, TypeError) as e:
        # JSON parsing or type conversion errors
        logger.warning(f"Invalid report request: {e}")
        return jsonify({"error": "Invalid report parameters"}), 400
    except Exception as e:
        # Catch-all for unexpected errors — log traceback
        logger.error(f"Report generation failed: {e}", exc_info=True)
        return jsonify({"error": "Report generation failed"}), 500


def api_list_reports():
    from reports import list_reports
    return jsonify(list_reports())


def api_latest_report():
    from reports import list_reports
    reports = list_reports()
    if not reports:
        return jsonify({"error": "No reports available"}), 404
    latest = reports[0]
    reports_dir = os.path.abspath(CONFIG["reports_dir"])
    safe_name = os.path.basename(latest["filename"])
    filepath = os.path.join(reports_dir, safe_name)
    if not os.path.abspath(filepath).startswith(reports_dir):
        return jsonify({"error": "Invalid filename"}), 400
    if not os.path.isfile(filepath) or os.path.islink(filepath):
        return jsonify({"error": "File not found"}), 404
    return send_file(filepath, mimetype="text/html")


# ── Actions (writes via queue) ────────────────────────────────

def authorize_device():
    bssid = request.json.get('bssid') if request.json else None
    if not bssid:
        return jsonify({"error": "bssid required"}), 400
    if not _valid_mac(bssid):
        return jsonify({"error": "Invalid MAC address format"}), 400
    authorized = request.json.get('authorized', True)
    if authorized:
        state.write_queue.put(("authorize", {
            "bssid": bssid, "vendor": get_vendor(bssid),
            "ssid": request.json.get('ssid', ''),
        }))
        state.authorized_devices.add(bssid)
    else:
        state.authorized_devices.discard(bssid)
        state.write_queue.put(("unauthorize", {"bssid": bssid}))
    return jsonify({"bssid": bssid, "authorized": authorized})


def save_mission_log():
    note = request.json.get('note', '') if request.json else ''
    if not note:
        return jsonify({"error": "note required"}), 400
    state.write_queue.put(("mission", note))
    note_id = uuid.uuid4().hex[:8]
    operator = getattr(state, 'operator_name', '')
    mission = state.active_mission.name if state.active_mission else ''
    state.write_queue.put(("note_create", {
        "id": note_id, "timestamp": datetime.now(),
        "operator": operator, "note": note, "mission": mission,
    }))
    return jsonify({"id": note_id})


def cleanup():
    state.write_queue.put(("cleanup", None))
    with state.lock:
        state.chain_candidates.clear()
        state.reported_chains.clear()
    return jsonify({})


def toggle_countermeasures():
    with state.lock:
        state.countermeasures_active = not state.countermeasures_active
        active = state.countermeasures_active
    return jsonify({"active": active})


# ── Baselines ─────────────────────────────────────────────────

def api_baselines_list():
    try:
        from baseline import list_baselines
        return jsonify(list_baselines())
    except Exception as e:
        logger.error(f"Baseline list error: {e}")
        return jsonify({"error": "Baseline module not available"}), 503


def api_baselines_capture():
    from baseline import capture_baseline
    data = get_json_body()
    name = data.get('name', f'baseline-{int(time.time())}')
    if not _valid_baseline_name(name):
        return jsonify({"error": "Invalid baseline name"}), 400
    ok = capture_baseline(name)
    if not ok:
        return jsonify({"error": "Failed to capture baseline"}), 500
    return jsonify({"name": name})


def api_baselines_activate(name):
    if not _valid_baseline_name(name):
        return jsonify({"error": "Invalid baseline name"}), 400
    from baseline import activate_baseline
    ok = activate_baseline(name)
    if not ok:
        return jsonify({"error": "Baseline not found"}), 404
    return jsonify({"name": name})


def api_baselines_deactivate():
    from baseline import deactivate_baseline
    deactivate_baseline()
    return jsonify({})


def api_baselines_compare():
    from baseline import compare_to_baseline
    result = compare_to_baseline()
    if result is None:
        return jsonify({"error": "No active baseline"}), 400
    return jsonify(result)


def api_baselines_delete(name):
    if not _valid_baseline_name(name):
        return jsonify({"error": "Invalid baseline name"}), 400
    from baseline import delete_baseline
    ok = delete_baseline(name)
    if not ok:
        return jsonify({"error": "Baseline not found"}), 404
    return jsonify({})


# ── Missions ──────────────────────────────────────────────────

def api_list_missions():
    try:
        from missions import list_missions
        return jsonify(list_missions())
    except Exception as e:
        logger.error(f"Missions list error: {e}")
        return jsonify({"error": "Missions module not available"}), 503


def api_save_mission():
    from missions import save_current_as_mission
    data = request.get_json() or {}
    name = data.get('name', '').strip()
    if not name:
        return jsonify({"error": "Name required"}), 400
    ok = save_current_as_mission(name, data.get('description', ''))
    if not ok:
        return jsonify({"error": "Failed to save mission"}), 500
    return jsonify({})


def api_activate_mission():
    from missions import activate_mission
    data = request.get_json() or {}
    name = data.get('name', '').strip()
    if not name:
        return jsonify({"error": "Name required"}), 400
    ok = activate_mission(name)
    if not ok:
        return jsonify({"error": "Mission not found"}), 404
    return jsonify({})


def api_delete_mission():
    from missions import delete_mission
    data = request.get_json() or {}
    name = data.get('name', '').strip()
    if not name:
        return jsonify({"error": "Name required"}), 400
    ok = delete_mission(name)
    if not ok:
        return jsonify({"error": "Mission not found"}), 404
    return jsonify({})


# ── IRK / btrpa ───────────────────────────────────────────────

_BTRPA_ERR = "btrpa-scan bridge not enabled"


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_list(bridge):
    return jsonify(bridge.get_all())


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_add(bridge):
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    if not bridge.add_irk(data.get("irk", ""), data.get("label", ""), data.get("identity_address", "")):
        return jsonify({"error": "Invalid IRK (need 32 hex chars)"}), 400
    return jsonify({"count": len(bridge.irks)})


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_remove(bridge):
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    if bridge.remove_irk(data.get("irk", "")):
        return jsonify({"status": "removed"})
    return jsonify({"error": "IRK not found"}), 404


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_import(bridge):
    """Import IRKs from Wireshark exports, HCI dumps, JSON, or plain hex."""
    data = get_json_body()
    payload = data.get("data", "")
    fmt = data.get("format", "auto")
    if not payload:
        return jsonify({"error": "data field required (IRK text/JSON)"}), 400
    if fmt not in ("auto", "json", "wireshark", "hci", "plain"):
        return jsonify({"error": "format must be auto|json|wireshark|hci|plain"}), 400
    results = bridge.import_irks(payload, fmt)
    added = sum(1 for r in results if r["status"] == "added")
    return jsonify({"results": results, "added": added, "total": len(results)})


def api_irk_resolve_log():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    with state.lock:
        all_logs = list(state.rpa_resolve_log)
        total = len(all_logs)
        logs_slice = all_logs[offset:offset + limit]

    return jsonify({
        "data": logs_slice,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


def api_btrpa_status():
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return jsonify({"available": False, "reason": "bridge not initialized"})
    return jsonify(bridge.get_status())


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_scan(bridge):
    data = get_json_body()
    timeout = _clamp_int(data.get("timeout", 30), 1, 120, 30)
    result = bridge.run_scan(timeout=timeout, irk_hex=data.get("irk"))
    if result is None:
        return jsonify({"error": "btrpa-scan not found or failed"}), 500
    return jsonify(result)


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_live_start(bridge):
    if bridge.live_scanner.running:
        return jsonify({"status": "already_running", "gui_url": bridge.live_scanner.gui_url})
    data = get_json_body()
    if bridge.live_scanner.start(irk_hex=data.get("irk"), target_mac=data.get("target_mac")):
        return jsonify({"status": "started", "gui_url": bridge.live_scanner.gui_url})
    return jsonify({"error": "Failed to start btrpa live scanner"}), 500


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_live_stop(bridge):
    bridge.live_scanner.stop()
    return jsonify({"status": "stopped"})


def api_btrpa_live_status():
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return jsonify({"available": False, "reason": "bridge not initialized"})
    return jsonify(bridge.live_scanner.get_status())


@require_engine('btrpa_bridge', fallback=[])
def api_btrpa_live_devices(bridge):
    return jsonify(bridge.live_scanner.get_devices())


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


# ── AirSnitch State ───────────────────────────────────────────

def api_airsnitch_gateways():
    with state.lock:
        return jsonify({
            "auto_detected": list(getattr(state, 'known_gateways', set())),
            "configured": CONFIG.get("known_gateway_macs", []),
        })


def api_airsnitch_mac_bssid():
    with state.lock:
        mac_map = getattr(state, 'mac_bssid_map', {})
        multi = {
            mac: list(bssids)
            for mac, bssids in mac_map.items()
            if len(bssids) > 1
        }
    return jsonify(multi)


def api_airsnitch_seq_tracker():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 50, type=int)
    offset = request.args.get('offset', 0, type=int)

    # Clamp limit to reasonable bounds (1-1000)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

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
        total = len(result)
        data = result[offset:offset + limit]

    return jsonify({
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total
        }
    })


def api_airsnitch_mesh():
    with state.lock:
        beacons = [{"bssid": b, **info} for b, info in state.mesh_beacons.items()]
        actions = {mac: list(cats) for mac, cats in state.mesh_action_sources.items()}
    return jsonify({"mesh_beacons": beacons, "mesh_action_sources": actions})


def api_airsnitch_broadcast():
    now = time.time()
    with state.lock:
        rates = {}
        for bssid, history in state.ap_broadcast_rate.items():
            recent_10s = sum(1 for t in history if now - t < 10)
            recent_60s = sum(1 for t in history if now - t < 60)
            if recent_60s > 0:
                rates[bssid] = {"frames_10s": recent_10s, "frames_60s": recent_60s}
    return jsonify(rates)


# ── Device Detail & Names ─────────────────────────────────────

def _build_device_detail(mac, device_data):
    """
    Build complete device detail dict from MAC, device data, and state.

    Args:
        mac: MAC address (bssid_upper)
        device_data: device object from state.device_history or None

    Returns:
        dict with risk, alerts, probes, chains, airsnitch, baseline_match,
        signal_history, channels_seen, ssids_probed, beacon_jitter, bandit,
        deauth_stats, cross_protocol
    """
    result = {"bssid": mac}
    all_scores = score_all_devices()
    result["risk"] = next((s for s in all_scores if s["bssid"].upper() == mac), None)

    try:
        alerts = db_read(
            "SELECT timestamp, anomaly_type, severity, details "
            "FROM alerts WHERE bssid = ? ORDER BY timestamp DESC LIMIT 20",
            [mac]
        )
        result["alerts"] = [{"timestamp": str(r[0]), "anomaly_type": r[1],
                             "severity": r[2], "details": r[3]} for r in alerts]
    except (OSError, IOError):
        # Database connection/access errors
        logger.warning(f"Could not fetch alerts from DB for {mac}")
        result["alerts"] = []
    except Exception as e:
        # Unexpected errors — log traceback
        logger.error(f"Unexpected error fetching alerts for {mac}: {e}", exc_info=True)
        result["alerts"] = []

    with state.lock:
        result["probes"] = list(state.probe_tracker.get(mac, set()))[:20]
        result["chains"] = []
        for key in state.reported_chains:
            if mac in key:
                cand = state.chain_candidates.get(key)
                if cand:
                    result["chains"].append({
                        "devices": list(cand.devices),
                        "score": round(cand.correlation_score, 2),
                    })

        tracker = state.mac_seq_tracker.get(mac, {})
        result["airsnitch"] = {
            "sn_anomalies": tracker.get("anomalies", 0),
            "rssi_jumps": tracker.get("rssi_jumps", 0),
            "multi_bssid": list(state.mac_bssid_map.get(mac, set())),
            "broadcast_rate_60s": sum(
                1 for t in state.ap_broadcast_rate.get(mac, [])
                if time.time() - t < 60
            ),
        }

        baseline = state.active_baseline
        if baseline and mac in getattr(baseline, 'device_profiles', {}):
            result["baseline_match"] = True
        elif baseline:
            result["baseline_match"] = False
        else:
            result["baseline_match"] = None

        if device_data:
            result["signal_history"] = list(device_data.signal_history)[-50:]
            result["channels_seen"] = list(device_data.channels_seen)
            result["ssids_probed"] = list(device_data.ssids_probed)[:20]
            beacon_times = list(getattr(device_data, 'beacon_timestamps', []))[-100:]
            if len(beacon_times) >= 3:
                intervals = [beacon_times[i+1] - beacon_times[i]
                             for i in range(len(beacon_times)-1)]
                mean_int = statistics.mean(intervals) * 1000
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

            result["bandit"] = None
            oui6 = mac.replace(':', '').replace('-', '')[:6]
            ssid = getattr(device_data, 'last_ssid', '') or ''
            ssid_lower = ssid.lower()
            if oui6 in ('DEADBE', 'DAD00D') or 'pwn' in ssid_lower:
                result["bandit"] = {"type": "pwnagotchi", "confidence": 0.9}
            elif oui6 in ('00C0CA', '1CBFCE'):
                result["bandit"] = {"type": "wifi_pineapple", "confidence": 0.9}
            elif oui6 in ('ACDD6F', 'DC5475', '240AC4', '3CE90E', 'BCDDC2',
                           '7CDFA1', 'A4CF12', 'ECFABC', 'C8F09E', 'CC50E3'):
                result["bandit"] = {"type": "flipper_zero", "confidence": 0.5}
        else:
            result["signal_history"] = []
            result["channels_seen"] = []
            result["ssids_probed"] = []
            result["beacon_jitter"] = None
            result["bandit"] = None

    try:
        from analysis import get_deauth_statistics
        result["deauth_stats"] = get_deauth_statistics(mac)
    except (OSError, IOError):
        # Database errors
        logger.warning(f"Could not fetch deauth statistics for {mac}")
        result["deauth_stats"] = None
    except Exception as e:
        # Unexpected errors — log traceback
        logger.error(f"Unexpected error fetching deauth stats for {mac}: {e}", exc_info=True)
        result["deauth_stats"] = None

    try:
        engine = getattr(state, 'cross_protocol_engine', None)
        if engine:
            cluster = engine.get_cluster(mac)
            result["cross_protocol"] = cluster if isinstance(cluster, dict) else None
        else:
            result["cross_protocol"] = None
    except (OSError, IOError):
        # Database or engine errors
        logger.warning(f"Could not fetch cross-protocol cluster for {mac}")
        result["cross_protocol"] = None
    except Exception as e:
        # Unexpected errors — log traceback
        logger.error(f"Unexpected error fetching cross-protocol data for {mac}: {e}", exc_info=True)
        result["cross_protocol"] = None

    return result


def api_device_detail(bssid):
    if not _valid_mac(bssid):
        return jsonify({"error": "Invalid MAC address format"}), 400
    bssid_upper = bssid.upper()

    with state.lock:
        dev = state.device_history.get(bssid_upper)

    detail = _build_device_detail(bssid_upper, dev)
    return jsonify(detail)


def api_device_names():
    return jsonify(getattr(state, 'custom_device_names', {}))


def api_set_device_name():
    data = get_json_body()
    mac = data.get('mac', '').upper()
    name = data.get('name', '').strip()
    if not mac or not _valid_mac(mac):
        return jsonify({"error": "Valid MAC address required"}), 400
    if not hasattr(state, 'custom_device_names'):
        state.custom_device_names = {}
    if name:
        state.custom_device_names[mac] = name
    else:
        state.custom_device_names.pop(mac, None)
    return jsonify({"status": "ok", "mac": mac, "name": name})


# ── Discovery Scan ────────────────────────────────────────────

def trigger_discovery_scan():
    band = request.json.get("band", "all") if request.is_json else "all"
    if band not in ("all", "2ghz", "5ghz", "6ghz"):
        return jsonify({"error": "Invalid band"}), 400
    state.discovery_scan_requested = True
    return jsonify({"status": "queued", "band": band, "last_scan": state.last_discovery_scan})


def discovery_scan_status():
    return jsonify({
        "last_scan": state.last_discovery_scan,
        "seconds_ago": time.time() - state.last_discovery_scan if state.last_discovery_scan else None,
        "interval": getattr(state, 'discovery_scan_interval', 300),
        "pending": state.discovery_scan_requested,
    })


# ── Mesh Detection Status ─────────────────────────────────────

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


def register_ops_routes(app):
    """Register all operations routes with the Flask app."""
    # Mission Notes
    app.add_url_rule('/api/notes', 'api_notes_list', api_notes_list, methods=['GET'])
    app.add_url_rule('/api/notes', 'api_notes_create', api_notes_create, methods=['POST'])
    app.add_url_rule('/api/notes/<note_id>', 'api_notes_update', api_notes_update, methods=['PUT'])
    app.add_url_rule('/api/notes/<note_id>', 'api_notes_delete', api_notes_delete, methods=['DELETE'])
    app.add_url_rule('/api/notes/<note_id>/restore', 'api_notes_restore', api_notes_restore, methods=['POST'])

    # Auth / Operator
    app.add_url_rule('/api/auth/whoami', 'api_whoami', api_whoami)
    app.add_url_rule('/api/auth/set_operator', 'api_set_operator', api_set_operator, methods=['POST'])

    # AI Agent
    app.add_url_rule('/api/agent/status', 'agent_status', agent_status)
    app.add_url_rule('/api/agent/toggle', 'agent_toggle', agent_toggle, methods=['POST'])
    app.add_url_rule('/api/agent/chat', 'agent_chat', agent_chat, methods=['POST'])
    app.add_url_rule('/api/agent/chat/stream', 'agent_chat_stream', agent_chat_stream, methods=['POST'])
    app.add_url_rule('/api/agent/findings', 'agent_findings', agent_findings)
    app.add_url_rule('/api/agent/history', 'agent_history', agent_history)
    app.add_url_rule('/api/agent/clear', 'agent_clear', agent_clear, methods=['POST'])

    # Hunt Advisor
    app.add_url_rule('/api/agent/hunt/brief', 'agent_hunt_brief', agent_hunt_brief, methods=['POST'])

    # Situations
    app.add_url_rule('/api/agent/situations', 'api_situations_list', api_situations_list)
    app.add_url_rule('/api/agent/situations/escalated', 'api_situations_escalated', api_situations_escalated)
    app.add_url_rule('/api/agent/situations/<sit_id>/resolve', 'api_situation_resolve', api_situation_resolve, methods=['POST'])

    # Reports
    app.add_url_rule('/api/reports/generate', 'api_generate_report', api_generate_report, methods=['POST'])
    app.add_url_rule('/api/reports', 'api_list_reports', api_list_reports)
    app.add_url_rule('/api/reports/latest', 'api_latest_report', api_latest_report)

    # Actions
    app.add_url_rule('/api/authorize', 'authorize_device', authorize_device, methods=['POST'])
    app.add_url_rule('/api/mission_log', 'save_mission_log', save_mission_log, methods=['POST'])
    app.add_url_rule('/api/cleanup', 'cleanup', cleanup, methods=['POST'])
    app.add_url_rule('/api/countermeasures/toggle', 'toggle_countermeasures', toggle_countermeasures, methods=['POST'])

    # Baselines
    app.add_url_rule('/api/baselines', 'api_baselines_list', api_baselines_list)
    app.add_url_rule('/api/baselines/capture', 'api_baselines_capture', api_baselines_capture, methods=['POST'])
    app.add_url_rule('/api/baselines/<name>/activate', 'api_baselines_activate', api_baselines_activate, methods=['POST'])
    app.add_url_rule('/api/baselines/deactivate', 'api_baselines_deactivate', api_baselines_deactivate, methods=['POST'])
    app.add_url_rule('/api/baselines/compare', 'api_baselines_compare', api_baselines_compare)
    app.add_url_rule('/api/baselines/<name>', 'api_baselines_delete', api_baselines_delete, methods=['DELETE'])

    # Missions
    app.add_url_rule('/api/missions', 'api_list_missions', api_list_missions)
    app.add_url_rule('/api/missions/save', 'api_save_mission', api_save_mission, methods=['POST'])
    app.add_url_rule('/api/missions/activate', 'api_activate_mission', api_activate_mission, methods=['POST'])
    app.add_url_rule('/api/missions/delete', 'api_delete_mission', api_delete_mission, methods=['POST'])

    # IRK / btrpa
    app.add_url_rule('/api/irk', 'api_irk_list', api_irk_list, methods=['GET'])
    app.add_url_rule('/api/irk', 'api_irk_add', api_irk_add, methods=['POST'])
    app.add_url_rule('/api/irk', 'api_irk_remove', api_irk_remove, methods=['DELETE'])
    app.add_url_rule('/api/irk/import', 'api_irk_import', api_irk_import, methods=['POST'])
    app.add_url_rule('/api/irk/resolve_log', 'api_irk_resolve_log', api_irk_resolve_log)
    app.add_url_rule('/api/btrpa/status', 'api_btrpa_status', api_btrpa_status)
    app.add_url_rule('/api/btrpa/scan', 'api_btrpa_scan', api_btrpa_scan, methods=['POST'])
    app.add_url_rule('/api/btrpa/live/start', 'api_btrpa_live_start', api_btrpa_live_start, methods=['POST'])
    app.add_url_rule('/api/btrpa/live/stop', 'api_btrpa_live_stop', api_btrpa_live_stop, methods=['POST'])
    app.add_url_rule('/api/btrpa/live/status', 'api_btrpa_live_status', api_btrpa_live_status)
    app.add_url_rule('/api/btrpa/live/devices', 'api_btrpa_live_devices', api_btrpa_live_devices)
    app.add_url_rule('/api/btrpa/gui_url', 'api_btrpa_gui_url', api_btrpa_gui_url)

    # AirSnitch State
    app.add_url_rule('/api/airsnitch/gateways', 'api_airsnitch_gateways', api_airsnitch_gateways)
    app.add_url_rule('/api/airsnitch/mac_bssid_map', 'api_airsnitch_mac_bssid', api_airsnitch_mac_bssid)
    app.add_url_rule('/api/airsnitch/seq_tracker', 'api_airsnitch_seq_tracker', api_airsnitch_seq_tracker)
    app.add_url_rule('/api/airsnitch/mesh', 'api_airsnitch_mesh', api_airsnitch_mesh)
    app.add_url_rule('/api/airsnitch/broadcast_rates', 'api_airsnitch_broadcast', api_airsnitch_broadcast)

    # Device Detail & Names
    app.add_url_rule('/api/device/<bssid>/detail', 'api_device_detail', api_device_detail)
    app.add_url_rule('/api/device_names', 'api_device_names', api_device_names, methods=['GET'])
    app.add_url_rule('/api/device_names', 'api_set_device_name', api_set_device_name, methods=['POST'])

    # Discovery Scan
    app.add_url_rule('/api/scan/discovery', 'trigger_discovery_scan', trigger_discovery_scan, methods=['POST'])
    app.add_url_rule('/api/scan/discovery/status', 'discovery_scan_status', discovery_scan_status, methods=['GET'])

    # Mesh Detection Status
    app.add_url_rule('/api/mesh/status', 'mesh_detection_status', mesh_detection_status, methods=['GET'])
