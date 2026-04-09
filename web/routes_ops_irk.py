"""
Aegis-6 Operations — IRK (Identity Resolution Key) and btrpa (Bluetooth RPA) routes.
"""
import logging
from flask import jsonify, request

from config import CONFIG
from state import state
from web.validators import _clamp_int
from web.middleware import require_confirmation, require_engine, require_bridge, get_json_body
from web.responses import json_error, json_page

logger = logging.getLogger(__name__)

# Constants
MAX_PAGINATION_LIMIT = 1000
MAX_PAGINATION_OFFSET = 100000

_BTRPA_ERR = "btrpa-scan bridge not enabled"


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_list(bridge):
    return jsonify(bridge.get_all())


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_add(bridge):
    data = get_json_body()
    if not data:
        return json_error("JSON body required", 400)
    if not bridge.add_irk(data.get("irk", ""), data.get("label", ""), data.get("identity_address", "")):
        return json_error("Invalid IRK (need 32 hex chars)", 400)
    return jsonify({"count": len(bridge.irks)})


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_remove(bridge):
    data = get_json_body()
    if not data:
        return json_error("JSON body required", 400)
    if bridge.remove_irk(data.get("irk", "")):
        return jsonify({"status": "removed"})
    return json_error("IRK not found", 404)


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_import(bridge):
    """Import IRKs from Wireshark exports, HCI dumps, JSON, or plain hex."""
    data = get_json_body()
    payload = data.get("data", "")
    fmt = data.get("format", "auto")
    if not payload:
        return json_error("data field required (IRK text/JSON)", 400)
    if fmt not in ("auto", "json", "wireshark", "hci", "plain"):
        return json_error("format must be auto|json|wireshark|hci|plain", 400)
    results = bridge.import_irks(payload, fmt)
    added = sum(1 for r in results if r["status"] == "added")
    return jsonify({"results": results, "added": added, "total": len(results)})


def api_irk_resolve_log():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    limit = max(1, min(limit, MAX_PAGINATION_LIMIT))
    offset = max(0, min(offset, MAX_PAGINATION_OFFSET))

    with state.lock.read():
        all_logs = list(state.rpa_resolve_log)
        total = len(all_logs)
        logs_slice = all_logs[offset:offset + limit]

    return json_page(logs_slice, limit, offset, total)


def api_btrpa_status():
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return jsonify({"available": False, "reason": "bridge not initialized"})
    return jsonify(bridge.get_status())


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_scan(bridge):
    data = get_json_body()
    timeout = _clamp_int(data.get("timeout", 30), 1, 120, 30)
    result = bridge.run_scan(timeout=timeout, irk_hex=data.get("irk"))
    if result is None:
        return json_error("btrpa-scan not found or failed", 500)
    return jsonify(result)


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_live_start(bridge):
    if bridge.live_scanner.running:
        return jsonify({"status": "already_running", "gui_url": bridge.live_scanner.gui_url})
    data = get_json_body()
    if bridge.live_scanner.start(irk_hex=data.get("irk"), target_mac=data.get("target_mac")):
        return jsonify({"status": "started", "gui_url": bridge.live_scanner.gui_url})
    return json_error("Failed to start btrpa live scanner", 500)


@require_confirmation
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


def register_irk_routes(app):
    """Register IRK and btrpa routes."""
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
