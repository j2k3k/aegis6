"""
Aegis-6 Operations — Mission management routes.
"""
import logging
from flask import jsonify

from state import state
from web.middleware import require_confirmation, get_json_body
from web.responses import json_ok, json_error

logger = logging.getLogger(__name__)


def api_list_missions():
    try:
        from missions import list_missions
        return jsonify(list_missions())
    except (ImportError, ModuleNotFoundError) as e:
        return json_error("Missions module not available", 503, exc=e)


@require_confirmation
def api_save_mission():
    from missions import save_current_as_mission
    data = get_json_body()
    name = data.get('name', '').strip()
    if not name:
        return json_error("Name required", 400)
    ok = save_current_as_mission(name, data.get('description', ''))
    if not ok:
        return json_error("Failed to save mission", 500)
    return json_ok()


@require_confirmation
def api_activate_mission():
    from missions import activate_mission
    data = get_json_body()
    name = data.get('name', '').strip()
    if not name:
        return json_error("Name required", 400)
    ok = activate_mission(name)
    if not ok:
        return json_error("Mission not found", 404)
    return json_ok()


@require_confirmation
def api_delete_mission():
    from missions import delete_mission
    data = get_json_body()
    name = data.get('name', '').strip()
    if not name:
        return json_error("Name required", 400)
    # Guard: refuse to delete the active mission
    if state.active_mission and state.active_mission.name == name:
        return json_error("Cannot delete the active mission — deactivate it first", 409)
    ok = delete_mission(name)
    if not ok:
        return json_error("Mission not found", 404)
    return json_ok()


def register_missions_routes(app):
    """Register mission routes."""
    app.add_url_rule('/api/missions', 'api_list_missions', api_list_missions)
    app.add_url_rule('/api/missions/save', 'api_save_mission', api_save_mission, methods=['POST'])
    app.add_url_rule('/api/missions/activate', 'api_activate_mission', api_activate_mission, methods=['POST'])
    app.add_url_rule('/api/missions/delete', 'api_delete_mission', api_delete_mission, methods=['POST'])
