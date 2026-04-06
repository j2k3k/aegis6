"""
Aegis-6 Operations — Mission Notes CRUD routes.
"""
import uuid
import logging
from datetime import datetime
from flask import request

from state import state
from database import db_read
from web.validators import _clamp_int
from web.middleware import get_json_body, require_confirmation
from web.responses import json_ok, json_error, json_status
from web.route_constants import MAX_TAG_LENGTH

logger = logging.getLogger(__name__)

# Constants
UUID_HEX_LENGTH = 32  # Full UUID hex — no truncation
MAX_NOTE_LENGTH = 2000
MAX_BASELINE_NAME_LENGTH = 64


def _current_operator():
    """Get operator name from session (preferred) or global fallback."""
    from flask import session as _session
    return _session.get('operator_name', '') or getattr(state, 'operator_name', '')


def api_notes_list():
    limit = _clamp_int(request.args.get('limit', 50), 1, 500, 50)
    mission = request.args.get('mission', '')
    investigation_id = request.args.get('investigation_id', '')

    # Column set depends on migration state — try full, fallback to core
    full_cols = "id, timestamp, operator, title, note, mission, deleted, tag, investigation_id"
    core_cols = "id, timestamp, operator, note, deleted, mission"

    def _build_rows(rows, full=True):
        if full:
            return [{
                "id": r[0], "timestamp": str(r[1]), "operator": r[2],
                "title": r[3], "note": r[4], "mission": r[5], "is_deleted": r[6],
                "tag": r[7], "investigation_id": r[8] if len(r) > 8 else "",
            } for r in rows]
        return [{
            "id": r[0], "timestamp": str(r[1]), "operator": r[2],
            "title": "", "note": r[3], "mission": r[5], "is_deleted": r[4],
            "tag": "", "investigation_id": "",
        } for r in rows]

    # Build WHERE clause and params based on filters
    def _query(cols, filters):
        where = "WHERE deleted = FALSE"
        params = []
        if filters.get("investigation_id"):
            where += " AND investigation_id = ?"
            params.append(filters["investigation_id"])
        elif filters.get("mission"):
            where += " AND mission = ?"
            params.append(filters["mission"])
        params.append(filters["limit"])
        return f"SELECT {cols} FROM mission_notes {where} ORDER BY timestamp DESC LIMIT ?", params

    filters = {"investigation_id": investigation_id, "mission": mission, "limit": limit}
    try:
        sql, params = _query(full_cols, filters)
        rows = db_read(sql, params)
        return json_ok(_build_rows(rows, full=True))
    except Exception as e:
        # Fallback for pre-migration DB (schema may lack newer columns).
        logger.warning("Notes query failed (falling back to core columns): %s", e)
        # If caller filtered by investigation_id, old schema can't honour that —
        # return empty rather than silently broadening scope.
        if investigation_id:
            logger.warning("investigation_id filter unavailable on legacy schema; returning empty")
            return json_ok([])
        fallback_filters = {"investigation_id": "", "mission": mission, "limit": limit}
        try:
            sql, params = _query(core_cols, fallback_filters)
            rows = db_read(sql, params)
            return json_ok(_build_rows(rows, full=False))
        except Exception as e2:
            logger.error(f"Notes query failed even with fallback: {e2}", exc_info=True)
            return json_error("Failed to retrieve notes", 500)


def api_notes_create():
    data = get_json_body()
    note = data.get('note', '').strip()[:MAX_NOTE_LENGTH]
    if not note:
        return json_error("note is required", 400)
    note_id = uuid.uuid4().hex[:UUID_HEX_LENGTH]
    operator = _current_operator()
    mission = state.active_mission.name if state.active_mission else ''
    title = data.get('title', '').strip()[:200]
    tag = data.get('tag', '').strip()[:MAX_TAG_LENGTH]
    investigation_id = data.get('investigation_id', '').strip()
    state.write_queue.put(("note_create", {
        "id": note_id, "timestamp": datetime.now(),
        "operator": operator, "title": title, "note": note,
        "mission": mission, "tag": tag,
        "investigation_id": investigation_id,
    }))
    return json_status("created", id=note_id)


def _note_exists(note_id):
    """Check if a note exists (including soft-deleted). Returns True/False."""
    rows = db_read("SELECT 1 FROM mission_notes WHERE id = ? LIMIT 1", [note_id])
    return len(rows) > 0


def api_notes_update(note_id):
    if not _note_exists(note_id):
        return json_error("Note not found", 404)
    data = get_json_body()
    note = data.get('note', '').strip()
    if not note:
        return json_error("note is required", 400)
    state.write_queue.put(("note_update", {"id": note_id, "note": note}))
    return json_ok()


@require_confirmation
def api_notes_delete(note_id):
    if not _note_exists(note_id):
        return json_error("Note not found", 404)
    state.write_queue.put(("note_delete", {"id": note_id}))
    return json_ok()


@require_confirmation
def api_notes_restore(note_id):
    if not _note_exists(note_id):
        return json_error("Note not found", 404)
    state.write_queue.put(("note_restore", {"id": note_id}))
    return json_ok()


def register_notes_routes(app):
    """Register mission notes routes."""
    app.add_url_rule('/api/notes', 'api_notes_list', api_notes_list, methods=['GET'])
    app.add_url_rule('/api/notes', 'api_notes_create', api_notes_create, methods=['POST'])
    app.add_url_rule('/api/notes/<note_id>', 'api_notes_update', api_notes_update, methods=['PUT'])
    app.add_url_rule('/api/notes/<note_id>', 'api_notes_delete', api_notes_delete, methods=['DELETE'])
    app.add_url_rule('/api/notes/<note_id>/restore', 'api_notes_restore', api_notes_restore, methods=['POST'])
