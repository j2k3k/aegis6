"""
Engine routes: identity engine, asset inventory/export, alert lifecycle.
"""
import logging
from flask import jsonify, request, make_response

from state import state
from web.validators import _clamp_int
from web.middleware import require_engine, get_json_body, require_confirmation
from web.responses import json_ok, json_error
from web.route_constants import MAX_OFFSET
from web.routes_engines._constants import IDENTITY_LIST_DEFAULT, IDENTITY_LIST_MAX

logger = logging.getLogger(__name__)


# ── Identity ────────────────────────────────────────────────────────────────


@require_engine('identity_engine')
def api_identities(engine):
    limit = _clamp_int(request.args.get('limit', IDENTITY_LIST_DEFAULT), 1, IDENTITY_LIST_MAX, IDENTITY_LIST_DEFAULT)
    offset = _clamp_int(request.args.get('offset', 0), 0, MAX_OFFSET, 0)
    identities = engine.get_all_identities()
    identities.sort(key=lambda i: i.last_seen, reverse=True)
    page = identities[offset:offset + limit]
    return jsonify({
        "total": len(identities), "offset": offset, "limit": limit,
        "identities": [engine.to_dict(i) for i in page],
    })


@require_engine('identity_engine')
def api_identity_detail(engine, identity_id):
    ident = engine.get_identity_by_id(identity_id)
    if not ident:
        return json_error("Identity not found", 404)
    return jsonify(engine.to_dict(ident))


@require_confirmation
@require_engine('identity_engine')
def api_identity_authorize(engine, identity_id):
    data = get_json_body()
    if not data or 'status' not in data:
        return json_error("JSON body with 'status' required", 400)
    try:
        engine.set_authorization(identity_id, data['status'])
        return json_ok()
    except ValueError:
        return json_error("Invalid authorization status", 400)


@require_confirmation
@require_engine('identity_engine')
def api_identity_tag(engine, identity_id):
    data = get_json_body()
    if not data:
        return json_error("JSON body required", 400)
    if 'add' in data:
        engine.add_tag(identity_id, data['add'])
    if 'remove' in data:
        engine.remove_tag(identity_id, data['remove'])
    return json_ok()


@require_confirmation
@require_engine('identity_engine')
def api_identity_notes(engine, identity_id):
    data = get_json_body()
    if not data or 'notes' not in data:
        return json_error("JSON body with 'notes' required", 400)
    engine.set_notes(identity_id, data['notes'])
    return json_ok()


@require_engine('identity_engine', fallback=[])
def api_asset_inventory(engine):
    """Export all device identities as asset inventory."""
    return jsonify(engine.get_asset_inventory())


def api_asset_export():
    """Export asset inventory as CSV."""
    engine = getattr(state, 'identity_engine', None)
    if not engine:
        return json_error("Identity engine not available", 503)
    items = engine.get_asset_inventory()
    import csv, io
    output = io.StringIO()
    if items:
        writer = csv.DictWriter(output, fieldnames=items[0].keys())
        writer.writeheader()
        for item in items:
            row = {k: (', '.join(v) if isinstance(v, list) else v) for k, v in item.items()}
            writer.writerow(row)
    resp = make_response(output.getvalue())
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename=aegis6_asset_inventory.csv'
    return resp


@require_confirmation
@require_engine('identity_engine')
def api_identity_merge(engine, identity_id):
    data = get_json_body()
    if not data or 'target_id' not in data:
        return json_error("JSON body with 'target_id' required", 400)
    result = engine.merge_identities(identity_id, data['target_id'])
    if result:
        return jsonify(engine.to_dict(result))
    return json_error("One or both identities not found", 404)


# ── Alert Lifecycle ────────────────────────────────────────────────────────


@require_engine('alert_lifecycle')
def api_live_alerts(engine):
    return jsonify(engine.get_active_alerts())


@require_engine('alert_lifecycle')
def api_live_alert_detail(engine, alert_id):
    alert = engine.get_alert(alert_id)
    if not alert:
        return json_error("Alert not found", 404)
    return jsonify(alert)


@require_confirmation
@require_engine('alert_lifecycle')
def api_resolve_alert(engine, alert_id):
    data = get_json_body()
    engine.resolve(alert_id, data.get("resolution", "operator_resolved"))
    return json_ok()


@require_engine('alert_lifecycle')
def api_alerts_for_identity(engine, identity_id):
    return jsonify(engine.get_alerts_for_identity(identity_id))


@require_engine('alert_lifecycle')
def api_lifecycle_stats(engine):
    return jsonify(engine.get_stats())


def register_identity_routes(app):
    # Identity
    app.add_url_rule('/api/identities', 'api_identities', api_identities)
    app.add_url_rule('/api/identities/<identity_id>', 'api_identity_detail', api_identity_detail)
    app.add_url_rule('/api/identities/<identity_id>/authorize', 'api_identity_authorize', api_identity_authorize, methods=['PUT'])
    app.add_url_rule('/api/identities/<identity_id>/tag', 'api_identity_tag', api_identity_tag, methods=['PUT'])
    app.add_url_rule('/api/identities/<identity_id>/notes', 'api_identity_notes', api_identity_notes, methods=['PUT'])
    app.add_url_rule('/api/identities/<identity_id>/merge', 'api_identity_merge', api_identity_merge, methods=['POST'])
    # Asset inventory
    app.add_url_rule('/api/assets/inventory', 'api_asset_inventory', api_asset_inventory)
    app.add_url_rule('/api/assets/export', 'api_asset_export', api_asset_export)
    # Alert lifecycle
    app.add_url_rule('/api/alerts/live', 'api_live_alerts', api_live_alerts)
    app.add_url_rule('/api/alerts/live/<alert_id>', 'api_live_alert_detail', api_live_alert_detail)
    app.add_url_rule('/api/alerts/live/<alert_id>/resolve', 'api_resolve_alert', api_resolve_alert, methods=['POST'])
    app.add_url_rule('/api/alerts/identity/<identity_id>', 'api_alerts_for_identity', api_alerts_for_identity)
    app.add_url_rule('/api/alerts/lifecycle/stats', 'api_lifecycle_stats', api_lifecycle_stats)
