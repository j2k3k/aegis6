"""
Aegis-6 Operations — Baseline management routes.
"""
import time
import logging
from flask import jsonify

from web.validators import _valid_baseline_name
from web.middleware import require_confirmation, get_json_body
from web.responses import json_ok, json_error

logger = logging.getLogger(__name__)


def api_baselines_list():
    try:
        from engines.baseline import list_baselines
        return jsonify(list_baselines())
    except (ImportError, ModuleNotFoundError) as e:
        return json_error("Baseline module not available", 503, exc=e)


@require_confirmation
def api_baselines_capture():
    from engines.baseline import capture_baseline
    data = get_json_body()
    name = data.get('name') or f'baseline-{int(time.time())}'
    if not _valid_baseline_name(name):
        return json_error("Invalid baseline name. Use only letters, numbers, dashes, and underscores (no spaces).", 400)
    ok = capture_baseline(name)
    if not ok:
        return json_error("Failed to capture baseline", 500)
    return jsonify({"name": name})


@require_confirmation
def api_baselines_activate(name):
    if not _valid_baseline_name(name):
        return json_error("Invalid baseline name", 400)
    from engines.baseline import activate_baseline
    ok = activate_baseline(name)
    if not ok:
        return json_error("Baseline not found", 404)
    return jsonify({"name": name})


@require_confirmation
def api_baselines_deactivate():
    from engines.baseline import deactivate_baseline
    deactivate_baseline()
    return json_ok()


def api_baselines_compare():
    from engines.baseline import compare_to_baseline
    result = compare_to_baseline()
    if result is None:
        return json_error("No active baseline", 400)
    return jsonify(result)


@require_confirmation
def api_baselines_delete(name):
    if not _valid_baseline_name(name):
        return json_error("Invalid baseline name", 400)
    from engines.baseline import delete_baseline
    ok = delete_baseline(name)
    if not ok:
        return json_error("Baseline not found", 404)
    return json_ok()


def register_baselines_routes(app):
    """Register baseline routes."""
    app.add_url_rule('/api/baselines', 'api_baselines_list', api_baselines_list)
    app.add_url_rule(
        '/api/baselines/capture', 'api_baselines_capture', api_baselines_capture,
        methods=['POST']
    )
    app.add_url_rule(
        '/api/baselines/<name>/activate', 'api_baselines_activate',
        api_baselines_activate, methods=['POST']
    )
    app.add_url_rule(
        '/api/baselines/deactivate', 'api_baselines_deactivate',
        api_baselines_deactivate, methods=['POST']
    )
    app.add_url_rule('/api/baselines/compare', 'api_baselines_compare',
                     api_baselines_compare)
    app.add_url_rule(
        '/api/baselines/<name>', 'api_baselines_delete', api_baselines_delete,
        methods=['DELETE']
    )
