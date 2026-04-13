"""
Aegis-6 Operations — Auth and Operator management routes.
"""
import logging
from flask import session as _session

from config import CONFIG
from state import state
from web.middleware import require_confirmation, get_json_body
from web.responses import json_ok

logger = logging.getLogger(__name__)

# Constants
MAX_BASELINE_NAME_LENGTH = 64


def _current_operator():
    """Get operator name from session (preferred) or global fallback."""
    return _session.get('operator_name', '') or getattr(state, 'operator_name', '')


def api_whoami():
    return json_ok({
        "operator": _current_operator(),
        "auth_provider": CONFIG.get("auth_provider", ""),
    })


@require_confirmation
def api_set_operator():
    data = get_json_body()
    name = (data.get('name', '') or data.get('operator', '')).strip()[:MAX_BASELINE_NAME_LENGTH]
    # Bind operator name to this session so users can only set their own identity.
    # The global state.operator_name is used as default for unauthenticated mode.
    _session['operator_name'] = name
    # Only set global fallback if no auth is configured (single-operator mode)
    if not CONFIG.get("api_key"):
        state.operator_name = name
    return json_ok({"operator": name})


def register_auth_routes(app):
    """Register auth and operator routes."""
    app.add_url_rule('/api/auth/whoami', 'api_whoami', api_whoami)
    app.add_url_rule('/api/auth/set_operator', 'api_set_operator', api_set_operator, methods=['POST'])
