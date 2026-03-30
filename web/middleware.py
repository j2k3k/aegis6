"""
Aegis-6 Web Middleware — decorators and helpers to eliminate boilerplate
across route handlers.

Decorators:
    require_engine(attr, fallback=None)  — 503 if engine missing
    require_bridge(attr)                  — 400 if bridge missing

Helpers:
    get_json_body()        — shorthand for request.get_json(silent=True) or {}
    engine_or(attr, call)  — call method on engine if present, else return fallback
"""
import functools
import logging

from flask import jsonify, request
from state import state

logger = logging.getLogger(__name__)


# ── Decorators ─────────────────────────────────────────────────────────────

def require_engine(attr, fallback=None):
    """Return 503 if ``getattr(state, attr)`` is falsy.

    If *fallback* is given (e.g. ``[]``, ``{}``, ``0``), return that as a
    200 instead of a 503 — useful for read-only list endpoints that should
    return empty rather than error when an engine is disabled.

    The resolved engine is injected as the **first** positional arg so the
    handler can use it directly::

        @require_engine('autoencoder_engine')
        def api_autoencoder_status(engine):
            return jsonify(engine.get_statistics())
    """
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            engine = getattr(state, attr, None)
            if not engine:
                if fallback is not None:
                    return jsonify(fallback)
                return jsonify({"error": "Engine not initialized"}), 503
            return fn(engine, *args, **kwargs)
        return wrapper
    return decorator


def require_bridge(attr, error_msg="Bridge not enabled"):
    """Return 400 if ``getattr(state, attr)`` is falsy.

    Like require_engine but uses 400 and a custom message (bridges are
    user-configurable, so "not available" is a client-side concern).

    Injects the bridge as the first positional arg.
    """
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            bridge = getattr(state, attr, None)
            if not bridge:
                return jsonify({"error": error_msg}), 400
            return fn(bridge, *args, **kwargs)
        return wrapper
    return decorator


def require_confirmation(fn):
    """Require ``X-Confirm: yes`` header for destructive operations.

    Prevents drive-by API calls from scripts or cross-site requests that
    pass CSRF origin checks (e.g. same-network attackers).  The frontend
    sends this header only from explicit confirm dialogs.
    """
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if request.headers.get("X-Confirm", "").lower() != "yes":
            return jsonify({
                "error": "Destructive operation requires confirmation",
                "hint": "Send X-Confirm: yes header",
            }), 403
        return fn(*args, **kwargs)
    return wrapper


# ── Helpers ────────────────────────────────────────────────────────────────

def get_json_body():
    """Return parsed JSON body or empty dict (never None)."""
    return request.get_json(silent=True) or {}
