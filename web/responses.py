"""
Aegis-6 standardized API response helpers.

Conventions:
  - Success with data:   return json_ok(data)          → 200, {"data": ...}
  - Success with action:  return json_ok(data, 201)     → 201, {"data": ...}
  - Success no content:   return json_ok()              → 200, {}
  - Error:                return json_error("msg", 400) → 400, {"error": "msg"}
  - Paginated list:       return json_page(items, ...)  → 200, {"data": [...], "pagination": {...}}
  - Status action:        return json_status("muted", prefix=p) → 200, {"status": "muted", "prefix": p}

All error paths log automatically.
"""

import logging
from flask import jsonify

logger = logging.getLogger(__name__)


def json_ok(data=None, status_code=200):
    """Return a success response. If data is None, returns empty dict."""
    if data is None:
        return jsonify({}), status_code
    return jsonify(data), status_code


def json_error(message, status_code=400, exc=None):
    """Return an error response with consistent format."""
    if exc is not None:
        logger.error(message, exc_info=True)
    elif status_code >= 500:
        logger.error(message)
    else:
        logger.warning(message)
    return jsonify({"error": message}), status_code


def json_status(status, status_code=200, **kwargs):
    """Return a status action response (muted, learning, stopped, etc.)."""
    payload = {"status": status}
    payload.update(kwargs)
    return jsonify(payload), status_code


def json_page(data, limit, offset, total):
    """Return a paginated list response."""
    return jsonify({
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total,
        }
    })
