"""
Aegis-6 Web Application Factory
Flask + Server-Sent Events for real-time dashboard updates.
"""
import os
import hmac
import time
import threading
import logging
from flask import Flask, request as flask_request, jsonify

logger = logging.getLogger(__name__)


# ── Error handling helper ──────────────────────────────────────
def _error_response(msg, status_code=500, exc=None):
    """
    Helper function for consistent error handling across routes.

    Args:
        msg: Error message to return to client
        status_code: HTTP status code (default 500)
        exc: Exception object (if provided, logs with traceback)

    Returns:
        (jsonify response, status_code) tuple
    """
    if exc is not None:
        logger.error(msg, exc_info=True)
    else:
        logger.error(msg)
    return jsonify({"error": msg}), status_code


# ── Simple per-IP token bucket rate limiter ────────────────────────
class _RateLimiter:
    """Token bucket rate limiter. Thread-safe."""

    def __init__(self, rate: float = 10.0, burst: int = 30):
        self._rate = rate       # tokens per second
        self._burst = burst     # max bucket size
        self._buckets: dict = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            if key not in self._buckets:
                self._buckets[key] = [self._burst - 1, now]
                return True
            tokens, last = self._buckets[key]
            elapsed = now - last
            tokens = min(self._burst, tokens + elapsed * self._rate)
            self._buckets[key] = [tokens - 1, now]
            if tokens < 1:
                self._buckets[key][0] = 0
                return False
            return True

    def prune(self, max_age: float = 300):
        """Remove stale entries."""
        now = time.time()
        with self._lock:
            stale = [k for k, (_, t) in self._buckets.items() if now - t > max_age]
            for k in stale:
                del self._buckets[k]


def create_app() -> Flask:
    from config import CONFIG

    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    app.config["SECRET_KEY"] = os.urandom(24)
    app.config["MAX_CONTENT_LENGTH"] = CONFIG.get("pcap_max_upload_mb", 500) * 1024 * 1024

    # ── CSRF/Origin protection middleware ────────────────────────────
    @app.before_request
    def check_csrf_origin():
        """
        Check Origin/Referer headers for state-changing requests (POST/PUT/DELETE/PATCH).
        Skips GET and SSE endpoints.
        Returns 403 JSON error if origin doesn't match server host.
        """
        # Only apply to state-changing methods
        if flask_request.method not in ('POST', 'PUT', 'DELETE', 'PATCH'):
            return None

        # Skip SSE stream endpoint (GET streaming)
        if flask_request.path == "/api/stream":
            return None

        # Get the expected origin (scheme + netloc from the request Host header)
        host = flask_request.headers.get('Host', 'localhost')
        # Determine scheme - check X-Forwarded-Proto for proxy scenarios,
        # fall back to request scheme (respects actual protocol in use)
        scheme = flask_request.headers.get('X-Forwarded-Proto', flask_request.scheme)
        expected_origin = f"{scheme}://{host}"

        # Try Origin header first (browsers send this for cross-origin requests)
        origin = flask_request.headers.get('Origin', '')

        # Fall back to Referer header if Origin is missing
        if not origin:
            referer = flask_request.headers.get('Referer', '')
            if referer:
                # Extract origin from Referer URL (scheme://host:port)
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(referer)
                    origin = f"{parsed.scheme}://{parsed.netloc}"
                except Exception as e:
                    logger.warning(f"Failed to parse Referer header: {e}")
                    origin = None

        # If both Origin and Referer are missing/invalid, reject the request
        if not origin:
            logger.warning(
                f"CSRF: Rejected {flask_request.method} {flask_request.path} "
                f"from {flask_request.remote_addr} — no Origin or valid Referer header"
            )
            return jsonify({
                "error": "CSRF protection: Origin or Referer header required for state-changing requests"
            }), 403

        # Check if origin matches expected origin
        if origin != expected_origin:
            logger.warning(
                f"CSRF: Rejected {flask_request.method} {flask_request.path} "
                f"from origin={origin} (expected {expected_origin})"
            )
            return jsonify({
                "error": "CSRF protection: Origin mismatch"
            }), 403

        return None

    logger.info("CSRF/Origin protection enabled for state-changing requests")

    # ── Request ID for log correlation ────────────────────────────
    import uuid as _uuid

    @app.before_request
    def attach_request_id():
        """Generate a short request ID for log correlation.
        Available as flask_request.request_id in handlers."""
        flask_request.request_id = _uuid.uuid4().hex[:8]

    @app.after_request
    def add_request_id_header(response):
        """Echo request ID in response header for client-side debugging."""
        rid = getattr(flask_request, 'request_id', None)
        if rid:
            response.headers['X-Request-Id'] = rid
        return response

    # ── Security headers ──────────────────────────────────────────
    @app.after_request
    def set_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'"
        response.headers['Server'] = 'Aegis-6'
        return response

    # ── JSON body size limit (separate from PCAP upload limit) ────
    _json_max_bytes = CONFIG.get("api_json_max_kb", 256) * 1024  # 256 KB default

    @app.before_request
    def check_json_body_size():
        """Reject oversized JSON bodies to prevent memory-exhaustion DoS.
        PCAP upload uses multipart/form-data so this doesn't affect it."""
        ct = flask_request.content_type or ""
        if "application/json" in ct:
            cl = flask_request.content_length
            if cl and cl > _json_max_bytes:
                return jsonify({"error": "Request body too large"}), 413

    # ── Rate limiting ──────────────────────────────────────────────
    rate_limit = CONFIG.get("api_rate_limit", 10)  # requests/sec per IP
    rate_burst = CONFIG.get("api_rate_burst", 30)   # burst allowance
    if rate_limit > 0:
        _limiter = _RateLimiter(rate=rate_limit, burst=rate_burst)
        _prune_counter = [0]  # mutable counter for periodic pruning

        @app.before_request
        def check_rate_limit():
            # Don't rate-limit SSE stream, static assets, or tile requests
            p = flask_request.path
            if (p == "/api/stream"
                    or p == "/"
                    or p.startswith("/assets/")
                    or p.startswith("/api/tiles/")):
                return None
            ip = flask_request.remote_addr or "unknown"
            # Prune stale buckets every ~500 requests to bound memory
            _prune_counter[0] += 1
            if _prune_counter[0] >= 500:
                _prune_counter[0] = 0
                _limiter.prune(max_age=300)
            if not _limiter.allow(ip):
                return jsonify({"error": "Rate limit exceeded"}), 429

        logger.info(f"API rate limiting enabled: {rate_limit}/s burst={rate_burst}")

    # ── Optional API key authentication ──────────────────────────
    # Set api_key in aegis6.yaml to require authentication.
    # Without it, the API is open (suitable for localhost-only use).
    api_key = CONFIG.get("api_key", "")

    if not api_key:
        logger.warning(
            "⚠  NO API KEY CONFIGURED — API is unauthenticated! "
            "Set 'api_key' in aegis6.yaml for production deployments."
        )

    if api_key:
        @app.before_request
        def check_api_key():
            # Allow static assets and the dashboard itself without auth
            if (flask_request.path == "/"
                    or flask_request.path.startswith("/assets/")
                    or flask_request.path.endswith(".css")
                    or flask_request.path.endswith(".js")
                    or flask_request.path.endswith(".png")
                    or flask_request.path.endswith(".ico")):
                return None
            key = flask_request.headers.get("X-API-Key", "")
            if flask_request.path == "/api/stream":
                key = (
                    key
                    or flask_request.args.get("key", "")
                    or flask_request.headers.get("Last-Event-ID", "")
                )
            if not hmac.compare_digest(key, api_key):
                return jsonify({"error": "Unauthorized. Provide X-API-Key header."}), 401

        logger.info("API key authentication enabled")

    # Register REST API routes
    from web.routes import register_routes
    register_routes(app)

    # Register dashboard template route
    from web.dashboard import register_dashboard
    register_dashboard(app)

    # Register SSE stream endpoint
    from web.events import register_sse
    register_sse(app)

    # Mesh visualization API (optional add-on)
    try:
        from web.mesh_viz import register_mesh_viz
        register_mesh_viz(app)
    except Exception as e:
        _mesh_viz_err = str(e)
        logger.warning(f"Mesh viz add-on failed to load: {_mesh_viz_err}")
        # Fallback status endpoint so the UI knows it's unavailable
        from flask import jsonify as _jf

        @app.route("/api/mesh/viz/status", methods=["GET"])
        def mesh_viz_status_fallback():
            return _jf({"installed": False, "available": False,
                         "reason": f"Module failed to load: {_mesh_viz_err}"})

    # ── Tile cache routes (offline map support) ─────────────────────
    from flask import Response as _Resp, request as _req
    from tile_cache import (serve_tile, start_download, cancel_download,
                            get_download_progress, cache_stats, clear_cache,
                            estimate_tile_count)

    # 256x256 dark tile (#1a1b2e) — returned for uncached tiles so the map
    # looks uniform dark instead of showing a patchwork of loaded/missing tiles.
    import base64 as _b64
    _EMPTY_TILE = _b64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAQAAAAEACAIAAADTED8xAAACAElEQVR42u3TQQ0AAAjE"
        "sNMBHvAvjzcaaFIFS5bqgbciAQYAA4ABwABgADAAGAAMAAYAA4ABwABgADAAGAAMAAYA"
        "A4ABwABgADAAGAAMAAYAA4ABwABgADAAGAAMAAYAA4ABwABgADAAGAAMAAYAA4ABwABg"
        "ADAAGIAKGAAMAAYAA4ABwABgADAAGAAMAAYAA4ABwABgADAAGAAMAAYAA4ABwABgADAA"
        "GAAMAAYAA4ABwABgADAAGAAMAAYAA4ABwABgADAAGAAMAAYAA4ABwABgADAAGAAMAAbA"
        "AGAAMAAYAAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAY"
        "AAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAGUAEDgAHA"
        "AGAAMAAYAAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAY"
        "AAwABgADgAHAAGAAMAAYAAwABgADgAHAAGAAMAAYAAwABgADgAHAABgADAAGAAOAAcAA"
        "YAAwABgADAAGAAOAAcAAYAAwABgADAAGAAOAAcAAYAAwABgADAAGAAOAAcAAYAAwABgAD"
        "AAGAAOAAcAAYAAwABgADAAGAAOAAcAAYAAwAFwL6SsFzinR9FYAAAAASUVORK5CYII="
    )

    @app.route("/api/tiles/<int:z>/<int:x>/<int:y>.png")
    def api_tile(z, x, y):
        """Serve map tile — cached first, online fallback, transparent placeholder."""
        # z/x/y are already validated as ints by Flask routing
        if z < 0 or z > 20 or x < 0 or y < 0:
            return _Resp(b"", status=400)
        data = serve_tile(z, x, y)
        if data:
            return _Resp(data, content_type="image/png",
                         headers={"Cache-Control": "public, max-age=86400"})
        # Return transparent tile so Leaflet doesn't fire tileerror
        return _Resp(_EMPTY_TILE, content_type="image/png",
                     headers={"Cache-Control": "public, max-age=300"})

    @app.route("/api/tiles/download", methods=["POST"])
    def api_tile_download():
        """Start downloading tiles for an area. Body: {lat, lon, radius_km?}"""
        body = _req.get_json(silent=True) or {}
        lat = body.get("lat")
        lon = body.get("lon")
        if lat is None or lon is None:
            return jsonify({"error": "lat and lon required"}), 400
        try:
            lat, lon = float(lat), float(lon)
        except (TypeError, ValueError):
            return jsonify({"error": "lat/lon must be numbers"}), 400
        radius = min(float(body.get("radius_km", 1.0)), 5.0)
        result = start_download(lat, lon, radius)
        status = 409 if "error" in result else 200
        return jsonify(result), status

    @app.route("/api/tiles/download", methods=["DELETE"])
    def api_tile_download_cancel():
        """Cancel in-progress tile download."""
        return jsonify(cancel_download())

    @app.route("/api/tiles/progress")
    def api_tile_progress():
        """Get tile download progress."""
        return jsonify(get_download_progress())

    @app.route("/api/tiles/stats")
    def api_tile_stats():
        """Get tile cache statistics."""
        return jsonify(cache_stats())

    @app.route("/api/tiles/estimate", methods=["POST"])
    def api_tile_estimate():
        """Estimate download size. Body: {lat, lon, radius_km?}"""
        body = _req.get_json(silent=True) or {}
        lat = body.get("lat")
        lon = body.get("lon")
        if lat is None or lon is None:
            return jsonify({"error": "lat and lon required"}), 400
        try:
            lat, lon = float(lat), float(lon)
        except (TypeError, ValueError):
            return jsonify({"error": "lat/lon must be numbers"}), 400
        radius = min(float(body.get("radius_km", 1.0)), 5.0)
        return jsonify(estimate_tile_count(lat, lon, radius))

    @app.route("/api/tiles/cache", methods=["DELETE"])
    def api_tile_clear():
        """Clear the tile cache."""
        return jsonify(clear_cache())

    logger.info("Web app created with SSE support")
    return app
