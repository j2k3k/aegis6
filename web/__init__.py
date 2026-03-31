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

        @app.before_request
        def check_rate_limit():
            # Don't rate-limit SSE stream or static assets
            if (flask_request.path == "/api/stream"
                    or flask_request.path == "/"
                    or flask_request.path.startswith("/assets/")):
                return None
            ip = flask_request.remote_addr or "unknown"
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
            # Header-only auth; SSE streams pass key via Last-Event-ID or header
            key = flask_request.headers.get("X-API-Key", "")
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

    logger.info("Web app created with SSE support")
    return app