"""
Aegis-6 Web Application Factory
Flask + Server-Sent Events for real-time dashboard updates.
"""
import os
import hashlib
import hmac
import time
import secrets
import threading
import logging
from flask import Flask, request as flask_request, jsonify, session

logger = logging.getLogger(__name__)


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
    from web.responses import json_error

    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    # Persistent secret key so sessions survive restarts
    from config import _get_key_file_path
    secret_path = os.path.join(os.path.dirname(_get_key_file_path()), "session_secret")
    if os.path.exists(secret_path):
        with open(secret_path, "r") as f:
            app.config["SECRET_KEY"] = f.read().strip()
    else:
        sk = secrets.token_hex(32)
        os.makedirs(os.path.dirname(secret_path), exist_ok=True)
        with open(secret_path, "w") as f:
            f.write(sk)
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass  # Windows doesn't support Unix permissions
        app.config["SECRET_KEY"] = sk
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    # Enable SECURE flag when TLS is configured or behind a TLS proxy
    if CONFIG.get("tls_enabled") or CONFIG.get("behind_tls_proxy"):
        app.config["SESSION_COOKIE_SECURE"] = True
    app.config["MAX_CONTENT_LENGTH"] = CONFIG.get("pcap_max_upload_mb", 500) * 1024 * 1024

    # ── CSRF/Origin protection middleware ────────────────────────────
    # Build trusted origins allowlist from config (never trust Host header)
    _bind_host = CONFIG.get("web_host", "127.0.0.1")
    _bind_port = CONFIG.get("web_port", 5000)
    _csrf_trusted_origins = set(CONFIG.get("csrf_trusted_origins", []))
    # Always trust the configured bind address + localhost
    _csrf_trusted_origins.add(f"http://{_bind_host}:{_bind_port}")
    _csrf_trusted_origins.add(f"http://localhost:{_bind_port}")
    _csrf_trusted_origins.add(f"http://127.0.0.1:{_bind_port}")
    _csrf_trusted_origins.add("http://localhost")
    _csrf_trusted_origins.add("http://127.0.0.1")
    # When binding to all interfaces, auto-trust the machine's real IPs
    # so the dashboard works from any device on the LAN without manual config
    if _bind_host in ("0.0.0.0", "::"):
        try:
            import socket
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
                ip = info[4][0]
                # Skip loopback, link-local (fe80::), and Docker (172.17.x)
                if (ip in ("127.0.0.1", "::1")
                        or ip.startswith("fe80:")
                        or ip.startswith("169.254.")):
                    continue
                _csrf_trusted_origins.add(f"http://{ip}:{_bind_port}")
        except Exception as e:
            logger.warning(f"CSRF: Could not auto-detect LAN IPs: {e}")
        # Also try netifaces-style fallback via /proc on Linux
        try:
            import subprocess
            result = subprocess.run(
                ["hostname", "-I"], capture_output=True, text=True, timeout=2
            )
            if result.returncode == 0:
                for ip in result.stdout.strip().split():
                    _csrf_trusted_origins.add(f"http://{ip}:{_bind_port}")
        except Exception:
            pass  # hostname -I not available (macOS, Windows)
    logger.debug(f"CSRF trusted origins: {_csrf_trusted_origins}")

    @app.before_request
    def check_csrf_origin():
        """
        Check Origin/Referer headers for state-changing requests (POST/PUT/DELETE/PATCH).
        Validates against a hardcoded allowlist — never trusts Host or X-Forwarded-Proto.
        """
        # Only apply to state-changing methods
        if flask_request.method not in ('POST', 'PUT', 'DELETE', 'PATCH'):
            return None

        # Skip SSE stream endpoint (GET streaming)
        if flask_request.path == "/api/stream":
            return None

        # API-key authenticated requests skip CSRF (not browser-originated)
        header_key = flask_request.headers.get("X-API-Key", "")
        current_key = CONFIG.get("api_key", "")
        if header_key and current_key and hmac.compare_digest(header_key, current_key):
            return None

        # Try Origin header first (browsers send this for cross-origin requests)
        origin = flask_request.headers.get('Origin', '')

        # Fall back to Referer header if Origin is missing
        if not origin:
            referer = flask_request.headers.get('Referer', '')
            if referer:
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
            return json_error("CSRF protection: Origin or Referer header required for state-changing requests", 403)

        # Validate against trusted origins allowlist (never trust Host header)
        if origin not in _csrf_trusted_origins:
            logger.warning(
                f"CSRF: Rejected {flask_request.method} {flask_request.path} "
                f"from origin={origin} (not in trusted origins)"
            )
            return json_error("CSRF protection: Origin mismatch", 403)

        return None

    logger.debug("CSRF/Origin protection enabled for state-changing requests")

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
                return json_error("Request body too large", 413)

    # ── Rate limiting ──────────────────────────────────────────────
    rate_limit = CONFIG.get("api_rate_limit", 10)  # requests/sec per IP
    rate_burst = CONFIG.get("api_rate_burst", 30)   # burst allowance
    if rate_limit > 0:
        _limiter = _RateLimiter(rate=rate_limit, burst=rate_burst)
        _prune_counter = [0]  # mutable counter for periodic pruning

        @app.before_request
        def check_rate_limit():
            # Don't rate-limit SSE stream, static assets, or read-only tile fetches.
            # State-changing tile routes (download, cache clear) ARE rate-limited.
            p = flask_request.path
            if (p == "/api/stream"
                    or p == "/"
                    or p.startswith("/assets/")):
                return None
            # Exempt only read-only tile serving (GET /api/tiles/<z>/<x>/<y>.png)
            if (p.startswith("/api/tiles/")
                    and flask_request.method == "GET"
                    and p.endswith(".png")):
                return None
            ip = flask_request.remote_addr or "unknown"
            # Prune stale buckets every ~500 requests to bound memory
            _prune_counter[0] += 1
            if _prune_counter[0] >= 500:
                _prune_counter[0] = 0
                _limiter.prune(max_age=300)
            if not _limiter.allow(ip):
                return json_error("Rate limit exceeded", 429)

        logger.debug(f"API rate limiting enabled: {rate_limit}/s burst={rate_burst}")

    # ── Optional API key authentication ──────────────────────────
    # ── Authentication middleware ──────────────────────────────────
    # Supports three auth methods (checked in order):
    #   1. X-API-Key header (for programmatic API access)
    #   2. Session cookie (for browser — set by POST /api/auth/login)
    #   3. Unauthenticated (only when no api_key configured)
    api_key = CONFIG.get("api_key", "")

    if not api_key:
        logger.warning(
            "⚠  NO API KEY CONFIGURED — API is unauthenticated! "
            "Set 'api_key' in aegis6.yaml for production deployments."
        )

    # Login / logout / key rotation routes (registered before the auth gate)
    @app.route("/api/auth/login", methods=["POST"])
    def api_auth_login():
        """Validate API key and set session cookie."""
        current_key = CONFIG.get("api_key", "")
        if not current_key:
            return json_error("Authentication not configured", 400)
        data = flask_request.get_json(silent=True) or {}
        provided = data.get("key", "")
        if not provided or not hmac.compare_digest(provided, current_key):
            return json_error("Invalid API key", 401)
        session.clear()
        session["authenticated"] = True
        session["session_id"] = secrets.token_hex(16)
        session["key_fingerprint"] = hashlib.sha256(current_key.encode()).hexdigest()[:16]
        return jsonify({"authenticated": True})

    @app.route("/api/auth/logout", methods=["POST"])
    def api_auth_logout():
        """Clear session cookie."""
        session.clear()
        return jsonify({"authenticated": False})

    @app.route("/api/auth/check", methods=["GET"])
    def api_auth_check():
        """Check if auth is required and whether current session is valid.
        Uses _is_authenticated() so stale sessions (wrong key fingerprint)
        are correctly reported as unauthenticated."""
        current_key = CONFIG.get("api_key", "")
        if not current_key:
            return jsonify({"auth_required": False, "authenticated": True})
        return jsonify({"auth_required": True, "authenticated": _is_authenticated()})

    @app.route("/api/auth/rotate", methods=["POST"])
    def api_auth_rotate():
        """Generate a new API key, persist it, and invalidate sessions."""
        from config import _generate_api_key, save_api_key
        new_key = _generate_api_key()
        save_api_key(new_key)
        CONFIG["api_key"] = new_key
        # Invalidate all browser sessions by rotating the Flask secret key
        new_secret = secrets.token_hex(32)
        app.config["SECRET_KEY"] = new_secret
        with open(secret_path, "w") as f:
            f.write(new_secret)
        try:
            os.chmod(secret_path, 0o600)
        except OSError as e:
            logger.debug(f"Failed to set secret file permissions: {e}")
        session.clear()
        session["authenticated"] = True
        session["session_id"] = secrets.token_hex(16)
        session["key_fingerprint"] = hashlib.sha256(new_key.encode()).hexdigest()[:16]
        logger.info("API key rotated — all previous sessions invalidated")
        return jsonify({"key": new_key})

    @app.route("/api/auth/current_key", methods=["GET"])
    def api_auth_current_key():
        """Return the current API key (only for authenticated sessions)."""
        return jsonify({"key": CONFIG.get("api_key", "")})

    def _is_authenticated():
        """Check if the current request is authenticated via header or session.
        Side effect: clears stale sessions whose key_fingerprint doesn't match
        the current API key (e.g. after key rotation or fresh install)."""
        current_key = CONFIG.get("api_key", "")
        if not current_key:
            return True
        # Check X-API-Key header
        header_key = flask_request.headers.get("X-API-Key", "")
        if header_key and hmac.compare_digest(header_key, current_key):
            return True
        # Check session cookie — must match the current API key's fingerprint
        # to invalidate stale sessions after key rotation or fresh install
        if session.get("authenticated"):
            key_fp = hashlib.sha256(current_key.encode()).hexdigest()[:16]
            if session.get("key_fingerprint") == key_fp:
                return True
            # Stale session from a different API key — clear it
            session.clear()
        return False

    if api_key:
        @app.before_request
        def check_api_key():
            # Allow static assets, the dashboard SPA, and auth endpoints
            path = flask_request.path
            if (path == "/"
                    or path.startswith("/assets/")
                    or path.endswith(".css")
                    or path.endswith(".js")
                    or path.endswith(".png")
                    or path.endswith(".ico")
                    or path in ("/api/auth/login", "/api/auth/check", "/api/health",
                            "/api/infrastructure/needs-setup")):
                return None
            if not _is_authenticated():
                logger.warning("Auth rejected: %s %s from %s",
                               flask_request.method, path, flask_request.remote_addr)
                return json_error("Unauthorized", 401)

        logger.debug("API key authentication enabled (header + session cookie)")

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
        logger.warning(f"Mesh viz add-on failed to load: {e}")
        # Fallback status endpoint so the UI knows it's unavailable
        from flask import jsonify as _jf

        @app.route("/api/mesh/viz/status", methods=["GET"])
        def mesh_viz_status_fallback():
            return _jf({"installed": False, "available": False})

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

    def _require_tile_confirm():
        """Check X-Confirm header for state-changing tile operations."""
        if _req.headers.get("X-Confirm", "").lower() != "yes":
            return json_error(
                "Destructive operation requires confirmation. Send X-Confirm: yes header.", 403)
        return None

    @app.route("/api/tiles/download", methods=["POST"])
    def api_tile_download():
        """Start downloading tiles for an area. Body: {lat, lon, radius_km?}"""
        denied = _require_tile_confirm()
        if denied:
            return denied
        body = _req.get_json(silent=True) or {}
        lat = body.get("lat")
        lon = body.get("lon")
        if lat is None or lon is None:
            return json_error("lat and lon required", 400)
        try:
            lat, lon = float(lat), float(lon)
        except (TypeError, ValueError):
            return json_error("lat/lon must be numbers", 400)
        radius = min(float(body.get("radius_km", 1.0)), 5.0)
        result = start_download(lat, lon, radius)
        status = 409 if "error" in result else 200
        return jsonify(result), status

    @app.route("/api/tiles/download", methods=["DELETE"])
    def api_tile_download_cancel():
        """Cancel in-progress tile download."""
        denied = _require_tile_confirm()
        if denied:
            return denied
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
            return json_error("lat and lon required", 400)
        try:
            lat, lon = float(lat), float(lon)
        except (TypeError, ValueError):
            return json_error("lat/lon must be numbers", 400)
        radius = min(float(body.get("radius_km", 1.0)), 5.0)
        return jsonify(estimate_tile_count(lat, lon, radius))

    @app.route("/api/tiles/cache", methods=["DELETE"])
    def api_tile_clear():
        """Clear the tile cache."""
        denied = _require_tile_confirm()
        if denied:
            return denied
        return jsonify(clear_cache())

    logger.debug("Web app created with SSE support")
    return app
