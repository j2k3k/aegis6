"""Flask app factory with SSE, CSRF protection, and rate limiting."""
import os
import hashlib
import hmac
import time
import secrets
import threading
import logging
from flask import Flask, request as flask_request, jsonify, session

logger = logging.getLogger(__name__)


class _RateLimiter:
    """Token bucket rate limiter (thread-safe)."""

    def __init__(self, rate: float = 10.0, burst: int = 30):
        self._rate = rate
        self._burst = burst
        self._buckets: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            if key not in self._buckets:
                self._buckets[key] = [self._burst - 1, now]
                return True
            tokens, last = self._buckets[key]
            tokens = min(self._burst, tokens + (now - last) * self._rate)
            self._buckets[key] = [max(tokens - 1, 0), now]
            return tokens >= 1

    def prune(self, max_age: float = 300):
        """Remove stale entries."""
        now = time.time()
        with self._lock:
            for k in [k for k, (_, t) in self._buckets.items() if now - t > max_age]:
                del self._buckets[k]


def create_app() -> Flask:
    from config import CONFIG, _get_key_file_path
    from web.responses import json_error

    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    # Session secret key (persistent across restarts). If the existing file is
    # unreadable (e.g. broken ACL), fall back to an ephemeral in-memory secret
    # so the app still boots — this is the same behavior as first-run.
    secret_path = os.path.join(os.path.dirname(_get_key_file_path()), "session_secret")
    app.config["SECRET_KEY"] = None  # placeholder until resolved below
    if os.path.exists(secret_path):
        try:
            with open(secret_path, "r") as f:
                app.config["SECRET_KEY"] = f.read().strip()
        except (OSError, PermissionError) as e:
            logger.warning(f"Cannot read session_secret at {secret_path}: {e}; using ephemeral key")
            app.config["SECRET_KEY"] = secrets.token_hex(32)
    if not app.config["SECRET_KEY"]:
        sk = secrets.token_hex(32)
        try:
            os.makedirs(os.path.dirname(secret_path), exist_ok=True)
            with open(secret_path, "w") as f:
                f.write(sk)
            try:
                os.chmod(secret_path, 0o600)
            except OSError:
                pass
        except (OSError, PermissionError) as e:
            logger.warning(f"Cannot write session_secret at {secret_path}: {e}; using ephemeral key")
        app.config["SECRET_KEY"] = sk

    app.config.update({
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
        "MAX_CONTENT_LENGTH": CONFIG.get("pcap_max_upload_mb", 500) * 1024 * 1024,
    })
    if CONFIG.get("tls_enabled") or CONFIG.get("behind_tls_proxy"):
        app.config["SESSION_COOKIE_SECURE"] = True

    # CSRF/Origin protection middleware
    _bind_host = CONFIG.get("web_host", "127.0.0.1")
    _bind_port = CONFIG.get("web_port", 5000)
    _csrf_trusted_origins = {
        f"http://{_bind_host}:{_bind_port}",
        f"http://localhost:{_bind_port}",
        f"http://127.0.0.1:{_bind_port}",
        "http://localhost",
        "http://127.0.0.1",
    }

    if _bind_host in ("0.0.0.0", "::"):
        _origins_before = len(_csrf_trusted_origins)
        try:
            import socket
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_UNSPEC, socket.SOCK_STREAM):
                # info[4] is sockaddr tuple; [0] is always the host address string
                # (getaddrinfo returns str for AF_INET and AF_INET6 addresses)
                raw_ip = info[4][0]
                if not isinstance(raw_ip, str):
                    continue
                ip: str = raw_ip
                if ip not in ("127.0.0.1", "::1") and not ip.startswith(("fe80:", "169.254.")):
                    _csrf_trusted_origins.add(f"http://{ip}:{_bind_port}")
        except Exception as e:
            logger.warning(f"CSRF: Could not auto-detect LAN IPs: {e}")
        try:
            import subprocess
            result = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2)
            if result.returncode == 0:
                _csrf_trusted_origins.update(f"http://{ip}:{_bind_port}" for ip in result.stdout.strip().split())
        except Exception as e:
            logger.debug(f"Failed to resolve local IPs for CSRF origins: {e}")
        # Fallback: enumerate IPs from all network interfaces via ip(8)
        try:
            import subprocess as _sp_csrf
            result = _sp_csrf.run(
                ["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=2
            )
            if result.returncode == 0:
                import re as _re_csrf
                for match in _re_csrf.finditer(r'inet\s+(\d+\.\d+\.\d+\.\d+)', result.stdout):
                    ip = match.group(1)
                    if ip != "127.0.0.1":
                        _csrf_trusted_origins.add(f"http://{ip}:{_bind_port}")
        except Exception as e:
            logger.debug(f"Failed to enumerate interface IPs for CSRF origins: {e}")

        # If every enumeration path failed, all LAN POSTs will 403 on the
        # CSRF origin check. Warn loudly so the operator can diagnose instead
        # of staring at a silent dashboard.
        if len(_csrf_trusted_origins) == _origins_before:
            logger.warning(
                "CSRF: Bound to %s but could not enumerate any LAN IPs. "
                "State-changing requests from other hosts will be rejected. "
                "Set web_host to a specific IP or add origins manually if needed.",
                _bind_host,
            )

    logger.debug(f"CSRF trusted origins: {_csrf_trusted_origins}")

    @app.before_request
    def check_csrf_origin():
        """Check Origin/Referer for state-changing requests against trusted origins."""
        if flask_request.method not in ('POST', 'PUT', 'DELETE', 'PATCH'):
            return None
        if flask_request.path in ("/api/live/all", "/api/auth/login", "/api/auth/check"):
            return None
        header_key = flask_request.headers.get("X-API-Key", "")
        configured_key = str(CONFIG.get("api_key", ""))
        if header_key and configured_key and hmac.compare_digest(header_key, configured_key):
            return None

        origin: str | None = flask_request.headers.get('Origin', '')
        if not origin:
            referer = flask_request.headers.get('Referer', '')
            if referer:
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(referer)
                    origin = f"{parsed.scheme}://{parsed.netloc}"
                except Exception as e:
                    logger.warning(f"Failed to parse Referer: {e}")
                    origin = None

        if not origin:
            logger.warning(f"CSRF: Rejected {flask_request.method} {flask_request.path} from {flask_request.remote_addr} — no Origin/Referer")
            return json_error("CSRF protection: Origin or Referer required", 403)

        if origin not in _csrf_trusted_origins:
            logger.warning(f"CSRF: Rejected {flask_request.method} {flask_request.path} from origin={origin}")
            return json_error("CSRF protection: Origin mismatch", 403)

    logger.debug("CSRF protection enabled")

    # Request ID for log correlation
    import uuid as _uuid

    @app.before_request
    def attach_request_id():
        flask_request.request_id = _uuid.uuid4().hex[:8]  # type: ignore[attr-defined]

    @app.after_request
    def add_request_id_header(response):
        if rid := getattr(flask_request, 'request_id', None):
            response.headers['X-Request-Id'] = rid
        return response

    # Security headers
    @app.after_request
    def set_security_headers(response):
        response.headers.update({
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'",
            'Server': 'Aegis-6',
        })
        return response

    # JSON body size limit
    _json_max_bytes = CONFIG.get("api_json_max_kb", 256) * 1024

    @app.before_request
    def check_json_body_size():
        if "application/json" in (flask_request.content_type or ""):
            cl = flask_request.content_length
            if cl and cl > _json_max_bytes:
                return json_error("Request body too large", 413)

    # Rate limiting
    rate_limit = CONFIG.get("api_rate_limit", 10)
    rate_burst = CONFIG.get("api_rate_burst", 30)
    if rate_limit > 0:
        _limiter = _RateLimiter(rate=rate_limit, burst=rate_burst)
        _prune_counter = [0]

        @app.before_request
        def check_rate_limit():
            p = flask_request.path
            if p in ("/api/live/all", "/") or p.startswith("/assets/"):
                return None
            if p.startswith("/api/tiles/") and flask_request.method == "GET" and p.endswith(".png"):
                return None
            ip = flask_request.remote_addr or "unknown"
            _prune_counter[0] += 1
            if _prune_counter[0] >= 500:
                _prune_counter[0] = 0
                _limiter.prune(max_age=300)
            if not _limiter.allow(ip):
                return json_error("Rate limit exceeded", 429)

        logger.debug(f"API rate limiting: {rate_limit}/s burst={rate_burst}")

    # Authentication
    api_key = CONFIG.get("api_key", "")
    if not api_key:
        logger.warning("⚠ NO API KEY — API is unauthenticated! Set 'api_key' in aegis6.yaml for production.")

    @app.route("/api/auth/login", methods=["POST"])
    def api_auth_login():
        """Validate API key and set session cookie."""
        current_key = CONFIG.get("api_key", "")
        if not current_key:
            return json_error("Authentication not configured", 400)
        provided = (flask_request.get_json(silent=True) or {}).get("key", "")
        if not provided or not hmac.compare_digest(provided, current_key):
            return json_error("Invalid API key", 401)
        session.clear()
        session.update({
            "authenticated": True,
            "session_id": secrets.token_hex(16),
            "key_fingerprint": hashlib.sha256(current_key.encode()).hexdigest()[:16],
        })
        return jsonify({"authenticated": True})

    @app.route("/api/auth/logout", methods=["POST"])
    def api_auth_logout():
        session.clear()
        return jsonify({"authenticated": False})

    @app.route("/api/auth/check", methods=["GET"])
    def api_auth_check():
        current_key = CONFIG.get("api_key", "")
        if not current_key:
            return jsonify({"auth_required": False, "authenticated": True})
        return jsonify({"auth_required": True, "authenticated": _is_authenticated()})

    @app.route("/api/auth/rotate", methods=["POST"])
    def api_auth_rotate():
        """Generate new API key, persist it, invalidate sessions."""
        from config import _generate_api_key, save_api_key
        new_key = _generate_api_key()
        save_api_key(new_key)
        CONFIG["api_key"] = new_key
        new_secret = secrets.token_hex(32)
        app.config["SECRET_KEY"] = new_secret
        with open(secret_path, "w") as f:
            f.write(new_secret)
        try:
            os.chmod(secret_path, 0o600)
        except OSError as e:
            logger.debug(f"Failed to set secret file permissions: {e}")
        session.clear()
        session.update({
            "authenticated": True,
            "session_id": secrets.token_hex(16),
            "key_fingerprint": hashlib.sha256(new_key.encode()).hexdigest()[:16],
        })
        logger.info("API key rotated — all sessions invalidated")
        try:
            from engines.audit_log import audit_log
            audit_log.log("AUTH", "KEY_ROTATED", operator=session.get("operator_name", ""), details="API key rotated, all sessions invalidated")
        except Exception:
            pass
        from config import _get_key_file_path
        return jsonify({"rotated": True, "key_file": str(_get_key_file_path())})

    @app.route("/api/auth/current_key", methods=["GET"])
    def api_auth_current_key():
        """Key readback removed for security — retrieve from key file on disk."""
        from config import _get_key_file_path
        return jsonify({"key": "***REDACTED***", "key_file": str(_get_key_file_path()), "message": "API key is no longer exposed via HTTP. Read it from the key file on disk."})

    def _is_authenticated():
        """Check X-API-Key header or session cookie (with key fingerprint validation)."""
        current_key = CONFIG.get("api_key", "")
        if not current_key:
            return True
        header_key = flask_request.headers.get("X-API-Key", "")
        if header_key and hmac.compare_digest(header_key, current_key):
            return True
        if session.get("authenticated"):
            key_fp = hashlib.sha256(current_key.encode()).hexdigest()[:16]
            if session.get("key_fingerprint") == key_fp:
                return True
            session.clear()
        return False

    if api_key:
        @app.before_request
        def check_api_key():
            path = flask_request.path
            if (path == "/" or path.startswith("/assets/") or path.endswith((".css", ".js", ".png", ".ico"))
                    or path in ("/api/auth/login", "/api/auth/check", "/api/health", "/api/infrastructure/needs-setup")):
                return None
            if not _is_authenticated():
                logger.warning("Auth rejected: %s %s from %s", flask_request.method, path, flask_request.remote_addr)
                return json_error("Unauthorized", 401)

        logger.debug("API authentication enabled")

    # Register routes
    from web.routes import register_routes
    from web.dashboard import register_dashboard
    from web.events import register_sse
    register_routes(app)
    register_dashboard(app)
    register_sse(app)

    # Mesh visualization (optional)
    try:
        from web.mesh_viz import register_mesh_viz
        register_mesh_viz(app)
    except Exception as e:
        logger.warning(f"Mesh viz failed to load: {e}")
        @app.route("/api/mesh/viz/status", methods=["GET"])
        def mesh_viz_status_fallback():
            return jsonify({"installed": False, "available": False})

    # Tile cache routes
    from flask import Response as _Resp, request as _req
    from tile_cache import (serve_tile, start_download, cancel_download,
                            get_download_progress, cache_stats, clear_cache, estimate_tile_count)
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
        """Serve map tile — cached first, online fallback, empty placeholder."""
        if not (0 <= z <= 20 and 0 <= x and 0 <= y):
            return _Resp(b"", status=400)
        data = serve_tile(z, x, y)
        if data:
            return _Resp(data, content_type="image/png", headers={"Cache-Control": "public, max-age=86400"})
        return _Resp(_EMPTY_TILE, content_type="image/png", headers={"Cache-Control": "public, max-age=300"})

    def _require_tile_confirm():
        """Check X-Confirm header for destructive tile operations."""
        if _req.headers.get("X-Confirm", "").lower() != "yes":
            return json_error("Destructive operation requires X-Confirm: yes header", 403)

    @app.route("/api/tiles/download", methods=["POST"])
    def api_tile_download():
        """Start downloading tiles. Body: {lat, lon, radius_km?}"""
        if denied := _require_tile_confirm():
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
        try:
            radius = min(float(body.get("radius_km", 1.0)), 5.0)
        except (TypeError, ValueError):
            return json_error("radius_km must be a number", 400)
        result = start_download(lat, lon, radius)
        return jsonify(result), (409 if "error" in result else 200)

    @app.route("/api/tiles/download", methods=["DELETE"])
    def api_tile_download_cancel():
        """Cancel in-progress tile download."""
        if denied := _require_tile_confirm():
            return denied
        return jsonify(cancel_download())

    @app.route("/api/tiles/progress")
    def api_tile_progress():
        return jsonify(get_download_progress())

    @app.route("/api/tiles/stats")
    def api_tile_stats():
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
        try:
            radius = min(float(body.get("radius_km", 1.0)), 5.0)
        except (TypeError, ValueError):
            return json_error("radius_km must be a number", 400)
        return jsonify(estimate_tile_count(lat, lon, radius))

    @app.route("/api/tiles/cache", methods=["DELETE"])
    def api_tile_clear():
        """Clear tile cache."""
        if denied := _require_tile_confirm():
            return denied
        return jsonify(clear_cache())

    logger.debug("Web app created")
    return app
