"""Security boundary tests — CSRF, API key, path traversal, SSRF, session, rate limit.

These tests exercise the actual attack surfaces:
  * CSRF Origin/Referer enforcement on state-changing methods
  * API key middleware (correct, wrong, missing)
  * Path traversal in PCAP / report download routes
  * SSRF guard on webhook URLs (private IPs, file://, javascript:)
  * Session cookie flags (HttpOnly, SameSite)
  * Agent stream concurrent rate limit
"""

import os
import pytest
from unittest.mock import patch, MagicMock

from state import state
from config import CONFIG

try:
    from flask import Flask
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False

pytestmark = pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")


# ──────────────────────────────────────────────────────────────────
#  Helpers
# ──────────────────────────────────────────────────────────────────

@pytest.fixture
def csrf_app():
    """Create the real Flask app via web.create_app() so CSRF middleware is registered."""
    from web import create_app
    # Ensure no API key, default web_host
    saved = {k: CONFIG.get(k) for k in ("api_key", "web_host", "web_port")}
    CONFIG["api_key"] = ""
    CONFIG["web_host"] = "127.0.0.1"
    CONFIG["web_port"] = 5000
    try:
        app = create_app()
        app.config["TESTING"] = True
        # Add a trivial state-changing endpoint so we have a target
        @app.route("/api/test/csrf", methods=["POST"])
        def _csrf_target():
            return {"ok": True}
        client = app.test_client()
        yield client
    finally:
        for k, v in saved.items():
            if v is not None:
                CONFIG[k] = v


# ──────────────────────────────────────────────────────────────────
#  CSRF protection
# ──────────────────────────────────────────────────────────────────

class TestCSRFProtection:
    def test_post_without_origin_or_referer_rejected(self, csrf_app):
        """State-changing POST with no Origin/Referer → 403."""
        resp = csrf_app.post("/api/test/csrf")
        assert resp.status_code == 403
        assert b"CSRF" in resp.data or b"Origin" in resp.data

    def test_post_with_untrusted_origin_rejected(self, csrf_app):
        """POST with origin not in trusted set → 403."""
        resp = csrf_app.post("/api/test/csrf", headers={"Origin": "http://evil.com"})
        assert resp.status_code == 403

    def test_post_with_trusted_origin_allowed(self, csrf_app):
        resp = csrf_app.post("/api/test/csrf",
                              headers={"Origin": "http://localhost"})
        assert resp.status_code == 200

    def test_post_with_referer_fallback(self, csrf_app):
        """If Origin missing, Referer is parsed and checked."""
        resp = csrf_app.post("/api/test/csrf",
                              headers={"Referer": "http://localhost/dashboard"})
        assert resp.status_code == 200

    def test_post_with_malformed_referer_rejected(self, csrf_app):
        """Bogus Referer → 403 (not 500)."""
        resp = csrf_app.post("/api/test/csrf", headers={"Referer": "not://a/url"})
        # Either parsed scheme is not in trusted set → 403
        assert resp.status_code == 403

    def test_get_no_csrf_check(self, csrf_app):
        """GET requests skip CSRF entirely."""
        # Use a real GET endpoint or just any path — GETs should pass CSRF
        resp = csrf_app.get("/api/test/csrf")  # method not allowed but not 403
        assert resp.status_code != 403

    def test_put_delete_patch_also_checked(self, csrf_app):
        """PUT, DELETE, PATCH must also enforce CSRF."""
        for method in ("put", "delete", "patch"):
            resp = getattr(csrf_app, method)("/api/test/csrf")
            assert resp.status_code in (403, 405)  # 405 if route doesn't accept method

    def test_login_endpoint_exempt(self, csrf_app):
        """Login endpoint is intentionally CSRF-exempt."""
        # Even without Origin, this path is in the exempt list
        resp = csrf_app.post("/api/auth/login", json={"password": "wrong"})
        assert resp.status_code != 403  # Could be 401, 400, 200 — but NOT CSRF-rejected


# ──────────────────────────────────────────────────────────────────
#  API key middleware
# ──────────────────────────────────────────────────────────────────

class TestApiKeyMiddleware:
    def test_correct_api_key_bypasses_csrf(self):
        """Valid X-API-Key allows POST without Origin."""
        from web import create_app
        saved = CONFIG.get("api_key")
        CONFIG["api_key"] = "secret-test-key"
        try:
            app = create_app()
            @app.route("/api/test/auth", methods=["POST"])
            def _t():
                return {"ok": True}
            client = app.test_client()

            # No Origin header — would normally fail CSRF
            resp = client.post("/api/test/auth",
                               headers={"X-API-Key": "secret-test-key"})
            assert resp.status_code == 200
        finally:
            if saved is not None:
                CONFIG["api_key"] = saved
            else:
                CONFIG.pop("api_key", None)

    def test_wrong_api_key_blocked_by_csrf(self):
        from web import create_app
        saved = CONFIG.get("api_key")
        CONFIG["api_key"] = "secret-test-key"
        try:
            app = create_app()
            @app.route("/api/test/auth", methods=["POST"])
            def _t():
                return {"ok": True}
            client = app.test_client()
            # Wrong key + no origin → CSRF reject
            resp = client.post("/api/test/auth", headers={"X-API-Key": "wrong-key"})
            assert resp.status_code == 403
        finally:
            if saved is not None:
                CONFIG["api_key"] = saved
            else:
                CONFIG.pop("api_key", None)

    def test_empty_configured_key_does_not_bypass(self):
        """Empty configured api_key must NOT match an empty header (or any header)."""
        from web import create_app
        saved = CONFIG.get("api_key")
        CONFIG["api_key"] = ""
        try:
            app = create_app()
            @app.route("/api/test/empty", methods=["POST"])
            def _t():
                return {"ok": True}
            client = app.test_client()
            # Empty header — should not bypass
            resp = client.post("/api/test/empty", headers={"X-API-Key": ""})
            assert resp.status_code == 403
            # Even a non-empty header shouldn't match empty config
            resp = client.post("/api/test/empty", headers={"X-API-Key": "anything"})
            assert resp.status_code == 403
        finally:
            if saved is not None:
                CONFIG["api_key"] = saved


# ──────────────────────────────────────────────────────────────────
#  Path traversal — report download
# ──────────────────────────────────────────────────────────────────

class TestReportPathTraversal:
    @pytest.fixture
    def reports_app(self, tmp_path):
        from web.routes_ops_reports import register_reports_routes
        # Create a fake reports dir + one valid file
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        valid = reports_dir / "valid.html"
        valid.write_text("<html>ok</html>")
        # Outside the reports dir
        sensitive = tmp_path / "passwd"
        sensitive.write_text("root:x:0:0::")

        saved = CONFIG.get("reports_dir")
        CONFIG["reports_dir"] = str(reports_dir)
        try:
            app = Flask(__name__)
            register_reports_routes(app)
            yield app.test_client(), str(reports_dir), str(sensitive)
        finally:
            if saved is not None:
                CONFIG["reports_dir"] = saved

    def test_dotdot_traversal_blocked(self, reports_app):
        client, _, _ = reports_app
        # ../ stripped by os.path.basename()
        resp = client.get("/api/reports/../../etc/passwd")
        # Either 404 (basename neutralized) or 400 (rejected)
        assert resp.status_code in (400, 404)

    def test_absolute_path_blocked(self, reports_app):
        client, _, _ = reports_app
        resp = client.get("/api/reports//etc/passwd")
        assert resp.status_code in (400, 404)

    def test_non_html_extension_rejected(self, reports_app):
        client, _, _ = reports_app
        resp = client.get("/api/reports/secret.txt")
        assert resp.status_code == 400

    def test_valid_filename_works(self, reports_app):
        client, reports_dir, _ = reports_app
        resp = client.get("/api/reports/valid.html")
        assert resp.status_code == 200

    def test_nonexistent_html_returns_404(self, reports_app):
        client, _, _ = reports_app
        resp = client.get("/api/reports/nope.html")
        assert resp.status_code == 404

    def test_symlink_blocked(self, reports_app, tmp_path):
        """Symlinks pointing outside reports_dir are rejected."""
        client, reports_dir, sensitive = reports_app
        try:
            symlink = os.path.join(reports_dir, "link.html")
            os.symlink(sensitive, symlink)
        except (OSError, NotImplementedError):
            pytest.skip("symlink not supported")
        try:
            resp = client.get("/api/reports/link.html")
            # Symlinks resolving outside reports_dir are rejected with 400
            # (path traversal protection catches them before file-not-found)
            assert resp.status_code == 400
        finally:
            try:
                os.unlink(symlink)
            except OSError:
                pass


# ──────────────────────────────────────────────────────────────────
#  SSRF guard on webhooks
# ──────────────────────────────────────────────────────────────────

class TestWebhookSSRF:
    def test_localhost_blocked(self):
        from notifications import send_webhook
        with patch("notifications._ensure_webhook_thread") as mock_thread:
            with patch("notifications._webhook_queue") as mock_queue:
                send_webhook("TEST", "aa:bb", "HIGH", "details",
                              {"alert_webhook": "http://localhost/hook"})
                mock_queue.put_nowait.assert_not_called()

    def test_127_0_0_1_blocked(self):
        from notifications import send_webhook
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue") as mock_queue:
                send_webhook("TEST", "aa:bb", "HIGH", "details",
                              {"alert_webhook": "http://127.0.0.1:8080/hook"})
                mock_queue.put_nowait.assert_not_called()

    def test_link_local_blocked(self):
        from notifications import send_webhook
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue") as mock_queue:
                send_webhook("TEST", "aa:bb", "HIGH", "details",
                              {"alert_webhook": "http://169.254.169.254/hook"})
                mock_queue.put_nowait.assert_not_called()

    def test_file_scheme_blocked(self):
        from notifications import send_webhook
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue") as mock_queue:
                send_webhook("TEST", "aa:bb", "HIGH", "details",
                              {"alert_webhook": "file:///etc/passwd"})
                mock_queue.put_nowait.assert_not_called()

    def test_javascript_scheme_blocked(self):
        from notifications import send_webhook
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue") as mock_queue:
                send_webhook("TEST", "aa:bb", "HIGH", "details",
                              {"alert_webhook": "javascript:alert(1)"})
                mock_queue.put_nowait.assert_not_called()

    def test_https_public_allowed(self):
        from notifications import send_webhook
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue") as mock_queue:
                send_webhook("TEST", "aa:bb", "HIGH", "details",
                              {"alert_webhook": "https://hooks.example.com/abc"})
                mock_queue.put_nowait.assert_called_once()

    def test_no_url_silent(self):
        from notifications import send_webhook
        with patch("notifications._webhook_queue") as mock_queue:
            send_webhook("TEST", "aa:bb", "HIGH", "details", {})
            mock_queue.put_nowait.assert_not_called()


# ──────────────────────────────────────────────────────────────────
#  Session cookie hardening
# ──────────────────────────────────────────────────────────────────

class TestSessionCookieFlags:
    def test_httponly_set(self):
        from web import create_app
        app = create_app()
        assert app.config.get("SESSION_COOKIE_HTTPONLY") is True

    def test_samesite_strict(self):
        from web import create_app
        app = create_app()
        assert app.config.get("SESSION_COOKIE_SAMESITE") == "Strict"

    def test_max_content_length_capped(self):
        from web import create_app
        app = create_app()
        # MAX_CONTENT_LENGTH should exist (anti-DoS for uploads)
        assert app.config.get("MAX_CONTENT_LENGTH") is not None
        assert app.config.get("MAX_CONTENT_LENGTH") > 0

    def test_session_secure_when_tls(self):
        from web import create_app
        saved = CONFIG.get("tls_enabled")
        CONFIG["tls_enabled"] = True
        try:
            app = create_app()
            assert app.config.get("SESSION_COOKIE_SECURE") is True
        finally:
            if saved is not None:
                CONFIG["tls_enabled"] = saved
            else:
                CONFIG.pop("tls_enabled", None)


# ──────────────────────────────────────────────────────────────────
#  Agent stream rate limit
# ──────────────────────────────────────────────────────────────────

class TestAgentStreamRateLimit:
    @pytest.fixture
    def stream_app(self):
        """App that wires the real agent_chat_stream — agent is read from state."""
        from web.routes_agent import agent_chat_stream
        mock_agent = MagicMock(available=True)
        mock_agent._client = MagicMock()
        mock_agent._model = "test"
        mock_agent._chat_history = []
        mock_agent._lock = MagicMock()
        # require_engine reads from state, so patch state.agent
        with patch.object(state, "agent", mock_agent):
            app = Flask(__name__)
            app.config["TESTING"] = True
            app.add_url_rule("/api/agent/stream", "stream", agent_chat_stream, methods=["POST"])
            yield app.test_client(), mock_agent

    def test_concurrent_stream_limit_enforced(self, stream_app):
        """agent_chat_stream rejects requests above MAX_CONCURRENT_AGENT_STREAMS per IP."""
        from web.routes_agent import (
            MAX_CONCURRENT_AGENT_STREAMS, _stream_lock, _agent_stream_counts,
        )
        client, _ = stream_app

        # Pre-fill the counter to the cap
        with _stream_lock:
            _agent_stream_counts["192.0.2.99"] = MAX_CONCURRENT_AGENT_STREAMS

        try:
            resp = client.post(
                "/api/agent/stream",
                json={"message": "hi"},
                environ_base={"REMOTE_ADDR": "192.0.2.99"},
            )
            assert resp.status_code == 429
        finally:
            with _stream_lock:
                _agent_stream_counts.pop("192.0.2.99", None)

    def test_message_required(self, stream_app):
        """Agent stream rejects requests with empty/missing message."""
        client, _ = stream_app
        resp = client.post("/api/agent/stream", json={})
        assert resp.status_code == 400

    def test_unavailable_agent_returns_503(self):
        """If agent.available is False, returns 503."""
        from web.routes_agent import agent_chat_stream
        mock_agent = MagicMock(available=False)
        with patch.object(state, "agent", mock_agent):
            app = Flask(__name__)
            app.config["TESTING"] = True
            app.add_url_rule("/api/agent/stream", "stream", agent_chat_stream, methods=["POST"])
            client = app.test_client()
            resp = client.post("/api/agent/stream", json={"message": "hi"})
            assert resp.status_code == 503
