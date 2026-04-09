"""
Aegis-6 Dashboard — Serves React SPA from the Vite build output.
"""
import os
from flask import send_from_directory
from web.responses import json_error


def register_dashboard(app):
    build_dir = os.path.join(os.path.dirname(__file__), "frontend", "dist")

    if not os.path.isdir(build_dir):
        import logging
        logging.getLogger(__name__).warning(
            "React build not found at %s — run 'npm run build' in web/frontend/",
            build_dir,
        )

    @app.route("/")
    def dashboard():
        if not os.path.isdir(build_dir):
            return json_error("UI not built. Run: cd web/frontend && npm run build", 503)
        resp = send_from_directory(build_dir, "index.html")
        resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        return resp

    @app.route("/assets/<path:filename>")
    def dashboard_assets(filename):
        return send_from_directory(os.path.join(build_dir, "assets"), filename)
