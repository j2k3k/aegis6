"""
Aegis-6 Dashboard — Serves React SPA or legacy template based on config.
"""
import os
from flask import render_template, send_from_directory
from config import CONFIG


def register_dashboard(app):
    frontend = CONFIG.get("ui_frontend", "kernelcon")
    build_dir = os.path.join(os.path.dirname(__file__), "frontend", "dist")

    if frontend == "kernelcon" and os.path.isdir(build_dir):
        @app.route("/")
        def dashboard():
            return send_from_directory(build_dir, "index.html")

        @app.route("/assets/<path:filename>")
        def dashboard_assets(filename):
            return send_from_directory(os.path.join(build_dir, "assets"), filename)
    else:
        @app.route("/")
        def dashboard():
            return render_template("index.html")
