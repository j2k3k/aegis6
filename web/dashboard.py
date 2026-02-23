"""
Aegis-6 Dashboard — Serves the Jinja2 template.
Replaces the old monolithic HTML string.
"""
from flask import render_template


def register_dashboard(app):
    @app.route("/")
    def dashboard():
        return render_template("index.html")