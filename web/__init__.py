"""
Aegis-6 Web Application Factory
"""
from flask import Flask
from web.routes import register_routes
from web.dashboard import register_dashboard


def create_app() -> Flask:
    app = Flask(__name__)
    app.config['JSON_SORT_KEYS'] = False
    register_routes(app)
    register_dashboard(app)
    return app