"""
Aegis-6 Web Application Factory
Flask + Flask-SocketIO for real-time dashboard updates.
"""
import os
import logging
from flask import Flask
from flask_socketio import SocketIO

logger = logging.getLogger("aegis6.web")

# Single SocketIO instance shared across modules
socketio = SocketIO()


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(__file__), "templates"),
        static_folder=os.path.join(os.path.dirname(__file__), "static"),
    )
    app.config["JSON_SORT_KEYS"] = False
    app.config["SECRET_KEY"] = os.urandom(24)

    # Register REST API routes (unchanged)
    from web.routes import register_routes
    register_routes(app)

    # Register dashboard template route
    from web.dashboard import register_dashboard
    register_dashboard(app)

    # Initialize SocketIO with the app
    # async_mode='threading' works with Waitress and Flask dev server
    socketio.init_app(app, async_mode="threading", cors_allowed_origins="*")

    # Register SocketIO event handlers
    from web.events import register_events
    register_events(socketio)

    logger.info("Web app created with SocketIO support")
    return app