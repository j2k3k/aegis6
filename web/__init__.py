"""
Aegis-6 Web Application Factory
Flask + Server-Sent Events for real-time dashboard updates.
"""
import os
import logging
from flask import Flask

logger = logging.getLogger("aegis6.web")


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(__file__), "templates"),
        static_folder=os.path.join(os.path.dirname(__file__), "static"),
    )
    app.config["JSON_SORT_KEYS"] = False
    app.config["SECRET_KEY"] = os.urandom(24)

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
            return _jf({"installed": False, "available": False,
                         "reason": f"Module failed to load: {e}"})

    logger.info("Web app created with SSE support")
    return app