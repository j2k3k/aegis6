"""
Aegis-6 Engine Routes — split into domain-specific sub-modules.

Backward-compatible: `from web.routes_engines import register_engine_routes` still works.
"""

from web.routes_engines.detection import register_detection_routes
from web.routes_engines.protocols import register_protocol_routes
from web.routes_engines.channels import register_channel_routes
from web.routes_engines.spatial import register_spatial_routes
from web.routes_engines.identity import register_identity_routes
from web.routes_engines.status import register_status_routes
from web.routes_engines.analytics import register_analytics_routes


def register_engine_routes(app):
    """All advanced detection engine API endpoints."""
    register_detection_routes(app)
    register_protocol_routes(app)
    register_channel_routes(app)
    register_spatial_routes(app)
    register_identity_routes(app)
    register_status_routes(app)
    register_analytics_routes(app)
