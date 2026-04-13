"""
Aegis-6 Web API Routes — thin delegation layer.

All routes are organized into domain-specific modules:
  routes_core.py    — health, devices, signals, alerts, GPS, probes, risk, rules, chains
  routes_hardware.py — monitor, BLE, setup, antenna, service status, diagnostics, PCAP capture
  routes_oui.py     — OUI database, vendor classification, muting, tags, SSID muting
  routes_sensor.py  — PCAP replay, exports, monitored networks, channel survey
  routes_system.py  — infrastructure learning, thresholds, security posture, missions
  routes_engines/   — autoencoder, adversarial, RSN, deauth, cross-protocol, zones, hunt, identity, alert lifecycle (split by domain)
  routes_ops.py     — notes, auth, reports, actions, baselines, missions, btrpa, IRK, airsnitch, device detail
  routes_agent.py   — AI agent chat, streaming, situations, hunt advisor
  routes_investigations.py — investigation case files, evidence gathering, report generation
"""
import logging

logger = logging.getLogger(__name__)


def register_routes(app):
    """Register all API routes on the Flask app."""
    from web.routes_core import register_core_routes
    from web.routes_hardware import register_hardware_routes
    from web.routes_oui import register_oui_routes
    from web.routes_sensor import register_sensor_routes
    from web.routes_system import register_system_routes
    from web.routes_engines import register_engine_routes
    from web.routes_ops import register_ops_routes
    from web.routes_agent import register_agent_routes
    from web.routes_investigations import register_investigation_routes

    register_core_routes(app)
    register_hardware_routes(app)
    register_oui_routes(app)
    register_sensor_routes(app)
    register_system_routes(app)
    register_engine_routes(app)
    register_ops_routes(app)
    register_agent_routes(app)
    register_investigation_routes(app)

    logger.debug("All route groups registered")
