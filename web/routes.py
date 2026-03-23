"""
Aegis-6 Web API Routes — thin delegation layer.

All routes are organized into domain-specific modules:
  routes_core.py    — health, devices, signals, alerts, GPS, probes, risk, rules, chains
  routes_system.py  — hardware, setup, monitor, BLE, OUI, antenna, diagnostics, PCAP, export
  routes_engines.py — autoencoder, adversarial, RSN, deauth, cross-protocol, zones, hunt, identity, alert lifecycle
  routes_ops.py     — notes, auth, agent, reports, actions, baselines, missions, btrpa, IRK, airsnitch, device detail
"""
import logging

logger = logging.getLogger("aegis6.routes")


def register_routes(app):
    """Register all API routes on the Flask app."""
    from web.routes_core import register_core_routes
    from web.routes_system import register_system_routes
    from web.routes_engines import register_engine_routes
    from web.routes_ops import register_ops_routes

    register_core_routes(app)
    register_system_routes(app)
    register_engine_routes(app)
    register_ops_routes(app)

    logger.info("All route groups registered")
