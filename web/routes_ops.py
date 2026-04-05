"""
Aegis-6 Operations Routes — Thin re-export layer.

This module serves as a backward-compatibility layer. All route implementations
have been split into focused submodules:
  - routes_ops_notes.py    - Mission notes CRUD
  - routes_ops_auth.py     - Auth and operator management
  - routes_ops_reports.py  - Report generation and listing
  - routes_ops_actions.py  - Device authorization, cleanup, reset, countermeasures
  - routes_ops_baselines.py - Baseline management
  - routes_ops_missions.py - Mission management
  - routes_ops_irk.py      - IRK and btrpa (Bluetooth) routes
  - routes_ops_airsnitch.py - AirSnitch state tracking
  - routes_ops_device.py   - Device detail, names, discovery, mesh, metrics

For backward compatibility, all route handlers and registration function are
re-exported here.
"""
import logging

# Backward-compat re-exports: tests patch these at web.routes_ops.*
from database import db_read  # noqa: F401
from engines.risk_scoring import score_all_devices  # noqa: F401

from web.routes_ops_notes import (
    api_notes_list,
    api_notes_create,
    api_notes_update,
    api_notes_delete,
    api_notes_restore,
    register_notes_routes,
)

from web.routes_ops_auth import (
    api_whoami,
    api_set_operator,
    register_auth_routes,
)

from web.routes_ops_reports import (
    api_generate_report,
    api_list_reports,
    api_latest_report,
    api_get_report,
    register_reports_routes,
)

from web.routes_ops_actions import (
    authorize_device,
    bulk_authorize_devices,
    save_mission_log,
    cleanup,
    system_reset,
    toggle_countermeasures,
    register_actions_routes,
)

from web.routes_ops_baselines import (
    api_baselines_list,
    api_baselines_capture,
    api_baselines_activate,
    api_baselines_deactivate,
    api_baselines_compare,
    api_baselines_delete,
    register_baselines_routes,
)

from web.routes_ops_missions import (
    api_list_missions,
    api_save_mission,
    api_activate_mission,
    api_delete_mission,
    register_missions_routes,
)

from web.routes_ops_irk import (
    api_irk_list,
    api_irk_add,
    api_irk_remove,
    api_irk_import,
    api_irk_resolve_log,
    api_btrpa_status,
    api_btrpa_scan,
    api_btrpa_live_start,
    api_btrpa_live_stop,
    api_btrpa_live_status,
    api_btrpa_live_devices,
    api_btrpa_gui_url,
    register_irk_routes,
)

from web.routes_ops_airsnitch import (
    api_airsnitch_gateways,
    api_airsnitch_mac_bssid,
    api_airsnitch_seq_tracker,
    api_airsnitch_mesh,
    api_airsnitch_broadcast,
    register_airsnitch_routes,
)

from web.routes_ops_device import (
    api_device_detail,
    api_device_names,
    api_set_device_name,
    trigger_discovery_scan,
    discovery_scan_status,
    mesh_detection_status,
    api_detection_metrics,
    api_detection_feedback,
    register_device_routes,
)

logger = logging.getLogger(__name__)


def register_ops_routes(app):
    """Register all operations routes with the Flask app.

    Delegates to focused register_*_routes() functions in submodules
    for better maintainability and separation of concerns.
    """
    logger.debug("Registering operations routes...")

    register_notes_routes(app)
    register_auth_routes(app)
    register_reports_routes(app)
    register_actions_routes(app)
    register_baselines_routes(app)
    register_missions_routes(app)
    register_irk_routes(app)
    register_airsnitch_routes(app)
    register_device_routes(app)

    logger.debug("All operations routes registered")


# Backward compatibility: ensure all handlers are importable from this module
__all__ = [
    # Notes
    'api_notes_list',
    'api_notes_create',
    'api_notes_update',
    'api_notes_delete',
    'api_notes_restore',
    # Auth
    'api_whoami',
    'api_set_operator',
    # Reports
    'api_generate_report',
    'api_list_reports',
    'api_latest_report',
    'api_get_report',
    # Actions
    'authorize_device',
    'bulk_authorize_devices',
    'save_mission_log',
    'cleanup',
    'system_reset',
    'toggle_countermeasures',
    # Baselines
    'api_baselines_list',
    'api_baselines_capture',
    'api_baselines_activate',
    'api_baselines_deactivate',
    'api_baselines_compare',
    'api_baselines_delete',
    # Missions
    'api_list_missions',
    'api_save_mission',
    'api_activate_mission',
    'api_delete_mission',
    # IRK/btrpa
    'api_irk_list',
    'api_irk_add',
    'api_irk_remove',
    'api_irk_import',
    'api_irk_resolve_log',
    'api_btrpa_status',
    'api_btrpa_scan',
    'api_btrpa_live_start',
    'api_btrpa_live_stop',
    'api_btrpa_live_status',
    'api_btrpa_live_devices',
    'api_btrpa_gui_url',
    # AirSnitch
    'api_airsnitch_gateways',
    'api_airsnitch_mac_bssid',
    'api_airsnitch_seq_tracker',
    'api_airsnitch_mesh',
    'api_airsnitch_broadcast',
    # Device detail/names/discovery/mesh/metrics
    'api_device_detail',
    'api_device_names',
    'api_set_device_name',
    'trigger_discovery_scan',
    'discovery_scan_status',
    'mesh_detection_status',
    'api_detection_metrics',
    'api_detection_feedback',
    # Registration function
    'register_ops_routes',
]
