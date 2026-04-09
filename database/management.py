"""
Database management utilities — reset, cleanup, and administrative functions.
"""
import logging
import duckdb
from config import CONFIG
from state import state
from .schema import _safe_table

logger = logging.getLogger(__name__)


def reset_all_data():
    """Drop all data from every table and reset in-memory state.

    This gives a clean-slate restart without needing to delete the DB file.
    Preserves table schemas and authorized_devices config.
    """
    tables = [
        "signals", "ble_devices", "alerts", "mission_logs", "mission_notes",
        "countermeasure_log", "gps_track", "chain_detections", "p2p_sessions",
        "rule_hits", "device_identities", "autoencoder_state", "rsn_baselines",
        "rsn_changes", "deauth_baselines", "adversarial_detections", "situations",
    ]
    con = None
    try:
        con = duckdb.connect(CONFIG["db_path"])
        con.execute("SELECT 1")  # health check
    except Exception as e:
        logger.warning(f"reset_all_data: DB corrupt ({e}) — recovering")
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
        from .schema import recover_database
        con = recover_database()
        con.close()
        logger.info("Full reset: recovered corrupt DB (fresh database)")
        return list(tables)

    cleared = []
    for table in tables:
        try:
            con.execute(f"DELETE FROM {_safe_table(table)}")
            cleared.append(table)
        except Exception as e:
            logger.debug(f"reset: skip {table}: {e}")
    con.close()

    # Reset in-memory state across all domains
    from state_domains import (
        _DeviceTracking, _AlertState, _DetectionState,
    )
    with state.lock:
        # Device tracking — re-init all mutable containers
        d = state._devices
        fresh_d = _DeviceTracking()
        for attr in _DeviceTracking.__slots__:
            if attr == "authorized_devices":
                continue  # keep authorized device list
            setattr(d, attr, getattr(fresh_d, attr))

        # Alerts
        a = state._alerts
        fresh_a = _AlertState()
        for attr in _AlertState.__slots__:
            if attr == "_alert_callbacks":
                continue  # keep registered callbacks
            setattr(a, attr, getattr(fresh_a, attr))

        # Detection state — full reset
        det = state._detection
        fresh_det = _DetectionState()
        for attr in _DetectionState.__slots__:
            setattr(det, attr, getattr(fresh_det, attr))

        # Operator — selective reset (keep muting prefs, agent config)
        op = state._operator
        op.gps_track.clear()
        op.learning_mode = False
        op.learned_devices.clear()
        op.countermeasures_active = False
        op.attack_sources.clear()

    # Drain any pending writes so stale data doesn't get re-inserted
    from queue import Empty
    for q in (state.write_queue, state.signal_queue, state.alert_queue):
        while not q.empty():
            try:
                q.get_nowait()
            except Empty:
                break

    logger.info(f"Full reset: cleared {len(cleared)} tables and in-memory state")
    return cleared
