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
        "rsn_changes", "deauth_baselines", "adversarial_detections", "device_profiles",
        "situations",
        "investigations", "investigation_items", "investigation_timeline",
        "pcap_metadata",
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

    # Reset in-memory state across all domains. After the v1.0.1 flatten
    # the reset logic is much simpler: GlobalState.reset_*() methods
    # re-initialize each domain's fields in place.
    with state.lock:
        # Device tracking — full reset, but keep the authorized_devices set
        saved_authorized = set(state.authorized_devices)
        state.reset_devices()
        state.authorized_devices = saved_authorized

        # Detection state — full reset
        state.reset_detection()

        # Operator — selective reset (keep muting prefs, agent config)
        state.gps_track.clear()
        state.learning_mode = False
        state.learned_devices.clear()
        state.countermeasures_active = False
        state.attack_sources.clear()

    with state.alert_lock:
        # Alerts — reset but keep registered callbacks
        state.reset_alerts(preserve_callbacks=True)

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
