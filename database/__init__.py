"""
Aegis-6 Database Layer
Single-writer DuckDB pattern. ALL writes go through db_batch_writer via state.write_queue.
Reads use read_only=True connections (safe from any thread).
"""

# Re-export schema functions
from .schema import (  # noqa: E402
    init_db,
    recover_database,
    backup_database,
    _SCHEMA_VERSION,
    _SCHEMA_MIGRATIONS,
    _TABLE_REBUILDS,
    _apply_schema_migrations,
    _safe_table,
)

# Re-export reader functions
from .reader import (  # noqa: E402
    get_read_connection,
    close_read_connection,
    db_read,
    db_read_dict,
    db_write_sync,
    is_fatal_db_error,
    _read_local,
)

# Re-export writer functions
from .writer import (  # noqa: E402
    db_batch_writer,
    queue_track,
    queue_ble,
    memory_pruner,
    ACTION_HANDLERS,
)

# Re-export persistence functions
from .persistence import (  # noqa: E402
    save_autoencoder_weights,
    load_autoencoder_weights,
    save_rsn_baselines,
    load_rsn_baselines,
    save_deauth_baselines,
    load_deauth_baselines,
    save_adversarial_detection,
    save_all_engine_state,
    load_all_engine_state,
)

# Re-export management functions
from .management import (  # noqa: E402
    reset_all_data,
)

# ── Table whitelist (prevents SQL injection via table name) ───────
ALLOWED_TABLES = frozenset({
    "signals", "ble_devices", "alerts", "mission_logs", "mission_notes",
    "countermeasure_log", "gps_track", "chain_detections", "p2p_sessions",
    "rule_hits", "device_identities", "autoencoder_state", "rsn_baselines",
    "rsn_changes", "deauth_baselines", "adversarial_detections", "situations",
    "investigations", "investigation_items", "investigation_timeline", "pcap_metadata",
    "audit_log",
})

__all__ = [
    "ALLOWED_TABLES",
    "init_db", "recover_database", "_SCHEMA_VERSION", "_SCHEMA_MIGRATIONS", "_TABLE_REBUILDS",
    "_apply_schema_migrations", "_safe_table",
    "get_read_connection", "close_read_connection", "db_read", "db_read_dict",
    "db_write_sync", "is_fatal_db_error", "_read_local",
    "db_batch_writer", "queue_track", "queue_ble", "memory_pruner", "ACTION_HANDLERS",
    "save_autoencoder_weights", "load_autoencoder_weights",
    "save_rsn_baselines", "load_rsn_baselines",
    "save_deauth_baselines", "load_deauth_baselines",
    "save_adversarial_detection", "save_all_engine_state", "load_all_engine_state",
    "reset_all_data",
]
