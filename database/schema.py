"""
Database schema creation, versioning, and migrations.
"""
import glob as _glob
import logging
import os
import threading
import duckdb
from config import CONFIG

logger = logging.getLogger(__name__)
_recovery_lock = threading.Lock()

# Schema version: increment when adding a new migration batch
_SCHEMA_VERSION = 2

# Schema migrations: (table_name, column_name, column_type)
# Each batch should increment _SCHEMA_VERSION
_SCHEMA_MIGRATIONS = [
    # v1
    ("ble_devices", "distance_m", "FLOAT DEFAULT 0.0"),
    ("mission_notes", "tag", "VARCHAR DEFAULT ''"),
    ("mission_notes", "title", "VARCHAR DEFAULT ''"),
    ("mission_notes", "investigation_id", "VARCHAR DEFAULT ''"),
    ("signals", "mfp_capable", "BOOLEAN DEFAULT false"),
    ("signals", "is_randomized_mac", "BOOLEAN DEFAULT false"),
    ("alerts", "channel", "INTEGER DEFAULT 0"),
    # NOTE: audit_log is fully rebuilt in v2 (_TABLE_REBUILDS); this v1 migration
    # is a harmless no-op on new databases but retained for upgrade path from v0→v1→v2.
    ("audit_log", "ts_us", "BIGINT DEFAULT 0"),
]

# v2+: table rebuilds for schema changes that ALTER TABLE can't handle
_TABLE_REBUILDS = {
    2: [("audit_log",)],  # Drop and recreate with new schema (hash-chain columns)
}


def _safe_table(name: str) -> str:
    """Validate a table name against the whitelist. Raises ValueError if invalid."""
    from . import ALLOWED_TABLES
    if name not in ALLOWED_TABLES:
        raise ValueError(f"Invalid table name: {name!r}")
    return name


def _create_core_tables(con):
    """Create core signal and device tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS signals (
            timestamp TIMESTAMP, bssid VARCHAR, ssid VARCHAR, vendor VARCHAR,
            signal_dbm INTEGER, dist_ft FLOAT, jitter_ms FLOAT, entropy FLOAT,
            anomaly_type VARCHAR, lat FLOAT, lon FLOAT, channel INTEGER,
            frequency INTEGER, frame_type VARCHAR, he_capable BOOLEAN,
            security VARCHAR, device_type VARCHAR,
            mfp_capable BOOLEAN DEFAULT false,
            is_randomized_mac BOOLEAN DEFAULT false
        );
        CREATE TABLE IF NOT EXISTS ble_devices (
            timestamp TIMESTAMP, mac VARCHAR, name VARCHAR, vendor VARCHAR,
            rssi INTEGER, lat FLOAT, lon FLOAT, adv_type INTEGER,
            distance_m FLOAT
        );
        CREATE TABLE IF NOT EXISTS authorized_devices (
            bssid VARCHAR PRIMARY KEY, vendor VARCHAR, ssid VARCHAR, added_at TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS alerts (
            timestamp TIMESTAMP, bssid VARCHAR, anomaly_type VARCHAR,
            severity VARCHAR, details VARCHAR, channel INTEGER DEFAULT 0
        );
    """)


def _create_metadata_tables(con):
    """Create mission and operational metadata tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS mission_logs (timestamp TIMESTAMP, note TEXT);
        CREATE TABLE IF NOT EXISTS mission_notes (
            id          VARCHAR PRIMARY KEY,
            timestamp   TIMESTAMP NOT NULL,
            operator    VARCHAR DEFAULT '',
            title       VARCHAR DEFAULT '',
            note        TEXT NOT NULL,
            deleted     BOOLEAN DEFAULT false,
            mission     VARCHAR DEFAULT '',
            tag         VARCHAR DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS countermeasure_log (
            timestamp TIMESTAMP, target_bssid VARCHAR, action VARCHAR, packets_sent INTEGER
        );
        CREATE TABLE IF NOT EXISTS gps_track (
            timestamp TIMESTAMP, lat FLOAT, lon FLOAT, alt FLOAT,
            speed FLOAT, heading FLOAT
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            seq_id      BIGINT,
            timestamp   TIMESTAMP NOT NULL,
            ts_us       BIGINT NOT NULL DEFAULT 0,
            category    VARCHAR NOT NULL DEFAULT '',
            action      VARCHAR NOT NULL DEFAULT '',
            operator    VARCHAR DEFAULT '',
            target      VARCHAR DEFAULT '',
            details     VARCHAR DEFAULT '',
            prev_hash   VARCHAR NOT NULL DEFAULT '',
            entry_hash  VARCHAR NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS schema_version (
            id INTEGER PRIMARY KEY DEFAULT 1,
            version INTEGER DEFAULT 0,
            updated_at TIMESTAMP DEFAULT current_timestamp
        );
    """)


def _create_analysis_tables(con):
    """Create analysis and correlation tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS chain_detections (
            timestamp TIMESTAMP, chain_type VARCHAR, devices VARCHAR,
            correlation_score FLOAT, details VARCHAR
        );
        CREATE TABLE IF NOT EXISTS p2p_sessions (
            timestamp TIMESTAMP, device_a VARCHAR, device_b VARCHAR,
            action_type VARCHAR, duration_sec FLOAT
        );
        CREATE TABLE IF NOT EXISTS rule_hits (
            timestamp TIMESTAMP, rule_id VARCHAR, rule_name VARCHAR,
            bssid VARCHAR, severity VARCHAR, details VARCHAR
        );
    """)


def _create_ml_tables(con):
    """Create ML profiler tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS device_profiles (
            timestamp TIMESTAMP,
            bssid VARCHAR,
            gmm_score FLOAT,
            gmm_samples INTEGER,
            if_score FLOAT,
            sn_anomaly_rate FLOAT,
            clock_skew_ppm FLOAT,
            risk_score INTEGER,
            profile_status VARCHAR
        );
        CREATE INDEX IF NOT EXISTS idx_profiles_bssid_ts ON device_profiles (bssid, timestamp);
    """)


def _create_engine_tables(con):
    """Create identity and advanced engine tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS device_identities (
            identity_id VARCHAR PRIMARY KEY,
            primary_mac VARCHAR,
            known_macs VARCHAR,
            confidence DOUBLE,
            fingerprint_hash BIGINT,
            clock_skew_ppm DOUBLE,
            probe_cadence_ms DOUBLE,
            ie_order_hash VARCHAR,
            vendor VARCHAR,
            device_type VARCHAR,
            "authorization" VARCHAR DEFAULT 'unknown',
            first_seen TIMESTAMP,
            last_seen TIMESTAMP,
            observation_count INTEGER,
            alert_history VARCHAR,
            risk_score INTEGER DEFAULT 0,
            tags VARCHAR,
            notes VARCHAR DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS autoencoder_state (
            id          INTEGER PRIMARY KEY DEFAULT 1,
            weights     VARCHAR,
            trained     BOOLEAN DEFAULT false,
            threshold   DOUBLE DEFAULT 0.0,
            train_samples INTEGER DEFAULT 0,
            updated_at  TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS rsn_baselines (
            bssid       VARCHAR PRIMARY KEY,
            rsn_hash    VARCHAR,
            rsn_bytes   VARCHAR,
            first_seen  TIMESTAMP,
            last_seen   TIMESTAMP,
            change_count INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS rsn_changes (
            timestamp   TIMESTAMP,
            bssid       VARCHAR,
            old_hash    VARCHAR,
            new_hash    VARCHAR,
            similarity  FLOAT,
            is_downgrade BOOLEAN,
            differences VARCHAR
        );
        CREATE TABLE IF NOT EXISTS deauth_baselines (
            source_mac  VARCHAR PRIMARY KEY,
            mean_rate   DOUBLE,
            std_rate    DOUBLE,
            sample_count INTEGER,
            updated_at  TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS adversarial_detections (
            timestamp   TIMESTAMP,
            mac         VARCHAR,
            score       INTEGER,
            indicators  VARCHAR,
            details     VARCHAR
        );
        CREATE TABLE IF NOT EXISTS situations (
            id              VARCHAR PRIMARY KEY,
            hypothesis_id   VARCHAR,
            summary         VARCHAR,
            severity        VARCHAR,
            devices         VARCHAR,
            observations    VARCHAR,
            created_at      DOUBLE,
            updated_at      DOUBLE,
            escalated       BOOLEAN DEFAULT false,
            resolved        BOOLEAN DEFAULT false,
            resolve_reason  VARCHAR DEFAULT ''
        );
    """)


def _create_investigation_tables(con):
    """Create investigation case-file tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id              VARCHAR PRIMARY KEY,
            title           VARCHAR NOT NULL,
            description     TEXT DEFAULT '',
            status          VARCHAR DEFAULT 'open',
            severity        VARCHAR DEFAULT 'medium',
            operator        VARCHAR DEFAULT '',
            created_at      TIMESTAMP NOT NULL,
            updated_at      TIMESTAMP NOT NULL,
            closed_at       TIMESTAMP,
            auto_created    BOOLEAN DEFAULT false,
            tags            VARCHAR DEFAULT '',
            mission         VARCHAR DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS investigation_items (
            id                  VARCHAR PRIMARY KEY,
            investigation_id    VARCHAR NOT NULL,
            item_type           VARCHAR NOT NULL,
            item_id             VARCHAR NOT NULL,
            item_label          VARCHAR DEFAULT '',
            item_data           VARCHAR DEFAULT '',
            added_by            VARCHAR DEFAULT '',
            added_at            TIMESTAMP NOT NULL
        );
        CREATE TABLE IF NOT EXISTS investigation_timeline (
            id                  VARCHAR PRIMARY KEY,
            investigation_id    VARCHAR NOT NULL,
            timestamp           TIMESTAMP NOT NULL,
            action              VARCHAR NOT NULL,
            operator            VARCHAR DEFAULT '',
            details             VARCHAR DEFAULT ''
        );
    """)


def _create_pcap_tables(con):
    """Create PCAP metadata and indexing tables."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS pcap_metadata (
            id VARCHAR PRIMARY KEY,
            filename VARCHAR NOT NULL,
            filepath VARCHAR NOT NULL,
            capture_type VARCHAR DEFAULT 'manual',
            trigger_alert_type VARCHAR DEFAULT '',
            trigger_bssid VARCHAR DEFAULT '',
            trigger_severity VARCHAR DEFAULT '',
            start_time TIMESTAMP,
            end_time TIMESTAMP,
            packet_count INTEGER DEFAULT 0,
            file_size_bytes BIGINT DEFAULT 0,
            bssids_seen VARCHAR DEFAULT '',
            ssids_seen VARCHAR DEFAULT '',
            channels_seen VARCHAR DEFAULT '',
            frame_types VARCHAR DEFAULT '',
            created_at TIMESTAMP DEFAULT current_timestamp
        );
    """)


def _create_indexes(con):
    """Create all database indexes."""
    con.execute("""
        CREATE INDEX IF NOT EXISTS idx_signals_ts ON signals(timestamp);
        CREATE INDEX IF NOT EXISTS idx_signals_bssid ON signals(bssid);
        CREATE INDEX IF NOT EXISTS idx_signals_bssid_ts ON signals(bssid, timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_bssid ON alerts(bssid);
        CREATE INDEX IF NOT EXISTS idx_alerts_bssid_ts ON alerts(bssid, timestamp);
        CREATE INDEX IF NOT EXISTS idx_ble_mac ON ble_devices(mac);
        CREATE INDEX IF NOT EXISTS idx_ble_ts ON ble_devices(timestamp);
        CREATE INDEX IF NOT EXISTS idx_rule_hits_bssid ON rule_hits(bssid);
        CREATE INDEX IF NOT EXISTS idx_rsn_changes_bssid ON rsn_changes(bssid);
        CREATE INDEX IF NOT EXISTS idx_adversarial_ts ON adversarial_detections(timestamp);
        CREATE INDEX IF NOT EXISTS idx_gps_ts ON gps_track(timestamp);
        CREATE INDEX IF NOT EXISTS idx_rule_hits_ts ON rule_hits(timestamp);
        CREATE INDEX IF NOT EXISTS idx_notes_ts ON mission_notes(timestamp);
        CREATE INDEX IF NOT EXISTS idx_identity_mac ON device_identities(primary_mac);
        CREATE INDEX IF NOT EXISTS idx_inv_status ON investigations(status);
        CREATE INDEX IF NOT EXISTS idx_inv_items_inv ON investigation_items(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_inv_items_type ON investigation_items(item_type, item_id);
        CREATE INDEX IF NOT EXISTS idx_inv_timeline_inv ON investigation_timeline(investigation_id);
    """)
    # Conditional index — only if migration has added the column
    try:
        con.execute("CREATE INDEX IF NOT EXISTS idx_notes_investigation ON mission_notes(investigation_id)")
    except Exception as e:
        logger.debug(f"idx_notes_investigation skipped (column may not exist yet): {e}")


def _migrate_legacy_data(con):
    """Migrate legacy mission_logs to mission_notes (one-time)."""
    try:
        old_count = con.execute("SELECT count(*) FROM mission_logs").fetchone()[0]
        new_count = con.execute("SELECT count(*) FROM mission_notes").fetchone()[0]
        if old_count > 0 and new_count == 0:
            con.execute("""
                INSERT INTO mission_notes (id, timestamp, operator, note, deleted, mission)
                SELECT substr(md5(random()::text), 1, 8), timestamp, '', note, false, ''
                FROM mission_logs
            """)
            logger.debug(f"Migrated {old_count} notes from mission_logs → mission_notes")
    except Exception as e:
        logger.error(f"Failed to migrate mission_logs to mission_notes: {e}")


def _get_schema_version(con) -> int:
    """Retrieve current schema version from schema_version table."""
    try:
        result = con.execute("SELECT version FROM schema_version WHERE id = 1").fetchone()
        if result:
            return result[0]
    except Exception as e:
        logger.debug(f"Database cleanup operation failed: {e}")
    return 0


def _set_schema_version(con, version: int):
    """Update schema version in schema_version table."""
    try:
        con.execute(
            "INSERT OR REPLACE INTO schema_version (id, version) VALUES (1, ?)",
            [version]
        )
    except Exception as e:
        logger.warning(f"Failed to update schema version: {e}")


def _apply_schema_migrations(con):
    """Apply pending schema migrations (add missing columns) and track version."""
    current_version = _get_schema_version(con)

    if current_version >= _SCHEMA_VERSION:
        logger.debug(f"Schema version up to date: {current_version}")
        return

    logger.info(f"Applying schema migrations: v{current_version} → v{_SCHEMA_VERSION}")

    # Phase 1: ADD COLUMN migrations
    for table, column, col_type in _SCHEMA_MIGRATIONS:
        try:
            cols = [r[0] for r in con.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = ?", [table]
            ).fetchall()]
            if cols and column not in cols:
                con.execute(f"ALTER TABLE {_safe_table(table)} ADD COLUMN {column} {col_type}")
                logger.debug(f"Migrated {table}: added {column} column")
        except Exception as e:
            logger.warning(f"Schema migration failed for {table}.{column}: {e}")

    # Phase 2: Table rebuilds (DROP + recreate for incompatible schema changes)
    rebuild_needed = False
    for ver in range(current_version + 1, _SCHEMA_VERSION + 1):
        for (table,) in _TABLE_REBUILDS.get(ver, []):
            try:
                con.execute(f"DROP TABLE IF EXISTS {_safe_table(table)}")
                logger.info(f"Dropped table {table} for v{ver} schema rebuild")
                rebuild_needed = True
            except Exception as e:
                logger.warning(f"Table rebuild failed for {table}: {e}")
    # Recreate dropped tables with current schema
    if rebuild_needed:
        _create_core_tables(con)
        _create_metadata_tables(con)
        _create_analysis_tables(con)
        _create_engine_tables(con)
        _create_ml_tables(con)
        _create_investigation_tables(con)
        _create_pcap_tables(con)

    _set_schema_version(con, _SCHEMA_VERSION)
    logger.info(f"Schema migration completed: v{_SCHEMA_VERSION}")


def recover_database() -> duckdb.DuckDBPyConnection:
    """Nuke a fatally-corrupted DuckDB file and recreate from scratch.

    Called by reader/writer when DuckDB reports a fatal index corruption.
    Returns a fresh connection. Signal/alert history is lost but the
    system keeps running. Thread-safe via _recovery_lock.
    """
    with _recovery_lock:
        db_path = CONFIG["db_path"]

        # If another thread already recovered, the file will be fresh — just connect.
        # Verify by checking schema_version table exists (empty DB wouldn't have it).
        if os.path.exists(db_path):
            test_con = None
            try:
                test_con = duckdb.connect(db_path)
                ver = test_con.execute(
                    "SELECT version FROM schema_version LIMIT 1"
                ).fetchone()
                if ver:
                    # Also verify an indexed table is readable (catches index corruption)
                    test_con.execute("SELECT count(*) FROM signals LIMIT 1")
                    logger.info("DuckDB recovery: another thread already recovered — reusing")
                    return test_con
                test_con.close()
                test_con = None
            except Exception as e:
                logger.debug(f"DuckDB recovery: health check failed ({e}), proceeding with nuke")
                if test_con is not None:
                    try:
                        test_con.close()
                    except Exception:
                        pass

        logger.warning(f"DuckDB recovery: deleting corrupt database {db_path}")
        # Remove DB file and all DuckDB sidecar files (.wal, .tmp, lock, etc.)
        for path in [db_path] + _glob.glob(db_path + ".*"):
            try:
                if os.path.exists(path):
                    os.remove(path)
                    logger.info(f"  removed {path}")
            except OSError as e:
                logger.error(f"  failed to remove {path}: {e}")

        con = duckdb.connect(db_path)
        _create_core_tables(con)
        _create_metadata_tables(con)
        _create_analysis_tables(con)
        _create_engine_tables(con)
        _create_ml_tables(con)
        _create_investigation_tables(con)
        _create_pcap_tables(con)
        _create_indexes(con)
        _set_schema_version(con, _SCHEMA_VERSION)
        logger.warning("DuckDB recovery: fresh database created — signal/alert history was reset")
        return con


def init_db():
    """Create tables and load authorized devices into memory.

    If the existing DB file is corrupt (e.g. from a previous crash), automatically
    recover by deleting it and recreating from scratch.
    """
    from state import state

    db_path = CONFIG["db_path"]

    con = None
    try:
        con = duckdb.connect(db_path)
        con.execute("SELECT 1")
        # Deeper check: verify indexed tables are intact (catches index corruption)
        try:
            con.execute("SELECT count(*) FROM signals LIMIT 1")
        except Exception:
            pass  # table may not exist yet on first run
    except Exception as e:
        logger.warning(f"init_db: existing database is corrupt ({e}) — recovering")
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
        con = recover_database()

    try:
        _create_core_tables(con)
        _create_metadata_tables(con)
        _create_analysis_tables(con)
        _create_engine_tables(con)
        _create_ml_tables(con)
        _create_investigation_tables(con)
        _create_pcap_tables(con)

        _migrate_legacy_data(con)
        _apply_schema_migrations(con)

        # Indexes AFTER migrations so new columns exist
        _create_indexes(con)

        rows = con.execute("SELECT bssid FROM authorized_devices").fetchall()
    except Exception as e:
        logger.warning(f"init_db: schema setup failed ({e}) — recovering")
        try:
            con.close()
        except Exception:
            pass
        con = recover_database()
        rows = con.execute("SELECT bssid FROM authorized_devices").fetchall()

    # Use domain object directly to avoid proxy shadowing
    with state.lock:
        state._devices.authorized_devices.clear()
        state._devices.authorized_devices.update(r[0].upper() for r in rows)
    logger.debug(f"Loaded {len(state._devices.authorized_devices)} authorized devices")

    con.close()
    logger.debug("Database initialized")
