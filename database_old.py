"""
Aegis-6 Database Layer
Single-writer DuckDB pattern. ALL writes go through db_batch_writer via state.write_queue.
Reads use read_only=True connections (safe from any thread).
"""
import time
import logging
import threading
import duckdb
from datetime import datetime
from queue import Empty
from config import CONFIG, typed_config
from state import state

logger = logging.getLogger(__name__)

# ── Read connection pool (one per thread) ─────────────────────────
_read_local = threading.local()

# ── Table whitelist (prevents SQL injection via table name) ───────
ALLOWED_TABLES = frozenset({
    "signals", "ble_devices", "alerts", "mission_logs", "mission_notes",
    "countermeasure_log", "gps_track", "chain_detections", "p2p_sessions",
    "rule_hits", "device_identities", "autoencoder_state", "rsn_baselines",
    "rsn_changes", "deauth_baselines", "adversarial_detections", "situations",
    "investigations", "investigation_items", "investigation_timeline", "pcap_metadata",
    "audit_log",
})


def _safe_table(name: str) -> str:
    """Validate a table name against the whitelist. Raises ValueError if invalid."""
    if name not in ALLOWED_TABLES:
        raise ValueError(f"Invalid table name: {name!r}")
    return name


# ── Schema ────────────────────────────────────────────────────────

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
    except Exception:
        pass  # Column may not exist yet on first run with old DB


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
        _create_investigation_tables(con)
        _create_pcap_tables(con)

    _set_schema_version(con, _SCHEMA_VERSION)
    logger.info(f"Schema migration completed: v{_SCHEMA_VERSION}")


def init_db():
    """Create tables and load authorized devices into memory."""
    con = duckdb.connect(CONFIG["db_path"])

    _create_core_tables(con)
    _create_metadata_tables(con)
    _create_analysis_tables(con)
    _create_engine_tables(con)
    _create_investigation_tables(con)
    _create_pcap_tables(con)

    _migrate_legacy_data(con)
    _apply_schema_migrations(con)

    # Indexes AFTER migrations so new columns exist
    _create_indexes(con)

    rows = con.execute("SELECT bssid FROM authorized_devices").fetchall()
    # Use domain object directly to avoid proxy shadowing
    with state.lock:
        state._devices.authorized_devices.clear()
        state._devices.authorized_devices.update(r[0] for r in rows)
    logger.debug(f"Loaded {len(state._devices.authorized_devices)} authorized devices")

    con.close()
    logger.debug("Database initialized")


# ── Read-only helpers ─────────────────────────────────────────────

def get_read_connection() -> duckdb.DuckDBPyConnection:
    """
    Return a thread-local DuckDB connection for reads.
    Reuses the same connection within a thread to avoid open/close overhead.
    Note: read_only=True is not used because DuckDB on Windows cannot mix
    read-only and read-write connections to the same file.
    """
    con = getattr(_read_local, "con", None)
    if con is None:
        con = duckdb.connect(CONFIG["db_path"])
        _read_local.con = con
    return con


def close_read_connection():
    """Close the thread-local read connection if it exists.

    Should be called in cleanup paths (e.g., thread shutdown, main shutdown hooks).
    Safe to call multiple times.
    """
    con = getattr(_read_local, "con", None)
    if con is not None:
        try:
            con.close()
        except Exception as e:
            logger.warning(f"Error closing read connection: {e}")
        finally:
            _read_local.con = None


def db_write_sync(query: str, params: list = None):
    """Execute a single write synchronously (own connection, auto-commit).

    Use sparingly — only for operations where the caller must guarantee the
    row is visible to subsequent reads (e.g. investigation creation).
    """
    try:
        con = duckdb.connect(CONFIG["db_path"])
        try:
            con.execute(query, params or [])
        finally:
            con.close()
    except Exception as e:
        logger.error(f"db_write_sync error: {e}")
        raise


def db_read(query: str, params: list = None) -> list:
    """
    Execute a read-only query and return all rows.
    Safe to call from any thread (uses thread-local connection).
    """
    try:
        con = get_read_connection()
        if params:
            return con.execute(query, params).fetchall()
        return con.execute(query).fetchall()
    except duckdb.ConnectionException:
        # Connection went stale — reset and retry once
        _read_local.con = None
        try:
            con = get_read_connection()
            if params:
                return con.execute(query, params).fetchall()
            return con.execute(query).fetchall()
        except Exception as e:
            logger.error(f"db_read retry failed: {e}")
            return []
    except Exception as e:
        logger.error(f"db_read error: {e}")
        return []


def db_read_dict(query: str, params: list = None, columns: list = None) -> list:
    """
    Execute a read-only query and return rows as dicts.
    If `columns` is provided, uses those as keys; otherwise uses the column
    names from the query result description.
    """
    try:
        con = get_read_connection()
        if params:
            result = con.execute(query, params)
        else:
            result = con.execute(query)
        rows = result.fetchall()
        if not rows:
            return []
        if columns is None:
            columns = [desc[0] for desc in result.description]
        return [dict(zip(columns, row, strict=True)) for row in rows]
    except Exception as e:
        logger.error(f"db_read_dict error: {e}")
        return []


# ── Queue helpers (called from any thread) ────────────────────────

def queue_track(track_point):
    """Queue a GPS track point for DB insertion."""
    state.write_queue.put(("track", track_point))


def queue_ble(ble_device, lat: float = 0.0, lon: float = 0.0):
    """
    Queue a BLE device record for DB insertion.
    FIX #1: Accepts (BLEDevice, lat, lon) to match ble_handler.py callers.
    Wraps into a dict so the batch writer has a clean, flat record.
    """
    state.write_queue.put(("ble", {
        "timestamp": ble_device.last_seen,
        "mac": ble_device.mac,
        "name": ble_device.name,
        "vendor": ble_device.vendor,
        "rssi": ble_device.rssi,
        "lat": lat,
        "lon": lon,
        "adv_type": ble_device.adv_type,
        "distance_m": getattr(ble_device, "distance_m", 0.0),
    }))


# ── Unified Batch Writer ─────────────────────────────────────────

def db_batch_writer():
    """
    Single writer thread. Owns the only read-write DuckDB connection.
    Drains state.write_queue, state.signal_queue, and state.alert_queue.
    FIX #3: Checks state.shutdown for graceful exit.
    FIX #7: Uses Queue.get(timeout=) instead of busy-polling.
    """
    tc = typed_config()
    con = duckdb.connect(CONFIG["db_path"])
    signals_batch = []
    alerts_batch = []
    last_flush = time.time()

    while not state.shutdown.is_set():
        try:
            # ── Drain legacy signal_queue directly into batch ─────
            # FIX #4: Skip intermediate write_queue hop — less data loss risk
            while not state.signal_queue.empty():
                try:
                    signals_batch.append(state.signal_queue.get_nowait())
                except Empty:
                    break

            # ── Drain legacy alert_queue directly into batch ──────
            while not state.alert_queue.empty():
                try:
                    alerts_batch.append(state.alert_queue.get_nowait())
                except Empty:
                    break

            # ── Process write_queue (blocking with timeout) ───────
            # FIX #7: Block up to 0.5s instead of sleep(0.1) spin
            try:
                wtype, data = state.write_queue.get(timeout=0.5)
            except Empty:
                wtype, data = None, None

            while wtype is not None:
                # Special handling for batched types (signal, alert)
                if wtype == "signal":
                    signals_batch.append(data)
                elif wtype == "alert":
                    alerts_batch.append(data)
                else:
                    # Use dispatch table for all other action types
                    handler = ACTION_HANDLERS.get(wtype)
                    if handler:
                        handler(con, data)
                    else:
                        logger.warning(f"Unknown write type: {wtype}")

                # Try to grab more without blocking
                try:
                    wtype, data = state.write_queue.get_nowait()
                except Empty:
                    break

            # ── Flush signal batch ────────────────────────────────
            now = time.time()
            if signals_batch and (
                len(signals_batch) >= tc.storage.db_batch_size
                or now - last_flush >= tc.storage.db_batch_interval
            ):
                con.executemany(
                    "INSERT INTO signals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    [(
                        datetime.fromtimestamp(s.timestamp), s.bssid, s.ssid, s.vendor,
                        s.signal_dbm, s.dist_ft, s.jitter_ms, s.entropy, s.anomaly_type,
                        s.lat, s.lon, s.channel, s.frequency, s.frame_type,
                        s.he_capable, s.security, s.device_type,
                        getattr(s, 'mfp_capable', False),
                        getattr(s, 'is_randomized_mac', False),
                    ) for s in signals_batch]
                )
                signals_batch.clear()
                last_flush = now

            # ── Flush alert batch ─────────────────────────────────
            if alerts_batch:
                con.executemany(
                    "INSERT INTO alerts (timestamp, bssid, anomaly_type, severity, details) VALUES (?,?,?,?,?)",
                    [(
                        datetime.fromtimestamp(a.timestamp), a.bssid,
                        a.anomaly_type, a.severity, a.details
                    ) for a in alerts_batch]
                )
                # NOTE: emit_alert() already appends to recent_alerts.
                # Only append here for alerts that bypassed emit_alert()
                # (i.e. direct alert_queue inserts from legacy code paths).
                alerts_batch.clear()

        except Exception as e:
            logger.error(f"Batch writer error: {e}")
            time.sleep(1)

    # ── Graceful shutdown: flush remaining data ───────────────────
    try:
        if signals_batch:
            con.executemany(
                "INSERT INTO signals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(
                    datetime.fromtimestamp(s.timestamp), s.bssid, s.ssid, s.vendor,
                    s.signal_dbm, s.dist_ft, s.jitter_ms, s.entropy, s.anomaly_type,
                    s.lat, s.lon, s.channel, s.frequency, s.frame_type,
                    s.he_capable, s.security, s.device_type,
                    getattr(s, 'mfp_capable', False),
                    getattr(s, 'is_randomized_mac', False),
                ) for s in signals_batch]
            )
        if alerts_batch:
            con.executemany(
                "INSERT INTO alerts (timestamp, bssid, anomaly_type, severity, details) VALUES (?,?,?,?,?)",
                [(
                    datetime.fromtimestamp(a.timestamp), a.bssid,
                    a.anomaly_type, a.severity, a.details
                ) for a in alerts_batch]
            )
        logger.info("Batch writer: flushed remaining data on shutdown")
    except Exception as e:
        logger.error(f"Batch writer shutdown flush error: {e}")
    finally:
        con.close()


# ── Action handlers (extracted from db_batch_writer) ─────────────────
# NOTE: "signal" and "alert" are handled directly in the batch loop
# (lines 357-360) and never reach the dispatch table.


def _handle_mission(con, data):
    """Insert mission log entry."""
    con.execute("INSERT INTO mission_logs VALUES (now(), ?)", [data])


def _handle_countermeasure(con, data):
    """Insert countermeasure log entry."""
    con.execute(
        "INSERT INTO countermeasure_log VALUES (now(), ?, ?, ?)",
        [data["bssid"], data["action"], data["packets"]]
    )


def _handle_chain(con, data):
    """Insert chain detection record."""
    con.execute(
        "INSERT INTO chain_detections VALUES (now(), ?, ?, ?, ?)",
        [data["chain_type"], data["devices"],
         data["correlation_score"], data["details"]]
    )


def _handle_p2p(con, data):
    """Insert P2P session record."""
    con.execute(
        "INSERT INTO p2p_sessions VALUES (now(), ?, ?, ?, ?)",
        [data["device_a"], data["device_b"],
         data["action_type"], data["duration_sec"]]
    )


def _handle_rule_hit(con, data):
    """Insert rule hit record."""
    con.execute(
        "INSERT INTO rule_hits VALUES (now(), ?, ?, ?, ?, ?)",
        [data["rule_id"], data["rule_name"],
         data["bssid"], data["severity"], data["details"]]
    )


def _handle_track(con, data):
    """Insert GPS track point."""
    con.execute(
        "INSERT INTO gps_track VALUES (?, ?, ?, ?, ?, ?)",
        [datetime.fromtimestamp(data.timestamp),
         data.lat, data.lon, data.alt,
         data.speed, data.heading]
    )


def _handle_ble(con, data):
    """Insert BLE device record."""
    con.execute(
        "INSERT INTO ble_devices "
        "(timestamp, mac, name, vendor, rssi, lat, lon, adv_type, distance_m) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [datetime.fromtimestamp(data["timestamp"]),
         data["mac"], data["name"], data["vendor"],
         data["rssi"], data["lat"], data["lon"],
         data["adv_type"], data.get("distance_m", 0.0)]
    )


def _handle_note_create(con, data):
    """Create a new mission note (optionally scoped to an investigation)."""
    con.execute(
        "INSERT INTO mission_notes "
        "(id, timestamp, operator, title, note, deleted, mission, tag, investigation_id) "
        "VALUES (?, now(), ?, ?, ?, false, ?, ?, ?)",
        [data["id"], data["operator"],
         data.get("title", ""), data["note"], data["mission"],
         data.get("tag", ""), data.get("investigation_id", "")]
    )


def _handle_note_update(con, data):
    """Update an existing mission note. Validates existence at write time to avoid TOCTOU."""
    exists = con.execute(
        "SELECT 1 FROM mission_notes WHERE id = ? LIMIT 1", [data["id"]]
    ).fetchone()
    if not exists:
        logger.warning(f"Note update skipped — note {data['id']} no longer exists")
        return
    tag = data.get("tag")
    if tag is not None:
        con.execute(
            "UPDATE mission_notes SET note = ?, tag = ? WHERE id = ?",
            [data["note"], tag, data["id"]]
        )
    else:
        con.execute(
            "UPDATE mission_notes SET note = ? WHERE id = ?",
            [data["note"], data["id"]]
        )


def _handle_note_delete(con, data):
    """Mark a mission note as deleted. Validates existence at write time."""
    exists = con.execute(
        "SELECT 1 FROM mission_notes WHERE id = ? LIMIT 1", [data["id"]]
    ).fetchone()
    if not exists:
        logger.warning(f"Note delete skipped — note {data['id']} no longer exists")
        return
    con.execute(
        "UPDATE mission_notes SET deleted = true WHERE id = ?",
        [data["id"]]
    )


def _handle_note_restore(con, data):
    """Restore a deleted mission note. Validates existence at write time."""
    exists = con.execute(
        "SELECT 1 FROM mission_notes WHERE id = ? LIMIT 1", [data["id"]]
    ).fetchone()
    if not exists:
        logger.warning(f"Note restore skipped — note {data['id']} no longer exists")
        return
    con.execute(
        "UPDATE mission_notes SET deleted = false WHERE id = ?",
        [data["id"]]
    )


def _handle_note_purge(con, data):
    """Permanently delete a mission note."""
    con.execute(
        "DELETE FROM mission_notes WHERE id = ?",
        [data["id"]]
    )


def _handle_identity_save(con, data):
    """Save or update a device identity record.

    Uses DELETE+INSERT instead of ON CONFLICT upsert to work around
    DuckDB index corruption bug that causes FATAL crashes on duplicate keys.
    """
    params = [data["identity_id"], data["primary_mac"],
              data["known_macs"], data["confidence"],
              data["fingerprint_hash"], data["clock_skew_ppm"],
              data["probe_cadence_ms"], data["ie_order_hash"],
              data["vendor"], data["device_type"],
              data["authorization"],
              datetime.fromtimestamp(data["first_seen"]) if data["first_seen"] else None,
              datetime.fromtimestamp(data["last_seen"]) if data["last_seen"] else None,
              data["observation_count"], data["alert_history"],
              data["risk_score"], data["tags"], data["notes"]]
    try:
        con.execute(
            "DELETE FROM device_identities WHERE identity_id = ?",
            [data["identity_id"]])
        con.execute(
            """INSERT INTO device_identities
               (identity_id, primary_mac, known_macs, confidence,
                fingerprint_hash, clock_skew_ppm, probe_cadence_ms,
                ie_order_hash, vendor, device_type, "authorization",
                first_seen, last_seen, observation_count,
                alert_history, risk_score, tags, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            params)
    except Exception as e:
        logger.warning(f"identity_save failed for {data['identity_id']}: {e}")


def _handle_identity_delete(con, data):
    """Delete a device identity record."""
    con.execute(
        "DELETE FROM device_identities WHERE identity_id = ?",
        [data["identity_id"]]
    )


def _handle_retention_prune(con, data):
    """Prune old signal and alert records based on retention policy."""
    hours = max(1, int(data.get("retention_hours", 24)))
    cutoff_epoch = time.time() - (hours * 3600)
    try:
        for table in ("signals", "alerts", "ble_devices", "gps_track"):
            con.execute(f"DELETE FROM {_safe_table(table)} WHERE timestamp < ?", [cutoff_epoch])
        logger.debug(f"DB retention: pruned records older than {hours}h")
    except Exception as e:
        logger.debug(f"DB retention error: {e}")



# ── Write helpers (called inside batch writer only) ───────────────

def _do_authorize(con, data: dict):
    """Authorize a device — insert into DB and update in-memory set."""
    bssid = data["bssid"]
    try:
        # FIX #5: Use ON CONFLICT for DuckDB compatibility
        con.execute(
            """INSERT INTO authorized_devices (bssid, vendor, ssid, added_at)
               VALUES (?, ?, ?, now())
               ON CONFLICT (bssid) DO UPDATE SET
                   vendor = EXCLUDED.vendor,
                   ssid = EXCLUDED.ssid,
                   added_at = EXCLUDED.added_at""",
            [bssid, data.get("vendor", ""), data.get("ssid", "")]
        )
        with state.lock:
            state.authorized_devices.add(bssid)
        logger.info(f"Authorized device: {bssid}")
    except Exception as e:
        logger.error(f"Authorize failed for {bssid}: {e}")


def _do_unauthorize(con, data: dict):
    """Remove a device from the authorized list."""
    bssid = data["bssid"]
    try:
        con.execute("DELETE FROM authorized_devices WHERE bssid = ?", [bssid])
        with state.lock:
            state.authorized_devices.discard(bssid)
        logger.debug(f"Unauthorized device: {bssid}")
    except Exception as e:
        logger.error(f"Unauthorize failed for {bssid}: {e}")


def _do_cleanup(con, data=None):
    """Delete data older than 24 hours (except mission_notes which use soft-delete)."""
    try:
        con.execute("DELETE FROM signals WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM alerts WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM countermeasure_log WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM chain_detections WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM rule_hits WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM gps_track WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM ble_devices WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM p2p_sessions WHERE timestamp < now() - interval '24 hours'")
        con.execute("DELETE FROM adversarial_detections WHERE timestamp < now() - interval '7 days'")
        con.execute("DELETE FROM rsn_changes WHERE timestamp < now() - interval '7 days'")
        # Purge soft-deleted notes older than 30 days
        con.execute(
            "DELETE FROM mission_notes "
            "WHERE deleted = true AND timestamp < now() - interval '30 days'"
        )
        logger.info("Cleanup: removed data older than 24h")
    except Exception as e:
        logger.error(f"Cleanup failed: {e}")


def _handle_investigation_upsert(con, data):
    """Create or update an investigation (INSERT OR REPLACE avoids DELETE gap)."""
    con.execute(
        """INSERT OR REPLACE INTO investigations
           (id, title, description, status, severity, operator,
            created_at, updated_at, closed_at, auto_created, tags, mission)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [data["id"], data["title"], data.get("description", ""),
         data.get("status", "open"), data.get("severity", "medium"),
         data.get("operator", ""),
         data["created_at"], data["updated_at"],
         data.get("closed_at"), data.get("auto_created", False),
         data.get("tags", ""), data.get("mission", "")]
    )


def _handle_investigation_update(con, data):
    """Update investigation fields without DELETE+INSERT (avoids 404 race)."""
    fields = []
    params = []
    for col in ("title", "description", "status", "severity", "tags",
                "updated_at", "closed_at"):
        if col in data:
            fields.append(f"{col} = ?")
            params.append(data[col])
    if fields:
        params.append(data["id"])
        con.execute(
            f"UPDATE investigations SET {', '.join(fields)} WHERE id = ?",
            params
        )


def _handle_investigation_delete(con, data):
    """Delete an investigation and all its items/timeline."""
    inv_id = data["id"]
    con.execute("DELETE FROM investigation_timeline WHERE investigation_id = ?", [inv_id])
    con.execute("DELETE FROM investigation_items WHERE investigation_id = ?", [inv_id])
    con.execute("DELETE FROM investigations WHERE id = ?", [inv_id])
    # Unlink notes (don't delete them, just clear investigation_id)
    con.execute(
        "UPDATE mission_notes SET investigation_id = '' WHERE investigation_id = ?",
        [inv_id]
    )


def _handle_investigation_add_item(con, data):
    """Add an item (device, alert, chain, etc.) to an investigation."""
    con.execute(
        """INSERT INTO investigation_items
           (id, investigation_id, item_type, item_id, item_label, item_data, added_by, added_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, now())""",
        [data["id"], data["investigation_id"], data["item_type"],
         data["item_id"], data.get("item_label", ""),
         data.get("item_data", ""), data.get("added_by", "")]
    )
    # Also update investigation's updated_at
    con.execute(
        "UPDATE investigations SET updated_at = now() WHERE id = ?",
        [data["investigation_id"]]
    )


def _handle_investigation_remove_item(con, data):
    """Remove an item from an investigation."""
    con.execute(
        "DELETE FROM investigation_items WHERE id = ?",
        [data["id"]]
    )


def _handle_investigation_log(con, data):
    """Add an entry to the investigation audit timeline."""
    con.execute(
        """INSERT INTO investigation_timeline
           (id, investigation_id, timestamp, action, operator, details)
           VALUES (?, ?, now(), ?, ?, ?)""",
        [data["id"], data["investigation_id"], data["action"],
         data.get("operator", ""), data.get("details", "")]
    )


def _handle_situation_upsert(con, data):
    """Insert or update a situation record."""
    con.execute(
        """INSERT INTO situations
           (id, hypothesis_id, summary, severity, devices, observations,
            created_at, updated_at, escalated, resolved, resolve_reason)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (id) DO UPDATE SET
               summary = EXCLUDED.summary,
               severity = EXCLUDED.severity,
               devices = EXCLUDED.devices,
               observations = EXCLUDED.observations,
               updated_at = EXCLUDED.updated_at,
               escalated = EXCLUDED.escalated,
               resolved = EXCLUDED.resolved,
               resolve_reason = EXCLUDED.resolve_reason""",
        [data["id"], data["hypothesis_id"], data["summary"],
         data["severity"], data["devices"], data["observations"],
         data["created_at"], data["updated_at"],
         data["escalated"], data["resolved"], data["resolve_reason"]]
    )


# ── Action handler dispatch dictionary ────────────────────────────────
def _handle_clear_events(con, data: dict):
    """Clear all alerts and signals from DuckDB and in-memory state."""
    tables = data.get("tables", ["alerts", "signals"])
    for table in tables:
        if table in ("alerts", "signals", "chain_detections", "rule_hits",
                     "adversarial_detections", "rsn_changes"):
            try:
                con.execute(f"DELETE FROM {_safe_table(table)}")
                logger.info(f"Cleared table: {table}")
            except Exception as e:
                logger.debug(f"clear_events: failed to clear {table}: {e}")
    # Clear in-memory state
    state.recent_alerts.clear()
    state._alert_cooldowns.clear()
    logger.info("Cleared in-memory alerts and cooldowns")


def _handle_audit_log(con, data):
    """Insert an audit log entry."""
    con.execute(
        """INSERT INTO audit_log
           (seq_id, timestamp, ts_us, category, action, operator, target,
            details, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [data.get("seq_id", 0), data.get("timestamp"), data.get("ts_us", 0),
         data.get("category", ""), data.get("action", ""),
         data.get("operator", ""), data.get("target", ""),
         data.get("details", ""), data.get("prev_hash", ""),
         data.get("entry_hash", "")]
    )


def _handle_pcap_metadata(con, data):
    """Insert or update PCAP capture metadata."""
    con.execute(
        """INSERT INTO pcap_metadata
           (id, filename, filepath, capture_type, trigger_alert_type,
            trigger_bssid, trigger_severity, start_time, end_time,
            packet_count, file_size_bytes, bssids_seen, ssids_seen,
            channels_seen, frame_types)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (id) DO UPDATE SET
               packet_count = EXCLUDED.packet_count,
               file_size_bytes = EXCLUDED.file_size_bytes,
               end_time = EXCLUDED.end_time,
               bssids_seen = EXCLUDED.bssids_seen,
               ssids_seen = EXCLUDED.ssids_seen,
               channels_seen = EXCLUDED.channels_seen,
               frame_types = EXCLUDED.frame_types""",
        [data["id"], data["filename"], data["filepath"],
         data.get("capture_type", "manual"),
         data.get("trigger_alert_type", ""),
         data.get("trigger_bssid", ""),
         data.get("trigger_severity", ""),
         data.get("start_time"), data.get("end_time"),
         data.get("packet_count", 0),
         data.get("file_size_bytes", 0),
         data.get("bssids_seen", ""),
         data.get("ssids_seen", ""),
         data.get("channels_seen", ""),
         data.get("frame_types", "")]
    )


ACTION_HANDLERS = {
    "authorize": _do_authorize,
    "unauthorize": _do_unauthorize,
    "mission": _handle_mission,
    "countermeasure": _handle_countermeasure,
    "cleanup": _do_cleanup,
    "chain": _handle_chain,
    "p2p": _handle_p2p,
    "rule_hit": _handle_rule_hit,
    "track": _handle_track,
    "ble": _handle_ble,
    "note_create": _handle_note_create,
    "note_update": _handle_note_update,
    "note_delete": _handle_note_delete,
    "note_restore": _handle_note_restore,
    "note_purge": _handle_note_purge,
    "identity_save": _handle_identity_save,
    "identity_delete": _handle_identity_delete,
    "retention_prune": _handle_retention_prune,
    "situation_upsert": _handle_situation_upsert,
    "clear_events": _handle_clear_events,
    "investigation_upsert": _handle_investigation_upsert,
    "investigation_update": _handle_investigation_update,
    "investigation_delete": _handle_investigation_delete,
    "investigation_add_item": _handle_investigation_add_item,
    "investigation_remove_item": _handle_investigation_remove_item,
    "investigation_log": _handle_investigation_log,
    "pcap_metadata": _handle_pcap_metadata,
    "audit_log": _handle_audit_log,
}


# ── Memory Pruning ────────────────────────────────────────────────
# Core prune logic lives in state.GlobalState.prune_*() methods.
# This module only handles the loop + external (non-state) pruning.


def _prune_external(now):
    """
    Prunes rule._last_fired, burst_detector, DB retention,
    and wifi_handler throttle cache.
    Returns count of pruned entries.
    """
    tc = typed_config()
    pruned = 0

    # Alert cooldowns — delegated to state
    pruned += state.prune_cooldowns(now)

    # Prune Rule._last_fired dicts (outside state.lock — rules have own locks)
    try:
        if state.rules_engine:
            MAX_RULE_FIRED_AGE = 600  # 10 minutes
            for rule in state.rules_engine.rules:
                with rule._lock:
                    stale_fired = [
                        b for b, t in rule._last_fired.items()
                        if now - t > MAX_RULE_FIRED_AGE
                    ]
                    for b in stale_fired:
                        del rule._last_fired[b]
                    pruned += len(stale_fired)
    except Exception as e:
        logger.debug(f"Rule pruning error: {e}")

    # Prune DistributedBurstDetector stale entries (outside state.lock)
    try:
        if state.burst_detector:
            bd = state.burst_detector
            cutoff = now - CONFIG.get("distributed_burst_window", 10)
            bd._global_prune(cutoff)
    except Exception as e:
        logger.debug(f"Burst detector pruning error: {e}")

    # DB retention: queue deletion of old signals (configurable, default 24h)
    try:
        retention_hours = tc.storage.signal_retention_hours
        if retention_hours > 0:
            state.write_queue.put(("retention_prune", {
                "retention_hours": retention_hours,
            }))
    except Exception as e:
        logger.debug(f"DB retention queue error: {e}")

    # Prune wifi_handler alert throttle cache (outside state.lock)
    try:
        from wifi_handler import prune_airsnitch_throttle_cache
        prune_airsnitch_throttle_cache(now)
    except ImportError as e:
        logger.debug(f"DuckDB import failed: {e}")

    # Prune clock skew tracking for BSSIDs no longer observed
    try:
        from engines.clock_skew import prune
        prune()
    except ImportError as e:
        logger.debug(f"DuckDB import failed: {e}")
    except (RuntimeError, ValueError, OSError, KeyError, TypeError) as e:
        logger.error(f"engines.clock_skew.prune() failed: {e}")

    return pruned


def memory_pruner():
    """
    Background thread that periodically prunes in-memory data structures
    to prevent unbounded growth during long missions.

    Core pruning is delegated to state.prune_*() methods.
    External pruning (rules, burst detector, DB retention) stays here.
    """
    PRUNE_INTERVAL = 300

    while not state.shutdown.is_set():
        try:
            state.shutdown.wait(PRUNE_INTERVAL)
            if state.shutdown.is_set():
                break
            now = time.time()
            pruned = 0
            with state.lock:
                pruned += state.prune_core(now)
                pruned += state.prune_airsnitch(now)
                pruned += state.prune_unbounded()
                # Prune zone engine (device_zones + _rssi_ema for stale MACs)
                if state.zone_engine:
                    active = set(state.device_history.keys())
                    state.zone_engine.prune(active)
            pruned += _prune_external(now)
            if pruned:
                logger.debug(f"Memory pruner: removed {pruned} stale entries")
        except Exception as e:
            logger.error(f"Memory pruner error: {e}")


# ═══════════════════════════════════════════════════════════════════
#  Engine Persistence — save/restore trained models & baselines
# ═══════════════════════════════════════════════════════════════════

def _get_persist_connection():
    """Get a dedicated connection for persistence writes.

    These run on shutdown or periodic save — NOT through the batch writer.
    Uses a separate connection so we don't dirty the read pool.

    IMPORTANT: Callers MUST close this connection when done to prevent resource leaks.
    Pattern:
        con = _get_persist_connection()
        try:
            con.execute(...)
        finally:
            con.close()
    """
    return duckdb.connect(CONFIG["db_path"])


def save_autoencoder_weights():
    """Persist autoencoder model weights to database."""
    import json
    engine = getattr(state, 'autoencoder_engine', None)
    if not engine or not engine._model.trained:
        return
    con = _get_persist_connection()
    try:
        weights_json = json.dumps(engine._model.get_weights_dict())
        con.execute("""
            INSERT INTO autoencoder_state (id, weights, trained, threshold, train_samples, updated_at)
            VALUES (1, ?, true, ?, ?, now())
            ON CONFLICT (id) DO UPDATE SET
                weights = EXCLUDED.weights,
                trained = EXCLUDED.trained,
                threshold = EXCLUDED.threshold,
                train_samples = EXCLUDED.train_samples,
                updated_at = EXCLUDED.updated_at
        """, [weights_json, engine._model.threshold, len(engine._training_data)])
        logger.info("[persistence] Autoencoder weights saved")
    except Exception as e:
        logger.error(f"Failed to save autoencoder weights: {e}")
    finally:
        con.close()


def load_autoencoder_weights():
    """Restore autoencoder model weights from database."""
    import json
    engine = getattr(state, 'autoencoder_engine', None)
    if not engine:
        return False
    try:
        rows = db_read("SELECT weights, trained FROM autoencoder_state WHERE id = 1")
        if rows and rows[0][1]:  # trained = True
            weights = json.loads(rows[0][0])
            engine._model.load_weights_dict(weights)
            logger.info("[persistence] Autoencoder weights restored")
            state.set_service_status("Autoencoder", {"status": "running", "reason": "Restored from DB"})
            return True
    except Exception as e:
        logger.debug(f"Failed to load autoencoder weights: {e}")
    return False


def save_rsn_baselines():
    """Persist RSN baseline fingerprints to database."""
    import json
    engine = getattr(state, 'rsn_compare_engine', None)
    if not engine:
        return
    con = _get_persist_connection()
    try:
        with engine._lock:
            for bssid, fp in engine._baseline.items():
                con.execute("""
                    INSERT INTO rsn_baselines (bssid, rsn_hash, rsn_bytes, first_seen, last_seen, change_count)
                    VALUES (?, ?, ?, now(), now(), 0)
                    ON CONFLICT (bssid) DO UPDATE SET
                        rsn_hash = EXCLUDED.rsn_hash,
                        last_seen = EXCLUDED.last_seen
                """, [bssid, fp.raw_hash, fp.raw_bytes.hex()])
            # Save recent changes
            for bssid, changes in engine._changes.items():
                for c in changes:
                    con.execute("""
                        INSERT INTO rsn_changes (timestamp, bssid, old_hash, new_hash, similarity, is_downgrade, differences)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, [datetime.fromtimestamp(c["timestamp"]), bssid, c["old_hash"],
                          c["new_hash"], c["similarity"], c.get("is_downgrade", False),
                          json.dumps(c["differences"])])
        logger.info("[persistence] RSN baselines saved")
    except Exception as e:
        logger.error(f"Failed to save RSN baselines: {e}")
    finally:
        con.close()


def load_rsn_baselines():
    """Restore RSN baseline fingerprints from database."""
    engine = getattr(state, 'rsn_compare_engine', None)
    if not engine:
        return False
    try:
        rows = db_read("SELECT bssid, rsn_hash, rsn_bytes FROM rsn_baselines")
        if not rows:
            return False
        from engines.rsn_compare import RSNFingerprint
        restored = 0
        with engine._lock:
            for bssid, _rsn_hash, rsn_hex in rows:
                try:
                    fp = RSNFingerprint.from_bytes(bytes.fromhex(rsn_hex))
                    if fp:
                        engine._baseline[bssid] = fp
                        engine._current[bssid] = fp
                        restored += 1
                except Exception:
                    continue
        if restored:
            logger.info(f"[persistence] Restored {restored} RSN baselines")
            return True
    except Exception as e:
        logger.debug(f"Failed to load RSN baselines: {e}")
    return False


def save_deauth_baselines():
    """Persist deauth statistical baselines to database."""
    engine = getattr(state, 'deauth_baseline', None)
    if not engine:
        return
    con = _get_persist_connection()
    try:
        with engine._lock:
            for source, baseline in engine._baselines.items():
                con.execute("""
                    INSERT INTO deauth_baselines (source_mac, mean_rate, std_rate, sample_count, updated_at)
                    VALUES (?, ?, ?, ?, now())
                    ON CONFLICT (source_mac) DO UPDATE SET
                        mean_rate = EXCLUDED.mean_rate,
                        std_rate = EXCLUDED.std_rate,
                        sample_count = EXCLUDED.sample_count,
                        updated_at = EXCLUDED.updated_at
                """, [source, baseline["mean"], baseline["std"], baseline["sample_count"]])
        logger.info("[persistence] Deauth baselines saved")
    except Exception as e:
        logger.error(f"Failed to save deauth baselines: {e}")
    finally:
        con.close()


def load_deauth_baselines():
    """Restore deauth statistical baselines from database."""
    engine = getattr(state, 'deauth_baseline', None)
    if not engine:
        return False
    try:
        rows = db_read("SELECT source_mac, mean_rate, std_rate, sample_count FROM deauth_baselines")
        if not rows:
            return False
        restored = 0
        with engine._lock:
            for source, mean, std, count in rows:
                engine._baselines[source] = {
                    "mean": mean,
                    "std": max(std, 0.5),
                    "sample_count": count,
                    "last_computed": time.time(),
                }
                restored += 1
        if restored:
            logger.info(f"[persistence] Restored {restored} deauth baselines")
            return True
    except Exception as e:
        logger.debug(f"Failed to load deauth baselines: {e}")
    return False


def save_adversarial_detection(detection: dict):
    """Persist a single adversarial detection to database."""
    import json
    con = _get_persist_connection()
    try:
        con.execute("""
            INSERT INTO adversarial_detections (timestamp, mac, score, indicators, details)
            VALUES (?, ?, ?, ?, ?)
        """, [
            datetime.fromtimestamp(detection["timestamp"]),
            detection["mac"],
            detection["score"],
            json.dumps(detection.get("indicators", [])),
            json.dumps(detection),
        ])
    except Exception as e:
        logger.debug(f"Failed to save adversarial detection: {e}")
    finally:
        con.close()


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
    con = duckdb.connect(CONFIG["db_path"])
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
    for q in (state.write_queue, state.signal_queue, state.alert_queue):
        while not q.empty():
            try:
                q.get_nowait()
            except Exception:
                break

    logger.info(f"Full reset: cleared {len(cleared)} tables and in-memory state")
    return cleared


def save_all_engine_state():
    """Save all engine states to database. Call on graceful shutdown."""
    save_autoencoder_weights()
    save_rsn_baselines()
    save_deauth_baselines()
    logger.info("[persistence] All engine states saved")


def load_all_engine_state():
    """Restore all engine states from database. Call on startup."""
    results = []
    results.append(("autoencoder", load_autoencoder_weights()))
    results.append(("rsn_baselines", load_rsn_baselines()))
    results.append(("deauth_baselines", load_deauth_baselines()))
    loaded = [name for name, ok in results if ok]
    if loaded:
        logger.info(f"[persistence] Restored engines: {', '.join(loaded)}")
    return results
