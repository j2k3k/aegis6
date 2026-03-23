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
from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.db")

# ── Read connection pool (one per thread) ─────────────────────────
_read_local = threading.local()


# ── Schema ────────────────────────────────────────────────────────

def init_db():
    """Create tables and load authorized devices into memory."""
    con = duckdb.connect(CONFIG["db_path"])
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
            severity VARCHAR, details VARCHAR
        );
        CREATE TABLE IF NOT EXISTS mission_logs (timestamp TIMESTAMP, note TEXT);
        CREATE TABLE IF NOT EXISTS mission_notes (
            id          VARCHAR PRIMARY KEY,
            timestamp   TIMESTAMP NOT NULL,
            operator    VARCHAR DEFAULT '',
            note        TEXT NOT NULL,
            deleted     BOOLEAN DEFAULT false,
            mission     VARCHAR DEFAULT '',
            tag         VARCHAR DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS countermeasure_log (
            timestamp TIMESTAMP, target_bssid VARCHAR, action VARCHAR, packets_sent INTEGER
        );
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
        CREATE TABLE IF NOT EXISTS gps_track (
            timestamp TIMESTAMP, lat FLOAT, lon FLOAT, alt FLOAT,
            speed FLOAT, heading FLOAT
        );
        CREATE INDEX IF NOT EXISTS idx_signals_ts ON signals(timestamp);
        CREATE INDEX IF NOT EXISTS idx_signals_bssid ON signals(bssid);
        CREATE INDEX IF NOT EXISTS idx_signals_bssid_ts ON signals(bssid, timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_bssid ON alerts(bssid);
        CREATE INDEX IF NOT EXISTS idx_alerts_bssid_ts ON alerts(bssid, timestamp);
        CREATE INDEX IF NOT EXISTS idx_ble_mac ON ble_devices(mac);
        CREATE INDEX IF NOT EXISTS idx_ble_ts ON ble_devices(timestamp);
        CREATE INDEX IF NOT EXISTS idx_rule_hits_bssid ON rule_hits(bssid);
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

        -- Autoencoder model persistence
        CREATE TABLE IF NOT EXISTS autoencoder_state (
            id          INTEGER PRIMARY KEY DEFAULT 1,
            weights     VARCHAR,
            trained     BOOLEAN DEFAULT false,
            threshold   DOUBLE DEFAULT 0.0,
            train_samples INTEGER DEFAULT 0,
            updated_at  TIMESTAMP
        );

        -- RSN IE baseline fingerprints
        CREATE TABLE IF NOT EXISTS rsn_baselines (
            bssid       VARCHAR PRIMARY KEY,
            rsn_hash    VARCHAR,
            rsn_bytes   VARCHAR,
            first_seen  TIMESTAMP,
            last_seen   TIMESTAMP,
            change_count INTEGER DEFAULT 0
        );

        -- RSN change history
        CREATE TABLE IF NOT EXISTS rsn_changes (
            timestamp   TIMESTAMP,
            bssid       VARCHAR,
            old_hash    VARCHAR,
            new_hash    VARCHAR,
            similarity  FLOAT,
            is_downgrade BOOLEAN,
            differences VARCHAR
        );
        CREATE INDEX IF NOT EXISTS idx_rsn_changes_bssid ON rsn_changes(bssid);

        -- Statistical deauth baselines
        CREATE TABLE IF NOT EXISTS deauth_baselines (
            source_mac  VARCHAR PRIMARY KEY,
            mean_rate   DOUBLE,
            std_rate    DOUBLE,
            sample_count INTEGER,
            updated_at  TIMESTAMP
        );

        -- Adversarial detections log
        CREATE TABLE IF NOT EXISTS adversarial_detections (
            timestamp   TIMESTAMP,
            mac         VARCHAR,
            score       INTEGER,
            indicators  VARCHAR,
            details     VARCHAR
        );
        CREATE INDEX IF NOT EXISTS idx_adversarial_ts ON adversarial_detections(timestamp);

        CREATE INDEX IF NOT EXISTS idx_gps_ts ON gps_track(timestamp);
        CREATE INDEX IF NOT EXISTS idx_rule_hits_ts ON rule_hits(timestamp);
        CREATE INDEX IF NOT EXISTS idx_notes_ts ON mission_notes(timestamp);
        CREATE INDEX IF NOT EXISTS idx_identity_mac ON device_identities(primary_mac);
    """)

    # ── Migrate legacy mission_logs → mission_notes (one-time) ────
    try:
        old_count = con.execute("SELECT count(*) FROM mission_logs").fetchone()[0]
        new_count = con.execute("SELECT count(*) FROM mission_notes").fetchone()[0]
        if old_count > 0 and new_count == 0:
            con.execute("""
                INSERT INTO mission_notes (id, timestamp, operator, note, deleted, mission)
                SELECT substr(md5(random()::text), 1, 8), timestamp, '', note, false, ''
                FROM mission_logs
            """)
            logger.info(f"Migrated {old_count} notes from mission_logs → mission_notes")
    except Exception as e:
        logger.error(f"Failed to migrate mission_logs to mission_notes: {e}")

    # ── Migrate ble_devices: add distance_m if missing ──────────
    try:
        cols = [r[0] for r in con.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'ble_devices'"
        ).fetchall()]
        if cols and "distance_m" not in cols:
            con.execute("ALTER TABLE ble_devices ADD COLUMN distance_m FLOAT DEFAULT 0.0")
            logger.info("Migrated ble_devices: added distance_m column")
    except Exception as e:
        logger.debug(f"BLE schema migration check: {e}")

    # ── Migrate mission_notes: add tag if missing ──────────────
    try:
        cols = [r[0] for r in con.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'mission_notes'"
        ).fetchall()]
        if cols and "tag" not in cols:
            con.execute("ALTER TABLE mission_notes ADD COLUMN tag VARCHAR DEFAULT ''")
            logger.info("Migrated mission_notes: added tag column")
    except Exception as e:
        logger.debug(f"Notes tag migration check: {e}")

    # ── Migrate signals: add mfp_capable + is_randomized_mac if missing
    try:
        cols = [r[0] for r in con.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'signals'"
        ).fetchall()]
        if cols and "mfp_capable" not in cols:
            con.execute("ALTER TABLE signals ADD COLUMN mfp_capable BOOLEAN DEFAULT false")
            logger.info("Migrated signals: added mfp_capable column")
        if cols and "is_randomized_mac" not in cols:
            con.execute("ALTER TABLE signals ADD COLUMN is_randomized_mac BOOLEAN DEFAULT false")
            logger.info("Migrated signals: added is_randomized_mac column")
    except Exception as e:
        logger.debug(f"Signals schema migration check: {e}")

    # Load authorized devices into in-memory set
    rows = con.execute("SELECT bssid FROM authorized_devices").fetchall()
    state.authorized_devices = {r[0] for r in rows}
    logger.info(f"Loaded {len(state.authorized_devices)} authorized devices")

    con.close()
    logger.info("Database initialized")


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
        return [dict(zip(columns, row)) for row in rows]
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
                len(signals_batch) >= CONFIG.get("db_batch_size", 50)
                or now - last_flush >= CONFIG.get("db_batch_interval", 5)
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
                    "INSERT INTO alerts VALUES (?,?,?,?,?)",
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
                "INSERT INTO signals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(
                    datetime.fromtimestamp(s.timestamp), s.bssid, s.ssid, s.vendor,
                    s.signal_dbm, s.dist_ft, s.jitter_ms, s.entropy, s.anomaly_type,
                    s.lat, s.lon, s.channel, s.frequency, s.frame_type,
                    s.he_capable, s.security, s.device_type
                ) for s in signals_batch]
            )
        if alerts_batch:
            con.executemany(
                "INSERT INTO alerts VALUES (?,?,?,?,?)",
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

def _handle_signal(con, data):
    """Batch handler appends to signals_batch (handled separately)."""
    # This is a no-op here; signals are batched outside the handler
    pass


def _handle_alert(con, data):
    """Batch handler appends to alerts_batch (handled separately)."""
    # This is a no-op here; alerts are batched outside the handler
    pass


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
    """Create a new mission note."""
    con.execute(
        "INSERT INTO mission_notes "
        "(id, timestamp, operator, note, deleted, mission, tag) "
        "VALUES (?, now(), ?, ?, false, ?, ?)",
        [data["id"], data["operator"],
         data["note"], data["mission"],
         data.get("tag", "")]
    )


def _handle_note_update(con, data):
    """Update an existing mission note."""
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
    """Mark a mission note as deleted."""
    con.execute(
        "UPDATE mission_notes SET deleted = true WHERE id = ?",
        [data["id"]]
    )


def _handle_note_restore(con, data):
    """Restore a deleted mission note."""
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
    """Save or update a device identity record."""
    con.execute(
        """INSERT INTO device_identities
           (identity_id, primary_mac, known_macs, confidence,
            fingerprint_hash, clock_skew_ppm, probe_cadence_ms,
            ie_order_hash, vendor, device_type, "authorization",
            first_seen, last_seen, observation_count,
            alert_history, risk_score, tags, notes)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (identity_id) DO UPDATE SET
               primary_mac = EXCLUDED.primary_mac,
               known_macs = EXCLUDED.known_macs,
               confidence = EXCLUDED.confidence,
               fingerprint_hash = EXCLUDED.fingerprint_hash,
               clock_skew_ppm = EXCLUDED.clock_skew_ppm,
               probe_cadence_ms = EXCLUDED.probe_cadence_ms,
               ie_order_hash = EXCLUDED.ie_order_hash,
               vendor = EXCLUDED.vendor,
               device_type = EXCLUDED.device_type,
               "authorization" = EXCLUDED."authorization",
               last_seen = EXCLUDED.last_seen,
               observation_count = EXCLUDED.observation_count,
               alert_history = EXCLUDED.alert_history,
               risk_score = EXCLUDED.risk_score,
               tags = EXCLUDED.tags,
               notes = EXCLUDED.notes""",
        [data["identity_id"], data["primary_mac"],
         data["known_macs"], data["confidence"],
         data["fingerprint_hash"], data["clock_skew_ppm"],
         data["probe_cadence_ms"], data["ie_order_hash"],
         data["vendor"], data["device_type"],
         data["authorization"],
         datetime.fromtimestamp(data["first_seen"]) if data["first_seen"] else None,
         datetime.fromtimestamp(data["last_seen"]) if data["last_seen"] else None,
         data["observation_count"], data["alert_history"],
         data["risk_score"], data["tags"], data["notes"]]
    )


def _handle_identity_delete(con, data):
    """Delete a device identity record."""
    con.execute(
        "DELETE FROM device_identities WHERE identity_id = ?",
        [data["identity_id"]]
    )


def _handle_retention_prune(con, data):
    """Prune old signal and alert records based on retention policy."""
    hours = data.get("retention_hours", 24)
    try:
        con.execute(
            "DELETE FROM signals WHERE timestamp < "
            f"CURRENT_TIMESTAMP - INTERVAL '{int(hours)} hours'"
        )
        con.execute(
            "DELETE FROM alerts WHERE timestamp < "
            f"CURRENT_TIMESTAMP - INTERVAL '{int(hours)} hours'"
        )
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
        state.authorized_devices.add(bssid)
        logger.info(f"Authorized device: {bssid}")
    except Exception as e:
        logger.error(f"Authorize failed for {bssid}: {e}")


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


# ── Action handler dispatch dictionary ────────────────────────────────
ACTION_HANDLERS = {
    "signal": _handle_signal,
    "alert": _handle_alert,
    "authorize": _do_authorize,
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
}


# ── Memory Pruning ────────────────────────────────────────────────

def _prune_core_state(now, max_device_age, max_deauth_age, max_probe_clients):
    """
    Prunes device_history, deauth entries, probe_tracker, p2p_sessions, ble_devices.
    All operations run inside state.lock.
    Returns count of pruned entries.
    """
    pruned = 0

    # ── Prune device_history ──────────────────────────
    stale = [
        b for b, d in state.device_history.items()
        if now - d.last_seen > max_device_age
    ]
    for b in stale:
        del state.device_history[b]
        pruned += 1

    # ── Prune deauth entries from device_history ────
    # check_deauth_flood() stores entries as "deauth_{bssid}"
    stale_deauth = [
        k for k, dev in state.device_history.items()
        if k.startswith("deauth_") and now - dev.last_seen > max_deauth_age
    ]
    for k in stale_deauth:
        del state.device_history[k]
        pruned += 1

    # ── Prune probe_tracker ──────────────────────────
    if len(state.probe_tracker) > max_probe_clients:
        excess = len(state.probe_tracker) - max_probe_clients
        for key in list(state.probe_tracker.keys())[:excess]:
            del state.probe_tracker[key]
        pruned += excess

    # ── Prune p2p_sessions ───────────────────────────
    stale_p2p = [
        k for k, v in state.p2p_sessions.items()
        if hasattr(v, 'last_seen') and now - v.last_seen > max_device_age
    ]
    for k in stale_p2p:
        del state.p2p_sessions[k]
        pruned += 1

    # ── Prune BLE devices ────────────────────────────
    stale_ble = [
        mac for mac, d in state.ble_devices.items()
        if now - d.last_seen > max_device_age
    ]
    for mac in stale_ble:
        del state.ble_devices[mac]
        pruned += 1

    return pruned


def _prune_airsnitch_trackers(now, max_tracker_age, max_tracker_size):
    """
    Prunes mac_seq_tracker, mac_bssid_map, tods_burst_tracker,
    broadcast_reflection_tracker, ap_broadcast_rate/rssi_baseline/broadcast_baseline,
    mesh_beacons, mesh_action_sources.
    All operations run inside state.lock.
    Returns count of pruned entries.
    """
    pruned = 0

    # mac_seq_tracker: prune stale entries
    stale_seq = [
        mac for mac, t in state.mac_seq_tracker.items()
        if now - t.get("last_time", 0) > max_tracker_age
    ]
    for mac in stale_seq:
        del state.mac_seq_tracker[mac]
        pruned += 1

    # mac_bssid_map: prune MACs no longer in device_history
    stale_bssid_map = [
        mac for mac in state.mac_bssid_map
        if mac not in state.device_history
        and mac not in state.mac_seq_tracker
    ]
    for mac in stale_bssid_map[:200]:
        del state.mac_bssid_map[mac]
        pruned += 1

    # tods_burst_tracker: prune old entries
    stale_burst = [
        mac for mac, dq in state.tods_burst_tracker.items()
        if not dq or (now - max(dq) > max_tracker_age)
    ]
    for mac in stale_burst:
        del state.tods_burst_tracker[mac]
        pruned += 1

    # broadcast_reflection_tracker: prune old entries
    stale_bcast = [
        mac for mac, dq in state.broadcast_reflection_tracker.items()
        if not dq or (now - max(dq) > max_tracker_age)
    ]
    for mac in stale_bcast:
        del state.broadcast_reflection_tracker[mac]
        pruned += 1

    # ap_broadcast_rate / ap_rssi_baseline / ap_broadcast_baseline:
    # prune APs no longer tracked
    for tracker_dict in (state.ap_broadcast_rate,
                         state.ap_rssi_baseline,
                         state.ap_broadcast_baseline):
        stale_ap = [
            b for b in tracker_dict
            if b not in state.device_history
        ]
        for b in stale_ap:
            del tracker_dict[b]
            pruned += 1

    # mesh_beacons / mesh_action_sources: cap size
    if len(state.mesh_beacons) > max_tracker_size:
        excess = list(state.mesh_beacons.keys())[
            :len(state.mesh_beacons) - max_tracker_size
        ]
        for k in excess:
            del state.mesh_beacons[k]
            pruned += 1

    if len(state.mesh_action_sources) > max_tracker_size:
        excess = list(state.mesh_action_sources.keys())[
            :len(state.mesh_action_sources) - max_tracker_size
        ]
        for k in excess:
            del state.mesh_action_sources[k]
            pruned += 1

    return pruned


def _prune_unbounded_dicts(max_tracking_size):
    """
    Prunes suspicion_tracker, detection_hits, vendor_cluster_tracker,
    new_ap_tracker, learned_devices, clock_skew_cache,
    sn_continuity_candidates, ie_fingerprint_to_macs, beacon_hash_baseline.
    All operations run inside state.lock.
    Returns count of pruned entries.
    """
    pruned = 0

    # suspicion_tracker: track suspicious devices
    if len(state.suspicion_tracker) > max_tracking_size:
        sorted_entries = sorted(
            state.suspicion_tracker.items(),
            key=lambda x: x[1].get("last_flagged", 0)
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.suspicion_tracker[k]
            pruned += 1

    # detection_hits: per-MAC detection type tracking
    if len(state.detection_hits) > max_tracking_size:
        sorted_entries = sorted(
            state.detection_hits.items(),
            key=lambda x: max(x[1].values()) if x[1] else 0
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.detection_hits[k]
            pruned += 1

    # vendor_cluster_tracker: rogue vendor clustering
    if len(state.vendor_cluster_tracker) > max_tracking_size:
        sorted_entries = sorted(
            state.vendor_cluster_tracker.items(),
            key=lambda x: x[1].get("last_seen", 0)
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.vendor_cluster_tracker[k]
            pruned += 1

    # new_ap_tracker: newly discovered APs
    if len(state.new_ap_tracker) > max_tracking_size:
        sorted_entries = sorted(
            state.new_ap_tracker.items(),
            key=lambda x: x[1].get("first_seen", 0)
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.new_ap_tracker[k]
            pruned += 1

    # learned_devices: baseline learning profiles
    if len(state.learned_devices) > max_tracking_size:
        sorted_entries = sorted(
            state.learned_devices.items(),
            key=lambda x: x[1].get("last_seen", 0) if isinstance(x[1], dict) else 0
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.learned_devices[k]
            pruned += 1

    # clock_skew_cache: WiFi 6 clock skew fingerprints
    if len(state.clock_skew_cache) > max_tracking_size:
        sorted_entries = sorted(
            state.clock_skew_cache.items(),
            key=lambda x: x[1].get("sample_count", 0) if isinstance(x[1], dict) else 0
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.clock_skew_cache[k]
            pruned += 1

    # sn_continuity_candidates: MAC de-randomization tracking
    if len(state.sn_continuity_candidates) > max_tracking_size:
        sorted_entries = sorted(
            state.sn_continuity_candidates.items(),
            key=lambda x: x[1].get("last_time", 0) if isinstance(x[1], dict) else 0
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.sn_continuity_candidates[k]
            pruned += 1

    # ie_fingerprint_to_macs: IE fingerprint clustering
    if len(state.ie_fingerprint_to_macs) > max_tracking_size:
        # Keep entries with the most MACs
        sorted_entries = sorted(
            state.ie_fingerprint_to_macs.items(),
            key=lambda x: len(x[1])
        )
        excess = sorted_entries[:-5000]
        for k, _ in excess:
            del state.ie_fingerprint_to_macs[k]
            pruned += 1

    # beacon_hash_baseline: beacon IE hashes
    if len(state.beacon_hash_baseline) > max_tracking_size:
        # Keep first 5000 entries (oldest)
        excess = list(state.beacon_hash_baseline.keys())[5000:]
        for k in excess:
            del state.beacon_hash_baseline[k]
            pruned += 1

    return pruned


def _prune_external(now):
    """
    Prunes alert cooldowns, rule._last_fired, burst_detector, DB retention,
    and wifi_handler throttle cache.
    Returns count of pruned entries.
    """
    pruned = 0

    # ── Prune alert cooldowns (outside state.lock) ────────────
    MAX_COOLDOWN_AGE = 300  # 5 minutes
    with state.alert_lock:
        stale_cooldowns = [
            k for k, t in state._alert_cooldowns.items()
            if now - t > MAX_COOLDOWN_AGE
        ]
        for k in stale_cooldowns:
            del state._alert_cooldowns[k]
        pruned += len(stale_cooldowns)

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
        retention_hours = CONFIG.get("signal_retention_hours", 24)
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
    except ImportError:
        pass

    return pruned


def memory_pruner():
    """
    Background thread that periodically prunes in-memory data structures
    to prevent unbounded growth during long missions.
    """
    PRUNE_INTERVAL = 300
    MAX_DEVICE_AGE = 3600
    MAX_DEAUTH_AGE = 60
    MAX_PROBE_CLIENTS = 500
    MAX_TRACKER_SIZE = 1000
    MAX_TRACKER_AGE = 600
    MAX_TRACKING_SIZE = 10000

    while not state.shutdown.is_set():
        try:
            state.shutdown.wait(PRUNE_INTERVAL)
            if state.shutdown.is_set():
                break
            now = time.time()
            pruned = 0
            with state.lock:
                pruned += _prune_core_state(now, MAX_DEVICE_AGE, MAX_DEAUTH_AGE, MAX_PROBE_CLIENTS)
                pruned += _prune_airsnitch_trackers(now, MAX_TRACKER_AGE, MAX_TRACKER_SIZE)
                pruned += _prune_unbounded_dicts(MAX_TRACKING_SIZE)
            pruned += _prune_external(now)
            if pruned:
                logger.debug(f"Memory pruner: removed {pruned} stale entries")
        except Exception as e:
            logger.error(f"Memory pruner error: {e}")


# ═══════════════════════════════════════════════════════════════════
#  Engine Persistence — save/restore trained models & baselines
# ═══════════════════════════════════════════════════════════════════

def save_autoencoder_weights():
    """Persist autoencoder model weights to database."""
    import json
    engine = getattr(state, 'autoencoder_engine', None)
    if not engine or not engine._model.trained:
        return
    try:
        weights_json = json.dumps(engine._model.get_weights_dict())
        con = get_read_connection()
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
    try:
        con = get_read_connection()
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


def load_rsn_baselines():
    """Restore RSN baseline fingerprints from database."""
    engine = getattr(state, 'rsn_compare_engine', None)
    if not engine:
        return False
    try:
        rows = db_read("SELECT bssid, rsn_hash, rsn_bytes FROM rsn_baselines")
        if not rows:
            return False
        from rsn_compare import RSNFingerprint
        restored = 0
        with engine._lock:
            for bssid, rsn_hash, rsn_hex in rows:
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
    try:
        con = get_read_connection()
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
    try:
        con = get_read_connection()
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