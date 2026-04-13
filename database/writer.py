"""Write operations and batch processing for database."""
import time
import logging
import duckdb
from datetime import datetime
from queue import Empty
from config import CONFIG, typed_config
from state import state
from .schema import _safe_table
from .reader import is_fatal_db_error

logger = logging.getLogger(__name__)


def queue_track(track_point):
    """Queue a GPS track point for DB insertion."""
    state.write_queue.put(("track", track_point))


def queue_ble(ble_device, lat: float = 0.0, lon: float = 0.0):
    """Queue a BLE device record for DB insertion."""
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


_RECOVERY_RETRY_DELAY = 5   # seconds to wait after failed DB recovery
_MAX_RULE_FIRED_AGE = 600   # seconds before stale rule._last_fired entries are pruned
_PRUNE_INTERVAL = 60        # seconds between memory pruner cycles


def _flush_signals(con, batch: list) -> None:
    """Flush pending signal records to DuckDB atomically."""
    if not batch:
        return
    con.begin()
    try:
        con.executemany(
            "INSERT INTO signals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(
                datetime.fromtimestamp(s.timestamp), s.bssid, s.ssid, s.vendor,
                s.signal_dbm, s.dist_ft, s.jitter_ms, s.entropy, s.anomaly_type,
                s.lat, s.lon, s.channel, s.frequency, s.frame_type,
                s.he_capable, s.security, s.device_type,
                getattr(s, 'mfp_capable', False),
                getattr(s, 'is_randomized_mac', False),
            ) for s in batch]
        )
        con.commit()
    except Exception:
        con.rollback()
        raise


def _flush_alerts(con, batch: list) -> None:
    """Flush pending alert records to DuckDB atomically."""
    if not batch:
        return
    con.begin()
    try:
        con.executemany(
            "INSERT INTO alerts (timestamp, bssid, anomaly_type, severity, details) VALUES (?,?,?,?,?)",
            [(
                datetime.fromtimestamp(a.timestamp), a.bssid,
                a.anomaly_type, a.severity, a.details
            ) for a in batch]
        )
        con.commit()
    except Exception:
        con.rollback()
        raise


def db_batch_writer():
    """Single writer thread. Drains write_queue, signal_queue, and alert_queue into DuckDB."""
    tc = typed_config()
    con = duckdb.connect(CONFIG["db_path"])
    signals_batch = []
    alerts_batch = []
    last_flush = time.time()

    while not state.shutdown.is_set():
        try:
            while not state.signal_queue.empty():
                try:
                    signals_batch.append(state.signal_queue.get_nowait())
                except Empty:
                    break

            while not state.alert_queue.empty():
                try:
                    alerts_batch.append(state.alert_queue.get_nowait())
                except Empty:
                    break

            try:
                wtype, data = state.write_queue.get(timeout=0.5)
            except Empty:
                wtype, data = None, None

            while wtype is not None:
                if wtype == "signal":
                    signals_batch.append(data)
                elif wtype == "alert":
                    alerts_batch.append(data)
                else:
                    handler = ACTION_HANDLERS.get(wtype)
                    if handler:
                        handler(con, data)
                    else:
                        logger.warning(f"Unknown write type: {wtype}")

                try:
                    wtype, data = state.write_queue.get_nowait()
                except Empty:
                    break

            now = time.time()
            if signals_batch and (
                len(signals_batch) >= tc.storage.db_batch_size
                or now - last_flush >= tc.storage.db_batch_interval
            ):
                _flush_signals(con, signals_batch)
                signals_batch.clear()
                last_flush = now

            if alerts_batch:
                _flush_alerts(con, alerts_batch)
                alerts_batch.clear()

        except Exception as e:
            logger.error(f"Batch writer error: {e}")
            if is_fatal_db_error(e):
                logger.warning("DuckDB fatally invalidated — recovering database")
                try:
                    con.close()
                except Exception:
                    pass
                try:
                    from .schema import recover_database
                    recovered_con = recover_database()
                    recovered_con.close()  # recovery creates schema; we open our own long-lived conn
                    con = duckdb.connect(CONFIG["db_path"])
                    signals_batch.clear()
                    alerts_batch.clear()
                    logger.info("Writer recovered with fresh database")
                except Exception as re_err:
                    logger.error(f"Writer recovery failed: {re_err}")
                    time.sleep(_RECOVERY_RETRY_DELAY)
            else:
                time.sleep(1)

    # Attempt shutdown flush — skip if DB was fatally invalidated
    try:
        con.execute("SELECT 1")  # health check
        _flush_signals(con, signals_batch)
        _flush_alerts(con, alerts_batch)
        logger.info("Batch writer: flushed remaining data on shutdown")
    except Exception as e:
        if is_fatal_db_error(e):
            logger.info(f"Batch writer: skipping shutdown flush — DB invalidated ({len(signals_batch)} signals, {len(alerts_batch)} alerts dropped)")
        else:
            logger.error(f"Batch writer shutdown flush error: {e}")
    finally:
        try:
            con.close()
        except Exception:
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


def _note_exists(con, note_id: str) -> bool:
    """Check if a mission note exists (used by update/delete/restore handlers)."""
    return con.execute(
        "SELECT 1 FROM mission_notes WHERE id = ? LIMIT 1", [note_id]
    ).fetchone() is not None


def _handle_note_create(con, data):
    """Create a new mission note."""
    con.execute(
        "INSERT INTO mission_notes "
        "(id, timestamp, operator, title, note, deleted, mission, tag, investigation_id) "
        "VALUES (?, now(), ?, ?, ?, false, ?, ?, ?)",
        [data["id"], data["operator"],
         data.get("title", ""), data["note"], data["mission"],
         data.get("tag", ""), data.get("investigation_id", "")]
    )


def _handle_note_update(con, data):
    """Update an existing mission note."""
    if not _note_exists(con, data["id"]):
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
    """Mark a mission note as deleted."""
    if not _note_exists(con, data["id"]):
        logger.warning(f"Note delete skipped — note {data['id']} no longer exists")
        return
    con.execute(
        "UPDATE mission_notes SET deleted = true WHERE id = ?",
        [data["id"]]
    )


def _handle_note_restore(con, data):
    """Restore a deleted mission note."""
    if not _note_exists(con, data["id"]):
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
    """Save or update a device identity record (DELETE+INSERT for DuckDB compatibility).

    Wrapped in a transaction to prevent orphaned state if INSERT fails after DELETE.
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
    con.begin()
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
        con.commit()
    except Exception as e:
        con.rollback()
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
    try:
        interval_str = f"{hours} hours"
        for table in ("signals", "alerts", "ble_devices", "gps_track"):
            con.execute(
                f"DELETE FROM {_safe_table(table)} WHERE timestamp < current_timestamp - INTERVAL ?",
                [interval_str],
            )
        logger.debug(f"DB retention: pruned records older than {hours}h")
    except Exception as e:
        logger.debug(f"DB retention error: {e}")


def _do_authorize(con, data: dict):
    """Authorize a device — insert into DB and update in-memory set."""
    bssid = data["bssid"].upper()
    try:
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
    bssid = data["bssid"].upper()
    try:
        con.execute("DELETE FROM authorized_devices WHERE bssid = ?", [bssid])
        with state.lock:
            state.authorized_devices.discard(bssid)
        logger.debug(f"Unauthorized device: {bssid}")
    except Exception as e:
        logger.error(f"Unauthorize failed for {bssid}: {e}")


def _do_cleanup(con, data=None):
    """Delete data older than 24 hours (mission_notes use soft-delete)."""
    try:
        tables = [
            "signals", "alerts", "countermeasure_log", "chain_detections",
            "rule_hits", "gps_track", "ble_devices", "p2p_sessions"
        ]
        for table in tables:
            con.execute(f"DELETE FROM {_safe_table(table)} WHERE timestamp < now() - interval '24 hours'")
        con.execute(f"DELETE FROM {_safe_table('adversarial_detections')} WHERE timestamp < now() - interval '7 days'")
        con.execute(f"DELETE FROM {_safe_table('rsn_changes')} WHERE timestamp < now() - interval '7 days'")
        con.execute(
            f"DELETE FROM {_safe_table('mission_notes')} "
            "WHERE deleted = true AND timestamp < now() - interval '30 days'"
        )
        logger.info("Cleanup: removed data older than 24h")
    except Exception as e:
        logger.error(f"Cleanup failed: {e}")


def _handle_investigation_upsert(con, data):
    """Create or update an investigation."""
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


_INVESTIGATION_UPDATE_COLS = (
    "title", "description", "status", "severity", "tags", "updated_at", "closed_at",
)

def _handle_investigation_update(con, data):
    """Update investigation fields (only whitelisted columns)."""
    fields = []
    params = []
    for col in _INVESTIGATION_UPDATE_COLS:
        if col in data:
            fields.append(f"{col} = ?")
            params.append(data[col])
    if fields:
        inv_id = data.get("id")
        if not inv_id:
            logger.warning("investigation_update: missing id")
            return
        params.append(inv_id)
        con.execute(
            f"UPDATE investigations SET {', '.join(fields)} WHERE id = ?",
            params
        )


def _handle_investigation_delete(con, data):
    """Delete an investigation and all its items/timeline atomically."""
    inv_id = data["id"]
    con.begin()
    try:
        con.execute("DELETE FROM investigation_timeline WHERE investigation_id = ?", [inv_id])
        con.execute("DELETE FROM investigation_items WHERE investigation_id = ?", [inv_id])
        con.execute("DELETE FROM investigations WHERE id = ?", [inv_id])
        con.execute(
            "UPDATE mission_notes SET investigation_id = '' WHERE investigation_id = ?",
            [inv_id]
        )
        con.commit()
    except Exception:
        con.rollback()
        raise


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


def _prune_external(now):
    """Prune rule._last_fired, burst_detector, DB retention, and wifi_handler throttle cache."""
    tc = typed_config()
    pruned = 0

    pruned += state.prune_cooldowns(now)

    try:
        if state.rules_engine:
            for rule in state.rules_engine.rules:
                with rule._lock:
                    stale_fired = [
                        b for b, t in rule._last_fired.items()
                        if now - t > _MAX_RULE_FIRED_AGE
                    ]
                    for b in stale_fired:
                        del rule._last_fired[b]
                    pruned += len(stale_fired)
    except Exception as e:
        logger.debug(f"Rule pruning error: {e}")

    try:
        if state.burst_detector:
            bd = state.burst_detector
            cutoff = now - CONFIG.get("distributed_burst_window", 10)
            bd._global_prune(cutoff)
    except Exception as e:
        logger.debug(f"Burst detector pruning error: {e}")

    try:
        retention_hours = tc.storage.signal_retention_hours
        if retention_hours > 0:
            state.write_queue.put(("retention_prune", {
                "retention_hours": retention_hours,
            }))
    except Exception as e:
        logger.debug(f"DB retention queue error: {e}")

    try:
        from wifi_handler import prune_airsnitch_throttle_cache
        prune_airsnitch_throttle_cache(now)
    except ImportError as e:
        logger.debug(f"WiFi handler import failed: {e}")

    try:
        from engines.clock_skew import prune
        prune()
    except (ImportError, RuntimeError, ValueError, OSError, KeyError, TypeError) as e:
        logger.debug(f"Clock skew pruning error: {e}")

    return pruned


_ENGINE_CHECKPOINT_INTERVAL = 900   # 15 minutes between engine state saves
_DB_BACKUP_INTERVAL = 3600          # 1 hour between database backups


def memory_pruner():
    """Background thread periodically pruning in-memory data structures to prevent unbounded growth.

    Also:
    - Checkpoints engine state (autoencoder, RSN, deauth baselines) every 15 minutes
      to protect against data loss on ungraceful shutdown (power loss, kill -9).
    - Backs up the database file every hour to enable recovery from corruption
      without losing all data.
    """
    last_engine_checkpoint = time.time()
    last_db_backup = time.time()

    while not state.shutdown.is_set():
        try:
            state.shutdown.wait(_PRUNE_INTERVAL)
            if state.shutdown.is_set():
                break
            now = time.time()
            pruned = 0
            with state.lock:
                pruned += state.prune_core(now)
                pruned += state.prune_airsnitch(now)
                pruned += state.prune_unbounded()
                if state.zone_engine:
                    active = set(state.device_history.keys())
                    state.zone_engine.prune(active)
            pruned += _prune_external(now)
            if pruned:
                logger.debug(f"Memory pruner: removed {pruned} stale entries")

            # Periodic engine state checkpoint — protects against power loss
            if now - last_engine_checkpoint >= _ENGINE_CHECKPOINT_INTERVAL:
                try:
                    from .persistence import save_all_engine_state
                    save_all_engine_state()
                    last_engine_checkpoint = now
                    logger.debug("Engine state checkpoint saved")
                except Exception as e:
                    logger.warning(f"Engine state checkpoint failed: {e}")

            # Periodic database backup — enables recovery without data loss
            if now - last_db_backup >= _DB_BACKUP_INTERVAL:
                try:
                    from .schema import backup_database
                    backup_database()
                    last_db_backup = now
                except Exception as e:
                    logger.debug(f"Database backup failed: {e}")
        except Exception as e:
            logger.error(f"Memory pruner error: {e}")
