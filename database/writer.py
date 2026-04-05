"""
Write operations and batch processing for database.
"""
import time
import logging
import duckdb
from datetime import datetime
from queue import Empty
from config import CONFIG, typed_config
from state import state
from .schema import _safe_table

logger = logging.getLogger(__name__)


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


# ── Action handler dispatch dictionary ────────────────────────────────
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
