"""
Engine persistence — save/restore trained models & baselines.
"""
import logging
import duckdb
from datetime import datetime
from config import CONFIG
from state import state
from .reader import db_read, is_fatal_db_error

logger = logging.getLogger(__name__)


def _get_persist_connection():
    """Get a dedicated connection for persistence writes.

    These run on shutdown or periodic save — NOT through the batch writer.
    Uses a separate connection so we don't dirty the read pool.
    If the DB is fatally corrupt, triggers recovery automatically.

    IMPORTANT: Callers MUST close this connection when done to prevent resource leaks.
    Pattern:
        con = _get_persist_connection()
        try:
            con.execute(...)
        finally:
            con.close()
    """
    con = None
    try:
        con = duckdb.connect(CONFIG["db_path"])
        con.execute("SELECT 1")  # health check
        return con
    except Exception as e:
        if is_fatal_db_error(e):
            logger.warning(f"_get_persist_connection: DB corrupt ({e}) — recovering")
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            from .schema import recover_database
            return recover_database()
        raise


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


_AUTOENCODER_REQUIRED_KEYS = frozenset({
    'W1', 'b1', 'W2', 'b2', 'W3', 'b3', 'W4', 'b4', 'W5', 'b5', 'W6', 'b6',
    'mean', 'std', 'threshold', 'trained',
})


def _validate_autoencoder_weights(weights: dict) -> bool:
    """Validate autoencoder weight dict structure before loading.

    Checks: required keys present, array values are lists of numbers,
    threshold is numeric, trained is boolean.
    """
    if not isinstance(weights, dict):
        return False
    missing = _AUTOENCODER_REQUIRED_KEYS - set(weights.keys())
    if missing:
        logger.warning(f"[persistence] Autoencoder weights missing keys: {missing}")
        return False
    # Validate array fields are lists
    for key in ('W1', 'b1', 'W2', 'b2', 'W3', 'b3', 'W4', 'b4', 'W5', 'b5', 'W6', 'b6',
                'mean', 'std'):
        val = weights[key]
        if not isinstance(val, list):
            logger.warning(f"[persistence] Autoencoder weight '{key}' is not a list")
            return False
        if len(val) == 0:
            logger.warning(f"[persistence] Autoencoder weight '{key}' is empty")
            return False
    # Validate scalar fields
    if not isinstance(weights['threshold'], (int, float)):
        logger.warning("[persistence] Autoencoder threshold is not numeric")
        return False
    if not isinstance(weights['trained'], bool):
        logger.warning("[persistence] Autoencoder 'trained' is not boolean")
        return False
    return True


def load_autoencoder_weights():
    """Restore autoencoder model weights from database.

    Validates weight structure before loading to prevent silent model corruption
    from truncated or corrupted JSON data.
    """
    import json
    engine = getattr(state, 'autoencoder_engine', None)
    if not engine:
        return False
    try:
        rows = db_read("SELECT weights, trained FROM autoencoder_state WHERE id = 1")
        if rows and rows[0][1]:  # trained = True
            weights = json.loads(rows[0][0])
            if not _validate_autoencoder_weights(weights):
                logger.warning("[persistence] Autoencoder weights failed validation — starting untrained")
                return False
            engine._model.load_weights_dict(weights)
            logger.info("[persistence] Autoencoder weights restored")
            state.set_service_status("Autoencoder", {"status": "running", "reason": "Restored from DB"})
            return True
    except (json.JSONDecodeError, ValueError) as e:
        logger.warning(f"[persistence] Corrupt autoencoder weights in DB: {e}")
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
    import time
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
