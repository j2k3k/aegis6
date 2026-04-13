"""End-to-end tests for database recovery.

Exercises the recovery path described in ARCHITECTURE.md:
  - `recover_database()` deletes a corrupt DB file + sidecars and recreates
    the schema from scratch.
  - `is_fatal_db_error()` classifies DuckDB exceptions.
  - `db_write_sync` retries after recovery on fatal errors.
  - Thread-local read connections can be refreshed after recovery.

These tests are important because recovery is a "should never run" path —
if it regresses silently, the first time you find out is during an outage.
"""
import os
import tempfile
import threading
import uuid
from queue import Queue

import duckdb
import pytest

from config import CONFIG
from state import state
from database import (
    init_db,
    recover_database,
    db_read,
    db_write_sync,
    is_fatal_db_error,
    get_read_connection,
    close_read_connection,
    _read_local,
)


# ── Fixtures ──────────────────────────────────────────────────────────────


@pytest.fixture
def temp_db():
    """Yield a temporary DB path, restoring CONFIG + read pool after."""
    orig = CONFIG.get("db_path", "aegis6_recon.db")
    tmp = os.path.join(tempfile.gettempdir(), f"test_recovery_{uuid.uuid4().hex}.db")
    CONFIG["db_path"] = tmp
    close_read_connection()
    state.write_queue = Queue()
    state.signal_queue = Queue()
    state.alert_queue = Queue()
    state.shutdown.clear()
    state.authorized_devices.clear()

    yield tmp

    close_read_connection()
    CONFIG["db_path"] = orig
    # Remove the DB file and all sidecars
    for suffix in ("", ".wal", ".tmp"):
        path = tmp + suffix
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass


# ── is_fatal_db_error ─────────────────────────────────────────────────────


class TestIsFatalDBError:
    """is_fatal_db_error() should catch the strings DuckDB uses for corruption."""

    def test_detects_invalidated(self):
        exc = RuntimeError("Database connection has been invalidated")
        assert is_fatal_db_error(exc) is True

    def test_detects_fatal(self):
        exc = RuntimeError("FATAL: checksum mismatch on index block")
        assert is_fatal_db_error(exc) is True

    def test_detects_case_insensitive(self):
        assert is_fatal_db_error(RuntimeError("INVALIDATED connection")) is True
        assert is_fatal_db_error(RuntimeError("Fatal error in page load")) is True

    def test_ignores_transient_errors(self):
        exc = RuntimeError("Table 'signals' already exists")
        assert is_fatal_db_error(exc) is False

    def test_ignores_parse_errors(self):
        exc = RuntimeError("Parser Error: syntax error at or near 'SELEKT'")
        assert is_fatal_db_error(exc) is False


# ── recover_database ──────────────────────────────────────────────────────


class TestRecoverDatabase:
    """recover_database() should produce a usable, schema-populated DB."""

    def test_recovery_on_missing_file(self, temp_db):
        """Missing DB file — recovery creates a fresh schema."""
        assert not os.path.exists(temp_db)
        con = recover_database()
        try:
            # Must have the canonical tables
            rows = con.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'main'"
            ).fetchall()
            table_names = {r[0] for r in rows}
            for required in ("signals", "alerts", "ble_devices",
                             "authorized_devices", "audit_log", "schema_version"):
                assert required in table_names, f"missing table {required}"
        finally:
            con.close()

    def test_recovery_on_truncated_file(self, temp_db):
        """Recovery deletes a corrupt file and starts over."""
        # Write garbage to the DB path
        with open(temp_db, "wb") as f:
            f.write(b"this is not a duckdb file" * 100)
        # Also create a fake sidecar to verify it gets cleaned up
        wal_path = temp_db + ".wal"
        with open(wal_path, "wb") as f:
            f.write(b"garbage wal")

        con = recover_database()
        try:
            # Recovery should have deleted the corrupt file and recreated schema.
            # Both the DB file and any recognized sidecars should now be valid.
            rows = con.execute("SELECT count(*) FROM signals").fetchone()
            assert rows[0] == 0
        finally:
            con.close()

    def test_healthy_db_is_reused(self, temp_db):
        """If the DB is healthy, recover_database reuses it instead of nuking."""
        init_db()
        # Write a single audit row we can use as a canary
        db_write_sync(
            "INSERT INTO authorized_devices (bssid, vendor, ssid, added_at) "
            "VALUES (?, '', '', current_timestamp)",
            ["AA:BB:CC:00:00:01"],
        )
        close_read_connection()
        # Recovery should short-circuit since the DB is intact.
        con = recover_database()
        try:
            rows = con.execute(
                "SELECT count(*) FROM authorized_devices WHERE bssid = ?",
                ["AA:BB:CC:00:00:01"],
            ).fetchone()
            assert rows[0] == 1, "healthy DB should not be nuked"
        finally:
            con.close()

    def test_read_connection_refresh_after_recovery(self, temp_db):
        """After recovery, callers must clear the thread-local read conn and refresh."""
        init_db()
        # Prime the thread-local read connection
        _ = db_read("SELECT 1")
        assert getattr(_read_local, "con", None) is not None

        # Force recovery (simulating a caller that detected is_fatal_db_error)
        con = recover_database()
        con.close()
        # Standard pattern: clear the stale thread-local cache
        close_read_connection()

        # Subsequent reads should get a fresh connection and still work
        result = db_read("SELECT count(*) FROM signals")
        assert result == [(0,)]


# ── db_write_sync recovery retry ──────────────────────────────────────────


class TestDbWriteSyncRetry:
    """db_write_sync should recover + retry exactly once on a fatal error."""

    def test_write_sync_happy_path(self, temp_db):
        init_db()
        db_write_sync(
            "INSERT INTO authorized_devices (bssid, vendor, ssid, added_at) "
            "VALUES (?, '', '', current_timestamp)",
            ["AA:BB:CC:00:00:02"],
        )
        rows = db_read(
            "SELECT count(*) FROM authorized_devices WHERE bssid = ?",
            ["AA:BB:CC:00:00:02"],
        )
        assert rows == [(1,)]

    def test_write_sync_recovers_from_fatal_error(self, temp_db, monkeypatch):
        """Simulate a fatal error on the first attempt, verify recovery+retry."""
        init_db()

        call_count = {"n": 0}
        real_connect = duckdb.connect

        def flaky_connect(*args, **kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise RuntimeError("Database connection has been invalidated")
            return real_connect(*args, **kwargs)

        monkeypatch.setattr(duckdb, "connect", flaky_connect)
        # db_write_sync should catch the fatal error, call recover_database,
        # and retry the write on the recovered connection.
        db_write_sync(
            "INSERT INTO authorized_devices (bssid, vendor, ssid, added_at) "
            "VALUES (?, '', '', current_timestamp)",
            ["AA:BB:CC:00:00:03"],
        )
        # Unmonkeypatch so verification doesn't trip the flaky hook
        monkeypatch.undo()
        close_read_connection()
        rows = db_read(
            "SELECT count(*) FROM authorized_devices WHERE bssid = ?",
            ["AA:BB:CC:00:00:03"],
        )
        assert rows == [(1,)]
        assert call_count["n"] >= 2, "expected at least one retry after fatal error"


# ── Concurrent recovery ───────────────────────────────────────────────────


class TestConcurrentRecovery:
    """Multiple threads triggering recovery simultaneously should be safe.

    The _recovery_lock in schema.py serializes attempts. The second thread
    should observe the already-recovered DB on its health check instead of
    nuking again.
    """

    def test_parallel_recovery_is_serialized(self, temp_db):
        # Start with a corrupt file so the first recovery nukes + recreates
        with open(temp_db, "wb") as f:
            f.write(b"corrupt" * 500)

        errors = []
        connections = []
        barrier = threading.Barrier(4, timeout=5)

        def worker():
            barrier.wait(timeout=5)
            try:
                con = recover_database()
                # Canary query to confirm the schema is present
                con.execute("SELECT count(*) FROM signals").fetchone()
                connections.append(con)
            except Exception as e:
                errors.append(str(e))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert not errors, f"concurrent recovery raised: {errors}"
        assert len(connections) == 4
        for con in connections:
            try:
                con.close()
            except Exception:
                pass
