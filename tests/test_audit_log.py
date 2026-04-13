"""Tests for the tamper-evident audit log (engines/audit_log.py).

The audit log is compliance-adjacent: the hash chain exists specifically so
that retroactive modifications can be detected. These tests exercise:

  - log() appends an entry and advances the chain
  - verify_chain() on a clean chain returns valid=True
  - verify_chain() detects HASH_MISMATCH (tampered entry)
  - verify_chain() detects CHAIN_BREAK (broken prev_hash link)
  - Unknown categories are coerced to SYSTEM
  - Concurrent log() calls from multiple threads produce a consistent chain
  - query() filters work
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
from database import init_db, close_read_connection
from engines.audit_log import AuditLog


# ── Fixtures ──────────────────────────────────────────────────────────────


@pytest.fixture
def audit_db():
    """Fresh DB + fresh AuditLog instance so each test starts from GENESIS."""
    orig = CONFIG.get("db_path", "aegis6_recon.db")
    tmp = os.path.join(tempfile.gettempdir(), f"test_audit_{uuid.uuid4().hex}.db")
    CONFIG["db_path"] = tmp
    close_read_connection()
    state.write_queue = Queue()
    state.signal_queue = Queue()
    state.alert_queue = Queue()
    state.shutdown.clear()
    state.authorized_devices.clear()
    init_db()

    log = AuditLog()
    log.ensure_table()

    yield log

    close_read_connection()
    CONFIG["db_path"] = orig
    for suffix in ("", ".wal", ".tmp"):
        path = tmp + suffix
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass


# ── Basic chain behavior ──────────────────────────────────────────────────


class TestAuditLogChain:
    def test_empty_chain_verifies(self, audit_db):
        result = audit_db.verify_chain()
        assert result["valid"] is True
        assert result["entries"] == 0
        assert result["breaks"] == []

    def test_single_entry_advances_chain(self, audit_db):
        audit_db.log("CONFIG", "RULE_DISABLED", operator="alice", target="RULE_42",
                     details="disabled for noise")
        assert audit_db._entry_count == 1
        assert audit_db._prev_hash != "GENESIS"

    def test_chain_of_entries_verifies(self, audit_db):
        for i in range(10):
            audit_db.log("OPERATOR", f"ACTION_{i}", operator="alice",
                         details=f"iteration {i}")
        result = audit_db.verify_chain()
        assert result["valid"] is True, f"chain broke: {result}"
        assert result["entries"] == 10
        assert result["breaks"] == []

    def test_unknown_category_coerced_to_system(self, audit_db):
        audit_db.log("NONSENSE", "SOMETHING")
        rows = audit_db.query(limit=1)
        assert len(rows) == 1
        assert rows[0]["category"] == "SYSTEM"

    def test_each_entry_has_unique_hash(self, audit_db):
        audit_db.log("SYSTEM", "A")
        audit_db.log("SYSTEM", "B")
        audit_db.log("SYSTEM", "C")
        rows = audit_db.query(limit=10)
        hashes = {r["entry_hash"] for r in rows}
        assert len(hashes) == 3, "entries should have distinct hashes"


# ── Tamper detection ──────────────────────────────────────────────────────


class TestTamperDetection:
    """Directly mutate the DuckDB file and verify_chain() should catch it."""

    def test_detects_hash_mismatch(self, audit_db):
        audit_db.log("SYSTEM", "A", details="original")
        audit_db.log("SYSTEM", "B", details="original")
        audit_db.log("SYSTEM", "C", details="original")

        # Tamper with entry #2 directly in the DB
        con = duckdb.connect(CONFIG["db_path"])
        try:
            con.execute(
                "UPDATE audit_log SET details = 'TAMPERED' WHERE seq_id = 2"
            )
        finally:
            con.close()
        close_read_connection()

        result = audit_db.verify_chain()
        assert result["valid"] is False
        assert len(result["breaks"]) >= 1
        # Expect at least one HASH_MISMATCH on the tampered row
        mismatch_types = {b["type"] for b in result["breaks"]}
        assert "HASH_MISMATCH" in mismatch_types

    def test_detects_chain_break(self, audit_db):
        audit_db.log("SYSTEM", "A")
        audit_db.log("SYSTEM", "B")
        audit_db.log("SYSTEM", "C")

        # Break the chain by nuking an entry's prev_hash
        con = duckdb.connect(CONFIG["db_path"])
        try:
            con.execute(
                "UPDATE audit_log SET prev_hash = 'BOGUS' WHERE seq_id = 2"
            )
        finally:
            con.close()
        close_read_connection()

        result = audit_db.verify_chain()
        assert result["valid"] is False
        break_types = {b["type"] for b in result["breaks"]}
        assert "CHAIN_BREAK" in break_types


# ── Concurrent writes ─────────────────────────────────────────────────────


class TestConcurrentAudit:
    def test_parallel_log_preserves_chain(self, audit_db):
        """Multiple threads logging simultaneously produce a valid chain.

        The internal lock in AuditLog.log() serializes chain advancement.
        Each entry gets a unique seq_id and the chain verifies end-to-end.
        """
        errors = []
        barrier = threading.Barrier(8, timeout=5)

        def worker(wid):
            try:
                barrier.wait(timeout=5)
                for i in range(20):
                    audit_db.log("SYSTEM", f"W{wid}_OP{i}", operator=f"w{wid}")
            except Exception as e:
                errors.append(str(e))

        threads = [threading.Thread(target=worker, args=(w,)) for w in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert not errors, f"concurrent log raised: {errors}"

        result = audit_db.verify_chain()
        assert result["valid"] is True, f"chain broken under contention: {result}"
        assert result["entries"] == 8 * 20


# ── Query filtering ───────────────────────────────────────────────────────


class TestAuditQuery:
    def test_query_filters_by_category(self, audit_db):
        audit_db.log("CONFIG", "RULE_DISABLED")
        audit_db.log("AUTH", "KEY_ROTATED")
        audit_db.log("SYSTEM", "STARTUP")

        config_rows = audit_db.query(category="CONFIG")
        assert len(config_rows) == 1
        assert config_rows[0]["action"] == "RULE_DISABLED"

    def test_query_filters_by_operator(self, audit_db):
        audit_db.log("OPERATOR", "X", operator="alice")
        audit_db.log("OPERATOR", "Y", operator="bob")
        audit_db.log("OPERATOR", "Z", operator="alice")

        alice_rows = audit_db.query(operator="alice")
        assert len(alice_rows) == 2

    def test_query_limit(self, audit_db):
        for i in range(25):
            audit_db.log("SYSTEM", f"ACT_{i}")
        rows = audit_db.query(limit=10)
        assert len(rows) == 10
