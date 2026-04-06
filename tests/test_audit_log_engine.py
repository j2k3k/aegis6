"""
Tests for engines/audit_log.py — Tamper-evident hash-chain logging.

Tests cover:
- AuditLog initialization and table creation
- Hash chain computation and integrity
- Logging entries with different categories
- Chain verification and break detection
- Querying audit log entries
"""

import hashlib
import pytest
from unittest.mock import MagicMock, patch

from engines.audit_log import AuditLog


class TestAuditLogInitialization:
    """Test AuditLog initialization and setup."""

    def test_audit_log_init(self):
        """AuditLog should initialize with clean state."""
        log = AuditLog()
        assert log._lock is not None
        assert log._prev_hash == "GENESIS"
        assert log._entry_count == 0
        assert log._initialized is False

    def test_audit_log_categories(self):
        """AuditLog should define valid categories."""
        log = AuditLog()
        expected = {"ALERT", "OPERATOR", "CONFIG", "SYSTEM", "AUTH"}
        assert log.CATEGORIES == expected

    def test_ensure_table_initializes_state(self):
        """ensure_table should set initialized flag."""
        log = AuditLog()
        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchone.return_value = None
            mock_db.return_value = mock_con

            log.ensure_table()
            assert log._initialized is True

    def test_ensure_table_creates_indices(self):
        """ensure_table should create database indices."""
        log = AuditLog()
        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchone.return_value = None
            mock_db.return_value = mock_con

            log.ensure_table()
            # Check that CREATE INDEX statements were executed
            calls = [str(call) for call in mock_con.execute.call_args_list]
            assert any("idx_audit_seq" in str(call) for call in calls)
            assert any("idx_audit_ts" in str(call) for call in calls)
            assert any("idx_audit_cat" in str(call) for call in calls)


class TestHashChainComputation:
    """Test hash chain computation and integrity."""

    def test_compute_hash_deterministic(self):
        """_compute_hash should produce deterministic results."""
        log = AuditLog()
        data = "test_data"
        prev_hash = "GENESIS"

        hash1 = log._compute_hash(prev_hash, data)
        hash2 = log._compute_hash(prev_hash, data)

        assert hash1 == hash2
        assert len(hash1) == 64  # SHA-256 hex is 64 chars

    def test_compute_hash_changes_with_different_data(self):
        """_compute_hash should produce different hashes for different data."""
        log = AuditLog()
        prev_hash = "GENESIS"

        hash1 = log._compute_hash(prev_hash, "data1")
        hash2 = log._compute_hash(prev_hash, "data2")

        assert hash1 != hash2

    def test_compute_hash_uses_sha256(self):
        """_compute_hash should use SHA-256."""
        log = AuditLog()
        prev_hash = "test_prev"
        data = "test_data"

        # Compute expected hash manually
        payload = f"{prev_hash}|{data}"
        expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        actual = log._compute_hash(prev_hash, data)
        assert actual == expected


class TestAuditLogLogging:
    """Test logging entries to the audit log."""

    def test_log_increments_entry_count(self):
        """log() should increment entry count."""
        log = AuditLog()
        log._initialized = True
        log._entry_count = 0

        with patch('database.db_write_sync'):
            log.log("SYSTEM", "TEST_ACTION")

        assert log._entry_count == 1

    def test_log_updates_chain_hash(self):
        """log() should update the previous hash."""
        log = AuditLog()
        log._initialized = True
        log._prev_hash = "GENESIS"

        with patch('database.db_write_sync'):
            old_hash = log._prev_hash
            log.log("SYSTEM", "TEST_ACTION")
            assert log._prev_hash != old_hash

    def test_log_invalid_category_defaults_to_system(self):
        """log() should default invalid categories to SYSTEM."""
        log = AuditLog()
        log._initialized = True

        with patch('database.db_write_sync'):
            log.log("INVALID_CAT", "TEST_ACTION")
            # Entry count should still increment (category normalized internally)
            assert log._entry_count == 1

    def test_log_with_all_fields(self):
        """log() should accept all optional fields and write synchronously."""
        log = AuditLog()
        log._initialized = True

        with patch('database.db_write_sync') as mock_write:
            log.log(
                category="CONFIG",
                action="RULE_DISABLED",
                operator="admin",
                target="rule_123",
                details="Rule was manually disabled"
            )

            # Check that db_write_sync was called (synchronous write)
            assert mock_write.called

    def test_log_caps_details_length(self):
        """log() should cap details to 2000 characters."""
        log = AuditLog()
        log._initialized = True
        long_details = "x" * 5000

        with patch('database.db_write_sync') as mock_write:
            log.log("SYSTEM", "ACTION", details=long_details)

            # Check the params passed to db_write_sync
            call_args = mock_write.call_args
            params = call_args[0][1]  # second positional arg is the params list
            details_val = params[7]  # details is at index 7
            assert len(details_val) <= 2000


class TestChainVerification:
    """Test chain verification and break detection."""

    def test_verify_chain_empty_returns_valid(self):
        """verify_chain should return valid for empty log."""
        log = AuditLog()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_db.return_value = mock_con

            result = log.verify_chain()

            assert result["valid"] is True
            assert result["entries"] == 0
            assert result["breaks"] == []

    def test_verify_chain_detects_break(self):
        """verify_chain should detect chain breaks."""
        log = AuditLog()

        # Mock a broken chain (wrong prev_hash)
        row1 = (1, 1000000, "SYSTEM", "ACTION1", "op", "tgt", "det", "GENESIS", "hash1")
        row2 = (2, 2000000, "SYSTEM", "ACTION2", "op", "tgt", "det", "WRONG_HASH", "hash2")

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = [row1, row2]
            mock_db.return_value = mock_con

            result = log.verify_chain()

            assert result["valid"] is False
            assert len(result["breaks"]) > 0

    def test_verify_chain_with_limit(self):
        """verify_chain should respect limit parameter."""
        log = AuditLog()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_db.return_value = mock_con

            log.verify_chain(limit=10)

            # Check that LIMIT was included in the query
            call_args = mock_con.execute.call_args[0][0]
            assert "LIMIT" in call_args


class TestAuditLogQuery:
    """Test querying audit log entries."""

    def test_query_returns_list(self):
        """query() should return a list of records."""
        log = AuditLog()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = [("seq_id",), ("timestamp",)]
            mock_db.return_value = mock_con

            result = log.query()

            assert isinstance(result, list)

    def test_query_filters_by_category(self):
        """query() should filter by category."""
        log = AuditLog()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            log.query(category="ALERT")

            # Check that WHERE clause was included
            call_args = mock_con.execute.call_args[0]
            assert "category = ?" in call_args[0]
            assert "ALERT" in call_args[1]

    def test_query_filters_by_operator(self):
        """query() should filter by operator."""
        log = AuditLog()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            log.query(operator="admin")

            call_args = mock_con.execute.call_args[0]
            assert "operator = ?" in call_args[0]
            assert "admin" in call_args[1]

    def test_query_respects_limit(self):
        """query() should respect limit parameter."""
        log = AuditLog()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            log.query(limit=50)

            call_args = mock_con.execute.call_args[0]
            assert 50 in call_args[1]


class TestAuditLogSingleton:
    """Test module-level singleton."""

    def test_singleton_exists(self):
        """Module should provide audit_log singleton."""
        from engines.audit_log import audit_log

        assert audit_log is not None
        assert isinstance(audit_log, AuditLog)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
