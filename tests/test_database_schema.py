"""Tests for database/schema.py — table validation, schema version, safe_table."""

import pytest
from unittest.mock import patch, MagicMock


class TestSafeTable:
    def test_valid_table(self):
        from database.schema import _safe_table
        with patch("database.ALLOWED_TABLES", {"signals", "alerts"}):
            assert _safe_table("signals") == "signals"

    def test_invalid_table_raises(self):
        from database.schema import _safe_table
        with patch("database.ALLOWED_TABLES", {"signals", "alerts"}):
            with pytest.raises(ValueError, match="Invalid table name"):
                _safe_table("drop_everything")


class TestSchemaVersion:
    def test_get_schema_version_returns_int(self):
        from database.schema import _get_schema_version
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = (2,)
        assert _get_schema_version(mock_con) == 2

    def test_get_schema_version_returns_zero_on_error(self):
        from database.schema import _get_schema_version
        mock_con = MagicMock()
        mock_con.execute.side_effect = Exception("no table")
        assert _get_schema_version(mock_con) == 0

    def test_get_schema_version_no_result(self):
        from database.schema import _get_schema_version
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = None
        assert _get_schema_version(mock_con) == 0

    def test_set_schema_version(self):
        from database.schema import _set_schema_version
        mock_con = MagicMock()
        _set_schema_version(mock_con, 3)
        mock_con.execute.assert_called_once()
        args = mock_con.execute.call_args
        assert 3 in args[0][1]


class TestSchemaConstants:
    def test_schema_version_positive(self):
        from database.schema import _SCHEMA_VERSION
        assert _SCHEMA_VERSION >= 1

    def test_migrations_are_tuples(self):
        from database.schema import _SCHEMA_MIGRATIONS
        for entry in _SCHEMA_MIGRATIONS:
            assert len(entry) == 3  # (table, column, type)
