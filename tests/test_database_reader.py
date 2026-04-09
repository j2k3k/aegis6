"""Tests for database/reader.py — connection management, read helpers, error recovery."""

import pytest
from unittest.mock import patch, MagicMock, PropertyMock
import duckdb

from database.reader import is_fatal_db_error, db_read, db_read_dict, db_write_sync


class TestIsFatalDbError:
    def test_invalidated_is_fatal(self):
        assert is_fatal_db_error(Exception("Connection was invalidated")) is True

    def test_fatal_keyword(self):
        assert is_fatal_db_error(Exception("Fatal error in DuckDB")) is True

    def test_normal_error_not_fatal(self):
        assert is_fatal_db_error(Exception("Table not found")) is False

    def test_case_insensitive(self):
        assert is_fatal_db_error(Exception("INVALIDATED connection")) is True


class TestDbRead:
    @patch("database.reader.get_read_connection")
    def test_basic_query(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_conn.execute.return_value.fetchall.return_value = [("row1",), ("row2",)]
        mock_get_conn.return_value = mock_conn
        result = db_read("SELECT * FROM signals")
        assert len(result) == 2

    @patch("database.reader.get_read_connection")
    def test_with_params(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_conn.execute.return_value.fetchall.return_value = [("match",)]
        mock_get_conn.return_value = mock_conn
        result = db_read("SELECT * FROM signals WHERE bssid = ?", ["aa:bb:cc:dd:ee:ff"])
        mock_conn.execute.assert_called_with("SELECT * FROM signals WHERE bssid = ?", ["aa:bb:cc:dd:ee:ff"])
        assert len(result) == 1

    @patch("database.reader.get_read_connection")
    def test_connection_exception_retries(self, mock_get_conn):
        mock_conn_bad = MagicMock()
        mock_conn_bad.execute.side_effect = duckdb.ConnectionException("stale")
        mock_conn_good = MagicMock()
        mock_conn_good.execute.return_value.fetchall.return_value = [("ok",)]
        mock_get_conn.side_effect = [mock_conn_bad, mock_conn_good]
        result = db_read("SELECT 1")
        assert len(result) == 1

    @patch("database.reader.get_read_connection")
    def test_generic_error_returns_empty(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_conn.execute.side_effect = RuntimeError("something broke")
        mock_get_conn.return_value = mock_conn
        result = db_read("SELECT 1")
        assert result == []


class TestDbReadDict:
    @patch("database.reader.get_read_connection")
    def test_returns_dicts(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_result = MagicMock()
        mock_result.fetchall.return_value = [("aa:bb:cc:dd:ee:ff", -65)]
        mock_result.description = [("bssid",), ("signal_dbm",)]
        mock_conn.execute.return_value = mock_result
        mock_get_conn.return_value = mock_conn
        result = db_read_dict("SELECT bssid, signal_dbm FROM signals")
        assert len(result) == 1
        assert result[0]["bssid"] == "aa:bb:cc:dd:ee:ff"
        assert result[0]["signal_dbm"] == -65

    @patch("database.reader.get_read_connection")
    def test_empty_result(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_result = MagicMock()
        mock_result.fetchall.return_value = []
        mock_conn.execute.return_value = mock_result
        mock_get_conn.return_value = mock_conn
        assert db_read_dict("SELECT * FROM signals") == []

    @patch("database.reader.get_read_connection")
    def test_custom_columns(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_result = MagicMock()
        mock_result.fetchall.return_value = [("val1", "val2")]
        mock_conn.execute.return_value = mock_result
        mock_get_conn.return_value = mock_conn
        result = db_read_dict("SELECT * FROM t", columns=["col_a", "col_b"])
        assert result[0]["col_a"] == "val1"

    @patch("database.reader.get_read_connection")
    def test_error_returns_empty(self, mock_get_conn):
        mock_conn = MagicMock()
        mock_conn.execute.side_effect = RuntimeError("fail")
        mock_get_conn.return_value = mock_conn
        assert db_read_dict("SELECT 1") == []


class TestDbWriteSync:
    @patch("duckdb.connect")
    def test_basic_write(self, mock_connect):
        mock_conn = MagicMock()
        mock_connect.return_value = mock_conn
        db_write_sync("INSERT INTO t VALUES (?)", [42])
        mock_conn.execute.assert_called_once_with("INSERT INTO t VALUES (?)", [42])
        mock_conn.close.assert_called_once()

    @patch("duckdb.connect")
    def test_fatal_error_triggers_recovery(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.execute.side_effect = Exception("invalidated connection")
        mock_connect.return_value = mock_conn
        with patch("database.reader._try_recover") as mock_recover:
            mock_recovered = MagicMock()
            mock_recover.return_value = mock_recovered
            db_write_sync("INSERT INTO t VALUES (?)", [1])
            mock_recover.assert_called_once()
            mock_recovered.execute.assert_called_once()

    @patch("duckdb.connect")
    def test_non_fatal_error_raises(self, mock_connect):
        mock_conn = MagicMock()
        mock_conn.execute.side_effect = RuntimeError("table not found")
        mock_connect.return_value = mock_conn
        with pytest.raises(RuntimeError):
            db_write_sync("INSERT INTO bad_table VALUES (?)", [1])
