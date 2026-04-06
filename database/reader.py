"""
Read-only database operations and connection management.
"""

from __future__ import annotations

import logging
import threading
from typing import Any
import duckdb
from config import CONFIG

logger = logging.getLogger(__name__)

# ── Read connection pool (one per thread) ─────────────────────────
_read_local = threading.local()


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


def close_read_connection() -> None:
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


def db_write_sync(query: str, params: list[Any] | None = None) -> None:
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


def db_read(query: str, params: list[Any] | None = None) -> list[Any]:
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
        if "invalidated" in str(e).lower() or "fatal" in str(e).lower():
            _read_local.con = None
            try:
                con = get_read_connection()
                if params:
                    return con.execute(query, params).fetchall()
                return con.execute(query).fetchall()
            except Exception as re_err:
                logger.error(f"db_read reconnect failed: {re_err}")
        return []


def db_read_dict(query: str, params: list[Any] | None = None, columns: list[str] | None = None) -> list[dict[str, Any]]:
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
        if "invalidated" in str(e).lower() or "fatal" in str(e).lower():
            _read_local.con = None
        return []
