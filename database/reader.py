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


def is_fatal_db_error(exc: Exception) -> bool:
    """Check if a DuckDB exception indicates unrecoverable corruption."""
    msg = str(exc).lower()
    return "invalidated" in msg or "fatal" in msg


def _try_recover():
    """Attempt DB recovery. Returns fresh connection or raises."""
    from .schema import recover_database
    return recover_database()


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
        if is_fatal_db_error(e):
            logger.warning(f"db_write_sync: fatal DB error — attempting recovery: {e}")
            try:
                recovered = _try_recover()
                try:
                    recovered.execute(query, params or [])
                finally:
                    recovered.close()
                logger.info("db_write_sync: recovered and retried successfully")
                return
            except Exception as re_err:
                logger.error(f"db_write_sync: recovery failed: {re_err}")
                raise re_err from e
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
        if is_fatal_db_error(e):
            logger.warning(f"db_read: fatal DB corruption detected: {e}")
            _read_local.con = None
            try:
                recovered = _try_recover()
                recovered.close()  # recovery conn is read-write; open a proper read-only one
                con = get_read_connection()
                logger.info("db_read: recovered from fatal DB corruption")
                if params:
                    return con.execute(query, params).fetchall()
                return con.execute(query).fetchall()
            except Exception as re_err:
                logger.error(f"db_read recovery failed: {re_err}")
        else:
            logger.error(f"db_read error: {e}")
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
        if is_fatal_db_error(e):
            logger.warning(f"db_read_dict: fatal DB corruption detected: {e}")
            _read_local.con = None
            try:
                recovered = _try_recover()
                recovered.close()  # recovery conn is read-write; open a proper read-only one
                con = get_read_connection()
                logger.info("db_read_dict: recovered from fatal DB corruption")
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
            except Exception as re_err:
                logger.error(f"db_read_dict recovery failed: {re_err}")
        else:
            logger.error(f"db_read_dict error: {e}")
        return []
