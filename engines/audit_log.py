"""
Aegis-6 Signed Audit Log — tamper-evident hash-chain logging.

Every entry includes the SHA-256 hash of the previous entry, creating
an append-only chain that detects retroactive modification. Breaking
the chain (modifying any entry) invalidates all subsequent hashes.

Design:
  - Hash chain: each entry's hash = SHA-256(prev_hash + entry_data)
  - Entries are append-only to a DuckDB table
  - Verification scans the chain and reports any breaks
  - Categories: ALERT, OPERATOR, CONFIG, SYSTEM, AUTH
"""

from __future__ import annotations

import hashlib
import json
import time
import logging
import threading
from datetime import datetime
from typing import Optional, Any

from config import CONFIG

logger = logging.getLogger(__name__)


class AuditLog:
    """Tamper-evident audit log with hash chain."""

    CATEGORIES = {"ALERT", "OPERATOR", "CONFIG", "SYSTEM", "AUTH"}

    def __init__(self):
        self._lock = threading.Lock()
        self._prev_hash = "GENESIS"  # Seed for first entry
        self._entry_count = 0
        self._initialized = False

    def ensure_table(self) -> None:
        """Create the audit_log table if it doesn't exist."""
        try:
            from database import get_read_connection
            con = get_read_connection()
            con.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq_id      BIGINT,
                    timestamp   TIMESTAMP NOT NULL,
                    ts_us       BIGINT NOT NULL DEFAULT 0,
                    category    VARCHAR NOT NULL,
                    action      VARCHAR NOT NULL,
                    operator    VARCHAR DEFAULT '',
                    target      VARCHAR DEFAULT '',
                    details     VARCHAR DEFAULT '',
                    prev_hash   VARCHAR NOT NULL,
                    entry_hash  VARCHAR NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_log(seq_id);
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp);
                CREATE INDEX IF NOT EXISTS idx_audit_cat ON audit_log(category);
            """)

            # Restore chain state from last entry
            result = con.execute(
                "SELECT seq_id, entry_hash FROM audit_log ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            if result:
                self._entry_count = result[0]
                self._prev_hash = result[1]

            self._initialized = True
            logger.debug(f"Audit log initialized (chain length: {self._entry_count})")
        except Exception as e:
            logger.warning(f"Audit log init failed: {e}")

    def _compute_hash(self, prev_hash: str, data: str) -> str:  # type: ignore
        """Compute SHA-256 hash for chain integrity."""
        payload = f"{prev_hash}|{data}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def log(self, category: str, action: str, operator: str = "",
            target: str = "", details: str = "") -> None:
        """Append an entry to the audit log.

        Args:
            category: ALERT, OPERATOR, CONFIG, SYSTEM, AUTH
            action: What happened (e.g., "RULE_DISABLED", "ALERT_DISMISSED")
            operator: Who did it
            target: What was affected (e.g., rule_id, bssid)
            details: Additional context
        """
        if not self._initialized:
            self.ensure_table()

        if category not in self.CATEGORIES:
            category = "SYSTEM"

        # Use integer microseconds to avoid float precision issues in chain verification
        now_us = int(time.time() * 1_000_000)

        with self._lock:
            next_seq = self._entry_count + 1

            # Build the entry data for hashing
            entry_data = json.dumps({
                "seq": next_seq,
                "ts_us": now_us,
                "cat": category,
                "act": action,
                "op": operator,
                "tgt": target,
                "det": details,
            }, sort_keys=True)

            entry_hash = self._compute_hash(self._prev_hash, entry_data)
            prev_hash = self._prev_hash

            # Write synchronously — only advance chain state on success
            try:
                from database import db_write_sync
                db_write_sync(
                    "INSERT INTO audit_log (seq_id, timestamp, ts_us, category, action, operator, target, details, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [next_seq, datetime.fromtimestamp(now_us / 1_000_000), now_us, category, action, operator, target, details[:2000], prev_hash, entry_hash],
                )
                # Commit succeeded — advance chain
                self._entry_count = next_seq
                self._prev_hash = entry_hash
            except Exception as e:
                logger.error(f"Audit log write failed — chain NOT advanced: {e}")

    def verify_chain(self, limit: int = 0) -> dict[str, Any]:
        """Verify the integrity of the audit log hash chain.

        Returns verification result with any broken links.
        """
        try:
            from database import get_read_connection
            con = get_read_connection()

            query = "SELECT seq_id, ts_us, category, action, operator, target, details, prev_hash, entry_hash FROM audit_log ORDER BY seq_id ASC"
            if limit:
                query += f" LIMIT {int(limit)}"

            rows = con.execute(query).fetchall()

            if not rows:
                return {"valid": True, "entries": 0, "breaks": []}

            breaks = []
            expected_prev = "GENESIS"

            for row in rows:
                seq_id, ts_us, cat, action, op, target, details, prev_hash, entry_hash = row

                # Verify prev_hash matches expected
                if prev_hash != expected_prev:
                    breaks.append({
                        "seq_id": seq_id,
                        "expected_prev": expected_prev[:16] + "...",
                        "actual_prev": prev_hash[:16] + "...",
                        "type": "CHAIN_BREAK",
                    })

                # Recompute hash using stored integer microseconds (lossless)
                entry_data = json.dumps({
                    "seq": seq_id,
                    "ts_us": ts_us,
                    "cat": cat,
                    "act": action,
                    "op": op,
                    "tgt": target,
                    "det": details,
                }, sort_keys=True)

                computed = self._compute_hash(prev_hash, entry_data)
                if computed != entry_hash:
                    breaks.append({
                        "seq_id": seq_id,
                        "type": "HASH_MISMATCH",
                        "computed": computed[:16] + "...",
                        "stored": entry_hash[:16] + "...",
                    })

                expected_prev = entry_hash

            return {
                "valid": len(breaks) == 0,
                "entries": len(rows),
                "breaks": breaks,
                "chain_head": rows[-1][-1][:16] + "..." if rows else None,
            }
        except Exception as e:
            logger.error(f"Audit chain verification failed: {e}")
            return {"valid": False, "entries": 0, "breaks": [], "error": str(e)}

    def query(self, category: str = "", action: str = "",
              operator: str = "", target: str = "",
              start_time: float = 0, end_time: float = 0,
              limit: int = 100) -> list[dict[str, Any]]:
        """Query audit log entries."""
        try:
            from database import get_read_connection
            con = get_read_connection()

            conditions = []
            params = []

            if category:
                conditions.append("category = ?")
                params.append(category)
            if action:
                conditions.append("action LIKE ?")
                params.append(f"%{action}%")
            if operator:
                conditions.append("operator = ?")
                params.append(operator)
            if target:
                conditions.append("target LIKE ?")
                params.append(f"%{target}%")
            if start_time:
                conditions.append("timestamp >= ?")
                params.append(datetime.fromtimestamp(start_time))
            if end_time:
                conditions.append("timestamp <= ?")
                params.append(datetime.fromtimestamp(end_time))

            where = " AND ".join(conditions) if conditions else "1=1"
            query = f"SELECT * FROM audit_log WHERE {where} ORDER BY seq_id DESC LIMIT ?"
            params.append(limit)

            result = con.execute(query, params).fetchall()
            columns = [desc[0] for desc in con.description]
            return [dict(zip(columns, row)) for row in result]
        except Exception as e:
            logger.warning(f"Audit query error: {e}")
            return []


# Module-level singleton
audit_log = AuditLog()
