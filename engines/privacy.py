"""
Privacy controls — MAC address hashing and configurable data retention.

Supports:
  - MAC address hashing (one-way SHA-256 with configurable salt)
  - Per-table retention policies
  - Retention enforcement on schedule
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
import threading
from datetime import datetime, timedelta
from typing import Any

from config import CONFIG

logger = logging.getLogger(__name__)


class PrivacyManager:
    """Manages privacy controls for Aegis-6."""

    def __init__(self):
        configured_salt = CONFIG.get("privacy_mac_salt", "")
        if not configured_salt:
            configured_salt = secrets.token_hex(32)
            from config import config_update
            config_update("privacy_mac_salt", configured_salt, persist=True)
            logger.info("Generated random privacy MAC salt (persisted to config)")
        self._salt = configured_salt
        self._mac_hashing = CONFIG.get("privacy_mac_hashing", False)
        self._retention_policies = CONFIG.get("privacy_retention", {
            "signals": 24,       # hours
            "ble_devices": 24,
            "alerts": 168,       # 7 days
            "gps_track": 48,
            "rule_hits": 168,
            "audit_log": 8760,   # 365 days
        })

    def hash_mac(self, mac: str) -> str:
        """One-way hash a MAC address. Returns original if hashing disabled."""
        if not self._mac_hashing:
            return mac
        normalized = mac.lower().replace(":", "").replace("-", "")
        h = hashlib.sha256(f"{self._salt}:{normalized}".encode()).hexdigest()[:16]
        # Format as MAC-like for readability: xx:xx:xx:xx:xx:xx → hash[:12] as pairs
        return ":".join(h[i:i+2] for i in range(0, 12, 2))

    # Allowlist of tables that retention policies may target
    VALID_RETENTION_TABLES = {
        "signals", "ble_devices", "alerts", "gps_track",
        "rule_hits", "audit_log", "pcap_metadata",
    }

    def enforce_retention(self) -> dict[str, int]:
        """Delete data older than configured retention periods."""
        try:
            import duckdb
            con = duckdb.connect(str(CONFIG["db_path"]))

            deleted_counts: dict[str, int] = {}
            for table, hours in self._retention_policies.items():
                if hours <= 0:
                    continue
                if table not in self.VALID_RETENTION_TABLES:
                    logger.warning(f"Retention: skipping unknown table '{table}'")
                    continue
                cutoff = datetime.now() - timedelta(hours=hours)
                try:
                    count_row = con.execute(
                        f"SELECT COUNT(*) FROM {table} WHERE timestamp < ?", [cutoff]
                    ).fetchone()
                    count = int(count_row[0]) if count_row else 0
                    con.execute(
                        f"DELETE FROM {table} WHERE timestamp < ?", [cutoff]
                    )
                    if count:
                        deleted_counts[table] = count
                except Exception as e:
                    logger.debug(f"Retention enforcement for {table}: {e}")
            con.close()

            if deleted_counts:
                logger.info(f"Retention enforcement: {deleted_counts}")
                try:
                    from engines.audit_log import audit_log
                    audit_log.log("SYSTEM", "RETENTION_ENFORCED",
                                  details=str(deleted_counts))
                except Exception as e:
                    logger.debug(f"Failed to log retention enforcement to audit log: {e}")

            return deleted_counts
        except Exception as e:
            logger.error(f"Retention enforcement failed: {e}")
            return {}

    def get_config(self) -> dict[str, Any]:
        """Get current privacy configuration."""
        return {
            "mac_hashing_enabled": self._mac_hashing,
            "retention_policies": dict(self._retention_policies),
        }

    def update_config(self, mac_hashing: bool | None = None,
                      retention: dict[str, int] | None = None) -> None:
        """Update privacy configuration."""
        if mac_hashing is not None:
            self._mac_hashing = mac_hashing
            CONFIG["privacy_mac_hashing"] = mac_hashing
        if retention:
            for table, hours in retention.items():
                if table in self._retention_policies and table in self.VALID_RETENTION_TABLES:
                    self._retention_policies[table] = int(hours)
                else:
                    logger.warning(f"Privacy update: ignoring unknown table '{table}'")
            CONFIG["privacy_retention"] = dict(self._retention_policies)

        try:
            from engines.audit_log import audit_log
            audit_log.log("CONFIG", "PRIVACY_UPDATED",
                          details=f"hashing={self._mac_hashing}, retention={self._retention_policies}")
        except Exception as e:
            logger.debug(f"Failed to log privacy update to audit log: {e}")


# Module-level singleton
privacy_manager = PrivacyManager()
