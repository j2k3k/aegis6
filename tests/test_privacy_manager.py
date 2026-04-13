"""Tests for PrivacyManager (engines/privacy.py).

Covers:
  - hash_mac() passthrough when disabled
  - hash_mac() deterministic with same salt, different with different salts
  - hash_mac() normalizes input format (case, separators)
  - update_config() rejects tables not in VALID_RETENTION_TABLES
  - get_config() returns current settings

Note: enforce_retention() requires a writable DB connection (uses
get_write_connection), so it is tested via the existing
test_privacy_engine.py integration fixture rather than re-mocked here.
This file focuses on the unit-testable surface.
"""
import pytest

from config import CONFIG
from engines.privacy import PrivacyManager


@pytest.fixture
def fresh_pm(monkeypatch):
    """Build a fresh PrivacyManager with a deterministic salt."""
    # Seed CONFIG so __init__ doesn't generate a random salt
    monkeypatch.setitem(CONFIG, "privacy_mac_salt", "test_salt_abcdef123456")
    monkeypatch.setitem(CONFIG, "privacy_mac_hashing", False)
    monkeypatch.setitem(CONFIG, "privacy_retention", {
        "signals": 24, "alerts": 168, "ble_devices": 24,
    })
    return PrivacyManager()


# ── hash_mac ─────────────────────────────────────────────────────────────


class TestHashMac:
    def test_passthrough_when_disabled(self, fresh_pm):
        """hash_mac returns the original MAC when hashing is disabled."""
        assert fresh_pm.hash_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"

    def test_hashes_when_enabled(self, fresh_pm):
        fresh_pm.update_config(mac_hashing=True)
        result = fresh_pm.hash_mac("aa:bb:cc:dd:ee:ff")
        # Returns a MAC-like formatted hash (6 hex pairs)
        assert result != "aa:bb:cc:dd:ee:ff"
        assert len(result) == 17  # 6 pairs + 5 colons
        assert result.count(":") == 5

    def test_deterministic_with_same_salt(self, fresh_pm):
        fresh_pm.update_config(mac_hashing=True)
        a = fresh_pm.hash_mac("aa:bb:cc:dd:ee:ff")
        b = fresh_pm.hash_mac("aa:bb:cc:dd:ee:ff")
        assert a == b, "same input must yield same hash"

    def test_different_macs_hash_differently(self, fresh_pm):
        fresh_pm.update_config(mac_hashing=True)
        a = fresh_pm.hash_mac("aa:bb:cc:dd:ee:ff")
        b = fresh_pm.hash_mac("11:22:33:44:55:66")
        assert a != b

    def test_format_normalization(self, fresh_pm):
        """Case and separator variants should all hash to the same value."""
        fresh_pm.update_config(mac_hashing=True)
        variants = [
            "AA:BB:CC:DD:EE:FF",
            "aa:bb:cc:dd:ee:ff",
            "AA-BB-CC-DD-EE-FF",
            "aabbccddeeff",
        ]
        hashes = {fresh_pm.hash_mac(m) for m in variants}
        assert len(hashes) == 1, f"format variants produced different hashes: {hashes}"

    def test_different_salts_produce_different_hashes(self, monkeypatch):
        monkeypatch.setitem(CONFIG, "privacy_mac_salt", "salt_one")
        monkeypatch.setitem(CONFIG, "privacy_mac_hashing", True)
        pm1 = PrivacyManager()

        monkeypatch.setitem(CONFIG, "privacy_mac_salt", "salt_two")
        pm2 = PrivacyManager()

        mac = "aa:bb:cc:dd:ee:ff"
        assert pm1.hash_mac(mac) != pm2.hash_mac(mac)


# ── Config updates ───────────────────────────────────────────────────────


class TestConfigUpdate:
    def test_get_config_returns_current_state(self, fresh_pm):
        cfg = fresh_pm.get_config()
        assert "mac_hashing_enabled" in cfg
        assert "retention_policies" in cfg
        assert cfg["mac_hashing_enabled"] is False

    def test_update_enables_hashing(self, fresh_pm):
        fresh_pm.update_config(mac_hashing=True)
        assert fresh_pm.get_config()["mac_hashing_enabled"] is True

    def test_update_rejects_unknown_retention_table(self, fresh_pm, caplog):
        """Unknown table name must be silently ignored, not written to state."""
        fresh_pm.update_config(retention={"malicious_table": 99999})
        policies = fresh_pm.get_config()["retention_policies"]
        assert "malicious_table" not in policies

    def test_update_rejects_table_not_in_allowlist(self, fresh_pm):
        """A known-to-exist table that's not in VALID_RETENTION_TABLES is ignored."""
        # 'signals' is in both. But a table like 'schema_version' is NOT in
        # VALID_RETENTION_TABLES even though it's in the DB. update_config
        # only updates tables already in _retention_policies — the allowlist
        # check is belt-and-suspenders.
        fresh_pm.update_config(retention={"schema_version": 1})
        policies = fresh_pm.get_config()["retention_policies"]
        assert "schema_version" not in policies

    def test_update_accepts_valid_retention_update(self, fresh_pm):
        fresh_pm.update_config(retention={"signals": 48})
        policies = fresh_pm.get_config()["retention_policies"]
        assert policies["signals"] == 48

    def test_valid_retention_tables_is_frozen_set(self):
        """VALID_RETENTION_TABLES should be a documented allowlist."""
        assert "signals" in PrivacyManager.VALID_RETENTION_TABLES
        assert "alerts" in PrivacyManager.VALID_RETENTION_TABLES
        assert "audit_log" in PrivacyManager.VALID_RETENTION_TABLES
        # Must not include schema/internal tables
        assert "schema_version" not in PrivacyManager.VALID_RETENTION_TABLES
        assert "authorized_devices" not in PrivacyManager.VALID_RETENTION_TABLES
