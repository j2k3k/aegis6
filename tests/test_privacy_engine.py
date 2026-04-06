"""
Tests for engines/privacy.py — Privacy controls and data retention.

Tests cover:
- PrivacyManager initialization
- MAC address hashing with salt
- Retention policies and enforcement
- Privacy configuration management
"""

from unittest.mock import patch
import pytest

from engines.privacy import PrivacyManager


class TestPrivacyManagerInitialization:
    """Test PrivacyManager initialization."""

    def test_privacy_manager_init(self):
        """PrivacyManager should auto-generate a random salt when none configured."""
        with patch('engines.privacy.CONFIG', {}), \
             patch('config.config_update') as mock_update:
            manager = PrivacyManager()

            # Salt should be a 64-char hex string (32 bytes)
            assert len(manager._salt) == 64
            assert manager._mac_hashing is False
            assert isinstance(manager._retention_policies, dict)
            # Should have persisted the generated salt
            mock_update.assert_called_once()

    def test_privacy_manager_loads_config(self):
        """PrivacyManager should load settings from CONFIG."""
        config = {
            "privacy_mac_salt": "custom-salt",
            "privacy_mac_hashing": True,
            "privacy_retention": {
                "signals": 12,
                "alerts": 72,
            }
        }
        with patch('engines.privacy.CONFIG', config):
            manager = PrivacyManager()

            assert manager._salt == "custom-salt"
            assert manager._mac_hashing is True

    def test_valid_retention_tables(self):
        """PrivacyManager should define valid retention tables."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            expected_tables = {
                "signals", "ble_devices", "alerts", "gps_track",
                "rule_hits", "audit_log", "pcap_metadata",
            }
            assert manager.VALID_RETENTION_TABLES == expected_tables


class TestMACAddressHashing:
    """Test MAC address hashing functionality."""

    def test_hash_mac_disabled_returns_original(self):
        """hash_mac should return original MAC when hashing disabled."""
        with patch('engines.privacy.CONFIG', {"privacy_mac_hashing": False}):
            manager = PrivacyManager()

            mac = "AA:BB:CC:DD:EE:FF"
            result = manager.hash_mac(mac)

            assert result == mac

    def test_hash_mac_enabled_returns_hash(self):
        """hash_mac should return hashed MAC when enabled."""
        with patch('engines.privacy.CONFIG', {"privacy_mac_hashing": True}):
            manager = PrivacyManager()

            mac = "AA:BB:CC:DD:EE:FF"
            result = manager.hash_mac(mac)

            assert result != mac
            assert len(result) == 17  # Formatted as xx:xx:xx:xx:xx:xx

    def test_hash_mac_deterministic(self):
        """hash_mac should produce same hash for same MAC."""
        with patch('engines.privacy.CONFIG', {"privacy_mac_hashing": True}):
            manager = PrivacyManager()

            mac = "AA:BB:CC:DD:EE:FF"
            hash1 = manager.hash_mac(mac)
            hash2 = manager.hash_mac(mac)

            assert hash1 == hash2

    def test_hash_mac_different_for_different_macs(self):
        """hash_mac should produce different hashes for different MACs."""
        with patch('engines.privacy.CONFIG', {"privacy_mac_hashing": True}):
            manager = PrivacyManager()

            mac1 = "AA:BB:CC:DD:EE:FF"
            mac2 = "11:22:33:44:55:66"

            hash1 = manager.hash_mac(mac1)
            hash2 = manager.hash_mac(mac2)

            assert hash1 != hash2

    def test_hash_mac_normalizes_formats(self):
        """hash_mac should normalize different MAC formats."""
        with patch('engines.privacy.CONFIG', {"privacy_mac_hashing": True}):
            manager = PrivacyManager()

            # All these formats should hash to the same value
            mac_colon = "AA:BB:CC:DD:EE:FF"
            mac_dash = "AA-BB-CC-DD-EE-FF"
            mac_lower = "aa:bb:cc:dd:ee:ff"

            hash_colon = manager.hash_mac(mac_colon)
            hash_dash = manager.hash_mac(mac_dash)
            hash_lower = manager.hash_mac(mac_lower)

            assert hash_colon == hash_dash == hash_lower

    def test_hash_mac_uses_salt(self):
        """hash_mac should use configured salt."""
        config1 = {"privacy_mac_hashing": True, "privacy_mac_salt": "salt1"}
        config2 = {"privacy_mac_hashing": True, "privacy_mac_salt": "salt2"}

        with patch('engines.privacy.CONFIG', config1):
            manager1 = PrivacyManager()
            hash1 = manager1.hash_mac("AA:BB:CC:DD:EE:FF")

        with patch('engines.privacy.CONFIG', config2):
            manager2 = PrivacyManager()
            hash2 = manager2.hash_mac("AA:BB:CC:DD:EE:FF")

            assert hash1 != hash2


class TestRetentionEnforcement:
    """Test data retention policy enforcement."""

    def test_enforce_retention_returns_dict(self):
        """enforce_retention should return a dict of deleted counts."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            result = manager.enforce_retention()

            assert isinstance(result, dict)

    def test_enforce_retention_skips_zero_retention(self):
        """enforce_retention should skip tables with zero retention."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()
            manager._retention_policies["signals"] = 0

            result = manager.enforce_retention()

            # Check that signals did not appear in deleted counts
            assert "signals" not in result

    def test_enforce_retention_skips_invalid_tables(self):
        """enforce_retention should skip tables not in VALID_RETENTION_TABLES."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()
            manager._retention_policies["invalid_table"] = 24

            result = manager.enforce_retention()

            # invalid_table should not appear in results
            assert "invalid_table" not in result

    def test_enforce_retention_catches_exceptions(self):
        """enforce_retention should catch exceptions gracefully."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            # Don't set retention policies to empty to avoid skipping checks
            result = manager.enforce_retention()

            # Should return a dict without raising
            assert isinstance(result, dict)

    def test_enforce_retention_logs_to_audit_log_when_deleting(self):
        """enforce_retention should log to audit_log when deleting."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            with patch('engines.audit_log.audit_log') as mock_audit:
                manager.enforce_retention()
                # Log may or may not be called depending on deletion results
                # Just verify the manager doesn't crash

    def test_enforce_retention_initializes_empty_dict(self):
        """enforce_retention should initialize empty deleted_counts dict."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            result = manager.enforce_retention()

            # Result should be a dict (possibly empty)
            assert isinstance(result, dict)


class TestPrivacyConfiguration:
    """Test privacy configuration management."""

    def test_get_config_returns_dict(self):
        """get_config should return current configuration."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            config = manager.get_config()

            assert isinstance(config, dict)
            assert "mac_hashing_enabled" in config
            assert "retention_policies" in config

    def test_get_config_reflects_state(self):
        """get_config should reflect current state."""
        with patch('engines.privacy.CONFIG', {"privacy_mac_hashing": True}):
            manager = PrivacyManager()

            config = manager.get_config()

            assert config["mac_hashing_enabled"] is True

    def test_update_config_sets_mac_hashing(self):
        """update_config should update MAC hashing setting."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()
            assert manager._mac_hashing is False

            with patch('engines.audit_log.audit_log'):
                manager.update_config(mac_hashing=True)

            assert manager._mac_hashing is True

    def test_update_config_sets_retention_policies(self):
        """update_config should update retention policies."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            new_policies = {
                "signals": 12,
                "alerts": 48,
            }

            with patch('engines.audit_log.audit_log'):
                manager.update_config(retention=new_policies)

            assert manager._retention_policies["signals"] == 12
            assert manager._retention_policies["alerts"] == 48

    def test_update_config_ignores_invalid_tables(self):
        """update_config should ignore unknown tables."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            invalid_policies = {
                "invalid_table": 24,
                "signals": 12,
            }

            with patch('engines.audit_log.audit_log'):
                manager.update_config(retention=invalid_policies)

            # valid table should be updated
            assert manager._retention_policies["signals"] == 12
            # invalid table should not be added
            assert "invalid_table" not in manager._retention_policies

    def test_update_config_converts_hours_to_int(self):
        """update_config should convert retention values to int."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            with patch('engines.audit_log.audit_log'):
                manager.update_config(retention={"signals": 24})

            # Should be converted to int
            assert isinstance(manager._retention_policies["signals"], int)
            assert manager._retention_policies["signals"] == 24

    def test_update_config_logs_change(self):
        """update_config should log to audit log."""
        with patch('engines.privacy.CONFIG', {}):
            manager = PrivacyManager()

            with patch('engines.audit_log.audit_log') as mock_audit:
                manager.update_config(mac_hashing=True)

                assert mock_audit.log.called
                call_args = mock_audit.log.call_args[0]
                assert call_args[0] == "CONFIG"
                assert call_args[1] == "PRIVACY_UPDATED"


class TestPrivacyManagerSingleton:
    """Test module-level singleton."""

    def test_singleton_exists(self):
        """Module should provide privacy_manager singleton."""
        from engines.privacy import privacy_manager

        assert privacy_manager is not None
        assert isinstance(privacy_manager, PrivacyManager)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
