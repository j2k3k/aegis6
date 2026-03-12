"""
Tests for Aegis-6 Config Validator
"""
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config_validator import validate_config


class TestValidateConfig:
    """Test suite for config validation."""

    def test_valid_config_passes(self):
        """Valid config should pass validation."""
        config = {
            "hop_interval": 0.5,
            "deauth_threshold": 100,
            "deauth_window": 10,
            "burst_threshold": 50.5,
            "web_port": 8080,
            "antenna_gain_dbi": 5.0,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_invalid_type_detected(self):
        """String provided where int expected should generate warning."""
        config = {
            "deauth_threshold": "not_an_int",
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "deauth_threshold" in warnings[0]
        assert "expected int" in warnings[0]

    def test_below_minimum_range_detected(self):
        """Value below minimum should generate warning."""
        config = {
            "deauth_threshold": 0,  # min is 1
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "below minimum" in warnings[0]
        assert "deauth_threshold" in warnings[0]

    def test_above_maximum_range_detected(self):
        """Value above maximum should generate warning."""
        config = {
            "web_port": 70000,  # max is 65535
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "above maximum" in warnings[0]
        assert "web_port" in warnings[0]

    def test_channel_list_validation_non_list(self):
        """Non-list channel value should generate warning."""
        config = {
            "channels_2g": "1,2,3",  # should be list
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "channels_2g" in warnings[0]
        assert "expected list" in warnings[0]

    def test_channel_list_validation_non_int_elements(self):
        """Channel list with non-int elements should generate warning."""
        config = {
            "channels_5g": [1, 2, "3"],  # 3 should be int
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "channels_5g" in warnings[0]
        assert "must be integers" in warnings[0]

    def test_min_dwell_greater_than_max_dwell_detected(self):
        """min_dwell > max_dwell should generate warning."""
        config = {
            "min_dwell": 5.0,
            "max_dwell": 1.0,  # inverted
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "min_dwell > max_dwell" in warnings[0]

    def test_none_values_skipped(self):
        """None values should be skipped without warning."""
        config = {
            "hop_interval": None,
            "deauth_threshold": None,
            "web_port": 8080,  # valid
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_missing_keys_skipped(self):
        """Missing keys should be skipped (partial config OK)."""
        config = {
            "web_port": 8080,
            "antenna_gain_dbi": 5.0,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_negative_antenna_gain_valid(self):
        """Negative antenna gain should be valid (range is -10 to 50)."""
        config = {
            "antenna_gain_dbi": -5.0,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_port_out_of_range_detected(self):
        """Port below 1024 should generate warning."""
        config = {
            "btrpa_gui_port": 100,  # min is 1024
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
        assert "below minimum" in warnings[0]
        assert "btrpa_gui_port" in warnings[0]

    def test_float_acceptable_for_int_field(self):
        """Float values acceptable where (int, float) tuple is expected."""
        config = {
            "hop_interval": 0.5,  # (int, float) expected
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_multiple_validation_errors(self):
        """Multiple config errors should all be reported."""
        config = {
            "deauth_threshold": "invalid",  # wrong type
            "web_port": 100,  # below min
            "antenna_gain_dbi": 100.0,  # above max
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 3

    def test_channel_list_all_valid_integers(self):
        """Valid channel list should pass."""
        config = {
            "channels_2g": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_empty_channel_list_valid(self):
        """Empty channel list should be valid."""
        config = {
            "channels_5g": [],
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_boundary_value_at_minimum(self):
        """Value exactly at minimum should be valid."""
        config = {
            "deauth_threshold": 1,  # min is 1
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_boundary_value_at_maximum(self):
        """Value exactly at maximum should be valid."""
        config = {
            "web_port": 65535,  # max is 65535
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_zero_alert_cooldown_valid(self):
        """Alert cooldown can be 0 (no cooldown)."""
        config = {
            "alert_cooldown": 0,  # min is 0
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True
        assert len(warnings) == 0

    def test_correlation_threshold_boundaries(self):
        """Correlation threshold should accept 0.0 to 1.0."""
        config = {
            "correlation_threshold": 0.0,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True

        config = {
            "correlation_threshold": 1.0,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True

        config = {
            "correlation_threshold": 0.5,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is True

    def test_correlation_threshold_above_max(self):
        """Correlation threshold above 1.0 should fail."""
        config = {
            "correlation_threshold": 1.5,
        }
        all_valid, warnings = validate_config(config)
        assert all_valid is False
        assert len(warnings) == 1
