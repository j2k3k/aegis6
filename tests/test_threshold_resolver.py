"""Tests for the adaptive threshold resolution pipeline."""

import unittest
from copy import deepcopy

from config import DEFAULTS
from threshold_resolver import (
    THRESHOLD_REGISTRY, ENV_MULTIPLIERS,
    BaselineContext, compute_baseline_context,
    resolve_threshold, resolve_all, get_provenance,
    preview_environment,
)


class TestBaselineContext(unittest.TestCase):
    """Test BaselineContext computation from baseline dicts."""

    def test_none_baseline_returns_none(self):
        self.assertIsNone(compute_baseline_context(None))

    def test_empty_devices_returns_none(self):
        self.assertIsNone(compute_baseline_context({"devices": {}}))

    def test_small_environment(self):
        baseline = {"devices": {
            f"AA:BB:CC:DD:EE:{i:02X}": {
                "ssid": f"Net{i % 3}",
                "security": "WPA2" if i % 2 else "OPEN",
                "channels": [1, 6],
                "avg_signal": -60 + i,
            }
            for i in range(5)
        }}
        ctx = compute_baseline_context(baseline)
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.device_count, 5)
        self.assertEqual(ctx.ssid_count, 3)  # Net0, Net1, Net2
        self.assertEqual(ctx.channel_count, 2)
        self.assertLess(ctx.density_factor, 1.0)  # sparse

    def test_large_environment(self):
        baseline = {"devices": {
            f"AA:BB:CC:{i:02X}:{j:02X}:00": {
                "ssid": f"Net{i}",
                "security": "WPA3",
                "channels": [1 + (i % 11)],
                "avg_signal": -70,
            }
            for i in range(20) for j in range(5)
        }}
        ctx = compute_baseline_context(baseline)
        self.assertEqual(ctx.device_count, 100)
        self.assertGreater(ctx.density_factor, 1.0)  # dense
        self.assertGreater(ctx.ssid_factor, 1.0)  # many SSIDs

    def test_mesh_cluster_detection(self):
        # 5 devices with same OUI = mesh cluster
        baseline = {"devices": {
            f"AA:BB:CC:00:00:{i:02X}": {
                "ssid": "Mesh",
                "security": "WPA2",
                "channels": [36],
                "avg_signal": -50,
            }
            for i in range(5)
        }}
        ctx = compute_baseline_context(baseline)
        self.assertGreaterEqual(ctx.mesh_cluster_count, 1)
        self.assertGreater(ctx.mesh_factor, 1.0)


class TestResolveThreshold(unittest.TestCase):
    """Test individual threshold resolution."""

    def test_user_override_wins(self):
        defaults = {"deauth_threshold": 50}
        user_overrides = {"deauth_threshold"}
        val, source = resolve_threshold(
            "deauth_threshold", defaults, user_overrides,
            "secure_facility", None
        )
        self.assertEqual(val, 50)  # user value, not scaled
        self.assertEqual(source, "user")

    def test_corporate_is_identity(self):
        defaults = {"deauth_threshold": 50}
        val, source = resolve_threshold(
            "deauth_threshold", defaults, set(),
            "corporate", None
        )
        self.assertEqual(val, 50)
        self.assertEqual(source, "default")

    def test_secure_facility_lowers_attack(self):
        defaults = {"deauth_threshold": 50}
        val, source = resolve_threshold(
            "deauth_threshold", defaults, set(),
            "secure_facility", None
        )
        self.assertLess(val, 50)
        self.assertEqual(source, "environment")

    def test_conference_raises_traffic(self):
        defaults = {"burst_threshold": 5000}
        val, source = resolve_threshold(
            "burst_threshold", defaults, set(),
            "conference", None
        )
        self.assertGreater(val, 5000)
        self.assertEqual(source, "environment")

    def test_structural_never_scales(self):
        defaults = {"clock_skew_min_samples": 50}
        val, source = resolve_threshold(
            "clock_skew_min_samples", defaults, set(),
            "secure_facility", None
        )
        self.assertEqual(val, 50)
        self.assertEqual(source, "default")

    def test_baseline_context_scales_traffic(self):
        defaults = {"burst_threshold": 5000}
        ctx = BaselineContext(device_count=150)  # dense → density_factor > 1.0
        val, source = resolve_threshold(
            "burst_threshold", defaults, set(),
            "corporate", ctx
        )
        self.assertGreater(val, 5000)
        self.assertIn("baseline", source)

    def test_baseline_context_scales_behavioral(self):
        defaults = {"karma_ssid_threshold": 15}
        ctx = BaselineContext(ssid_count=30)  # ssid_factor = 2.0
        val, source = resolve_threshold(
            "karma_ssid_threshold", defaults, set(),
            "corporate", ctx
        )
        self.assertGreater(val, 15)  # scaled by SSID diversity
        self.assertIn("baseline", source)

    def test_env_and_baseline_compose(self):
        defaults = {"burst_threshold": 5000}
        ctx = BaselineContext(device_count=150)
        # Conference (3.0x traffic) × dense baseline
        val, _ = resolve_threshold(
            "burst_threshold", defaults, set(),
            "conference", ctx
        )
        # Should be significantly higher than default
        self.assertGreater(val, 10000)


class TestResolveAll(unittest.TestCase):
    """Test batch resolution."""

    def test_resolve_all_returns_provenance(self):
        config = deepcopy(DEFAULTS)
        provenance = resolve_all(config, DEFAULTS, set(), "corporate", None)
        self.assertIsInstance(provenance, dict)
        self.assertIn("deauth_threshold", provenance)

    def test_resolve_all_corporate_no_changes(self):
        config = deepcopy(DEFAULTS)
        provenance = resolve_all(config, DEFAULTS, set(), "corporate", None)
        # Corporate with no baseline = all defaults
        for key, source in provenance.items():
            self.assertEqual(source, "default", f"{key} should be default")

    def test_resolve_all_secure_changes_values(self):
        config = deepcopy(DEFAULTS)
        resolve_all(config, DEFAULTS, set(), "secure_facility", None)
        # Attack thresholds should be lowered
        self.assertLess(config["deauth_threshold"], DEFAULTS["deauth_threshold"])
        self.assertLess(config["pmkid_attempt_threshold"], DEFAULTS["pmkid_attempt_threshold"])
        # Timing should be shorter
        self.assertLess(config["alert_cooldown"], DEFAULTS["alert_cooldown"])

    def test_user_overrides_preserved(self):
        config = deepcopy(DEFAULTS)
        config["deauth_threshold"] = 42
        provenance = resolve_all(config, DEFAULTS, {"deauth_threshold"},
                                 "secure_facility", None)
        self.assertEqual(config["deauth_threshold"], 42)
        self.assertEqual(provenance["deauth_threshold"], "user")


class TestPreviewEnvironment(unittest.TestCase):
    """Test environment preview without modifying CONFIG."""

    def test_preview_returns_thresholds(self):
        preview = preview_environment(DEFAULTS, "secure_facility")
        self.assertIn("deauth_threshold", preview)
        self.assertTrue(preview["deauth_threshold"]["changed"])

    def test_preview_corporate_no_changes(self):
        preview = preview_environment(DEFAULTS, "corporate")
        for key, info in preview.items():
            self.assertFalse(info["changed"], f"{key} should not change for corporate")


class TestEnvironmentMultipliers(unittest.TestCase):
    """Validate multiplier table structure."""

    def test_all_environments_have_multipliers(self):
        expected = {"secure_facility", "corporate", "conference", "field_ops", "home_lab"}
        self.assertEqual(set(ENV_MULTIPLIERS.keys()), expected)

    def test_corporate_is_identity(self):
        for category, mult in ENV_MULTIPLIERS["corporate"].items():
            self.assertEqual(mult, 1.0, f"Corporate {category} should be 1.0")

    def test_multipliers_positive(self):
        for env, mults in ENV_MULTIPLIERS.items():
            for cat, val in mults.items():
                self.assertGreater(val, 0, f"{env}.{cat} must be positive")


class TestRegistryCompleteness(unittest.TestCase):
    """Verify registry covers key thresholds."""

    def test_all_registered_keys_in_defaults(self):
        """Every registered threshold should exist in DEFAULTS."""
        for key in THRESHOLD_REGISTRY:
            self.assertIn(key, DEFAULTS,
                          f"Registered threshold {key} not in DEFAULTS")

    def test_categories_are_valid(self):
        valid = {"attack", "traffic", "behavioral", "timing", "structural", "policy"}
        for key, (cat, _) in THRESHOLD_REGISTRY.items():
            self.assertIn(cat, valid, f"{key} has invalid category {cat}")
