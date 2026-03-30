"""Integration tests for the adaptive threshold resolution lifecycle.

Tests the full cycle: environment changes, baseline activate/deactivate,
user overrides, and provenance across state transitions.
"""

import json
import os
import tempfile
import unittest
from copy import deepcopy
from unittest.mock import patch, MagicMock

from config import DEFAULTS, CONFIG, _user_overrides
import config as config_mod
from threshold_resolver import (
    THRESHOLD_REGISTRY, resolve_all, compute_baseline_context,
    get_provenance, get_all_threshold_details, preview_environment,
    resolution_snapshot, log_resolution_snapshot,
)


def _make_baseline(n_devices=20, n_ssids=5, security="WPA2"):
    """Helper: build a realistic baseline dict."""
    devices = {}
    for i in range(n_devices):
        oui = f"{i % 4:02X}:AA:BB"
        bssid = f"{oui}:CC:{i // 256:02X}:{i % 256:02X}"
        devices[bssid] = {
            "ssid": f"Net{i % n_ssids}",
            "security": security if i % 3 else "OPEN",
            "channels": [1 + (i % 11)],
            "avg_signal": -60 - (i % 20),
        }
    return {
        "name": "test_baseline",
        "created_at": 1711800000,
        "devices": devices,
    }


class TestEnvironmentChangeLifecycle(unittest.TestCase):
    """Test: changing deployment environment recomputes all thresholds."""

    def setUp(self):
        self.orig_config = deepcopy(CONFIG)
        self.orig_overrides = set(_user_overrides)

    def tearDown(self):
        CONFIG.clear()
        CONFIG.update(self.orig_config)
        _user_overrides.clear()
        _user_overrides.update(self.orig_overrides)

    def test_corporate_to_secure_lowers_attack_thresholds(self):
        cfg = deepcopy(DEFAULTS)
        # Start with corporate (identity)
        p1 = resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        corporate_deauth = cfg["deauth_threshold"]

        # Switch to secure_facility
        p2 = resolve_all(cfg, DEFAULTS, set(), "secure_facility", None)
        secure_deauth = cfg["deauth_threshold"]

        self.assertEqual(corporate_deauth, DEFAULTS["deauth_threshold"])
        self.assertLess(secure_deauth, corporate_deauth)
        self.assertEqual(p2["deauth_threshold"], "environment")

    def test_corporate_to_conference_raises_traffic_thresholds(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        corporate_burst = cfg["burst_threshold"]

        resolve_all(cfg, DEFAULTS, set(), "conference", None)
        conference_burst = cfg["burst_threshold"]

        self.assertGreater(conference_burst, corporate_burst)

    def test_env_change_preserves_user_overrides(self):
        """User override survives environment switch."""
        cfg = deepcopy(DEFAULTS)
        cfg["deauth_threshold"] = 42
        overrides = {"deauth_threshold"}

        resolve_all(cfg, DEFAULTS, overrides, "secure_facility", None)
        self.assertEqual(cfg["deauth_threshold"], 42)

        resolve_all(cfg, DEFAULTS, overrides, "conference", None)
        self.assertEqual(cfg["deauth_threshold"], 42)

        resolve_all(cfg, DEFAULTS, overrides, "home_lab", None)
        self.assertEqual(cfg["deauth_threshold"], 42)

    def test_all_five_environments_produce_distinct_profiles(self):
        """Each environment should produce a different threshold profile for non-structural keys."""
        envs = ["secure_facility", "corporate", "conference", "field_ops", "home_lab"]
        profiles = {}
        for env in envs:
            cfg = deepcopy(DEFAULTS)
            resolve_all(cfg, DEFAULTS, set(), env, None)
            profiles[env] = cfg["deauth_threshold"]

        # All 5 should have distinct deauth_threshold values
        # (corporate=50, secure=15, conference=125, field_ops=25, home_lab=100)
        values = list(profiles.values())
        self.assertEqual(len(set(values)), len(values),
                         f"Expected distinct values per env, got {profiles}")

    def test_structural_unchanged_across_all_environments(self):
        """Structural thresholds should be identical in every environment."""
        envs = ["secure_facility", "corporate", "conference", "field_ops", "home_lab"]
        structural_keys = [k for k, (cat, _) in THRESHOLD_REGISTRY.items()
                          if cat == "structural" and k in DEFAULTS]

        for key in structural_keys:
            values = set()
            for env in envs:
                cfg = deepcopy(DEFAULTS)
                resolve_all(cfg, DEFAULTS, set(), env, None)
                values.add(cfg[key])
            self.assertEqual(len(values), 1,
                             f"Structural key {key} should not vary: {values}")


class TestBaselineActivateDeactivateCycle(unittest.TestCase):
    """Test: activating/deactivating baseline recomputes thresholds."""

    def test_baseline_activate_scales_traffic(self):
        """Activating a dense baseline should raise traffic thresholds."""
        cfg = deepcopy(DEFAULTS)
        # Without baseline
        resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        no_base_burst = cfg["burst_threshold"]

        # With dense baseline (100 devices)
        baseline = _make_baseline(n_devices=100, n_ssids=20)
        ctx = compute_baseline_context(baseline)
        resolve_all(cfg, DEFAULTS, set(), "corporate", ctx)
        with_base_burst = cfg["burst_threshold"]

        self.assertGreater(with_base_burst, no_base_burst,
                           "Dense baseline should raise traffic thresholds")

    def test_baseline_deactivate_reverts(self):
        """Deactivating baseline should revert to env-only values."""
        cfg = deepcopy(DEFAULTS)
        baseline = _make_baseline(n_devices=100, n_ssids=20)
        ctx = compute_baseline_context(baseline)

        # Activate
        resolve_all(cfg, DEFAULTS, set(), "corporate", ctx)
        active_burst = cfg["burst_threshold"]

        # Deactivate (no baseline context)
        resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        deactivated_burst = cfg["burst_threshold"]

        self.assertEqual(deactivated_burst, DEFAULTS["burst_threshold"],
                         "After deactivation, corporate should equal defaults")
        self.assertGreater(active_burst, deactivated_burst)

    def test_baseline_plus_env_compose(self):
        """Conference + dense baseline should produce highest traffic thresholds."""
        baseline = _make_baseline(n_devices=150, n_ssids=30)
        ctx = compute_baseline_context(baseline)

        configs = {}
        for env in ["corporate", "conference", "secure_facility"]:
            cfg = deepcopy(DEFAULTS)
            resolve_all(cfg, DEFAULTS, set(), env, ctx)
            configs[env] = cfg["burst_threshold"]

        self.assertGreater(configs["conference"], configs["corporate"])
        self.assertGreater(configs["corporate"], configs["secure_facility"])

    def test_sparse_baseline_lowers_traffic(self):
        """A sparse baseline (few devices) should slightly lower traffic thresholds."""
        cfg = deepcopy(DEFAULTS)
        baseline = _make_baseline(n_devices=3, n_ssids=2)
        ctx = compute_baseline_context(baseline)

        resolve_all(cfg, DEFAULTS, set(), "corporate", ctx)
        self.assertLess(cfg["burst_threshold"], DEFAULTS["burst_threshold"],
                        "Sparse baseline density_factor < 1.0 should lower thresholds")

    def test_ssid_diversity_scales_behavioral(self):
        """Baseline with many SSIDs should raise behavioral thresholds."""
        cfg = deepcopy(DEFAULTS)
        baseline = _make_baseline(n_devices=60, n_ssids=40)
        ctx = compute_baseline_context(baseline)

        resolve_all(cfg, DEFAULTS, set(), "corporate", ctx)
        self.assertGreater(cfg["karma_ssid_threshold"], DEFAULTS["karma_ssid_threshold"],
                           "High SSID diversity should raise karma threshold")


class TestUserOverrideLifecycle(unittest.TestCase):
    """Test: user overrides survive env changes and baseline cycles."""

    def test_override_survives_baseline_cycle(self):
        cfg = deepcopy(DEFAULTS)
        cfg["deauth_threshold"] = 77
        overrides = {"deauth_threshold"}

        # Activate baseline
        baseline = _make_baseline(n_devices=100)
        ctx = compute_baseline_context(baseline)
        resolve_all(cfg, DEFAULTS, overrides, "secure_facility", ctx)
        self.assertEqual(cfg["deauth_threshold"], 77)

        # Deactivate baseline
        resolve_all(cfg, DEFAULTS, overrides, "secure_facility", None)
        self.assertEqual(cfg["deauth_threshold"], 77)

    def test_override_multiple_keys(self):
        """Multiple user overrides all preserved simultaneously."""
        cfg = deepcopy(DEFAULTS)
        cfg["deauth_threshold"] = 11
        cfg["burst_threshold"] = 9999
        cfg["alert_cooldown"] = 5
        overrides = {"deauth_threshold", "burst_threshold", "alert_cooldown"}

        resolve_all(cfg, DEFAULTS, overrides, "secure_facility",
                    compute_baseline_context(_make_baseline(100)))

        self.assertEqual(cfg["deauth_threshold"], 11)
        self.assertEqual(cfg["burst_threshold"], 9999)
        self.assertEqual(cfg["alert_cooldown"], 5)

    def test_non_overridden_keys_still_scale(self):
        """Non-overridden keys should still be affected by env/baseline."""
        cfg = deepcopy(DEFAULTS)
        cfg["deauth_threshold"] = 42
        overrides = {"deauth_threshold"}

        resolve_all(cfg, DEFAULTS, overrides, "secure_facility", None)
        self.assertEqual(cfg["deauth_threshold"], 42)  # user override
        self.assertLess(cfg["pmkid_attempt_threshold"],
                        DEFAULTS["pmkid_attempt_threshold"])  # env-scaled


class TestProvenanceTracking(unittest.TestCase):
    """Test provenance is correctly tracked across transitions."""

    def test_provenance_default_for_corporate_no_baseline(self):
        cfg = deepcopy(DEFAULTS)
        prov = resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        for key, source in prov.items():
            self.assertEqual(source, "default",
                             f"{key} should be 'default' for corporate/no-baseline")

    def test_provenance_environment_for_non_corporate(self):
        cfg = deepcopy(DEFAULTS)
        prov = resolve_all(cfg, DEFAULTS, set(), "secure_facility", None)
        # Attack thresholds should show environment source
        self.assertEqual(prov["deauth_threshold"], "environment")
        self.assertEqual(prov["pmkid_attempt_threshold"], "environment")
        # Structural should still be default
        self.assertEqual(prov["clock_skew_min_samples"], "default")

    def test_provenance_baseline_with_env(self):
        cfg = deepcopy(DEFAULTS)
        ctx = compute_baseline_context(_make_baseline(100, 20))
        prov = resolve_all(cfg, DEFAULTS, set(), "secure_facility", ctx)
        # Traffic keys should show environment+baseline
        self.assertEqual(prov["burst_threshold"], "environment+baseline")
        # Attack keys only show environment (not baseline-adjusted)
        self.assertEqual(prov["deauth_threshold"], "environment")

    def test_provenance_user_always_user(self):
        cfg = deepcopy(DEFAULTS)
        cfg["burst_threshold"] = 12345
        overrides = {"burst_threshold"}
        ctx = compute_baseline_context(_make_baseline(100))
        prov = resolve_all(cfg, DEFAULTS, overrides, "secure_facility", ctx)
        self.assertEqual(prov["burst_threshold"], "user")

    def test_provenance_transitions_correctly(self):
        """Provenance updates when environment changes."""
        cfg = deepcopy(DEFAULTS)
        prov1 = resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        self.assertEqual(prov1["deauth_threshold"], "default")

        prov2 = resolve_all(cfg, DEFAULTS, set(), "secure_facility", None)
        self.assertEqual(prov2["deauth_threshold"], "environment")

        prov3 = resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        self.assertEqual(prov3["deauth_threshold"], "default")


class TestPreviewVsApply(unittest.TestCase):
    """Test that preview matches actual application."""

    def test_preview_matches_apply_for_all_environments(self):
        """Preview values should match what resolve_all actually produces."""
        for env in ["secure_facility", "corporate", "conference", "field_ops", "home_lab"]:
            preview = preview_environment(DEFAULTS, env)
            cfg = deepcopy(DEFAULTS)
            resolve_all(cfg, DEFAULTS, set(), env, None)

            for key in THRESHOLD_REGISTRY:
                if key not in DEFAULTS:
                    continue
                preview_val = preview[key]["value"]
                actual_val = cfg[key]
                self.assertEqual(preview_val, actual_val,
                                 f"{env}/{key}: preview={preview_val} != actual={actual_val}")

    def test_preview_with_baseline_matches_apply(self):
        baseline = _make_baseline(80, 15)
        ctx = compute_baseline_context(baseline)

        preview = preview_environment(DEFAULTS, "conference", ctx)
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "conference", ctx)

        for key in THRESHOLD_REGISTRY:
            if key not in DEFAULTS:
                continue
            self.assertEqual(preview[key]["value"], cfg[key],
                             f"conference+baseline/{key}: preview != actual")


class TestFieldValidationInvariants(unittest.TestCase):
    """Invariants that must hold for any environment/baseline combination.

    These catch bad multiplier values or broken scaling logic.
    """

    def test_no_threshold_goes_to_zero(self):
        """No threshold should ever resolve to zero (causes div-by-zero in rules)."""
        for env in ["secure_facility", "corporate", "conference", "field_ops", "home_lab"]:
            for n_devices in [0, 3, 50, 200]:
                baseline = _make_baseline(n_devices) if n_devices > 0 else None
                ctx = compute_baseline_context(baseline)
                cfg = deepcopy(DEFAULTS)
                resolve_all(cfg, DEFAULTS, set(), env, ctx)
                for key in THRESHOLD_REGISTRY:
                    if key not in DEFAULTS:
                        continue
                    val = cfg[key]
                    self.assertGreater(val, 0,
                                       f"{env}/n={n_devices}: {key}={val} (must be >0)")

    def test_no_threshold_exceeds_10x_default(self):
        """Sanity: no threshold should exceed 10× its default (runaway scaling)."""
        for env in ["secure_facility", "corporate", "conference", "field_ops", "home_lab"]:
            baseline = _make_baseline(200, 40)
            ctx = compute_baseline_context(baseline)
            cfg = deepcopy(DEFAULTS)
            resolve_all(cfg, DEFAULTS, set(), env, ctx)
            for key in THRESHOLD_REGISTRY:
                if key not in DEFAULTS:
                    continue
                cat, _ = THRESHOLD_REGISTRY[key]
                if cat in ("structural", "policy"):
                    continue
                default = DEFAULTS[key]
                if default == 0:
                    continue
                ratio = cfg[key] / default
                self.assertLessEqual(ratio, 10.0,
                                     f"{env}/{key}: {cfg[key]} is {ratio:.1f}× default {default}")

    def test_secure_more_sensitive_than_home_lab(self):
        """For every scalable threshold, secure_facility <= home_lab."""
        for n_devices in [20, 100]:
            baseline = _make_baseline(n_devices)
            ctx = compute_baseline_context(baseline)

            cfg_secure = deepcopy(DEFAULTS)
            resolve_all(cfg_secure, DEFAULTS, set(), "secure_facility", ctx)

            cfg_lab = deepcopy(DEFAULTS)
            resolve_all(cfg_lab, DEFAULTS, set(), "home_lab", ctx)

            for key in THRESHOLD_REGISTRY:
                if key not in DEFAULTS:
                    continue
                cat, _ = THRESHOLD_REGISTRY[key]
                if cat in ("structural", "policy"):
                    continue
                self.assertLessEqual(cfg_secure[key], cfg_lab[key],
                                     f"n={n_devices}/{key}: secure={cfg_secure[key]} > lab={cfg_lab[key]}")

    def test_more_devices_raises_traffic_thresholds(self):
        """Traffic thresholds should monotonically increase with device count."""
        traffic_keys = [k for k, (cat, _) in THRESHOLD_REGISTRY.items()
                       if cat == "traffic" and k in DEFAULTS]
        prev_vals = {k: 0 for k in traffic_keys}

        for n_devices in [5, 20, 80, 200]:
            baseline = _make_baseline(n_devices)
            ctx = compute_baseline_context(baseline)
            cfg = deepcopy(DEFAULTS)
            resolve_all(cfg, DEFAULTS, set(), "corporate", ctx)

            for key in traffic_keys:
                self.assertGreaterEqual(cfg[key], prev_vals[key],
                                        f"{key} decreased when devices went to {n_devices}")
                prev_vals[key] = cfg[key]

    def test_integer_thresholds_stay_integer(self):
        """int-typed thresholds should remain int after resolution."""
        for env in ["secure_facility", "conference"]:
            cfg = deepcopy(DEFAULTS)
            resolve_all(cfg, DEFAULTS, set(), env,
                        compute_baseline_context(_make_baseline(50)))
            for key, (_, dtype) in THRESHOLD_REGISTRY.items():
                if key not in cfg:
                    continue
                if dtype is int:
                    self.assertIsInstance(cfg[key], int,
                                         f"{env}/{key}: expected int, got {type(cfg[key])}")


class TestGetAllThresholdDetails(unittest.TestCase):
    """Test the API response helper."""

    def test_details_include_all_registered(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        details = get_all_threshold_details(cfg, DEFAULTS)
        detail_keys = {d["key"] for d in details}
        for key in THRESHOLD_REGISTRY:
            if key in DEFAULTS:
                self.assertIn(key, detail_keys)

    def test_detail_structure(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "secure_facility", None)
        details = get_all_threshold_details(cfg, DEFAULTS)
        for d in details:
            self.assertIn("key", d)
            self.assertIn("effective", d)
            self.assertIn("default", d)
            self.assertIn("category", d)
            self.assertIn("source", d)
            self.assertIn("scales", d)

    def test_changed_thresholds_shown_correctly(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "secure_facility", None)
        details = get_all_threshold_details(cfg, DEFAULTS)
        deauth = next(d for d in details if d["key"] == "deauth_threshold")
        self.assertLess(deauth["effective"], deauth["default"])
        self.assertEqual(deauth["source"], "environment")
        self.assertTrue(deauth["scales"])


class TestResolutionSnapshot(unittest.TestCase):
    """Test field validation snapshot generation."""

    def test_snapshot_structure(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        snap = resolution_snapshot(cfg, DEFAULTS, "corporate", None)

        self.assertIn("timestamp", snap)
        self.assertEqual(snap["environment"], "corporate")
        self.assertFalse(snap["baseline_active"])
        self.assertIsNone(snap["baseline_metrics"])
        self.assertIsInstance(snap["thresholds"], dict)
        self.assertIsInstance(snap["provenance_summary"], dict)
        self.assertIsInstance(snap["category_summary"], dict)

    def test_snapshot_with_baseline_includes_metrics(self):
        baseline = _make_baseline(80, 15)
        ctx = compute_baseline_context(baseline)
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "conference", ctx)
        snap = resolution_snapshot(cfg, DEFAULTS, "conference", ctx)

        self.assertTrue(snap["baseline_active"])
        self.assertIsNotNone(snap["baseline_metrics"])
        self.assertEqual(snap["baseline_metrics"]["device_count"], 80)
        self.assertIn("density_factor", snap["baseline_metrics"])
        self.assertIn("ssid_factor", snap["baseline_metrics"])

    def test_snapshot_threshold_ratios(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "secure_facility", None)
        snap = resolution_snapshot(cfg, DEFAULTS, "secure_facility", None)

        deauth = snap["thresholds"]["deauth_threshold"]
        self.assertLess(deauth["ratio"], 1.0)  # lowered by secure
        self.assertEqual(deauth["category"], "attack")
        self.assertEqual(deauth["source"], "environment")

    def test_snapshot_category_summary(self):
        cfg = deepcopy(DEFAULTS)
        ctx = compute_baseline_context(_make_baseline(100, 20))
        resolve_all(cfg, DEFAULTS, set(), "secure_facility", ctx)
        snap = resolution_snapshot(cfg, DEFAULTS, "secure_facility", ctx)

        # Attack category should have avg_ratio < 1.0 in secure
        self.assertIn("attack", snap["category_summary"])
        self.assertLess(snap["category_summary"]["attack"]["avg_ratio"], 1.0)

    def test_log_snapshot_returns_dict(self):
        cfg = deepcopy(DEFAULTS)
        resolve_all(cfg, DEFAULTS, set(), "corporate", None)
        snap = log_resolution_snapshot(cfg, DEFAULTS, "corporate", None, trigger="test")
        self.assertEqual(snap["trigger"], "test")
        self.assertEqual(snap["environment"], "corporate")
