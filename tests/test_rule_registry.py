"""Tests for the @rule() decorator and RULE_REGISTRY auto-registration."""
import pytest
from unittest.mock import MagicMock, patch
from rules import rule, RULE_REGISTRY, get_registered_rules


# Save a snapshot of the registry before our test rules are added
_ORIGINAL_REGISTRY = dict(RULE_REGISTRY)


def _cleanup_registry(rule_id):
    """Remove test rule from global registry after test."""
    RULE_REGISTRY.pop(rule_id, None)


class TestRuleDecorator:
    """Test the @rule() decorator registration."""

    def test_decorator_registers_rule(self):
        """Decorated function appears in RULE_REGISTRY."""
        @rule("TEST_DECORATOR_REG", "Test Registration",
              "Test rule for decorator registration",
              category="ANOMALY", severity="HIGH", cooldown=60, points=15)
        def _eval_test_reg(bssid, dev, ctx):
            return True, "test fired"

        try:
            assert "TEST_DECORATOR_REG" in RULE_REGISTRY
            meta = RULE_REGISTRY["TEST_DECORATOR_REG"]
            assert meta["name"] == "Test Registration"
            assert meta["category"] == "ANOMALY"
            assert meta["severity"] == "HIGH"
            assert meta["cooldown"] == 60
            assert meta["points"] == 15
        finally:
            _cleanup_registry("TEST_DECORATOR_REG")

    def test_decorator_wraps_with_error_handling(self):
        """Decorated function catches exceptions and returns (False, '')."""
        @rule("TEST_DECORATOR_ERR", "Test Error Handling",
              "Test that errors are caught",
              category="ATTACK", severity="CRITICAL")
        def _eval_test_err(bssid, dev, ctx):
            raise ValueError("boom")

        try:
            result = _eval_test_err("aa:bb:cc:dd:ee:ff", None, {})
            assert result == (False, "")
        finally:
            _cleanup_registry("TEST_DECORATOR_ERR")

    def test_decorator_passes_none_ctx_as_dict(self):
        """Decorated function converts None ctx to empty dict."""
        received_ctx = []

        @rule("TEST_DECORATOR_CTX", "Test Ctx",
              "Test ctx normalization",
              category="ANOMALY", severity="LOW")
        def _eval_test_ctx(bssid, dev, ctx):
            received_ctx.append(ctx)
            return False, ""

        try:
            _eval_test_ctx("aa:bb:cc:dd:ee:ff", None, None)
            assert received_ctx[0] == {}
        finally:
            _cleanup_registry("TEST_DECORATOR_CTX")

    def test_decorator_preserves_meta(self):
        """Wrapper has _rule_id and _rule_meta attributes."""
        @rule("TEST_DECORATOR_META", "Test Meta",
              "Test meta preservation",
              category="BLE", severity="MEDIUM", cooldown=300, points=5)
        def _eval_test_meta(bssid, dev, ctx):
            return False, ""

        try:
            assert _eval_test_meta._rule_id == "TEST_DECORATOR_META"
            assert _eval_test_meta._rule_meta["points"] == 5
        finally:
            _cleanup_registry("TEST_DECORATOR_META")

    def test_get_registered_rules_returns_copy(self):
        """get_registered_rules() returns a copy, not the original."""
        @rule("TEST_DECORATOR_COPY", "Test Copy",
              "Test that get_registered_rules returns copy",
              category="ANOMALY", severity="LOW")
        def _eval_test_copy(bssid, dev, ctx):
            return False, ""

        try:
            result = get_registered_rules()
            assert "TEST_DECORATOR_COPY" in result
            result.pop("TEST_DECORATOR_COPY")
            # Original should still have it
            assert "TEST_DECORATOR_COPY" in RULE_REGISTRY
        finally:
            _cleanup_registry("TEST_DECORATOR_COPY")


class TestRulesEngineMerge:
    """Test that RulesEngine merges registry rules."""

    def test_engine_picks_up_registry_rules(self):
        """RulesEngine includes @rule-decorated functions."""
        @rule("TEST_ENGINE_MERGE", "Test Engine Merge",
              "Rule added via decorator should appear in engine",
              category="ANOMALY", severity="HIGH", cooldown=60, points=10)
        def _eval_test_merge(bssid, dev, ctx):
            return True, "merged"

        try:
            from engines.rules_engine import RulesEngine
            engine = RulesEngine()
            assert "TEST_ENGINE_MERGE" in engine.rules
            r = engine.rules["TEST_ENGINE_MERGE"]
            assert r.score_points == 10
            assert r.severity.value == "HIGH"
        finally:
            _cleanup_registry("TEST_ENGINE_MERGE")

    def test_default_rules_take_precedence(self):
        """If a rule_id exists in DEFAULT_RULES, the decorator version is ignored."""
        @rule("EVIL_TWIN", "Override Evil Twin",
              "This should NOT override the default",
              category="ANOMALY", severity="LOW", cooldown=1, points=999)
        def _eval_override(bssid, dev, ctx):
            return False, ""

        try:
            from engines.rules_engine import RulesEngine
            engine = RulesEngine()
            r = engine.rules["EVIL_TWIN"]
            # Should have the DEFAULT_RULES version, not our override
            assert r.score_points != 999
            assert r.severity.value == "HIGH"
        finally:
            _cleanup_registry("EVIL_TWIN")
