"""Tests for BayesianScorer (engines/bayesian_scorer.py).

The scorer adjusts raw risk scores using per-rule confidence learned from
operator TP/FP feedback. Covers:

  - adjust_score() passthrough with no contributing rules
  - adjust_score() passes through unchanged until feedback arrives
  - record_outcome() accumulates TP/FP correctly
  - get_confidence() bounds to [0.1, 0.9]
  - Bayesian penalty applies once feedback shows false positives
  - reset_rule() / reset_all() clear state
  - update_environment_prior() clamps to [0.01, 0.99]
  - Score stays within [0, 100]
"""
import pytest

from engines.bayesian_scorer import BayesianScorer, RuleStats


@pytest.fixture
def scorer():
    return BayesianScorer()


# ── Raw pass-through cases ────────────────────────────────────────────────


class TestPassthrough:
    def test_no_contributing_rules_returns_raw(self, scorer):
        adjusted, conf = scorer.adjust_score(raw_score=50, bssid="aa:bb:cc:dd:ee:ff",
                                             contributing_rules=[])
        assert adjusted == 50
        assert conf == 1.0

    def test_empty_rule_names_skipped(self, scorer):
        adjusted, conf = scorer.adjust_score(raw_score=50, bssid="aa",
                                             contributing_rules=["", "   "])
        assert adjusted == 50
        assert conf == 1.0

    def test_fresh_rule_no_feedback_returns_raw(self, scorer):
        """A rule with no feedback history should not penalize the score."""
        adjusted, conf = scorer.adjust_score(raw_score=80, bssid="aa",
                                             contributing_rules=["NEW_RULE"])
        assert adjusted == 80
        assert conf == pytest.approx(1.0)


# ── Feedback-driven adjustment ────────────────────────────────────────────


class TestFeedbackLearning:
    def test_record_tp_and_fp(self, scorer):
        scorer.record_outcome("DEAUTH_FLOOD", was_true_positive=True)
        scorer.record_outcome("DEAUTH_FLOOD", was_true_positive=True)
        scorer.record_outcome("DEAUTH_FLOOD", was_true_positive=False)

        stats = scorer._rule_stats["DEAUTH_FLOOD"]
        assert stats.true_positives == 2
        assert stats.false_positives == 1
        assert stats.total_alerts == 3

    def test_high_confidence_rule_mildly_adjusts(self, scorer):
        """9 TP + 1 FP → confidence ~= 0.9, so raw_score barely drops."""
        for _ in range(9):
            scorer.record_outcome("GOOD_RULE", was_true_positive=True)
        scorer.record_outcome("GOOD_RULE", was_true_positive=False)

        adjusted, conf = scorer.adjust_score(raw_score=100, bssid="aa",
                                             contributing_rules=["GOOD_RULE"])
        # Confidence is bounded to 0.9, so score should be about 90.
        assert conf == pytest.approx(0.9, rel=0.01)
        assert adjusted == 90

    def test_low_confidence_rule_heavily_adjusts(self, scorer):
        """1 TP + 9 FP → confidence = 0.1, so raw_score drops dramatically."""
        scorer.record_outcome("NOISY_RULE", was_true_positive=True)
        for _ in range(9):
            scorer.record_outcome("NOISY_RULE", was_true_positive=False)

        adjusted, conf = scorer.adjust_score(raw_score=100, bssid="aa",
                                             contributing_rules=["NOISY_RULE"])
        # Confidence bounded to 0.1, so score should be about 10.
        assert conf == pytest.approx(0.1, rel=0.01)
        assert adjusted == 10

    def test_confidence_bounded_to_range(self):
        """get_confidence never returns outside [0.1, 0.9] once feedback exists."""
        s = RuleStats(rule_name="X", true_positives=1000, false_positives=0, total_alerts=1000)
        assert s.get_confidence() == 0.9

        s2 = RuleStats(rule_name="Y", true_positives=0, false_positives=1000, total_alerts=1000)
        assert s2.get_confidence() == 0.1

    def test_multiple_rules_geometric_mean(self, scorer):
        """Two uncertain rules should combine to mid-range confidence."""
        # Both rules: 5 TP + 5 FP = 0.5 raw confidence (bounded to 0.5)
        for _ in range(5):
            scorer.record_outcome("R1", was_true_positive=True)
            scorer.record_outcome("R1", was_true_positive=False)
            scorer.record_outcome("R2", was_true_positive=True)
            scorer.record_outcome("R2", was_true_positive=False)

        adjusted, conf = scorer.adjust_score(raw_score=60, bssid="aa",
                                             contributing_rules=["R1", "R2"])
        assert conf == pytest.approx(0.5, rel=0.02)
        assert adjusted == 30


# ── Bounds ────────────────────────────────────────────────────────────────


class TestBounds:
    def test_adjusted_score_clamped_to_zero(self, scorer):
        """Zero raw score stays zero regardless of confidence."""
        adjusted, _ = scorer.adjust_score(raw_score=0, bssid="aa",
                                          contributing_rules=["X"])
        assert adjusted == 0

    def test_adjusted_score_clamped_to_hundred(self, scorer):
        """Raw scores never exceed 100 after adjustment."""
        adjusted, _ = scorer.adjust_score(raw_score=150, bssid="aa",
                                          contributing_rules=["X"])
        assert 0 <= adjusted <= 100

    def test_environment_prior_clamped(self, scorer):
        scorer.update_environment_prior(-5.0)
        assert scorer._env_prior == 0.01
        scorer.update_environment_prior(100.0)
        assert scorer._env_prior == 0.99
        scorer.update_environment_prior(0.3)
        assert scorer._env_prior == 0.3


# ── Reset behavior ────────────────────────────────────────────────────────


class TestReset:
    def test_reset_rule(self, scorer):
        scorer.record_outcome("R", was_true_positive=True)
        scorer.record_outcome("R", was_true_positive=False)
        assert scorer._rule_stats["R"].total_alerts == 2

        scorer.reset_rule("R")
        assert scorer._rule_stats["R"].total_alerts == 0

    def test_reset_rule_noop_on_unknown(self, scorer):
        # Should not raise
        scorer.reset_rule("NEVER_SEEN")

    def test_reset_all(self, scorer):
        scorer.record_outcome("A", was_true_positive=True)
        scorer.record_outcome("B", was_true_positive=False)
        assert len(scorer._rule_stats) == 2

        scorer.reset_all()
        assert scorer._rule_stats == {}


# ── get_stats shape ───────────────────────────────────────────────────────


class TestGetStats:
    def test_stats_payload_shape(self, scorer):
        scorer.record_outcome("RULE_A", was_true_positive=True)
        scorer.record_outcome("RULE_A", was_true_positive=False)
        scorer.record_outcome("RULE_B", was_true_positive=True)

        stats = scorer.get_stats()
        assert "env_prior" in stats
        assert "total_rules" in stats
        assert stats["total_rules"] == 2
        assert "RULE_A" in stats["rules"]
        assert stats["rules"]["RULE_A"]["total_alerts"] == 2
        assert stats["rules"]["RULE_A"]["true_positives"] == 1
        assert stats["rules"]["RULE_A"]["false_positives"] == 1
        assert 0.0 <= stats["rules"]["RULE_A"]["confidence"] <= 1.0
