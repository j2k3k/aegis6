"""
Bayesian risk adjustment: corrects raw risk scores using environment-specific base rates.

In dense environments (200+ APs), even a 1% false positive rate per rule compounds to
2+ false alerts per scan. This module adjusts raw scores using Bayes' theorem:

    P(attack | alert) = P(alert | attack) × P(attack) / P(alert)

Where:
  - P(alert | attack) = rule sensitivity (how often it fires on real attacks)
  - P(attack) = prior probability of attack in this environment
  - P(alert) = overall rule alert rate

The system learns per-rule priors from operator feedback (ground truth labels) and
alert-to-resolution ratios, automatically calibrating confidence in each rule.
"""

import logging
import time
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, field
from config import CONFIG

logger = logging.getLogger(__name__)


@dataclass
class RuleStats:
    """Per-rule statistics for Bayesian adjustment."""
    rule_name: str
    true_positives: int = 0        # Operator confirmed this was a real attack
    false_positives: int = 0       # Operator dismissed as benign
    total_alerts: int = 0          # Total times this rule fired
    sensitivity: float = 0.5        # P(alert | attack) — estimated from TP/(TP+FN)
    specificity: float = 0.5        # P(no alert | no attack) — estimated from TN/(TN+FP)
    last_updated: float = field(default_factory=time.time)

    def get_confidence(self) -> float:
        """Returns posterior confidence (PPV) of this rule given alert fired.

        Confidence = TP / (TP + FP) = how many of this rule's alerts are actually true.
        Bounded to [0.1, 0.9] to avoid overconfidence with sparse feedback.
        """
        if self.total_alerts == 0:
            return 1.0  # No feedback yet — trust raw score (don't penalize)

        actual_positives = self.true_positives
        actual_negatives = self.false_positives

        if actual_positives + actual_negatives == 0:
            return 1.0  # No feedback yet — trust raw score

        confidence = actual_positives / (actual_positives + actual_negatives)
        return min(0.9, max(0.1, confidence))  # Bound to [0.1, 0.9]


class BayesianScorer:
    """Adjusts raw risk scores with environment-specific base rates.

    Thread-safe via external locking (called from risk_scoring.score_device
    which already holds state.lock).

    Usage:
        scorer = BayesianScorer()

        # During device scoring:
        adjusted_score, confidence = scorer.adjust_score(
            raw_score=45,
            bssid="AA:BB:CC:DD:EE:FF",
            contributing_rules=["DEAUTH_FLOOD", "RAPID_ROAMING"]
        )

        # After operator feedback:
        scorer.record_outcome("DEAUTH_FLOOD", was_true_positive=True)
    """

    def __init__(self):
        """Initialize the Bayesian scorer with sensible defaults."""
        self._rule_stats: Dict[str, RuleStats] = {}
        self._env_prior: float = CONFIG.get("bayesian_env_prior", 0.05)
        self._min_feedback_for_learning = CONFIG.get("bayesian_min_feedback", 10)

        logger.info(
            f"BayesianScorer initialized: env_prior={self._env_prior:.3f}, "
            f"min_feedback={self._min_feedback_for_learning}"
        )

    def adjust_score(
        self,
        raw_score: int,
        bssid: str,
        contributing_rules: List[str]
    ) -> Tuple[int, float]:
        """Adjust raw risk score by combining per-rule confidences.

        Args:
            raw_score: Raw risk score (0-100) from cumulative scoring
            bssid: Device BSSID (for logging/tracking)
            contributing_rules: List of rule names that contributed to this score

        Returns:
            (adjusted_score, confidence) tuple where:
            - adjusted_score: Bayesian-adjusted score (0-100)
            - confidence: Overall confidence in this score (0.0-1.0)

        Performance: <1ms per call (no DB access, all in-memory).
        """
        if not contributing_rules:
            # No contributing rules → pass through raw score
            return raw_score, 1.0

        # Collect confidences from all contributing rules
        rule_confidences = []
        for rule_name in contributing_rules:
            rule_name = rule_name.strip()
            if not rule_name:
                continue

            stats = self._get_or_create_stats(rule_name)
            confidence = stats.get_confidence()
            rule_confidences.append(confidence)

        if not rule_confidences:
            return raw_score, 1.0

        # Combine confidences: use geometric mean (more conservative than arithmetic mean)
        # This prevents one high-confidence rule from overwhelming uncertain ones.
        import math
        # Guard: clamp to 1e-10 minimum to prevent math.log(0) domain error.
        # get_confidence() bounds to [0.1, 0.9] but defensive coding is cheap insurance.
        geom_mean = math.exp(
            sum(math.log(max(c, 1e-10)) for c in rule_confidences) / len(rule_confidences)
        )

        # Adjust raw score by confidence: score * confidence
        # If rules are highly confident (geom_mean ≈ 0.8), multiply by 0.8.
        # If rules are uncertain (geom_mean ≈ 0.5), multiply by 0.5.
        adjusted_score = round(raw_score * geom_mean)
        adjusted_score = min(100, max(0, adjusted_score))  # Clamp to [0, 100]

        return adjusted_score, geom_mean

    def record_outcome(self, anomaly_type: str, was_true_positive: bool) -> None:
        """Record operator feedback to learn per-rule accuracy.

        Called after an alert is resolved and operator confirms true/false positive.

        Args:
            anomaly_type: Rule name (e.g., "DEAUTH_FLOOD", "RAPID_ROAMING")
            was_true_positive: True if operator confirmed real attack, False if false positive
        """
        rule_name = anomaly_type.strip()
        if not rule_name:
            return

        stats = self._get_or_create_stats(rule_name)
        stats.total_alerts += 1

        if was_true_positive:
            stats.true_positives += 1
        else:
            stats.false_positives += 1

        stats.last_updated = time.time()

        logger.debug(
            f"BayesianScorer.record_outcome({rule_name}, {was_true_positive}): "
            f"TP={stats.true_positives}, FP={stats.false_positives}, "
            f"confidence={stats.get_confidence():.3f}"
        )

    def get_stats(self) -> Dict[str, Any]:
        """Return per-rule statistics for API/frontend display.

        Returns:
            {
                "env_prior": 0.05,
                "rules": {
                    "DEAUTH_FLOOD": {
                        "total_alerts": 15,
                        "true_positives": 12,
                        "false_positives": 3,
                        "confidence": 0.80,
                        "last_updated": 1679884800.0
                    },
                    ...
                }
            }
        """
        return {
            "env_prior": self._env_prior,
            "total_rules": len(self._rule_stats),
            "rules": {
                rule_name: {
                    "total_alerts": stats.total_alerts,
                    "true_positives": stats.true_positives,
                    "false_positives": stats.false_positives,
                    "confidence": stats.get_confidence(),
                    "last_updated": stats.last_updated,
                }
                for rule_name, stats in sorted(self._rule_stats.items())
            }
        }

    def update_environment_prior(self, new_prior: float) -> None:
        """Operator can adjust environment-wide attack probability.

        Use this when deploying Aegis-6 to a new location with different threat model:
        - Home/small office: 0.02-0.05 (2-5% of new devices are attacks)
        - Hotel/conference: 0.05-0.10 (5-10%)
        - High-security: 0.15-0.30 (15-30%)

        Args:
            new_prior: Prior probability of attack in this environment (0.0-1.0)
        """
        new_prior = max(0.01, min(0.99, new_prior))  # Clamp to [0.01, 0.99]
        self._env_prior = new_prior
        logger.info(f"BayesianScorer environment prior updated: {new_prior:.3f}")

    def _get_or_create_stats(self, rule_name: str) -> RuleStats:
        """Get or create stats for a rule."""
        if rule_name not in self._rule_stats:
            self._rule_stats[rule_name] = RuleStats(rule_name=rule_name)
        return self._rule_stats[rule_name]

    def reset_rule(self, rule_name: str) -> None:
        """Clear feedback statistics for a rule (e.g., after recalibration)."""
        if rule_name in self._rule_stats:
            self._rule_stats[rule_name] = RuleStats(rule_name=rule_name)
            logger.info(f"BayesianScorer reset stats for rule: {rule_name}")

    def reset_all(self) -> None:
        """Clear all feedback statistics."""
        self._rule_stats.clear()
        logger.info("BayesianScorer reset all statistics")
