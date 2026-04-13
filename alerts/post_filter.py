"""
Aegis-6 Alert Post-Processing Filter — NRA + HAF + UFP

Reduces false positives through:
1. Normal Rate Approximation (NRA): Per-rule baseline alert rates over sliding window
2. Hypothesis-Adjusted Filtering (HAF): Bayesian confidence with historical priors
3. Unified False Positive (UFP): Combined NRA + HAF + ML profiling scores

Usage:
    from alerts.post_filter import AlertPostFilter

    post_filter = AlertPostFilter()
    should_pass, confidence, reason = post_filter.should_pass(
        anomaly_type="EVIL_TWIN",
        bssid="aa:bb:cc:dd:ee:ff",
        severity="HIGH",
        details="..."
    )
    if should_pass:
        state.emit_alert(...)
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Dict, Tuple, Optional, Any

from config import CONFIG

logger = logging.getLogger(__name__)


class AlertPostFilter:
    """
    NRA-HAF-UFP: Three-stage false positive suppression.

    Stage 1 (NRA): Compare current alert rate vs historical baseline per rule.
    Stage 2 (HAF): Bayesian posterior confidence with corroboration.
    Stage 3 (UFP): Combined score → suppress / pass / escalate decision.
    """

    __slots__ = (
        "_lock",
        "_rule_history",
        "_baseline_rates",
        "_tp_priors",
        "_category_priors",
        "_last_update_time",
        "_total_alerts_processed",
        "_total_alerts_suppressed",
    )

    def __init__(self):
        """Initialize filter state with defaults."""
        self._lock = threading.RLock()

        # Per-rule sliding window of alert timestamps (maxlen handles old entries)
        self._rule_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=1000)
        )

        # Per-rule baseline rates (alerts/minute, computed from history)
        self._baseline_rates: Dict[str, float] = {}

        # Per-rule true positive priors (learned from operator feedback)
        self._tp_priors: Dict[str, float] = {}

        # Category-level default priors (by anomaly_type)
        self._category_priors = {
            "EVIL_TWIN": 0.75,
            "KARMA_ATTACK": 0.70,
            "DEAUTH_FLOOD": 0.65,
            "MAC_SPOOFING": 0.60,
            "BEACON_SPOOF": 0.55,
            "SIGNAL_ANOMALY": 0.35,
            "BEHAVIORAL_ANOMALY": 0.40,
            "PMKID_HARVEST": 0.65,
            "BROADCAST_REFLECTION": 0.50,
            "GTK_ABUSE": 0.60,
            "PORT_STEALING": 0.55,
            "GATEWAY_BOUNCE": 0.40,
            "BSS_COLOR_COLLISION": 0.30,
            "TWT_ANOMALY": 0.25,
            "ROGUE_MESH": 0.70,
            "CHAIN_EXFIL_MULTI_HOP": 0.75,
            "SUSTAINED_ATTACK": 0.80,
        }

        self._last_update_time: float = time.time()
        self._total_alerts_processed: int = 0
        self._total_alerts_suppressed: int = 0

    def should_pass(
        self, anomaly_type: str, bssid: str, severity: str,
        details: str = "", coverage_confidence: float = 1.0,
    ) -> Tuple[bool, float, str]:
        """
        Decide if alert should pass through post-filter.

        Args:
            coverage_confidence: Channel coverage factor (0-1). Low values
                reduce UFP score, suppressing alerts from poorly-monitored channels.

        Returns:
            (should_alert: bool, confidence: float [0-1], reason: str)

        Logic:
        - CRITICAL severity always passes (high confidence by definition)
        - Otherwise: compute NRA, HAF, coverage, and UFP scores
        - Pass if UFP score >= pass_threshold, Suppress if < suppress_threshold
        - Between thresholds: escalate (mark for priority handling)
        """
        if not anomaly_type or not bssid:
            return True, 1.0, "invalid_input"

        if severity == "CRITICAL":
            logger.debug(
                f"post_filter: {anomaly_type}:{bssid} CRITICAL severity always passes"
            )
            return True, 1.0, "critical_severity"

        now = time.time()
        with self._lock:
            # Track in history
            self._rule_history[anomaly_type].append(now)
            self._total_alerts_processed += 1

            # Compute scores
            nra_score = self._nra_score(anomaly_type, now)
            haf_score = self._haf_score(anomaly_type, bssid)
            corr_score = self._check_corroboration(anomaly_type, bssid)

            # UFP: weighted combination (coverage is 4th signal)
            ufp_score = self._compute_ufp(nra_score, haf_score, corr_score,
                                          coverage_confidence)

        # Thresholds from config
        pass_threshold = CONFIG.get("post_filter_pass_threshold", 0.65)
        suppress_threshold = CONFIG.get("post_filter_suppress_threshold", 0.35)

        if ufp_score >= pass_threshold:
            logger.debug(
                f"post_filter: {anomaly_type}:{bssid} PASS "
                f"(ufp={ufp_score:.2f}, nra={nra_score:.2f}, haf={haf_score:.2f}, corr={corr_score:.2f})"
            )
            return True, ufp_score, f"ufp_pass_{ufp_score:.2f}"

        if ufp_score < suppress_threshold:
            with self._lock:
                self._total_alerts_suppressed += 1
            logger.debug(
                f"post_filter: {anomaly_type}:{bssid} SUPPRESS "
                f"(ufp={ufp_score:.2f}, nra={nra_score:.2f}, haf={haf_score:.2f}, corr={corr_score:.2f})"
            )
            return False, ufp_score, f"ufp_suppress_{ufp_score:.2f}"

        # Between thresholds: escalate to CRITICAL for priority attention
        logger.debug(
            f"post_filter: {anomaly_type}:{bssid} ESCALATE "
            f"(ufp={ufp_score:.2f}, nra={nra_score:.2f}, haf={haf_score:.2f}, corr={corr_score:.2f})"
        )
        return True, ufp_score, f"ufp_escalate_{ufp_score:.2f}"

    def _nra_score(self, anomaly_type: str, now: float) -> float:
        """
        Normal Rate Approximation: how unusual is this alert rate?

        Returns: 0-1, where 1 = very unusual (should alert).

        Algorithm:
        - Compute baseline rate (alerts/minute) from last 1 hour
        - If current rate <= baseline, score = 0.3 (normal, low confidence)
        - If current rate >> baseline, score closer to 1.0
        """
        history = self._rule_history[anomaly_type]
        if len(history) < 2:
            return 0.5  # Not enough data

        # Compute rate over sliding 1-hour window
        hour_ago = now - 3600.0
        recent = [t for t in history if t >= hour_ago]

        if not recent:
            return 0.5  # No history in window

        window_minutes = max(1.0, (now - recent[0]) / 60.0)
        rate_per_min = len(recent) / window_minutes

        # Get baseline (exponential moving average of past rates)
        baseline = self._baseline_rates.get(anomaly_type, rate_per_min)
        if baseline == 0:
            baseline = 0.5  # Default minimum baseline

        # Score: ratio of current to baseline, clamped and transformed
        ratio = min(rate_per_min / baseline, 10.0)  # Cap at 10x

        # Sigmoid-like curve: ratio=1 → 0.3, ratio=2 → 0.5, ratio=5 → 0.8
        nra = 0.2 + (ratio - 1.0) / (1.0 + (ratio - 1.0) ** 2)
        nra = max(0.2, min(1.0, nra))

        # Update baseline (EMA)
        alpha = 0.1
        self._baseline_rates[anomaly_type] = (
            alpha * rate_per_min + (1 - alpha) * baseline
        )

        return float(nra)

    def _haf_score(self, anomaly_type: str, bssid: str) -> float:
        """
        Hypothesis-Adjusted Filtering: Bayesian posterior P(true positive | evidence).

        Returns: 0-1 confidence this is a real alert.

        Algorithm:
        - Prior: rule-specific or category default
        - Evidence: severity level adjusts likelihood
        - Posterior: P(TP | severity) via Bayes rule approximation
        """
        # Get prior from feedback or category default
        if anomaly_type in self._tp_priors:
            prior = self._tp_priors[anomaly_type]
        else:
            prior = self._category_priors.get(anomaly_type, 0.4)

        # Evidence boost from corroboration (added separately in _compute_ufp)
        # For now, HAF score is just the prior adjusted by any accumulated feedback
        haf = prior

        # Light update: if we see this rule repeatedly, slightly adjust confidence
        history_len = len(self._rule_history[anomaly_type])
        if history_len > 100:
            # High frequency rules get small confidence penalty (more likely to have false positives)
            haf *= 0.95

        return max(0.1, min(1.0, haf))

    def _check_corroboration(self, anomaly_type: str, bssid: str) -> float:
        """
        Check for corroborating evidence from ML profiles and recent alerts.

        Returns: 0-1 confidence boost based on corroboration.

        Checks:
        - ML profiler anomaly scores (if available)
        - Recent related alerts on same BSSID
        - Severity patterns
        """
        corr_score = 0.0

        # Try to get ML profile data
        try:
            from state import state

            if state.ml_profiler_engine:
                profile = state.ml_profiler_engine.get_device_profile(bssid)
                if profile:
                    # Check IF anomaly score
                    if_score = profile.get("isolation_forest_score", 0.0)
                    if if_score > 0.5:
                        corr_score += 0.2

                    # Check GMM RSSI shift
                    gmm_anomaly = profile.get("gmm_anomaly", False)
                    if gmm_anomaly:
                        corr_score += 0.15

                    # Check bimodality (MAC spoofing indicator)
                    bimodal = profile.get("bimodal", False)
                    if bimodal and anomaly_type == "MAC_SPOOFING":
                        corr_score += 0.25
        except Exception as e:
            logger.debug(f"ML profiler check failed: {e}")

        # Check recent alert history on same BSSID (snapshot under lock for thread safety)
        try:
            from state import state

            now = time.time()
            recent_window = 300.0  # 5 minutes
            cutoff = now - recent_window

            with state.lock:
                alerts_snapshot = list(state.recent_alerts)

            related_alerts = 0
            for alert in alerts_snapshot:
                if (alert.bssid == bssid
                    and alert.timestamp >= cutoff
                    and alert.anomaly_type != anomaly_type):
                    related_alerts += 1

            # Multiple different alert types on same device = corroboration
            if related_alerts >= 2:
                corr_score += 0.25
            elif related_alerts == 1:
                corr_score += 0.1
        except Exception as e:
            logger.debug(f"Recent alerts check failed: {e}")

        return min(1.0, corr_score)

    def _compute_ufp(
        self, nra_score: float, haf_score: float, corr_score: float,
        coverage: float = 1.0,
    ) -> float:
        """
        Unified False Positive score: weighted combination of NRA + HAF + corroboration + coverage.

        Algorithm:
        - Base: HAF (Bayesian prior)
        - Boost: NRA (unusual rate)
        - Boost: Corroboration (multiple evidence)
        - Boost: Coverage confidence (channel monitoring quality)
        - Result clamped [0, 1]
        """
        # Weights configured (can be overridden in config)
        w_haf = CONFIG.get("post_filter_weight_haf", 0.45)
        w_nra = CONFIG.get("post_filter_weight_nra", 0.30)
        w_corr = CONFIG.get("post_filter_weight_corr", 0.10)
        w_cov = CONFIG.get("post_filter_weight_coverage", 0.15)

        ufp = (w_haf * haf_score + w_nra * nra_score
               + w_corr * corr_score + w_cov * coverage)
        return float(max(0.0, min(1.0, ufp)))

    def update_feedback(
        self, anomaly_type: str, is_true_positive: bool, confidence: float = 1.0
    ) -> None:
        """
        Operator feedback loop: update rule priors based on actual outcomes.

        Args:
            anomaly_type: Rule name
            is_true_positive: Was this actually an attack?
            confidence: How confident (0-1) is this feedback?
        """
        with self._lock:
            current_prior = self._tp_priors.get(
                anomaly_type, self._category_priors.get(anomaly_type, 0.5)
            )

            # Update via Bayesian update (simplified)
            if is_true_positive:
                # Positive feedback: increase prior
                new_prior = current_prior + (1.0 - current_prior) * 0.1 * confidence
            else:
                # False positive feedback: decrease prior
                new_prior = current_prior * (1.0 - 0.1 * confidence)

            self._tp_priors[anomaly_type] = max(0.1, min(0.95, new_prior))
            logger.debug(
                f"post_filter feedback: {anomaly_type} is_tp={is_true_positive} "
                f"prior {current_prior:.2f} -> {new_prior:.2f}"
            )

    def get_stats(self) -> Dict[str, Any]:
        """Return filter statistics for health/status dashboard."""
        with self._lock:
            return {
                "total_processed": self._total_alerts_processed,
                "total_suppressed": self._total_alerts_suppressed,
                "suppression_rate": (
                    self._total_alerts_suppressed / max(1, self._total_alerts_processed)
                ),
                "active_rules": len(self._rule_history),
                "rules_with_priors": len(self._tp_priors),
            }

    def prune_old_history(self, max_age: float = 3600.0) -> None:
        """Remove history entries older than max_age (seconds)."""
        cutoff = time.time() - max_age
        with self._lock:
            stale_rules = []
            for rule_name, history in self._rule_history.items():
                # Remove old timestamps
                while history and history[0] < cutoff:
                    history.popleft()
                # Mark rule for cleanup if history is empty
                if not history:
                    stale_rules.append(rule_name)

            # Clean up empty rules
            for rule in stale_rules:
                del self._rule_history[rule]
                if rule in self._baseline_rates:
                    del self._baseline_rates[rule]

            logger.debug(f"post_filter: pruned {len(stale_rules)} stale rules")


# Global singleton instance
alert_post_filter = AlertPostFilter()
