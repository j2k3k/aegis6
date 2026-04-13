"""Tests for engines.detection_metrics (precision/recall/F1 per rule)."""

import time
import pytest
from engines.detection_metrics import DetectionMetrics


@pytest.fixture
def dm():
    """Fresh DetectionMetrics instance per test."""
    return DetectionMetrics()


class TestRecordFeedback:
    def test_records_tp(self, dm):
        dm.record_feedback("EVIL_TWIN", "aa:bb:cc:dd:ee:01", "tp")
        metrics = dm.get_rule_metrics("EVIL_TWIN")
        assert metrics["true_positives"] == 1
        assert metrics["false_positives"] == 0
        assert metrics["false_negatives"] == 0

    def test_records_fp(self, dm):
        dm.record_feedback("DEAUTH_FLOOD", "aa:bb", "fp")
        assert dm.get_rule_metrics("DEAUTH_FLOOD")["false_positives"] == 1

    def test_records_fn(self, dm):
        dm.record_feedback("ROGUE_AP", "aa:bb", "fn")
        assert dm.get_rule_metrics("ROGUE_AP")["false_negatives"] == 1

    def test_invalid_verdict_ignored(self, dm):
        dm.record_feedback("RULE", "mac", "invalid")
        dm.record_feedback("RULE", "mac", "")
        dm.record_feedback("RULE", "mac", "confirmed")
        assert dm.get_rule_metrics("RULE")["total_feedback"] == 0

    def test_verdict_is_case_insensitive(self, dm):
        dm.record_feedback("R", "m", "TP")
        dm.record_feedback("R", "m", "Fp")
        dm.record_feedback("R", "m", "FN")
        m = dm.get_rule_metrics("R")
        assert m["true_positives"] == 1
        assert m["false_positives"] == 1
        assert m["false_negatives"] == 1

    def test_feedback_log_populated(self, dm):
        dm.record_feedback("EVIL_TWIN", "aa:bb", "tp", operator="alice")
        assert len(dm._feedback_log) == 1
        entry = dm._feedback_log[0]
        assert entry["rule_id"] == "EVIL_TWIN"
        assert entry["operator"] == "alice"
        assert entry["verdict"] == "tp"
        assert "timestamp" in entry


class TestMetricsComputation:
    def test_precision_all_tp(self, dm):
        for _ in range(5):
            dm.record_feedback("R", "m", "tp")
        m = dm.get_rule_metrics("R")
        assert m["precision"] == 1.0
        assert m["recall"] == 1.0
        assert m["f1_score"] == 1.0

    def test_precision_mixed(self, dm):
        # 3 TP, 1 FP, 1 FN → precision = 0.75, recall = 0.75, F1 = 0.75
        for _ in range(3):
            dm.record_feedback("R", "m", "tp")
        dm.record_feedback("R", "m", "fp")
        dm.record_feedback("R", "m", "fn")
        m = dm.get_rule_metrics("R")
        assert m["precision"] == 0.75
        assert m["recall"] == 0.75
        assert m["f1_score"] == 0.75

    def test_none_when_no_data(self, dm):
        m = dm.get_rule_metrics("NEVER_FIRED")
        assert m["precision"] is None
        assert m["recall"] is None
        assert m["f1_score"] is None
        assert m["total_feedback"] == 0

    def test_precision_only_fp(self, dm):
        dm.record_feedback("R", "m", "fp")
        dm.record_feedback("R", "m", "fp")
        m = dm.get_rule_metrics("R")
        assert m["precision"] == 0.0
        assert m["recall"] is None  # no TP+FN data
        assert m["f1_score"] is None

    def test_recall_only_fn(self, dm):
        dm.record_feedback("R", "m", "fn")
        m = dm.get_rule_metrics("R")
        assert m["recall"] == 0.0
        assert m["precision"] is None
        assert m["f1_score"] is None


class TestAggregateMetrics:
    def test_aggregate_per_rule(self, dm):
        dm.record_feedback("EVIL_TWIN", "a", "tp")
        dm.record_feedback("EVIL_TWIN", "b", "fp")
        dm.record_feedback("DEAUTH", "c", "tp")
        dm.record_feedback("DEAUTH", "d", "tp")

        result = dm.get_all_metrics()
        assert "per_rule" in result
        assert "aggregate" in result
        assert "EVIL_TWIN" in result["per_rule"]
        assert "DEAUTH" in result["per_rule"]
        agg = result["aggregate"]
        assert agg["true_positives"] == 3
        assert agg["false_positives"] == 1
        assert agg["total_feedback"] == 4

    def test_aggregate_empty(self, dm):
        result = dm.get_all_metrics()
        assert result["per_rule"] == {}
        assert result["aggregate"]["total_feedback"] == 0
        assert result["aggregate"]["precision"] is None

    def test_recent_feedback_limited(self, dm):
        # Add 30, should keep only 20 most recent
        for i in range(30):
            dm.record_feedback(f"R{i}", "mac", "tp")
        result = dm.get_all_metrics()
        assert len(result["recent_feedback"]) == 20


class TestWorstRules:
    def test_worst_rules_sorted_by_f1(self, dm):
        # Rule A: all TP (F1=1.0)
        for _ in range(5):
            dm.record_feedback("A", "m", "tp")
        # Rule B: 3 TP, 2 FP (F1 ≈ 0.75)
        for _ in range(3):
            dm.record_feedback("B", "m", "tp")
        for _ in range(2):
            dm.record_feedback("B", "m", "fp")
        # Rule C: 1 TP, 4 FP (F1 ≈ 0.4)
        dm.record_feedback("C", "m", "tp")
        for _ in range(4):
            dm.record_feedback("C", "m", "fp")

        worst = dm.get_worst_rules(min_feedback=5)
        assert len(worst) == 3
        assert worst[0]["rule_id"] == "C"  # lowest F1
        assert worst[-1]["rule_id"] == "A"  # highest F1

    def test_worst_rules_respects_min_feedback(self, dm):
        dm.record_feedback("SPARSE", "m", "fp")  # only 1 feedback
        for _ in range(6):
            dm.record_feedback("DENSE", "m", "tp")

        worst = dm.get_worst_rules(min_feedback=5)
        rule_ids = [r["rule_id"] for r in worst]
        assert "DENSE" in rule_ids
        assert "SPARSE" not in rule_ids

    def test_worst_rules_empty_when_no_data(self, dm):
        assert dm.get_worst_rules() == []


class TestRetention:
    def test_old_feedback_pruned(self, dm):
        # Seed 105 old entries directly to exceed pre_len > 100 check
        old_ts = time.time() - (31 * 24 * 3600)  # 31 days ago (past 30-day retention)
        with dm._lock:
            for i in range(105):
                dm._feedback_log.append({
                    "timestamp": old_ts,
                    "rule_id": "OLD",
                    "bssid": f"m{i}",
                    "verdict": "tp",
                    "operator": "",
                })
            dm._counters["OLD"]["tp"] = 105

        # Now record one new entry to trigger pruning
        dm.record_feedback("NEW", "newmac", "tp")

        # Old should be pruned; counters should be rebuilt
        assert dm.get_rule_metrics("OLD")["true_positives"] == 0
        assert dm.get_rule_metrics("NEW")["true_positives"] == 1

    def test_hard_cap_enforced(self, dm):
        # Seed entries up to FEEDBACK_MAX + some to trigger the safety cap
        now = time.time()
        with dm._lock:
            for i in range(DetectionMetrics.FEEDBACK_MAX + 100):
                dm._feedback_log.append({
                    "timestamp": now,
                    "rule_id": "BULK",
                    "bssid": f"m{i}",
                    "verdict": "tp",
                    "operator": "",
                })
            dm._counters["BULK"]["tp"] = DetectionMetrics.FEEDBACK_MAX + 100

        dm.record_feedback("NEW", "m", "tp")

        # Hard cap should trim to half of FEEDBACK_MAX
        assert len(dm._feedback_log) <= DetectionMetrics.FEEDBACK_MAX
