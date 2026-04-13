"""
Detection metrics — tracks alert accuracy for tuning.

Operators can mark alerts as true positive (TP), false positive (FP),
or false negative (FN, via manual report). This data feeds precision/recall/F1
metrics per rule, enabling data-driven threshold tuning.
"""

from __future__ import annotations

import time
import logging
from collections import defaultdict
from datetime import datetime
from typing import Any

from engines.base import ThreadSafeEngine

logger = logging.getLogger(__name__)


class DetectionMetrics(ThreadSafeEngine):
    """Track and report detection accuracy metrics.

    LOCK INVARIANT: self._lock protects _counters and _feedback_log.
    """

    # Retain feedback entries for 30 days
    FEEDBACK_RETENTION_SEC = 30 * 24 * 3600
    FEEDBACK_MAX = 10000  # hard cap as safety net

    def __init__(self) -> None:
        super().__init__()
        # Per-rule counters: rule_id -> {"tp": N, "fp": N, "fn": N}
        self._counters: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
        # Recent feedback for auditing
        self._feedback_log: list[dict[str, Any]] = []  # [{timestamp, rule_id, bssid, verdict, operator}]

    def record_feedback(self, rule_id: str, bssid: str, verdict: str,
                        operator: str = "") -> None:
        """Record operator feedback on an alert.

        verdict: "tp" (true positive), "fp" (false positive), "fn" (false negative)
        """
        verdict = verdict.lower()
        if verdict not in ("tp", "fp", "fn"):
            return

        with self._lock:
            self._counters[rule_id][verdict] += 1
            self._feedback_log.append({
                "timestamp": time.time(),
                "rule_id": rule_id,
                "bssid": bssid,
                "verdict": verdict,
                "operator": operator,
            })
            # Prune by age first, then hard cap as safety net
            cutoff = time.time() - self.FEEDBACK_RETENTION_SEC
            pre_len = len(self._feedback_log)
            if pre_len > 100:  # avoid scanning every call
                self._feedback_log = [
                    e for e in self._feedback_log if e["timestamp"] > cutoff
                ]
            if len(self._feedback_log) > self.FEEDBACK_MAX:
                logger.warning(f"Feedback log hit hard cap ({self.FEEDBACK_MAX}), trimming oldest")
                self._feedback_log = self._feedback_log[-self.FEEDBACK_MAX // 2:]
            # Rebuild counters from surviving entries so they stay consistent
            if len(self._feedback_log) < pre_len:
                self._rebuild_counters()

    def _rebuild_counters(self) -> None:
        """Rebuild counters from the current feedback log. Must hold self._lock."""
        self._counters = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
        for entry in self._feedback_log:
            self._counters[entry["rule_id"]][entry["verdict"]] += 1

    def get_rule_metrics(self, rule_id: str) -> dict[str, Any]:
        """Get precision/recall/F1 metrics for a rule."""
        """Get precision/recall/F1 for a specific rule."""
        with self._lock:
            c = self._counters[rule_id]

        tp = c["tp"]
        fp = c["fp"]
        fn = c["fn"]

        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        f1 = (2 * precision * recall / (precision + recall)
               if precision is not None and recall is not None and (precision + recall) > 0
               else None)

        metrics: dict[str, Any] = {
            "rule_id": rule_id,
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "total_feedback": tp + fp + fn,
            "precision": round(precision, 4) if precision is not None else None,
            "recall": round(recall, 4) if recall is not None else None,
            "f1_score": round(f1, 4) if f1 is not None else None,
        }
        return metrics

    def get_all_metrics(self) -> dict[str, dict | list]:
        """Get metrics for all rules with feedback."""
        with self._lock:
            rule_ids = list(self._counters.keys())

        rules = {}
        for rid in rule_ids:
            rules[rid] = self.get_rule_metrics(rid)

        # Aggregate
        total_tp = sum(r["true_positives"] for r in rules.values())
        total_fp = sum(r["false_positives"] for r in rules.values())
        total_fn = sum(r["false_negatives"] for r in rules.values())

        agg_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else None
        agg_recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else None
        agg_f1 = (2 * agg_precision * agg_recall / (agg_precision + agg_recall)
                  if agg_precision is not None and agg_recall is not None and (agg_precision + agg_recall) > 0
                  else None)

        return {
            "per_rule": rules,
            "aggregate": {
                "true_positives": total_tp,
                "false_positives": total_fp,
                "false_negatives": total_fn,
                "total_feedback": total_tp + total_fp + total_fn,
                "precision": round(agg_precision, 4) if agg_precision is not None else None,
                "recall": round(agg_recall, 4) if agg_recall is not None else None,
                "f1_score": round(agg_f1, 4) if agg_f1 is not None else None,
            },
            "recent_feedback": self._feedback_log[-20:],
        }

    def get_worst_rules(self, min_feedback: int = 5) -> list[dict[str, int | float | None]]:
        """Get rules with worst F1 scores (for priority tuning)."""
        all_metrics = self.get_all_metrics()
        per_rule = all_metrics["per_rule"]
        if not isinstance(per_rule, dict):
            return []
        scored: list[dict] = []
        for rid, m in per_rule.items():
            total = m.get("total_feedback", 0) if isinstance(m, dict) else 0
            f1 = m.get("f1_score") if isinstance(m, dict) else None
            if isinstance(total, (int, float)) and total >= min_feedback and f1 is not None:
                scored.append(m)
        return sorted(scored, key=lambda x: x.get("f1_score") or 0.0)


# Module-level singleton
detection_metrics = DetectionMetrics()
