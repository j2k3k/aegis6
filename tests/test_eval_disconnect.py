"""
Tests for rules/eval_disconnect.py — Enhanced disconnect anomaly detection.

Covers: _eval_disconnect_anomaly, _eval_unusual_reason_code
"""

import sys
import os
import time
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState
from state import state


class EvalDisconnectTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
        # Clear deauth_baseline engine
        state.deauth_baseline = None

    def _make_dev(self, **kwargs):
        now = time.time()
        return DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )


# ═══════════════════════════════════════════════════════════════════
#  _eval_disconnect_anomaly
# ═══════════════════════════════════════════════════════════════════

class TestEvalDisconnectAnomaly(EvalDisconnectTestBase):

    def test_no_engine(self):
        from rules.eval_disconnect import _eval_disconnect_anomaly
        dev = self._make_dev()
        triggered, _ = _eval_disconnect_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_engine_no_anomaly(self):
        from rules.eval_disconnect import _eval_disconnect_anomaly
        engine = MagicMock()
        engine.check_anomaly.return_value = None
        state.deauth_baseline = engine
        dev = self._make_dev()
        triggered, _ = _eval_disconnect_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_anomaly_detected_triggers(self):
        from rules.eval_disconnect import _eval_disconnect_anomaly
        engine = MagicMock()
        engine.check_anomaly.return_value = {
            "sigma_deviation": 4.2,
            "current_rate": 120,
            "baseline_mean": 15,
            "targeted_count": 80,
            "broadcast_count": 40,
            "unique_targets": 5,
        }
        state.deauth_baseline = engine
        dev = self._make_dev()
        triggered, details = _eval_disconnect_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("Disconnect anomaly", details)
        self.assertIn("120/min", details)
        self.assertIn("targeted", details)

    def test_broadcast_type_detection(self):
        from rules.eval_disconnect import _eval_disconnect_anomaly
        engine = MagicMock()
        engine.check_anomaly.return_value = {
            "sigma_deviation": 3.5,
            "current_rate": 60,
            "baseline_mean": 10,
            "targeted_count": 10,
            "broadcast_count": 50,
            "unique_targets": 0,
        }
        state.deauth_baseline = engine
        dev = self._make_dev()
        triggered, details = _eval_disconnect_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("broadcast", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_unusual_reason_code
# ═══════════════════════════════════════════════════════════════════

class TestEvalUnusualReasonCode(EvalDisconnectTestBase):

    def test_no_engine(self):
        from rules.eval_disconnect import _eval_unusual_reason_code
        dev = self._make_dev()
        triggered, _ = _eval_unusual_reason_code("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_engine_no_anomaly(self):
        from rules.eval_disconnect import _eval_unusual_reason_code
        engine = MagicMock()
        engine.check_reason_code_anomaly.return_value = None
        state.deauth_baseline = engine
        dev = self._make_dev()
        triggered, _ = _eval_unusual_reason_code("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_suspicious_reason_codes_trigger(self):
        from rules.eval_disconnect import _eval_unusual_reason_code
        engine = MagicMock()
        engine.check_reason_code_anomaly.return_value = {
            "suspicious_count": 45,
            "total_count": 60,
            "ratio": 0.75,
            "code_distribution": {6: 30, 7: 15, 1: 10, 3: 5},
        }
        state.deauth_baseline = engine
        dev = self._make_dev()
        triggered, details = _eval_unusual_reason_code("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("45/60", details)
        self.assertIn("75%", details)


if __name__ == "__main__":
    unittest.main()
