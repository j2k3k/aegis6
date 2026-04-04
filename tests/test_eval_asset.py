"""
Tests for rules/eval_asset.py — Asset classification detection.

Covers: _eval_new_oui_prefix
"""

import sys
import os
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState
from state import state


class TestEvalNewOuiPrefix(unittest.TestCase):

    def setUp(self):
        with state.lock:
            state.device_history.clear()
        # Reset module-level state in eval_asset
        import rules.eval_asset as ea
        ea._seen_oui_prefixes.clear()
        ea._initialized = False

    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        dev.device_class = kwargs.get("device_class", "")
        dev.device_class_label = kwargs.get("device_class_label", "")
        return dev

    def test_none_dev_still_processes(self):
        """Even with None dev, the rule should check the OUI."""
        from rules.eval_asset import _eval_new_oui_prefix
        # First call bootstraps from empty device_history — new OUI fires
        triggered, details = _eval_new_oui_prefix("AA:BB:CC:DD:EE:FF", None, {})
        # With None dev, it should still fire for new OUI
        self.assertTrue(triggered)

    def test_first_new_oui_triggers(self):
        from rules.eval_asset import _eval_new_oui_prefix
        dev = self._make_dev()
        triggered, details = _eval_new_oui_prefix("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("New vendor OUI", details)

    def test_same_oui_second_time_no_trigger(self):
        from rules.eval_asset import _eval_new_oui_prefix
        dev = self._make_dev()
        # First call adds OUI
        _eval_new_oui_prefix("AA:BB:CC:DD:EE:FF", dev, {})
        # Same OUI prefix (different last 3 octets) → no trigger
        triggered, _ = _eval_new_oui_prefix("AA:BB:CC:11:22:33", dev, {})
        self.assertFalse(triggered)

    def test_different_oui_triggers(self):
        from rules.eval_asset import _eval_new_oui_prefix
        dev = self._make_dev()
        _eval_new_oui_prefix("AA:BB:CC:DD:EE:FF", dev, {})
        triggered, details = _eval_new_oui_prefix("11:22:33:44:55:66", dev, {})
        self.assertTrue(triggered)
        self.assertIn("New vendor OUI", details)

    def test_bootstraps_from_device_history(self):
        """Existing devices in history should be pre-populated as known OUIs."""
        from rules.eval_asset import _eval_new_oui_prefix
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:FF"] = self._make_dev()
        dev = self._make_dev()
        triggered, _ = _eval_new_oui_prefix("AA:BB:CC:11:22:33", dev, {})
        self.assertFalse(triggered)

    def test_short_mac_no_trigger(self):
        from rules.eval_asset import _eval_new_oui_prefix
        dev = self._make_dev()
        triggered, _ = _eval_new_oui_prefix("AA:BB", dev, {})
        self.assertFalse(triggered)

    def test_device_class_in_details(self):
        from rules.eval_asset import _eval_new_oui_prefix
        dev = self._make_dev(device_class="iot", device_class_label="IoT Device")
        triggered, details = _eval_new_oui_prefix("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("IoT Device", details)


if __name__ == "__main__":
    unittest.main()
