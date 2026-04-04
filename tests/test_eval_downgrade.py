"""
Tests for rules/eval_downgrade.py — Protocol downgrade and confusion attack detection.

Covers: _eval_wpa3_downgrade, _eval_ssid_confusion
"""

import sys
import os
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState
from state import state


class EvalDowngradeTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state._operator.active_baseline = None

    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        dev.beacon_seen = kwargs.get("beacon_seen", True)
        dev.security = kwargs.get("security", "WPA2")
        dev.last_ssid = kwargs.get("last_ssid", "TestNet")
        dev.mfp_capable = kwargs.get("mfp_capable", True)
        dev.ssids_probed = kwargs.get("ssids_probed", set())
        return dev

    def _make_baseline(self, devices):
        return {"devices": devices}


# ═══════════════════════════════════════════════════════════════════
#  _eval_wpa3_downgrade
# ═══════════════════════════════════════════════════════════════════

class TestEvalWpa3Downgrade(EvalDowngradeTestBase):

    def test_none_dev(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        triggered, _ = _eval_wpa3_downgrade("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_no_beacon_seen(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        dev = self._make_dev(beacon_seen=False)
        triggered, _ = _eval_wpa3_downgrade("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_no_baseline(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        dev = self._make_dev()
        triggered, _ = _eval_wpa3_downgrade("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_baseline_not_wpa3(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"security": "WPA2", "ssid": "TestNet", "mfp_capable": False}
        })
        dev = self._make_dev(security="WPA2")
        triggered, _ = _eval_wpa3_downgrade(bssid, dev, {})
        self.assertFalse(triggered)

    def test_still_wpa3_no_trigger(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"security": "WPA3-SAE", "ssid": "SecureNet", "mfp_capable": True}
        })
        dev = self._make_dev(security="WPA3-SAE")
        triggered, _ = _eval_wpa3_downgrade(bssid, dev, {})
        self.assertFalse(triggered)

    def test_wpa3_to_wpa2_triggers(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"security": "WPA3-SAE", "ssid": "SecureNet", "mfp_capable": True}
        })
        dev = self._make_dev(security="WPA2", mfp_capable=False)
        triggered, details = _eval_wpa3_downgrade(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("WPA3 downgrade", details)
        self.assertIn("Dragonblood", details)

    def test_wpa3_to_open_triggers(self):
        from rules.eval_downgrade import _eval_wpa3_downgrade
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"security": "WPA3-SAE", "ssid": "SecureNet", "mfp_capable": True}
        })
        dev = self._make_dev(security="OPEN", mfp_capable=False)
        triggered, details = _eval_wpa3_downgrade(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("PMF also stripped", details)

    def test_sae_keyword_detected(self):
        """SAE alone in baseline should be treated as WPA3."""
        from rules.eval_downgrade import _eval_wpa3_downgrade
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"security": "SAE", "ssid": "Net", "mfp_capable": True}
        })
        dev = self._make_dev(security="WPA2")
        triggered, _ = _eval_wpa3_downgrade(bssid, dev, {})
        self.assertTrue(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_ssid_confusion
# ═══════════════════════════════════════════════════════════════════

class TestEvalSSIDConfusion(EvalDowngradeTestBase):

    def test_none_dev(self):
        from rules.eval_downgrade import _eval_ssid_confusion
        triggered, _ = _eval_ssid_confusion("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_no_baseline(self):
        from rules.eval_downgrade import _eval_ssid_confusion
        dev = self._make_dev()
        triggered, _ = _eval_ssid_confusion("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_same_ssid_no_trigger(self):
        from rules.eval_downgrade import _eval_ssid_confusion
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"ssid": "CorpNet", "security": "WPA2"}
        })
        dev = self._make_dev(last_ssid="CorpNet", security="WPA2")
        triggered, _ = _eval_ssid_confusion(bssid, dev, {})
        self.assertFalse(triggered)

    def test_ssid_change_same_security_triggers(self):
        from rules.eval_downgrade import _eval_ssid_confusion
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"ssid": "CorpNet", "security": "WPA2"}
        })
        dev = self._make_dev(last_ssid="GuestNet", security="WPA2")
        triggered, details = _eval_ssid_confusion(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("SSID confusion", details)
        self.assertIn("HIGH", details)
        self.assertIn("CVE-2023-52424", details)

    def test_ssid_change_different_security(self):
        from rules.eval_downgrade import _eval_ssid_confusion
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"ssid": "CorpNet", "security": "WPA2"}
        })
        dev = self._make_dev(last_ssid="GuestNet", security="WPA3-SAE")
        triggered, details = _eval_ssid_confusion(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("MEDIUM", details)

    def test_multi_ssid_ap_suppressed(self):
        """Multi-SSID AP (>3 SSIDs) is probably legitimate — suppress."""
        from rules.eval_downgrade import _eval_ssid_confusion
        bssid = "AA:BB:CC:DD:EE:FF"
        state._operator.active_baseline = self._make_baseline({
            bssid: {"ssid": "CorpNet", "security": "WPA2"}
        })
        dev = self._make_dev(last_ssid="GuestNet", security="WPA2",
                             ssids_probed={"Net1", "Net2", "Net3", "Net4"})
        triggered, _ = _eval_ssid_confusion(bssid, dev, {})
        self.assertFalse(triggered)


if __name__ == "__main__":
    unittest.main()
