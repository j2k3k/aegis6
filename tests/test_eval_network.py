"""
Tests for rules/eval_network.py — Monitored network detection rules.

Covers: _eval_unexpected_bssid, _eval_crypto_change, _eval_network_channel_violation
"""

import sys
import os
import time
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState


class EvalNetworkTestBase(unittest.TestCase):
    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        dev.last_ssid = kwargs.get("last_ssid", "CorpNet")
        dev.security = kwargs.get("security", "WPA2")
        if "channels_seen" in kwargs:
            dev.channels_seen = deque(kwargs["channels_seen"], maxlen=50)
        if "channel_history" in kwargs:
            dev.channel_history = kwargs["channel_history"]
        return dev


# ═══════════════════════════════════════════════════════════════════
#  _eval_unexpected_bssid
# ═══════════════════════════════════════════════════════════════════

class TestEvalUnexpectedBSSID(EvalNetworkTestBase):

    def test_none_dev(self):
        from rules.eval_network import _eval_unexpected_bssid
        triggered, _ = _eval_unexpected_bssid("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_no_ssid(self):
        from rules.eval_network import _eval_unexpected_bssid
        dev = self._make_dev(last_ssid="")
        triggered, _ = _eval_unexpected_bssid("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_known_bssid_no_trigger(self):
        from rules.eval_network import _eval_unexpected_bssid
        mock_module = MagicMock()
        mock_module.check_bssid.return_value = None
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(last_ssid="CorpNet")
            triggered, _ = _eval_unexpected_bssid("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertFalse(triggered)

    def test_unexpected_bssid_triggers(self):
        from rules.eval_network import _eval_unexpected_bssid
        mock_module = MagicMock()
        mock_module.check_bssid.return_value = {
            "expected_bssids": ["11:22:33:44:55:66", "22:33:44:55:66:77"]
        }
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(last_ssid="CorpNet")
            triggered, details = _eval_unexpected_bssid("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertTrue(triggered)
            self.assertIn("not in expected list", details)
            self.assertIn("2 known BSSIDs", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_crypto_change
# ═══════════════════════════════════════════════════════════════════

class TestEvalCryptoChange(EvalNetworkTestBase):

    def test_none_dev(self):
        from rules.eval_network import _eval_crypto_change
        triggered, _ = _eval_crypto_change("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_matching_security_no_trigger(self):
        from rules.eval_network import _eval_crypto_change
        mock_module = MagicMock()
        mock_module.check_security.return_value = None
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(security="WPA2")
            triggered, _ = _eval_crypto_change("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertFalse(triggered)

    def test_crypto_change_triggers(self):
        from rules.eval_network import _eval_crypto_change
        mock_module = MagicMock()
        mock_module.check_security.return_value = {"expected_security": "WPA3-SAE"}
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(last_ssid="CorpNet", security="WPA2")
            triggered, details = _eval_crypto_change("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertTrue(triggered)
            self.assertIn("crypto changed", details)
            self.assertIn("WPA3-SAE", details)
            self.assertIn("WPA2", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_network_channel_violation
# ═══════════════════════════════════════════════════════════════════

class TestEvalNetworkChannelViolation(EvalNetworkTestBase):

    def test_none_dev(self):
        from rules.eval_network import _eval_network_channel_violation
        triggered, _ = _eval_network_channel_violation("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_no_channel_info(self):
        from rules.eval_network import _eval_network_channel_violation
        dev = self._make_dev(last_ssid="CorpNet")
        dev.channels_seen = deque()
        triggered, _ = _eval_network_channel_violation("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_expected_channel_no_trigger(self):
        from rules.eval_network import _eval_network_channel_violation
        mock_module = MagicMock()
        mock_module.check_channel.return_value = None
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(channels_seen=[6])
            triggered, _ = _eval_network_channel_violation("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertFalse(triggered)

    def test_unexpected_channel_triggers(self):
        from rules.eval_network import _eval_network_channel_violation
        mock_module = MagicMock()
        mock_module.check_channel.return_value = {"expected_channels": [1, 6, 11]}
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(channels_seen=[36])
            triggered, details = _eval_network_channel_violation("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertTrue(triggered)
            self.assertIn("channel 36", details)
            self.assertIn("expected channels", details)

    def test_channel_history_used(self):
        """channel_history takes priority over channels_seen."""
        from rules.eval_network import _eval_network_channel_violation
        mock_module = MagicMock()
        mock_module.check_channel.return_value = {"expected_channels": [1, 6]}
        now = time.time()
        with patch.dict("sys.modules", {"monitored_networks": mock_module}):
            dev = self._make_dev(channel_history=[(now - 5, 44), (now, 44)],
                                 channels_seen=[6])
            triggered, details = _eval_network_channel_violation("AA:BB:CC:DD:EE:FF", dev, {})
            self.assertTrue(triggered)
            self.assertIn("channel 44", details)


if __name__ == "__main__":
    unittest.main()
