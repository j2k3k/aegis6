"""
Aegis-6 Countermeasures Tests

Tests cover:
  - _can_transmit() safety gate (requires both countermeasures_active AND monitor_mode_active)
  - execute_countermeasure() packet construction and state updates
  - send_csa_announcement() CSA IE construction
  - Error handling when scapy.sendp() fails
  - Write queue logging
"""

import sys
import os
import unittest
from unittest.mock import patch
from queue import Queue

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ═══════════════════════════════════════════════════════════════════
#  _can_transmit() — Safety Gate
# ═══════════════════════════════════════════════════════════════════

class TestCanTransmit(unittest.TestCase):

    @patch("engines.countermeasures.state")
    def test_both_active(self, mock_state):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = True
        from engines.countermeasures import _can_transmit
        self.assertTrue(_can_transmit())

    @patch("engines.countermeasures.state")
    def test_countermeasures_off(self, mock_state):
        mock_state.countermeasures_active = False
        mock_state.monitor_mode_active = True
        from engines.countermeasures import _can_transmit
        self.assertFalse(_can_transmit())

    @patch("engines.countermeasures.state")
    def test_monitor_mode_off(self, mock_state):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = False
        from engines.countermeasures import _can_transmit
        self.assertFalse(_can_transmit())

    @patch("engines.countermeasures.state")
    def test_both_off(self, mock_state):
        mock_state.countermeasures_active = False
        mock_state.monitor_mode_active = False
        from engines.countermeasures import _can_transmit
        self.assertFalse(_can_transmit())


# ═══════════════════════════════════════════════════════════════════
#  execute_countermeasure()
# ═══════════════════════════════════════════════════════════════════

class TestExecuteCountermeasure(unittest.TestCase):

    @patch("engines.countermeasures.scapy")
    @patch("engines.countermeasures.CONFIG", {"deauth_response_count": 3, "wifi_interface": "wlan1mon"})
    @patch("engines.countermeasures.state")
    def test_sends_deauth_packets(self, mock_state, mock_scapy):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = True
        mock_state.write_queue = Queue()
        mock_state.attack_sources = set()

        from engines.countermeasures import execute_countermeasure
        execute_countermeasure("AA:BB:CC:DD:EE:FF", "DEAUTH_FLOOD")

        # Should send 3 deauth packets
        self.assertEqual(mock_scapy.sendp.call_count, 3)
        # Target should be added to attack_sources
        self.assertIn("AA:BB:CC:DD:EE:FF", mock_state.attack_sources)
        # Should queue a write
        item = mock_state.write_queue.get_nowait()
        self.assertEqual(item[0], "countermeasure")
        self.assertEqual(item[1]["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(item[1]["packets"], 3)

    @patch("engines.countermeasures.scapy")
    @patch("engines.countermeasures.CONFIG", {"deauth_response_count": 5, "wifi_interface": "wlan1mon"})
    @patch("engines.countermeasures.state")
    def test_skipped_when_not_transmittable(self, mock_state, mock_scapy):
        mock_state.countermeasures_active = False
        mock_state.monitor_mode_active = True

        from engines.countermeasures import execute_countermeasure
        execute_countermeasure("AA:BB:CC:DD:EE:FF", "DEAUTH_FLOOD")

        mock_scapy.sendp.assert_not_called()

    @patch("engines.countermeasures.scapy")
    @patch("engines.countermeasures.CONFIG", {"deauth_response_count": 1, "wifi_interface": "wlan1mon"})
    @patch("engines.countermeasures.state")
    def test_handles_sendp_exception(self, mock_state, mock_scapy):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = True
        mock_state.write_queue = Queue()
        mock_state.attack_sources = set()
        mock_scapy.sendp.side_effect = OSError("Interface down")

        from engines.countermeasures import execute_countermeasure
        # Should not raise
        execute_countermeasure("AA:BB:CC:DD:EE:FF", "EVIL_TWIN")
        # Write queue should be empty (exception before queueing)
        self.assertTrue(mock_state.write_queue.empty())


# ═══════════════════════════════════════════════════════════════════
#  send_csa_announcement()
# ═══════════════════════════════════════════════════════════════════

class TestSendCSA(unittest.TestCase):

    @patch("engines.countermeasures.scapy")
    @patch("engines.countermeasures.CONFIG", {"wifi_interface": "wlan1mon"})
    @patch("engines.countermeasures.state")
    def test_sends_csa(self, mock_state, mock_scapy):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = True
        mock_state.write_queue = Queue()

        from engines.countermeasures import send_csa_announcement
        send_csa_announcement("AA:BB:CC:DD:EE:FF", target_channel=11)

        # Should call sendp once with count=10
        mock_scapy.sendp.assert_called_once()
        kwargs = mock_scapy.sendp.call_args
        self.assertEqual(kwargs[1]["count"], 10)
        self.assertEqual(kwargs[1]["iface"], "wlan1mon")

        # Should queue a write with CSA action
        item = mock_state.write_queue.get_nowait()
        self.assertEqual(item[0], "countermeasure")
        self.assertIn("CSA_CH11", item[1]["action"])

    @patch("engines.countermeasures.scapy")
    @patch("engines.countermeasures.CONFIG", {"wifi_interface": "wlan1mon"})
    @patch("engines.countermeasures.state")
    def test_csa_skipped_without_transmit(self, mock_state, mock_scapy):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = False

        from engines.countermeasures import send_csa_announcement
        send_csa_announcement("AA:BB:CC:DD:EE:FF", target_channel=1)

        mock_scapy.sendp.assert_not_called()

    @patch("engines.countermeasures.scapy")
    @patch("engines.countermeasures.CONFIG", {"wifi_interface": "wlan1mon"})
    @patch("engines.countermeasures.state")
    def test_csa_handles_exception(self, mock_state, mock_scapy):
        mock_state.countermeasures_active = True
        mock_state.monitor_mode_active = True
        mock_state.write_queue = Queue()
        mock_scapy.sendp.side_effect = Exception("RF error")

        from engines.countermeasures import send_csa_announcement
        # Should not raise
        send_csa_announcement("AA:BB:CC:DD:EE:FF", target_channel=6)


if __name__ == "__main__":
    unittest.main()
