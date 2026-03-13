"""
Tests for aegis6.wifi_handler — packet_handler() routing + handler functions.
Uses mocked scapy packets to test the dispatch logic without requiring
a real WiFi interface or monitor mode.
"""

import time
import unittest
from unittest.mock import MagicMock, patch, PropertyMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState


# ── Scapy mock helpers ────────────────────────────────────────────

def _mock_layer(name):
    """Create a mock scapy layer class for haslayer() checks."""
    cls = type(name, (), {})
    return cls


# We need the actual layer classes for isinstance/haslayer checks
# Import them if available, otherwise create mocks
try:
    from scapy.layers.dot11 import (
        Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Deauth, Dot11Disas
    )
    import scapy.all as scapy
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


def _make_pkt(layers=None, addr1=None, addr2=None, addr3=None,
              signal=-65, pkt_time=None, pkt_type=0, subtype=0,
              fcfield=0, sc=0):
    """Build a mock packet with the given layers and addresses."""
    pkt = MagicMock()
    pkt.time = pkt_time or time.time()
    pkt.addr1 = addr1
    pkt.addr2 = addr2
    pkt.addr3 = addr3
    pkt.dBm_AntSignal = signal
    pkt.type = pkt_type
    pkt.subtype = subtype
    pkt.FCfield = fcfield
    pkt.SC = sc

    # Make len() work
    pkt.__len__ = MagicMock(return_value=200)

    # Configure haslayer to return True for specified layers
    if layers is None:
        layers = set()

    def has_layer(layer_cls):
        return layer_cls in layers

    pkt.haslayer = has_layer

    # __getitem__ for pkt[Dot11] etc.
    dot11_mock = MagicMock()
    dot11_mock.addr1 = addr1
    dot11_mock.addr2 = addr2
    dot11_mock.addr3 = addr3
    dot11_mock.FCfield = fcfield
    dot11_mock.SC = sc
    dot11_mock.type = pkt_type
    dot11_mock.subtype = subtype

    def getitem(key):
        return dot11_mock

    pkt.__getitem__ = getitem

    return pkt


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestPacketHandlerRouting(unittest.TestCase):
    """Test that packet_handler dispatches to correct sub-handlers."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.deauth_tracker.clear()
            state.pmkid_attempts.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.pcap_active = False
            state.pcap_writer = None

    @patch("wifi_handler.handle_beacon")
    def test_beacon_routes_to_handle_beacon(self, mock_hb):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11Beacon})
        packet_handler(pkt)
        mock_hb.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_probe_request")
    def test_probe_req_routes(self, mock_hp):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11ProbeReq})
        packet_handler(pkt)
        mock_hp.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_probe_response")
    def test_probe_resp_routes(self, mock_hp):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11ProbeResp})
        packet_handler(pkt)
        mock_hp.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_deauth")
    def test_deauth_routes(self, mock_hd):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11Deauth})
        packet_handler(pkt)
        mock_hd.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_deauth")
    def test_disas_routes_to_deauth_handler(self, mock_hd):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11Disas})
        packet_handler(pkt)
        mock_hd.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_data_frame")
    def test_data_frame_routes(self, mock_hdf):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=2, subtype=0)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        # Need to handle the EAPOL check after data frame
        packet_handler(pkt)
        mock_hdf.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_association")
    def test_association_routes(self, mock_ha):
        from wifi_handler import packet_handler
        # subtype 0 = assoc request, type 0 = mgmt
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=0)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_ha.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_association")
    def test_reassociation_routes(self, mock_ha):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=2)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_ha.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_auth")
    def test_auth_routes(self, mock_ha):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=11)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_ha.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_action_frame")
    def test_action_frame_routes(self, mock_haf):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=13)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_haf.assert_called_once_with(pkt)

    @patch("wifi_handler.handle_trigger_frame")
    def test_trigger_frame_routes(self, mock_htf):
        from wifi_handler import packet_handler
        # Control frame (type 1), subtype 2 = trigger
        pkt = _make_pkt(layers={Dot11}, pkt_type=1, subtype=2)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_htf.assert_called_once_with(pkt)

    def test_pcap_write_when_active(self):
        from wifi_handler import packet_handler
        mock_writer = MagicMock()
        state.pcap_active = True
        state.pcap_writer = mock_writer

        pkt = _make_pkt(layers=set())
        packet_handler(pkt)

        mock_writer.write.assert_called_once_with(pkt)
        state.pcap_active = False
        state.pcap_writer = None

    def test_no_pcap_write_when_inactive(self):
        from wifi_handler import packet_handler
        mock_writer = MagicMock()
        state.pcap_active = False
        state.pcap_writer = mock_writer

        pkt = _make_pkt(layers=set())
        packet_handler(pkt)

        mock_writer.write.assert_not_called()

    def test_exception_caught_gracefully(self):
        from wifi_handler import packet_handler
        # A packet that will raise in haslayer
        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=RuntimeError("boom"))
        pkt.time = time.time()
        state.pcap_active = False

        # Should not raise
        packet_handler(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleDeauth(unittest.TestCase):
    """Test deauth handling and flood detection."""

    def setUp(self):
        with state.lock:
            state.deauth_tracker.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        # Drain any leftover alerts
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()
        # Clear escalator state to prevent SUSTAINED_ATTACK meta-alerts
        try:
            from alert_escalation import alert_escalator
            alert_escalator.clear()
        except ImportError:
            pass

    @patch("wifi_handler.execute_countermeasure")
    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.check_deauth_flood")
    def test_deauth_flood_triggers_alert(self, mock_flood, mock_gps, mock_cm):
        from wifi_handler import handle_deauth
        mock_flood.return_value = True

        pkt = _make_pkt(
            layers={Dot11Deauth},
            addr2="AA:BB:CC:DD:EE:01",
            addr3="AA:BB:CC:DD:EE:01",
        )
        handle_deauth(pkt)

        # Drain queue and find the DEAUTH_FLOOD alert (escalator may add extras)
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        deauth_alerts = [a for a in alerts if a.anomaly_type == "DEAUTH_FLOOD"]
        self.assertGreater(len(deauth_alerts), 0)
        self.assertEqual(deauth_alerts[0].severity, "CRITICAL")
        mock_cm.assert_called_once()

    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.check_deauth_flood")
    def test_deauth_no_flood_no_alert(self, mock_flood, mock_gps):
        from wifi_handler import handle_deauth
        mock_flood.return_value = False

        pkt = _make_pkt(
            layers={Dot11Deauth},
            addr2="AA:BB:CC:DD:EE:01",
            addr3="AA:BB:CC:DD:EE:01",
        )
        handle_deauth(pkt)

        # No DEAUTH_FLOOD alert should be queued (escalator meta-alerts ok to ignore)
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        deauth_alerts = [a for a in alerts if a.anomaly_type == "DEAUTH_FLOOD"]
        self.assertEqual(len(deauth_alerts), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleEapol(unittest.TestCase):
    """Test EAPOL/PMKID harvest detection."""

    def setUp(self):
        with state.lock:
            state.pmkid_attempts.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        # Drain alert queue
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

    def test_pmkid_harvest_after_threshold(self):
        from wifi_handler import handle_eapol

        bssid = "AA:BB:CC:DD:EE:99"
        for i in range(5):
            pkt = MagicMock()
            pkt.haslayer = lambda cls: True  # has EAPOL
            pkt.addr3 = bssid
            pkt.addr2 = bssid
            pkt.time = time.time()
            handle_eapol(pkt)

        # After 4+ attempts, should fire PMKID alert
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        pmkid_alerts = [a for a in alerts if a.anomaly_type == "PMKID_HARVEST"]
        self.assertGreater(len(pmkid_alerts), 0)

    def test_no_alert_under_threshold(self):
        from wifi_handler import handle_eapol

        bssid = "AA:BB:CC:DD:EE:88"
        for i in range(2):
            pkt = MagicMock()
            pkt.haslayer = lambda cls: True
            pkt.addr3 = bssid
            pkt.addr2 = bssid
            pkt.time = time.time()
            handle_eapol(pkt)

        # Only 2 attempts — no alert
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        pmkid_alerts = [a for a in alerts if a.anomaly_type == "PMKID_HARVEST"]
        self.assertEqual(len(pmkid_alerts), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestAirsnitchThrottling(unittest.TestCase):
    """Test the AirSnitch alert throttle mechanism."""

    def setUp(self):
        from wifi_handler import _airsnitch_last_alert
        _airsnitch_last_alert.clear()

    def test_first_alert_not_throttled(self):
        from wifi_handler import _airsnitch_throttled
        self.assertFalse(_airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", time.time()))

    def test_repeat_alert_throttled(self):
        from wifi_handler import _airsnitch_throttled
        now = time.time()
        _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now)
        self.assertTrue(_airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now + 5))

    def test_different_detector_not_throttled(self):
        from wifi_handler import _airsnitch_throttled
        now = time.time()
        _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now)
        self.assertFalse(_airsnitch_throttled("port_steal", "AA:BB:CC:DD:EE:01", now))

    def test_cooldown_expires(self):
        from wifi_handler import _airsnitch_throttled, _AIRSNITCH_ALERT_COOLDOWN
        now = time.time()
        _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now)
        # After cooldown expires
        self.assertFalse(_airsnitch_throttled(
            "gtk_abuse", "AA:BB:CC:DD:EE:01",
            now + _AIRSNITCH_ALERT_COOLDOWN + 1
        ))


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestPruneAirsnitchCache(unittest.TestCase):
    def test_prunes_stale_entries(self):
        from wifi_handler import _airsnitch_last_alert, prune_airsnitch_throttle_cache, _AIRSNITCH_ALERT_COOLDOWN
        now = time.time()
        _airsnitch_last_alert.clear()
        _airsnitch_last_alert[("old", "AA:BB")] = now - _AIRSNITCH_ALERT_COOLDOWN * 20
        _airsnitch_last_alert[("new", "CC:DD")] = now

        prune_airsnitch_throttle_cache(now)

        self.assertNotIn(("old", "AA:BB"), _airsnitch_last_alert)
        self.assertIn(("new", "CC:DD"), _airsnitch_last_alert)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestIgnoreAuthorized(unittest.TestCase):
    def test_set_and_get(self):
        from wifi_handler import set_ignore_authorized, get_ignore_authorized
        set_ignore_authorized(True)
        self.assertTrue(get_ignore_authorized())
        set_ignore_authorized(False)
        self.assertFalse(get_ignore_authorized())


if __name__ == "__main__":
    unittest.main()
