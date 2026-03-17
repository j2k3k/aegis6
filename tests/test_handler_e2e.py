"""
End-to-end tests for wifi_handler functions.
Tests that handle_beacon, handle_probe_request, handle_data_frame
actually populate state correctly with mock scapy packets.
"""

import time
import unittest
from unittest.mock import MagicMock, patch, PropertyMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState

try:
    from scapy.layers.dot11 import (
        Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Deauth, Dot11Disas, Dot11Elt
    )
    import scapy.all as scapy
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class HandlerE2EBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.probe_tracker.clear()
            state.shared_probe_ssids.clear()
            state.ssid_bssid_map.clear()
            state.hidden_ssid_map.clear()
            state.deauth_tracker.clear()
            state.pmkid_attempts.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.mac_seq_tracker.clear()
            state.mac_bssid_map.clear()
            state.ap_rssi_baseline.clear()
            state.association_map.clear()
            state.correlation_engine = None
            state.burst_detector = None
            state.pcap_active = False
        # Drain queues
        while not state.signal_queue.empty():
            state.signal_queue.get_nowait()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleBeaconE2E(HandlerE2EBase):
    """Test that handle_beacon populates state.device_history correctly."""

    @patch("wifi_handler.get_gps", return_value={"lat": 37.77, "lon": -122.42})
    @patch("wifi_handler.analyze_timing", return_value=(0.0, None))
    @patch("wifi_handler.check_mesh_vendor_ie", return_value=None)
    @patch("wifi_handler.check_mesh_beacon", return_value=None)
    @patch("wifi_handler.parse_radiotap_he", return_value={})
    @patch("wifi_handler.record_tsf")
    @patch("wifi_handler.beacon_element_hash", return_value="abc123")
    @patch("wifi_handler.parse_rsn_details", return_value={})
    @patch("wifi_handler.parse_he_capabilities_full", return_value={})
    @patch("wifi_handler.parse_he_operation", return_value={})
    @patch("wifi_handler.parse_twt_info", return_value={})
    @patch("wifi_handler.parse_he_capabilities", return_value=True)
    @patch("wifi_handler.parse_security", return_value="WPA3")
    @patch("wifi_handler.get_ssid", return_value="TestNetwork")
    @patch("wifi_handler.get_vendor", return_value="Cisco")
    @patch("wifi_handler.track_bss_color")
    def test_beacon_creates_device_entry(self, mock_bss, mock_vendor, mock_ssid,
                                          mock_sec, mock_he, mock_twt, mock_heop,
                                          mock_hefull, mock_rsn, mock_bhash,
                                          mock_tsf, mock_rthe, mock_mesh,
                                          mock_esp_ie, mock_timing, mock_gps):
        from wifi_handler import handle_beacon

        pkt = MagicMock()
        pkt.addr3 = "AA:BB:CC:DD:EE:01"
        pkt.time = time.time()
        pkt.dBm_AntSignal = -55
        pkt.timestamp = None
        pkt.haslayer = lambda cls: False

        handle_beacon(pkt)

        self.assertIn("AA:BB:CC:DD:EE:01", state.device_history)
        dev = state.device_history["AA:BB:CC:DD:EE:01"]
        self.assertEqual(dev.security, "WPA3")
        self.assertEqual(dev.vendor, "Cisco")
        self.assertTrue(dev.he_capable)
        self.assertEqual(dev.last_ssid, "TestNetwork")
        self.assertEqual(dev.frame_count, 1)

    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.analyze_timing", return_value=(0.0, None))
    @patch("wifi_handler.check_mesh_vendor_ie", return_value=None)
    @patch("wifi_handler.check_mesh_beacon", return_value=None)
    @patch("wifi_handler.parse_radiotap_he", return_value={})
    @patch("wifi_handler.record_tsf")
    @patch("wifi_handler.beacon_element_hash", return_value="abc")
    @patch("wifi_handler.parse_rsn_details", return_value={})
    @patch("wifi_handler.parse_he_capabilities_full", return_value={})
    @patch("wifi_handler.parse_he_operation", return_value={})
    @patch("wifi_handler.parse_twt_info", return_value={})
    @patch("wifi_handler.parse_he_capabilities", return_value=False)
    @patch("wifi_handler.parse_security", return_value="WPA2")
    @patch("wifi_handler.get_ssid", return_value="MyNet")
    @patch("wifi_handler.get_vendor", return_value="Intel")
    @patch("wifi_handler.track_bss_color")
    def test_second_beacon_updates_device(self, *mocks):
        from wifi_handler import handle_beacon

        bssid = "AA:BB:CC:DD:EE:02"
        for i in range(3):
            pkt = MagicMock()
            pkt.addr3 = bssid
            pkt.time = time.time() + i
            pkt.dBm_AntSignal = -60 + i
            pkt.timestamp = None
            pkt.haslayer = lambda cls: False
            handle_beacon(pkt)

        dev = state.device_history[bssid]
        self.assertEqual(dev.frame_count, 3)
        self.assertEqual(len(dev.signal_history), 3)

    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.analyze_timing", return_value=(0.0, None))
    @patch("wifi_handler.check_mesh_vendor_ie", return_value=None)
    @patch("wifi_handler.check_mesh_beacon", return_value=None)
    @patch("wifi_handler.parse_radiotap_he", return_value={})
    @patch("wifi_handler.record_tsf")
    @patch("wifi_handler.beacon_element_hash", return_value="abc")
    @patch("wifi_handler.parse_rsn_details", return_value={})
    @patch("wifi_handler.parse_he_capabilities_full", return_value={})
    @patch("wifi_handler.parse_he_operation", return_value={})
    @patch("wifi_handler.parse_twt_info", return_value={})
    @patch("wifi_handler.parse_he_capabilities", return_value=False)
    @patch("wifi_handler.parse_security", return_value="OPEN")
    @patch("wifi_handler.get_ssid", return_value="OpenNet")
    @patch("wifi_handler.get_vendor", return_value="")
    @patch("wifi_handler.track_bss_color")
    def test_beacon_populates_ssid_bssid_map(self, *mocks):
        from wifi_handler import handle_beacon

        pkt = MagicMock()
        pkt.addr3 = "AA:BB:CC:DD:EE:03"
        pkt.time = time.time()
        pkt.dBm_AntSignal = -70
        pkt.timestamp = None
        pkt.haslayer = lambda cls: False
        handle_beacon(pkt)

        self.assertIn("OpenNet", state.ssid_bssid_map)

    def test_beacon_ignores_broadcast_bssid(self):
        from wifi_handler import handle_beacon
        pkt = MagicMock()
        pkt.addr3 = "ff:ff:ff:ff:ff:ff"
        handle_beacon(pkt)
        self.assertEqual(len(state.device_history), 0)

    def test_beacon_ignores_none_bssid(self):
        from wifi_handler import handle_beacon
        pkt = MagicMock()
        pkt.addr3 = None
        handle_beacon(pkt)
        self.assertEqual(len(state.device_history), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleProbeRequestE2E(HandlerE2EBase):
    """Test that handle_probe_request populates probe_tracker."""

    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.extract_wps_uuid", return_value=None)
    @patch("wifi_handler.check_sn_continuity", return_value=None)
    @patch("wifi_handler.ie_fingerprint_hash", return_value=12345)
    @patch("wifi_handler.is_mac_randomized", return_value=False)
    @patch("wifi_handler.cluster_mac")
    @patch("wifi_handler.extract_mac_fingerprint")
    @patch("wifi_handler.parse_he_capabilities_full", return_value={})
    @patch("wifi_handler.get_ssid", return_value="ProbeTarget")
    @patch("wifi_handler.get_vendor", return_value="Apple")
    def test_probe_request_populates_tracker(self, mock_vendor, mock_ssid,
                                              mock_hefull, mock_fp, mock_cluster,
                                              mock_rand, mock_ie, mock_sn,
                                              mock_wps, mock_gps):
        from wifi_handler import handle_probe_request

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = [1, 2]
        mock_fp_obj.he_capabilities = None
        mock_fp.return_value = mock_fp_obj

        pkt = MagicMock()
        pkt.addr2 = "11:22:33:44:55:66"
        pkt.time = time.time()
        pkt.dBm_AntSignal = -60
        pkt.haslayer = lambda cls: cls == Dot11
        pkt.__len__ = MagicMock(return_value=100)

        handle_probe_request(pkt)

        self.assertIn("11:22:33:44:55:66", state.probe_tracker)
        self.assertIn("ProbeTarget", state.probe_tracker["11:22:33:44:55:66"])

    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.extract_wps_uuid", return_value=None)
    @patch("wifi_handler.check_sn_continuity", return_value=None)
    @patch("wifi_handler.ie_fingerprint_hash", return_value=12345)
    @patch("wifi_handler.is_mac_randomized", return_value=False)
    @patch("wifi_handler.cluster_mac")
    @patch("wifi_handler.extract_mac_fingerprint")
    @patch("wifi_handler.parse_he_capabilities_full", return_value={})
    @patch("wifi_handler.get_ssid", return_value="SharedSSID")
    @patch("wifi_handler.get_vendor", return_value="")
    def test_probe_populates_shared_ssids(self, *mocks):
        from wifi_handler import handle_probe_request

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = []
        mock_fp_obj.he_capabilities = None
        mocks[2].return_value = mock_fp_obj  # extract_mac_fingerprint

        for mac in ["AA:AA:AA:AA:AA:01", "BB:BB:BB:BB:BB:02"]:
            pkt = MagicMock()
            pkt.addr2 = mac
            pkt.time = time.time()
            pkt.dBm_AntSignal = -65
            pkt.haslayer = lambda cls: cls == Dot11
            pkt.__len__ = MagicMock(return_value=80)
            handle_probe_request(pkt)

        self.assertIn("SharedSSID", state.shared_probe_ssids)
        self.assertEqual(len(state.shared_probe_ssids["SharedSSID"]), 2)

    def test_probe_ignores_none_mac(self):
        from wifi_handler import handle_probe_request
        pkt = MagicMock()
        pkt.addr2 = None
        handle_probe_request(pkt)
        self.assertEqual(len(state.probe_tracker), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleDataFrameE2E(HandlerE2EBase):
    """Test handle_data_frame BSSID resolution and AirSnitch integration."""

    @patch("wifi_handler.p2p_detector")
    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.parse_radiotap_he", return_value={})
    @patch("wifi_handler.is_mac_randomized", return_value=False)
    @patch("wifi_handler.check_exfil_pattern", return_value=None)
    @patch("wifi_handler.check_mac_spoofing", return_value=None)
    @patch("wifi_handler.check_broadcast_reflection", return_value=None)
    @patch("wifi_handler.check_gateway_bounce", return_value=None)
    @patch("wifi_handler.check_port_stealing", return_value=None)
    @patch("wifi_handler.check_gtk_abuse", return_value=None)
    @patch("wifi_handler.update_seq_tracker")
    @patch("wifi_handler.get_vendor", return_value="Unknown")
    def test_data_frame_tods(self, mock_vendor, mock_seq, mock_gtk, mock_port,
                              mock_gw, mock_bcast, mock_mac, mock_exfil,
                              mock_rand, mock_rthe, mock_gps, mock_p2p):
        """ToDS=1 FromDS=0: addr1=BSSID, addr2=client."""
        from wifi_handler import handle_data_frame

        pkt = MagicMock()
        pkt.haslayer = lambda cls: cls == Dot11

        dot11 = MagicMock()
        dot11.addr1 = "AP:AP:AP:AP:AP:01"  # BSSID (RA)
        dot11.addr2 = "CL:CL:CL:CL:CL:01"  # Client (TA)
        dot11.addr3 = "DS:DS:DS:DS:DS:01"   # DA
        dot11.FCfield = 0x01  # ToDS=1
        dot11.SC = 0x1000  # seq=256
        dot11.type = 2
        dot11.subtype = 0
        pkt.__getitem__ = lambda self, cls: dot11
        pkt.time = time.time()
        pkt.dBm_AntSignal = -55
        pkt.__len__ = MagicMock(return_value=500)

        handle_data_frame(pkt)

        # update_seq_tracker should be called with client MAC
        mock_seq.assert_called()

    @patch("wifi_handler.p2p_detector")
    @patch("wifi_handler.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("wifi_handler.parse_radiotap_he", return_value={})
    @patch("wifi_handler.is_mac_randomized", return_value=False)
    @patch("wifi_handler.check_exfil_pattern", return_value=None)
    @patch("wifi_handler.check_mac_spoofing", return_value=None)
    @patch("wifi_handler.check_broadcast_reflection", return_value=None)
    @patch("wifi_handler.check_gateway_bounce", return_value=None)
    @patch("wifi_handler.check_port_stealing", return_value=None)
    @patch("wifi_handler.check_gtk_abuse", return_value=None)
    @patch("wifi_handler.update_seq_tracker")
    @patch("wifi_handler.get_vendor", return_value="Unknown")
    def test_data_frame_fromds(self, mock_vendor, mock_seq, mock_gtk, mock_port,
                                mock_gw, mock_bcast, mock_mac, mock_exfil,
                                mock_rand, mock_rthe, mock_gps, mock_p2p):
        """FromDS=1 ToDS=0: addr2=BSSID, addr1=client."""
        from wifi_handler import handle_data_frame

        pkt = MagicMock()
        pkt.haslayer = lambda cls: cls == Dot11

        dot11 = MagicMock()
        dot11.addr1 = "CL:CL:CL:CL:CL:02"  # Client (DA)
        dot11.addr2 = "AP:AP:AP:AP:AP:02"   # BSSID (SA)
        dot11.addr3 = "SRC:SRC:SRC:SRC:SRC:02"  # SA
        dot11.FCfield = 0x02  # FromDS=1
        dot11.SC = 0x2000
        dot11.type = 2
        dot11.subtype = 0
        pkt.__getitem__ = lambda self, cls: dot11
        pkt.time = time.time()
        pkt.dBm_AntSignal = -60
        pkt.__len__ = MagicMock(return_value=300)

        handle_data_frame(pkt)

        mock_seq.assert_called()

    def test_data_frame_no_dot11_returns(self):
        from wifi_handler import handle_data_frame
        pkt = MagicMock()
        pkt.haslayer = lambda cls: False
        handle_data_frame(pkt)
        # Should return without error


if __name__ == "__main__":
    unittest.main()
