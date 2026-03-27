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


def _beacon_patches(**overrides):
    """Apply all patches needed to isolate handle_beacon from analysis internals.

    Default return values prevent MagicMock infinite-attribute resolution OOM.
    Pass keyword overrides to change specific return values, e.g.:
        _beacon_patches(get_ssid="MyNet", parse_security="WPA2")
    """
    defaults = {
        # _extract_beacon_metadata helpers
        "get_ssid": "TestNetwork",
        "get_vendor": "Unknown",
        "parse_security": "WPA2",
        "parse_he_capabilities": False,
        "parse_twt_info": {},
        "parse_he_operation": {},
        "parse_he_capabilities_full": {},
        "parse_radiotap_he": {},
        "record_tsf": None,
        "beacon_element_hash": "abc",
        "parse_rsn_details": {},
        "calculate_distance": 0.0,
        # _queue_signal_record / rules
        "get_gps": {"lat": 0, "lon": 0},
        "analyze_timing": (0.0, None),
        # Mesh / rogue AP detection
        "check_mesh_beacon": None,
        "check_mesh_vendor_ie": None,
        "detect_easymesh_ie": None,
        "build_mesh_clusters": None,
        "check_vendor_cluster": None,
        "check_dual_role_device": None,
        "check_coordinated_heartbeat": [],
        "check_ie_fingerprint_mesh": None,
        "check_multi_channel_mesh": None,
        "check_slow_burn": None,
        "check_cross_detection": None,
        "record_detection_hit": None,
        # Tracking functions (no-ops)
        "track_bss_color": None,
        "track_vendor_cluster": None,
        "track_periodic_frame": None,
        "track_dual_role": None,
        "track_new_ap": None,
        "learn_device": None,
        # Countermeasures
        "execute_countermeasure": None,
    }
    defaults.update(overrides)

    def decorator(func):
        import functools
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            patches = []
            for name, val in defaults.items():
                target = f"handlers.beacon.{name}"
                p = patch(target, return_value=val)
                patches.append(p)
            mocks = [p.start() for p in patches]
            try:
                return func(*args, **kwargs)
            finally:
                for p in patches:
                    p.stop()
        return wrapper
    return decorator


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleBeaconE2E(HandlerE2EBase):
    """Test that handle_beacon populates state.device_history correctly."""

    @_beacon_patches(
        get_ssid="TestNetwork", get_vendor="Cisco",
        parse_security="WPA3", parse_he_capabilities=True,
        get_gps={"lat": 37.77, "lon": -122.42},
    )
    def test_beacon_creates_device_entry(self):
        from handlers.beacon import handle_beacon

        pkt = MagicMock()
        pkt.addr3 = "AA:BB:CC:DD:EE:01"
        pkt.time = time.time()
        pkt.dBm_AntSignal = -55
        pkt.timestamp = None
        pkt.haslayer = lambda cls: False
        pkt.__len__ = MagicMock(return_value=200)

        handle_beacon(pkt)

        self.assertIn("AA:BB:CC:DD:EE:01", state.device_history)
        dev = state.device_history["AA:BB:CC:DD:EE:01"]
        self.assertEqual(dev.security, "WPA3")
        self.assertEqual(dev.vendor, "Cisco")
        self.assertTrue(dev.he_capable)
        self.assertEqual(dev.last_ssid, "TestNetwork")
        self.assertEqual(dev.frame_count, 1)

    @_beacon_patches(
        get_ssid="MyNet", get_vendor="Intel",
        parse_security="WPA2", parse_he_capabilities=False,
    )
    def test_second_beacon_updates_device(self):
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:02"
        for i in range(3):
            pkt = MagicMock()
            pkt.addr3 = bssid
            pkt.time = time.time() + i
            pkt.dBm_AntSignal = -60 + i
            pkt.timestamp = None
            pkt.haslayer = lambda cls: False
            pkt.__len__ = MagicMock(return_value=200)
            handle_beacon(pkt)

        dev = state.device_history[bssid]
        self.assertEqual(dev.frame_count, 3)
        self.assertEqual(len(dev.signal_history), 3)

    @_beacon_patches(
        get_ssid="OpenNet", get_vendor="",
        parse_security="OPEN", parse_he_capabilities=False,
    )
    def test_beacon_populates_ssid_bssid_map(self):
        from handlers.beacon import handle_beacon

        pkt = MagicMock()
        pkt.addr3 = "AA:BB:CC:DD:EE:03"
        pkt.time = time.time()
        pkt.dBm_AntSignal = -70
        pkt.timestamp = None
        pkt.haslayer = lambda cls: False
        pkt.__len__ = MagicMock(return_value=200)
        handle_beacon(pkt)

        self.assertIn("OpenNet", state.ssid_bssid_map)

    def test_beacon_ignores_broadcast_bssid(self):
        from handlers.beacon import handle_beacon
        pkt = MagicMock()
        pkt.addr3 = "ff:ff:ff:ff:ff:ff"
        handle_beacon(pkt)
        self.assertEqual(len(state.device_history), 0)

    def test_beacon_ignores_none_bssid(self):
        from handlers.beacon import handle_beacon
        pkt = MagicMock()
        pkt.addr3 = None
        handle_beacon(pkt)
        self.assertEqual(len(state.device_history), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleProbeRequestE2E(HandlerE2EBase):
    """Test that handle_probe_request populates probe_tracker."""

    @patch("handlers.probe.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.probe.extract_wps_uuid", return_value=None)
    @patch("handlers.probe.check_sn_continuity", return_value=None)
    @patch("handlers.probe.ie_fingerprint_hash", return_value=12345)
    @patch("handlers.probe.is_mac_randomized", return_value=False)
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.extract_mac_fingerprint")
    @patch("handlers.probe.parse_he_capabilities_full", return_value={})
    @patch("handlers.probe.get_ssid", return_value="ProbeTarget")
    @patch("handlers.probe.get_vendor", return_value="Apple")
    def test_probe_request_populates_tracker(self, mock_vendor, mock_ssid,
                                              mock_hefull, mock_fp, mock_cluster,
                                              mock_rand, mock_ie, mock_sn,
                                              mock_wps, mock_gps):
        from handlers.probe import handle_probe_request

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

    @patch("handlers.probe.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.probe.extract_wps_uuid", return_value=None)
    @patch("handlers.probe.check_sn_continuity", return_value=None)
    @patch("handlers.probe.ie_fingerprint_hash", return_value=12345)
    @patch("handlers.probe.is_mac_randomized", return_value=False)
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.extract_mac_fingerprint")
    @patch("handlers.probe.parse_he_capabilities_full", return_value={})
    @patch("handlers.probe.get_ssid", return_value="SharedSSID")
    @patch("handlers.probe.get_vendor", return_value="")
    def test_probe_populates_shared_ssids(self, *mocks):
        from handlers.probe import handle_probe_request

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
        from handlers.probe import handle_probe_request
        pkt = MagicMock()
        pkt.addr2 = None
        handle_probe_request(pkt)
        self.assertEqual(len(state.probe_tracker), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleDataFrameE2E(HandlerE2EBase):
    """Test handle_data_frame BSSID resolution and AirSnitch integration."""

    @patch("handlers.data.parse_radiotap_he", return_value={})
    @patch("handlers.data.is_mac_randomized", return_value=False)
    @patch("handlers.data.check_exfil_pattern", return_value=None)
    @patch("handlers.data.check_mac_spoofing", return_value=None)
    @patch("handlers.data.check_broadcast_reflection", return_value=None)
    @patch("handlers.data.check_gateway_bounce", return_value=None)
    @patch("handlers.data.check_port_stealing", return_value=None)
    @patch("handlers.data.check_gtk_abuse", return_value=None)
    @patch("handlers.data.update_seq_tracker")
    @patch("handlers.data.get_vendor", return_value="Unknown")
    def test_data_frame_tods(self, mock_vendor, mock_seq, mock_gtk, mock_port,
                              mock_gw, mock_bcast, mock_mac, mock_exfil,
                              mock_rand, mock_rthe):
        """ToDS=1 FromDS=0: addr1=BSSID, addr2=client."""
        from handlers.data import handle_data_frame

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

    @patch("handlers.data.parse_radiotap_he", return_value={})
    @patch("handlers.data.is_mac_randomized", return_value=False)
    @patch("handlers.data.check_exfil_pattern", return_value=None)
    @patch("handlers.data.check_mac_spoofing", return_value=None)
    @patch("handlers.data.check_broadcast_reflection", return_value=None)
    @patch("handlers.data.check_gateway_bounce", return_value=None)
    @patch("handlers.data.check_port_stealing", return_value=None)
    @patch("handlers.data.check_gtk_abuse", return_value=None)
    @patch("handlers.data.update_seq_tracker")
    @patch("handlers.data.get_vendor", return_value="Unknown")
    def test_data_frame_fromds(self, mock_vendor, mock_seq, mock_gtk, mock_port,
                                mock_gw, mock_bcast, mock_mac, mock_exfil,
                                mock_rand, mock_rthe):
        """FromDS=1 ToDS=0: addr2=BSSID, addr1=client."""
        from handlers.data import handle_data_frame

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
        from handlers.data import handle_data_frame
        pkt = MagicMock()
        pkt.haslayer = lambda cls: False
        handle_data_frame(pkt)
        # Should return without error


if __name__ == "__main__":
    unittest.main()
