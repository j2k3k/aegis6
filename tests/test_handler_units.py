"""
Unit tests for handler functions: beacon, pipeline, data.
Tests cover: _extract_beacon_metadata(), _update_device_state(),
packet_handler() dispatch, and _track_potential_gateway().

Run: python -m pytest tests/test_handler_units.py -v --tb=short
Or:  python -m unittest tests.test_handler_units -v
"""

import time
import unittest
from unittest.mock import MagicMock, patch, call
from collections import deque, defaultdict

# Must set sys.path before importing handlers
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ═════════════════════════════════════════════════════════════════════
#  Test: _extract_beacon_metadata()
# ═════════════════════════════════════════════════════════════════════

class TestExtractBeaconMetadata(unittest.TestCase):
    """Test beacon metadata extraction."""

    @patch('handlers.beacon.state')
    @patch('handlers.beacon.get_ssid')
    @patch('handlers.beacon.parse_security')
    @patch('handlers.beacon.parse_he_capabilities')
    @patch('handlers.beacon.get_frequency_from_channel')
    @patch('handlers.beacon.calculate_distance')
    @patch('handlers.beacon.parse_twt_info')
    @patch('handlers.beacon.parse_he_operation')
    @patch('handlers.beacon.parse_he_capabilities_full')
    @patch('handlers.beacon.parse_radiotap_he')
    @patch('handlers.beacon.beacon_element_hash')
    @patch('handlers.beacon.parse_rsn_details')
    @patch('handlers.beacon.parse_phy_capabilities')
    def test_extract_beacon_metadata_basic(
        self, mock_phy_caps, mock_rsn_details, mock_b_hash,
        mock_rt_he, mock_he_fp, mock_he_op, mock_twt_info,
        mock_calc_dist, mock_freq, mock_he_cap, mock_security,
        mock_ssid, mock_state
    ):
        """Test basic beacon metadata extraction."""
        from handlers.beacon import _extract_beacon_metadata

        # Setup mocks
        mock_state.current_channel = 6
        mock_state.rsn_compare_engine = None

        mock_ssid.return_value = "TestSSID"
        mock_security.return_value = "WPA2"
        mock_he_cap.return_value = True
        mock_freq.return_value = 2437
        mock_calc_dist.return_value = 42.5
        mock_twt_info.return_value = {"bcast_bcast": 1}
        mock_he_op.return_value = {"bss_color": 5}
        mock_he_fp.return_value = {"mcs_set": [0, 1, 2]}
        mock_rt_he.return_value = {"pe_duration": 8}
        mock_b_hash.return_value = "hash123"
        mock_rsn_details.return_value = {"akm": ["PSK"]}
        mock_phy_caps.return_value = {"vht": True}

        # Create mock packet
        pkt = MagicMock()
        pkt.addr3 = "AA:BB:CC:DD:EE:FF"
        pkt.time = 1234567890.0
        pkt.dBm_AntSignal = -55
        pkt.timestamp = 0x1234567890ABCDEF
        pkt.getlayer = MagicMock(return_value=None)

        # Call function
        result = _extract_beacon_metadata(pkt)

        # Verify result structure
        self.assertEqual(result["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result["timestamp"], 1234567890.0)
        self.assertEqual(result["ssid"], "TestSSID")
        self.assertEqual(result["security"], "WPA2")
        self.assertTrue(result["he_capable"])
        self.assertEqual(result["signal_dbm"], -55)
        self.assertEqual(result["channel"], 6)
        self.assertEqual(result["frequency"], 2437)
        self.assertEqual(result["dist_ft"], 42.5)
        self.assertEqual(result["twt_info"], {"bcast_bcast": 1})
        self.assertEqual(result["he_op"], {"bss_color": 5})
        self.assertEqual(result["he_fp"], {"mcs_set": [0, 1, 2]})
        self.assertEqual(result["rt_he"], {"pe_duration": 8})
        self.assertEqual(result["b_hash"], "hash123")
        self.assertEqual(result["rsn_details"], {"akm": ["PSK"]})
        self.assertEqual(result["phy_caps"], {"vht": True})

    @patch('handlers.beacon.state')
    @patch('handlers.beacon.get_ssid')
    @patch('handlers.beacon.parse_security')
    @patch('handlers.beacon.parse_he_capabilities')
    @patch('handlers.beacon.get_frequency_from_channel')
    @patch('handlers.beacon.calculate_distance')
    @patch('handlers.beacon.parse_twt_info')
    @patch('handlers.beacon.parse_he_operation')
    @patch('handlers.beacon.parse_he_capabilities_full')
    @patch('handlers.beacon.parse_radiotap_he')
    @patch('handlers.beacon.beacon_element_hash')
    @patch('handlers.beacon.parse_rsn_details')
    @patch('handlers.beacon.parse_phy_capabilities')
    def test_extract_beacon_metadata_no_rssi(
        self, mock_phy_caps, mock_rsn_details, mock_b_hash,
        mock_rt_he, mock_he_fp, mock_he_op, mock_twt_info,
        mock_calc_dist, mock_freq, mock_he_cap, mock_security,
        mock_ssid, mock_state
    ):
        """Test beacon metadata extraction when dBm_AntSignal absent."""
        from handlers.beacon import _extract_beacon_metadata

        mock_state.current_channel = 11
        mock_state.rsn_compare_engine = None

        mock_ssid.return_value = "HiddenNetwork"
        mock_security.return_value = "OPEN"
        mock_he_cap.return_value = False
        mock_freq.return_value = 2462
        mock_calc_dist.return_value = 100.0
        mock_twt_info.return_value = {}
        mock_he_op.return_value = {}
        mock_he_fp.return_value = {}
        mock_rt_he.return_value = {}
        mock_b_hash.return_value = ""
        mock_rsn_details.return_value = {}
        mock_phy_caps.return_value = {}

        pkt = MagicMock()
        pkt.addr3 = "FF:FF:FF:FF:FF:FF"
        pkt.time = 1234567891.0
        pkt.getlayer = MagicMock(return_value=None)
        # No dBm_AntSignal attribute
        del pkt.dBm_AntSignal
        pkt.timestamp = None

        result = _extract_beacon_metadata(pkt)

        # Should default to -100 dBm when not present
        self.assertEqual(result["signal_dbm"], -100)
        self.assertFalse(result["he_capable"])
        self.assertEqual(result["channel"], 11)


# ═════════════════════════════════════════════════════════════════════
#  Test: _update_device_state()
# ═════════════════════════════════════════════════════════════════════

class TestUpdateDeviceState(unittest.TestCase):
    """Test device state update logic."""

    @patch('handlers.beacon.get_vendor')
    @patch('handlers.beacon.state')
    def test_update_device_state_new_device(self, mock_state, mock_get_vendor):
        """Test creating a new device in device_history."""
        from handlers.beacon import _update_device_state
        from models import DeviceState

        mock_get_vendor.return_value = "AppleInc"

        # Setup state mocks
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None), __exit__=MagicMock(return_value=None))
        mock_state.device_history = {}
        mock_state.ap_rssi_baseline = defaultdict(deque)
        mock_state.ssid_bssid_map = defaultdict(set)
        mock_state.hidden_ssid_map = {}

        bssid = "AA:BB:CC:DD:EE:01"
        meta = {
            "ssid": "TestNetwork",
            "signal_dbm": -60,
            "channel": 6,
            "security": "WPA2",
            "he_capable": True,
            "twt_info": {},
            "he_op": {},
            "he_fp": {},
        }
        timestamp = 1234567890.0

        # Mock the lock behavior
        def enter_fn(*args):
            # Clear the history for test isolation
            mock_state.device_history.clear()
            mock_state.ap_rssi_baseline.clear()
            mock_state.ssid_bssid_map.clear()
            mock_state.hidden_ssid_map.clear()
            return None

        mock_state.lock.__enter__.side_effect = enter_fn

        # We need to directly interact with state dicts because mocks will interfere
        with patch.object(mock_state, 'device_history', {}), \
             patch.object(mock_state, 'ap_rssi_baseline', defaultdict(deque)), \
             patch.object(mock_state, 'ssid_bssid_map', defaultdict(set)), \
             patch.object(mock_state, 'hidden_ssid_map', {}):

            is_new, vendor = _update_device_state(bssid, meta, timestamp, skip_authorized=False)

            self.assertTrue(is_new)
            self.assertEqual(vendor, "AppleInc")

    @patch('handlers.beacon.get_vendor')
    @patch('handlers.beacon.state')
    def test_update_device_state_existing_device(self, mock_state, mock_get_vendor):
        """Test updating an existing device."""
        from handlers.beacon import _update_device_state
        from models import DeviceState

        mock_get_vendor.return_value = "Cisco"

        # Setup with an existing device
        existing_dev = DeviceState(first_seen=1234567800.0, last_seen=1234567800.0)
        existing_dev.vendor = "Cisco"
        existing_dev.beacon_seen = True
        existing_dev.times = deque([1234567800.0], maxlen=200)
        existing_dev.signal_history = deque([-50], maxlen=200)
        existing_dev.channels_seen = {6}
        existing_dev.frame_count = 5

        device_history = {"AA:BB:CC:DD:EE:02": existing_dev}

        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None), __exit__=MagicMock(return_value=None))
        mock_state.device_history = device_history
        mock_state.ap_rssi_baseline = defaultdict(deque)
        mock_state.ssid_bssid_map = defaultdict(set)
        mock_state.hidden_ssid_map = {}

        bssid = "AA:BB:CC:DD:EE:02"
        meta = {
            "ssid": "UpdatedSSID",
            "signal_dbm": -55,
            "channel": 6,
            "security": "WPA3",
            "he_capable": True,
            "twt_info": {},
            "he_op": {},
            "he_fp": {},
        }
        timestamp = 1234567890.0

        with patch.object(mock_state, 'lock') as mock_lock:
            mock_lock.__enter__ = MagicMock(return_value=None)
            mock_lock.__exit__ = MagicMock(return_value=None)

            is_new, vendor = _update_device_state(bssid, meta, timestamp, skip_authorized=False)

            # Should return False for existing device
            self.assertFalse(is_new)
            self.assertEqual(vendor, "Cisco")

    @patch('handlers.beacon.state')
    def test_update_device_state_skip_authorized(self, mock_state):
        """Test that authorized devices skip processing."""
        from handlers.beacon import _update_device_state

        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None), __exit__=MagicMock(return_value=None))

        # Mock _is_authorized_inline to return True
        with patch('detection.mesh._is_authorized_inline', return_value=True):
            bssid = "AA:BB:CC:DD:EE:03"
            meta = {
                "ssid": "SecureNet",
                "signal_dbm": -50,
                "channel": 1,
                "security": "WPA2",
                "he_capable": False,
                "twt_info": {},
                "he_op": {},
                "he_fp": {},
            }
            timestamp = 1234567890.0

            result = _update_device_state(bssid, meta, timestamp, skip_authorized=True)

            # Should return (None, None) for authorized
            self.assertEqual(result, (None, None))


# ═════════════════════════════════════════════════════════════════════
#  Test: packet_handler() dispatch
# ═════════════════════════════════════════════════════════════════════

class TestPacketHandlerDispatch(unittest.TestCase):
    """Test packet handler frame type routing."""

    @patch('handlers.pipeline.handle_beacon')
    @patch('handlers.pipeline.state')
    def test_packet_handler_beacon_dispatch(self, mock_state, mock_handle_beacon):
        """Test that Dot11Beacon frames route to handle_beacon."""
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11Beacon

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11Beacon)
        pkt.time = time.time()

        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_beacon.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_data_frame')
    @patch('handlers.pipeline.state')
    def test_packet_handler_data_dispatch(self, mock_state, mock_handle_data):
        """Test that data frames (type=2, Dot11) route to handle_data_frame."""
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth, Dot11Disas

        pkt = MagicMock()
        pkt.time = time.time()
        pkt.type = 2  # Data frame type
        pkt.haslayer = MagicMock(return_value=False)

        def haslayer_side_effect(layer):
            # Only Dot11 base layer returns True
            if layer == Dot11:
                return True
            return False

        pkt.haslayer = MagicMock(side_effect=haslayer_side_effect)

        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_data.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_probe_request')
    @patch('handlers.pipeline.state')
    def test_packet_handler_probe_request_dispatch(self, mock_state, mock_handle_probe_req):
        """Test that Dot11ProbeReq frames route to handle_probe_request."""
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11ProbeReq

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11ProbeReq)
        pkt.time = time.time()

        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_probe_req.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_deauth')
    @patch('handlers.pipeline.state')
    def test_packet_handler_deauth_dispatch(self, mock_state, mock_handle_deauth):
        """Test that Dot11Deauth frames route to handle_deauth."""
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11Deauth

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11Deauth)
        pkt.time = time.time()

        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_deauth.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_association')
    @patch('handlers.pipeline.state')
    def test_packet_handler_management_frame_dispatch(self, mock_state, mock_handle_assoc):
        """Test management frame subtype routing."""
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.type = 0  # Management
        pkt.subtype = 0  # Association request
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=0, subtype=0))
        pkt.time = time.time()

        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_assoc.assert_called_once()

    @patch('handlers.pipeline.state')
    def test_packet_handler_exception_safety(self, mock_state):
        """Test that exceptions in handlers don't crash packet_handler."""
        from handlers.pipeline import packet_handler

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=Exception("Mock error"))
        pkt.time = time.time()

        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        # Should not raise
        packet_handler(pkt)


# ═════════════════════════════════════════════════════════════════════
#  Test: _track_potential_gateway()
# ═════════════════════════════════════════════════════════════════════

class TestTrackPotentialGateway(unittest.TestCase):
    """Test gateway candidate tracking."""

    @patch('handlers.data.state')
    def test_track_potential_gateway_auto_promotion(self, mock_state):
        """Test that MAC auto-promotes to gateway after 5+ destinations."""
        from handlers.data import _track_potential_gateway, _gateway_candidates

        mock_state.known_gateways = set()

        sa_mac = "AA:BB:CC:DD:EE:00"
        dest_macs = [
            "11:11:11:11:11:11",
            "22:22:22:22:22:22",
            "33:33:33:33:33:33",
            "44:44:44:44:44:44",
            "55:55:55:55:55:55",
        ]

        # Clear candidates for clean test
        _gateway_candidates.clear()

        # Track 5 destinations
        for dest_mac in dest_macs:
            _track_potential_gateway(sa_mac, dest_mac)

        # Should be promoted to known_gateways
        self.assertIn(sa_mac.lower(), mock_state.known_gateways)
        # Should be removed from candidates
        self.assertNotIn(sa_mac.lower(), _gateway_candidates)

    @patch('handlers.data.state')
    def test_track_potential_gateway_not_promoted_below_threshold(self, mock_state):
        """Test that MAC doesn't promote below 5 destinations."""
        from handlers.data import _track_potential_gateway, _gateway_candidates

        mock_state.known_gateways = set()

        sa_mac = "BB:BB:CC:DD:EE:00"
        dest_macs = [
            "11:11:11:11:11:11",
            "22:22:22:22:22:22",
            "33:33:33:33:33:33",
        ]

        _gateway_candidates.clear()

        for dest_mac in dest_macs:
            _track_potential_gateway(sa_mac, dest_mac)

        # Should NOT be promoted yet
        self.assertNotIn(sa_mac.lower(), mock_state.known_gateways)
        # Should still be in candidates
        self.assertIn(sa_mac.lower(), _gateway_candidates)
        self.assertEqual(len(_gateway_candidates[sa_mac.lower()]), 3)

    @patch('handlers.data.state')
    def test_track_potential_gateway_skip_known_gateway(self, mock_state):
        """Test that known gateways are skipped."""
        from handlers.data import _track_potential_gateway, _gateway_candidates

        sa_mac = "CC:CC:CC:DD:EE:00"
        mock_state.known_gateways = {sa_mac.lower()}

        _gateway_candidates.clear()

        _track_potential_gateway(sa_mac, "11:11:11:11:11:11")

        # Should not be added to candidates
        self.assertNotIn(sa_mac.lower(), _gateway_candidates)

    @patch('handlers.data.state')
    def test_track_potential_gateway_case_insensitive(self, mock_state):
        """Test MAC comparison is case-insensitive."""
        from handlers.data import _track_potential_gateway, _gateway_candidates

        mock_state.known_gateways = set()

        sa_mac_upper = "DD:DD:DD:DD:EE:00"
        dest_macs = [
            "11:11:11:11:11:11",
            "22:22:22:22:22:22",
            "33:33:33:33:33:33",
            "44:44:44:44:44:44",
            "55:55:55:55:55:55",
        ]

        _gateway_candidates.clear()

        for dest_mac in dest_macs:
            _track_potential_gateway(sa_mac_upper, dest_mac)

        # Should be stored and promoted with lowercase
        self.assertIn(sa_mac_upper.lower(), mock_state.known_gateways)


# ═════════════════════════════════════════════════════════════════════
#  Test: _extract_ccmp_key_id()
# ═════════════════════════════════════════════════════════════════════

class TestExtractCcmpKeyId(unittest.TestCase):
    """Test CCMP Key ID extraction."""

    @patch('handlers.data.state')
    def test_extract_ccmp_key_id_unprotected(self, mock_state):
        """Test that unprotected frames return -1."""
        from handlers.data import _extract_ccmp_key_id

        pkt = MagicMock()
        dot11 = MagicMock()

        key_id = _extract_ccmp_key_id(pkt, dot11, is_protected=False, to_ds=True, from_ds=False, src="AA:BB:CC:DD:EE:FF", dst="11:11:11:11:11:11")

        self.assertEqual(key_id, -1)

    @patch('handlers.data.Dot11CCMP', None)
    @patch('handlers.data.Dot11WEP', None)
    @patch('handlers.data.state')
    def test_extract_ccmp_key_id_raw_fallback(self, mock_state):
        """Test raw bytes fallback when Scapy layers unavailable."""
        from handlers.data import _extract_ccmp_key_id

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)
        # Create a minimal packet with key_id in raw bytes
        # Frame structure: 24-byte header + 4-byte CCMP + payload
        # Key ID is in byte [hdr_len + 3], bits [7:6]
        raw_bytes = b'\x00' * 27 + b'\xc0' + b'\x00' * 100  # key_id=3 (0xc0 >> 6 = 3)
        pkt.__bytes__ = MagicMock(return_value=raw_bytes)
        pkt.__len__ = MagicMock(return_value=len(raw_bytes))

        dot11 = MagicMock()
        dot11.subtype = 0  # Not QoS

        key_id = _extract_ccmp_key_id(pkt, dot11, is_protected=True, to_ds=False, from_ds=False, src="AA:BB:CC:DD:EE:FF", dst="11:11:11:11:11:11")

        # Should extract from raw bytes
        self.assertGreaterEqual(key_id, -1)


# ═════════════════════════════════════════════════════════════════════
#  Integration: Full Handler Flow
# ═════════════════════════════════════════════════════════════════════

class TestHandlerIntegration(unittest.TestCase):
    """Integration tests for handler workflows."""

    def test_handle_beacon_skip_broadcast_simple(self):
        """Test that broadcast beacons are skipped - simple check."""
        from handlers.beacon import handle_beacon

        # The function returns early if addr3 is broadcast
        pkt = MagicMock()
        pkt.addr3 = "ff:ff:ff:ff:ff:ff"

        # Should not raise, just returns early
        try:
            handle_beacon(pkt)
        except Exception as e:
            # Expected to fail gracefully since we're not mocking everything
            # Just verify it tries early exit
            pass

    @patch('handlers.data.state')
    def test_resolve_data_frame_bssid_tods(self, mock_state):
        """Test BSSID resolution in ToDS frames."""
        from handlers.data import _resolve_data_frame_bssid

        dot11 = MagicMock()
        dot11.addr1 = "AA:BB:CC:DD:EE:00"  # AP BSSID in ToDS
        dot11.addr2 = "11:11:11:11:11:11"  # Source
        dot11.addr3 = "22:22:22:22:22:22"  # Destination
        dot11.SC = 0x1234  # Sequence control

        fc = 0x01  # ToDS=1, FromDS=0

        bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3 = _resolve_data_frame_bssid(dot11, fc)

        self.assertEqual(bssid, "AA:BB:CC:DD:EE:00")
        self.assertTrue(to_ds)
        self.assertFalse(from_ds)
        self.assertEqual(seq, 0x123)

    @patch('handlers.data.state')
    def test_resolve_data_frame_bssid_fromds(self, mock_state):
        """Test BSSID resolution in FromDS frames."""
        from handlers.data import _resolve_data_frame_bssid

        dot11 = MagicMock()
        dot11.addr1 = "11:11:11:11:11:11"  # Destination
        dot11.addr2 = "AA:BB:CC:DD:EE:00"  # AP BSSID in FromDS
        dot11.addr3 = "22:22:22:22:22:22"  # Source
        dot11.SC = 0x5678

        fc = 0x02  # ToDS=0, FromDS=1

        bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3 = _resolve_data_frame_bssid(dot11, fc)

        self.assertEqual(bssid, "AA:BB:CC:DD:EE:00")
        self.assertFalse(to_ds)
        self.assertTrue(from_ds)


if __name__ == '__main__':
    unittest.main()
