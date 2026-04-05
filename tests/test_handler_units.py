"""Unit tests for handler functions: beacon, pipeline, data."""

import time, types, pytest
from unittest.mock import MagicMock, patch


class TestExtractBeaconMetadata:
    """Test beacon metadata extraction."""

    def test_extract_beacon_metadata_basic(self):
        from handlers.beacon import _extract_beacon_metadata

        pkt = types.SimpleNamespace(
            addr3="AA:BB:CC:DD:EE:FF",
            time=1234567890.5,
            dBm_AntSignal=-55,
            timestamp=0x1234567890ABCDEF,
        )
        pkt.getlayer = lambda *a, **kw: None

        with patch('handlers.beacon.get_ssid', return_value="TestSSID"), \
             patch('handlers.beacon.parse_security', return_value="WPA2"), \
             patch('handlers.beacon.parse_he_capabilities', return_value=True), \
             patch('handlers.beacon.get_frequency_from_channel', return_value=2437), \
             patch('handlers.beacon.calculate_distance', return_value=42.5), \
             patch('handlers.beacon.parse_twt_info', return_value={"bcast": 1}), \
             patch('handlers.beacon.parse_he_operation', return_value={"bss_color": 5}), \
             patch('handlers.beacon.parse_he_capabilities_full', return_value={"mcs": [0, 1]}), \
             patch('handlers.beacon.parse_radiotap_he', return_value={"pe_dur": 8}), \
             patch('handlers.beacon.beacon_element_hash', return_value="hash123"), \
             patch('handlers.beacon.parse_rsn_details', return_value={"akm": ["PSK"]}), \
             patch('handlers.beacon.parse_phy_capabilities', return_value={"vht": True}), \
             patch('handlers.beacon.record_tsf'):

            result = _extract_beacon_metadata(pkt)

        assert result["bssid"] == "AA:BB:CC:DD:EE:FF"
        assert result["timestamp"] == 1234567890.5
        assert result["signal_dbm"] == -55
        assert result["ssid"] == "TestSSID"
        assert result["security"] == "WPA2"
        assert result["he_capable"] is True

    def test_extract_beacon_metadata_missing_rssi(self):
        from handlers.beacon import _extract_beacon_metadata
        from constants import DEFAULT_RSSI_DBM

        pkt = types.SimpleNamespace(
            addr3="FF:FF:FF:FF:FF:FF",
            time=1234567891.0,
            timestamp=None,
        )
        pkt.getlayer = lambda *a, **kw: None

        with patch('handlers.beacon.get_ssid', return_value="Net"), \
             patch('handlers.beacon.parse_security', return_value="OPEN"), \
             patch('handlers.beacon.parse_he_capabilities', return_value=False), \
             patch('handlers.beacon.get_frequency_from_channel', return_value=2412), \
             patch('handlers.beacon.calculate_distance', return_value=100.0), \
             patch('handlers.beacon.parse_twt_info', return_value={}), \
             patch('handlers.beacon.parse_he_operation', return_value={}), \
             patch('handlers.beacon.parse_he_capabilities_full', return_value={}), \
             patch('handlers.beacon.parse_radiotap_he', return_value={}), \
             patch('handlers.beacon.beacon_element_hash', return_value=""), \
             patch('handlers.beacon.parse_rsn_details', return_value={}), \
             patch('handlers.beacon.parse_phy_capabilities', return_value={}), \
             patch('handlers.beacon.record_tsf'):

            result = _extract_beacon_metadata(pkt)

        assert result["signal_dbm"] == DEFAULT_RSSI_DBM

    def test_extract_beacon_metadata_none_timestamp(self):
        from handlers.beacon import _extract_beacon_metadata

        pkt = types.SimpleNamespace(
            addr3="AA:BB:CC:DD:EE:01",
            time=9999999999.0,
            dBm_AntSignal=-70,
            timestamp=None,
        )
        pkt.getlayer = lambda *a, **kw: None

        with patch('handlers.beacon.get_ssid', return_value="Net"), \
             patch('handlers.beacon.parse_security', return_value="WPA2"), \
             patch('handlers.beacon.parse_he_capabilities', return_value=False), \
             patch('handlers.beacon.get_frequency_from_channel', return_value=2412), \
             patch('handlers.beacon.calculate_distance', return_value=50.0), \
             patch('handlers.beacon.parse_twt_info', return_value={}), \
             patch('handlers.beacon.parse_he_operation', return_value={}), \
             patch('handlers.beacon.parse_he_capabilities_full', return_value={}), \
             patch('handlers.beacon.parse_radiotap_he', return_value={}), \
             patch('handlers.beacon.beacon_element_hash', return_value=""), \
             patch('handlers.beacon.parse_rsn_details', return_value={}), \
             patch('handlers.beacon.parse_phy_capabilities', return_value={}), \
             patch('handlers.beacon.record_tsf'):

            result = _extract_beacon_metadata(pkt)

        assert result["tsf"] == 0


class TestUpdateDeviceState:
    """Test device state update logic."""

    def test_update_device_state_new_device(self, reset_state):
        from handlers.beacon import _update_device_state
        from state import state

        bssid = "AA:BB:CC:DD:EE:01"
        meta = {
            "ssid": "TestNetwork",
            "signal_dbm": -60,
            "channel": 6,
            "security": "WPA2",
            "he_capable": True,
            "twt_info": {},
            "he_op": {},
            "he_fp": {"mcs": [0, 1]},
        }
        timestamp = 1234567890.0

        with patch('handlers.beacon.get_vendor', return_value="TestVendor"), \
             patch('detection.mesh._is_authorized_inline', return_value=False):
            is_new, vendor = _update_device_state(bssid, meta, timestamp, skip_authorized=False)

        assert is_new is True
        assert vendor == "TestVendor"

        with state.lock:
            assert bssid in state.device_history
            dev = state.device_history[bssid]
            assert dev.first_seen == timestamp
            assert dev.vendor == "TestVendor"
            assert dev.security == "WPA2"

    def test_update_device_state_existing_device(self, reset_state):
        from handlers.beacon import _update_device_state
        from state import state
        from models import DeviceState

        bssid = "AA:BB:CC:DD:EE:02"
        with state.lock:
            dev = DeviceState(first_seen=1000000.0, last_seen=1000000.0)
            dev.vendor = "TestVendor"
            dev.beacon_seen = True
            dev.times.append(1000000.0)
            dev.signal_history.append(-50)
            dev.channels_seen.add(6)
            dev.frame_count = 5
            dev.security = "WPA2"
            dev.he_capable = False
            state.device_history[bssid] = dev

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

        with patch('handlers.beacon.get_vendor', return_value="TestVendor"), \
             patch('detection.mesh._is_authorized_inline', return_value=False):
            is_new, vendor = _update_device_state(bssid, meta, timestamp, skip_authorized=False)

        assert is_new is False
        assert vendor == "TestVendor"

        with state.lock:
            dev = state.device_history[bssid]
            assert dev.last_seen == timestamp
            assert dev.frame_count == 6
            assert dev.security == "WPA3"
            assert dev.he_capable is True

    def test_update_device_state_skip_authorized(self, reset_state):
        from handlers.beacon import _update_device_state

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

        with patch('detection.mesh._is_authorized_inline', return_value=True):
            result = _update_device_state(bssid, meta, 1234567890.0, skip_authorized=True)

        assert result == (None, None)

    def test_update_device_state_ssid_tracking(self, reset_state):
        from handlers.beacon import _update_device_state
        from state import state

        bssid = "AA:BB:CC:DD:EE:04"
        ssid = "PublicNetwork"
        meta = {
            "ssid": ssid,
            "signal_dbm": -60,
            "channel": 6,
            "security": "OPEN",
            "he_capable": False,
            "twt_info": {},
            "he_op": {},
            "he_fp": {},
        }

        with patch('handlers.beacon.get_vendor', return_value="Vendor"), \
             patch('detection.mesh._is_authorized_inline', return_value=False):
            _update_device_state(bssid, meta, 1234567890.0, skip_authorized=False)

        with state.lock:
            assert ssid in state.ssid_bssid_map
            assert (bssid, "OPEN") in state.ssid_bssid_map[ssid]

    def test_update_device_state_hidden_ssid(self, reset_state):
        from handlers.beacon import _update_device_state
        from state import state

        bssid = "AA:BB:CC:DD:EE:05"
        meta = {
            "ssid": "<HIDDEN>",
            "signal_dbm": -60,
            "channel": 6,
            "security": "WPA2",
            "he_capable": False,
            "twt_info": {},
            "he_op": {},
            "he_fp": {},
        }

        with patch('handlers.beacon.get_vendor', return_value="Vendor"), \
             patch('detection.mesh._is_authorized_inline', return_value=False):
            _update_device_state(bssid, meta, 1234567890.0, skip_authorized=False)

        with state.lock:
            assert bssid in state.hidden_ssid_map


class TestPacketHandlerDispatch:
    """Test packet handler frame type routing."""

    def test_packet_handler_beacon_dispatch(self):
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11Beacon

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11Beacon)
        pkt.time = time.time()

        with patch('handlers.pipeline.state') as mock_state, \
             patch('handlers.pipeline.handle_beacon') as mock_handle_beacon:
            mock_state.pcap_active = False
            mock_state.hunt_mode = None

            packet_handler(pkt)

            mock_handle_beacon.assert_called_once_with(pkt)

    def test_packet_handler_data_dispatch(self):
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.time = time.time()
        pkt.type = 2

        def haslayer_side_effect(layer):
            return layer == Dot11

        pkt.haslayer = MagicMock(side_effect=haslayer_side_effect)

        with patch('handlers.pipeline.state') as mock_state, \
             patch('handlers.pipeline.handle_data_frame') as mock_handle_data:
            mock_state.pcap_active = False
            mock_state.hunt_mode = None

            packet_handler(pkt)

            mock_handle_data.assert_called_once_with(pkt)

    def test_packet_handler_probe_dispatch(self):
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11ProbeReq

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11ProbeReq)
        pkt.time = time.time()

        with patch('handlers.pipeline.state') as mock_state, \
             patch('handlers.pipeline.handle_probe_request') as mock_handle:
            mock_state.pcap_active = False
            mock_state.hunt_mode = None

            packet_handler(pkt)

            mock_handle.assert_called_once_with(pkt)

    def test_packet_handler_deauth_dispatch(self):
        from handlers.pipeline import packet_handler
        from scapy.layers.dot11 import Dot11Deauth

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11Deauth)
        pkt.time = time.time()

        with patch('handlers.pipeline.state') as mock_state, \
             patch('handlers.pipeline.handle_deauth') as mock_handle:
            mock_state.pcap_active = False
            mock_state.hunt_mode = None

            packet_handler(pkt)

            mock_handle.assert_called_once_with(pkt)

    def test_packet_handler_exception_safety(self):
        from handlers.pipeline import packet_handler

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=Exception("Mock error"))
        pkt.time = time.time()

        with patch('handlers.pipeline.state') as mock_state:
            mock_state.pcap_active = False
            mock_state.hunt_mode = None

            packet_handler(pkt)


class TestTrackPotentialGateway:
    """Test gateway candidate tracking."""

    def test_track_potential_gateway_auto_promotion(self):
        from handlers.data import _track_potential_gateway, _gateway_candidates

        sa_mac = "AA:BB:CC:DD:EE:00"
        dest_macs = [
            "11:11:11:11:11:11",
            "22:22:22:22:22:22",
            "33:33:33:33:33:33",
            "44:44:44:44:44:44",
            "55:55:55:55:55:55",
        ]

        _gateway_candidates.clear()

        with patch('handlers.data.state') as mock_state:
            mock_state.known_gateways = set()

            for dest_mac in dest_macs:
                _track_potential_gateway(sa_mac, dest_mac)

            assert sa_mac.lower() in mock_state.known_gateways
            assert sa_mac.lower() not in _gateway_candidates

    def test_track_potential_gateway_not_promoted_below_threshold(self):
        from handlers.data import _track_potential_gateway, _gateway_candidates

        sa_mac = "BB:BB:CC:DD:EE:00"
        dest_macs = [
            "11:11:11:11:11:11",
            "22:22:22:22:22:22",
            "33:33:33:33:33:33",
        ]

        _gateway_candidates.clear()

        with patch('handlers.data.state') as mock_state:
            mock_state.known_gateways = set()

            for dest_mac in dest_macs:
                _track_potential_gateway(sa_mac, dest_mac)

            assert sa_mac.lower() not in mock_state.known_gateways
            assert sa_mac.lower() in _gateway_candidates
            assert len(_gateway_candidates[sa_mac.lower()]) == 3

    def test_track_potential_gateway_skip_known(self):
        from handlers.data import _track_potential_gateway, _gateway_candidates

        sa_mac = "CC:CC:CC:DD:EE:00"
        _gateway_candidates.clear()

        with patch('handlers.data.state') as mock_state:
            mock_state.known_gateways = {sa_mac.lower()}

            _track_potential_gateway(sa_mac, "11:11:11:11:11:11")

            assert sa_mac.lower() not in _gateway_candidates


class TestExtractCcmpKeyId:
    """Test CCMP Key ID extraction."""

    def test_extract_ccmp_key_id_unprotected(self):
        from handlers.data import _extract_ccmp_key_id

        pkt = MagicMock()
        dot11 = MagicMock()

        with patch('handlers.data.state'):
            key_id = _extract_ccmp_key_id(
                pkt, dot11, is_protected=False,
                to_ds=True, from_ds=False,
                src="AA:BB:CC:DD:EE:FF", dst="11:11:11:11:11:11"
            )

        assert key_id == -1

    def test_extract_ccmp_key_id_protected(self):
        from handlers.data import _extract_ccmp_key_id

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)

        dot11 = MagicMock()
        dot11.subtype = 0

        with patch('handlers.data.state'):
            key_id = _extract_ccmp_key_id(
                pkt, dot11, is_protected=True,
                to_ds=False, from_ds=False,
                src="AA:BB:CC:DD:EE:FF", dst="11:11:11:11:11:11"
            )

        assert isinstance(key_id, int)
        assert key_id >= -1


class TestHandlerIntegration:
    """Integration tests for handler workflows."""

    def test_handle_beacon_skip_broadcast(self):
        from handlers.beacon import handle_beacon

        pkt = MagicMock()
        pkt.addr3 = "ff:ff:ff:ff:ff:ff"

        result = handle_beacon(pkt)
        assert result is None

    def test_resolve_data_frame_bssid_tods(self):
        from handlers.data import _resolve_data_frame_bssid

        dot11 = MagicMock()
        dot11.addr1 = "AA:BB:CC:DD:EE:00"
        dot11.addr2 = "11:11:11:11:11:11"
        dot11.addr3 = "22:22:22:22:22:22"
        dot11.SC = 0x1234
        dot11.FCfield = 0x01

        fc = 0x01

        with patch('handlers.data.state'):
            bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3 = _resolve_data_frame_bssid(dot11, fc)

        assert bssid == "AA:BB:CC:DD:EE:00"
        assert to_ds is True
        assert from_ds is False

    def test_resolve_data_frame_bssid_fromds(self):
        from handlers.data import _resolve_data_frame_bssid

        dot11 = MagicMock()
        dot11.addr1 = "11:11:11:11:11:11"
        dot11.addr2 = "AA:BB:CC:DD:EE:00"
        dot11.addr3 = "22:22:22:22:22:22"
        dot11.SC = 0x5678
        dot11.FCfield = 0x02

        fc = 0x02

        with patch('handlers.data.state'):
            bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3 = _resolve_data_frame_bssid(dot11, fc)

        assert bssid == "AA:BB:CC:DD:EE:00"
        assert to_ds is False
        assert from_ds is True


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
