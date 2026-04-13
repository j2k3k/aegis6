import time
import types
import pytest
from unittest.mock import patch, MagicMock

from handlers.pipeline import packet_handler, set_ignore_authorized, get_ignore_authorized, _PACKET_DIAGNOSTICS
from state import state


class MockPacket:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self._dot11_layer = None

    def haslayer(self, layer):
        if hasattr(layer, '__name__'):
            return getattr(self, '_has_' + layer.__name__, False)
        return False

    def __getitem__(self, layer):
        if hasattr(layer, '__name__') and layer.__name__ == 'Dot11':
            if self._dot11_layer is not None:
                return self._dot11_layer
        raise KeyError(f"Layer {layer} not found")


@pytest.fixture
def simple_packet():
    pkt = types.SimpleNamespace()
    pkt.time = time.time()
    pkt.haslayer = lambda layer: False
    pkt.dBm_AntSignal = -60
    return pkt


@pytest.fixture
def dot11_packet():
    dot11 = types.SimpleNamespace()
    dot11.type = 0
    dot11.subtype = 8
    dot11.addr1 = "AA:BB:CC:DD:EE:FF"
    dot11.addr2 = "11:22:33:44:55:66"
    dot11.addr3 = "99:88:77:66:55:44"

    pkt = MockPacket(time=time.time(), dBm_AntSignal=-60, dBm_AntNoise=-90, type=0, subtype=8)
    pkt._has_Dot11 = True
    pkt._dot11_layer = dot11
    pkt.haslayer = lambda layer: getattr(pkt, '_has_' + layer.__name__, False) if hasattr(layer, '__name__') else False
    return pkt


@pytest.mark.parametrize("flag_value", [True, False])
class TestIgnoreAuthorizedControl:
    def test_flag_control(self, flag_value):
        set_ignore_authorized(flag_value)
        assert get_ignore_authorized() is flag_value


class TestPcapRecording:
    @pytest.mark.parametrize("pcap_active,should_write", [(True, True), (False, False)])
    def test_pcap_write(self, pcap_active, should_write, simple_packet):
        state.pcap_active = pcap_active
        writer = MagicMock()
        state.pcap_writer = writer
        state.hunt_mode = None
        state.current_channel = 6

        packet_handler(simple_packet)

        if should_write:
            writer.write.assert_called_once_with(simple_packet)
        else:
            assert not writer.write.called

    def test_pcap_writer_exception_handling(self, simple_packet):
        state.pcap_active = True
        writer = MagicMock()
        writer.write.side_effect = ValueError("writer closed")
        state.pcap_writer = writer
        state.hunt_mode = None
        state.current_channel = 6

        packet_handler(simple_packet)

    def test_pcap_writer_none(self, simple_packet):
        state.pcap_active = True
        state.pcap_writer = None
        state.hunt_mode = None
        state.current_channel = 6

        packet_handler(simple_packet)


class TestPacketCounterIncrement:
    @patch('handlers.pipeline.check_pcap_rotation')
    def test_counter_increment(self, mock_check_rotation, simple_packet):
        import handlers.pipeline as pipeline_mod

        state.pcap_active = True
        writer = MagicMock()
        state.pcap_writer = writer
        state.hunt_mode = None
        state.current_channel = 6

        pipeline_mod._pcap_pkt_count = 0
        for _ in range(5):
            packet_handler(simple_packet)

        assert pipeline_mod._pcap_pkt_count == 5

    @patch('handlers.pipeline.check_pcap_rotation')
    def test_rotation_check_at_threshold(self, mock_check_rotation, simple_packet):
        import handlers.pipeline as pipeline_mod
        from constants import PCAP_ROTATION_PACKET_THRESHOLD

        state.pcap_active = True
        writer = MagicMock()
        state.pcap_writer = writer
        state.hunt_mode = None
        state.current_channel = 6

        pipeline_mod._pcap_pkt_count = PCAP_ROTATION_PACKET_THRESHOLD - 1
        packet_handler(simple_packet)

        assert mock_check_rotation.call_count == 1

    def test_pcap_inactive_no_counter_increment(self, simple_packet):
        import handlers.pipeline as pipeline_mod

        state.pcap_active = False
        state.hunt_mode = None
        state.current_channel = 6

        pipeline_mod._pcap_pkt_count = 0
        packet_handler(simple_packet)

        assert pipeline_mod._pcap_pkt_count == 0


@pytest.mark.parametrize("packet_type,handler_name,subtype", [
    ("beacon", "handle_beacon", 8), ("probe_request", "handle_probe_request", 4),
    ("probe_response", "handle_probe_response", 5), ("deauth", "handle_deauth", 12)
])
class TestPacketDispatch:
    def test_dispatch_routing(self, packet_type, handler_name, subtype):
        from scapy.layers.dot11 import Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth

        layer_map = {
            "beacon": Dot11Beacon, "probe_request": Dot11ProbeReq,
            "probe_response": Dot11ProbeResp, "deauth": Dot11Deauth
        }

        pkt = types.SimpleNamespace(time=time.time(), dBm_AntSignal=-60)
        pkt.haslayer = lambda layer: layer == layer_map[packet_type]

        with patch(f'handlers.pipeline.{handler_name}') as mock_handler:
            state.pcap_active = False
            state.hunt_mode = None
            state.current_channel = 6

            packet_handler(pkt)
            mock_handler.assert_called_once_with(pkt)


class TestHuntModeTracking:
    def test_hunt_mode_inactive(self, dot11_packet):
        state.pcap_active = False
        state.current_channel = 6

        hunt_mode = MagicMock()
        hunt_mode.active = False
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"
        hunt_mode.target_device_type = "WIFI"
        hunt_mode.feed_rssi = MagicMock()
        state.hunt_mode = hunt_mode

        packet_handler(dot11_packet)
        hunt_mode.feed_rssi.assert_not_called()

    def test_hunt_mode_ignores_ble_targets(self, dot11_packet):
        state.pcap_active = False
        state.current_channel = 6

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"
        hunt_mode.target_device_type = "BLE"
        hunt_mode.feed_rssi = MagicMock()
        state.hunt_mode = hunt_mode

        packet_handler(dot11_packet)
        hunt_mode.feed_rssi.assert_not_called()

    def test_hunt_mode_exception_handling(self, dot11_packet):
        state.pcap_active = False
        state.current_channel = 6

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"
        hunt_mode.feed_rssi = MagicMock(side_effect=Exception("hunt mode error"))
        state.hunt_mode = hunt_mode

        packet_handler(dot11_packet)


class TestErrorHandling:
    def test_exception_caught(self, simple_packet):
        state.pcap_active = False
        state.hunt_mode = None
        state.current_channel = 6

        pkt = types.SimpleNamespace()
        pkt.time = time.time()
        pkt.haslayer = MagicMock(side_effect=Exception("test error"))

        packet_handler(pkt)

    def test_pcap_write_before_handler_exception(self, simple_packet):
        state.pcap_active = True
        writer = MagicMock()
        state.pcap_writer = writer
        state.hunt_mode = None
        state.current_channel = 6

        pkt = types.SimpleNamespace()
        pkt.time = time.time()
        pkt.haslayer = MagicMock(side_effect=Exception("handler error"))

        packet_handler(pkt)
        writer.write.assert_called_once_with(pkt)

    def test_diagnostics_total_increment(self, simple_packet):
        state.pcap_active = False
        state.hunt_mode = None
        state.current_channel = 6

        initial_total = _PACKET_DIAGNOSTICS["total"]
        packet_handler(simple_packet)

        assert _PACKET_DIAGNOSTICS["total"] == initial_total + 1

    def test_no_dot11_diagnostic(self, simple_packet):
        state.pcap_active = False
        state.hunt_mode = None
        state.current_channel = 6

        initial_count = _PACKET_DIAGNOSTICS["no_dot11"]
        packet_handler(simple_packet)

        assert _PACKET_DIAGNOSTICS["no_dot11"] == initial_count + 1
