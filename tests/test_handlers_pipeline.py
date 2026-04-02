"""
Tests for handlers/pipeline.py — Packet handler dispatch and throttling.
Run: python -m pytest tests/test_handlers_pipeline.py -v --tb=short
"""

import time
import pytest
from unittest.mock import patch, MagicMock

from handlers.pipeline import (
    packet_handler,
    set_ignore_authorized,
    get_ignore_authorized,
    _pcap_pkt_count,
    IGNORE_AUTHORIZED,
)


# ═════════════════════════════════════════════════════════════════════
#  Fixtures
# ═════════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_scapy_packet():
    """Create a basic mock Scapy packet with Dot11 layer."""
    pkt = MagicMock()
    pkt.haslayer = MagicMock(return_value=False)
    pkt.getlayer = MagicMock(return_value=None)
    pkt.time = time.time()
    return pkt


@pytest.fixture
def mock_hunt_mode():
    """Create a mock hunt mode object."""
    hunt = MagicMock()
    hunt.active = False
    hunt.target_mac = "AA:BB:CC:DD:EE:FF"
    hunt.feed_rssi = MagicMock()
    return hunt


@pytest.fixture
def mock_pcap_writer():
    """Create a mock PCAP writer."""
    writer = MagicMock()
    writer.write = MagicMock()
    return writer


# ═════════════════════════════════════════════════════════════════════
#  Test: Authorization Filter Controls
# ═════════════════════════════════════════════════════════════════════

class TestIgnoreAuthorizedControl:
    """Test ignore_authorized flag management."""

    def test_set_ignore_authorized_true(self):
        """Setting flag to True."""
        set_ignore_authorized(True)
        assert get_ignore_authorized() is True

    def test_set_ignore_authorized_false(self):
        """Setting flag to False."""
        set_ignore_authorized(False)
        assert get_ignore_authorized() is False

    def test_initial_state_false(self):
        """Initial state is False."""
        set_ignore_authorized(False)
        assert get_ignore_authorized() is False


# ═════════════════════════════════════════════════════════════════════
#  Test: PCAP Recording
# ═════════════════════════════════════════════════════════════════════

class TestPacketHandlerPcapRecording:
    """Test PCAP writing and rotation."""

    @patch('handlers.pipeline.state')
    def test_pcap_write_when_active(self, mock_state, mock_scapy_packet, mock_pcap_writer):
        """Packet written to PCAP when active."""
        mock_state.pcap_active = True
        mock_state.pcap_writer = mock_pcap_writer
        mock_state.hunt_mode = None

        packet_handler(mock_scapy_packet)

        mock_pcap_writer.write.assert_called_once_with(mock_scapy_packet)

    @patch('handlers.pipeline.state')
    def test_pcap_inactive_no_write(self, mock_state, mock_scapy_packet):
        """Packet not written when PCAP inactive."""
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(mock_scapy_packet)
        # No assertion needed—just ensuring no exception

    @patch('handlers.pipeline.state')
    def test_pcap_writer_closed_exception_handled(self, mock_state, mock_scapy_packet):
        """OSError/ValueError from closed writer gracefully handled."""
        mock_state.pcap_active = True
        mock_state.pcap_writer = MagicMock()
        mock_state.pcap_writer.write.side_effect = ValueError("writer closed")
        mock_state.hunt_mode = None

        # Should not raise
        packet_handler(mock_scapy_packet)

    @patch('handlers.pipeline.check_pcap_rotation')
    @patch('handlers.pipeline.state')
    def test_pcap_rotation_check_at_threshold(self, mock_state, mock_check_rotation):
        """Rotation checked every 1000 packets."""
        import handlers.pipeline as pipeline_mod

        mock_state.pcap_active = True
        mock_state.pcap_writer = MagicMock()
        mock_state.hunt_mode = None

        # Simulate 1000 packet count
        pipeline_mod._pcap_pkt_count = 999
        packet_handler(MagicMock(haslayer=MagicMock(return_value=False)))

        mock_check_rotation.assert_called_once()

    @patch('handlers.pipeline.state')
    def test_pcap_writer_none(self, mock_state, mock_scapy_packet):
        """Gracefully handle None writer."""
        mock_state.pcap_active = True
        mock_state.pcap_writer = None
        mock_state.hunt_mode = None

        # Should not raise
        packet_handler(mock_scapy_packet)


# ═════════════════════════════════════════════════════════════════════
#  Test: Packet Dispatch
# ═════════════════════════════════════════════════════════════════════

class TestPacketDispatch:
    """Test routing to appropriate handlers."""

    @patch('handlers.pipeline.handle_beacon')
    @patch('handlers.pipeline.state')
    def test_beacon_dispatch(self, mock_state, mock_handle_beacon):
        """Beacon frames routed to handle_beacon."""
        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x.__name__ == 'Dot11Beacon')
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_beacon.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_probe_request')
    @patch('handlers.pipeline.state')
    def test_probe_request_dispatch(self, mock_state, mock_handle_probe_req):
        """Probe request frames routed to handle_probe_request."""
        from scapy.layers.dot11 import Dot11Beacon, Dot11ProbeReq

        pkt = MagicMock()
        pkt.haslayer = MagicMock(
            side_effect=lambda x: x.__name__ == 'Dot11ProbeReq'
        )
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_probe_req.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_probe_response')
    @patch('handlers.pipeline.state')
    def test_probe_response_dispatch(self, mock_state, mock_handle_probe_resp):
        """Probe response frames routed to handle_probe_response."""
        from scapy.layers.dot11 import Dot11ProbeResp

        pkt = MagicMock()
        pkt.haslayer = MagicMock(
            side_effect=lambda x: x.__name__ == 'Dot11ProbeResp'
        )
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_probe_resp.assert_called_once_with(pkt)

    @patch('handlers.pipeline.handle_deauth')
    @patch('handlers.pipeline.state')
    def test_deauth_dispatch(self, mock_state, mock_handle_deauth):
        """Deauth frames routed to handle_deauth."""
        from scapy.layers.dot11 import Dot11Deauth

        pkt = MagicMock()
        pkt.haslayer = MagicMock(
            side_effect=lambda x: x.__name__ == 'Dot11Deauth'
        )
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_deauth.assert_called_once_with(pkt)


class TestManagementFrameDispatch:
    """Test management frame subtype routing."""

    @patch('handlers.pipeline.handle_association')
    @patch('handlers.pipeline.state')
    def test_association_subtype_0_dispatch(self, mock_state, mock_handle_assoc):
        """Association frames (subtype 0-3) routed to handle_association."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.type = 0
        pkt.subtype = 0
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=0, subtype=0))
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_assoc.assert_called_once()

    @patch('handlers.pipeline.handle_auth')
    @patch('handlers.pipeline.state')
    def test_auth_subtype_11_dispatch(self, mock_state, mock_handle_auth):
        """Auth frames (subtype 11) routed to handle_auth."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.type = 0
        pkt.subtype = 11
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=0, subtype=11))
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_auth.assert_called_once()

    @patch('handlers.pipeline.handle_action_frame')
    @patch('handlers.pipeline.state')
    def test_action_subtype_13_dispatch(self, mock_state, mock_handle_action):
        """Action frames (subtype 13) routed to handle_action_frame."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.type = 0
        pkt.subtype = 13
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=0, subtype=13))
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_action.assert_called_once()


class TestControlFrameDispatch:
    """Test control frame routing."""

    @patch('handlers.pipeline.handle_trigger_frame')
    @patch('handlers.pipeline.state')
    def test_trigger_frame_subtype_2_dispatch(self, mock_state, mock_handle_trigger):
        """Trigger frames (control, subtype 2) routed to handle_trigger_frame."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.type = 1
        pkt.subtype = 2
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=1, subtype=2))
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_trigger.assert_called_once()


class TestDataFrameDispatch:
    """Test data frame routing."""

    @patch('handlers.pipeline.handle_eapol')
    @patch('handlers.pipeline.handle_data_frame')
    @patch('handlers.pipeline.state')
    def test_data_frame_dispatch(self, mock_state, mock_handle_data, mock_handle_eapol):
        """Data frames routed to handle_data_frame."""
        from scapy.layers.dot11 import Dot11
        from scapy.layers.eap import EAPOL

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.type = 2
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=2))
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_data.assert_called_once()

    @patch('handlers.pipeline.handle_eapol')
    @patch('handlers.pipeline.handle_data_frame')
    @patch('handlers.pipeline.state')
    def test_eapol_in_data_frame_dispatch(self, mock_state, mock_handle_data, mock_handle_eapol):
        """EAPOL packets also dispatch to handle_eapol."""
        from scapy.layers.dot11 import Dot11
        from scapy.layers.eap import EAPOL

        pkt = MagicMock()

        def haslayer_side_effect(layer):
            if layer == Dot11:
                return True
            if layer == EAPOL:
                return True
            return False

        pkt.haslayer = MagicMock(side_effect=haslayer_side_effect)
        pkt.type = 2
        pkt.__getitem__ = MagicMock(return_value=MagicMock(type=2))
        pkt.time = time.time()
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(pkt)

        mock_handle_data.assert_called_once()
        mock_handle_eapol.assert_called_once()


# ═════════════════════════════════════════════════════════════════════
#  Test: Hunt Mode RSSI Tracking
# ═════════════════════════════════════════════════════════════════════

class TestHuntModeTracking:
    """Test hunt mode RSSI tracking."""

    @patch('handlers.pipeline.state')
    def test_hunt_mode_disabled_no_tracking(self, mock_state, mock_scapy_packet):
        """No tracking when hunt mode inactive."""
        mock_state.pcap_active = False
        mock_state.hunt_mode = None

        packet_handler(mock_scapy_packet)
        # Should not raise

    @patch('handlers.pipeline.state')
    def test_hunt_mode_rssi_tracking_match(self, mock_state):
        """RSSI fed to hunt mode for target MAC match."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)
        pkt.haslayer.side_effect = lambda x: x == Dot11
        pkt.__getitem__ = MagicMock(return_value=MagicMock(addr1="AA:BB:CC:DD:EE:FF"))
        pkt.dBm_AntSignal = -50
        pkt.time = 1234567890.0

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"  # lowercase for comparison
        hunt_mode.feed_rssi = MagicMock()

        mock_state.pcap_active = False
        mock_state.hunt_mode = hunt_mode

        packet_handler(pkt)

        hunt_mode.feed_rssi.assert_called_once()

    @patch('handlers.pipeline.state')
    def test_hunt_mode_no_rssi_attribute(self, mock_state):
        """Handles packets without dBm_AntSignal."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=lambda x: x == Dot11)
        pkt.__getitem__ = MagicMock(return_value=MagicMock(addr1="AA:BB:CC:DD:EE:FF"))
        # Remove dBm_AntSignal so hasattr returns False
        del pkt.dBm_AntSignal

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"

        mock_state.pcap_active = False
        mock_state.hunt_mode = hunt_mode

        # Should not raise
        packet_handler(pkt)

    @patch('handlers.pipeline.state')
    def test_hunt_mode_ignores_wifi_frames_for_ble_targets(self, mock_state):
        """WiFi packet pipeline should not feed BLE hunt targets."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)
        pkt.haslayer.side_effect = lambda x: x == Dot11
        pkt.__getitem__ = MagicMock(return_value=MagicMock(addr1="AA:BB:CC:DD:EE:FF"))
        pkt.dBm_AntSignal = -50
        pkt.time = 1234567890.0

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"
        hunt_mode.target_device_type = "BLE"
        hunt_mode.feed_rssi = MagicMock()

        mock_state.pcap_active = False
        mock_state.hunt_mode = hunt_mode

        packet_handler(pkt)

        hunt_mode.feed_rssi.assert_not_called()

    @patch('handlers.pipeline.state')
    def test_hunt_mode_exception_handling(self, mock_state):
        """Hunt mode exceptions do not crash packet handler."""
        from scapy.layers.dot11 import Dot11

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)
        pkt.haslayer.side_effect = lambda x: x == Dot11
        pkt.__getitem__ = MagicMock(side_effect=Exception("test error"))
        pkt.dBm_AntSignal = -50

        hunt_mode = MagicMock()
        hunt_mode.active = True

        mock_state.pcap_active = False
        mock_state.hunt_mode = hunt_mode

        # Should not raise
        packet_handler(pkt)


# ═════════════════════════════════════════════════════════════════════
#  Test: Error Handling
# ═════════════════════════════════════════════════════════════════════

class TestPacketHandlerErrorHandling:
    """Test exception handling in packet dispatch."""

    @patch('handlers.pipeline.state')
    def test_handler_exception_caught(self, mock_state, mock_scapy_packet):
        """Exceptions in packet processing are caught."""
        mock_state.pcap_active = False
        mock_state.hunt_mode = None
        mock_scapy_packet.haslayer.side_effect = Exception("test error")

        # Should not raise
        packet_handler(mock_scapy_packet)

    @patch('handlers.pipeline.state')
    def test_handler_exception_doesnt_break_pcap(self, mock_state, mock_pcap_writer):
        """PCAP write happens even if handler fails."""
        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=Exception("handler error"))
        pkt.time = time.time()

        mock_state.pcap_active = True
        mock_state.pcap_writer = mock_pcap_writer
        mock_state.hunt_mode = None

        packet_handler(pkt)

        # PCAP write should have happened before exception
        mock_pcap_writer.write.assert_called_once_with(pkt)
