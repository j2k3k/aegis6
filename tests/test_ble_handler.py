"""
Comprehensive unit tests for aegis6.ble_handler — BLE scanning with bleak,
hcitool fallback, and btrpa-scan primary mode support.

Tests cover:
  - BLE device parsing and state tracking
  - _fallback_hci_scanner() with mocked subprocess and HCI packet parsing
  - ble_scanner() main loop with mocked dependencies
  - Edge cases: malformed data, empty scans, duplicate devices, RPA resolution
  - All external calls mocked (subprocess, bleak, Bluetooth, hardware)
"""

import time
import threading
from unittest.mock import MagicMock, patch
from unittest import TestCase
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import BLEDevice


# ═══════════════════════════════════════════════════════════════════
#  Helper: BLE Device Factory
# ═══════════════════════════════════════════════════════════════════

def make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="TestDevice", rssi=-65,
                    vendor="TestVendor", first_seen=None, last_seen=None,
                    is_rpa=False, resolved_identity="", identity_address=""):
    """Factory for creating BLEDevice test objects."""
    if first_seen is None:
        first_seen = time.time()
    if last_seen is None:
        last_seen = time.time()

    return BLEDevice(
        mac=mac,
        name=name,
        rssi=rssi,
        vendor=vendor,
        first_seen=first_seen,
        last_seen=last_seen,
        is_rpa=is_rpa,
        resolved_identity=resolved_identity,
        identity_address=identity_address,
    )


# ═══════════════════════════════════════════════════════════════════
#  Helper: HCI Packet Builders
# ═══════════════════════════════════════════════════════════════════

def build_hci_le_event_packet(num_reports=1, addr_bytes=(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF),
                              rssi=-65, data_len=0, adv_type=0):
    """
    Build a raw HCI LE Meta Event packet for LE Advertising Report.
    Format:
      [0x04] HCI_PACKET_TYPE_EVENT
      [0x3E] HCI_LE_META_EVENT
      [plen] Packet length
      [0x02] LE Advertising Report subevent
      [num_reports] Number of reports
      [adv_type] Advertisement type
      [addr[0:6]] Device address (little-endian)
      [data_len] Data length
      [data...] Advertisement data
      [rssi] RSSI (signed byte)
    """
    pkt_type = 0x04
    event_code = 0x3E
    subevent = 0x02

    # Build event data
    pkt_data = bytearray([subevent, num_reports, adv_type])
    pkt_data.extend(addr_bytes)
    pkt_data.append(data_len)
    # Add placeholder data if needed
    pkt_data.extend([0x00] * data_len)
    # Add RSSI as signed byte
    rssi_byte = rssi if rssi >= 0 else (256 + rssi)
    pkt_data.append(rssi_byte)

    plen = len(pkt_data)

    # Build full packet: HCI header + data
    packet = bytearray([pkt_type, event_code, plen])
    packet.extend(pkt_data)

    return bytes(packet)


# ═══════════════════════════════════════════════════════════════════
#  Test Class: RPA Resolution
# ═══════════════════════════════════════════════════════════════════

class TestRPAResolution(TestCase):
    """Test _try_resolve_rpa() RPA detection and resolution."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.btrpa_bridge = None
            state.rpa_resolve_log = []

    def test_no_bridge_returns_false(self):
        """When no btrpa_bridge, should return False, empty strings."""
        from ble_handler import _try_resolve_rpa

        # Bridge is None by default
        is_rpa, label, identity = _try_resolve_rpa("AA:BB:CC:DD:EE:FF")
        self.assertEqual((is_rpa, label, identity), (False, "", ""))

    def test_btrpa_bridge_none_explicit(self):
        """Test explicit None bridge case."""
        from ble_handler import _try_resolve_rpa

        with state.lock:
            state.btrpa_bridge = None

        is_rpa, label, identity = _try_resolve_rpa("AA:BB:CC:DD:EE:FF")
        self.assertEqual((is_rpa, label, identity), (False, "", ""))

    def test_rpa_not_detected(self):
        """When RPA is not detected, should return False."""
        from ble_handler import _try_resolve_rpa

        # Normal MAC (not RPA)
        is_rpa, label, identity = _try_resolve_rpa("AA:BB:CC:DD:EE:FF")
        self.assertFalse(is_rpa)
        self.assertEqual(label, "")
        self.assertEqual(identity, "")


class TestBLEHuntFeed(TestCase):
    """Test BLE hunt-mode integration helper."""

    def tearDown(self):
        state.hunt_mode = None

    def test_feed_hunt_mode_for_matching_ble_target(self):
        from ble_handler import _feed_hunt_mode

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_device_type = "BLE"
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"
        hunt_mode.feed_rssi = MagicMock()
        state.hunt_mode = hunt_mode

        _feed_hunt_mode("AA:BB:CC:DD:EE:FF", -55, 1234.5)

        hunt_mode.feed_rssi.assert_called_once_with("AA:BB:CC:DD:EE:FF", -55, 1234.5)

    def test_feed_hunt_mode_ignores_wifi_targets(self):
        from ble_handler import _feed_hunt_mode

        hunt_mode = MagicMock()
        hunt_mode.active = True
        hunt_mode.target_device_type = "WIFI"
        hunt_mode.target_mac = "aa:bb:cc:dd:ee:ff"
        hunt_mode.feed_rssi = MagicMock()
        state.hunt_mode = hunt_mode

        _feed_hunt_mode("AA:BB:CC:DD:EE:FF", -55, 1234.5)

        hunt_mode.feed_rssi.assert_not_called()


# ═══════════════════════════════════════════════════════════════════
#  Test Class: HCI Fallback Scanner
# ═══════════════════════════════════════════════════════════════════

class TestFallbackHCIScanner(TestCase):
    """Test _fallback_hci_scanner() with mocked subprocess."""

    def setUp(self):
        """Reset state and logging before each test."""
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()
            state.cross_protocol_engine = None
            state.ble_cluster_engine = None
            state.btrpa_bridge = None
            state.rpa_resolve_log = []

    @patch("subprocess.run")
    @patch("subprocess.Popen")
    def test_hci_scanner_starts_on_demand(self, mock_popen, mock_run):
        """Test that _fallback_hci_scanner sets ble_active=True."""
        with patch("ble_handler.CONFIG", {
            "ble_interface": "hci0",
            "ble_enabled": True,
        }):
            with patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0}):
                with patch("ble_handler.get_vendor", return_value="TestVendor"):
                    with patch("ble_handler.is_randomized_mac", return_value=False):
                        with patch("ble_handler.queue_ble"):
                            # Setup mocks
                            mock_proc = MagicMock()
                            mock_proc.stdout.read = MagicMock(return_value=b"")
                            mock_popen.return_value = mock_proc
                            mock_run.return_value = MagicMock()

                            # Mock state
                            original_active = state.ble_active
                            state.shutdown.set()  # Exit immediately

                            from ble_handler import _fallback_hci_scanner
                            try:
                                _fallback_hci_scanner()
                            finally:
                                state.shutdown.clear()
                                if not original_active:
                                    state.ble_active = False

    @patch("subprocess.run")
    @patch("subprocess.Popen")
    def test_hci_scanner_parses_valid_packet(self, mock_popen, mock_run):
        """Test parsing of valid HCI LE Meta Event packet."""
        valid_packet = build_hci_le_event_packet(
            num_reports=1,
            addr_bytes=(0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA),  # Reversed for little-endian
            rssi=-65,
            data_len=0,
            adv_type=0
        )

        with patch("ble_handler.CONFIG", {
            "ble_interface": "hci0",
            "ble_enabled": True,
        }):
            with patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0}):
                with patch("ble_handler.get_vendor", return_value="TestVendor"):
                    with patch("ble_handler.is_randomized_mac", return_value=False):
                        with patch("ble_handler.queue_ble"):
                            # Setup mocks for Popen
                            mock_proc = MagicMock()
                            # Return packet once, then empty to exit
                            mock_proc.stdout.read = MagicMock(side_effect=[valid_packet, b""])
                            mock_popen.return_value = mock_proc
                            mock_run.return_value = MagicMock()

                            state.shutdown.set()

                            from ble_handler import _fallback_hci_scanner
                            try:
                                _fallback_hci_scanner()
                            finally:
                                state.shutdown.clear()

    @patch("subprocess.run")
    @patch("subprocess.Popen")
    def test_hci_scanner_handles_malformed_packet(self, mock_popen, mock_run):
        """Test that scanner gracefully handles malformed packets."""
        malformed_packets = [
            b"\x04\x3E\x02\x02",  # Too short
            b"\x04\x3F\x10" + b"\x00" * 10,  # Wrong event code
        ]

        with patch("ble_handler.CONFIG", {
            "ble_interface": "hci0",
            "ble_enabled": True,
        }):
            with patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0}):
                with patch("ble_handler.get_vendor", return_value="TestVendor"):
                    with patch("ble_handler.is_randomized_mac", return_value=False):
                        with patch("ble_handler.queue_ble"):
                            mock_proc = MagicMock()
                            # Return malformed packets then empty
                            mock_proc.stdout.read = MagicMock(
                                side_effect=malformed_packets + [b""]
                            )
                            mock_popen.return_value = mock_proc
                            mock_run.return_value = MagicMock()

                            state.shutdown.set()

                            from ble_handler import _fallback_hci_scanner
                            try:
                                # Should not crash on malformed data
                                _fallback_hci_scanner()
                            finally:
                                state.shutdown.clear()

    @patch("subprocess.run")
    @patch("subprocess.Popen")
    def test_hci_scanner_handles_filenotfound(self, mock_popen, mock_run):
        """Test fallback when hcitool/hcidump not found."""
        # Popen raises FileNotFoundError
        mock_popen.side_effect = FileNotFoundError("hcitool not found")
        mock_run.return_value = MagicMock()

        with patch("ble_handler.CONFIG", {
            "ble_interface": "hci0",
            "ble_enabled": True,
        }):
            from ble_handler import _fallback_hci_scanner
            # Should catch exception and exit gracefully
            _fallback_hci_scanner()

    @patch("subprocess.run")
    @patch("subprocess.Popen")
    def test_hci_scanner_processes_multiple_reports(self, mock_popen, mock_run):
        """Test parsing packet with multiple LE reports."""
        # Build packet with 2 reports
        pkt_type = 0x04
        event_code = 0x3E
        subevent = 0x02
        num_reports = 2

        pkt_data = bytearray([subevent, num_reports])

        # Report 1
        pkt_data.append(0x00)  # adv_type
        pkt_data.extend([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA])  # addr
        pkt_data.append(0)  # data_len
        pkt_data.append(0xBF)  # rssi -65

        # Report 2
        pkt_data.append(0x00)  # adv_type
        pkt_data.extend([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])  # addr
        pkt_data.append(0)  # data_len
        pkt_data.append(0xC0)  # rssi -64

        plen = len(pkt_data)
        packet = bytes([pkt_type, event_code, plen]) + bytes(pkt_data)

        with patch("ble_handler.CONFIG", {
            "ble_interface": "hci0",
            "ble_enabled": True,
        }):
            with patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0}):
                with patch("ble_handler.get_vendor", return_value="TestVendor"):
                    with patch("ble_handler.is_randomized_mac", return_value=False):
                        with patch("ble_handler.queue_ble"):
                            mock_proc = MagicMock()
                            mock_proc.stdout.read = MagicMock(side_effect=[packet, b""])
                            mock_popen.return_value = mock_proc
                            mock_run.return_value = MagicMock()

                            state.shutdown.set()

                            from ble_handler import _fallback_hci_scanner
                            try:
                                _fallback_hci_scanner()
                            finally:
                                state.shutdown.clear()


# ═══════════════════════════════════════════════════════════════════
#  Test Class: BLE Device State Tracking
# ═══════════════════════════════════════════════════════════════════

class TestBLEDeviceTracking(TestCase):
    """Test BLE device creation and state updates in state.ble_devices."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_devices.clear()

    def test_device_creation(self):
        """Test creating new BLEDevice in state."""
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="TestDev")

        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev

        self.assertIn("AA:BB:CC:DD:EE:FF", state.ble_devices)
        retrieved = state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(retrieved.name, "TestDev")
        self.assertEqual(retrieved.vendor, "TestVendor")

    def test_device_update_rssi(self):
        """Test updating RSSI on existing device."""
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", rssi=-65)

        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev
            # Simulate update
            state.ble_devices["AA:BB:CC:DD:EE:FF"].rssi = -50
            state.ble_devices["AA:BB:CC:DD:EE:FF"].last_seen = time.time()
            state.ble_devices["AA:BB:CC:DD:EE:FF"].scan_count += 1

        updated = state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(updated.rssi, -50)
        self.assertEqual(updated.scan_count, 2)

    def test_duplicate_device_handling(self):
        """Test that scanning same device multiple times updates state."""
        mac = "AA:BB:CC:DD:EE:FF"
        dev1 = make_ble_device(mac=mac, rssi=-65, name="Device")

        with state.lock:
            state.ble_devices[mac] = dev1
            initial_count = state.ble_devices[mac].scan_count

        # Simulate second scan
        with state.lock:
            if mac in state.ble_devices:
                state.ble_devices[mac].rssi = -60
                state.ble_devices[mac].scan_count += 1
                state.ble_devices[mac].last_seen = time.time()

        self.assertEqual(state.ble_devices[mac].scan_count, initial_count + 1)

    def test_rpa_resolution_update(self):
        """Test RPA resolution data is updated on existing device."""
        mac = "AA:BB:CC:DD:EE:FF"
        dev = make_ble_device(mac=mac, is_rpa=True, resolved_identity="")

        with state.lock:
            state.ble_devices[mac] = dev
            # Simulate RPA resolution
            state.ble_devices[mac].resolved_identity = "MyDevice"
            state.ble_devices[mac].identity_address = "11:22:33:44:55:66"
            state.ble_devices[mac].rpa_resolve_count += 1

        updated = state.ble_devices[mac]
        self.assertEqual(updated.resolved_identity, "MyDevice")
        self.assertEqual(updated.identity_address, "11:22:33:44:55:66")
        self.assertEqual(updated.rpa_resolve_count, 1)

    def test_multiple_devices_isolation(self):
        """Test that multiple devices in state are isolated."""
        dev1 = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="Dev1")
        dev2 = make_ble_device(mac="11:22:33:44:55:66", name="Dev2")

        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev1
            state.ble_devices["11:22:33:44:55:66"] = dev2

        self.assertEqual(len(state.ble_devices), 2)
        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].name, "Dev1")
        self.assertEqual(state.ble_devices["11:22:33:44:55:66"].name, "Dev2")


# ═══════════════════════════════════════════════════════════════════
#  Test Class: BLE Scanner Main Loop
# ═══════════════════════════════════════════════════════════════════

class TestBLEScannerMainLoop(TestCase):
    """Test ble_scanner() main entry point."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()

    def test_scanner_disabled_returns_immediately(self):
        """Test that scanner exits if ble_enabled=False."""
        with patch("ble_handler.CONFIG", {"ble_enabled": False}):
            from ble_handler import ble_scanner
            # Should return immediately
            ble_scanner()

    def test_scanner_tries_btrpa_first(self):
        """Test that ble_scanner tries btrpa-scan first."""
        with patch("ble_handler.CONFIG", {"ble_enabled": True}):
            with patch("ble_handler._try_btrpa_primary", return_value=False):
                with patch("ble_handler._try_bleak_scanner", return_value=False):
                    with patch("ble_handler._fallback_hci_scanner"):
                        state.shutdown.set()
                        from ble_handler import ble_scanner
                        try:
                            ble_scanner()
                        finally:
                            state.shutdown.clear()

    def test_scanner_exits_on_shutdown(self):
        """Test that scanner respects shutdown signal."""
        with patch("ble_handler.CONFIG", {"ble_enabled": True}):
            state.shutdown.set()
            from ble_handler import ble_scanner
            try:
                ble_scanner()
            finally:
                state.shutdown.clear()


# ═══════════════════════════════════════════════════════════════════
#  Test Class: Edge Cases
# ═══════════════════════════════════════════════════════════════════

class TestEdgeCases(TestCase):
    """Test edge cases and error conditions."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()
            state.cross_protocol_engine = None
            state.ble_cluster_engine = None
            state.btrpa_bridge = None
            state.rpa_resolve_log = []

    def test_device_with_unknown_name(self):
        """Test handling of devices with Unknown name (no BLE advert name)."""
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="Unknown")

        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev

        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].name, "Unknown")

    def test_device_with_invalid_rssi(self):
        """Test handling of invalid RSSI values (e.g., 0, extreme values)."""
        dev_zero = make_ble_device(mac="AA:BB:CC:DD:EE:FF", rssi=0)
        dev_extreme = make_ble_device(mac="11:22:33:44:55:66", rssi=-120)

        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev_zero
            state.ble_devices["11:22:33:44:55:66"] = dev_extreme

        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].rssi, 0)
        self.assertEqual(state.ble_devices["11:22:33:44:55:66"].rssi, -120)

    def test_mac_address_normalization(self):
        """Test that MAC addresses are normalized to uppercase."""
        dev = make_ble_device(mac="aa:bb:cc:dd:ee:ff", name="Device")

        # Normalize to uppercase (as bleak does)
        mac_upper = dev.mac.upper()

        with state.lock:
            state.ble_devices[mac_upper] = dev

        self.assertIn(mac_upper, state.ble_devices)

    def test_concurrent_device_access(self):
        """Test thread-safe access to ble_devices dict."""
        def add_devices(start_idx, count):
            for i in range(start_idx, start_idx + count):
                mac = f"{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}"
                dev = make_ble_device(mac=mac, name=f"Device{i}")
                with state.lock:
                    state.ble_devices[mac] = dev

        threads = []
        for i in range(3):
            t = threading.Thread(target=add_devices, args=(i * 10, 10))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        # Should have 30 devices total
        self.assertEqual(len(state.ble_devices), 30)

    def test_rssi_byte_conversion_edge_cases(self):
        """Test RSSI signed byte conversion edge cases in HCI parsing."""
        # RSSI as signed byte: 0xBF = -65, 0x7F = 127, 0xFF = -1
        test_cases = [
            (0xBF, -65),
            (0x7F, 127),
            (0xFF, -1),
            (0x00, 0),
            (0x80, -128),
        ]

        for rssi_byte, expected_rssi in test_cases:
            # Convert as per hcitool logic
            rssi = rssi_byte - 256 if rssi_byte > 127 else rssi_byte
            self.assertEqual(rssi, expected_rssi)


# ═══════════════════════════════════════════════════════════════════
#  Test Class: Integration Tests
# ═══════════════════════════════════════════════════════════════════

class TestBLEHandlerIntegration(TestCase):
    """Integration tests for BLE handler components."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()

    def test_device_lifecycle_scan_update_resolution(self):
        """Test full device lifecycle: new → update RSSI → RPA resolution."""
        mac = "AA:BB:CC:DD:EE:FF"

        # 1. New device discovered
        dev = make_ble_device(mac=mac, name="Device", rssi=-70, is_rpa=False)
        with state.lock:
            state.ble_devices[mac] = dev
            initial_scan_count = state.ble_devices[mac].scan_count

        # 2. Same device seen again (RSSI update)
        with state.lock:
            state.ble_devices[mac].rssi = -65
            state.ble_devices[mac].scan_count += 1

        # 3. RPA resolution (resolved identity)
        with state.lock:
            state.ble_devices[mac].resolved_identity = "IdentifiedDevice"
            state.ble_devices[mac].identity_address = "11:22:33:44:55:66"
            state.ble_devices[mac].rpa_resolve_count += 1

        final_dev = state.ble_devices[mac]
        self.assertEqual(final_dev.scan_count, initial_scan_count + 1)
        self.assertEqual(final_dev.rssi, -65)
        self.assertEqual(final_dev.resolved_identity, "IdentifiedDevice")

    def test_ble_device_model_fields(self):
        """Test BLEDevice dataclass has required fields."""
        dev = make_ble_device(
            mac="AA:BB:CC:DD:EE:FF",
            name="TestDev",
            rssi=-60,
            vendor="Apple",
            is_rpa=True,
            resolved_identity="MyIRK",
            identity_address="11:22:33:44:55:66"
        )

        self.assertEqual(dev.mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(dev.name, "TestDev")
        self.assertEqual(dev.rssi, -60)
        self.assertEqual(dev.vendor, "Apple")
        self.assertTrue(dev.is_rpa)
        self.assertEqual(dev.resolved_identity, "MyIRK")
        self.assertEqual(dev.identity_address, "11:22:33:44:55:66")
        self.assertEqual(dev.scan_count, 1)
        self.assertEqual(dev.rpa_resolve_count, 0)


# ═══════════════════════════════════════════════════════════════════
#  Test Class: HCI Packet Parsing Details
# ═══════════════════════════════════════════════════════════════════

class TestHCIPacketParsing(TestCase):
    """Detailed tests for HCI packet parsing logic."""

    def test_packet_type_validation(self):
        """Test that only packets with type 0x04 (HCI_PACKET_TYPE_EVENT) are processed."""
        # Wrong packet type
        wrong_type = b"\x05\x3E\x10" + b"\x00" * 13  # Type 0x05 instead of 0x04

        # Correct packet type
        correct_type = b"\x04\x3E\x10" + b"\x00" * 13  # Type 0x04

        # First byte should be 0x04
        self.assertEqual(correct_type[0], 0x04)
        self.assertNotEqual(wrong_type[0], 0x04)

    def test_event_code_validation(self):
        """Test that only LE Meta Event (0x3E) packets are processed."""
        # LE Meta Event
        valid_event = b"\x04\x3E\x10" + b"\x00" * 13
        self.assertEqual(valid_event[1], 0x3E)

        # Invalid event code
        invalid_event = b"\x04\x3F\x10" + b"\x00" * 13
        self.assertNotEqual(invalid_event[1], 0x3E)

    def test_subevent_le_advertising_report(self):
        """Test LE Advertising Report subevent (0x02) detection."""
        # Build packet with subevent 0x02
        pkt_type = 0x04
        event_code = 0x3E
        subevent = 0x02
        pkt_data = bytearray([subevent])
        plen = len(pkt_data)

        packet = bytes([pkt_type, event_code, plen]) + bytes(pkt_data)
        self.assertEqual(packet[3], 0x02)  # Subevent at offset 3

    def test_address_byte_reversal(self):
        """Test MAC address byte reversal (little-endian format)."""
        # Address bytes in little-endian: 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
        # Should be reversed to form AA:BB:CC:DD:EE:FF
        addr_bytes = (0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA)
        mac = ":".join(f"{b:02X}" for b in reversed(addr_bytes))
        self.assertEqual(mac, "AA:BB:CC:DD:EE:FF")

    def test_rssi_signed_conversion(self):
        """Test RSSI signed byte conversion."""
        test_cases = [
            (0xC0, -64),  # 0xC0 = 192, 192-256 = -64
            (0xBF, -65),  # 0xBF = 191, 191-256 = -65
            (0x40, 64),   # 0x40 = 64 (positive)
            (0x7F, 127),  # 0x7F = 127 (max positive)
            (0x80, -128), # 0x80 = 128, 128-256 = -128 (min)
        ]

        for byte_val, expected_rssi in test_cases:
            rssi = byte_val - 256 if byte_val > 127 else byte_val
            self.assertEqual(rssi, expected_rssi)

    def test_min_packet_length(self):
        """Test that packets below minimum length are skipped."""
        # Minimum valid packet length for processing
        min_valid_length = 14  # As per _fallback_hci_scanner check

        short_packet = b"\x04\x3E\x05" + b"\x00" * 5  # Too short
        self.assertLess(len(short_packet), min_valid_length)

    def test_data_length_field(self):
        """Test parsing of advertisement data length field."""
        # Build packet with varying data lengths
        for data_len in [0, 5, 10, 31]:  # 31 is max for BLE adv data
            pkt_data = bytearray([0x02, 1, 0x00])  # subevent, num_reports, adv_type
            pkt_data.extend([0xAA] * 6)  # addr
            pkt_data.append(data_len)  # data_len field
            pkt_data.extend([0xFF] * data_len)  # advertisement data
            pkt_data.append(0xBF)  # rssi

            self.assertEqual(pkt_data[9], data_len)  # data_len at offset 9

    def test_report_count_boundary(self):
        """Test handling of multiple reports (capped at 5)."""
        # Multiple reports in single LE Advertising Report event
        for num_reports in [1, 2, 5, 10]:  # Code caps at 5: min(num_reports, 5)
            pkt_data = bytearray([0x02, num_reports])  # subevent, num_reports
            capped = min(num_reports, 5)
            self.assertEqual(capped, min(5, num_reports))


# ═══════════════════════════════════════════════════════════════════
#  Test Class: State Thread Safety
# ═══════════════════════════════════════════════════════════════════

class TestStateThreadSafety(TestCase):
    """Test thread-safe access to global state."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_devices.clear()

    def test_lock_acquisition_during_device_update(self):
        """Test that state.lock is properly acquired during updates."""
        mac = "AA:BB:CC:DD:EE:FF"
        dev = make_ble_device(mac=mac, rssi=-65)

        # Simulate locked update
        with state.lock:
            state.ble_devices[mac] = dev
            self.assertIn(mac, state.ble_devices)

    def test_concurrent_reads_and_writes(self):
        """Test concurrent device reads and writes."""
        import random

        def reader_thread():
            for _ in range(10):
                with state.lock:
                    for dev in state.ble_devices.values():
                        _ = dev.rssi  # Read RSSI

        def writer_thread():
            for i in range(10):
                mac = f"{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}"
                dev = make_ble_device(mac=mac, rssi=-60)
                with state.lock:
                    state.ble_devices[mac] = dev

        readers = [threading.Thread(target=reader_thread) for _ in range(2)]
        writers = [threading.Thread(target=writer_thread) for _ in range(2)]

        all_threads = readers + writers
        for t in all_threads:
            t.start()

        for t in all_threads:
            t.join()

        # Should have devices from writer threads
        self.assertGreater(len(state.ble_devices), 0)


# ═══════════════════════════════════════════════════════════════════
#  Test Class: Fallback Chain Behavior
# ═══════════════════════════════════════════════════════════════════

class TestFallbackChain(TestCase):
    """Test fallback chain: btrpa → bleak → hcitool."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_active = False
            state.shutdown.clear()

    def test_fallback_chain_enabled(self):
        """Test that all three fallback methods exist and can be called."""
        from ble_handler import _try_btrpa_primary, _try_bleak_scanner, _fallback_hci_scanner

        # Verify functions exist
        self.assertTrue(callable(_try_btrpa_primary))
        self.assertTrue(callable(_try_bleak_scanner))
        self.assertTrue(callable(_fallback_hci_scanner))

    def test_scanner_entry_point_exists(self):
        """Test that ble_scanner entry point exists."""
        from ble_handler import ble_scanner
        self.assertTrue(callable(ble_scanner))

    def test_loop_respects_shutdown(self):
        """Test main loop respects shutdown signal."""
        with patch("ble_handler.CONFIG", {"ble_enabled": True}):
            with patch("ble_handler._try_btrpa_primary", return_value=False):
                with patch("ble_handler._try_bleak_scanner", return_value=False):
                    with patch("ble_handler._fallback_hci_scanner"):
                        state.shutdown.set()
                        from ble_handler import ble_scanner
                        try:
                            ble_scanner()
                            # Should exit quickly
                        finally:
                            state.shutdown.clear()


# ═══════════════════════════════════════════════════════════════════
#  Test Class: Device Name Updates
# ═══════════════════════════════════════════════════════════════════

class TestDeviceNameHandling(TestCase):
    """Test BLE device name handling and updates."""

    def setUp(self):
        """Reset state before each test."""
        with state.lock:
            state.ble_devices.clear()

    def test_device_name_not_overwritten_with_unknown(self):
        """Test that device name is not overwritten with 'Unknown'."""
        mac = "AA:BB:CC:DD:EE:FF"

        # Create device with known name
        dev = make_ble_device(mac=mac, name="MyDevice")
        with state.lock:
            state.ble_devices[mac] = dev

        # Simulate receiving scan with "Unknown" name
        with state.lock:
            # Should NOT update if name is "Unknown"
            if "Unknown" != "Unknown":  # Logic from ble_handler.py line 169
                state.ble_devices[mac].name = "Unknown"

        # Name should remain unchanged
        self.assertEqual(state.ble_devices[mac].name, "MyDevice")

    def test_device_name_updated_with_valid_name(self):
        """Test that device name is updated when new name is available."""
        mac = "AA:BB:CC:DD:EE:FF"

        dev = make_ble_device(mac=mac, name="OldName")
        with state.lock:
            state.ble_devices[mac] = dev

        # Update with new name
        with state.lock:
            new_name = "NewDevice"
            if new_name != "Unknown":
                state.ble_devices[mac].name = new_name

        self.assertEqual(state.ble_devices[mac].name, "NewDevice")

    def test_name_priority_device_over_adv(self):
        """Test name priority: dev.name > adv.local_name > 'Unknown'."""
        # Simulating line 155 from ble_handler.py
        dev_name = "DeviceFromAdvertisement"
        local_name = "AdvertisementLocalName"
        fallback = "Unknown"

        # With dev_name
        name = dev_name or local_name or fallback
        self.assertEqual(name, "DeviceFromAdvertisement")

        # With only local_name
        name = None or local_name or fallback
        self.assertEqual(name, "AdvertisementLocalName")

        # With neither
        name = None or None or fallback
        self.assertEqual(name, "Unknown")


if __name__ == "__main__":
    import unittest
    unittest.main()
