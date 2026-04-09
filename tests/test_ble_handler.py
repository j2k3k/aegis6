"""BLE handler tests — scanning, device state, HCI parsing."""

import time
import threading
from unittest.mock import MagicMock, patch
from unittest import TestCase


from state import state
from models import BLEDevice


def make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="TestDevice", rssi=-65,
                    vendor="TestVendor", is_rpa=False, resolved_identity="",
                    identity_address=""):
    """Create test BLEDevice."""
    t = time.time()
    return BLEDevice(mac=mac, name=name, rssi=rssi, vendor=vendor,
                     first_seen=t, last_seen=t, is_rpa=is_rpa,
                     resolved_identity=resolved_identity,
                     identity_address=identity_address)


def build_hci_packet(num_reports=1, addr=(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF),
                     rssi=-65, data_len=0):
    """Build HCI LE Meta Event packet."""
    pkt_data = bytearray([0x02, num_reports, 0x00])
    pkt_data.extend(addr)
    pkt_data.append(data_len)
    pkt_data.extend([0x00] * data_len)
    pkt_data.append(rssi if rssi >= 0 else (256 + rssi))
    return bytes([0x04, 0x3E, len(pkt_data)]) + bytes(pkt_data)


class TestRPAAndHunt(TestCase):
    """RPA and hunt mode integration."""

    def setUp(self):
        with state.lock:
            state.btrpa_bridge = None
            state.rpa_resolve_log = []
            state.hunt_mode = None

    def test_rpa_no_bridge(self):
        from ble_handler import _try_resolve_rpa
        is_rpa, label, identity = _try_resolve_rpa("AA:BB:CC:DD:EE:FF")
        self.assertEqual((is_rpa, label, identity), (False, "", ""))

    def test_hunt_mode_ble(self):
        from ble_handler import _feed_hunt_mode
        hunt_mode = MagicMock(active=True, target_device_type="BLE",
                              target_mac="aa:bb:cc:dd:ee:ff")
        state.hunt_mode = hunt_mode
        _feed_hunt_mode("AA:BB:CC:DD:EE:FF", -55, 1234.5)
        hunt_mode.feed_rssi.assert_called_once()

    def test_hunt_mode_ignores_wifi(self):
        from ble_handler import _feed_hunt_mode
        hunt_mode = MagicMock(active=True, target_device_type="WIFI")
        state.hunt_mode = hunt_mode
        _feed_hunt_mode("AA:BB:CC:DD:EE:FF", -55, 1234.5)
        hunt_mode.feed_rssi.assert_not_called()


class TestHCIScanner(TestCase):
    """HCI fallback scanner tests."""

    def setUp(self):
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()
            state.cross_protocol_engine = None
            state.ble_cluster_engine = None
            state.btrpa_bridge = None

    def _setup_scanner_mocks(self, mock_popen, read_returns):
        mock_proc = MagicMock()
        mock_proc.stdout.read = MagicMock(side_effect=read_returns)
        mock_popen.return_value = mock_proc

    @patch("ble_handler.queue_ble")
    @patch("ble_handler.is_randomized_mac", return_value=False)
    @patch("ble_handler.get_vendor", return_value="TestVendor")
    @patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0})
    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_basic(self, mock_run, mock_popen, mock_gps, mock_vendor, mock_rnd, mock_queue):
        with patch("ble_handler.CONFIG", {"ble_interface": "hci0", "ble_enabled": True}):
            self._setup_scanner_mocks(mock_popen, [b""])
            state.shutdown.set()
            from ble_handler import _fallback_hci_scanner
            try:
                _fallback_hci_scanner()
            finally:
                state.shutdown.clear()

    @patch("ble_handler.queue_ble")
    @patch("ble_handler.is_randomized_mac", return_value=False)
    @patch("ble_handler.get_vendor", return_value="TestVendor")
    @patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0})
    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_valid_packet(self, mock_run, mock_popen, mock_gps, mock_vendor,
                          mock_rnd, mock_queue):
        with patch("ble_handler.CONFIG", {"ble_interface": "hci0", "ble_enabled": True}):
            pkt = build_hci_packet(addr=(0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA))
            self._setup_scanner_mocks(mock_popen, [pkt, b""])
            state.shutdown.set()
            from ble_handler import _fallback_hci_scanner
            try:
                _fallback_hci_scanner()
            finally:
                state.shutdown.clear()

    @patch("ble_handler.queue_ble")
    @patch("ble_handler.is_randomized_mac", return_value=False)
    @patch("ble_handler.get_vendor", return_value="TestVendor")
    @patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0})
    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_malformed(self, mock_run, mock_popen, mock_gps, mock_vendor, mock_rnd, mock_queue):
        with patch("ble_handler.CONFIG", {"ble_interface": "hci0", "ble_enabled": True}):
            malformed = [b"\x04\x3E\x02\x02", b"\x04\x3F\x10" + b"\x00" * 10]
            self._setup_scanner_mocks(mock_popen, malformed + [b""])
            state.shutdown.set()
            from ble_handler import _fallback_hci_scanner
            try:
                _fallback_hci_scanner()
            finally:
                state.shutdown.clear()

    @patch("ble_handler.queue_ble")
    @patch("ble_handler.is_randomized_mac", return_value=False)
    @patch("ble_handler.get_vendor", return_value="TestVendor")
    @patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0})
    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_filenotfound(self, mock_run, mock_popen, mock_gps, mock_vendor, mock_rnd, mock_queue):
        with patch("ble_handler.CONFIG", {"ble_interface": "hci0", "ble_enabled": True}):
            mock_popen.side_effect = FileNotFoundError("hcitool not found")
            from ble_handler import _fallback_hci_scanner
            _fallback_hci_scanner()

    @patch("ble_handler.queue_ble")
    @patch("ble_handler.is_randomized_mac", return_value=False)
    @patch("ble_handler.get_vendor", return_value="TestVendor")
    @patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0})
    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_multiple_reports(self, mock_run, mock_popen, mock_gps, mock_vendor, mock_rnd, mock_queue):
        with patch("ble_handler.CONFIG", {"ble_interface": "hci0", "ble_enabled": True}):
            pkt_data = bytearray([0x02, 2, 0x00])
            pkt_data.extend([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA])
            pkt_data.extend([0, 0xBF])
            pkt_data.extend([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
            pkt_data.extend([0, 0xC0])
            pkt = bytes([0x04, 0x3E, len(pkt_data)]) + bytes(pkt_data)
            self._setup_scanner_mocks(mock_popen, [pkt, b""])
            state.shutdown.set()
            from ble_handler import _fallback_hci_scanner
            try:
                _fallback_hci_scanner()
            finally:
                state.shutdown.clear()


class TestDeviceTracking(TestCase):
    """Device creation and updates."""

    def setUp(self):
        with state.lock:
            state.ble_devices.clear()

    def test_device_crud(self):
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="TestDev")
        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev
        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].name, "TestDev")

    def test_device_update(self):
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", rssi=-65)
        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev
            initial = state.ble_devices["AA:BB:CC:DD:EE:FF"].scan_count
            state.ble_devices["AA:BB:CC:DD:EE:FF"].rssi = -50
            state.ble_devices["AA:BB:CC:DD:EE:FF"].scan_count += 1
        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].rssi, -50)
        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].scan_count, initial + 1)

    def test_rpa_resolution(self):
        mac = "AA:BB:CC:DD:EE:FF"
        dev = make_ble_device(mac=mac, is_rpa=True)
        with state.lock:
            state.ble_devices[mac] = dev
            state.ble_devices[mac].resolved_identity = "MyDevice"
            state.ble_devices[mac].identity_address = "11:22:33:44:55:66"
            state.ble_devices[mac].rpa_resolve_count += 1
        updated = state.ble_devices[mac]
        self.assertEqual(updated.resolved_identity, "MyDevice")
        self.assertEqual(updated.rpa_resolve_count, 1)

    def test_multiple_devices(self):
        dev1 = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="Dev1")
        dev2 = make_ble_device(mac="11:22:33:44:55:66", name="Dev2")
        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev1
            state.ble_devices["11:22:33:44:55:66"] = dev2
        self.assertEqual(len(state.ble_devices), 2)


class TestBLEScanner(TestCase):
    """Scanner entry point and main loop."""

    def setUp(self):
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()

    def test_scanner_disabled(self):
        with patch("ble_handler.CONFIG", {"ble_enabled": False}):
            from ble_handler import ble_scanner
            ble_scanner()

    def test_scanner_tries_fallbacks(self):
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

    def test_scanner_respects_shutdown(self):
        with patch("ble_handler.CONFIG", {"ble_enabled": True}):
            state.shutdown.set()
            from ble_handler import ble_scanner
            try:
                ble_scanner()
            finally:
                state.shutdown.clear()


class TestEdgeCases(TestCase):
    """Edge cases and error conditions."""

    def setUp(self):
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()

    def test_unknown_name(self):
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="Unknown")
        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev
        self.assertEqual(state.ble_devices["AA:BB:CC:DD:EE:FF"].name, "Unknown")

    def test_rssi_values(self):
        for rssi_val in [0, -65, -120, 127]:
            dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", rssi=rssi_val)
            self.assertEqual(dev.rssi, rssi_val)

    def test_concurrent_access(self):
        def add_devices(start_idx, count):
            for i in range(start_idx, start_idx + count):
                mac = f"{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}"
                dev = make_ble_device(mac=mac)
                with state.lock:
                    state.ble_devices[mac] = dev

        threads = [threading.Thread(target=add_devices, args=(i * 10, 10)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(state.ble_devices), 30)

    def test_name_handling(self):
        cases = [("DevName", "LocalName", "DevName"),
                 (None, "LocalName", "LocalName"),
                 (None, None, "Unknown")]
        for dev_name, local_name, expected in cases:
            name = dev_name or local_name or "Unknown"
            self.assertEqual(name, expected)


class TestIntegration(TestCase):
    """Integration and lifecycle tests."""

    def setUp(self):
        with state.lock:
            state.ble_devices.clear()
            state.ble_active = False
            state.shutdown.clear()

    def test_device_lifecycle(self):
        mac = "AA:BB:CC:DD:EE:FF"
        dev = make_ble_device(mac=mac, name="Device", rssi=-70)
        with state.lock:
            state.ble_devices[mac] = dev
            initial_count = state.ble_devices[mac].scan_count
            state.ble_devices[mac].rssi = -65
            state.ble_devices[mac].scan_count += 1
            state.ble_devices[mac].resolved_identity = "IdentifiedDevice"
        final_dev = state.ble_devices[mac]
        self.assertEqual(final_dev.scan_count, initial_count + 1)
        self.assertEqual(final_dev.rssi, -65)

    def test_device_model(self):
        dev = make_ble_device(mac="AA:BB:CC:DD:EE:FF", name="TestDev", rssi=-60,
                              vendor="Apple", is_rpa=True,
                              resolved_identity="MyIRK", identity_address="11:22:33:44:55:66")
        self.assertEqual(dev.mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(dev.name, "TestDev")
        self.assertEqual(dev.rssi, -60)
        self.assertEqual(dev.vendor, "Apple")
        self.assertTrue(dev.is_rpa)


class TestHCIParsing(TestCase):
    """HCI packet parsing logic."""

    def test_rssi_signed_conversion(self):
        cases = [(0xC0, -64), (0xBF, -65), (0x40, 64), (0x7F, 127), (0x80, -128)]
        for byte_val, expected in cases:
            rssi = byte_val - 256 if byte_val > 127 else byte_val
            self.assertEqual(rssi, expected)

    def test_mac_byte_reversal(self):
        addr = (0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA)
        mac = ":".join(f"{b:02X}" for b in reversed(addr))
        self.assertEqual(mac, "AA:BB:CC:DD:EE:FF")


class TestThreadSafety(TestCase):
    """Thread-safe state operations."""

    def setUp(self):
        with state.lock:
            state.ble_devices.clear()

    def test_lock_during_update(self):
        mac = "AA:BB:CC:DD:EE:FF"
        dev = make_ble_device(mac=mac)
        with state.lock:
            state.ble_devices[mac] = dev
            self.assertIn(mac, state.ble_devices)

    def test_concurrent_rw(self):
        def reader():
            for _ in range(10):
                with state.lock:
                    for dev in state.ble_devices.values():
                        _ = dev.rssi

        def writer():
            for i in range(10):
                mac = f"{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}:{i:02X}"
                dev = make_ble_device(mac=mac)
                with state.lock:
                    state.ble_devices[mac] = dev

        threads = [threading.Thread(target=reader) for _ in range(2)] + \
                  [threading.Thread(target=writer) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertGreater(len(state.ble_devices), 0)


if __name__ == "__main__":
    import unittest
    unittest.main()
