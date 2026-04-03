"""
Comprehensive unit tests for hardware_detect.py

Tests all 10 public functions:
  - detect_wifi_adapters()
  - detect_ble_interfaces()
  - detect_gps_device()
  - get_hardware_status()
  - start_monitor_mode()
  - start_ble()
  - get_antenna_profiles()
  - set_antenna_profile()
  - get_active_antenna()
  - run_auto_setup()

All subprocess calls, file system access, and hardware checks are mocked.

Run: python -m pytest tests/test_hardware_detect.py -v --tb=short
"""

import sys
import os
import unittest
import subprocess
from unittest.mock import patch, MagicMock, mock_open

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import DEFAULTS
from config_schema import TypedConfig


def _mock_typed_config(overrides):
    """Return a typed_config callable that merges overrides with DEFAULTS."""
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


from hardware_detect import (
    detect_wifi_adapters,
    detect_ble_interfaces,
    detect_gps_device,
    get_hardware_status,
    start_monitor_mode,
    start_ble,
    get_antenna_profiles,
    set_antenna_profile,
    get_active_antenna,
    run_auto_setup,
)


# ═══════════════════════════════════════════════════════════════════
#  Test: detect_wifi_adapters()
# ═══════════════════════════════════════════════════════════════════


class TestDetectWifiAdapters(unittest.TestCase):
    """Test WiFi adapter detection with USB ID and driver matching."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    @patch("hardware_detect.os.path.exists")
    @patch("hardware_detect._get_usb_id")
    @patch("hardware_detect._get_phy_for_iface")
    @patch("hardware_detect._get_iface_mode")
    @patch("hardware_detect._get_iface_mac")
    @patch("hardware_detect._get_driver")
    @patch("hardware_detect._supports_monitor")
    @patch("hardware_detect._supports_6ghz")
    def test_detect_wifi_adapters_with_usb_id_match(
        self,
        mock_6ghz,
        mock_monitor,
        mock_driver,
        mock_mac,
        mock_mode,
        mock_phy,
        mock_usb_id,
        mock_exists,
        mock_listdir,
    ):
        """Test detection of known USB adapter (ALFA AWUS036AXML)."""
        # Setup mocks
        mock_listdir.return_value = ["wlan0"]
        mock_exists.side_effect = lambda path: "phy80211" in path or "wireless" in path
        mock_usb_id.return_value = ("0e8d", "7961")  # ALFA AWUS036AXML
        mock_phy.return_value = "phy0"
        mock_mode.return_value = "managed"
        mock_mac.return_value = "AA:BB:CC:DD:EE:FF"
        mock_driver.return_value = "mt7921au"
        mock_monitor.return_value = True
        mock_6ghz.return_value = True

        result = detect_wifi_adapters()

        # Assertions
        self.assertEqual(len(result), 1)
        adapter = result[0]
        self.assertEqual(adapter["interface"], "wlan0")
        self.assertEqual(adapter["usb_vid"], "0e8d")
        self.assertEqual(adapter["usb_pid"], "7961")
        self.assertTrue(adapter["wifi6e"])
        self.assertTrue(adapter["supports_monitor"])
        self.assertEqual(adapter["chipset_name"], "ALFA AWUS036AXML")
        self.assertTrue(adapter["recommended"])  # Should score >= 15

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    @patch("hardware_detect.os.path.exists")
    @patch("hardware_detect._get_usb_id")
    @patch("hardware_detect._get_phy_for_iface")
    @patch("hardware_detect._get_iface_mode")
    @patch("hardware_detect._get_iface_mac")
    @patch("hardware_detect._get_driver")
    @patch("hardware_detect._supports_monitor")
    @patch("hardware_detect._supports_6ghz")
    def test_detect_wifi_adapters_driver_fallback(
        self,
        mock_6ghz,
        mock_monitor,
        mock_driver,
        mock_mac,
        mock_mode,
        mock_phy,
        mock_usb_id,
        mock_exists,
        mock_listdir,
    ):
        """Test fallback to driver-based matching when USB ID not found."""
        mock_listdir.return_value = ["wlan0"]
        mock_exists.side_effect = lambda path: "phy80211" in path or "wireless" in path
        mock_usb_id.return_value = ("", "")  # No USB ID match
        mock_phy.return_value = "phy0"
        mock_mode.return_value = "managed"
        mock_mac.return_value = "AA:BB:CC:DD:EE:FF"
        mock_driver.return_value = "mt7921au"  # Matches known chipset
        mock_monitor.return_value = True
        mock_6ghz.return_value = False

        result = detect_wifi_adapters()

        self.assertEqual(len(result), 1)
        adapter = result[0]
        self.assertEqual(adapter["chipset_name"], "ALFA AWUS036AXML")
        self.assertTrue(adapter["wifi6e"])  # From known chipsets fallback

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    @patch("hardware_detect.os.path.exists")
    def test_detect_wifi_adapters_windows_returns_empty(self, mock_exists, mock_listdir):
        """On Windows, return empty list."""
        with patch("hardware_detect.IS_WINDOWS", True):
            result = detect_wifi_adapters()
            self.assertEqual(result, [])

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    def test_detect_wifi_adapters_no_adapters(self, mock_listdir):
        """When no wireless interfaces exist, return empty."""
        mock_listdir.return_value = ["eth0", "lo"]
        with patch("hardware_detect.os.path.exists", return_value=False):
            result = detect_wifi_adapters()
            self.assertEqual(result, [])

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    @patch("hardware_detect.os.path.exists")
    @patch("hardware_detect._get_usb_id")
    @patch("hardware_detect._get_phy_for_iface")
    @patch("hardware_detect._get_iface_mode")
    @patch("hardware_detect._get_iface_mac")
    @patch("hardware_detect._get_driver")
    @patch("hardware_detect._supports_monitor")
    @patch("hardware_detect._supports_6ghz")
    def test_detect_wifi_adapters_monitor_mode_active(
        self,
        mock_6ghz,
        mock_monitor,
        mock_driver,
        mock_mac,
        mock_mode,
        mock_phy,
        mock_usb_id,
        mock_exists,
        mock_listdir,
    ):
        """Adapter in monitor mode should have higher score."""
        mock_listdir.return_value = ["wlan0"]
        mock_exists.side_effect = lambda path: "phy80211" in path or "wireless" in path
        mock_usb_id.return_value = ("0e8d", "7961")
        mock_phy.return_value = "phy0"
        mock_mode.return_value = "monitor"  # Already in monitor!
        mock_mac.return_value = "AA:BB:CC:DD:EE:FF"
        mock_driver.return_value = "mt7921au"
        mock_monitor.return_value = True
        mock_6ghz.return_value = True

        result = detect_wifi_adapters()

        adapter = result[0]
        self.assertEqual(adapter["mode"], "monitor")
        self.assertEqual(adapter["status"], "monitor")
        self.assertGreater(adapter["recommendation_score"], 15)  # Gets bonus points

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    @patch("hardware_detect.os.path.exists")
    def test_detect_wifi_adapters_file_not_found(self, mock_exists, mock_listdir):
        """FileNotFoundError should return empty gracefully."""
        mock_listdir.side_effect = FileNotFoundError()
        result = detect_wifi_adapters()
        self.assertEqual(result, [])

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.listdir")
    @patch("hardware_detect.os.path.exists")
    @patch("hardware_detect._get_usb_id")
    @patch("hardware_detect._get_phy_for_iface")
    @patch("hardware_detect._get_iface_mode")
    @patch("hardware_detect._get_iface_mac")
    @patch("hardware_detect._get_driver")
    @patch("hardware_detect._supports_monitor")
    @patch("hardware_detect._supports_6ghz")
    def test_detect_wifi_adapters_sorted_by_score(
        self,
        mock_6ghz,
        mock_monitor,
        mock_driver,
        mock_mac,
        mock_mode,
        mock_phy,
        mock_usb_id,
        mock_exists,
        mock_listdir,
    ):
        """Adapters should be sorted by recommendation_score descending."""
        mock_listdir.return_value = ["wlan0", "wlan1"]
        mock_exists.side_effect = lambda path: "phy80211" in path or "wireless" in path

        def usb_id_side_effect(iface):
            return ("0e8d", "7961") if iface == "wlan0" else ("", "")

        def driver_side_effect(iface):
            return "mt7921au" if iface == "wlan0" else "iwlwifi"

        mock_usb_id.side_effect = usb_id_side_effect
        mock_driver.side_effect = driver_side_effect
        mock_phy.side_effect = lambda i: "phy0" if i == "wlan0" else "phy1"
        mock_mode.return_value = "managed"
        mock_mac.return_value = "AA:BB:CC:DD:EE:FF"
        mock_monitor.return_value = True
        mock_6ghz.side_effect = lambda i: True if i == "wlan0" else False

        result = detect_wifi_adapters()

        # wlan0 (WiFi 6E, mt7921) should score higher than wlan1 (iwlwifi)
        self.assertEqual(result[0]["interface"], "wlan0")
        self.assertGreater(result[0]["recommendation_score"], result[1]["recommendation_score"])


# ═══════════════════════════════════════════════════════════════════
#  Test: detect_ble_interfaces()
# ═══════════════════════════════════════════════════════════════════


class TestDetectBleInterfaces(unittest.TestCase):
    """Test BLE interface detection via btmgmt and /sys fallback."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_detect_ble_interfaces_via_btmgmt(self, mock_run):
        """Test detection via btmgmt when available."""
        btmgmt_output = """hci0:	Primary controller
		addr AA:BB:CC:DD:EE:FF
		powered: yes
hci1:	Secondary controller
		addr 11:22:33:44:55:66
		powered: no
"""
        mock_run.return_value = MagicMock(stdout=btmgmt_output, returncode=0)

        result = detect_ble_interfaces()

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["name"], "hci0")
        self.assertEqual(result[0]["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result[0]["status"], "up")
        self.assertEqual(result[0]["status_color"], "green")

        self.assertEqual(result[1]["name"], "hci1")
        self.assertEqual(result[1]["status"], "down")
        self.assertEqual(result[1]["status_color"], "red")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.glob.glob")
    @patch("hardware_detect.os.path.basename")
    @patch("builtins.open", new_callable=mock_open, read_data="AA:BB:CC:DD:EE:FF")
    def test_detect_ble_interfaces_sysfs_fallback(
        self, mock_file, mock_basename, mock_glob, mock_run
    ):
        """Test fallback to /sys/class/bluetooth when btmgmt unavailable."""
        # btmgmt returns nothing
        mock_run.return_value = MagicMock(stdout="", returncode=1)
        mock_glob.return_value = ["/sys/class/bluetooth/hci0"]
        mock_basename.return_value = "hci0"

        result = detect_ble_interfaces()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "hci0")
        self.assertEqual(result[0]["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result[0]["status"], "up")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_detect_ble_interfaces_windows_returns_empty(self, mock_run):
        """On Windows, return empty list."""
        with patch("hardware_detect.IS_WINDOWS", True):
            result = detect_ble_interfaces()
            self.assertEqual(result, [])

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.glob.glob")
    def test_detect_ble_interfaces_no_devices(self, mock_glob, mock_run):
        """When no BLE devices exist, return empty."""
        mock_run.return_value = MagicMock(stdout="", returncode=1)
        mock_glob.return_value = []

        result = detect_ble_interfaces()

        self.assertEqual(result, [])

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_detect_ble_interfaces_btmgmt_exception(self, mock_run):
        """btmgmt FileNotFoundError should fall back to /sys."""
        mock_run.side_effect = FileNotFoundError()

        with patch("hardware_detect.glob.glob", return_value=[]):
            result = detect_ble_interfaces()
            self.assertEqual(result, [])


# ═══════════════════════════════════════════════════════════════════
#  Test: detect_gps_device()
# ═══════════════════════════════════════════════════════════════════


class TestDetectGpsDevice(unittest.TestCase):
    """Test GPS device detection (gpsd, USB ID, serial port)."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_detect_gps_device_via_gpsd(self, mock_run):
        """Detect GPS via gpsd (gpspipe)."""
        mock_run.return_value = MagicMock(
            stdout='{"lat":37.7749,"lon":-122.4194}', returncode=0
        )

        result = detect_gps_device()

        self.assertTrue(result["found"])
        self.assertEqual(result["backend"], "gpsd")
        self.assertEqual(result["method"], "gpsd")
        self.assertEqual(result["name"], "GPS via gpsd")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_detect_gps_device_via_usb_id(self, mock_run):
        """Detect GPS via USB ID (lsusb)."""
        calls = [
            MagicMock(returncode=1, stdout=""),  # gpspipe fails
            MagicMock(
                returncode=0,
                stdout="Bus 001 Device 003: ID 067b:23a3 Prolific Technology, Inc.",
            ),  # lsusb succeeds
        ]
        mock_run.side_effect = calls

        result = detect_gps_device()

        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "GlobalSat BU-353N (Prolific)")
        self.assertEqual(result["method"], "usb_id")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.glob.glob")
    def test_detect_gps_device_via_serial_port(self, mock_glob, mock_run):
        """Detect GPS via serial port enumeration."""
        calls = [
            MagicMock(returncode=1, stdout=""),  # gpspipe fails
            MagicMock(returncode=1, stdout=""),  # lsusb fails
        ]
        mock_run.side_effect = calls
        mock_glob.return_value = ["/dev/ttyUSB0"]

        result = detect_gps_device()

        self.assertTrue(result["found"])
        self.assertEqual(result["port"], "/dev/ttyUSB0")
        self.assertEqual(result["method"], "serial_port")
        self.assertEqual(result["backend"], "serial")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.glob.glob")
    def test_detect_gps_device_not_found(self, mock_glob, mock_run):
        """When no GPS device found, return not found."""
        mock_run.side_effect = FileNotFoundError()
        mock_glob.return_value = []

        result = detect_gps_device()

        self.assertFalse(result["found"])
        self.assertEqual(result["backend"], "none")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.glob.glob")
    def test_detect_gps_device_windows_returns_not_found(self, mock_glob, mock_run):
        """On Windows, GPS detection should return not found."""
        with patch("hardware_detect.IS_WINDOWS", True):
            result = detect_gps_device()
            self.assertFalse(result["found"])

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.glob.glob")
    def test_detect_gps_device_gpspipe_timeout(self, mock_glob, mock_run):
        """gpspipe timeout should fall back to USB ID check."""
        mock_run.side_effect = [
            subprocess.TimeoutExpired("gpspipe", 5),  # gpspipe timeout
            MagicMock(
                returncode=0,
                stdout="Bus 001 Device 003: ID 1546:01a7 u-blox AG",
            ),  # lsusb succeeds
        ]
        mock_glob.return_value = []

        result = detect_gps_device()

        self.assertTrue(result["found"])
        self.assertEqual(result["method"], "usb_id")


# ═══════════════════════════════════════════════════════════════════
#  Test: get_hardware_status()
# ═══════════════════════════════════════════════════════════════════


class TestGetHardwareStatus(unittest.TestCase):
    """Test composite hardware status report."""

    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.get_active_antenna")
    @patch("hardware_detect.state")
    def test_get_hardware_status_full(
        self, mock_state, mock_antenna, mock_gps, mock_ble, mock_wifi
    ):
        """Test full hardware status aggregation."""
        mock_wifi.return_value = [
            {
                "interface": "wlan0",
                "phy": "phy0",
                "wifi6e": True,
                "supports_monitor": True,
            },
            {
                "interface": "wlan1",
                "phy": "phy1",
                "wifi6e": False,  # Different 6E capability
                "supports_monitor": True,
            },
        ]
        mock_ble.return_value = [{"name": "hci0"}]
        mock_gps.return_value = {"found": True, "backend": "gpsd"}
        mock_antenna.return_value = {"id": "stock_axml", "gain_dbi": 5.0}
        mock_state.monitor_mode_active = True
        mock_state.ble_active = False

        result = get_hardware_status()

        self.assertEqual(len(result["wifi_adapters"]), 2)
        self.assertEqual(len(result["ble_interfaces"]), 1)
        self.assertTrue(result["gps"]["found"])
        self.assertEqual(result["antenna"]["id"], "stock_axml")
        self.assertTrue(result["monitor_mode"])
        self.assertFalse(result["ble_active"])
        self.assertEqual(result["recommendations"]["primary_wifi"], "wlan0")
        self.assertEqual(result["recommendations"]["secondary_wifi"], "wlan1")

    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.get_active_antenna")
    @patch("hardware_detect.state")
    def test_get_hardware_status_no_secondary(
        self, mock_state, mock_antenna, mock_gps, mock_ble, mock_wifi
    ):
        """When only one adapter available, secondary_wifi should be None."""
        mock_wifi.return_value = [
            {
                "interface": "wlan0",
                "phy": "phy0",
                "wifi6e": True,
                "supports_monitor": True,
            }
        ]
        mock_ble.return_value = []
        mock_gps.return_value = {"found": False, "backend": "none"}
        mock_antenna.return_value = {"id": "custom"}
        mock_state.monitor_mode_active = False
        mock_state.ble_active = False

        result = get_hardware_status()

        self.assertEqual(result["recommendations"]["primary_wifi"], "wlan0")
        self.assertIsNone(result["recommendations"]["secondary_wifi"])
        self.assertIsNone(result["recommendations"]["ble"])


# ═══════════════════════════════════════════════════════════════════
#  Test: start_monitor_mode()
# ═══════════════════════════════════════════════════════════════════


class TestStartMonitorMode(unittest.TestCase):
    """Test monitor mode activation via iw and airmon-ng."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.time.sleep")
    @patch("hardware_detect.state")
    def test_start_monitor_mode_via_iw_success(self, mock_state, mock_sleep, mock_run):
        """Successfully start monitor mode via iw."""
        # Configure mocks for all subprocess calls
        def run_side_effect(*args, **kwargs):
            cmd = args[0] if args else []
            if "rfkill" in cmd:
                return MagicMock(stdout="", returncode=0)
            elif "iw" in cmd and "info" in cmd:
                return MagicMock(stdout="type monitor", returncode=0)
            else:
                return MagicMock(stdout="", returncode=0)

        mock_run.side_effect = run_side_effect

        with patch("hardware_detect.CONFIG", {"wifi_interface": "wlan0"}):
            success, msg = start_monitor_mode(iface="wlan0")

        self.assertTrue(success)
        self.assertIn("monitor mode", msg.lower())
        self.assertTrue(mock_state.monitor_mode_active)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.time.sleep")
    @patch("hardware_detect.state")
    def test_start_monitor_mode_no_interface_configured(self, mock_state, mock_sleep, mock_run):
        """Fail gracefully when no interface configured."""
        with patch("hardware_detect.CONFIG", {"wifi_interface": None}), \
             patch("hardware_detect.typed_config", _mock_typed_config({"wifi_interface": ""})):
            success, msg = start_monitor_mode()

        self.assertFalse(success)
        self.assertIn("configured", msg.lower())

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.time.sleep")
    @patch("hardware_detect.state")
    def test_start_monitor_mode_rfkill_unblock(self, mock_state, mock_sleep, mock_run):
        """Should unblock rfkill before attempting monitor mode."""
        mock_run.side_effect = [
            MagicMock(stdout="Soft blocked: yes", returncode=0),  # rfkill blocked
            MagicMock(stdout="", returncode=0),  # rfkill unblock
            MagicMock(stdout="type managed", returncode=0),  # Check mode
            MagicMock(stdout="", returncode=0),  # ip link set down
            MagicMock(stdout="", returncode=0),  # iw set monitor
            MagicMock(stdout="", returncode=0),  # ip link set up
        ]

        with patch("hardware_detect.CONFIG", {"wifi_interface": "wlan0"}):
            success, msg = start_monitor_mode(iface="wlan0")

        self.assertTrue(success)
        mock_sleep.assert_called()  # Should sleep after rfkill unblock

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.time.sleep")
    @patch("hardware_detect.state")
    def test_start_monitor_mode_iw_fails_airmon_succeeds(
        self, mock_state, mock_sleep, mock_run
    ):
        """When iw fails, should fall back to airmon-ng."""
        call_count = [0]
        def run_side_effect(*args, **kwargs):
            cmd = args[0] if args else []
            call_count[0] += 1

            if "rfkill" in cmd:
                return MagicMock(stdout="", returncode=0)
            elif "iw" in cmd and "info" in cmd:
                return MagicMock(stdout="type managed", returncode=0)
            elif "iw" in cmd and "set" in cmd and "monitor" in cmd:
                # iw set monitor fails → should fall back to airmon-ng
                return MagicMock(stdout="", stderr="Device busy", returncode=1)
            elif "airmon-ng" in cmd:
                return MagicMock(stdout="success", returncode=0)
            elif "ip" in cmd:
                return MagicMock(stdout="", returncode=0)
            else:
                return MagicMock(stdout="", returncode=0)

        mock_run.side_effect = run_side_effect

        with patch("hardware_detect.CONFIG", {"wifi_interface": "wlan0"}):
            with patch("hardware_detect.os.path.exists", return_value=False):
                success, msg = start_monitor_mode(iface="wlan0")

        self.assertTrue(success)
        self.assertIn("airmon-ng", msg)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.time.sleep")
    @patch("hardware_detect.CONFIG", {"wifi_interface": "wlan0"})
    @patch("hardware_detect.state")
    def test_start_monitor_mode_windows_unsupported(self, mock_state, mock_sleep, mock_run):
        """Monitor mode not supported on Windows."""
        with patch("hardware_detect.IS_WINDOWS", True):
            success, msg = start_monitor_mode()
            self.assertFalse(success)
            self.assertIn("Windows", msg)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.time.sleep")
    @patch("hardware_detect.state")
    def test_start_monitor_mode_6g_flag(self, mock_state, mock_sleep, mock_run):
        """Monitor mode on 6GHz interface should set correct state flag."""
        def run_side_effect(*args, **kwargs):
            cmd = args[0] if args else []
            if "rfkill" in cmd:
                return MagicMock(stdout="", returncode=0)
            elif "iw" in cmd and "info" in cmd:
                return MagicMock(stdout="type managed", returncode=0)
            else:
                return MagicMock(stdout="", returncode=0)

        mock_run.side_effect = run_side_effect

        with patch("hardware_detect.CONFIG", {"wifi_interface": "wlan0", "wifi_interface_6g": "wlan1"}):
            success, msg = start_monitor_mode(iface="wlan1", is_6g=True)

        self.assertTrue(success)
        self.assertTrue(mock_state.monitor_mode_6g_active)


# ═══════════════════════════════════════════════════════════════════
#  Test: start_ble()
# ═══════════════════════════════════════════════════════════════════


class TestStartBle(unittest.TestCase):
    """Test BLE interface activation."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.CONFIG", {"ble_interface": "hci0"})
    @patch("hardware_detect.state")
    def test_start_ble_via_btmgmt(self, mock_state, mock_run):
        """Successfully start BLE via btmgmt."""
        mock_run.return_value = MagicMock(returncode=0)

        success, msg = start_ble(iface="hci0")

        self.assertTrue(success)
        self.assertIn("active", msg.lower())
        self.assertTrue(mock_state.ble_active)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.CONFIG", {"ble_interface": "hci0"})
    @patch("hardware_detect.state")
    def test_start_ble_btmgmt_fallback_bluetoothctl(self, mock_state, mock_run):
        """When btmgmt not found, fall back to bluetoothctl."""
        mock_run.side_effect = [
            FileNotFoundError(),  # btmgmt not found
            MagicMock(returncode=0),  # bluetoothctl succeeds
        ]

        success, msg = start_ble(iface="hci0")

        self.assertTrue(success)
        self.assertTrue(mock_state.ble_active)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.CONFIG", {"ble_interface": "hci0"})
    @patch("hardware_detect.state")
    def test_start_ble_windows_unsupported(self, mock_state, mock_run):
        """BLE control not supported on Windows."""
        with patch("hardware_detect.IS_WINDOWS", True):
            success, msg = start_ble()
            self.assertFalse(success)
            self.assertIn("Windows", msg)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    @patch("hardware_detect.CONFIG", {"ble_interface": "hci0"})
    @patch("hardware_detect.state")
    def test_start_ble_both_methods_fail(self, mock_state, mock_run):
        """When both methods fail, return error."""
        mock_run.side_effect = Exception("Command failed")

        success, msg = start_ble(iface="hci0")

        self.assertFalse(success)


# ═══════════════════════════════════════════════════════════════════
#  Test: Antenna Profile Functions
# ═══════════════════════════════════════════════════════════════════


class TestAntennaProfiles(unittest.TestCase):
    """Test antenna profile functions."""

    def test_get_antenna_profiles(self):
        """Get list of all available antenna profiles."""
        with patch("hardware_detect.CONFIG", {"antenna_profile": "stock_axml"}):
            profiles = get_antenna_profiles()

            self.assertGreater(len(profiles), 0)
            self.assertTrue(any(p["active"] for p in profiles))
            self.assertTrue(any(p["id"] == "stock_axml" for p in profiles))

    def test_get_antenna_profiles_no_active_set(self):
        """When no profile set in CONFIG, default to stock_axml."""
        with patch("hardware_detect.CONFIG", {}):
            profiles = get_antenna_profiles()

            self.assertTrue(any(p["id"] == "stock_axml" and p["active"] for p in profiles))

    def test_get_active_antenna(self):
        """Get currently active antenna profile."""
        with patch("hardware_detect.CONFIG", {
            "antenna_profile": "apa_m25_6e",
            "antenna_gain_dbi": 10.0,
        }):
            antenna = get_active_antenna()

            self.assertEqual(antenna["id"], "apa_m25_6e")
            self.assertEqual(antenna["gain_dbi"], 10.0)
            self.assertEqual(antenna["type"], "directional")

    def test_get_active_antenna_default(self):
        """Default antenna when not configured."""
        with patch("hardware_detect.CONFIG", {}):
            antenna = get_active_antenna()

            self.assertEqual(antenna["id"], "stock_axml")
            self.assertEqual(antenna["gain_dbi"], 5.0)

    @patch("hardware_detect.save_config")
    def test_set_antenna_profile_known(self, mock_save):
        """Switch to known antenna profile."""
        config = {"antenna_profile": "stock_axml", "antenna_gain_dbi": 5.0}
        with patch("hardware_detect.CONFIG", config):
            with patch("hardware_detect.state") as mock_state:
                mock_state.hw_status = {}
                result = set_antenna_profile("apa_m25_6e")

                self.assertNotIn("error", result)
                self.assertEqual(result["profile"], "apa_m25_6e")
                self.assertEqual(result["gain_dbi"], 10.0)
                mock_save.assert_called_once()

    @patch("hardware_detect.save_config")
    def test_set_antenna_profile_custom_gain(self, mock_save):
        """Set custom antenna profile with custom gain."""
        config = {}
        with patch("hardware_detect.CONFIG", config):
            with patch("hardware_detect.state") as mock_state:
                mock_state.hw_status = {}
                result = set_antenna_profile("custom", custom_gain=7.5)

                self.assertEqual(result["profile"], "custom")
                self.assertEqual(result["gain_dbi"], 7.5)
                mock_save.assert_called_once()

    @patch("hardware_detect.save_config", return_value=False)
    def test_set_antenna_profile_save_failure_rolls_back(self, _mock_save):
        """Failed persistence should not leave CONFIG mutated."""
        config = {
            "antenna_profile": "stock_axml",
            "antenna_gain_dbi": 5.0,
            "jitter_threshold": 12.0,
        }
        with patch("hardware_detect.CONFIG", config):
            with patch("hardware_detect.state") as mock_state:
                mock_state.hw_status = {"antenna": {"id": "stock_axml"}}
                result = set_antenna_profile("apa_m25_6e")

                self.assertEqual(result["status_code"], 500)
                self.assertEqual(config["antenna_profile"], "stock_axml")
                self.assertEqual(config["antenna_gain_dbi"], 5.0)
                self.assertEqual(config["jitter_threshold"], 12.0)
                self.assertEqual(mock_state.hw_status["antenna"]["id"], "stock_axml")

    def test_set_antenna_profile_unknown(self):
        """Unknown profile should return error."""
        with patch("hardware_detect.CONFIG", {}):
            result = set_antenna_profile("nonexistent")
            self.assertIn("error", result)
            self.assertIn("Unknown", result["error"])


# ═══════════════════════════════════════════════════════════════════
#  Test: run_auto_setup()
# ═══════════════════════════════════════════════════════════════════


class TestRunAutoSetup(unittest.TestCase):
    """Test hardware auto-setup wizard."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.start_monitor_mode")
    @patch("hardware_detect.start_ble")
    @patch("hardware_detect.save_config", return_value=True)
    @patch("hardware_detect.get_hardware_status")
    @patch("hardware_detect.state")
    def test_run_auto_setup_full(
        self,
        mock_state,
        mock_hw_status,
        _mock_save,
        mock_ble_start,
        mock_monitor_start,
        mock_gps,
        mock_ble_detect,
        mock_wifi_detect,
    ):
        """Full auto-setup with all hardware detected."""
        mock_wifi_detect.return_value = [
            {
                "interface": "wlan0",
                "phy": "phy0",
                "mode": "managed",
                "wifi6e": True,
                "supports_monitor": True,
                "chipset_name": "ALFA AWUS036AXML",
            },
            {
                "interface": "wlan1",
                "phy": "phy1",
                "mode": "managed",
                "wifi6e": True,
                "supports_monitor": True,
                "chipset_name": "ALFA AWUS036AXM",
            },
        ]
        mock_ble_detect.return_value = [{"name": "hci0", "status": "up"}]
        mock_gps.return_value = {"found": True, "name": "GlobalSat BU-353N", "port": "", "backend": "gpsd"}
        mock_monitor_start.return_value = (True, "Monitor mode active")
        mock_ble_start.return_value = (True, "BLE active")
        mock_hw_status.return_value = {}

        with patch("hardware_detect.CONFIG", {"auto_monitor": True, "ble_enabled": True}), \
             patch("hardware_detect.typed_config", _mock_typed_config({"auto_monitor": True, "ble_enabled": True})):
            result = run_auto_setup()

        self.assertTrue(result["success"])
        self.assertGreater(len(result["steps"]), 0)

    @patch("hardware_detect.get_hardware_status")
    @patch("hardware_detect.state")
    def test_run_auto_setup_windows(self, mock_state, mock_hw_status):
        """Auto-setup on Windows should skip detection."""
        mock_hw_status.return_value = {}

        with patch("hardware_detect.IS_WINDOWS", True):
            result = run_auto_setup()

        self.assertFalse(result["success"])
        self.assertTrue(any("Windows" in step["message"] for step in result["steps"]))

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.start_monitor_mode")
    @patch("hardware_detect.start_ble")
    @patch("hardware_detect.save_config", return_value=True)
    @patch("hardware_detect.get_hardware_status")
    @patch("hardware_detect.CONFIG", {})
    @patch("hardware_detect.state")
    def test_run_auto_setup_no_wifi(
        self,
        mock_state,
        mock_hw_status,
        _mock_save,
        mock_ble_start,
        mock_monitor_start,
        mock_gps,
        mock_ble_detect,
        mock_wifi_detect,
    ):
        """Auto-setup with no WiFi adapters should warn but continue."""
        mock_wifi_detect.return_value = []
        mock_ble_detect.return_value = []
        mock_gps.return_value = {"found": False}
        mock_hw_status.return_value = {}

        with patch("hardware_detect.CONFIG", {"auto_monitor": True, "ble_enabled": True}), \
             patch("hardware_detect.typed_config", _mock_typed_config({"auto_monitor": True, "ble_enabled": True})):
            result = run_auto_setup()

        self.assertFalse(result["success"])
        self.assertTrue(any("No WiFi" in step["message"] for step in result["steps"]))

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.start_monitor_mode")
    @patch("hardware_detect.start_ble")
    @patch("hardware_detect.save_config", return_value=True)
    @patch("hardware_detect.get_hardware_status")
    @patch("hardware_detect.state")
    def test_run_auto_setup_monitor_mode_disabled(
        self,
        mock_state,
        mock_hw_status,
        _mock_save,
        mock_ble_start,
        mock_monitor_start,
        mock_gps,
        mock_ble_detect,
        mock_wifi_detect,
    ):
        """When auto_monitor disabled, don't start monitor mode."""
        mock_wifi_detect.return_value = [
            {
                "interface": "wlan0",
                "phy": "phy0",
                "mode": "managed",
                "wifi6e": True,
                "supports_monitor": True,
                "chipset_name": "Test",
            }
        ]
        mock_ble_detect.return_value = []
        mock_gps.return_value = {"found": False}
        mock_monitor_start.return_value = (True, "Monitor mode active")
        mock_hw_status.return_value = {}

        with patch("hardware_detect.CONFIG", {"auto_monitor": False, "ble_enabled": False}), \
             patch("hardware_detect.typed_config", _mock_typed_config({"auto_monitor": False, "ble_enabled": False})):
            result = run_auto_setup()

        mock_monitor_start.assert_not_called()

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.start_monitor_mode")
    @patch("hardware_detect.start_ble")
    @patch("hardware_detect.save_config", return_value=True)
    @patch("hardware_detect.get_hardware_status")
    @patch("hardware_detect.state")
    def test_run_auto_setup_6ghz_adapter(
        self,
        mock_state,
        mock_hw_status,
        _mock_save,
        mock_ble_start,
        mock_monitor_start,
        mock_gps,
        mock_ble_detect,
        mock_wifi_detect,
    ):
        """Auto-setup should detect and configure dedicated 6GHz adapter."""
        mock_wifi_detect.return_value = [
            {
                "interface": "wlan0",
                "phy": "phy0",
                "mode": "managed",
                "wifi6e": True,
                "supports_monitor": True,
                "chipset_name": "ALFA AWUS036AXML",
            },
            {
                "interface": "wlan1",
                "phy": "phy1",
                "mode": "managed",
                "wifi6e": True,
                "supports_monitor": True,
                "chipset_name": "ALFA AWUS036AXM",
            },
        ]
        mock_ble_detect.return_value = []
        mock_gps.return_value = {"found": False}
        mock_monitor_start.return_value = (True, "Monitor active")
        mock_hw_status.return_value = {}

        config = {"auto_monitor": True, "ble_enabled": False}
        with patch("hardware_detect.CONFIG", config), \
             patch("hardware_detect.typed_config", _mock_typed_config(config)):
            result = run_auto_setup()

        self.assertTrue(result["success"])
        # Should have detected 6GHz adapter
        self.assertTrue(any("6GHz" in step["message"] for step in result["steps"]))

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.detect_wifi_adapters")
    @patch("hardware_detect.detect_ble_interfaces")
    @patch("hardware_detect.detect_gps_device")
    @patch("hardware_detect.start_monitor_mode")
    @patch("hardware_detect.start_ble")
    @patch("hardware_detect.save_config", return_value=False)
    @patch("hardware_detect.get_hardware_status")
    @patch("hardware_detect.state")
    def test_run_auto_setup_save_failure_stops_before_side_effects(
        self,
        mock_state,
        mock_hw_status,
        _mock_save,
        mock_ble_start,
        mock_monitor_start,
        mock_gps,
        mock_ble_detect,
        mock_wifi_detect,
    ):
        """Failed persistence should abort before starting services."""
        mock_wifi_detect.return_value = [
            {
                "interface": "wlan0",
                "phy": "phy0",
                "mode": "managed",
                "wifi6e": True,
                "supports_monitor": True,
                "chipset_name": "ALFA AWUS036AXML",
            }
        ]
        mock_ble_detect.return_value = [{"name": "hci0", "status": "up"}]
        mock_gps.return_value = {"found": False}
        mock_hw_status.return_value = {}

        config = {"auto_monitor": True, "ble_enabled": True}
        with patch("hardware_detect.CONFIG", config), \
             patch("hardware_detect.typed_config", _mock_typed_config(config)):
            result = run_auto_setup()

        self.assertFalse(result["success"])
        self.assertIn("could not save configuration", result["message"].lower())
        mock_monitor_start.assert_not_called()
        mock_ble_start.assert_not_called()
        self.assertNotIn("wifi_interface", config)


# ═══════════════════════════════════════════════════════════════════
#  Test: Helper Functions
# ═══════════════════════════════════════════════════════════════════


class TestHelperFunctions(unittest.TestCase):
    """Test low-level helper functions."""

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.path.realpath")
    @patch("hardware_detect.os.path.exists")
    @patch("builtins.open", new_callable=mock_open, read_data="0e8d\n")
    def test_get_usb_id_success(self, mock_file, mock_exists, mock_realpath):
        """Successfully read USB VID/PID from sysfs."""
        from hardware_detect import _get_usb_id

        mock_realpath.return_value = "/sys/devices/pci0000:00/0000:00:14.0/usb1/1-1"
        mock_exists.return_value = True

        vid, pid = _get_usb_id("wlan0")

        self.assertEqual(vid, "0e8d")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.readlink")
    def test_get_driver_success(self, mock_readlink):
        """Successfully read driver name from sysfs."""
        from hardware_detect import _get_driver

        mock_readlink.return_value = "/sys/module/mt7921au"

        driver = _get_driver("wlan0")

        self.assertEqual(driver, "mt7921au")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.os.path.exists")
    def test_get_phy_for_iface_from_sysfs(self, mock_exists):
        """Get PHY name from sysfs phy80211/name."""
        from hardware_detect import _get_phy_for_iface

        mock_exists.return_value = True

        with patch("builtins.open", mock_open(read_data="phy0\n")):
            phy = _get_phy_for_iface("wlan0")

        self.assertEqual(phy, "phy0")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_get_iface_mode_via_iw(self, mock_run):
        """Get interface mode via iw command."""
        from hardware_detect import _get_iface_mode

        mock_run.return_value = MagicMock(
            stdout="Interface wlan0\n\ttype managed\n", returncode=0
        )

        mode = _get_iface_mode("wlan0")

        self.assertEqual(mode, "managed")

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_supports_monitor_check(self, mock_run):
        """Check if interface supports monitor mode."""
        from hardware_detect import _supports_monitor

        mock_run.return_value = MagicMock(
            stdout="Supported modes:\nmode Monitor\n", returncode=0
        )

        with patch("hardware_detect._get_phy_for_iface", return_value="phy0"):
            supports = _supports_monitor("wlan0")

        self.assertTrue(supports)

    @patch("hardware_detect.IS_WINDOWS", False)
    @patch("hardware_detect.subprocess.run")
    def test_supports_6ghz_check(self, mock_run):
        """Check if interface supports 6GHz frequencies."""
        from hardware_detect import _supports_6ghz

        mock_run.return_value = MagicMock(stdout="5955 MHz [6]", returncode=0)

        with patch("hardware_detect._get_phy_for_iface", return_value="phy0"):
            supports = _supports_6ghz("wlan0")

        self.assertTrue(supports)


if __name__ == "__main__":
    unittest.main()
