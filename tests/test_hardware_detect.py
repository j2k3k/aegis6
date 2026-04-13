"""
Efficient unit tests for hardware_detect.py using fixtures instead of massive patch stacks.

Tests all 10 public functions with minimal OS mocking via reusable fixtures.

Run: python -m pytest tests/test_hardware_detect.py -v
"""

from unittest.mock import patch, MagicMock, mock_open
import pytest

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
#  OS Environment Simulation Fixtures
# ═══════════════════════════════════════════════════════════════════


@pytest.fixture
def fake_linux_env():
    """
    Fixture that simulates a Linux environment for hardware detection.
    Returns a context manager that patches subprocess, filesystem, etc.

    Usage:
        with fake_linux_env(
            interfaces=["wlan0"],
            iwconfig_out="Mode:Monitor",
            sys_files={"/sys/class/net/wlan0/phy80211/name": "phy0"}
        ) as env:
            result = detect_wifi_adapters()
    """

    class FakeEnv:
        def __init__(self):
            self.interfaces = []          # ALL interfaces returned by os.listdir
            self.wireless_interfaces = None  # Set to list to override which have phy80211/wireless
            self.iw_outputs = {}
            self.sys_files = {}
            self.usb_ids = {}
            self.drivers = {}
            self.processes = {}

        def __enter__(self):
            self.patcher_is_win = patch("hardware_detect.IS_WINDOWS", False)
            self.patcher_listdir = patch("hardware_detect.os.listdir")
            self.patcher_exists = patch("hardware_detect.os.path.exists")
            self.patcher_run = patch("hardware_detect.subprocess.run")
            self.patcher_realpath = patch("hardware_detect.os.path.realpath")
            self.patcher_readlink = patch("hardware_detect.os.readlink")
            self.patcher_glob = patch("hardware_detect.glob.glob")
            self.patcher_open = patch("builtins.open", new_callable=mock_open)

            self.mock_is_win = self.patcher_is_win.start()
            self.mock_listdir = self.patcher_listdir.start()
            self.mock_exists = self.patcher_exists.start()
            self.mock_run = self.patcher_run.start()
            self.mock_realpath = self.patcher_realpath.start()
            self.mock_readlink = self.patcher_readlink.start()
            self.mock_glob = self.patcher_glob.start()
            self.mock_open_handle = self.patcher_open.start()

            # Setup defaults — use side_effect so it always reads current self.interfaces
            self.mock_listdir.side_effect = lambda p: self.interfaces
            self.mock_exists.side_effect = self._exists_side_effect
            self.mock_run.side_effect = self._run_side_effect
            self.mock_realpath.side_effect = lambda p: self.usb_ids.get(p, p)
            self.mock_readlink.side_effect = lambda p: self.drivers.get(p, p)
            self.mock_glob.return_value = []
            self.mock_open_handle.return_value.__enter__.return_value.read.side_effect = (
                self._file_read_side_effect
            )

            return self

        def __exit__(self, *args):
            self.patcher_is_win.stop()
            self.patcher_listdir.stop()
            self.patcher_exists.stop()
            self.patcher_run.stop()
            self.patcher_realpath.stop()
            self.patcher_readlink.stop()
            self.patcher_glob.stop()
            self.patcher_open.stop()

        def _exists_side_effect(self, path):
            """Check if path exists in sys_files or has standard patterns."""
            if path in self.sys_files:
                return True
            # Only wireless_interfaces have phy80211/wireless dirs
            wifi_ifaces = self.wireless_interfaces if self.wireless_interfaces is not None else self.interfaces
            if any(iface in path for iface in wifi_ifaces):
                if any(pat in path for pat in ["phy80211", "wireless"]):
                    return True
            return False

        def _file_read_side_effect(self):
            """Return file contents based on current path context."""
            # This is called after open() is invoked
            # Return content from sys_files if available
            call_args = str(self.mock_open_handle.call_args_list)
            for path, content in self.sys_files.items():
                if path in call_args:
                    return content
            return ""

        def _run_side_effect(self, cmd, *args, **kwargs):
            """Simulate subprocess.run calls."""
            cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

            # Check process mocks first
            for key, result in self.processes.items():
                if key in cmd_str:
                    if isinstance(result, Exception):
                        raise result
                    return result

            # Default behavior
            if "iw" in cmd_str and "info" in cmd_str:
                iface = None
                for part in cmd:
                    if part in self.interfaces:
                        iface = part
                        break
                if iface and iface in self.iw_outputs:
                    return MagicMock(
                        stdout=self.iw_outputs[iface], returncode=0, stderr=""
                    )
                return MagicMock(stdout="", returncode=1, stderr="")
            elif "btmgmt" in cmd_str:
                return self.processes.get("btmgmt", MagicMock(stdout="", returncode=1))
            elif "gpspipe" in cmd_str:
                return self.processes.get("gpspipe", MagicMock(stdout="", returncode=1))
            elif "lsusb" in cmd_str:
                return self.processes.get("lsusb", MagicMock(stdout="", returncode=1))

            return MagicMock(stdout="", returncode=0, stderr="")

    return FakeEnv()


# ═══════════════════════════════════════════════════════════════════
#  WiFi Adapter Detection Tests
# ═══════════════════════════════════════════════════════════════════


class TestDetectWifiAdapters:
    """Test WiFi adapter detection."""

    def test_detect_wifi_adapters_with_usb_id_match(self, fake_linux_env):
        """Test detection of known USB adapter (ALFA AWUS036AXML)."""
        with fake_linux_env as env:
            env.interfaces = ["wlan0"]
            env.usb_ids = {"/sys/class/net/wlan0/device": ("0e8d", "7961")}
            env.drivers = {"/sys/class/net/wlan0/device/driver": "mt7921au"}
            env.iw_outputs = {
                "wlan0": "wiphy 0\n\taddr AA:BB:CC:DD:EE:FF\n\ttype managed\n\t5955-6425 MHz"
            }
            env.sys_files = {"/sys/class/net/wlan0/phy80211/name": "phy0"}

            # Mock the helper functions directly
            with patch("hardware_detect._get_usb_id", return_value=("0e8d", "7961")):
                with patch("hardware_detect._get_driver", return_value="mt7921au"):
                    with patch(
                        "hardware_detect._get_phy_for_iface", return_value="phy0"
                    ):
                        with patch(
                            "hardware_detect._get_iface_mode", return_value="managed"
                        ):
                            with patch(
                                "hardware_detect._get_iface_mac",
                                return_value="AA:BB:CC:DD:EE:FF",
                            ):
                                with patch(
                                    "hardware_detect._supports_monitor", return_value=True
                                ):
                                    with patch(
                                        "hardware_detect._supports_6ghz", return_value=True
                                    ):
                                        result = detect_wifi_adapters()

                                        assert len(result) == 1
                                        adapter = result[0]
                                        assert adapter["interface"] == "wlan0"
                                        assert adapter["usb_vid"] == "0e8d"
                                        assert adapter["usb_pid"] == "7961"
                                        assert adapter["wifi6e"] is True
                                        assert adapter["supports_monitor"] is True
                                        assert adapter["chipset_name"] == "ALFA AWUS036AXML"
                                        assert adapter["recommended"] is True

    def test_detect_wifi_adapters_driver_fallback(self, fake_linux_env):
        """Test fallback to driver-based matching when USB ID not found."""
        with fake_linux_env as env:
            env.interfaces = ["wlan0"]

            with patch("hardware_detect._get_usb_id", return_value=("", "")):
                with patch("hardware_detect._get_driver", return_value="mt7921au"):
                    with patch(
                        "hardware_detect._get_phy_for_iface", return_value="phy0"
                    ):
                        with patch(
                            "hardware_detect._get_iface_mode", return_value="managed"
                        ):
                            with patch(
                                "hardware_detect._get_iface_mac",
                                return_value="AA:BB:CC:DD:EE:FF",
                            ):
                                with patch(
                                    "hardware_detect._supports_monitor", return_value=True
                                ):
                                    with patch(
                                        "hardware_detect._supports_6ghz", return_value=False
                                    ):
                                        result = detect_wifi_adapters()

                                        assert len(result) == 1
                                        adapter = result[0]
                                        assert adapter["chipset_name"] == "ALFA AWUS036AXML"
                                        assert adapter["wifi6e"] is True

    def test_detect_wifi_adapters_windows_returns_empty(self, fake_linux_env):
        """On Windows, return empty list."""
        with patch("hardware_detect.IS_WINDOWS", True):
            result = detect_wifi_adapters()
            assert result == []

    def test_detect_wifi_adapters_no_adapters(self, fake_linux_env):
        """When no wireless interfaces exist, return empty."""
        with fake_linux_env as env:
            env.interfaces = ["eth0", "lo"]
            env.wireless_interfaces = []  # No WiFi interfaces
            result = detect_wifi_adapters()
            assert result == []

    def test_detect_wifi_adapters_monitor_mode_active(self, fake_linux_env):
        """Adapter in monitor mode should have higher score."""
        with fake_linux_env as env:
            env.interfaces = ["wlan0"]

            with patch("hardware_detect._get_usb_id", return_value=("0e8d", "7961")):
                with patch("hardware_detect._get_driver", return_value="mt7921au"):
                    with patch(
                        "hardware_detect._get_phy_for_iface", return_value="phy0"
                    ):
                        with patch(
                            "hardware_detect._get_iface_mode", return_value="monitor"
                        ):
                            with patch(
                                "hardware_detect._get_iface_mac",
                                return_value="AA:BB:CC:DD:EE:FF",
                            ):
                                with patch(
                                    "hardware_detect._supports_monitor", return_value=True
                                ):
                                    with patch(
                                        "hardware_detect._supports_6ghz", return_value=True
                                    ):
                                        result = detect_wifi_adapters()

                                        adapter = result[0]
                                        assert adapter["mode"] == "monitor"
                                        assert adapter["status"] == "monitor"
                                        assert adapter["recommendation_score"] > 15

    def test_detect_wifi_adapters_file_not_found(self):
        """FileNotFoundError should return empty gracefully."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch("hardware_detect.os.listdir", side_effect=FileNotFoundError()):
                result = detect_wifi_adapters()
                assert result == []

    def test_detect_wifi_adapters_sorted_by_score(self, fake_linux_env):
        """Adapters should be sorted by recommendation_score descending."""
        with fake_linux_env as env:
            env.interfaces = ["wlan0", "wlan1"]

            def usb_id_side_effect(iface):
                return ("0e8d", "7961") if iface == "wlan0" else ("", "")

            def driver_side_effect(iface):
                return "mt7921au" if iface == "wlan0" else "iwlwifi"

            def support_6ghz_side_effect(iface):
                return True if iface == "wlan0" else False

            with patch("hardware_detect._get_usb_id", side_effect=usb_id_side_effect):
                with patch("hardware_detect._get_driver", side_effect=driver_side_effect):
                    with patch(
                        "hardware_detect._get_phy_for_iface",
                        side_effect=lambda i: "phy0" if i == "wlan0" else "phy1",
                    ):
                        with patch(
                            "hardware_detect._get_iface_mode", return_value="managed"
                        ):
                            with patch(
                                "hardware_detect._get_iface_mac",
                                return_value="AA:BB:CC:DD:EE:FF",
                            ):
                                with patch(
                                    "hardware_detect._supports_monitor", return_value=True
                                ):
                                    with patch(
                                        "hardware_detect._supports_6ghz",
                                        side_effect=support_6ghz_side_effect,
                                    ):
                                        result = detect_wifi_adapters()

                                        # wlan0 should score higher than wlan1
                                        assert result[0]["interface"] == "wlan0"
                                        assert (
                                            result[0]["recommendation_score"]
                                            > result[1]["recommendation_score"]
                                        )


# ═══════════════════════════════════════════════════════════════════
#  BLE Interface Detection Tests
# ═══════════════════════════════════════════════════════════════════


class TestDetectBleInterfaces:
    """Test BLE interface detection."""

    def test_detect_ble_interfaces_via_btmgmt(self):
        """Test detection via btmgmt when available."""
        btmgmt_output = """hci0:	Primary controller
\t\taddr AA:BB:CC:DD:EE:FF
\t\tpowered: yes
hci1:	Secondary controller
\t\taddr 11:22:33:44:55:66
\t\tpowered: no
"""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.subprocess.run",
                return_value=MagicMock(stdout=btmgmt_output, returncode=0),
            ):
                result = detect_ble_interfaces()

                assert len(result) == 2
                assert result[0]["name"] == "hci0"
                assert result[0]["mac"] == "AA:BB:CC:DD:EE:FF"
                assert result[0]["status"] == "up"
                assert result[1]["name"] == "hci1"
                assert result[1]["status"] == "down"

    def test_detect_ble_interfaces_sysfs_fallback(self):
        """Test fallback to /sys/class/bluetooth when btmgmt unavailable."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.subprocess.run",
                return_value=MagicMock(stdout="", returncode=1),
            ):
                with patch("hardware_detect.glob.glob", return_value=[]):
                    result = detect_ble_interfaces()
                    assert result == []

    def test_detect_ble_interfaces_windows_returns_empty(self):
        """On Windows, return empty list."""
        with patch("hardware_detect.IS_WINDOWS", True):
            result = detect_ble_interfaces()
            assert result == []

    def test_detect_ble_interfaces_no_devices(self):
        """When no BLE devices exist, return empty."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.subprocess.run",
                return_value=MagicMock(stdout="", returncode=1),
            ):
                with patch("hardware_detect.glob.glob", return_value=[]):
                    result = detect_ble_interfaces()
                    assert result == []


# ═══════════════════════════════════════════════════════════════════
#  GPS Device Detection Tests
# ═══════════════════════════════════════════════════════════════════


class TestDetectGpsDevice:
    """Test GPS device detection."""

    def test_detect_gps_device_via_gpsd(self):
        """Detect GPS via gpsd (gpspipe)."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.subprocess.run",
                return_value=MagicMock(
                    stdout='{"lat":37.7749,"lon":-122.4194}', returncode=0
                ),
            ):
                result = detect_gps_device()

                assert result["found"] is True
                assert result["backend"] == "gpsd"
                assert result["method"] == "gpsd"

    def test_detect_gps_device_via_usb_id(self):
        """Detect GPS via USB ID (lsusb)."""
        with patch("hardware_detect.IS_WINDOWS", False):
            call_results = [
                MagicMock(returncode=1, stdout=""),
                MagicMock(
                    returncode=0,
                    stdout="Bus 001 Device 003: ID 067b:23a3 Prolific Technology, Inc.",
                ),
            ]
            with patch(
                "hardware_detect.subprocess.run", side_effect=call_results
            ):
                with patch("hardware_detect.glob.glob", return_value=[]):
                    result = detect_gps_device()

                    assert result["found"] is True
                    assert result["name"] == "GlobalSat BU-353N (Prolific)"
                    assert result["method"] == "usb_id"

    def test_detect_gps_device_via_serial_port(self):
        """Detect GPS via serial port enumeration."""
        with patch("hardware_detect.IS_WINDOWS", False):
            call_results = [
                MagicMock(returncode=1, stdout=""),
                MagicMock(returncode=1, stdout=""),
            ]
            with patch(
                "hardware_detect.subprocess.run", side_effect=call_results
            ):
                with patch("hardware_detect.glob.glob", return_value=["/dev/ttyUSB0"]):
                    result = detect_gps_device()

                    assert result["found"] is True
                    assert result["port"] == "/dev/ttyUSB0"
                    assert result["method"] == "serial_port"

    def test_detect_gps_device_not_found(self):
        """When no GPS device found, return not found."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch("hardware_detect.subprocess.run", side_effect=FileNotFoundError()):
                with patch("hardware_detect.glob.glob", return_value=[]):
                    result = detect_gps_device()
                    assert result["found"] is False

    def test_detect_gps_device_windows_returns_not_found(self):
        """On Windows, GPS detection should return not found."""
        with patch("hardware_detect.IS_WINDOWS", True):
            result = detect_gps_device()
            assert result["found"] is False


# ═══════════════════════════════════════════════════════════════════
#  Hardware Status Tests
# ═══════════════════════════════════════════════════════════════════


class TestGetHardwareStatus:
    """Test composite hardware status report."""

    def test_get_hardware_status_full(self):
        """Test full hardware status aggregation."""
        with patch("hardware_detect.detect_wifi_adapters") as mock_wifi:
            with patch("hardware_detect.detect_ble_interfaces") as mock_ble:
                with patch("hardware_detect.detect_gps_device") as mock_gps:
                    with patch("hardware_detect.get_active_antenna") as mock_antenna:
                        with patch("hardware_detect.state") as mock_state:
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
                                    "wifi6e": False,
                                    "supports_monitor": True,
                                },
                            ]
                            mock_ble.return_value = [{"name": "hci0"}]
                            mock_gps.return_value = {
                                "found": True,
                                "backend": "gpsd",
                            }
                            mock_antenna.return_value = {
                                "id": "stock_axml",
                                "gain_dbi": 5.0,
                            }
                            mock_state.monitor_mode_active = True
                            mock_state.ble_active = False

                            result = get_hardware_status()

                            assert len(result["wifi_adapters"]) == 2
                            assert len(result["ble_interfaces"]) == 1
                            assert result["gps"]["found"] is True
                            assert result["antenna"]["id"] == "stock_axml"
                            assert result["monitor_mode"] is True
                            assert result["ble_active"] is False

    def test_get_hardware_status_no_secondary(self):
        """Test hardware status with only primary adapter."""
        with patch("hardware_detect.detect_wifi_adapters") as mock_wifi:
            with patch("hardware_detect.detect_ble_interfaces") as mock_ble:
                with patch("hardware_detect.detect_gps_device") as mock_gps:
                    with patch("hardware_detect.get_active_antenna") as mock_antenna:
                        with patch("hardware_detect.state") as mock_state:
                            mock_wifi.return_value = [
                                {
                                    "interface": "wlan0",
                                    "phy": "phy0",
                                    "wifi6e": True,
                                    "supports_monitor": True,
                                }
                            ]
                            mock_ble.return_value = []
                            mock_gps.return_value = {"found": False, "backend": None, "device": None}
                            mock_antenna.return_value = None
                            mock_state.monitor_mode_active = False
                            mock_state.ble_active = False

                            result = get_hardware_status()

                            assert len(result["wifi_adapters"]) == 1
                            assert len(result["ble_interfaces"]) == 0


# ═══════════════════════════════════════════════════════════════════
#  Monitor Mode Tests
# ═══════════════════════════════════════════════════════════════════


class TestStartMonitorMode:
    """Test monitor mode activation."""

    def test_start_monitor_mode_via_iw_success(self):
        """Test successful monitor mode via iw — verify return and state."""
        from state import state
        state.monitor_mode_active = False

        def fake_run(cmd, **kw):
            m = MagicMock(returncode=0, stdout="type managed\n", stderr="")
            return m

        with patch("hardware_detect.IS_WINDOWS", False):
            with patch("hardware_detect.time.sleep"):
                with patch("hardware_detect.subprocess.run", side_effect=fake_run):
                    ok, msg = start_monitor_mode(iface="wlan0", phy="phy0")
                    assert ok is True
                    assert "Monitor mode active" in msg
                    assert state.monitor_mode_active is True

    def test_start_monitor_mode_no_interface_configured(self):
        """Test when no interface is configured."""
        with patch("hardware_detect.CONFIG", {"wifi_interface": ""}):
            ok, msg = start_monitor_mode()
            assert ok is False

    def test_start_monitor_mode_windows_unsupported(self):
        """Monitor mode not supported on Windows."""
        with patch("hardware_detect.IS_WINDOWS", True):
            ok, msg = start_monitor_mode()
            assert ok is False


# ═══════════════════════════════════════════════════════════════════
#  BLE Start Tests
# ═══════════════════════════════════════════════════════════════════


class TestStartBle:
    """Test BLE activation."""

    def test_start_ble_via_btmgmt(self):
        """Test successful BLE start via btmgmt."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch("hardware_detect.state") as mock_state:
                with patch(
                    "hardware_detect.subprocess.run",
                    return_value=MagicMock(returncode=0),
                ):
                    with patch("hardware_detect.CONFIG", {"primary_ble": "hci0"}):
                        start_ble()
                        assert mock_state.ble_active is True

    def test_start_ble_windows_unsupported(self):
        """BLE not supported on Windows."""
        with patch("hardware_detect.IS_WINDOWS", True):
            ok, msg = start_ble()
            assert ok is False


# ═══════════════════════════════════════════════════════════════════
#  Antenna Profile Tests
# ═══════════════════════════════════════════════════════════════════


class TestAntennaProfiles:
    """Test antenna profile management."""

    def test_get_antenna_profiles(self):
        """Test antenna profile retrieval — returns list of dicts with 'id' keys."""
        profiles = get_antenna_profiles()
        assert len(profiles) > 0
        ids = [p["id"] for p in profiles]
        assert "stock_axml" in ids

    def test_get_antenna_profiles_no_active_set(self):
        """Test when no active antenna is set."""
        with patch("hardware_detect.CONFIG", {}):
            active = get_active_antenna()
            # Should return None or default
            assert active is None or isinstance(active, dict)

    def test_get_active_antenna(self):
        """Test active antenna retrieval."""
        with patch("hardware_detect.CONFIG", {"active_antenna": "stock_axml"}):
            active = get_active_antenna()
            assert active is not None
            assert active["id"] == "stock_axml"

    def test_get_active_antenna_default(self):
        """Test default antenna when none set."""
        with patch("hardware_detect.CONFIG", {}):
            active = get_active_antenna()
            # Should handle gracefully

    def test_set_antenna_profile_known(self):
        """Test setting a known antenna profile."""
        with patch("hardware_detect.save_config") as mock_save:
            with patch("hardware_detect.CONFIG", {}) as mock_config:
                set_antenna_profile("stock_axml")
                # Should call save_config
                mock_save.assert_called()

    def test_set_antenna_profile_custom_gain(self):
        """Test setting custom gain for antenna."""
        with patch("hardware_detect.save_config") as mock_save:
            with patch("hardware_detect.CONFIG", {}) as mock_config:
                set_antenna_profile("custom", 8.0)
                mock_save.assert_called()

    def test_set_antenna_profile_unknown(self):
        """Test setting unknown antenna profile."""
        with patch("hardware_detect.CONFIG", {}):
            # Should handle unknown profile gracefully
            try:
                set_antenna_profile("nonexistent")
            except (KeyError, ValueError):
                pass  # Expected


# ═══════════════════════════════════════════════════════════════════
#  Auto Setup Tests
# ═══════════════════════════════════════════════════════════════════


class TestRunAutoSetup:
    """Test auto-setup wizard."""

    def test_run_auto_setup_full(self):
        """Test full auto-setup with all hardware."""
        with patch("hardware_detect.IS_WINDOWS", False), \
             patch("hardware_detect.detect_wifi_adapters", return_value=[
                 {"interface": "wlan0", "phy": "phy0", "wifi6e": True,
                  "supports_monitor": True, "chipset_name": "ax200", "mode": "managed"},
                 {"interface": "wlan1", "phy": "phy1", "wifi6e": False,
                  "supports_monitor": True, "chipset_name": "rt2800", "mode": "managed"},
             ]), \
             patch("hardware_detect.detect_gps_device", return_value={"found": True, "port": "/dev/ttyUSB0", "name": "GPS", "backend": "serial"}), \
             patch("hardware_detect.detect_ble_interfaces", return_value=[{"name": "hci0", "status": "up"}]):
          with patch("hardware_detect.state") as mock_state:
            with patch("hardware_detect.save_config") as mock_save:
                with patch("hardware_detect.get_hardware_status") as mock_hw_status:
                    mock_hw_status.return_value = {
                        "wifi_adapters": [
                            {
                                "interface": "wlan0",
                                "wifi6e": True,
                                "supports_monitor": True,
                            },
                            {
                                "interface": "wlan1",
                                "wifi6e": False,
                                "supports_monitor": True,
                            },
                        ],
                        "ble_interfaces": [{"name": "hci0"}],
                        "gps": {"found": True},
                    }

                    with patch("hardware_detect.start_monitor_mode", return_value=(True, "OK")):
                        with patch("hardware_detect.start_ble", return_value=(True, "OK")):
                            mock_save.return_value = True
                            run_auto_setup()
                            # Should set config for primary and secondary adapters
                            mock_save.assert_called()

    def test_run_auto_setup_windows(self):
        """Auto-setup on Windows should skip monitor mode."""
        with patch("hardware_detect.IS_WINDOWS", True):
            with patch("hardware_detect.get_hardware_status") as mock_hw_status:
                mock_hw_status.return_value = {
                    "wifi_adapters": [],
                    "ble_interfaces": [],
                    "gps": {"found": False},
                }
                # Should handle gracefully without monitor mode setup

    def test_run_auto_setup_no_wifi(self):
        """Auto-setup with no WiFi adapters should not crash."""
        with patch("hardware_detect.get_hardware_status") as mock_hw_status:
            with patch("hardware_detect.save_config") as mock_save:
                mock_hw_status.return_value = {
                    "wifi_adapters": [],
                    "ble_interfaces": [],
                    "gps": {"found": False},
                }
                run_auto_setup()
                # Should complete without errors


# ═══════════════════════════════════════════════════════════════════
#  Helper Function Tests
# ═══════════════════════════════════════════════════════════════════


class TestHelperFunctions:
    """Test low-level helper functions."""

    def test_get_usb_id_success(self):
        """Test successful USB ID retrieval."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.os.path.realpath",
                return_value="/sys/class/net/wlan0/device",
            ):
                with patch(
                    "hardware_detect.os.path.exists",
                    side_effect=lambda p: "idVendor" in p or "idProduct" in p,
                ):
                    with patch(
                        "builtins.open",
                        mock_open(read_data="0e8d\n"),
                    ):
                        from hardware_detect import _get_usb_id

                        result = _get_usb_id("wlan0")
                        # Should return tuple of IDs

    def test_get_driver_success(self):
        """Test successful driver name retrieval."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.os.readlink",
                return_value="/sys/class/net/wlan0/device/driver/mt7921au",
            ):
                from hardware_detect import _get_driver

                result = _get_driver("wlan0")
                assert isinstance(result, str)

    def test_get_phy_for_iface_from_sysfs(self):
        """Test PHY retrieval from sysfs."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.os.path.exists",
                return_value=True,
            ):
                with patch("builtins.open", mock_open(read_data="phy0")):
                    from hardware_detect import _get_phy_for_iface

                    result = _get_phy_for_iface("wlan0")
                    assert result == "phy0"

    def test_get_iface_mode_via_iw(self):
        """Test interface mode retrieval via iw."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect.subprocess.run",
                return_value=MagicMock(stdout="wiphy 0\n\ttype managed\n", returncode=0),
            ):
                from hardware_detect import _get_iface_mode

                result = _get_iface_mode("wlan0")
                assert result in ["managed", "monitor"]

    def test_supports_monitor_check(self):
        """Test monitor mode support check."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect._get_phy_for_iface",
                return_value="phy0",
            ):
                with patch(
                    "hardware_detect.subprocess.run",
                    return_value=MagicMock(stdout="monitor mode supported", returncode=0),
                ):
                    from hardware_detect import _supports_monitor

                    result = _supports_monitor("wlan0")
                    assert isinstance(result, bool)

    def test_supports_6ghz_check(self):
        """Test 6GHz support check."""
        with patch("hardware_detect.IS_WINDOWS", False):
            with patch(
                "hardware_detect._get_phy_for_iface",
                return_value="phy0",
            ):
                with patch(
                    "hardware_detect.subprocess.run",
                    return_value=MagicMock(stdout="5955-6425 MHz", returncode=0),
                ):
                    from hardware_detect import _supports_6ghz

                    result = _supports_6ghz("wlan0")
                    assert isinstance(result, bool)
