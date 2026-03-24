"""
Tests for system_control.py — System control operations (monitor mode, BLE, PCAP, OUI).
Run: python -m pytest tests/test_system_control.py -v
"""

import os
import time
import pytest
from unittest.mock import MagicMock, patch, call, mock_open
from io import BytesIO
import subprocess


# ═══════════════════════════════════════════════════════════════════
#  Fixtures
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_config():
    """Mock CONFIG dict with test defaults."""
    return {
        "wifi_interface": "wlan0mon",
        "wifi_interface_6g": "wlan1mon",
        "ble_interface": "hci0",
        "oui_path": "/tmp/test_oui.txt",
        "pcap_dir": "captures",
        "pcap_max_size_mb": 100,
        "pcap_max_duration_sec": 3600,
    }


@pytest.fixture
def mock_state():
    """Mock global state object."""
    state = MagicMock()
    state.monitor_mode_active = False
    state.monitor_mode_6g_active = False
    state.ble_active = False
    state.pcap_active = False
    state.pcap_writer = None
    state.pcap_file = None
    state.pcap_start_time = 0.0
    state.device_history = {}
    state.ble_devices = {}
    state.reported_chains = {}
    state.recent_alerts = []
    state.current_channel = "6"
    state.gps_cache = {}
    state.lock = MagicMock()
    state.lock.__enter__ = MagicMock(return_value=None)
    state.lock.__exit__ = MagicMock(return_value=None)
    state.start_time = time.time()
    state.rules_engine = None
    state.countermeasures_active = False
    state.active_mission = None
    state.oui_db = {}
    return state


# ═══════════════════════════════════════════════════════════════════
#  Tests: stop_monitor_mode
# ═══════════════════════════════════════════════════════════════════

class TestStopMonitorMode:
    """Tests for stop_monitor_mode function."""

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_success(self, mock_state_obj, mock_config, mock_run):
        """Test successful restoration of managed mode."""
        # Setup
        mock_config.get.return_value = "wlan0mon"
        mock_state_obj.monitor_mode_active = False

        from system_control import stop_monitor_mode

        # Execute
        success, msg = stop_monitor_mode(iface="wlan0mon")

        # Assert
        assert success is True
        assert "Managed mode restored on wlan0mon" in msg
        assert mock_run.call_count == 3
        mock_state_obj.monitor_mode_active = False

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_no_interface(self, mock_state_obj, mock_config, mock_run):
        """Test when no interface is configured."""
        # Setup
        mock_config.get.return_value = None

        from system_control import stop_monitor_mode

        # Execute
        success, msg = stop_monitor_mode()

        # Assert
        assert success is False
        assert "No interface configured" in msg
        mock_run.assert_not_called()

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_timeout(self, mock_state_obj, mock_config, mock_run):
        """Test handling of subprocess timeout."""
        # Setup
        mock_config.get.return_value = "wlan0mon"
        mock_run.side_effect = subprocess.TimeoutExpired("cmd", 5)

        from system_control import stop_monitor_mode

        # Execute
        success, msg = stop_monitor_mode(iface="wlan0mon")

        # Assert
        assert success is False
        assert "Command timed out" in msg

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_file_not_found(self, mock_state_obj, mock_config, mock_run):
        """Test handling when ip/iw not found."""
        # Setup
        mock_config.get.return_value = "wlan0mon"
        mock_run.side_effect = FileNotFoundError("iw not found")

        from system_control import stop_monitor_mode

        # Execute
        success, msg = stop_monitor_mode(iface="wlan0mon")

        # Assert
        assert success is False
        assert "iw/ip not found" in msg

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_6g_flag(self, mock_state_obj, mock_config, mock_run):
        """Test with 6GHz interface flag."""
        # Setup
        def config_side_effect(key, default=None):
            return "wlan1mon" if key == "wifi_interface_6g" else default

        mock_config.get.side_effect = config_side_effect
        mock_state_obj.monitor_mode_6g_active = False

        from system_control import stop_monitor_mode

        # Execute
        success, msg = stop_monitor_mode(is_6g=True)

        # Assert
        assert success is True
        mock_state_obj.monitor_mode_6g_active = False
        assert mock_run.call_count == 3

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_subprocess_commands(self, mock_state_obj, mock_config, mock_run):
        """Test that correct subprocess commands are executed."""
        # Setup
        mock_config.get.return_value = "wlan0mon"

        from system_control import stop_monitor_mode

        # Execute
        stop_monitor_mode(iface="wlan0mon")

        # Assert
        expected_calls = [
            call(["ip", "link", "set", "wlan0mon", "down"], capture_output=True, timeout=5),
            call(["iw", "wlan0mon", "set", "type", "managed"], capture_output=True, timeout=5),
            call(["ip", "link", "set", "wlan0mon", "up"], capture_output=True, timeout=5),
        ]
        mock_run.assert_has_calls(expected_calls)


# ═══════════════════════════════════════════════════════════════════
#  Tests: stop_ble
# ═══════════════════════════════════════════════════════════════════

class TestStopBLE:
    """Tests for stop_ble function."""

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_ble_success(self, mock_state_obj, mock_config, mock_run):
        """Test successful BLE interface shutdown."""
        # Setup
        mock_config.get.return_value = "hci0"

        from system_control import stop_ble

        # Execute
        success, msg = stop_ble()

        # Assert
        assert success is True
        assert "BLE stopped on hci0" in msg
        mock_run.assert_called_once_with(
            ["hciconfig", "hci0", "down"],
            capture_output=True,
            timeout=5
        )
        assert mock_state_obj.ble_active is False

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_ble_custom_interface(self, mock_state_obj, mock_config, mock_run):
        """Test BLE stop with custom interface."""
        # Setup
        from system_control import stop_ble

        # Execute
        success, msg = stop_ble(iface="hci1")

        # Assert
        assert success is True
        mock_run.assert_called_once_with(
            ["hciconfig", "hci1", "down"],
            capture_output=True,
            timeout=5
        )

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_ble_exception(self, mock_state_obj, mock_config, mock_run):
        """Test BLE stop with subprocess exception."""
        # Setup
        mock_config.get.return_value = "hci0"
        mock_run.side_effect = RuntimeError("hciconfig failed")

        from system_control import stop_ble

        # Execute
        success, msg = stop_ble()

        # Assert
        assert success is False
        assert "hciconfig failed" in msg
        assert mock_state_obj.ble_active is False

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_ble_sets_state(self, mock_state_obj, mock_config, mock_run):
        """Test that state.ble_active is always set to False."""
        # Setup
        mock_config.get.return_value = "hci0"
        mock_state_obj.ble_active = True

        from system_control import stop_ble

        # Execute
        stop_ble()

        # Assert
        assert mock_state_obj.ble_active is False


# ═══════════════════════════════════════════════════════════════════
#  Tests: download_oui_database
# ═══════════════════════════════════════════════════════════════════

class TestDownloadOUIDatabase:
    """Tests for download_oui_database function."""

    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_success(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        """Test successful OUI database download."""
        # Setup
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests

        mock_response = MagicMock()
        mock_response.iter_content.return_value = [b"test_data_chunk"]
        mock_requests.get.return_value = mock_response

        mock_config.__getitem__.return_value = "/tmp/oui.txt"
        mock_state_obj.oui_db = {"AA:BB:CC": "Vendor"}

        from system_control import download_oui_database

        # Execute
        with patch("builtins.open", mock_open()):
            success, msg = download_oui_database()

        # Assert
        assert success is True
        assert "Loaded" in msg
        mock_load_oui.assert_called_once()

    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_requests_not_available(self, mock_state_obj, mock_config, mock_get_requests):
        """Test when requests library is not available."""
        # Setup
        mock_get_requests.return_value = None

        from system_control import download_oui_database

        # Execute
        success, msg = download_oui_database()

        # Assert
        assert success is False
        assert "requests library not installed" in msg

    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_all_urls_fail(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        """Test when all OUI source URLs fail."""
        # Setup
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests

        # Simulate connection error for all URLs
        mock_requests.get.side_effect = Exception("Connection failed")
        mock_requests.ConnectionError = Exception

        from system_control import download_oui_database

        # Execute
        success, msg = download_oui_database()

        # Assert
        assert success is False
        assert "All sources failed" in msg
        mock_load_oui.assert_not_called()

    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_http_error(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        """Test handling of HTTP errors (e.g., 404, 403) - caught by generic except."""
        # Setup
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests

        # Create a proper exception that requests would raise
        mock_response = MagicMock()
        mock_response.raise_for_status.side_effect = RuntimeError("404 Not Found")
        mock_requests.get.return_value = mock_response
        # Ensure requests.ConnectionError exists as a proper exception class
        mock_requests.ConnectionError = Exception

        from system_control import download_oui_database

        # Execute
        success, msg = download_oui_database()

        # Assert - should fail all URLs and return error
        assert success is False
        assert "All sources failed" in msg

    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_streams_chunks(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        """Test that OUI download uses chunked reading."""
        # Setup
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests

        chunks = [b"chunk1", b"chunk2", b"chunk3"]
        mock_response = MagicMock()
        mock_response.iter_content.return_value = chunks
        mock_requests.get.return_value = mock_response

        mock_config.__getitem__.return_value = "/tmp/oui.txt"
        mock_state_obj.oui_db = {}

        from system_control import download_oui_database

        # Execute
        with patch("builtins.open", mock_open()) as mock_file:
            download_oui_database()

        # Assert
        mock_response.iter_content.assert_called_once_with(chunk_size=8192)
        # Verify that file.write was called for each chunk
        assert mock_file().write.call_count >= 1


# ═══════════════════════════════════════════════════════════════════
#  Tests: get_system_status
# ═══════════════════════════════════════════════════════════════════

class TestGetSystemStatus:
    """Tests for get_system_status function."""

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_returns_dict(self, mock_state_obj, mock_config, mock_hw_status):
        """Test that get_system_status returns a dictionary with expected keys."""
        # Setup
        mock_hw_status.return_value = {
            "wifi_adapters": [{"name": "wlan0mon"}],
            "ble_interfaces": [{"name": "hci0"}],
            "antenna": {"type": "internal"},
        }
        mock_config.get.side_effect = lambda k, d=None: {
            "setup_complete": True,
            "wifi_interface": "wlan0mon",
            "wifi_interface_6g": None,
        }.get(k, d)

        from system_control import get_system_status

        # Execute
        status = get_system_status()

        # Assert
        assert isinstance(status, dict)
        assert "wifi_count" in status
        assert "ble_count" in status
        assert "chain_count" in status
        assert "alert_count" in status
        assert "uptime" in status
        assert "monitor_mode" in status
        assert "monitor_mode_6g" in status
        assert "ble_active" in status
        assert "pcap_active" in status

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_counts(self, mock_state_obj, mock_config, mock_hw_status):
        """Test that device/alert counts are accurate."""
        # Setup
        mock_state_obj.device_history = {"aa:bb:cc:dd:ee:ff": {}, "11:22:33:44:55:66": {}}
        mock_state_obj.ble_devices = {"aa:bb:cc:00:00:01": {}, "aa:bb:cc:00:00:02": {}}
        mock_state_obj.reported_chains = {"chain_1": {}, "chain_2": {}, "chain_3": {}}
        mock_state_obj.recent_alerts = [{}, {}, {}, {}]

        mock_hw_status.return_value = {
            "wifi_adapters": [],
            "ble_interfaces": [],
            "antenna": {},
        }
        mock_config.get.side_effect = lambda k, d=None: d

        from system_control import get_system_status

        # Execute
        status = get_system_status()

        # Assert
        assert status["wifi_count"] == 2
        assert status["ble_count"] == 2
        assert status["chain_count"] == 3
        assert status["alert_count"] == 4

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_uptime_calculation(self, mock_state_obj, mock_config, mock_hw_status):
        """Test that uptime is calculated correctly."""
        # Setup
        current_time = time.time()
        mock_state_obj.start_time = current_time - 7265  # 2 hours + 1 minute + 5 seconds
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []

        mock_hw_status.return_value = {
            "wifi_adapters": [],
            "ble_interfaces": [],
            "antenna": {},
        }
        mock_config.get.side_effect = lambda k, d=None: d

        from system_control import get_system_status

        # Execute
        status = get_system_status()

        # Assert
        assert "02:01" in status["uptime"]  # Should be "02:01"

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_config_values(self, mock_state_obj, mock_config, mock_hw_status):
        """Test that CONFIG values are properly included."""
        # Setup
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []

        mock_hw_status.return_value = {
            "wifi_adapters": [{"name": "wlan0mon"}],
            "ble_interfaces": [{"name": "hci0"}],
            "antenna": {"type": "internal"},
        }

        def config_side_effect(key, default=None):
            cfg = {
                "setup_complete": True,
                "wifi_interface": "wlan0mon",
                "wifi_interface_6g": "wlan1mon",
            }
            return cfg.get(key, default)

        mock_config.get.side_effect = config_side_effect

        from system_control import get_system_status

        # Execute
        status = get_system_status()

        # Assert
        assert status["setup_complete"] is True
        assert status["wifi_interface"] == "wlan0mon"
        assert status["wifi_interface_6g"] == "wlan1mon"

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_rules_triggered(self, mock_state_obj, mock_config, mock_hw_status):
        """Test rules_triggered count when rules_engine is available."""
        # Setup
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []

        mock_rules_engine = MagicMock()
        mock_rules_engine.get_rules_status.return_value = {
            "trigger_counts": {"rule1": 5, "rule2": 3}
        }
        mock_state_obj.rules_engine = mock_rules_engine

        mock_hw_status.return_value = {
            "wifi_adapters": [],
            "ble_interfaces": [],
            "antenna": {},
        }
        mock_config.get.side_effect = lambda k, d=None: d

        from system_control import get_system_status

        # Execute
        status = get_system_status()

        # Assert
        assert status["rules_triggered"] == 8  # 5 + 3

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_rules_engine_error(self, mock_state_obj, mock_config, mock_hw_status):
        """Test graceful handling when rules_engine.get_rules_status fails."""
        # Setup
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []

        mock_rules_engine = MagicMock()
        mock_rules_engine.get_rules_status.side_effect = Exception("Engine error")
        mock_state_obj.rules_engine = mock_rules_engine

        mock_hw_status.return_value = {
            "wifi_adapters": [],
            "ble_interfaces": [],
            "antenna": {},
        }
        mock_config.get.side_effect = lambda k, d=None: d

        from system_control import get_system_status

        # Execute
        status = get_system_status()

        # Assert - should return 0 for rules_triggered, not crash
        assert status["rules_triggered"] == 0


# ═══════════════════════════════════════════════════════════════════
#  Tests: start_pcap_capture
# ═══════════════════════════════════════════════════════════════════

class TestStartPcapCapture:
    """Tests for start_pcap_capture function - integration tests with mocked state/config."""

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_start_pcap_capture_already_running(self, mock_state_obj, mock_config):
        """Test that starting when capture is already running returns error."""
        # Setup
        mock_state_obj.pcap_active = True

        from system_control import start_pcap_capture

        # Execute
        success, msg = start_pcap_capture()

        # Assert
        assert success is False
        assert "already running" in msg

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_start_pcap_capture_with_filename(self, mock_state_obj, mock_config):
        """Test PCAP capture start with explicit filename."""
        # Setup
        import tempfile
        mock_state_obj.pcap_active = False
        mock_config.get.return_value = tempfile.gettempdir()

        from system_control import start_pcap_capture

        # Execute - use real scapy
        success, filepath = start_pcap_capture(filename="test_capture.pcap")

        # Assert
        assert success is True
        assert "test_capture.pcap" in filepath
        assert mock_state_obj.pcap_active is True
        assert mock_state_obj.pcap_file is not None
        assert mock_state_obj.pcap_writer is not None
        assert mock_state_obj.pcap_start_time > 0

        # Cleanup
        mock_state_obj.pcap_writer.close()

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_start_pcap_capture_auto_filename_format(self, mock_state_obj, mock_config):
        """Test automatic filename generation includes aegis6 prefix and .pcap extension."""
        # Setup
        import tempfile
        mock_state_obj.pcap_active = False
        mock_config.get.return_value = tempfile.gettempdir()

        from system_control import start_pcap_capture

        # Execute
        success, filepath = start_pcap_capture()

        # Assert
        assert success is True
        assert "aegis6_" in filepath
        assert filepath.endswith(".pcap")

        # Cleanup
        mock_state_obj.pcap_writer.close()


# ═══════════════════════════════════════════════════════════════════
#  Tests: stop_pcap_capture
# ═══════════════════════════════════════════════════════════════════

class TestStopPcapCapture:
    """Tests for stop_pcap_capture function."""

    @patch("system_control.state")
    def test_stop_pcap_capture_success(self, mock_state_obj):
        """Test successful PCAP capture stop."""
        # Setup
        mock_writer = MagicMock()
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = mock_writer
        mock_state_obj.pcap_file = "/tmp/capture.pcap"

        from system_control import stop_pcap_capture

        # Execute
        success, filepath = stop_pcap_capture()

        # Assert
        assert success is True
        assert filepath == "/tmp/capture.pcap"
        # Verify writer.close was called before it was set to None
        mock_writer.close.assert_called_once()
        assert mock_state_obj.pcap_active is False
        assert mock_state_obj.pcap_file is None
        assert mock_state_obj.pcap_start_time == 0.0

    @patch("system_control.state")
    def test_stop_pcap_capture_not_running(self, mock_state_obj):
        """Test stopping when no capture is running."""
        # Setup
        mock_state_obj.pcap_active = False

        from system_control import stop_pcap_capture

        # Execute
        success, msg = stop_pcap_capture()

        # Assert
        assert success is False
        assert "No capture running" in msg

    @patch("system_control.state")
    def test_stop_pcap_capture_cleans_up_state(self, mock_state_obj):
        """Test that stop_pcap_capture properly cleans up all state."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = MagicMock()
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time()

        from system_control import stop_pcap_capture

        # Execute
        stop_pcap_capture()

        # Assert
        assert mock_state_obj.pcap_active is False
        assert mock_state_obj.pcap_writer is None
        assert mock_state_obj.pcap_file is None
        assert mock_state_obj.pcap_start_time == 0.0

    @patch("system_control.state")
    def test_stop_pcap_capture_no_writer(self, mock_state_obj):
        """Test stopping when pcap_writer is None."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = None
        mock_state_obj.pcap_file = "/tmp/capture.pcap"

        from system_control import stop_pcap_capture

        # Execute
        success, msg = stop_pcap_capture()

        # Assert
        assert success is True
        assert mock_state_obj.pcap_active is False

    @patch("system_control.state")
    def test_stop_pcap_capture_exception(self, mock_state_obj):
        """Test exception handling during stop."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = MagicMock()
        mock_state_obj.pcap_writer.close.side_effect = RuntimeError("Close error")
        mock_state_obj.pcap_file = "/tmp/capture.pcap"

        from system_control import stop_pcap_capture

        # Execute
        success, msg = stop_pcap_capture()

        # Assert
        assert success is False
        assert "Close error" in msg


# ═══════════════════════════════════════════════════════════════════
#  Tests: check_pcap_rotation
# ═══════════════════════════════════════════════════════════════════

class TestCheckPcapRotation:
    """Tests for check_pcap_rotation function."""

    @patch("system_control.state")
    def test_check_pcap_rotation_not_active(self, mock_state_obj):
        """Test check returns False when PCAP is not active."""
        # Setup
        mock_state_obj.pcap_active = False

        from system_control import check_pcap_rotation

        # Execute
        rotated = check_pcap_rotation()

        # Assert
        assert rotated is False

    @patch("system_control.stop_pcap_capture")
    @patch("system_control.start_pcap_capture")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_duration_exceeded(self, mock_state_obj, mock_config, mock_start_pcap, mock_stop_pcap):
        """Test rotation when max duration is exceeded."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - 3700  # 1 hour + 100 seconds

        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": 100,
            "pcap_max_duration_sec": 3600,
        }.get(k, d)

        from system_control import check_pcap_rotation

        # Execute
        rotated = check_pcap_rotation()

        # Assert
        assert rotated is True
        mock_stop_pcap.assert_called_once()
        mock_start_pcap.assert_called_once()

    @patch("system_control.stop_pcap_capture")
    @patch("system_control.start_pcap_capture")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_size_exceeded(self, mock_state_obj, mock_config, mock_start_pcap, mock_stop_pcap):
        """Test rotation when max file size is exceeded."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - 100  # Recent

        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": 100,
            "pcap_max_duration_sec": 3600,
        }.get(k, d)

        from system_control import check_pcap_rotation

        # Execute
        with patch("os.path.getsize", return_value=105 * 1024 * 1024):  # 105 MB
            rotated = check_pcap_rotation()

        # Assert
        assert rotated is True
        mock_stop_pcap.assert_called_once()
        mock_start_pcap.assert_called_once()

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_within_limits(self, mock_state_obj, mock_config):
        """Test no rotation when both duration and size are within limits."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - 1800  # 30 minutes

        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": 100,
            "pcap_max_duration_sec": 3600,
        }.get(k, d)

        from system_control import check_pcap_rotation

        # Execute
        with patch("os.path.getsize", return_value=50 * 1024 * 1024):  # 50 MB
            rotated = check_pcap_rotation()

        # Assert
        assert rotated is False

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_max_disabled(self, mock_state_obj, mock_config):
        """Test no rotation when max size/duration are disabled (0)."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - 10000  # Very old

        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": 0,  # Disabled
            "pcap_max_duration_sec": 0,  # Disabled
        }.get(k, d)

        from system_control import check_pcap_rotation

        # Execute
        rotated = check_pcap_rotation()

        # Assert
        assert rotated is False

    @patch("system_control.stop_pcap_capture")
    @patch("system_control.start_pcap_capture")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_file_not_found(self, mock_state_obj, mock_config, mock_start_pcap, mock_stop_pcap):
        """Test graceful handling when PCAP file doesn't exist."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/nonexistent/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - 100

        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": 100,
            "pcap_max_duration_sec": 3600,
        }.get(k, d)

        from system_control import check_pcap_rotation

        # Execute
        with patch("os.path.getsize", side_effect=OSError("File not found")):
            rotated = check_pcap_rotation()

        # Assert - should not crash, size check should be skipped
        assert rotated is False
        mock_stop_pcap.assert_not_called()

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_no_pcap_file(self, mock_state_obj, mock_config):
        """Test when pcap_file is None."""
        # Setup
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = None

        from system_control import check_pcap_rotation

        # Execute
        rotated = check_pcap_rotation()

        # Assert
        assert rotated is False
