import time
import pytest
from unittest.mock import MagicMock, patch, call, mock_open
import subprocess


@pytest.fixture
def mock_config():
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


class TestStopMonitorMode:
    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_success(self, mock_state_obj, mock_config, mock_run):
        mock_config.get.return_value = "wlan0mon"
        mock_run.return_value.returncode = 0
        from system_control import stop_monitor_mode
        success, msg = stop_monitor_mode(iface="wlan0mon")
        assert success is True
        assert "Managed mode restored on wlan0mon" in msg
        assert mock_run.call_count == 3

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_no_interface(self, mock_state_obj, mock_config, mock_run):
        mock_config.get.return_value = None
        from system_control import stop_monitor_mode
        success, msg = stop_monitor_mode()
        assert success is False
        assert "No interface configured" in msg
        mock_run.assert_not_called()

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    @pytest.mark.parametrize("exception,expected_msg", [
        (subprocess.TimeoutExpired("cmd", 5), "Command timed out"),
        (FileNotFoundError("iw not found"), "iw/ip not found"),
    ])
    def test_stop_monitor_mode_errors(self, mock_state_obj, mock_config, mock_run, exception, expected_msg):
        mock_config.get.return_value = "wlan0mon"
        mock_run.side_effect = exception
        from system_control import stop_monitor_mode
        success, msg = stop_monitor_mode(iface="wlan0mon")
        assert success is False
        assert expected_msg in msg

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_6g_flag(self, mock_state_obj, mock_config, mock_run):
        mock_config.get.side_effect = lambda k, d=None: "wlan1mon" if k == "wifi_interface_6g" else d
        mock_run.return_value.returncode = 0
        from system_control import stop_monitor_mode
        success, msg = stop_monitor_mode(is_6g=True)
        assert success is True
        assert mock_run.call_count == 3

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_monitor_mode_subprocess_commands(self, mock_state_obj, mock_config, mock_run):
        mock_config.get.return_value = "wlan0mon"
        mock_run.return_value.returncode = 0
        from system_control import stop_monitor_mode
        stop_monitor_mode(iface="wlan0mon")
        expected_calls = [
            call(["ip", "link", "set", "wlan0mon", "down"], capture_output=True, timeout=5),
            call(["iw", "wlan0mon", "set", "type", "managed"], capture_output=True, timeout=5),
            call(["ip", "link", "set", "wlan0mon", "up"], capture_output=True, timeout=5),
        ]
        mock_run.assert_has_calls(expected_calls)


class TestStopBLE:
    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    @pytest.mark.parametrize("iface", ["hci0", "hci1", None])
    def test_stop_ble(self, mock_state_obj, mock_config, mock_run, iface):
        mock_config.get.return_value = "hci0" if iface is None else iface
        mock_run.return_value.returncode = 0
        from system_control import stop_ble
        success, msg = stop_ble(iface=iface) if iface else stop_ble()
        assert success is True
        expected_iface = iface or "hci0"
        mock_run.assert_called_once_with(
            ["hciconfig", expected_iface, "down"],
            capture_output=True,
            timeout=5
        )

    @patch("system_control.subprocess.run")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_stop_ble_exception(self, mock_state_obj, mock_config, mock_run):
        mock_config.get.return_value = "hci0"
        mock_run.side_effect = RuntimeError("hciconfig failed")
        from system_control import stop_ble
        success, msg = stop_ble()
        assert success is False
        assert "hciconfig failed" in msg


class TestDownloadOUIDatabase:
    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_success(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests
        mock_response = MagicMock()
        mock_response.iter_content.return_value = [b"test_data_chunk"]
        mock_requests.get.return_value = mock_response
        mock_config.__getitem__.return_value = "/tmp/oui.txt"
        mock_state_obj.oui_db = {"AA:BB:CC": "Vendor"}
        from system_control import download_oui_database
        with patch("builtins.open", mock_open()):
            success, msg = download_oui_database()
        assert success is True
        assert "Loaded" in msg
        mock_load_oui.assert_called_once()

    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_requests_not_available(self, mock_state_obj, mock_config, mock_get_requests):
        mock_get_requests.return_value = None
        from system_control import download_oui_database
        success, msg = download_oui_database()
        assert success is False
        assert "requests library not installed" in msg

    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_all_sources_fail(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests
        mock_requests.get.side_effect = Exception("Connection failed")
        mock_requests.ConnectionError = Exception
        from system_control import download_oui_database
        success, msg = download_oui_database()
        assert success is False
        assert "All sources failed" in msg
        mock_load_oui.assert_not_called()

    @patch("system_control.load_oui_database")
    @patch("system_control._get_requests")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_download_oui_streams_chunks(self, mock_state_obj, mock_config, mock_get_requests, mock_load_oui):
        mock_requests = MagicMock()
        mock_get_requests.return_value = mock_requests
        chunks = [b"chunk1", b"chunk2", b"chunk3"]
        mock_response = MagicMock()
        mock_response.iter_content.return_value = chunks
        mock_requests.get.return_value = mock_response
        mock_config.__getitem__.return_value = "/tmp/oui.txt"
        from system_control import download_oui_database
        with patch("builtins.open", mock_open()) as mock_file:
            download_oui_database()
        mock_response.iter_content.assert_called_once_with(chunk_size=8192)
        assert mock_file().write.call_count >= 1


class TestGetSystemStatus:
    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_returns_dict(self, mock_state_obj, mock_config, mock_hw_status):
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
        status = get_system_status()
        assert isinstance(status, dict)
        required_keys = ["wifi_count", "ble_count", "chain_count", "alert_count", "uptime",
                        "monitor_mode", "monitor_mode_6g", "ble_active", "pcap_active"]
        for key in required_keys:
            assert key in status

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    @pytest.mark.parametrize("devices,ble,chains,alerts,expect_counts", [
        (2, 2, 3, 4, {"wifi": 2, "ble": 2, "chain": 3, "alert": 4}),
        (0, 0, 0, 0, {"wifi": 0, "ble": 0, "chain": 0, "alert": 0}),
        (5, 3, 2, 1, {"wifi": 5, "ble": 3, "chain": 2, "alert": 1}),
    ])
    def test_get_system_status_counts(self, mock_state_obj, mock_config, mock_hw_status,
                                       devices, ble, chains, alerts, expect_counts):
        mock_state_obj.device_history = {f"dev{i}": {} for i in range(devices)}
        mock_state_obj.ble_devices = {f"ble{i}": {} for i in range(ble)}
        mock_state_obj.reported_chains = {f"chain{i}": {} for i in range(chains)}
        mock_state_obj.recent_alerts = [{} for _ in range(alerts)]
        mock_hw_status.return_value = {"wifi_adapters": [], "ble_interfaces": [], "antenna": {}}
        mock_config.get.side_effect = lambda k, d=None: d
        from system_control import get_system_status
        status = get_system_status()
        assert status["wifi_count"] == expect_counts["wifi"]
        assert status["ble_count"] == expect_counts["ble"]
        assert status["chain_count"] == expect_counts["chain"]
        assert status["alert_count"] == expect_counts["alert"]

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_uptime_calculation(self, mock_state_obj, mock_config, mock_hw_status):
        current_time = time.time()
        mock_state_obj.start_time = current_time - 7265
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []
        mock_hw_status.return_value = {"wifi_adapters": [], "ble_interfaces": [], "antenna": {}}
        mock_config.get.side_effect = lambda k, d=None: d
        from system_control import get_system_status
        status = get_system_status()
        assert "02:01" in status["uptime"]

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_rules_triggered(self, mock_state_obj, mock_config, mock_hw_status):
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []
        mock_rules_engine = MagicMock()
        mock_rules_engine.get_rules_status.return_value = {"trigger_counts": {"rule1": 5, "rule2": 3}}
        mock_state_obj.rules_engine = mock_rules_engine
        mock_hw_status.return_value = {"wifi_adapters": [], "ble_interfaces": [], "antenna": {}}
        mock_config.get.side_effect = lambda k, d=None: d
        from system_control import get_system_status
        status = get_system_status()
        assert status["rules_triggered"] == 8

    @patch("system_control.get_hardware_status")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_get_system_status_rules_engine_error(self, mock_state_obj, mock_config, mock_hw_status):
        mock_state_obj.device_history = {}
        mock_state_obj.ble_devices = {}
        mock_state_obj.reported_chains = {}
        mock_state_obj.recent_alerts = []
        mock_rules_engine = MagicMock()
        mock_rules_engine.get_rules_status.side_effect = Exception("Engine error")
        mock_state_obj.rules_engine = mock_rules_engine
        mock_hw_status.return_value = {"wifi_adapters": [], "ble_interfaces": [], "antenna": {}}
        mock_config.get.side_effect = lambda k, d=None: d
        from system_control import get_system_status
        status = get_system_status()
        assert status["rules_triggered"] == 0


class TestStartPcapCapture:
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_start_pcap_capture_already_running(self, mock_state_obj, mock_config):
        mock_state_obj.pcap_active = True
        from system_control import start_pcap_capture
        success, msg = start_pcap_capture()
        assert success is False
        assert "already running" in msg

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    @pytest.mark.parametrize("filename", ["test_capture.pcap", None])
    def test_start_pcap_capture(self, mock_state_obj, mock_config, filename):
        import tempfile
        mock_state_obj.pcap_active = False
        mock_config.get.return_value = tempfile.gettempdir()
        from system_control import start_pcap_capture
        success, filepath = start_pcap_capture(filename=filename) if filename else start_pcap_capture()
        assert success is True
        if filename:
            assert "test_capture.pcap" in filepath
        else:
            assert "aegis6_" in filepath and filepath.endswith(".pcap")
        assert mock_state_obj.pcap_active is True
        assert mock_state_obj.pcap_writer is not None
        mock_state_obj.pcap_writer.close()


class TestStopPcapCapture:
    @patch("system_control.state")
    def test_stop_pcap_capture_success(self, mock_state_obj):
        mock_writer = MagicMock()
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = mock_writer
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        from system_control import stop_pcap_capture
        success, filepath = stop_pcap_capture()
        assert success is True
        assert filepath == "/tmp/capture.pcap"
        mock_writer.close.assert_called_once()
        assert mock_state_obj.pcap_active is False

    @patch("system_control.state")
    def test_stop_pcap_capture_not_running(self, mock_state_obj):
        mock_state_obj.pcap_active = False
        from system_control import stop_pcap_capture
        success, msg = stop_pcap_capture()
        assert success is False
        assert "No capture running" in msg

    @patch("system_control.state")
    @pytest.mark.parametrize("has_writer", [True, False])
    def test_stop_pcap_capture_cleanup(self, mock_state_obj, has_writer):
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = MagicMock() if has_writer else None
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time()
        from system_control import stop_pcap_capture
        stop_pcap_capture()
        assert mock_state_obj.pcap_active is False
        assert mock_state_obj.pcap_file is None
        assert mock_state_obj.pcap_start_time == 0.0

    @patch("system_control.state")
    def test_stop_pcap_capture_exception(self, mock_state_obj):
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_writer = MagicMock()
        mock_state_obj.pcap_writer.close.side_effect = RuntimeError("Close error")
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        from system_control import stop_pcap_capture
        success, msg = stop_pcap_capture()
        assert success is False
        assert "Close error" in msg


class TestCheckPcapRotation:
    @patch("system_control.state")
    def test_check_pcap_rotation_not_active(self, mock_state_obj):
        mock_state_obj.pcap_active = False
        from system_control import check_pcap_rotation
        assert check_pcap_rotation() is False

    @patch("system_control.stop_pcap_capture")
    @patch("system_control.start_pcap_capture")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    @pytest.mark.parametrize("duration_offset,size_mb,should_rotate", [
        (3700, 50, True),   # Duration exceeded
        (100, 105, True),   # Size exceeded
        (1800, 50, False),  # Within limits
        (10000, 200, False),  # Disabled (0 limits)
    ])
    def test_check_pcap_rotation_cases(self, mock_state_obj, mock_config, mock_start_pcap, mock_stop_pcap,
                                        duration_offset, size_mb, should_rotate):
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/tmp/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - duration_offset

        max_size = 100 if should_rotate and size_mb > 100 else (0 if duration_offset > 9000 else 100)
        max_duration = 3600 if duration_offset <= 9000 else 0

        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": max_size,
            "pcap_max_duration_sec": max_duration,
        }.get(k, d)

        from system_control import check_pcap_rotation
        with patch("os.path.getsize", return_value=size_mb * 1024 * 1024):
            rotated = check_pcap_rotation()
        assert rotated is should_rotate

    @patch("system_control.stop_pcap_capture")
    @patch("system_control.start_pcap_capture")
    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_file_not_found(self, mock_state_obj, mock_config, mock_start_pcap, mock_stop_pcap):
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = "/nonexistent/capture.pcap"
        mock_state_obj.pcap_start_time = time.time() - 100
        mock_config.get.side_effect = lambda k, d=None: {
            "pcap_max_size_mb": 100,
            "pcap_max_duration_sec": 3600,
        }.get(k, d)
        from system_control import check_pcap_rotation
        with patch("os.path.getsize", side_effect=OSError("File not found")):
            rotated = check_pcap_rotation()
        assert rotated is False
        mock_stop_pcap.assert_not_called()

    @patch("system_control.CONFIG")
    @patch("system_control.state")
    def test_check_pcap_rotation_no_pcap_file(self, mock_state_obj, mock_config):
        mock_state_obj.pcap_active = True
        mock_state_obj.pcap_file = None
        from system_control import check_pcap_rotation
        assert check_pcap_rotation() is False
