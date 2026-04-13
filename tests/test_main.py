import pytest
import signal
import threading
import time
from unittest.mock import MagicMock, patch
import thread_defs


@pytest.fixture
def mock_state():
    state = MagicMock()
    state.shutdown = MagicMock()
    state.shutdown.is_set = MagicMock(return_value=False)
    state.shutdown.wait = MagicMock()
    state.shutdown.set = MagicMock()
    state.lock = MagicMock()
    state.lock.__enter__ = MagicMock(return_value=None)
    state.lock.__exit__ = MagicMock(return_value=None)
    state.service_status = {}
    state.discovery_scan_requested = False
    state.discovery_scan_interval = 300
    state.last_discovery_scan = time.time()
    return state


@pytest.fixture
def mock_config():
    return {
        "log_json": False,
        "web_host": "0.0.0.0",
        "web_port": 5000,
        "ble_enabled": True,
        "wifi_interface_6g": False,
    }


# ════════════════════════════════════════════════════════════════════
#  _safe_import tests
# ════════════════════════════════════════════════════════════════════

class TestSafeImport:
    @pytest.mark.parametrize("exception_type,error_msg,expected_msg", [
        (ImportError, "No module named 'foo'", "missing package"),
        (ValueError, "Bad value", "import error"),
    ])
    def test_safe_import_exceptions(self, exception_type, error_msg, expected_msg):
        def failing_import():
            raise exception_type(error_msg)
        result, error = thread_defs._safe_import("test_mod", failing_import)
        assert result is None
        assert error is not None
        assert expected_msg in error

    def test_safe_import_success(self):
        def dummy_import():
            return "success_value"
        result, error = thread_defs._safe_import("test_import", dummy_import)
        assert result == "success_value"
        assert error is None


# ════════════════════════════════════════════════════════════════════
#  _signal_handler tests
# ════════════════════════════════════════════════════════════════════

class TestSignalHandler:
    def test_signal_handler_first_signal_sets_shutdown(self, mock_state):
        import main
        mock_state.shutdown.is_set.return_value = False
        with patch("main.state", mock_state):
            with patch.dict("sys.modules", {"database": MagicMock()}):
                with patch("main.logger"):
                    main._signal_handler(signal.SIGINT, None)
                    mock_state.shutdown.set.assert_called_once()

    def test_signal_handler_second_signal_exits(self, mock_state):
        import main
        mock_state.shutdown.is_set.return_value = True
        with patch("main.state", mock_state):
            with patch("main.logger"):
                with patch("main.sys.exit") as mock_exit:
                    main._signal_handler(signal.SIGINT, None)
                    mock_exit.assert_called_once_with(1)


# ════════════════════════════════════════════════════════════════════
#  _safe_thread_target tests
# ════════════════════════════════════════════════════════════════════

class TestSafeThreadTarget:
    def test_safe_thread_target_success(self, mock_state):
        import main
        with patch("main.state", mock_state):
            target_called = []
            def successful_target():
                target_called.append(True)
            wrapper = main._safe_thread_target("TestThread", successful_target)
            wrapper()
            assert target_called == [True]
            assert mock_state.service_status["TestThread"]["status"] == "running"

    @pytest.mark.parametrize("exception_type,exc_msg", [
        (RuntimeError, "crash"),
        (ValueError, "value error"),
    ])
    def test_safe_thread_target_exception_sets_crashed(self, mock_state, exception_type, exc_msg):
        import main
        with patch("main.state", mock_state):
            with patch("main.logger"):
                def crashing_target():
                    raise exception_type(exc_msg)
                wrapper = main._safe_thread_target("CrashService", crashing_target)
                wrapper()
                assert mock_state.service_status["CrashService"]["status"] == "crashed"
                assert exc_msg in mock_state.service_status["CrashService"]["reason"]

    def test_safe_thread_target_uses_lock(self, mock_state):
        import main
        with patch("main.state", mock_state):
            def simple_target():
                pass
            wrapper = main._safe_thread_target("LockTest", simple_target)
            wrapper()
            assert mock_state.service_lock.__enter__.called


# ════════════════════════════════════════════════════════════════════
#  _thread_monitor tests
# ════════════════════════════════════════════════════════════════════

class TestThreadMonitor:
    def test_thread_monitor_detects_dead_thread(self, mock_state):
        import main
        dead_thread = MagicMock()
        dead_thread.is_alive = MagicMock(return_value=False)
        tracked = [("DeadService", dead_thread, lambda: None)]
        with patch("main._tracked_threads", tracked):
            with patch("main.state", mock_state):
                with patch("main.logger"):
                    mock_state.shutdown.is_set.side_effect = [False, False, True]
                    mock_state.shutdown.wait = MagicMock()
                    main._thread_monitor()
                    assert mock_state.service_status["DeadService"]["status"] == "dead"

    def test_thread_monitor_ignores_alive_threads(self, mock_state):
        import main
        alive_thread = MagicMock()
        alive_thread.is_alive = MagicMock(return_value=True)
        with patch("main._tracked_threads", [("AliveService", alive_thread, lambda: None)]):
            with patch("main.state", mock_state):
                mock_state.shutdown.is_set.return_value = True
                main._thread_monitor()
                assert "AliveService" not in mock_state.service_status

    def test_thread_monitor_exits_on_shutdown(self, mock_state):
        import main
        with patch("main._tracked_threads", []):
            with patch("main.state", mock_state):
                mock_state.shutdown.is_set.return_value = True
                main._thread_monitor()

    def test_thread_monitor_multiple_dead_threads(self, mock_state):
        import main
        dead_thread1 = MagicMock()
        dead_thread1.is_alive = MagicMock(return_value=False)
        dead_thread2 = MagicMock()
        dead_thread2.is_alive = MagicMock(return_value=False)
        tracked = [
            ("Service1", dead_thread1, lambda: None),
            ("Service2", dead_thread2, lambda: None),
        ]
        with patch("main._tracked_threads", tracked):
            with patch("main.state", mock_state):
                with patch("main.logger"):
                    mock_state.shutdown.is_set.side_effect = [False, False, True]
                    mock_state.shutdown.wait = MagicMock()
                    main._thread_monitor()
                    assert mock_state.service_status["Service1"]["status"] == "dead"
                    assert mock_state.service_status["Service2"]["status"] == "dead"


# ════════════════════════════════════════════════════════════════════
#  start_deferred_services tests
# ════════════════════════════════════════════════════════════════════

class TestStartDeferredServices:
    def test_start_deferred_services_already_started(self):
        import main
        already_set = threading.Event()
        already_set.set()
        with patch("main._deferred_started", already_set):
            with patch("main.CONFIG", {"collection_armed": True}):
                result = main.start_deferred_services()
                assert result == {"status": "already_started"}

    def test_start_deferred_services_first_call_unix(self, mock_state, mock_config):
        import main
        mock_config["collection_armed"] = True
        with patch("main._deferred_started", threading.Event()):
            with patch("main._tracked_threads", []):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", mock_config):
                        with patch("main.IS_WINDOWS", False):
                            with patch("main.IS_ROOT", True):
                                with patch("main.logger"):
                                    with patch("main._safe_thread_target") as mock_safe_thread:
                                        with patch("main.threading.Thread") as mock_thread:
                                            mock_thread_instance = MagicMock()
                                            mock_thread.return_value = mock_thread_instance
                                            mock_safe_thread.return_value = lambda: None
                                            with patch.dict("sys.modules", {
                                                "gps_handler": MagicMock(),
                                                "wifi_handler": MagicMock(),
                                                "ble_handler": MagicMock(),
                                            }):
                                                result = main.start_deferred_services()
                                                assert result["status"] == "ok"

    def test_start_deferred_services_windows(self, mock_state):
        import main
        with patch("main._deferred_started", threading.Event()):
            with patch("main._tracked_threads", []):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", {"collection_armed": True}):
                        with patch("main.IS_WINDOWS", True):
                            with patch("main.logger"):
                                result = main.start_deferred_services()
                                assert result["status"] == "ok"

    def test_start_deferred_services_skips_duplicates(self, mock_state):
        import main
        existing_thread = MagicMock()
        existing_thread.is_alive = MagicMock(return_value=True)
        with patch("main._deferred_started", threading.Event()):
            with patch("main._tracked_threads", [("GPS", existing_thread, lambda: None)]):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", {"ble_enabled": False, "collection_armed": True}):
                        with patch("main.IS_WINDOWS", False):
                            with patch("main.IS_ROOT", True):
                                with patch("main.logger"):
                                    with patch.dict("sys.modules", {
                                        "gps_handler": MagicMock(gps_poller=MagicMock()),
                                    }):
                                        result = main.start_deferred_services()
                                        assert result["status"] == "ok"


# ════════════════════════════════════════════════════════════════════
#  stop_web_server tests
# ════════════════════════════════════════════════════════════════════

class TestStopWebServer:
    def test_stop_web_server_calls_close(self):
        import main
        mock_server = MagicMock()
        with patch("main._web_server", mock_server):
            with patch("main.logger"):
                main.stop_web_server()
                mock_server.close.assert_called_once()

    def test_stop_web_server_handles_none(self):
        import main
        with patch("main._web_server", None):
            with patch("main.logger"):
                main.stop_web_server()

    def test_stop_web_server_handles_close_exception(self):
        import main
        mock_server = MagicMock()
        mock_server.close = MagicMock(side_effect=Exception("Close failed"))
        with patch("main._web_server", mock_server):
            with patch("main.logger") as mock_logger:
                main.stop_web_server()
                assert mock_logger.error.called


# ════════════════════════════════════════════════════════════════════
#  _discovery_scan_loop tests
# ════════════════════════════════════════════════════════════════════

class TestDiscoveryScanLoop:
    def test_discovery_scan_loop_waits_startup(self, mock_state):
        with patch("thread_defs.time.sleep") as mock_sleep:
            with patch("thread_defs.state", mock_state):
                with patch("thread_defs.logger"):
                    mock_state.shutdown.is_set.return_value = True
                    thread_defs._discovery_scan_loop()
                    mock_sleep.assert_called_once_with(30)

    def test_discovery_scan_loop_exits_on_shutdown(self, mock_state):
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.state", mock_state):
                with patch("thread_defs.logger"):
                    mock_state.shutdown.is_set.side_effect = [False, True]
                    mock_state.shutdown.wait = MagicMock()
                    thread_defs._discovery_scan_loop()
                    assert mock_state.shutdown.wait.called

    def test_discovery_scan_loop_respects_interval(self, mock_state):
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.time.time", return_value=1000):
                with patch("thread_defs.state", mock_state):
                    with patch("thread_defs.logger"):
                        mock_state.last_discovery_scan = 900  # 100s ago
                        mock_state.discovery_scan_interval = 300  # not due
                        with patch.dict("sys.modules", {}):
                            mock_state.shutdown.is_set.side_effect = [False, True]
                            mock_state.shutdown.wait = MagicMock()
                            thread_defs._discovery_scan_loop()
                            assert mock_state.shutdown.wait.called

    def test_discovery_scan_loop_triggers_periodic_scan(self, mock_state):
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.time.time", return_value=1000):
                with patch("thread_defs.state", mock_state):
                    with patch("thread_defs.logger"):
                        mock_state.last_discovery_scan = 600  # 400s ago
                        mock_state.discovery_scan_interval = 300  # due
                        mock_wifi = MagicMock()
                        mock_wifi.run_discovery_scan = MagicMock()
                        with patch.dict("sys.modules", {"wifi_handler": mock_wifi}):
                            mock_state.shutdown.is_set.side_effect = [False, True]
                            mock_state.shutdown.wait = MagicMock()
                            thread_defs._discovery_scan_loop()

    def test_discovery_scan_loop_manual_scan_request(self, mock_state):
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.time.time", return_value=1000):
                with patch("thread_defs.state", mock_state):
                    with patch("thread_defs.logger"):
                        mock_state.discovery_scan_requested = True
                        mock_state.last_discovery_scan = 500
                        mock_wifi = MagicMock()
                        mock_wifi.run_discovery_scan = MagicMock()
                        with patch.dict("sys.modules", {"wifi_handler": mock_wifi}):
                            mock_state.shutdown.is_set.side_effect = [False, True]
                            mock_state.shutdown.wait = MagicMock()
                            thread_defs._discovery_scan_loop()


# ════════════════════════════════════════════════════════════════════
#  Integration tests
# ════════════════════════════════════════════════════════════════════

class TestIntegration:
    def test_signal_handler_with_thread_monitor(self, mock_state):
        import main
        mock_state.shutdown.is_set.return_value = False
        with patch("main.state", mock_state):
            with patch("main._tracked_threads", []):
                with patch.dict("sys.modules", {"database": MagicMock()}):
                    with patch("main.logger"):
                        main._signal_handler(signal.SIGINT, None)
                        assert mock_state.shutdown.set.called

    def test_safe_thread_target_and_monitor(self, mock_state):
        import main
        def crashing_target():
            raise Exception("Test crash")
        with patch("main.state", mock_state):
            with patch("main.logger"):
                wrapper = main._safe_thread_target("TestService", crashing_target)
                wrapper()
                assert mock_state.service_status["TestService"]["status"] == "crashed"

    def test_deferred_services_thread_creation(self, mock_state):
        import main
        with patch("main._deferred_started", threading.Event()):
            with patch("main._tracked_threads", []):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", {"ble_enabled": True, "collection_armed": True}):
                        with patch("main.IS_WINDOWS", False):
                            with patch("main.IS_ROOT", True):
                                with patch("main.logger"):
                                    with patch("main._safe_thread_target") as mock_safe:
                                        with patch("main.threading.Thread") as mock_thread:
                                            mock_safe.return_value = MagicMock()
                                            mock_thread.return_value = MagicMock()
                                            result = main.start_deferred_services()
                                            assert result["status"] == "ok"
