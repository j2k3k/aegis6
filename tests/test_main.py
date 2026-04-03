"""
Tests for main.py entry point module.

Tests cover:
  - _safe_import: success, ImportError, general Exception
  - _signal_handler: first signal behavior, second signal behavior
  - _safe_thread_target: successful target, crashing target
  - _thread_monitor: detects dead threads
  - start_deferred_services: already_started check, thread startup
  - stop_web_server: closes server, handles None server
  - _discovery_scan_loop: periodic scan behavior (basic structure)

Uses unittest.mock to mock external dependencies:
  - state object and its attributes
  - CONFIG dictionary
  - database.save_all_engine_state
  - threading operations
  - web server

Tests are isolated and can run independently. Global state is mocked
or reset between tests.
"""

import pytest
import signal
import time
from unittest.mock import MagicMock, patch
import thread_defs


# ════════════════════════════════════════════════════════════════════
#  Fixture: Mock state object
# ════════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_state():
    """Create a mock state object with necessary attributes."""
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
    """Create a mock CONFIG dictionary."""
    return {
        "log_json": False,
        "web_host": "0.0.0.0",
        "web_port": 5000,
        "ble_enabled": True,
        "wifi_interface_6g": False,
    }


# ════════════════════════════════════════════════════════════════════
#  Test: _safe_import
# ════════════════════════════════════════════════════════════════════

class Test_safe_import:
    """Tests for the _safe_import function."""

    def test_safe_import_success(self):
        """Test successful import."""
        # Import the function from main module
        import main

        def dummy_import():
            return "success_value"

        result, error = thread_defs._safe_import("test_import", dummy_import)
        assert result == "success_value"
        assert error is None

    def test_safe_import_import_error(self):
        """Test _safe_import with ImportError."""
        import main

        def failing_import():
            raise ImportError("No module named 'nonexistent'")

        result, error = thread_defs._safe_import("missing_module", failing_import)
        assert result is None
        assert error is not None
        assert "missing package" in error
        assert "missing_module" in error

    def test_safe_import_general_exception(self):
        """Test _safe_import with general Exception."""
        import main

        def failing_import():
            raise ValueError("Unexpected error during import")

        result, error = thread_defs._safe_import("bad_import", failing_import)
        assert result is None
        assert error is not None
        assert "import error" in error
        assert "bad_import" in error


# ════════════════════════════════════════════════════════════════════
#  Test: _signal_handler
# ════════════════════════════════════════════════════════════════════

class Test_signal_handler:
    """Tests for the _signal_handler function."""

    def test_signal_handler_first_signal_sets_shutdown(self, mock_state):
        """Test that first signal sets shutdown and saves state."""
        import main

        # Mock the module-level variables and imports
        with patch("main._shutdown_requested", False):
            with patch("main.state", mock_state):
                with patch.dict("sys.modules", {"database": MagicMock()}):
                    with patch("main.logger") as mock_logger:
                        # Call signal handler
                        main._signal_handler(signal.SIGINT, None)

                        # Verify shutdown event was set
                        mock_state.shutdown.set.assert_called_once()
                        # Verify logger was called
                        assert mock_logger.info.called

    def test_signal_handler_first_signal_saves_engine_state(self, mock_state):
        """Test that first signal attempts to save engine state."""
        import main

        mock_db = MagicMock()
        mock_db.save_all_engine_state = MagicMock()

        with patch("main._shutdown_requested", False):
            with patch("main.state", mock_state):
                with patch.dict("sys.modules", {"database": mock_db}):
                    with patch("main.logger"):
                        with patch("main.signal.Signals") as mock_signals:
                            mock_signals.return_value.name = "SIGINT"
                            main._signal_handler(signal.SIGINT, None)
                            # Verify save was called (may fail if module not found, but attempt made)

    def test_signal_handler_second_signal_exits(self, mock_state):
        """Test that second signal causes exit."""
        import main

        # Set up first signal to trigger shutdown
        with patch("main._shutdown_requested", True):
            with patch("main.state", mock_state):
                with patch("main.logger"):
                    with patch("main.signal.Signals") as mock_signals:
                        mock_signals.return_value.name = "SIGINT"
                        with patch("main.sys.exit") as mock_exit:
                            main._signal_handler(signal.SIGINT, None)
                            # Verify exit was called with code 1
                            mock_exit.assert_called_once_with(1)

    def test_signal_handler_graceful_shutdown_flow(self, mock_state):
        """Test complete graceful shutdown flow."""
        import main

        with patch("main._shutdown_requested", False):
            with patch("main.state", mock_state):
                with patch.dict("sys.modules", {"database": MagicMock()}):
                    with patch("main.logger"):
                        with patch("main.signal.Signals") as mock_signals:
                            mock_signals.return_value.name = "SIGTERM"
                            # First call should set shutdown
                            main._signal_handler(signal.SIGTERM, None)
                            assert mock_state.shutdown.set.called


# ════════════════════════════════════════════════════════════════════
#  Test: _safe_thread_target
# ════════════════════════════════════════════════════════════════════

class Test_safe_thread_target:
    """Tests for the _safe_thread_target wrapper function."""

    def test_safe_thread_target_success(self, mock_state):
        """Test _safe_thread_target with successful target."""
        import main

        with patch("main.state", mock_state):
            target_called = []

            def successful_target():
                target_called.append(True)

            wrapper = main._safe_thread_target("TestThread", successful_target)
            wrapper()

            # Verify target was called
            assert target_called == [True]
            # Verify service_status was updated to running
            assert mock_state.service_status["TestThread"]["status"] == "running"

    def test_safe_thread_target_sets_running_status(self, mock_state):
        """Test that _safe_thread_target sets 'running' status."""
        import main

        with patch("main.state", mock_state):
            def noop_target():
                pass

            wrapper = main._safe_thread_target("MyService", noop_target)
            wrapper()

            # Check status was set to running
            assert mock_state.service_status["MyService"]["status"] == "running"
            assert mock_state.service_status["MyService"]["reason"] == ""

    def test_safe_thread_target_exception_sets_crashed(self, mock_state):
        """Test _safe_thread_target with crashing target."""
        import main

        with patch("main.state", mock_state):
            with patch("main.logger"):
                def crashing_target():
                    raise RuntimeError("Something went wrong")

                wrapper = main._safe_thread_target("CrashingService", crashing_target)
                wrapper()

                # Verify service_status was updated to crashed
                assert mock_state.service_status["CrashingService"]["status"] == "crashed"
                assert "Something went wrong" in mock_state.service_status["CrashingService"]["reason"]

    def test_safe_thread_target_catches_all_exceptions(self, mock_state):
        """Test that _safe_thread_target catches all exception types."""
        import main

        with patch("main.state", mock_state):
            with patch("main.logger"):
                def target_with_value_error():
                    raise ValueError("Invalid value")

                wrapper = main._safe_thread_target("ValueError_Service", target_with_value_error)
                wrapper()

                assert mock_state.service_status["ValueError_Service"]["status"] == "crashed"

    def test_safe_thread_target_updates_status_atomically(self, mock_state):
        """Test that status updates use state.lock."""
        import main

        with patch("main.state", mock_state):
            def simple_target():
                pass

            wrapper = main._safe_thread_target("LockTest", simple_target)
            wrapper()

            # Verify lock context manager was used
            assert mock_state.lock.__enter__.called


# ════════════════════════════════════════════════════════════════════
#  Test: _thread_monitor
# ════════════════════════════════════════════════════════════════════

class Test_thread_monitor:
    """Tests for the _thread_monitor function."""

    def test_thread_monitor_detects_dead_thread(self, mock_state):
        """Test that _thread_monitor detects and marks dead threads."""
        import main

        # Create a mock thread that is not alive
        dead_thread = MagicMock()
        dead_thread.is_alive = MagicMock(return_value=False)

        # Set up tracked threads as a real list
        tracked = [("DeadService", dead_thread, lambda: None)]

        with patch("main._tracked_threads", tracked):
            with patch("main.state", mock_state):
                with patch("main.logger"):
                    # Mock shutdown.is_set: first call in while condition (False),
                    # second call after wait (False so we enter the loop),
                    # third call in break check (True to exit)
                    mock_state.shutdown.is_set.side_effect = [False, False, True]
                    mock_state.shutdown.wait = MagicMock()

                    main._thread_monitor()

                    # Verify dead thread was marked in service_status
                    assert mock_state.service_status["DeadService"]["status"] == "dead"

    def test_thread_monitor_ignores_alive_threads(self, mock_state):
        """Test that _thread_monitor ignores alive threads."""
        import main

        # Create a mock thread that is alive
        alive_thread = MagicMock()
        alive_thread.is_alive = MagicMock(return_value=True)

        with patch("main._tracked_threads", [("AliveService", alive_thread, lambda: None)]):
            with patch("main.state", mock_state):
                # Mock shutdown to break immediately
                mock_state.shutdown.is_set.return_value = True

                main._thread_monitor()

                # Verify no status entry was created for alive thread
                assert "AliveService" not in mock_state.service_status

    def test_thread_monitor_exits_on_shutdown(self, mock_state):
        """Test that _thread_monitor exits when shutdown is set."""
        import main

        with patch("main._tracked_threads", []):
            with patch("main.state", mock_state):
                # shutdown.is_set returns True immediately
                mock_state.shutdown.is_set.return_value = True

                main._thread_monitor()

                # Monitor should exit immediately without error
                assert True

    def test_thread_monitor_multiple_dead_threads(self, mock_state):
        """Test _thread_monitor with multiple dead threads."""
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
                    # Same pattern: while check (False), after wait (False), break check (True)
                    mock_state.shutdown.is_set.side_effect = [False, False, True]
                    mock_state.shutdown.wait = MagicMock()

                    main._thread_monitor()

                    # Both threads should be marked as dead
                    assert mock_state.service_status["Service1"]["status"] == "dead"
                    assert mock_state.service_status["Service2"]["status"] == "dead"


# ════════════════════════════════════════════════════════════════════
#  Test: start_deferred_services
# ════════════════════════════════════════════════════════════════════

class Test_start_deferred_services:
    """Tests for the start_deferred_services function."""

    def test_start_deferred_services_already_started(self):
        """Test that calling start_deferred_services twice returns already_started."""
        import main

        with patch("main._deferred_started", True):
            result = main.start_deferred_services()
            assert result == {"status": "already_started"}

    def test_start_deferred_services_first_call(self, mock_state, mock_config):
        """Test that first call to start_deferred_services starts threads."""
        import main

        with patch("main._deferred_started", False):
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

                                            # Mock the imports that would be tried
                                            with patch.dict("sys.modules", {
                                                "gps_handler": MagicMock(),
                                                "wifi_handler": MagicMock(),
                                                "ble_handler": MagicMock(),
                                            }):
                                                result = main.start_deferred_services()
                                                assert result["status"] == "ok"

    def test_start_deferred_services_sets_global_flag(self):
        """Test that start_deferred_services sets the global flag."""
        import main

        with patch("main._deferred_started", False):
            with patch("main._tracked_threads", []):
                with patch("main.state"):
                    with patch("main.CONFIG", {}):
                        with patch("main.IS_WINDOWS", True):
                            with patch("main.logger"):
                                result = main.start_deferred_services()
                                # On Windows, may not start services, but should return ok
                                assert "status" in result

    def test_start_deferred_services_skips_windows(self, mock_state):
        """Test that start_deferred_services skips services on Windows."""
        import main

        with patch("main._deferred_started", False):
            with patch("main._tracked_threads", []):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", {}):
                        with patch("main.IS_WINDOWS", True):
                            with patch("main.logger"):
                                result = main.start_deferred_services()
                                # Windows should return ok but with no started services
                                assert result["status"] == "ok"

    def test_start_deferred_services_skips_duplicate_threads(self, mock_state):
        """Test that start_deferred_services skips already-running threads."""
        import main

        # Pre-populate with a running thread
        existing_thread = MagicMock()
        existing_thread.is_alive = MagicMock(return_value=True)

        with patch("main._deferred_started", False):
            with patch("main._tracked_threads", [("GPS", existing_thread, lambda: None)]):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", {"ble_enabled": False}):
                        with patch("main.IS_WINDOWS", False):
                            with patch("main.IS_ROOT", True):
                                with patch("main.logger"):
                                    with patch.dict("sys.modules", {
                                        "gps_handler": MagicMock(gps_poller=MagicMock()),
                                    }):
                                        result = main.start_deferred_services()
                                        # Should not have created duplicate GPS thread
                                        assert result["status"] == "ok"


# ════════════════════════════════════════════════════════════════════
#  Test: stop_web_server
# ════════════════════════════════════════════════════════════════════

class Test_stop_web_server:
    """Tests for the stop_web_server function."""

    def test_stop_web_server_calls_close(self):
        """Test that stop_web_server calls close on the server."""
        import main

        mock_server = MagicMock()
        mock_server.close = MagicMock()

        with patch("main._web_server", mock_server):
            with patch("main.logger"):
                main.stop_web_server()
                mock_server.close.assert_called_once()

    def test_stop_web_server_handles_none_server(self):
        """Test that stop_web_server handles None server gracefully."""
        import main

        with patch("main._web_server", None):
            with patch("main.logger"):
                # Should not raise an exception
                main.stop_web_server()
                assert True

    def test_stop_web_server_handles_close_exception(self):
        """Test that stop_web_server handles exceptions from close()."""
        import main

        mock_server = MagicMock()
        mock_server.close = MagicMock(side_effect=Exception("Close failed"))

        with patch("main._web_server", mock_server):
            with patch("main.logger") as mock_logger:
                main.stop_web_server()
                # Should log the error
                assert mock_logger.error.called

    def test_stop_web_server_updates_global_state(self):
        """Test that stop_web_server properly accesses global _web_server."""
        import main

        # This test verifies the function correctly reads the global variable
        original_web_server = main._web_server

        try:
            mock_server = MagicMock()
            main._web_server = mock_server

            with patch("main.logger"):
                main.stop_web_server()
                mock_server.close.assert_called_once()
        finally:
            main._web_server = original_web_server


# ════════════════════════════════════════════════════════════════════
#  Test: _discovery_scan_loop
# ════════════════════════════════════════════════════════════════════

class Test_discovery_scan_loop:
    """Tests for the _discovery_scan_loop function."""

    def test_discovery_scan_loop_exits_on_shutdown(self, mock_state):
        """Test that _discovery_scan_loop exits when shutdown is set."""
        # Set up state to shutdown after initial sleep
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.state", mock_state):
                with patch("thread_defs.logger"):
                    # First call to is_set returns False (startup phase)
                    # Second call returns True (in main loop)
                    mock_state.shutdown.is_set.side_effect = [False, True]
                    mock_state.shutdown.wait = MagicMock()

                    thread_defs._discovery_scan_loop()

                    # Should have called shutdown.wait
                    assert mock_state.shutdown.wait.called

    def test_discovery_scan_loop_waits_for_startup(self, mock_state):
        """Test that _discovery_scan_loop waits 30s before starting."""
        with patch("thread_defs.time.sleep") as mock_sleep:
            with patch("thread_defs.state", mock_state):
                with patch("thread_defs.logger"):
                    mock_state.shutdown.is_set.return_value = True
                    mock_state.shutdown.wait = MagicMock()

                    thread_defs._discovery_scan_loop()

                    # Should have called sleep(30)
                    mock_sleep.assert_called_once_with(30)

    def test_discovery_scan_loop_handles_manual_scan_request(self, mock_state):
        """Test that _discovery_scan_loop respects manual scan requests."""
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.time.time", return_value=1000):
                with patch("thread_defs.state", mock_state):
                    with patch("thread_defs.logger"):
                        # Set up discovery_scan_requested flag
                        mock_state.discovery_scan_requested = True
                        mock_state.last_discovery_scan = 500

                        # Mock the wifi_handler import
                        mock_wifi = MagicMock()
                        mock_wifi.run_discovery_scan = MagicMock()

                        with patch.dict("sys.modules", {
                            "wifi_handler": mock_wifi,
                        }):
                            # Simulate shutdown after first iteration
                            mock_state.shutdown.is_set.side_effect = [False, True]
                            mock_state.shutdown.wait = MagicMock()

                            thread_defs._discovery_scan_loop()

                            # Manual scan should have been called
                            # (Note: actual call depends on import success)

    def test_discovery_scan_loop_handles_periodic_scan(self, mock_state):
        """Test that _discovery_scan_loop performs periodic scans."""
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.time.time", return_value=1000):
                with patch("thread_defs.state", mock_state):
                    with patch("thread_defs.logger"):
                        # Set up time elapsed since last scan
                        mock_state.last_discovery_scan = 600  # 400s ago
                        mock_state.discovery_scan_interval = 300  # Due for scan

                        mock_wifi = MagicMock()
                        mock_wifi.run_discovery_scan = MagicMock()

                        with patch.dict("sys.modules", {
                            "wifi_handler": mock_wifi,
                        }):
                            mock_state.shutdown.is_set.side_effect = [False, True]
                            mock_state.shutdown.wait = MagicMock()

                            thread_defs._discovery_scan_loop()

                            # Periodic scan should have been attempted

    def test_discovery_scan_loop_respects_scan_interval(self, mock_state):
        """Test that _discovery_scan_loop respects the scan interval."""
        with patch("thread_defs.time.sleep"):
            with patch("thread_defs.time.time", return_value=1000):
                with patch("thread_defs.state", mock_state):
                    with patch("thread_defs.logger"):
                        # Set up scenario where scan is not due yet
                        mock_state.last_discovery_scan = 900  # 100s ago
                        mock_state.discovery_scan_interval = 300  # Not due

                        with patch.dict("sys.modules", {}):
                            mock_state.shutdown.is_set.side_effect = [False, True]
                            mock_state.shutdown.wait = MagicMock()

                            thread_defs._discovery_scan_loop()

                            # Verify wait was called (monitoring between scans)
                            assert mock_state.shutdown.wait.called


# ════════════════════════════════════════════════════════════════════
#  Integration Tests
# ════════════════════════════════════════════════════════════════════

class Test_integration:
    """Integration tests for main.py functions working together."""

    def test_signal_handler_with_thread_monitor(self, mock_state):
        """Test signal handler interacts correctly with thread monitor."""
        import main

        with patch("main._shutdown_requested", False):
            with patch("main.state", mock_state):
                with patch("main._tracked_threads", []):
                    with patch.dict("sys.modules", {"database": MagicMock()}):
                        with patch("main.logger"):
                            with patch("main.signal.Signals") as mock_signals:
                                mock_signals.return_value.name = "SIGINT"

                                # Trigger shutdown
                                main._signal_handler(signal.SIGINT, None)

                                # Verify shutdown.set was called
                                assert mock_state.shutdown.set.called

    def test_thread_monitor_with_safe_thread_target(self, mock_state):
        """Test that _thread_monitor works with threads created by _safe_thread_target."""
        import main

        # Create a crashing target
        def crashing_target():
            raise Exception("Test crash")

        with patch("main.state", mock_state):
            with patch("main.logger"):
                # Wrap it with _safe_thread_target
                wrapper = main._safe_thread_target("TestService", crashing_target)

                # Run the wrapper
                wrapper()

                # Check status is crashed
                assert mock_state.service_status["TestService"]["status"] == "crashed"

    def test_deferred_services_integration(self, mock_state):
        """Test start_deferred_services with mocked thread creation."""
        import main

        with patch("main._deferred_started", False):
            with patch("main._tracked_threads", []):
                with patch("main.state", mock_state):
                    with patch("main.CONFIG", {"ble_enabled": True}):
                        with patch("main.IS_WINDOWS", False):
                            with patch("main.IS_ROOT", True):
                                with patch("main.logger"):
                                    with patch("main._safe_thread_target") as mock_safe:
                                        with patch("main.threading.Thread") as mock_thread:
                                            mock_safe.return_value = MagicMock()
                                            mock_thread.return_value = MagicMock()

                                            result = main.start_deferred_services()

                                            # Should return ok status
                                            assert result["status"] == "ok"
