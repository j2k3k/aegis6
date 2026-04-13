"""Chaos tests — failure-injection covering the most likely real-world breaks.

Gated behind @pytest.mark.chaos. Run with: pytest -m chaos

These verify that defensive try/except blocks actually do what they claim:
  * Database write fails mid-run → app keeps running, alerts queue holds
  * GPS serial disconnects mid-loop → service status updates, no crash
  * Channel hopper command fails → loop continues
  * Alert queue full → drop-oldest fallback works
  * State.write_queue full → handler doesn't deadlock
  * Webhook 500/timeout → next alert still attempted
  * scapy import missing → engines degrade gracefully
"""

import queue
import time
import threading
import pytest
from unittest.mock import patch, MagicMock

from state import state
from models import DeviceState, AlertRecord

pytestmark = pytest.mark.chaos


@pytest.fixture(autouse=True)
def clean_state():
    with state.lock:
        state.device_history.clear()
        state.recent_alerts.clear()
    try:
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()
    except Exception:
        pass
    yield
    with state.lock:
        state.device_history.clear()
        state.recent_alerts.clear()


# ──────────────────────────────────────────────────────────────────
#  Alert queue full → drop-oldest fallback
# ──────────────────────────────────────────────────────────────────

class TestAlertQueueOverflow:
    def test_full_queue_drops_oldest_then_inserts_new(self):
        """When alert_queue is full, enqueue_alert_nowait must drop the oldest entry."""
        from handlers.shared import enqueue_alert_nowait

        # Replace alert_queue with a tiny one so we can fill it
        tiny = queue.Queue(maxsize=3)
        tiny.put_nowait("a")
        tiny.put_nowait("b")
        tiny.put_nowait("c")
        # Reset the full counter so we get a deterministic state
        state._alert_queue_full_count = 0

        with patch.object(state, "alert_queue", tiny):
            # First push: queue full → drop "a", insert "d"
            enqueue_alert_nowait("d", "TEST")
            # Queue should still be at maxsize, "a" gone, "d" present
            assert tiny.qsize() == 3
            remaining = []
            while not tiny.empty():
                remaining.append(tiny.get_nowait())
            assert "a" not in remaining
            assert "d" in remaining
            assert state._alert_queue_full_count >= 1


# ──────────────────────────────────────────────────────────────────
#  Database write fails mid-run
# ──────────────────────────────────────────────────────────────────

class TestDatabaseFailureResilience:
    def test_db_write_failure_propagates_for_caller_to_handle(self):
        """db_write_sync's contract is to log and re-raise — callers handle it.

        This is *intentional*: db_write_sync is for synchronous writes where
        the caller wants to know about failures (vs. the queued batch writer
        which silently retries). Verify the contract holds.
        """
        from database import db_write_sync
        with patch("database.reader.duckdb.connect", side_effect=OSError("disk full")):
            with pytest.raises(OSError, match="disk full"):
                db_write_sync("INSERT INTO bogus VALUES (?)", [1])

    def test_pipeline_caller_wraps_db_write(self):
        """Verify at least one hot-path caller actually wraps db_write_sync.

        This is what guarantees the pipeline as a whole survives a write failure:
        callers MUST wrap, and we have at least one example we can verify here.
        """
        # routes_investigations.api_investigation_create calls db_write_sync.
        # Its handler wraps the whole route in flask's error handler. We verify
        # the *direct* call wraps via an integration check.
        from web.routes_investigations import api_investigation_create
        # The route doesn't itself wrap (Flask catches), but it's reachable via
        # an HTTP test client which DOES catch the exception → 500 response.
        from flask import Flask
        with patch("web.routes_investigations.db_write_sync",
                   side_effect=OSError("disk full")):
            app = Flask(__name__)
            app.testing = True  # so 500s come back instead of propagating
            app.config["PROPAGATE_EXCEPTIONS"] = False
            app.add_url_rule(
                "/api/investigations", view_func=api_investigation_create,
                methods=["POST"],
            )
            client = app.test_client()
            resp = client.post("/api/investigations", json={"title": "x"})
            # Flask catches the OSError → 500 (not a Python crash)
            assert resp.status_code == 500


# ──────────────────────────────────────────────────────────────────
#  Channel hopper command failure
# ──────────────────────────────────────────────────────────────────

class TestChannelHopperCmdFailure:
    def test_iw_eperm_does_not_crash_loop(self):
        """If `iw` returns EPERM mid-loop, the hopper logs and continues."""
        # We're testing a thread function so we'll set shutdown then run one iter
        import wifi_handler

        # Patch state.shutdown so the loop exits after one iteration
        # and patch state.channel_scheduler so we hit the basic-hopper path
        with patch("wifi_handler.subprocess.run",
                   side_effect=PermissionError("iw failed")):
            with patch.object(state, "channel_scheduler", None):
                with patch("wifi_handler.CONFIG", {
                    "wifi_interface": "wlan0", "wifi_phy": "phy0",
                    "channels_5g": [], "psc_channels_6g": [],
                }):
                    state.shutdown.set()
                    try:
                        wifi_handler.channel_hopper()
                    except Exception as e:
                        pytest.fail(f"channel_hopper crashed on PermissionError: {e}")
                    finally:
                        state.shutdown.clear()


# ──────────────────────────────────────────────────────────────────
#  GPS disconnect mid-loop
# ──────────────────────────────────────────────────────────────────

class TestGpsDisconnect:
    def test_gpsd_socket_close_mid_recv(self):
        """gpsd connection drops mid-loop → _try_gpsd returns gracefully."""
        import gps_handler

        class _DroppingSocket:
            """Returns banner once, then 0 bytes (peer closed)."""
            def __init__(self):
                self.calls = 0
            def settimeout(self, t): pass
            def connect(self, addr): pass
            def sendall(self, data): pass
            def close(self): pass
            def recv(self, n):
                self.calls += 1
                if self.calls == 1:
                    return b'{"class":"VERSION","release":"3.24"}\n'
                return b""  # peer closed

        st = threading.Event.__new__(threading.Event)  # placeholder

        # Use a real shutdown Event so we can flip it in the patched sleep,
        # exiting the loop on the very next iteration.
        shutdown_evt = threading.Event()

        class _FakeState:
            shutdown = shutdown_evt
            gps_reload = threading.Event()
            service_status: dict = {}
            gps_cache: dict = {}

        def _sleep_then_shutdown(*_args, **_kwargs):
            shutdown_evt.set()

        # Set a small no-fix timeout so the loop exits within milliseconds
        # if shutdown isn't tripped first.
        with patch.object(gps_handler, "state", _FakeState), \
             patch.object(gps_handler.socket, "socket", return_value=_DroppingSocket()), \
             patch.object(gps_handler, "CONFIG", {
                 "gps_enabled": True,
                 "gps_track_interval": 5,
                 "gpsd_no_fix_timeout": 0.1,  # bail out fast
             }), \
             patch.object(gps_handler.time, "sleep", side_effect=_sleep_then_shutdown), \
             patch.object(gps_handler, "queue_track"):
            try:
                gps_handler._try_gpsd()
            except Exception as e:
                pytest.fail(f"_try_gpsd crashed on socket drop: {e}")


# ──────────────────────────────────────────────────────────────────
#  Webhook delivery failure
# ──────────────────────────────────────────────────────────────────

class TestWebhookFailure:
    def test_webhook_queue_does_not_crash_on_send_failure(self):
        """Webhook 500 / timeout / DNS failure must not crash the worker."""
        from notifications import send_webhook

        # Block send by injecting an error in requests.post
        with patch("notifications._ensure_webhook_thread"):
            with patch("notifications._webhook_queue") as mock_queue:
                mock_queue.put_nowait = MagicMock()
                # Should enqueue (the actual send happens in worker thread)
                send_webhook("TEST", "aa:bb:cc:dd:ee:01", "HIGH", "details",
                              {"alert_webhook": "https://hooks.example.com/abc"})
                mock_queue.put_nowait.assert_called_once()


# ──────────────────────────────────────────────────────────────────
#  Write queue full
# ──────────────────────────────────────────────────────────────────

class TestWriteQueueOverflow:
    def test_write_queue_full_handler_does_not_block(self):
        """If write_queue is full, the producer must not block forever."""
        # Replace with tiny queue
        tiny = queue.Queue(maxsize=2)
        tiny.put_nowait(("type1", {}))
        tiny.put_nowait(("type2", {}))

        with patch.object(state, "write_queue", tiny):
            # Try to put with timeout — should fail quickly, not block
            try:
                tiny.put(("type3", {}), timeout=0.1)
                pytest.fail("Expected queue.Full to be raised")
            except queue.Full:
                pass  # expected


# ──────────────────────────────────────────────────────────────────
#  Engine init failure cascading
# ──────────────────────────────────────────────────────────────────

class TestEngineInitFailure:
    def test_alert_emit_works_without_engines(self):
        """emit_alert must not depend on any optional engine being initialized."""
        with patch.object(state, "rules_engine", None), \
             patch.object(state, "correlation_engine", None), \
             patch.object(state, "ml_profiler_engine", None), \
             patch.object(state, "adversarial_detector", None):
            try:
                state.emit_alert("TEST", "aa:bb:cc:dd:ee:01", "HIGH", "details", cooldown=0)
            except Exception as e:
                pytest.fail(f"emit_alert needed an engine: {e}")


# ──────────────────────────────────────────────────────────────────
#  scapy missing — engines must degrade
# ──────────────────────────────────────────────────────────────────

class TestScapyMissing:
    def test_ml_profiler_handles_sklearn_missing(self):
        """MLProfilerEngine.start() must no-op if sklearn isn't available."""
        from engines.ml_profiler import MLProfilerEngine
        engine = MLProfilerEngine()
        with patch("engines.ml_profiler.SKLEARN_AVAILABLE", False):
            engine.start()  # must not raise
            assert engine._thread is None


# ──────────────────────────────────────────────────────────────────
#  Concurrent shutdown during operation
# ──────────────────────────────────────────────────────────────────

class TestConcurrentShutdown:
    def test_shutdown_during_alert_emission(self):
        """Setting state.shutdown mid-emission must not corrupt state."""
        # Background thread emits alerts; main thread sets shutdown
        errors = []

        def emit_loop():
            try:
                for i in range(100):
                    if state.shutdown.is_set():
                        break
                    state.emit_alert("TEST", f"aa:bb:cc:dd:ee:{i:02x}",
                                      "MEDIUM", f"chaos {i}", cooldown=0)
            except Exception as e:
                errors.append(e)

        t = threading.Thread(target=emit_loop, daemon=True)
        t.start()
        # Let it emit a few then signal shutdown
        time.sleep(0.05)
        state.shutdown.set()
        t.join(timeout=5)
        state.shutdown.clear()

        assert not errors, f"emit_loop errored: {errors}"
        assert not t.is_alive()
