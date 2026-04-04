"""
Tests for web/events.py — SSE broadcast, emitters, client lifecycle.
"""
import json
import math
import time
import unittest
from collections import deque
from queue import Queue
from unittest.mock import patch, MagicMock

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state

try:
    from flask import Flask
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


# ── _broadcast tests ─────────────────────────────────────────────

class TestBroadcast(unittest.TestCase):
    """Test the _broadcast helper that pushes SSE events to client queues."""

    def setUp(self):
        from web.events import _clients, _clients_lock
        self._clients = _clients
        self._lock = _clients_lock
        with self._lock:
            self._clients.clear()

    def tearDown(self):
        with self._lock:
            self._clients.clear()

    def test_broadcast_to_single_client(self):
        from web.events import _broadcast
        q = Queue(maxsize=10)
        with self._lock:
            self._clients.append(q)
        _broadcast("test_event", {"key": "value"})
        msg = q.get_nowait()
        self.assertIn("event: test_event", msg)
        self.assertIn('"key": "value"', msg)
        self.assertTrue(msg.endswith("\n\n"))

    def test_broadcast_to_multiple_clients(self):
        from web.events import _broadcast
        queues = [Queue(maxsize=10) for _ in range(5)]
        with self._lock:
            self._clients.extend(queues)
        _broadcast("multi", {"n": 42})
        for q in queues:
            msg = q.get_nowait()
            self.assertIn("event: multi", msg)

    def test_dead_client_removed(self):
        from web.events import _broadcast
        dead_q = Queue(maxsize=1)
        dead_q.put("filler")  # Fill it so put_nowait raises Full
        live_q = Queue(maxsize=10)
        with self._lock:
            self._clients.append(dead_q)
            self._clients.append(live_q)
        _broadcast("ev", {"x": 1})
        # Dead client should be removed
        with self._lock:
            self.assertNotIn(dead_q, self._clients)
            self.assertIn(live_q, self._clients)

    def test_broadcast_no_clients(self):
        from web.events import _broadcast
        # Should not raise
        _broadcast("empty", {})

    def test_broadcast_serializes_non_string(self):
        from web.events import _broadcast
        q = Queue(maxsize=10)
        with self._lock:
            self._clients.append(q)
        _broadcast("ts", {"time": 1234567890.5})
        msg = q.get_nowait()
        self.assertIn("1234567890.5", msg)


# ── Individual emitter tests ─────────────────────────────────────

class EmitterTestBase(unittest.TestCase):
    """Base that sets up a client queue to capture broadcasts."""

    def setUp(self):
        from web.events import _clients, _clients_lock
        self._clients = _clients
        self._lock = _clients_lock
        self.q = Queue(maxsize=100)
        with self._lock:
            self._clients.clear()
            self._clients.append(self.q)

    def tearDown(self):
        with self._lock:
            self._clients.clear()

    def get_broadcast(self):
        """Get the next broadcast, parse event name and data."""
        msg = self.q.get_nowait()
        lines = msg.strip().split("\n")
        event = lines[0].replace("event: ", "")
        data = json.loads(lines[1].replace("data: ", ""))
        return event, data


class TestEmitStatus(EmitterTestBase):
    @patch("web.events.get_system_status")
    def test_emits_status(self, mock_status):
        from web.events import _emit_status
        mock_status.return_value = {"uptime": 100, "devices": 5}
        _emit_status()
        event, data = self.get_broadcast()
        self.assertEqual(event, "status")
        self.assertEqual(data["uptime"], 100)


class TestEmitDevices(EmitterTestBase):
    def test_emits_device_list(self):
        from web.events import _emit_devices
        # Create a mock device in state
        dev = MagicMock()
        dev.last_ssid = "TestNet"
        dev.ssids_probed = set()
        dev.signal_history = deque([-55])
        dev.vendor = "TestVendor"
        dev.channels_seen = {6}
        dev.security = "WPA3"
        dev.he_capable = True
        dev.last_anomaly = None
        dev.last_seen = time.time()

        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev
        try:
            _emit_devices()
            event, data = self.get_broadcast()
            self.assertEqual(event, "devices")
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["bssid"], "AA:BB:CC:DD:EE:01")
            self.assertEqual(data[0]["ssid"], "TestNet")
            self.assertEqual(data[0]["security"], "WPA3")
            self.assertTrue(data[0]["he_capable"])
            self.assertIsNotNone(data[0]["dist_ft"])
        finally:
            with state.lock:
                state.device_history.pop("AA:BB:CC:DD:EE:01", None)

    def test_skips_deauth_entries(self):
        from web.events import _emit_devices
        dev = MagicMock()
        dev.last_ssid = "X"
        dev.ssids_probed = set()
        dev.signal_history = deque([-70])
        dev.vendor = None
        dev.channels_seen = set()
        dev.security = ""
        dev.he_capable = False
        dev.last_anomaly = None
        dev.last_seen = time.time()

        with state.lock:
            state.device_history["deauth_AA:BB"] = dev
        try:
            _emit_devices()
            event, data = self.get_broadcast()
            self.assertEqual(len(data), 0)
        finally:
            with state.lock:
                state.device_history.pop("deauth_AA:BB", None)

    def test_fspl_distance_calculation(self):
        from web.events import _emit_devices
        dev = MagicMock()
        dev.last_ssid = "Net"
        dev.ssids_probed = set()
        dev.signal_history = deque([-40])
        dev.vendor = None
        dev.channels_seen = {1}
        dev.security = ""
        dev.he_capable = False
        dev.last_anomaly = None
        dev.last_seen = time.time()

        with state.lock:
            state.device_history["FF:FF:FF:FF:FF:01"] = dev
        try:
            _emit_devices()
            event, data = self.get_broadcast()
            d = data[0]
            # Verify FSPL formula: dist_m = 10^((27.55 - 20*log10(2437) + 40) / 20)
            expected_m = 10 ** ((27.55 - 20 * math.log10(2437) + 40) / 20)
            expected_ft = round(expected_m * 3.281, 1)
            self.assertAlmostEqual(d["dist_ft"], expected_ft, places=1)
        finally:
            with state.lock:
                state.device_history.pop("FF:FF:FF:FF:FF:01", None)


class TestEmitBLE(EmitterTestBase):
    def test_emits_ble_devices(self):
        from web.events import _emit_ble
        dev = MagicMock()
        dev.name = "BLE-Beacon"
        dev.vendor = "Apple"
        dev.rssi = -65
        dev.distance_m = 2.5
        dev.is_rpa = True
        dev.resolved_identity = "known-id"
        dev.identity_address = "11:22:33:44:55:66"

        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:FF"] = dev
        try:
            _emit_ble()
            event, data = self.get_broadcast()
            self.assertEqual(event, "ble_devices")
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["name"], "BLE-Beacon")
            self.assertTrue(data[0]["is_rpa"])
        finally:
            with state.lock:
                state.ble_devices.pop("AA:BB:CC:DD:EE:FF", None)


class TestEmitAlerts(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_alerts_from_db(self, mock_db):
        from web.events import _emit_alerts
        # db_read is called twice: once for alert rows, once for severity counts
        mock_db.side_effect = [
            [("2024-01-01 12:00:00", "AA:BB:CC:DD:EE:01", "EVIL_TWIN", "CRITICAL", "dup SSID")],
            [("CRITICAL", 1)],
        ]
        _emit_alerts()
        event, data = self.get_broadcast()
        self.assertEqual(event, "alerts")
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["anomaly_type"], "EVIL_TWIN")
        self.assertEqual(data["severity_counts"]["CRITICAL"], 1)

    @patch("web.events.db_read")
    def test_emits_empty_alerts(self, mock_db):
        from web.events import _emit_alerts
        mock_db.side_effect = [[], []]
        _emit_alerts()
        event, data = self.get_broadcast()
        self.assertEqual(data["items"], [])
        self.assertEqual(data["severity_counts"], {})


class TestEmitSignals(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_signal_data(self, mock_db):
        from web.events import _emit_signals
        mock_db.return_value = [
            ("2024-01-01 12:00:00", -55, 3.2),
        ]
        _emit_signals()
        event, data = self.get_broadcast()
        self.assertEqual(event, "signals")
        self.assertEqual(data[0]["signal_dbm"], -55)


class TestEmitProbes(EmitterTestBase):
    def setUp(self):
        super().setUp()
        with state.lock:
            self._saved_probes = dict(state.probe_tracker)
            state.probe_tracker.clear()

    def tearDown(self):
        with state.lock:
            state.probe_tracker.clear()
            state.probe_tracker.update(self._saved_probes)
        super().tearDown()

    def test_emits_probe_data(self):
        from web.events import _emit_probes
        with state.lock:
            state.probe_tracker["CC:DD:EE:FF:00:11"] = {"TestSSID", "OtherSSID"}
        try:
            _emit_probes()
            event, data = self.get_broadcast()
            self.assertEqual(event, "probes")
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["client"], "CC:DD:EE:FF:00:11")
            self.assertEqual(len(data[0]["ssids"]), 2)
        finally:
            with state.lock:
                state.probe_tracker.pop("CC:DD:EE:FF:00:11", None)


class TestEmitServices(EmitterTestBase):
    def test_emits_service_status(self):
        from web.events import _emit_services
        with state.lock:
            state.service_status = {"wifi_monitor": {"running": True}, "ble_scanner": {"running": False}}
        try:
            _emit_services()
            event, data = self.get_broadcast()
            self.assertEqual(event, "services")
            self.assertTrue(data["wifi_monitor"]["running"])
        finally:
            with state.lock:
                state.service_status = {}


class TestEmitNotes(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_notes(self, mock_db):
        from web.events import _emit_notes
        mock_db.return_value = [
            (1, "2024-01-01 12:00:00", "op1", "test note", False, "mission1"),
        ]
        _emit_notes()
        event, data = self.get_broadcast()
        self.assertEqual(event, "notes_data")
        self.assertEqual(data[0]["note"], "test note")


class TestEmitAgentFindings(EmitterTestBase):
    def test_emits_agent_findings(self):
        from web.events import _emit_agent_findings
        mock_agent = MagicMock()
        mock_agent.available = True
        mock_agent.get_findings.return_value = [{"finding": "rogue AP detected"}]
        state._operator.agent = mock_agent
        try:
            _emit_agent_findings()
            event, data = self.get_broadcast()
            self.assertEqual(event, "agent_findings")
            self.assertEqual(data[0]["finding"], "rogue AP detected")
        finally:
            state._operator.agent = None

    def test_no_agent_no_broadcast(self):
        from web.events import _emit_agent_findings
        state._operator.agent = None
        _emit_agent_findings()
        self.assertTrue(self.q.empty())


class TestEmitP2PSessions(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_p2p(self, mock_db):
        from web.events import _emit_p2p_sessions
        mock_db.return_value = [
            ("2024-01-01 12:00:00", "AA:BB", "CC:DD", "relay", 30),
        ]
        _emit_p2p_sessions()
        event, data = self.get_broadcast()
        self.assertEqual(event, "p2p_sessions")
        self.assertEqual(data[0]["device_a"], "AA:BB")


class TestEmitChains(EmitterTestBase):
    def test_emits_chains(self):
        from web.events import _emit_chains
        mock_engine = MagicMock()
        mock_engine.get_chains.return_value = [{"chain": [1, 2, 3]}]
        state.correlation_engine = mock_engine
        try:
            _emit_chains()
            event, data = self.get_broadcast()
            self.assertEqual(event, "chains")
            self.assertEqual(len(data), 1)
        finally:
            state.correlation_engine = None

    def test_no_engine_emits_empty(self):
        from web.events import _emit_chains
        state.correlation_engine = None
        _emit_chains()
        event, data = self.get_broadcast()
        self.assertEqual(data, [])


# ── Emitter loop tests ──────────────────────────────────────────

class TestEmitterLoop(unittest.TestCase):
    def test_emitter_respects_shutdown(self):
        from web.events import start_emitter
        import threading
        state.shutdown.clear()
        t = start_emitter()
        # Use event wait instead of sleep for thread synchronization
        event = threading.Event()
        event.wait(timeout=0.01)  # Brief yield to let thread start
        self.assertTrue(t.is_alive())
        state.shutdown.set()
        t.join(timeout=3)
        self.assertFalse(t.is_alive())
        state.shutdown.clear()

    @patch("web.events._emit_status")
    def test_emitter_calls_emit_status(self, mock_emit):
        from web.events import start_emitter
        import threading
        state.shutdown.clear()
        t = start_emitter()
        # Mock time.time to simulate elapsed time instead of sleeping
        with patch("web.events.time.time") as mock_time:
            # Simulate 2 seconds passing (past status interval)
            mock_time.side_effect = [0, 0.1, 2.0, 2.1]
            event = threading.Event()
            event.wait(timeout=0.01)  # Brief yield
        state.shutdown.set()
        t.join(timeout=3)
        state.shutdown.clear()
        self.assertGreater(mock_emit.call_count, 0)


# ── SSE endpoint tests ──────────────────────────────────────────

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSSEEndpoint(unittest.TestCase):
    def setUp(self):
        from web.events import register_sse, _clients, _clients_lock
        self._clients = _clients
        self._lock = _clients_lock
        with self._lock:
            self._clients.clear()
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        register_sse(self.app)

    def tearDown(self):
        with self._lock:
            self._clients.clear()

    @patch("web.events.get_system_status")
    def test_stream_returns_sse_content_type(self, mock_status):
        mock_status.return_value = {"uptime": 0}
        with self.app.test_client() as client:
            resp = client.get("/api/stream")
            self.assertIn("text/event-stream", resp.content_type)

    @patch("web.events.get_system_status")
    def test_stream_headers(self, mock_status):
        mock_status.return_value = {"uptime": 0}
        with self.app.test_client() as client:
            resp = client.get("/api/stream")
            self.assertEqual(resp.headers.get("Cache-Control"), "no-cache")
            self.assertEqual(resp.headers.get("X-Accel-Buffering"), "no")


# ── Error handling in emitters ────────────────────────────────────

class TestEmitterErrorHandling(EmitterTestBase):
    @patch("web.events.get_system_status", side_effect=RuntimeError("boom"))
    def test_status_error_no_crash(self, mock_status):
        from web.events import _emit_status
        _emit_status()  # Should not raise
        self.assertTrue(self.q.empty())

    @patch("web.events.db_read", side_effect=RuntimeError("db down"))
    def test_alerts_error_no_crash(self, mock_db):
        from web.events import _emit_alerts
        _emit_alerts()  # Should not raise
        self.assertTrue(self.q.empty())

    @patch("web.events.db_read", side_effect=RuntimeError("db down"))
    def test_signals_error_no_crash(self, mock_db):
        from web.events import _emit_signals
        _emit_signals()  # Should not raise
        self.assertTrue(self.q.empty())

    @patch("web.events.db_read", side_effect=RuntimeError("db down"))
    def test_notes_error_no_crash(self, mock_db):
        from web.events import _emit_notes
        _emit_notes()  # Should not raise
        self.assertTrue(self.q.empty())

    @patch("web.events.db_read", side_effect=RuntimeError("db down"))
    def test_p2p_error_no_crash(self, mock_db):
        from web.events import _emit_p2p_sessions
        _emit_p2p_sessions()  # Should not raise
        self.assertTrue(self.q.empty())


if __name__ == "__main__":
    unittest.main()
