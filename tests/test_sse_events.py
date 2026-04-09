"""Tests for web/events.py — emitter functions and polling endpoint.

After the SSE→polling migration, _broadcast() just caches data in _last_data.
Tests verify emitter functions produce correct data and /api/live/all serves it.
"""
import math
import time
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

from state import state

try:
    from flask import Flask
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


class EmitterTestBase(unittest.TestCase):
    """Base class: emitter functions write to _last_data via _broadcast()."""

    def setUp(self):
        from web.events import _last_data
        self._last_data = _last_data
        self._last_data.clear()

    def tearDown(self):
        self._last_data.clear()

    def get_broadcast(self, event_name):
        """Get cached data for an event type."""
        self.assertIn(event_name, self._last_data,
                      f"Expected '{event_name}' in _last_data, got: {list(self._last_data.keys())}")
        return self._last_data[event_name]


class TestBroadcast(unittest.TestCase):
    def setUp(self):
        from web.events import _last_data
        self._last_data = _last_data
        self._last_data.clear()

    def tearDown(self):
        self._last_data.clear()

    def test_broadcast_caches_data(self):
        from web.events import _broadcast
        _broadcast("test_event", {"key": "value"})
        self.assertEqual(self._last_data["test_event"], {"key": "value"})

    def test_broadcast_overwrites_previous(self):
        from web.events import _broadcast
        _broadcast("ev", {"v": 1})
        _broadcast("ev", {"v": 2})
        self.assertEqual(self._last_data["ev"]["v"], 2)

    def test_broadcast_multiple_events(self):
        from web.events import _broadcast
        _broadcast("a", {"x": 1})
        _broadcast("b", {"y": 2})
        self.assertEqual(self._last_data["a"], {"x": 1})
        self.assertEqual(self._last_data["b"], {"y": 2})


class TestEmitStatus(EmitterTestBase):
    @patch("web.events.get_system_status")
    def test_emits_status(self, mock_status):
        from web.events import _emit_status
        mock_status.return_value = {"uptime": 100, "devices": 5}
        _emit_status()
        data = self.get_broadcast("status")
        self.assertEqual(data["uptime"], 100)


class TestEmitDevices(EmitterTestBase):
    def test_emits_device_list(self):
        from web.events import _emit_devices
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
            data = self.get_broadcast("devices")
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["bssid"], "AA:BB:CC:DD:EE:01")
            self.assertEqual(data[0]["ssid"], "TestNet")
            self.assertTrue(data[0]["he_capable"])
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
            data = self.get_broadcast("devices")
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
            data = self.get_broadcast("devices")
            d = data[0]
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
            data = self.get_broadcast("ble_devices")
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
        mock_db.side_effect = [
            [("2024-01-01 12:00:00", "AA:BB:CC:DD:EE:01", "EVIL_TWIN", "CRITICAL", "dup SSID")],
            [("CRITICAL", 1)],
        ]
        _emit_alerts()
        data = self.get_broadcast("alerts")
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["anomaly_type"], "EVIL_TWIN")

    @patch("web.events.db_read")
    def test_emits_empty_alerts(self, mock_db):
        from web.events import _emit_alerts
        mock_db.side_effect = [[], []]
        _emit_alerts()
        data = self.get_broadcast("alerts")
        self.assertEqual(data["items"], [])


class TestEmitSignals(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_signal_data(self, mock_db):
        from web.events import _emit_signals
        mock_db.return_value = [("2024-01-01 12:00:00", -55, 3.2)]
        _emit_signals()
        data = self.get_broadcast("signals")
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
            data = self.get_broadcast("probes")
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
            data = self.get_broadcast("services")
            self.assertTrue(data["wifi_monitor"]["running"])
        finally:
            with state.lock:
                state.service_status = {}


class TestEmitNotes(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_notes(self, mock_db):
        from web.events import _emit_notes
        mock_db.return_value = [(1, "2024-01-01 12:00:00", "op1", "test note", False, "mission1")]
        _emit_notes()
        data = self.get_broadcast("notes_data")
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
            data = self.get_broadcast("agent_findings")
            self.assertEqual(data[0]["finding"], "rogue AP detected")
        finally:
            state._operator.agent = None

    def test_no_agent_no_broadcast(self):
        from web.events import _emit_agent_findings
        state._operator.agent = None
        _emit_agent_findings()
        self.assertNotIn("agent_findings", self._last_data)


class TestEmitP2PSessions(EmitterTestBase):
    @patch("web.events.db_read")
    def test_emits_p2p(self, mock_db):
        from web.events import _emit_p2p_sessions
        mock_db.return_value = [("2024-01-01 12:00:00", "AA:BB", "CC:DD", "relay", 30)]
        _emit_p2p_sessions()
        data = self.get_broadcast("p2p_sessions")
        self.assertEqual(data[0]["device_a"], "AA:BB")


class TestEmitChains(EmitterTestBase):
    def test_emits_chains(self):
        from web.events import _emit_chains
        mock_engine = MagicMock()
        mock_engine.get_chains.return_value = [{"chain": [1, 2, 3]}]
        state.correlation_engine = mock_engine
        try:
            _emit_chains()
            data = self.get_broadcast("chains")
            self.assertEqual(len(data), 1)
        finally:
            state.correlation_engine = None

    def test_no_engine_emits_empty(self):
        from web.events import _emit_chains
        state.correlation_engine = None
        _emit_chains()
        data = self.get_broadcast("chains")
        self.assertEqual(data, [])


class TestEmitterLoop(unittest.TestCase):
    def test_emitter_respects_shutdown(self):
        from web.events import start_emitter
        import threading
        state.shutdown.clear()
        t = start_emitter()
        event = threading.Event()
        event.wait(timeout=0.01)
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
        event = threading.Event()
        event.wait(timeout=0.01)
        state.shutdown.set()
        t.join(timeout=3)
        state.shutdown.clear()
        self.assertGreater(mock_emit.call_count, 0)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestLiveAllEndpoint(unittest.TestCase):
    def setUp(self):
        from web.events import register_sse, _last_data
        self._last_data = _last_data
        self._last_data.clear()
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        register_sse(self.app)

    def tearDown(self):
        self._last_data.clear()

    def test_live_all_returns_json(self):
        with self.app.test_client() as client:
            resp = client.get("/api/live/all")
            self.assertEqual(resp.status_code, 200)
            self.assertIn("application/json", resp.content_type)

    def test_live_all_includes_ts(self):
        with self.app.test_client() as client:
            data = client.get("/api/live/all").get_json()
            self.assertIn("ts", data)
            self.assertIsInstance(data["ts"], float)

    def test_live_all_includes_cached_data(self):
        from web.events import _broadcast
        _broadcast("status", {"uptime": 42})
        _broadcast("devices", [{"bssid": "AA:BB"}])
        with self.app.test_client() as client:
            data = client.get("/api/live/all").get_json()
            self.assertEqual(data["status"]["uptime"], 42)
            self.assertEqual(len(data["devices"]), 1)

    def test_debug_endpoint(self):
        from web.events import _broadcast
        _broadcast("status", {})
        with self.app.test_client() as client:
            data = client.get("/api/debug/sse").get_json()
            self.assertEqual(data["mode"], "polling")
            self.assertIn("status", data["event_types"])


class TestEmitterErrorHandling(EmitterTestBase):
    @patch("web.events.get_system_status", side_effect=RuntimeError("boom"))
    def test_status_error_no_crash(self, mock_status):
        from web.events import _emit_status
        _emit_status()
        self.assertNotIn("status", self._last_data)

    @patch("web.events.db_read", side_effect=RuntimeError("db down"))
    def test_alerts_error_no_crash(self, mock_db):
        from web.events import _emit_alerts
        _emit_alerts()
        self.assertNotIn("alerts", self._last_data)

    @patch("web.events.db_read", side_effect=RuntimeError("db down"))
    def test_signals_error_no_crash(self, mock_db):
        from web.events import _emit_signals
        _emit_signals()
        self.assertNotIn("signals", self._last_data)


if __name__ == "__main__":
    unittest.main()
