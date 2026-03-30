"""
Tests for aegis6 API endpoints via Flask test client.
Tests /api/health, /api/devices, /api/alerts, /api/system/status, etc.
"""

import json
import time
import unittest
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState, AlertRecord

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class APITestBase(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True

        # Mock db_read in all route sub-modules to avoid real DB
        self.db_patchers = [
            patch("web.routes_core.db_read", return_value=[]),
            patch("web.routes_sensor.db_read", return_value=[]),
            patch("web.routes_ops.db_read", return_value=[]),
        ]
        self.mock_dbs = [p.start() for p in self.db_patchers]

        register_routes(self.app)
        self.client = self.app.test_client()

        with state.lock:
            state.device_history.clear()
            state.ble_devices.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.probe_tracker.clear()
            state.rules_engine = None
            state.correlation_engine = None

    def tearDown(self):
        for p in self.db_patchers:
            p.stop()


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHealthEndpoint(APITestBase):
    def test_health_returns_200(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("status", data)
        self.assertIn("uptime", data)

    def test_health_has_expected_fields(self):
        resp = self.client.get("/api/health")
        data = json.loads(resp.data)
        for field in ["status", "uptime", "devices_tracked", "ble_devices_tracked",
                       "alerts_queued", "write_queue_depth"]:
            self.assertIn(field, data)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestDevicesEndpoint(APITestBase):
    def test_devices_empty(self):
        resp = self.client.get("/api/devices")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(len(data), 0)

    def test_devices_with_entries(self):
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            dev.vendor = "Cisco"
            dev.security = "WPA3"
            dev.he_capable = True
            dev.last_ssid = "TestNet"
            dev.last_anomaly = "STABLE"
            state.device_history["AA:BB:CC:DD:EE:01"] = dev

        resp = self.client.get("/api/devices")
        data = json.loads(resp.data)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertEqual(data[0]["security"], "WPA3")

    def test_devices_skips_deauth_entries(self):
        now = time.time()
        with state.lock:
            state.device_history["deauth_test"] = DeviceState(
                first_seen=now, last_seen=now)
            dev = DeviceState(first_seen=now, last_seen=now)
            dev.vendor = ""
            dev.security = "WPA2"
            dev.last_ssid = "Real"
            dev.last_anomaly = "STABLE"
            state.device_history["AA:BB:CC:DD:EE:02"] = dev

        resp = self.client.get("/api/devices")
        data = json.loads(resp.data)
        bssids = [d["bssid"] for d in data]
        self.assertNotIn("deauth_test", bssids)
        self.assertIn("AA:BB:CC:DD:EE:02", bssids)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAlertsEndpoint(APITestBase):
    def _mock_alerts_connection(self, rows):
        """Return a mock connection whose execute().fetchall() returns rows."""
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchall.return_value = rows
        return mock_con

    @patch("web.routes_core.db_read")
    def test_alerts_empty(self, mock_db_read):
        mock_db_read.return_value = []
        resp = self.client.get("/api/alerts")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertEqual(len(data["data"]), 0)

    @patch("web.routes_core.db_read")
    def test_alerts_returns_from_db(self, mock_db_read):
        def side_effect_func(*args, **kwargs):
            query = str(args[0]) if args else ""
            if "COUNT" in query:
                return [(1,)]  # Count result
            else:
                return [("2024-01-01 12:00:00", "AA:BB:CC:DD:EE:01", "EVIL_TWIN",
                        "CRITICAL", "Duplicate SSID")]

        mock_db_read.side_effect = side_effect_func
        resp = self.client.get("/api/alerts")
        data = json.loads(resp.data)
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertEqual(len(data["data"]), 1)
        self.assertEqual(data["data"][0]["anomaly_type"], "EVIL_TWIN")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestProbesEndpoint(APITestBase):
    def test_probes_empty(self):
        resp = self.client.get("/api/probes")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertEqual(len(data["data"]), 0)

    def test_probes_with_data(self):
        with state.lock:
            state.probe_tracker["AA:BB:CC:DD:EE:01"] = {"Net1", "Net2"}

        resp = self.client.get("/api/probes")
        data = json.loads(resp.data)
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertEqual(len(data["data"]), 1)
        self.assertEqual(data["data"][0]["client"], "AA:BB:CC:DD:EE:01")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSystemStatusEndpoint(APITestBase):
    @patch("web.routes_hardware.get_system_status")
    def test_system_status(self, mock_status):
        mock_status.return_value = {
            "uptime": 100,
            "monitor_mode": True,
            "devices": 5,
        }
        resp = self.client.get("/api/system/status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("uptime", data)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestGPSEndpoint(APITestBase):
    def test_gps_status(self):
        resp = self.client.get("/api/gps_status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("lat", data)
        self.assertIn("lon", data)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAuthorizeEndpoint(APITestBase):
    def test_authorize_device(self):
        resp = self.client.post("/api/authorize",
                                 data=json.dumps({"bssid": "AA:BB:CC:DD:EE:01"}),
                                 content_type="application/json",
                                 headers={"X-Confirm": "yes"})
        self.assertEqual(resp.status_code, 200)
        self.assertIn("AA:BB:CC:DD:EE:01", state.authorized_devices)

    def test_authorize_missing_bssid(self):
        resp = self.client.post("/api/authorize",
                                 data=json.dumps({}),
                                 content_type="application/json",
                                 headers={"X-Confirm": "yes"})
        self.assertIn(resp.status_code, [400, 200])

    def test_authorize_requires_confirmation(self):
        resp = self.client.post("/api/authorize",
                                 data=json.dumps({"bssid": "AA:BB:CC:DD:EE:02"}),
                                 content_type="application/json")
        self.assertEqual(resp.status_code, 403)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestChainsEndpoint(APITestBase):
    def test_chains_empty(self):
        resp = self.client.get("/api/chains")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, (list, dict))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestRulesEndpoint(APITestBase):
    def test_rules_no_engine(self):
        resp = self.client.get("/api/rules")
        self.assertEqual(resp.status_code, 200)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestBLEEndpoint(APITestBase):
    def test_ble_devices_empty(self):
        resp = self.client.get("/api/ble_devices")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)


if __name__ == "__main__":
    unittest.main()
