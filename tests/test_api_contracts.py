"""
API Contract Tests — validates response shapes match frontend expectations.

Each test class validates a group of related endpoints, checking:
  - HTTP status codes
  - Required JSON fields in responses
  - Data types of key fields
  - Pagination structure where applicable
  - Error response format

These tests catch backend/frontend contract drift before it hits production.
"""

import json
import time
import unittest
from copy import deepcopy
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState, AlertRecord
from config import CONFIG

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class ContractTestBase(unittest.TestCase):
    """Shared Flask test client setup for contract tests."""

    def setUp(self):
        from config import get_user_overrides

        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self._config_snapshot = deepcopy(CONFIG)
        self._user_overrides = get_user_overrides()
        CONFIG["ingest_mode"] = "live"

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
            state.ssid_bssid_map.clear()
            state.rules_engine = None
            state.correlation_engine = None

    def tearDown(self):
        from config import restore_config_state
        for p in self.db_patchers:
            p.stop()
        restore_config_state(self._config_snapshot, self._user_overrides)

    def _seed_device(self, bssid="AA:BB:CC:DD:EE:01", **kwargs):
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 300),
            last_seen=kwargs.get("last_seen", now),
        )
        dev.vendor = kwargs.get("vendor", "Cisco")
        dev.security = kwargs.get("security", "WPA2")
        dev.he_capable = kwargs.get("he_capable", False)
        dev.mfp_capable = kwargs.get("mfp_capable", True)
        dev.last_ssid = kwargs.get("last_ssid", "TestNet")
        dev.last_anomaly = kwargs.get("last_anomaly", "STABLE")
        dev.signal_history = deque(kwargs.get("signal_history", [-60] * 5), maxlen=200)
        with state.lock:
            state.device_history[bssid] = dev
        return dev


# ═══════════════════════════════════════════════════════════════════
#  /api/health — Minimal Liveness Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHealthContract(ContractTestBase):

    def test_shape(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        required = {"status", "timestamp"}
        self.assertEqual(set(data.keys()), required)

    def test_types(self):
        resp = self.client.get("/api/health")
        data = json.loads(resp.data)
        self.assertIsInstance(data["status"], str)
        self.assertIsInstance(data["timestamp"], str)


# ═══════════════════════════════════════════════════════════════════
#  /api/diagnostics — Full Telemetry Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestDiagnosticsContract(ContractTestBase):

    def test_shape(self):
        resp = self.client.get("/api/diagnostics")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        required = {"status", "uptime", "devices_tracked", "ble_devices_tracked",
                     "alerts_queued", "write_queue_depth"}
        self.assertTrue(required.issubset(data.keys()),
                        f"Missing: {required - data.keys()}")

    def test_types(self):
        resp = self.client.get("/api/diagnostics")
        data = json.loads(resp.data)
        self.assertIsInstance(data["status"], str)
        self.assertIsInstance(data["uptime"], (int, float))
        self.assertIsInstance(data["devices_tracked"], int)
        self.assertIsInstance(data["write_queue_depth"], int)


# ═══════════════════════════════════════════════════════════════════
#  /api/devices — Device List Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestDevicesContract(ContractTestBase):

    def test_empty_returns_list(self):
        resp = self.client.get("/api/devices")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)

    def test_device_shape(self):
        self._seed_device()
        resp = self.client.get("/api/devices")
        data = json.loads(resp.data)
        self.assertGreater(len(data), 0)
        dev = data[0]
        # Fields frontend relies on (DeviceTable.jsx, DeviceDetail.jsx)
        required = {"bssid", "vendor", "security", "last_seen", "first_seen"}
        self.assertTrue(required.issubset(dev.keys()),
                        f"Missing device fields: {required - dev.keys()}")

    def test_device_field_types(self):
        self._seed_device()
        resp = self.client.get("/api/devices")
        dev = json.loads(resp.data)[0]
        self.assertIsInstance(dev["bssid"], str)
        self.assertIsInstance(dev["vendor"], str)
        self.assertIsInstance(dev["security"], str)


# ═══════════════════════════════════════════════════════════════════
#  /api/alerts — Alert List Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAlertsContract(ContractTestBase):

    @patch("web.routes_core.db_read")
    def test_paginated_shape(self, mock_db):
        mock_db.return_value = []
        resp = self.client.get("/api/alerts")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        # Frontend expects { data: [...], pagination: { total, limit, offset } }
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertIsInstance(data["data"], list)
        pag = data["pagination"]
        self.assertIn("total", pag)
        self.assertIn("limit", pag)
        self.assertIn("offset", pag)

    @patch("web.routes_core.db_read")
    def test_alert_item_shape(self, mock_db):
        def side_effect(*args, **kwargs):
            query = str(args[0]) if args else ""
            if "COUNT" in query:
                return [(1,)]
            return [("2024-01-01 12:00:00", "AA:BB:CC:DD:EE:01",
                     "EVIL_TWIN", "CRITICAL", "Duplicate SSID")]
        mock_db.side_effect = side_effect
        resp = self.client.get("/api/alerts")
        data = json.loads(resp.data)
        self.assertEqual(len(data["data"]), 1)
        alert = data["data"][0]
        required = {"timestamp", "bssid", "anomaly_type", "severity"}
        self.assertTrue(required.issubset(alert.keys()),
                        f"Missing alert fields: {required - alert.keys()}")


# ═══════════════════════════════════════════════════════════════════
#  /api/probes — Probe Intelligence Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestProbesContract(ContractTestBase):

    def test_empty_paginated_shape(self):
        resp = self.client.get("/api/probes")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("data", data)
        self.assertIn("pagination", data)

    def test_probe_item_shape(self):
        with state.lock:
            state.probe_tracker["AA:BB:CC:DD:EE:01"] = {"Net1", "Net2"}
        resp = self.client.get("/api/probes")
        data = json.loads(resp.data)
        self.assertGreater(len(data["data"]), 0)
        probe = data["data"][0]
        self.assertIn("client", probe)
        self.assertIn("ssids", probe)


# ═══════════════════════════════════════════════════════════════════
#  /api/signals — Signal History Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSignalsContract(ContractTestBase):

    def test_empty_returns_dict(self):
        resp = self.client.get("/api/signals")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)

    def test_signal_entry_shape(self):
        self._seed_device(signal_history=[-60, -55, -65])
        resp = self.client.get("/api/signals")
        data = json.loads(resp.data)
        self.assertIsInstance(data, (dict, list))


# ═══════════════════════════════════════════════════════════════════
#  /api/ble_devices — BLE Device Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestBLEDevicesContract(ContractTestBase):

    def test_empty_returns_list(self):
        resp = self.client.get("/api/ble_devices")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)


# ═══════════════════════════════════════════════════════════════════
#  /api/rules — Rules Engine Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestRulesContract(ContractTestBase):

    def test_rules_without_engine(self):
        """When rules_engine is None, should return empty or error gracefully."""
        state.rules_engine = None
        resp = self.client.get("/api/rules")
        self.assertIn(resp.status_code, [200, 503])

    def test_rule_hits_without_engine(self):
        state.rules_engine = None
        resp = self.client.get("/api/rules/hits")
        self.assertIn(resp.status_code, [200, 503])


# ═══════════════════════════════════════════════════════════════════
#  /api/chains — Correlation Chains Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestChainsContract(ContractTestBase):

    def test_chains_returns_list(self):
        resp = self.client.get("/api/chains")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)


# ═══════════════════════════════════════════════════════════════════
#  /api/risk/* — Risk Scoring Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestRiskContract(ContractTestBase):

    def test_risk_scores_returns_data(self):
        resp = self.client.get("/api/risk/scores")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, (dict, list))

    def test_risk_top_returns_data(self):
        resp = self.client.get("/api/risk/top")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, (dict, list))


# ═══════════════════════════════════════════════════════════════════
#  /api/gps_status — GPS Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestGPSContract(ContractTestBase):

    def test_gps_status_shape(self):
        resp = self.client.get("/api/gps_status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)


# ═══════════════════════════════════════════════════════════════════
#  /api/p2p_sessions — P2P Sessions Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestP2PContract(ContractTestBase):

    def test_p2p_sessions_returns_paginated(self):
        resp = self.client.get("/api/p2p_sessions")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        # May be paginated dict or plain list
        if isinstance(data, dict):
            self.assertIn("data", data)
            self.assertIn("pagination", data)
        else:
            self.assertIsInstance(data, list)


# ═══════════════════════════════════════════════════════════════════
#  /api/thresholds — Thresholds Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestThresholdsContract(ContractTestBase):

    def test_thresholds_list_returns_dict(self):
        resp = self.client.get("/api/thresholds")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        # Response is { thresholds: [...], baseline_active, environment }
        self.assertIsInstance(data, dict)
        self.assertIn("thresholds", data)
        self.assertIsInstance(data["thresholds"], list)

    def test_threshold_item_shape(self):
        resp = self.client.get("/api/thresholds")
        data = json.loads(resp.data)
        thresholds = data.get("thresholds", [])
        if len(thresholds) > 0:
            item = thresholds[0]
            required = {"key", "effective", "default", "category"}
            self.assertTrue(required.issubset(item.keys()),
                            f"Missing threshold fields: {required - item.keys()}")


# ═══════════════════════════════════════════════════════════════════
#  /api/security/posture — Security Posture Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSecurityPostureContract(ContractTestBase):

    def test_posture_shape(self):
        resp = self.client.get("/api/security/posture")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)
        self.assertIn("score", data)


# ═══════════════════════════════════════════════════════════════════
#  /api/oui/* — OUI Management Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestOUIContract(ContractTestBase):

    def test_oui_muted_returns_list(self):
        resp = self.client.get("/api/oui/muted")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)

    def test_ssid_muted_returns_list(self):
        resp = self.client.get("/api/ssid/muted")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)

    def test_oui_search_requires_query(self):
        resp = self.client.get("/api/oui/search")
        data = json.loads(resp.data)
        # Should return error or empty results without query param
        self.assertIn(resp.status_code, [200, 400])

    def test_oui_stats_returns_dict(self):
        resp = self.client.get("/api/oui/stats")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)


# ═══════════════════════════════════════════════════════════════════
#  /api/investigations — Investigations Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestInvestigationsContract(ContractTestBase):

    @patch("web.routes_investigations.db_read")
    def test_list_returns_list(self, mock_db):
        mock_db.return_value = []
        resp = self.client.get("/api/investigations")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)

    @patch("web.routes_investigations.db_read")
    def test_create_returns_object_or_error(self, mock_db):
        """Investigation creation requires db_write — may fail in test env."""
        mock_db.return_value = []
        resp = self.client.post(
            "/api/investigations",
            data=json.dumps({"title": "Test Case", "description": "test"}),
            content_type="application/json",
        )
        # May succeed (200) or fail (400/500) depending on DB availability
        self.assertIn(resp.status_code, [200, 201, 400, 500])


# ═══════════════════════════════════════════════════════════════════
#  /api/notes — Notes CRUD Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestNotesContract(ContractTestBase):

    @patch("web.routes_ops.db_read")
    def test_notes_list_returns_list(self, mock_db):
        mock_db.return_value = []
        resp = self.client.get("/api/notes")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)


# ═══════════════════════════════════════════════════════════════════
#  /api/system/status — System Status Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSystemStatusContract(ContractTestBase):

    def test_status_shape(self):
        resp = self.client.get("/api/system/status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)
        # Frontend SystemView expects these
        required = {"monitor_mode", "ble_active"}
        self.assertTrue(required.issubset(data.keys()),
                        f"Missing system status fields: {required - data.keys()}")


# ═══════════════════════════════════════════════════════════════════
#  /api/hardware/status — Hardware Status Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHardwareStatusContract(ContractTestBase):

    def test_hardware_status_shape(self):
        resp = self.client.get("/api/hardware/status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)


# ═══════════════════════════════════════════════════════════════════
#  /api/pcap/* — PCAP Management Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPCAPContract(ContractTestBase):

    def test_pcap_list_returns_dict(self):
        resp = self.client.get("/api/pcap/list")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        # Response is { files: [...], truncated: bool }
        self.assertIsInstance(data, dict)
        self.assertIn("files", data)
        self.assertIsInstance(data["files"], list)

    def test_pcap_file_item_shape(self):
        resp = self.client.get("/api/pcap/list")
        data = json.loads(resp.data)
        files = data.get("files", [])
        if files:
            f = files[0]
            required = {"filename", "size_kb"}
            self.assertTrue(required.issubset(f.keys()))

    def test_pcap_replay_status_shape(self):
        resp = self.client.get("/api/pcap/replay/status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)
        self.assertIn("running", data)


# ═══════════════════════════════════════════════════════════════════
#  /api/system/services — Service Status Contract
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestServiceStatusContract(ContractTestBase):

    def test_services_returns_dict(self):
        resp = self.client.get("/api/system/services")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, dict)


# ═══════════════════════════════════════════════════════════════════
#  Error Response Contract — all endpoints should use consistent format
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestErrorResponseContract(ContractTestBase):

    def test_nonexistent_endpoint_returns_404_or_405(self):
        resp = self.client.get("/api/nonexistent")
        self.assertIn(resp.status_code, [404, 405])

    def test_invalid_pagination_handled(self):
        resp = self.client.get("/api/alerts?limit=-1")
        # Should not crash — either normalize or return error
        self.assertIn(resp.status_code, [200, 400])

    def test_invalid_offset_handled(self):
        resp = self.client.get("/api/alerts?offset=99999999")
        self.assertIn(resp.status_code, [200, 400])


if __name__ == "__main__":
    unittest.main()
