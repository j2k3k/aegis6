"""
Tests for aegis6 API endpoints via Flask test client.
Tests /api/health, /api/devices, /api/alerts, /api/system/status, etc.
"""

import json
import time
import unittest
from copy import deepcopy
from unittest.mock import patch, MagicMock

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState
from config import CONFIG

try:
    from flask import Flask
    from web import create_app
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class APITestBase(unittest.TestCase):
    def setUp(self):
        from config import get_user_overrides

        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self._config_snapshot = deepcopy(CONFIG)
        self._user_overrides = get_user_overrides()
        CONFIG["ingest_mode"] = "live"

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
            state.ssid_bssid_map.clear()
            state._operator.muted_ssid_authorized_bssids.clear()
            state.rules_engine = None
            state.correlation_engine = None

    def tearDown(self):
        from config import restore_config_state

        for p in self.db_patchers:
            p.stop()
        restore_config_state(self._config_snapshot, self._user_overrides)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHealthEndpoint(APITestBase):
    def test_health_returns_200(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("status", data)
        self.assertIn("timestamp", data)

    def test_health_minimal_fields(self):
        """Health endpoint should only expose status + timestamp (no telemetry)."""
        resp = self.client.get("/api/health")
        data = json.loads(resp.data)
        self.assertEqual(set(data.keys()), {"status", "timestamp"})

    def test_diagnostics_has_expected_fields(self):
        resp = self.client.get("/api/diagnostics")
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

    @patch("web.routes_hardware.get_system_status", side_effect=RuntimeError("boom"))
    def test_system_status_failure_hides_traceback(self, _mock_status):
        # Disable exception propagation so route-level try/except is testable
        self.app.config["PROPAGATE_EXCEPTIONS"] = False
        resp = self.client.get("/api/system/status")
        self.assertEqual(resp.status_code, 500)
        data = json.loads(resp.data)
        self.assertEqual(data["error"], "System status unavailable")
        self.assertNotIn("traceback", resp.get_data(as_text=True).lower())


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestGPSEndpoint(APITestBase):
    def test_gps_status(self):
        resp = self.client.get("/api/gps_status")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("lat", data)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestOpsPaginationEndpoints(APITestBase):
    def test_irk_resolve_log_uses_standard_pagination_shape(self):
        with state.lock:
            state.rpa_resolve_log.clear()
            state.rpa_resolve_log.extend([
                {"mac": "AA:BB:CC:DD:EE:01", "identity_address": "11:22:33:44:55:66"},
                {"mac": "AA:BB:CC:DD:EE:02", "identity_address": "22:33:44:55:66:77"},
            ])

        resp = self.client.get("/api/irk/resolve_log?limit=1&offset=1")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertEqual(data["pagination"]["limit"], 1)
        self.assertEqual(data["pagination"]["offset"], 1)
        self.assertEqual(data["pagination"]["total"], 2)
        self.assertEqual(len(data["data"]), 1)
        self.assertEqual(data["data"][0]["mac"], "AA:BB:CC:DD:EE:02")

    def test_airsnitch_seq_tracker_uses_standard_pagination_shape(self):
        with state.lock:
            state.mac_seq_tracker.clear()
            state.mac_seq_tracker["AA:BB:CC:DD:EE:01"] = {
                "anomalies": 3,
                "rssi_jumps": 1,
                "last_seq": 42,
                "last_rssi": -55,
            }
            state.mac_seq_tracker["AA:BB:CC:DD:EE:02"] = {
                "anomalies": 0,
                "rssi_jumps": 0,
                "last_seq": 7,
                "last_rssi": -70,
            }

        resp = self.client.get("/api/airsnitch/seq_tracker?limit=5&offset=0")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("data", data)
        self.assertIn("pagination", data)
        self.assertEqual(data["pagination"]["limit"], 5)
        self.assertEqual(data["pagination"]["offset"], 0)
        self.assertEqual(data["pagination"]["total"], 1)
        self.assertEqual(len(data["data"]), 1)
        self.assertEqual(data["data"][0]["mac"], "AA:BB:CC:DD:EE:01")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAuthorizeEndpoint(APITestBase):
    def test_authorize_device(self):
        # Device must exist in device_history before authorizing
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = type('Dev', (), {})()
        resp = self.client.post("/api/authorize",
                                 data=json.dumps({"bssid": "AA:BB:CC:DD:EE:01"}),
                                 content_type="application/json",
                                 headers={"X-Confirm": "yes"})
        self.assertEqual(resp.status_code, 200)
        self.assertIn("AA:BB:CC:DD:EE:01", state.authorized_devices)

    def test_authorize_unknown_device_rejected(self):
        """F5: Authorizing a MAC not in device_history returns 404."""
        resp = self.client.post("/api/authorize",
                                 data=json.dumps({"bssid": "FF:FF:FF:FF:FF:01"}),
                                 content_type="application/json",
                                 headers={"X-Confirm": "yes"})
        self.assertEqual(resp.status_code, 404)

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

    def test_authorize_missing_json_body_returns_controlled_400(self):
        resp = self.client.post(
            "/api/authorize",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.data)
        self.assertEqual(data["error"], "bssid required")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSsidMuteEndpoint(APITestBase):
    def test_unmute_removes_auto_authorized_bssids(self):
        with state.lock:
            state.ssid_bssid_map["TestNet"] = {
                ("AA:BB:CC:DD:EE:01", "WPA2"),
                ("AA:BB:CC:DD:EE:02", "WPA2"),
            }

        resp = self.client.post(
            "/api/ssid/mute",
            data=json.dumps({"ssid": "TestNet"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("AA:BB:CC:DD:EE:01", state.authorized_devices)
        self.assertIn("AA:BB:CC:DD:EE:02", state.authorized_devices)

        resp = self.client.post(
            "/api/ssid/unmute",
            data=json.dumps({"ssid": "TestNet"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["removed_bssids"], 2)
        self.assertNotIn("AA:BB:CC:DD:EE:01", state.authorized_devices)
        self.assertNotIn("AA:BB:CC:DD:EE:02", state.authorized_devices)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestChainsEndpoint(APITestBase):
    def test_chains_empty(self):
        resp = self.client.get("/api/chains")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, (list, dict))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestMissionLogEndpoint(APITestBase):
    def test_mission_log_missing_json_body_returns_controlled_400(self):
        resp = self.client.post("/api/mission_log")
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.data)
        self.assertEqual(data["error"], "note required")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestMissionEndpoints(APITestBase):
    def test_save_mission_missing_json_body_returns_controlled_400(self):
        resp = self.client.post(
            "/api/missions/save",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.data)
        self.assertEqual(data["error"], "Name required")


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


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestEnvironmentProfileEndpoint(APITestBase):
    def test_invalid_environment_returns_clean_400(self):
        resp = self.client.post(
            "/api/infrastructure/environment",
            data=json.dumps({"profile": "not-a-real-profile"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.data)
        self.assertIn("error", data)
        self.assertIn("available", data)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestThresholdPersistence(APITestBase):
    def setUp(self):
        super().setUp()
        from config import get_user_overrides
        self._config_snapshot = dict(CONFIG)
        self._user_overrides = get_user_overrides()

    def tearDown(self):
        from config import restore_config_state
        restore_config_state(self._config_snapshot, self._user_overrides)
        super().tearDown()

    @patch("config.save_config", return_value=False)
    def test_threshold_override_rolls_back_when_save_fails(self, _mock_save):
        original = CONFIG["deauth_threshold"]
        resp = self.client.put(
            "/api/thresholds/deauth_threshold",
            data=json.dumps({"value": original + 5}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG["deauth_threshold"], original)

    @patch("config.save_config", return_value=False)
    def test_threshold_reset_rolls_back_when_save_fails(self, _mock_save):
        from config import mark_user_override

        CONFIG["deauth_threshold"] = 123
        mark_user_override("deauth_threshold")

        resp = self.client.delete(
            "/api/thresholds/deauth_threshold/reset",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG["deauth_threshold"], 123)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestConfigPersistencePaths(APITestBase):
    def setUp(self):
        super().setUp()
        from config import get_user_overrides
        self._config_snapshot = dict(CONFIG)
        self._user_overrides = get_user_overrides()

    def tearDown(self):
        from config import restore_config_state
        restore_config_state(self._config_snapshot, self._user_overrides)
        state.agent = None
        super().tearDown()

    @patch("config.save_config", return_value=False)
    def test_infra_complete_setup_rolls_back_when_save_fails(self, _mock_save):
        original = CONFIG.get("baseline_setup_complete", False)
        resp = self.client.post(
            "/api/infrastructure/complete-setup",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG.get("baseline_setup_complete", False), original)

    @patch("config.save_config", return_value=False)
    def test_environment_apply_rolls_back_when_save_fails(self, _mock_save):
        original = CONFIG.get("deployment_environment")
        resp = self.client.post(
            "/api/infrastructure/environment",
            data=json.dumps({"profile": "conference"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG.get("deployment_environment"), original)

    @patch("config.save_config", return_value=False)
    def test_agent_toggle_returns_500_when_save_fails(self, _mock_save):
        agent_cfg = CONFIG.setdefault("agent", {})
        original = agent_cfg.get("enabled", False)
        agent_cfg["enabled"] = original

        resp = self.client.post(
            "/api/agent/toggle",
            data=json.dumps({"enabled": not original}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG["agent"].get("enabled", False), original)

    @patch("config.save_config", return_value=False)
    def test_mesh_viz_enable_rolls_back_when_save_fails(self, _mock_save):
        from web.mesh_viz import register_mesh_viz

        register_mesh_viz(self.app)
        original = CONFIG.get("mesh_viz_enabled", False)
        resp = self.client.post(
            "/api/mesh/viz/enable",
            data=json.dumps({"enabled": not original}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG.get("mesh_viz_enabled", False), original)

    @patch("config.save_config", return_value=False)
    def test_setup_complete_rolls_back_when_save_fails(self, _mock_save):
        original = CONFIG.get("setup_complete", False)
        resp = self.client.post(
            "/api/setup/complete",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG.get("setup_complete", False), original)

    @patch("config.save_config", return_value=False)
    def test_ingest_mode_rolls_back_when_save_fails(self, _mock_save):
        original = CONFIG.get("ingest_mode", "live")
        target = "pcap" if original != "pcap" else "live"
        resp = self.client.post(
            "/api/setup/ingest-mode",
            data=json.dumps({"mode": target}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG.get("ingest_mode", "live"), original)

    @patch("hardware_detect.save_config", return_value=False)
    def test_antenna_set_returns_500_when_save_fails(self, _mock_save):
        original_profile = CONFIG.get("antenna_profile", "stock_axml")
        original_gain = CONFIG.get("antenna_gain_dbi", 5.0)
        resp = self.client.post(
            "/api/antenna/set",
            data=json.dumps({"profile": "apa_m25_6e"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(CONFIG.get("antenna_profile", "stock_axml"), original_profile)
        self.assertEqual(CONFIG.get("antenna_gain_dbi", 5.0), original_gain)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHardwareSetupEndpoint(APITestBase):
    def test_auto_setup_requires_confirmation(self):
        resp = self.client.post("/api/hardware/auto_setup")
        self.assertEqual(resp.status_code, 403)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAlertExportEndpoint(APITestBase):
    @patch("web.routes_sensor.db_read")
    def test_alert_export_json_normalizes_string_timestamps(self, mock_db_read):
        mock_db_read.return_value = [
            ("2026-04-02 12:34:56", "AA:BB:CC:DD:EE:01", "EVIL_TWIN", "HIGH", "details"),
        ]

        resp = self.client.get("/api/export/alerts?format=json")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["alerts"][0]["timestamp"], "2026-04-02T12:34:56")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestApiKeyAuthMode(unittest.TestCase):
    def setUp(self):
        self._old_api_key = CONFIG.get("api_key", "")
        CONFIG["api_key"] = "secret-key"
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        CONFIG["api_key"] = self._old_api_key
        try:
            from web.events import _clients, _ip_connection_count
            _clients.clear()
            _ip_connection_count.clear()
        except Exception:
            pass

    def test_json_endpoints_require_api_key_header(self):
        unauthorized = self.client.get("/api/devices")
        self.assertEqual(unauthorized.status_code, 401)

        authorized = self.client.get("/api/devices", headers={"X-API-Key": "secret-key"})
        self.assertEqual(authorized.status_code, 200)

    def test_sse_rejects_query_param_requires_header(self):
        """SSE no longer accepts API key as query param (security fix)."""
        resp = self.client.get("/api/stream?key=secret-key", buffered=False)
        self.assertEqual(resp.status_code, 401)
        resp.close()

    def test_sse_rejects_last_event_id_as_auth(self):
        """Last-Event-ID is for SSE reconnection, not authentication."""
        resp = self.client.get("/api/stream", headers={"Last-Event-ID": "secret-key"}, buffered=False)
        self.assertEqual(resp.status_code, 401)
        resp.close()

    def test_sse_accepts_api_key_header(self):
        resp = self.client.get("/api/stream", headers={"X-API-Key": "secret-key"}, buffered=False)
        self.assertEqual(resp.status_code, 200)
        resp.close()

    def test_sse_accepts_session_cookie(self):
        """SSE works with cookie-based session auth."""
        # Log in to get session cookie
        login_resp = self.client.post("/api/auth/login",
            json={"key": "secret-key"},
            content_type="application/json",
            headers={"Origin": "http://localhost"})
        self.assertEqual(login_resp.status_code, 200)
        # Session cookie is automatically sent by the test client
        resp = self.client.get("/api/stream", buffered=False)
        self.assertEqual(resp.status_code, 200)
        resp.close()


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class CreateAppTestBase(unittest.TestCase):
    def setUp(self):
        from config import get_user_overrides

        import tempfile
        self.temp_dir = tempfile.mkdtemp()
        self._config_snapshot = deepcopy(CONFIG)
        self._user_overrides = get_user_overrides()

    def tearDown(self):
        from config import restore_config_state

        import shutil
        restore_config_state(self._config_snapshot, self._user_overrides)
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _key_path(self):
        return os.path.join(self.temp_dir, ".aegis6", "api_key")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestCreateAppSessionSecret(CreateAppTestBase):
    def test_session_secret_is_created_under_key_home_directory(self):
        CONFIG["api_key"] = ""
        with patch("config._get_key_file_path", return_value=self._key_path()):
            app = create_app()

        secret_path = os.path.join(os.path.dirname(self._key_path()), "session_secret")
        with open(secret_path, "r") as f:
            self.assertEqual(app.config["SECRET_KEY"], f.read().strip())
        self.assertTrue(os.path.exists(secret_path))
        self.assertEqual(os.path.dirname(secret_path), os.path.dirname(self._key_path()))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestTileCacheControls(CreateAppTestBase):
    def _make_client(self, *, rate_limit=10.0, rate_burst=30):
        CONFIG["api_key"] = ""
        CONFIG["api_rate_limit"] = rate_limit
        CONFIG["api_rate_burst"] = rate_burst
        patchers = [
            patch("tile_cache.serve_tile", return_value=b"png-data"),
            patch("tile_cache.start_download", return_value={"status": "started"}),
            patch("tile_cache.cancel_download", return_value={"status": "cancelled"}),
            patch("tile_cache.get_download_progress", return_value={"running": False}),
            patch("tile_cache.cache_stats", return_value={"tiles": 0}),
            patch("tile_cache.clear_cache", return_value={"status": "cleared"}),
            patch("tile_cache.estimate_tile_count", return_value={"tiles": 42}),
            patch("config._get_key_file_path", return_value=self._key_path()),
        ]
        started = [p.start() for p in patchers]
        self.addCleanup(lambda: [p.stop() for p in reversed(patchers)])
        app = create_app()
        app.config["TESTING"] = True
        return app.test_client(), started

    def test_tile_download_requires_confirmation(self):
        client, _ = self._make_client()
        resp = client.post(
            "/api/tiles/download",
            data=json.dumps({"lat": 41.0, "lon": -95.0}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 403)

    def test_tile_cancel_requires_confirmation(self):
        client, _ = self._make_client()
        resp = client.delete("/api/tiles/download")
        self.assertEqual(resp.status_code, 403)

    def test_tile_cache_clear_requires_confirmation(self):
        client, _ = self._make_client()
        resp = client.delete("/api/tiles/cache")
        self.assertEqual(resp.status_code, 403)

    def test_state_changing_tile_routes_are_rate_limited(self):
        client, _ = self._make_client(rate_limit=0.01, rate_burst=1)
        headers = {"X-Confirm": "yes", "Origin": "http://localhost"}

        first = client.post(
            "/api/tiles/download",
            data=json.dumps({"lat": 41.0, "lon": -95.0}),
            content_type="application/json",
            headers=headers,
        )
        second = client.post(
            "/api/tiles/download",
            data=json.dumps({"lat": 41.0, "lon": -95.0}),
            content_type="application/json",
            headers=headers,
        )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)

    def test_tile_png_reads_are_exempt_from_rate_limit(self):
        client, _ = self._make_client(rate_limit=0.01, rate_burst=1)
        statuses = [client.get("/api/tiles/1/2/3.png").status_code for _ in range(3)]
        self.assertEqual(statuses, [200, 200, 200])


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHuntEndpoints(APITestBase):
    def tearDown(self):
        state.hunt_mode = None
        state.identity_engine = None
        super().tearDown()

    def test_hunt_start_preserves_selected_antenna_mode(self):
        from engines.hunt_mode import HuntModeEngine

        state.hunt_mode = HuntModeEngine()
        resp = self.client.post(
            "/api/hunt/start",
            data=json.dumps({
                "mac": "AA:BB:CC:DD:EE:FF",
                "antenna_mode": "directional",
            }),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 200)

        status = self.client.get("/api/hunt/status")
        self.assertEqual(status.status_code, 200)
        data = json.loads(status.data)
        self.assertEqual(data["antenna_mode"], "directional")

    def test_hunt_start_returns_409_when_hunt_already_active(self):
        from engines.hunt_mode import HuntModeEngine

        state.hunt_mode = HuntModeEngine()
        first = self.client.post(
            "/api/hunt/start",
            data=json.dumps({"mac": "AA:BB:CC:DD:EE:FF"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(first.status_code, 200)

        second = self.client.post(
            "/api/hunt/start",
            data=json.dumps({"mac": "11:22:33:44:55:66"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(second.status_code, 409)
        data = json.loads(second.data)
        self.assertEqual(data["error"], "Hunt already active. Stop first.")

    def test_hunt_bearing_stop_returns_400_when_not_enough_samples(self):
        from engines.hunt_mode import HuntModeEngine

        state.hunt_mode = HuntModeEngine()
        start = self.client.post(
            "/api/hunt/start",
            data=json.dumps({"mac": "AA:BB:CC:DD:EE:FF"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(start.status_code, 200)

        bearing_start = self.client.post(
            "/api/hunt/bearing/start",
            data=json.dumps({"antenna_mode": "omni"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(bearing_start.status_code, 200)

        bearing_stop = self.client.post(
            "/api/hunt/bearing/stop",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(bearing_stop.status_code, 400)
        data = json.loads(bearing_stop.data)
        self.assertEqual(data["error"], "Not enough samples (need 8+ readings around 360°)")

    def test_hunt_bearing_lock_start_returns_400_without_completed_scan(self):
        from engines.hunt_mode import HuntModeEngine

        state.hunt_mode = HuntModeEngine()
        start = self.client.post(
            "/api/hunt/start",
            data=json.dumps({"mac": "AA:BB:CC:DD:EE:FF"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(start.status_code, 200)

        lock_start = self.client.post(
            "/api/hunt/bearing/lock/start",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(lock_start.status_code, 400)
        data = json.loads(lock_start.data)
        self.assertEqual(data["error"], "No bearing scan completed. Run a 360° scan first.")

    def test_asset_export_sets_csv_content_type(self):
        mock_engine = MagicMock()
        mock_engine.get_asset_inventory.return_value = [
            {"identity_id": "id1", "macs": ["AA:BB:CC:DD:EE:FF"], "label": "Phone"}
        ]
        state.identity_engine = mock_engine

        resp = self.client.get("/api/assets/export")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/csv", resp.headers.get("Content-Type", ""))
        self.assertIn("attachment; filename=aegis6_asset_inventory.csv", resp.headers.get("Content-Disposition", ""))

    def test_asset_export_returns_json_error_when_identity_engine_missing(self):
        state.identity_engine = None

        resp = self.client.get("/api/assets/export")
        self.assertEqual(resp.status_code, 503)
        data = json.loads(resp.data)
        self.assertEqual(data["error"], "Identity engine not available")

    def test_identity_notes_requires_confirmation(self):
        mock_engine = MagicMock()
        state.identity_engine = mock_engine

        resp = self.client.put(
            "/api/identities/id1/notes",
            data=json.dumps({"notes": "tracked asset"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 403)
        mock_engine.set_notes.assert_not_called()

    def test_note_restore_requires_confirmation(self):
        resp = self.client.post("/api/notes/n1/restore")
        self.assertEqual(resp.status_code, 403)

    def test_identity_notes_succeeds_with_confirmation(self):
        mock_engine = MagicMock()
        state.identity_engine = mock_engine

        resp = self.client.put(
            "/api/identities/id1/notes",
            data=json.dumps({"notes": "tracked asset"}),
            content_type="application/json",
            headers={"X-Confirm": "yes"},
        )
        self.assertEqual(resp.status_code, 200)
        mock_engine.set_notes.assert_called_once_with("id1", "tracked asset")


if __name__ == "__main__":
    unittest.main()
