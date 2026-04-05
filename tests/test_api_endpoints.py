import json, os, time, unittest
from copy import deepcopy
from unittest.mock import MagicMock, patch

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
        self.db_patchers = [
            patch("web.routes_core.db_read", return_value=[]),
            patch("web.routes_sensor.db_read", return_value=[]),
            patch("web.routes_ops.db_read", return_value=[]),
            patch("web.routes_ops_notes.db_read", return_value=[]),
            patch("web.routes_ops_device.db_read", return_value=[]),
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

    def post_json(self, path, data=None, confirm=False):
        headers = {"X-Confirm": "yes"} if confirm else {}
        return self.client.post(path, data=json.dumps(data or {}),
                               content_type="application/json", headers=headers)

    def put_json(self, path, data, confirm=True):
        headers = {"X-Confirm": "yes"} if confirm else {}
        return self.client.put(path, data=json.dumps(data),
                              content_type="application/json", headers=headers)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHealthDiagnostics(APITestBase):
    def test_health_minimal(self):
        data = json.loads(self.client.get("/api/health").data)
        self.assertEqual(set(data.keys()), {"status", "timestamp"})

    def test_diagnostics(self):
        data = json.loads(self.client.get("/api/diagnostics").data)
        for field in ["status", "uptime", "devices_tracked", "alerts_queued"]:
            self.assertIn(field, data)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestDevicesEndpoint(APITestBase):
    def test_empty(self):
        self.assertEqual(len(json.loads(self.client.get("/api/devices").data)), 0)

    def test_with_entries(self):
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.vendor = "Cisco"
        dev.security = "WPA3"
        dev.last_ssid = "TestNet"
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev
        data = json.loads(self.client.get("/api/devices").data)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["security"], "WPA3")

    def test_skips_deauth(self):
        now = time.time()
        with state.lock:
            state.device_history["deauth_test"] = DeviceState(first_seen=now, last_seen=now)
            dev = DeviceState(first_seen=now, last_seen=now)
            dev.security = "WPA2"
            dev.last_ssid = "Real"
            state.device_history["AA:BB:CC:DD:EE:02"] = dev
        bssids = [d["bssid"] for d in json.loads(self.client.get("/api/devices").data)]
        self.assertNotIn("deauth_test", bssids)
        self.assertIn("AA:BB:CC:DD:EE:02", bssids)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAlertsProbesEndpoints(APITestBase):
    @patch("web.routes_core.db_read")
    def test_alerts_empty(self, mock_db_read):
        mock_db_read.return_value = []
        data = json.loads(self.client.get("/api/alerts").data)
        self.assertEqual(len(data["data"]), 0)

    @patch("web.routes_core.db_read")
    def test_alerts_from_db(self, mock_db_read):
        mock_db_read.side_effect = lambda *a, **kw: [(1,)] if "COUNT" in str(a[0]) else [
            ("2024-01-01", "AA:BB:CC:DD:EE:01", "EVIL_TWIN", "CRITICAL", "Dup")
        ]
        data = json.loads(self.client.get("/api/alerts").data)
        self.assertEqual(data["data"][0]["anomaly_type"], "EVIL_TWIN")

    def test_probes(self):
        with state.lock:
            state.probe_tracker["AA:BB:CC:DD:EE:01"] = {"Net1"}
        data = json.loads(self.client.get("/api/probes").data)
        self.assertEqual(len(data["data"]), 1)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSystemGPS(APITestBase):
    @patch("web.routes_hardware.get_system_status")
    def test_system_status(self, mock_status):
        mock_status.return_value = {"uptime": 100}
        self.assertIn("uptime", json.loads(self.client.get("/api/system/status").data))

    @patch("web.routes_hardware.get_system_status", side_effect=RuntimeError("boom"))
    def test_system_status_error(self, _):
        self.app.config["PROPAGATE_EXCEPTIONS"] = False
        self.assertEqual(self.client.get("/api/system/status").status_code, 500)

    def test_gps(self):
        self.assertIn("lat", json.loads(self.client.get("/api/gps_status").data))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPaginationEndpoints(APITestBase):
    def test_irk_resolve_log(self):
        with state.lock:
            state.rpa_resolve_log.clear()
            state.rpa_resolve_log.extend([
                {"mac": "AA:BB:CC:DD:EE:01", "id": "1"},
                {"mac": "AA:BB:CC:DD:EE:02", "id": "2"},
            ])
        data = json.loads(self.client.get("/api/irk/resolve_log?limit=1&offset=1").data)
        self.assertEqual(data["pagination"]["total"], 2)
        self.assertEqual(len(data["data"]), 1)

    def test_airsnitch(self):
        with state.lock:
            state.mac_seq_tracker.clear()
            state.mac_seq_tracker["AA:BB:CC:DD:EE:01"] = {
                "anomalies": 3, "rssi_jumps": 1, "last_seq": 42, "last_rssi": -55,
            }
        data = json.loads(self.client.get("/api/airsnitch/seq_tracker").data)
        self.assertEqual(data["pagination"]["total"], 1)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAuthorizeEndpoint(APITestBase):
    def test_authorize_success(self):
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = type('Dev', (), {})()
        self.assertEqual(self.post_json("/api/authorize", {"bssid": "AA:BB:CC:DD:EE:01"}, confirm=True).status_code, 200)

    def test_authorize_unknown_404(self):
        self.assertEqual(self.post_json("/api/authorize", {"bssid": "FF:FF:FF:FF:FF:FF"}, confirm=True).status_code, 404)

    def test_authorize_needs_confirmation(self):
        self.assertEqual(self.post_json("/api/authorize", {"bssid": "AA:BB"}, confirm=False).status_code, 403)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSsidMuteEndpoint(APITestBase):
    def test_unmute(self):
        with state.lock:
            state.ssid_bssid_map["TestNet"] = {("AA:BB:CC:DD:EE:01", "WPA2")}
        self.post_json("/api/ssid/mute", {"ssid": "TestNet"}, confirm=True)
        resp = self.post_json("/api/ssid/unmute", {"ssid": "TestNet"}, confirm=True)
        self.assertEqual(resp.status_code, 200)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestSimpleEndpoints(APITestBase):
    def test_chains_rules_ble(self):
        for ep in ["/api/chains", "/api/rules", "/api/ble_devices"]:
            self.assertEqual(self.client.get(ep).status_code, 200)

    def test_mission_log_missing_note(self):
        self.assertEqual(self.client.post("/api/mission_log").status_code, 400)

    def test_mission_missing_name(self):
        self.assertEqual(self.post_json("/api/missions/save", {}, confirm=True).status_code, 400)

    def test_invalid_environment(self):
        self.assertEqual(
            self.post_json("/api/infrastructure/environment", {"profile": "bad"}, confirm=True).status_code, 400)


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
    def test_threshold_rollback(self, _):
        original = CONFIG["deauth_threshold"]
        self.assertEqual(
            self.put_json("/api/thresholds/deauth_threshold", {"value": original + 5}).status_code, 500)
        self.assertEqual(CONFIG["deauth_threshold"], original)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestConfigPersistence(APITestBase):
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
    def test_infra_setup_rollback(self, _):
        original = CONFIG.get("baseline_setup_complete", False)
        self.client.post("/api/infrastructure/complete-setup", headers={"X-Confirm": "yes"})
        self.assertEqual(CONFIG.get("baseline_setup_complete", False), original)

    def test_auto_setup_requires_confirmation(self):
        self.assertEqual(self.client.post("/api/hardware/auto_setup").status_code, 403)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAlertExportEndpoint(APITestBase):
    @patch("web.routes_sensor.db_read")
    def test_timestamp_normalization(self, mock_db_read):
        mock_db_read.return_value = [
            ("2026-04-02 12:34:56", "AA:BB:CC:DD:EE:01", "EVIL_TWIN", "HIGH", "details"),
        ]
        data = json.loads(self.client.get("/api/export/alerts?format=json").data)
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

    def test_json_endpoints_require_key(self):
        self.assertEqual(self.client.get("/api/devices").status_code, 401)
        self.assertEqual(self.client.get("/api/devices", headers={"X-API-Key": "secret-key"}).status_code, 200)

    def test_sse_rejects_param_event_id(self):
        self.assertEqual(self.client.get("/api/stream?key=secret", buffered=False).status_code, 401)
        self.assertEqual(self.client.get("/api/stream", headers={"Last-Event-ID": "x"},
                                        buffered=False).status_code, 401)

    def test_sse_accepts_api_key(self):
        resp = self.client.get("/api/stream", headers={"X-API-Key": "secret-key"}, buffered=False)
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
    def test_session_secret(self):
        CONFIG["api_key"] = ""
        with patch("config._get_key_file_path", return_value=self._key_path()):
            app = create_app()
        secret_path = os.path.join(os.path.dirname(self._key_path()), "session_secret")
        with open(secret_path) as f:
            self.assertEqual(app.config["SECRET_KEY"], f.read().strip())


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestTileCacheControls(CreateAppTestBase):
    def _make_client(self, rate_limit=10.0, rate_burst=30):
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
        return app.test_client()

    def test_tile_ops_require_confirm(self):
        client = self._make_client()
        self.assertEqual(client.post("/api/tiles/download", data=json.dumps({"lat": 41.0}),
                                    content_type="application/json").status_code, 403)
        self.assertEqual(client.delete("/api/tiles/download").status_code, 403)
        self.assertEqual(client.delete("/api/tiles/cache").status_code, 403)

    def test_tile_download_rate_limited(self):
        client = self._make_client(rate_limit=0.01, rate_burst=1)
        headers = {"X-Confirm": "yes", "Origin": "http://localhost"}
        first = client.post("/api/tiles/download", data=json.dumps({"lat": 41.0, "lon": -95.0}),
                           content_type="application/json", headers=headers)
        second = client.post("/api/tiles/download", data=json.dumps({"lat": 41.0, "lon": -95.0}),
                            content_type="application/json", headers=headers)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)

    def test_tile_png_exempt(self):
        client = self._make_client(rate_limit=0.01, rate_burst=1)
        self.assertEqual([client.get("/api/tiles/1/2/3.png").status_code for _ in range(3)],
                        [200, 200, 200])


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestHuntEndpoints(APITestBase):
    def setUp(self):
        super().setUp()
        from engines.hunt_mode import HuntModeEngine
        state.hunt_mode = HuntModeEngine()

    def tearDown(self):
        state.hunt_mode = None
        state.identity_engine = None
        super().tearDown()

    def test_hunt_start_preserves_antenna(self):
        self.assertEqual(self.post_json("/api/hunt/start",
            {"mac": "AA:BB:CC:DD:EE:FF", "antenna_mode": "directional"}, confirm=True).status_code, 200)

    def test_hunt_start_409_active(self):
        self.post_json("/api/hunt/start", {"mac": "AA:BB:CC:DD:EE:FF"}, confirm=True)
        self.assertEqual(self.post_json("/api/hunt/start", {"mac": "11:22:33:44:55:66"},
                                       confirm=True).status_code, 409)

    def test_hunt_bearing_stop_400(self):
        self.post_json("/api/hunt/start", {"mac": "AA:BB:CC:DD:EE:FF"}, confirm=True)
        self.post_json("/api/hunt/bearing/start", {"antenna_mode": "omni"}, confirm=True)
        self.assertEqual(self.post_json("/api/hunt/bearing/stop", {}, confirm=True).status_code, 400)

    def test_hunt_bearing_lock_400(self):
        self.post_json("/api/hunt/start", {"mac": "AA:BB:CC:DD:EE:FF"}, confirm=True)
        self.assertEqual(self.post_json("/api/hunt/bearing/lock/start", {}, confirm=True).status_code, 400)

    def test_asset_export_csv(self):
        mock_engine = MagicMock()
        mock_engine.get_asset_inventory.return_value = [{"identity_id": "id1", "macs": ["AA:BB:CC:DD:EE:FF"]}]
        state.identity_engine = mock_engine
        self.assertIn("text/csv", self.client.get("/api/assets/export").headers.get("Content-Type", ""))

    def test_asset_export_503_no_engine(self):
        state.identity_engine = None
        self.assertEqual(self.client.get("/api/assets/export").status_code, 503)

    def test_identity_notes_require_confirmation(self):
        state.identity_engine = MagicMock()
        self.assertEqual(self.put_json("/api/identities/id1/notes", {"notes": "x"},
                                      confirm=False).status_code, 403)

    def test_note_restore_require_confirmation(self):
        self.assertEqual(self.client.post("/api/notes/n1/restore").status_code, 403)

    def test_identity_notes_success(self):
        mock_engine = MagicMock()
        state.identity_engine = mock_engine
        self.assertEqual(self.put_json("/api/identities/id1/notes", {"notes": "x"},
                                      confirm=True).status_code, 200)


if __name__ == "__main__":
    unittest.main()
