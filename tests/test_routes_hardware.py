"""Tests for web.routes_hardware — system/monitor/BLE/antenna/diagnostics routes."""

import json
import pytest
from unittest.mock import patch, MagicMock

from state import state

try:
    from flask import Flask
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False

pytestmark = pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")


@pytest.fixture
def app_client():
    """Flask test client with hardware module deps mocked."""
    from web.routes_hardware import register_hardware_routes
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.secret_key = "test"
    register_hardware_routes(app)
    return app.test_client(), app


@pytest.fixture(autouse=True)
def reset_state():
    with state.lock:
        state.gps_reload.clear()
    yield


# ──────────────────────────────────────────────────────────────────
#  api_system_status
# ──────────────────────────────────────────────────────────────────

class TestSystemStatus:
    def test_system_status_ok(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.get_system_status",
                   return_value={"status": "running", "uptime": 100}):
            resp = client.get("/api/system/status")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert data.get("status") == "running"
            assert data.get("uptime") == 100

    def test_system_status_error(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.get_system_status",
                   side_effect=RuntimeError("boom")):
            resp = client.get("/api/system/status")
            assert resp.status_code == 500
            data = json.loads(resp.data)
            assert "error" in data or "message" in data


# ──────────────────────────────────────────────────────────────────
#  Hardware detection routes
# ──────────────────────────────────────────────────────────────────

class TestHardwareDetect:
    def test_hardware_status(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.get_hardware_status",
                   return_value={"wifi_adapters": []}):
            resp = client.get("/api/hardware/status")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert "wifi_adapters" in data
            assert data["wifi_adapters"] == []

    def test_hardware_wifi(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.detect_wifi_adapters",
                   return_value=[{"interface": "wlan0"}]):
            resp = client.get("/api/hardware/wifi")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert isinstance(data, list)
            assert len(data) == 1
            assert data[0]["interface"] == "wlan0"

    def test_hardware_ble(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.detect_ble_interfaces",
                   return_value=[{"name": "hci0"}]):
            resp = client.get("/api/hardware/ble")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert isinstance(data, list)
            assert len(data) == 1
            assert data[0]["name"] == "hci0"

    def test_hardware_gps(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.detect_gps_device",
                   return_value={"found": False}):
            resp = client.get("/api/hardware/gps")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert data.get("found") is False


# ──────────────────────────────────────────────────────────────────
#  Monitor mode routes
# ──────────────────────────────────────────────────────────────────

class TestMonitorMode:
    def test_monitor_start_requires_confirmation(self, app_client):
        client, _ = app_client
        resp = client.post("/api/system/monitor/start", json={})
        # require_confirmation → 403 without header
        assert resp.status_code == 403

    def test_monitor_start_invalid_interface(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            resp = client.post("/api/system/monitor/start",
                               json={"interface": "bad name!@#"},
                               headers={"X-Confirm": "yes"})
            assert resp.status_code == 400

    def test_monitor_start_success(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.start_monitor_mode",
                       return_value=(True, "Monitor active on wlan0")):
                resp = client.post("/api/system/monitor/start",
                                   json={"interface": "wlan0"},
                                   headers={"X-Confirm": "yes"})
                assert resp.status_code == 200
                data = json.loads(resp.data)
                assert isinstance(data, dict)

    def test_monitor_start_failure(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.start_monitor_mode",
                       return_value=(False, "failed")):
                resp = client.post("/api/system/monitor/start",
                                   json={"interface": "wlan0"},
                                   headers={"X-Confirm": "yes"})
                assert resp.status_code == 400

    def test_monitor_stop_success(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.stop_monitor_mode",
                       return_value=(True, "stopped")):
                resp = client.post("/api/system/monitor/stop",
                                   headers={"X-Confirm": "yes"})
                assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  BLE control
# ──────────────────────────────────────────────────────────────────

class TestBleControl:
    def test_ble_start_success(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.start_ble",
                       return_value=(True, "hci0 started")):
                resp = client.post("/api/system/ble/start", json={"interface": "hci0"},
                                   headers={"X-Confirm": "yes"})
                assert resp.status_code == 200

    def test_ble_start_invalid_iface(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            resp = client.post("/api/system/ble/start", json={"interface": "bad!@#"},
                               headers={"X-Confirm": "yes"})
            assert resp.status_code == 400

    def test_ble_stop_success(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}), \
             patch("web.routes_hardware.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.stop_ble",
                       return_value=(True, "stopped")):
                resp = client.post("/api/system/ble/stop", headers={"X-Confirm": "yes"})
                assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  GPS source config
# ──────────────────────────────────────────────────────────────────

class TestGpsSource:
    def test_get_gps_source(self, app_client):
        client, _ = app_client
        with patch("gps_handler.get_gps",
                   return_value={"mode": 3, "lat": 37.5, "lon": -122.5}):
            with patch("web.routes_hardware.CONFIG", {"gps_source": "both"}):
                resp = client.get("/api/gps/source")
                assert resp.status_code == 200
                data = json.loads(resp.data)
                assert data.get("source") == "both" or "source" in data

    def test_put_gps_source_invalid(self, app_client):
        client, _ = app_client
        resp = client.put("/api/gps/source", json={"source": "bogus"})
        assert resp.status_code == 400

    def test_put_gps_source_valid(self, app_client):
        client, _ = app_client
        with patch("config.config_update") as mock_update:
            resp = client.put("/api/gps/source", json={"source": "gps"})
            assert resp.status_code == 200
            mock_update.assert_called_once()


# ──────────────────────────────────────────────────────────────────
#  Antenna routes
# ──────────────────────────────────────────────────────────────────

class TestAntenna:
    def test_list_profiles(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.get_antenna_profiles",
                   return_value={"stock": {"gain_dbi": 5.0}}):
            resp = client.get("/api/antenna/profiles")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert "stock" in data
            assert data["stock"]["gain_dbi"] == 5.0

    def test_active_antenna(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.get_active_antenna",
                   return_value={"profile": "stock"}):
            resp = client.get("/api/antenna/active")
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert data.get("profile") == "stock"


# ──────────────────────────────────────────────────────────────────
#  Ingestion filters
# ──────────────────────────────────────────────────────────────────

class TestIngestionFilters:
    def test_get_filters(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.CONFIG", {"ingestion_filters": {"frame_types": []}}):
            resp = client.get("/api/ingestion-filters")
            assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  Collection status
# ──────────────────────────────────────────────────────────────────

class TestCollectionStatus:
    def test_collection_status(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.CONFIG", {
            "collection_armed": True, "setup_complete": True,
        }):
            resp = client.get("/api/setup/collection-status")
            assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  Service status
# ──────────────────────────────────────────────────────────────────

class TestServiceStatus:
    def test_service_status(self, app_client):
        client, _ = app_client
        with patch.object(state, "service_status", {"gps": {"status": "running"}}):
            resp = client.get("/api/system/services")
            assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  Toggle auth filter
# ──────────────────────────────────────────────────────────────────

class TestToggleAuthFilter:
    def test_toggle(self, app_client):
        client, _ = app_client
        with patch("wifi_handler.get_ignore_authorized", return_value=False):
            with patch("wifi_handler.set_ignore_authorized") as mock_set:
                resp = client.post("/api/auth_filter/toggle",
                                    headers={"X-Confirm": "yes"})
                assert resp.status_code == 200
                mock_set.assert_called_with(True)

    def test_toggle_requires_confirm(self, app_client):
        client, _ = app_client
        resp = client.post("/api/auth_filter/toggle")
        assert resp.status_code == 403


# ──────────────────────────────────────────────────────────────────
#  Diagnostics
# ──────────────────────────────────────────────────────────────────

class TestDiagnostics:
    def test_system_diagnostics(self, app_client):
        client, _ = app_client
        # Mock the heavy lifters
        with patch("web.routes_hardware._build_diagnostics",
                   return_value={"wifi": {}, "ble": {}, "gps": {}}):
            resp = client.get("/api/system/diagnostics")
            assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  Setup wizard (detect, complete, ingest mode)
# ──────────────────────────────────────────────────────────────────

class TestSetupWizard:
    def test_setup_detect(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.detect_wifi_adapters", return_value=[]):
            with patch("web.routes_hardware.detect_ble_interfaces", return_value=[]):
                with patch("web.routes_hardware.detect_gps_device", return_value={"found": False}):
                    resp = client.get("/api/setup/detect")
                    assert resp.status_code == 200

    def test_ingest_mode_set_invalid(self, app_client):
        client, _ = app_client
        resp = client.post("/api/setup/ingest-mode", json={"mode": "bogus"},
                           headers={"X-Confirm": "yes"})
        assert resp.status_code == 400

    def test_ingest_mode_set_valid(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware._snapshot_config_state",
                   return_value=({}, set())):
            with patch("config.config_update"):
                with patch("web.routes_hardware._save_config_or_rollback",
                           return_value=None):
                    resp = client.post("/api/setup/ingest-mode", json={"mode": "live"},
                                       headers={"X-Confirm": "yes"})
                    assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  Arm collection
# ──────────────────────────────────────────────────────────────────

class TestArmCollection:
    def test_arm_setup_not_complete(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.CONFIG", {"setup_complete": False}):
            resp = client.post("/api/setup/arm-collection",
                               json={}, headers={"X-Confirm": "yes"})
            assert resp.status_code == 400


# ──────────────────────────────────────────────────────────────────
#  Ingestion preset
# ──────────────────────────────────────────────────────────────────

class TestIngestionPreset:
    def test_unknown_preset(self, app_client):
        client, _ = app_client
        resp = client.get("/api/ingestion-preset", json={"preset": "totally_fake"})
        assert resp.status_code == 400

    def test_valid_preset(self, app_client):
        client, _ = app_client
        # Use a known preset name from config_schema
        with patch.dict("web.routes_hardware._INGESTION_PRESETS",
                        {"test_preset": {"frame_types": {}}}):
            resp = client.get("/api/ingestion-preset", json={"preset": "test_preset"})
            assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  Antenna set
# ──────────────────────────────────────────────────────────────────

class TestAntennaSet:
    def test_antenna_set_requires_confirm(self, app_client):
        client, _ = app_client
        resp = client.post("/api/antenna/set", json={"profile": "stock"})
        assert resp.status_code == 403

    def test_antenna_set_with_confirm(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.set_antenna_profile",
                   return_value={"status": "ok", "profile": "stock"}):
            resp = client.post("/api/antenna/set", json={"profile": "stock"},
                                headers={"X-Confirm": "yes"})
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert data.get("status") == "ok"
            assert data.get("profile") == "stock"


# ──────────────────────────────────────────────────────────────────
#  PCAP control (requires confirmation)
# ──────────────────────────────────────────────────────────────────

class TestPcapControl:
    def test_pcap_start_requires_confirm(self, app_client):
        client, _ = app_client
        resp = client.post("/api/pcap/start")
        assert resp.status_code == 403

    def test_pcap_stop_requires_confirm(self, app_client):
        client, _ = app_client
        resp = client.post("/api/pcap/stop")
        assert resp.status_code == 403

    def test_pcap_start_with_confirm(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.start_pcap_capture",
                       return_value=(True, "started")):
                resp = client.post("/api/pcap/start", headers={"X-Confirm": "yes"})
                assert resp.status_code == 200
                data = json.loads(resp.data)
                assert isinstance(data, dict)

    def test_pcap_stop_with_confirm(self, app_client):
        client, _ = app_client
        with patch("config.CONFIG", {"ingest_mode": "live"}):
            with patch("web.routes_hardware.stop_pcap_capture",
                       return_value=(True, "stopped")):
                resp = client.post("/api/pcap/stop", headers={"X-Confirm": "yes"})
                assert resp.status_code == 200
                data = json.loads(resp.data)
                assert isinstance(data, dict)


# ──────────────────────────────────────────────────────────────────
#  System metrics
# ──────────────────────────────────────────────────────────────────

class TestSystemMetrics:
    def test_metrics(self, app_client):
        client, _ = app_client
        resp = client.get("/api/system/metrics")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert isinstance(data, dict)


# ──────────────────────────────────────────────────────────────────
#  Auto-setup
# ──────────────────────────────────────────────────────────────────

class TestAutoSetup:
    def test_auto_setup_requires_confirmation(self, app_client):
        client, _ = app_client
        resp = client.post("/api/hardware/auto_setup")
        assert resp.status_code == 403

    def test_auto_setup_with_confirm(self, app_client):
        client, _ = app_client
        with patch("web.routes_hardware.run_auto_setup",
                   return_value={"success": True, "steps": []}):
            resp = client.post("/api/hardware/auto_setup",
                                headers={"X-Confirm": "yes"})
            assert resp.status_code == 200
            data = json.loads(resp.data)
            assert data.get("success") is True
            assert data.get("steps") == []


# ──────────────────────────────────────────────────────────────────
#  Internal diagnostic helpers
# ──────────────────────────────────────────────────────────────────

class TestDiagWifi2g5g:
    def test_no_interface(self):
        from web.routes_hardware import _diag_wifi_2g5g
        mock_sp = MagicMock()
        with patch("web.routes_hardware.typed_config") as mock_tc:
            tc = MagicMock()
            tc.wifi.interface = ""
            mock_tc.return_value = tc
            result = _diag_wifi_2g5g(mock_sp, 100.0)
        assert result["status"] == "not_configured"

    def test_managed_mode(self):
        from web.routes_hardware import _diag_wifi_2g5g
        mock_sp = MagicMock()
        mock_run = MagicMock()
        mock_run.returncode = 0
        mock_run.stdout = "Interface wlan0\n\ttype managed\n\tchannel 6\n"
        mock_sp.run = MagicMock(return_value=mock_run)
        with patch("web.routes_hardware.typed_config") as mock_tc:
            tc = MagicMock()
            tc.wifi.interface = "wlan0"
            mock_tc.return_value = tc
            with patch("web.routes_hardware._valid_iface", return_value=True):
                result = _diag_wifi_2g5g(mock_sp, 100.0)
        assert result["status"] in ("managed", "blocked")

    def test_invalid_interface(self):
        from web.routes_hardware import _diag_wifi_2g5g
        mock_sp = MagicMock()
        with patch("web.routes_hardware.typed_config") as mock_tc:
            tc = MagicMock()
            tc.wifi.interface = "bad name"
            mock_tc.return_value = tc
            with patch("web.routes_hardware._valid_iface", return_value=False):
                result = _diag_wifi_2g5g(mock_sp, 100.0)
        assert result["status"] == "error"


class TestDiagWifi6g:
    def test_no_6g_interface(self):
        from web.routes_hardware import _diag_wifi_6g
        with patch("web.routes_hardware.CONFIG", {"wifi_interface_6g": ""}):
            result = _diag_wifi_6g()
        assert result["interface"] == "(none)"
        assert result["service_status"] == "not_configured"

    def test_with_6g_interface(self):
        from web.routes_hardware import _diag_wifi_6g
        with patch("web.routes_hardware.CONFIG", {"wifi_interface_6g": "wlan1"}):
            result = _diag_wifi_6g()
        assert result["interface"] == "wlan1"


class TestDiagBle:
    def test_btmgmt_unavailable(self):
        from web.routes_hardware import _diag_ble
        mock_sp = MagicMock()
        mock_sp.run = MagicMock(side_effect=FileNotFoundError())
        with patch("web.routes_hardware.CONFIG", {"ble_interface": "hci0"}):
            with patch("web.routes_hardware._valid_iface", return_value=True):
                result = _diag_ble(mock_sp)
        assert result["status"] == "btmgmt_missing"

    def test_btmgmt_powered(self):
        from web.routes_hardware import _diag_ble
        mock_sp = MagicMock()
        mock_run = MagicMock()
        mock_run.returncode = 0
        mock_run.stdout = "Index 0\nCurrent Settings: Powered Connectable\n"
        mock_sp.run = MagicMock(return_value=mock_run)
        with patch("web.routes_hardware.CONFIG", {"ble_interface": "hci0"}):
            with patch("web.routes_hardware._valid_iface", return_value=True):
                result = _diag_ble(mock_sp)
        assert result["status"] == "available"
        assert result.get("powered") is True


class TestDiagGps:
    def test_no_fix(self):
        from web.routes_hardware import _diag_gps
        mock_sp = MagicMock()
        with patch.object(state, "gps_cache", {"mode": 0}):
            result = _diag_gps(mock_sp, 100.0)
        assert result["mode"] == 0
        assert result["mode_label"] == "No Fix"

    def test_3d_fix(self):
        from web.routes_hardware import _diag_gps
        mock_sp = MagicMock()
        with patch.object(state, "gps_cache", {
            "mode": 3, "lat": 37.5, "lon": -122.5, "timestamp": 50.0,
            "satellites_seen": 10, "satellites_used": 8,
        }):
            result = _diag_gps(mock_sp, 100.0)
        assert result["mode_label"] == "3D Fix"
        assert result["satellites_used"] == 8
        assert result["last_update_ago"] == 50.0


class TestDiagSubsystems:
    def test_subsystems_basic(self):
        from web.routes_hardware import _diag_subsystems
        result = _diag_subsystems()
        assert "database" in result
        assert "correlation" in result
        assert "rules_engine" in result
        assert "agent" in result
        assert "identity_engine" in result


class TestBuildDiagnostics:
    def test_build_returns_full_structure(self):
        from web.routes_hardware import _build_diagnostics
        mock_sp = MagicMock()
        mock_run = MagicMock()
        mock_run.returncode = 1
        mock_run.stdout = ""
        mock_run.stderr = ""
        mock_sp.run = MagicMock(return_value=mock_run)
        with patch("web.routes_hardware.typed_config") as mock_tc:
            tc = MagicMock()
            tc.wifi.interface = ""
            tc.setup.complete = True
            mock_tc.return_value = tc
            with patch("web.routes_hardware.CONFIG", {"wifi_interface_6g": "", "ble_interface": "hci0"}):
                with patch("web.routes_hardware._valid_iface", return_value=True):
                    result = _build_diagnostics(mock_sp, 100.0)
        assert "sensors" in result
        assert "subsystems" in result
        assert "config" in result


# ──────────────────────────────────────────────────────────────────
#  Diagnostic cache hit
# ──────────────────────────────────────────────────────────────────

class TestDiagnosticsCache:
    def test_cache_hit_returns_cached(self, app_client):
        client, _ = app_client
        from web.routes_hardware import _diag_cache
        # Pre-fill cache
        _diag_cache["data"] = {"sensors": {}, "subsystems": {}}
        _diag_cache["ts"] = 1.0
        with patch("web.routes_hardware.time.time", return_value=1.5):
            with patch("web.routes_hardware.DIAG_CACHE_TTL", 10.0):
                resp = client.get("/api/system/diagnostics")
                assert resp.status_code == 200
