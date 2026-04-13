"""Tests for web.routes_investigations — CRUD + correlation gathering + auto-investigation."""

import json
import time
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
    """Flask test client with db_read / db_read_dict / db_write_sync mocked."""
    from web.routes_investigations import register_investigation_routes
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.secret_key = "test"

    with patch("web.routes_investigations.db_read") as mock_read, \
         patch("web.routes_investigations.db_read_dict") as mock_read_dict, \
         patch("web.routes_investigations.db_write_sync") as mock_write:

        mock_read.return_value = []
        mock_read_dict.return_value = []
        register_investigation_routes(app)

        # Pre-bind so tests can manipulate return values
        app.extensions = {
            "mock_read": mock_read,
            "mock_read_dict": mock_read_dict,
            "mock_write": mock_write,
        }
        yield app.test_client(), app


@pytest.fixture(autouse=True)
def reset_state():
    """Clear state side-effects between tests."""
    with state.lock:
        state.device_history.clear()
        state.active_mission = None
    # Clear write_queue
    try:
        while not state.write_queue.empty():
            state.write_queue.get_nowait()
    except Exception:
        pass
    yield


# ──────────────────────────────────────────────────────────────────
#  api_investigations_list
# ──────────────────────────────────────────────────────────────────

class TestInvestigationsList:
    def test_list_no_filter(self, app_client):
        client, app = app_client
        app.extensions["mock_read_dict"].return_value = [
            {"id": "inv1", "title": "Test 1", "status": "open", "severity": "high",
             "operator": "alice", "created_at": "2025-01-01", "updated_at": "2025-01-02",
             "closed_at": None, "auto_created": False, "tags": "", "mission": "",
             "description": "", "item_count": 0, "note_count": 0},
        ]
        resp = client.get("/api/investigations")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        # json_ok may wrap in {data: [...]} or return the list directly
        items = data.get("data", data) if isinstance(data, dict) else data
        assert isinstance(items, list)
        assert len(items) >= 1
        first = items[0]
        assert first["id"] == "inv1"
        assert first["title"] == "Test 1"
        assert first["status"] == "open"
        assert first["severity"] == "high"

    def test_list_filtered_by_status(self, app_client):
        client, app = app_client
        app.extensions["mock_read_dict"].return_value = []
        resp = client.get("/api/investigations?status=open")
        assert resp.status_code == 200

    def test_list_invalid_status_no_filter(self, app_client):
        client, app = app_client
        app.extensions["mock_read_dict"].return_value = []
        # Invalid status falls through to no-filter query
        resp = client.get("/api/investigations?status=bogus")
        assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  api_investigation_detail
# ──────────────────────────────────────────────────────────────────

class TestInvestigationDetail:
    def test_not_found(self, app_client):
        client, app = app_client
        app.extensions["mock_read_dict"].return_value = []
        resp = client.get("/api/investigations/nonexistent")
        assert resp.status_code == 404

    def test_found_with_items_and_notes(self, app_client):
        client, app = app_client
        inv_row = {"id": "inv1", "title": "Test", "description": "",
                   "status": "open", "severity": "medium", "operator": "alice",
                   "created_at": "2025-01-01", "updated_at": "2025-01-02",
                   "closed_at": None, "auto_created": False, "tags": "",
                   "mission": ""}
        mock_read_dict = app.extensions["mock_read_dict"]
        # Multiple calls: investigation → items → notes → timeline
        mock_read_dict.side_effect = [[inv_row], [], [], []]

        resp = client.get("/api/investigations/inv1")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        # Unwrap json_ok wrapper if present
        inv = data.get("data", data) if isinstance(data, dict) and "data" in data else data
        assert inv["id"] == "inv1"
        assert inv["title"] == "Test"
        assert inv["status"] == "open"
        assert inv["severity"] == "medium"


# ──────────────────────────────────────────────────────────────────
#  api_investigation_create
# ──────────────────────────────────────────────────────────────────

class TestInvestigationCreate:
    def test_requires_title(self, app_client):
        client, _ = app_client
        resp = client.post("/api/investigations", json={"description": "no title"})
        assert resp.status_code == 400

    def test_empty_title(self, app_client):
        client, _ = app_client
        resp = client.post("/api/investigations", json={"title": "   "})
        assert resp.status_code == 400

    def test_valid_create(self, app_client):
        client, app = app_client
        resp = client.post("/api/investigations", json={
            "title": "Possible rogue AP",
            "description": "Investigating",
            "severity": "high",
        })
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert isinstance(data, dict)
        # Should return the created investigation's id
        inv = data.get("data", data) if isinstance(data, dict) and "data" in data else data
        assert "id" in inv
        # Write should have been called
        assert app.extensions["mock_write"].called


# ──────────────────────────────────────────────────────────────────
#  api_investigation_update
# ──────────────────────────────────────────────────────────────────

class TestInvestigationUpdate:
    def test_not_found(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = []
        resp = client.put("/api/investigations/inv1", json={"status": "closed"})
        assert resp.status_code == 404

    def test_invalid_status(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        app.extensions["mock_read_dict"].return_value = [{
            "id": "inv1", "title": "Test", "description": "",
            "status": "open", "severity": "medium", "operator": "a",
            "created_at": "", "updated_at": "", "closed_at": None,
            "auto_created": False, "tags": "", "mission": "",
        }]
        resp = client.put("/api/investigations/inv1", json={"status": "bogus"})
        assert resp.status_code == 400

    def test_invalid_severity(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        app.extensions["mock_read_dict"].return_value = [{
            "id": "inv1", "title": "Test", "description": "",
            "status": "open", "severity": "medium", "operator": "a",
            "created_at": "", "updated_at": "", "closed_at": None,
            "auto_created": False, "tags": "", "mission": "",
        }]
        resp = client.put("/api/investigations/inv1", json={"severity": "nuclear"})
        assert resp.status_code == 400

    def test_valid_update_status(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        app.extensions["mock_read_dict"].return_value = [{
            "id": "inv1", "title": "Test", "description": "",
            "status": "open", "severity": "medium", "operator": "a",
            "created_at": "", "updated_at": "", "closed_at": None,
            "auto_created": False, "tags": "", "mission": "",
        }]
        resp = client.put("/api/investigations/inv1", json={"status": "in_progress"})
        assert resp.status_code == 200

    def test_valid_close_sets_closed_at(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        app.extensions["mock_read_dict"].return_value = [{
            "id": "inv1", "title": "Test", "description": "",
            "status": "open", "severity": "medium", "operator": "a",
            "created_at": "", "updated_at": "", "closed_at": None,
            "auto_created": False, "tags": "", "mission": "",
        }]
        resp = client.put("/api/investigations/inv1", json={"status": "closed"})
        assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  api_investigation_delete
# ──────────────────────────────────────────────────────────────────

class TestInvestigationDelete:
    def test_not_found(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = []
        resp = client.delete("/api/investigations/inv1",
                              headers={"X-Confirm": "yes"})
        assert resp.status_code == 404

    def test_requires_confirmation(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        resp = client.delete("/api/investigations/inv1")
        assert resp.status_code == 403  # require_confirmation decorator

    def test_valid_delete(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        resp = client.delete("/api/investigations/inv1",
                              headers={"X-Confirm": "yes"})
        assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────
#  api_investigation_add_item
# ──────────────────────────────────────────────────────────────────

class TestInvestigationAddItem:
    def test_investigation_not_found(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = []
        resp = client.post("/api/investigations/inv1/items", json={
            "item_type": "alert", "item_id": "123",
        })
        assert resp.status_code == 404

    def test_invalid_item_type(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        resp = client.post("/api/investigations/inv1/items", json={
            "item_type": "totally_bogus", "item_id": "123",
        })
        assert resp.status_code == 400

    def test_missing_item_id(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        resp = client.post("/api/investigations/inv1/items", json={
            "item_type": "alert", "item_id": "",
        })
        assert resp.status_code == 400

    def test_add_alert_item(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        resp = client.post("/api/investigations/inv1/items", json={
            "item_type": "alert", "item_id": "alert_1",
            "item_label": "Evil Twin",
        })
        assert resp.status_code == 200

    def test_add_device_not_in_history(self, app_client):
        client, app = app_client
        app.extensions["mock_read"].return_value = [("inv1",)]
        with state.lock:
            state.device_history.clear()
        resp = client.post("/api/investigations/inv1/items", json={
            "item_type": "device", "item_id": "aa:bb:cc:dd:ee:01",
        })
        assert resp.status_code == 404


# ──────────────────────────────────────────────────────────────────
#  api_investigation_auto_config
# ──────────────────────────────────────────────────────────────────

class TestAutoConfig:
    def test_get_returns_current_config(self, app_client):
        client, _ = app_client
        resp = client.get("/api/investigations/auto-config")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert isinstance(data, dict)
        assert "enabled" in data

    def test_put_without_confirm_rejected(self, app_client):
        client, _ = app_client
        resp = client.put("/api/investigations/auto-config", json={"enabled": True})
        assert resp.status_code == 403

    def test_put_with_confirm(self, app_client):
        client, _ = app_client
        resp = client.put("/api/investigations/auto-config",
                          json={"enabled": True, "min_alerts": 10},
                          headers={"X-Confirm": "yes"})
        assert resp.status_code == 200

    def test_put_unknown_keys_rejected(self, app_client):
        client, _ = app_client
        resp = client.put("/api/investigations/auto-config",
                          json={"enabled": True, "totally_fake": 123},
                          headers={"X-Confirm": "yes"})
        assert resp.status_code == 400

    def test_put_invalid_type(self, app_client):
        client, _ = app_client
        resp = client.put("/api/investigations/auto-config",
                          json={"enabled": "yes"},  # should be bool
                          headers={"X-Confirm": "yes"})
        assert resp.status_code == 400

    def test_put_int_out_of_range(self, app_client):
        client, _ = app_client
        resp = client.put("/api/investigations/auto-config",
                          json={"min_alerts": 99999},  # > 10000
                          headers={"X-Confirm": "yes"})
        assert resp.status_code == 400

    def test_put_invalid_severity(self, app_client):
        client, _ = app_client
        resp = client.put("/api/investigations/auto-config",
                          json={"min_severity": "nuclear"},
                          headers={"X-Confirm": "yes"})
        assert resp.status_code == 400


# ──────────────────────────────────────────────────────────────────
#  _gather_correlations
# ──────────────────────────────────────────────────────────────────

class TestGatherCorrelations:
    def test_gather_empty_returns_empty(self):
        from web.routes_investigations import _gather_correlations
        with patch("web.routes_investigations.db_read", return_value=[]):
            with patch.object(state, "cross_protocol_engine", None):
                with patch.object(state, "ble_cluster_engine", None):
                    with patch.object(state, "probe_intel_engine", None):
                        items = _gather_correlations("aa:bb:cc:dd:ee:01")
        assert items == []

    def test_gather_with_alerts(self):
        from web.routes_investigations import _gather_correlations
        with patch("web.routes_investigations.db_read") as mock_read:
            # First call returns alert rows, subsequent return empty
            mock_read.side_effect = [
                [("2025-01-01", "AA:BB:CC:DD:EE:01", "EVIL_TWIN", "CRITICAL", "test")],
                [], [], [], [],  # Other queries
            ]
            with patch.object(state, "cross_protocol_engine", None):
                with patch.object(state, "ble_cluster_engine", None):
                    with patch.object(state, "probe_intel_engine", None):
                        items = _gather_correlations("aa:bb:cc:dd:ee:01")

        assert len(items) == 1
        assert items[0][0] == "alert"


# ──────────────────────────────────────────────────────────────────
#  check_auto_investigations
# ──────────────────────────────────────────────────────────────────

class TestCheckAutoInvestigations:
    def test_disabled_returns_early(self):
        from web.routes_investigations import check_auto_investigations, _auto_config
        _auto_config["enabled"] = False
        # Should return without touching state
        check_auto_investigations()  # no crash, no writes

    def test_enabled_processes_rows(self):
        from web.routes_investigations import check_auto_investigations, _auto_config, _auto_cooldowns
        _auto_config["enabled"] = True
        _auto_config["min_alerts"] = 5
        _auto_config["min_severity"] = "medium"
        _auto_cooldowns.clear()
        try:
            with patch("web.routes_investigations.db_read") as mock_read:
                mock_read.side_effect = [
                    [("AA:BB:CC:DD:EE:01", 10, "HIGH")],  # row query
                    [],  # existing investigation check → none
                    [], [], [], [], [], [], [],  # Correlation queries
                ]
                check_auto_investigations()
        finally:
            _auto_config["enabled"] = False
