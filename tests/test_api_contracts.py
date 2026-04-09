"""API contract tests — validate response shapes match frontend expectations."""

import json, time, pytest
from copy import deepcopy
from unittest.mock import patch
from collections import deque

from state import state
from models import DeviceState
from config import CONFIG

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@pytest.fixture
def app_client():
    from config import get_user_overrides
    app = Flask(__name__)
    app.config["TESTING"] = True
    cfg_snapshot = deepcopy(CONFIG)
    user_overrides = get_user_overrides()
    CONFIG["ingest_mode"] = "live"

    db_patchers = [
        patch("web.routes_core.db_read", return_value=[]),
        patch("web.routes_sensor.db_read", return_value=[]),
        patch("web.routes_ops.db_read", return_value=[]),
        patch("web.routes_ops_notes.db_read", return_value=[]),
        patch("web.routes_ops_device.db_read", return_value=[]),
    ]
    for p in db_patchers:
        p.start()

    register_routes(app)
    client = app.test_client()

    yield client

    for p in db_patchers:
        p.stop()
    from config import restore_config_state
    restore_config_state(cfg_snapshot, user_overrides)


def _seed_device(bssid="AA:BB:CC:DD:EE:01", **kwargs):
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


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@pytest.mark.parametrize("endpoint,expected_keys", [
    ("/api/health", {"status", "timestamp"}),
    ("/api/diagnostics", {"status", "uptime", "devices_tracked"}),
])
def test_endpoint_shape(app_client, endpoint, expected_keys):
    resp = app_client.get(endpoint)
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert expected_keys.issubset(data.keys()) if isinstance(data, dict) else True


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_health_contract(app_client):
    resp = app_client.get("/api/health")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data["status"], str)
    assert isinstance(data["timestamp"], str)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_diagnostics_contract(app_client):
    resp = app_client.get("/api/diagnostics")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data["uptime"], (int, float))
    assert isinstance(data["devices_tracked"], int)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_devices_contract(app_client, reset_state):
    resp = app_client.get("/api/devices")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)

    _seed_device()
    resp = app_client.get("/api/devices")
    data = json.loads(resp.data)
    assert len(data) > 0
    dev = data[0]
    assert {"bssid", "vendor", "security", "last_seen"}.issubset(dev.keys())


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@patch("web.routes_core.db_read")
def test_alerts_contract(mock_db, app_client, reset_state):
    mock_db.return_value = []
    resp = app_client.get("/api/alerts")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert "data" in data and "pagination" in data
    assert isinstance(data["data"], list)
    assert all(k in data["pagination"] for k in ["total", "limit", "offset"])


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_probes_contract(app_client, reset_state):
    resp = app_client.get("/api/probes")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert "data" in data and "pagination" in data


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_signals_contract(app_client, reset_state):
    resp = app_client.get("/api/signals")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, (dict, list))

    _seed_device(signal_history=[-60, -55, -65])
    resp = app_client.get("/api/signals")
    assert resp.status_code == 200


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_ble_devices_contract(app_client, reset_state):
    resp = app_client.get("/api/ble_devices")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_rules_contract(app_client):
    state.rules_engine = None
    for endpoint in ["/api/rules", "/api/rules/hits"]:
        resp = app_client.get(endpoint)
        assert resp.status_code in [200, 503]


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_chains_contract(app_client):
    resp = app_client.get("/api/chains")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@pytest.mark.parametrize("endpoint", ["/api/risk/scores", "/api/risk/top"])
def test_risk_contract(app_client, endpoint):
    resp = app_client.get(endpoint)
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, (dict, list))


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_gps_status_contract(app_client):
    resp = app_client.get("/api/gps_status")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_p2p_sessions_contract(app_client):
    resp = app_client.get("/api/p2p_sessions")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    if isinstance(data, dict):
        assert "data" in data and "pagination" in data
    else:
        assert isinstance(data, list)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_thresholds_contract(app_client):
    resp = app_client.get("/api/thresholds")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)
    assert "thresholds" in data
    assert isinstance(data["thresholds"], list)
    if data["thresholds"]:
        item = data["thresholds"][0]
        assert {"key", "effective", "default"}.issubset(item.keys())


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_security_posture_contract(app_client):
    resp = app_client.get("/api/security/posture")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)
    assert "score" in data


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@pytest.mark.parametrize("endpoint", ["/api/oui/muted", "/api/ssid/muted"])
def test_oui_muted_contract(app_client, endpoint):
    resp = app_client.get(endpoint)
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_oui_search_contract(app_client):
    resp = app_client.get("/api/oui/search")
    assert resp.status_code in [200, 400]


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_oui_stats_contract(app_client):
    resp = app_client.get("/api/oui/stats")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@patch("web.routes_investigations.db_read")
def test_investigations_contract(mock_db, app_client, reset_state):
    mock_db.return_value = []
    resp = app_client.get("/api/investigations")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@patch("web.routes_ops_notes.db_read")
def test_notes_contract(mock_db, app_client, reset_state):
    mock_db.return_value = []
    resp = app_client.get("/api/notes")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, list)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_system_status_contract(app_client):
    resp = app_client.get("/api/system/status")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)
    assert {"monitor_mode", "ble_active"}.issubset(data.keys())


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_hardware_status_contract(app_client):
    resp = app_client.get("/api/hardware/status")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_pcap_list_contract(app_client):
    resp = app_client.get("/api/pcap/list")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)
    assert "files" in data and isinstance(data["files"], list)
    if data["files"]:
        assert {"filename", "size_kb"}.issubset(data["files"][0].keys())


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_pcap_replay_status_contract(app_client):
    resp = app_client.get("/api/pcap/replay/status")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)
    assert "running" in data


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
def test_services_contract(app_client):
    resp = app_client.get("/api/system/services")
    assert resp.status_code == 200
    data = json.loads(resp.data)
    assert isinstance(data, dict)


@pytest.mark.skipif(not HAS_FLASK, reason="flask not installed")
@pytest.mark.parametrize("endpoint,valid_codes", [
    ("/api/nonexistent", [404, 405]),
    ("/api/alerts?limit=-1", [200, 400]),
    ("/api/alerts?offset=99999999", [200, 400]),
])
def test_error_handling(app_client, endpoint, valid_codes):
    resp = app_client.get(endpoint)
    assert resp.status_code in valid_codes


if __name__ == "__main__":
    pytest.main([__file__, '-v'])
