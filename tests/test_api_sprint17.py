import json
import time
import pytest
from unittest.mock import MagicMock, patch
from collections import deque

from state import state
from models import DeviceState

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@pytest.fixture
def client():
    """Flask test client with mocked DB and cleared state."""
    if not HAS_FLASK:
        pytest.skip("flask not installed")

    app = Flask(__name__)
    app.config["TESTING"] = True

    db_patches = [
        patch("web.routes_core.db_read", return_value=[]),
        patch("web.routes_sensor.db_read", return_value=[]),
        patch("web.routes_ops.db_read", return_value=[]),
        patch("web.routes_ops_notes.db_read", return_value=[]),
        patch("web.routes_ops_device.db_read", return_value=[]),
    ]

    for p in db_patches:
        p.start()

    register_routes(app)
    test_client = app.test_client()

    with state.lock:
        state.device_history.clear()
        state.ble_devices.clear()
        state.recent_alerts.clear()
        state._alert_cooldowns.clear()
        state.probe_tracker.clear()
        state.rules_engine = None
        state.correlation_engine = None
        state.cross_protocol_engine = None
        state.attack_chain_engine = None
        state.probe_intel_engine = None
        state.ble_cluster_engine = None
        state.deauth_source_tracker.clear()

    yield test_client

    for p in db_patches:
        p.stop()


class TestCrossProtocolAPI:
    def test_links(self, client):
        mock_engine = MagicMock()
        mock_engine.get_links.return_value = [
            {"wifi_mac": "AA:BB:CC:DD:EE:01", "ble_mac": "11:22:33:44:55:66",
             "confidence": 0.85, "evidence": 3}
        ]
        state.cross_protocol_engine = mock_engine

        resp = client.get("/api/cross_protocol/links")
        data = json.loads(resp.data)
        assert len(data) == 1
        assert data[0]["wifi_mac"] == "AA:BB:CC:DD:EE:01"
        assert abs(data[0]["confidence"] - 0.85) < 0.01

        client.get("/api/cross_protocol/links?min_confidence=0.5")
        mock_engine.get_links.assert_called_with(0.5)

    @pytest.mark.parametrize("status,return_val", [(503, None), (404, {}), (200, {"macs": ["AA:BB:CC:DD:EE:01"]})])
    def test_cluster_status_codes(self, client, status, return_val):
        if return_val is not None:
            mock_engine = MagicMock()
            mock_engine.get_device_cluster.return_value = return_val
            state.cross_protocol_engine = mock_engine
        resp = client.get("/api/cross_protocol/cluster/AA:BB:CC:DD:EE:01")
        assert resp.status_code == status


class TestAttackChainAPI:
    def test_chains(self, client):
        mock_engine = MagicMock()
        mock_engine.get_recent_chains.return_value = [
            {"template": "EVIL_TWIN", "completed": True, "steps": 3}
        ]
        state.attack_chain_engine = mock_engine
        resp = client.get("/api/attack_chains")
        data = json.loads(resp.data)
        assert len(data) == 1
        assert data[0]["template"] == "EVIL_TWIN"

        client.get("/api/attack_chains?n=5")
        mock_engine.get_recent_chains.assert_called_with(5)

    def test_stats(self, client):
        mock_engine = MagicMock()
        mock_engine.get_statistics.return_value = {
            "templates": 5, "active_chains": 2, "completed_total": 10
        }
        state.attack_chain_engine = mock_engine
        resp = client.get("/api/attack_chains/stats")
        data = json.loads(resp.data)
        assert data["templates"] == 5
        assert data["active_chains"] == 2


class TestProbeIntelAPI:
    def test_profile_not_found(self, client):
        mock_engine = MagicMock()
        mock_engine.get_profile.return_value = None
        state.probe_intel_engine = mock_engine
        resp = client.get("/api/probe_intel/profile/AA:BB:CC:DD:EE:01")
        assert resp.status_code == 404

    def test_profile_found(self, client):
        mock_engine = MagicMock()
        mock_engine.get_profile.return_value = {
            "mac": "AA:BB:CC:DD:EE:01", "ssids": {"HomeNet": 5}
        }
        state.probe_intel_engine = mock_engine
        resp = client.get("/api/probe_intel/profile/AA:BB:CC:DD:EE:01")
        assert json.loads(resp.data)["mac"] == "AA:BB:CC:DD:EE:01"

    def test_network_found(self, client):
        mock_engine = MagicMock()
        mock_engine.get_network_intel.return_value = {
            "ssid": "TestSSID",
            "device_count": 3,
            "category": "corporate",
        }
        state.probe_intel_engine = mock_engine
        resp = client.get("/api/probe_intel/network/TestSSID")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert data["ssid"] == "TestSSID"


class TestBLEClusterAPI:
    def test_clusters_with_engine(self, client):
        mock_engine = MagicMock()
        mock_engine.get_clusters.return_value = [
            {"cluster_id": "c1", "macs": ["AA:BB", "CC:DD"], "confidence": 0.9}
        ]
        state.ble_cluster_engine = mock_engine
        resp = client.get("/api/ble_clusters")
        data = json.loads(resp.data)
        assert resp.status_code == 200
        assert len(data) == 1

    def test_mac_cluster_not_found(self, client):
        mock_engine = MagicMock()
        mock_engine.get_cluster_for_mac.return_value = None
        state.ble_cluster_engine = mock_engine
        resp = client.get("/api/ble_clusters/mac/AA:BB:CC:DD:EE:01")
        assert resp.status_code == 404

    def test_stats_with_engine(self, client):
        mock_engine = MagicMock()
        mock_engine.get_statistics.return_value = {
            "active_fingerprints": 42, "clusters": 8,
            "disappeared_buffer": 5, "rotation_events": 3,
        }
        state.ble_cluster_engine = mock_engine
        resp = client.get("/api/ble_clusters/stats")
        data = json.loads(resp.data)
        assert data["active_fingerprints"] == 42


class TestDeauthAPI:
    @patch("analysis.get_deauth_statistics")
    def test_deauth_endpoints(self, mock_stats, client):
        mock_stats.return_value = {"total": 42, "window_60s": 10, "window_300s": 30}
        resp = client.get("/api/deauth/stats/AA:BB:CC:DD:EE:01")
        assert resp.status_code == 200
        assert json.loads(resp.data)["total"] == 42
        mock_stats.assert_called_once_with("AA:BB:CC:DD:EE:01")

        resp = client.get("/api/deauth/top_sources")
        assert resp.status_code == 200


class TestDeviceDetailAPI:
    @patch("web.routes_ops_device.score_all_devices")
    def test_detail_with_device(self, mock_scores, client):
        mock_scores.return_value = [
            {"bssid": "AA:BB:CC:DD:EE:01", "total": 45, "factors": {}}
        ]
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.vendor = "Cisco"
        dev.signal_history = deque([-50, -55, -60], maxlen=500)
        dev.channels_seen = {6, 11}
        dev.ssids_probed = {"Net1"}
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev

        resp = client.get("/api/device/AA:BB:CC:DD:EE:01/detail")
        data = json.loads(resp.data)
        assert data["bssid"] == "AA:BB:CC:DD:EE:01"
        assert data["risk"]["total"] == 45
        assert len(data["signal_history"]) == 3

    @patch("web.routes_ops_device.score_all_devices", return_value=[])
    def test_detail_beacon_jitter(self, mock_scores, client):
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.signal_history = deque()
        dev.channels_seen = set()
        dev.ssids_probed = set()
        dev.beacon_timestamps = deque(
            [now + i * 0.1024 for i in range(50)], maxlen=200
        )
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev

        resp = client.get("/api/device/AA:BB:CC:DD:EE:01/detail")
        data = json.loads(resp.data)
        jitter = data["beacon_jitter"]
        assert jitter is not None
        assert 97 < jitter["mean_interval_ms"] < 107
        assert jitter["sample_count"] > 10

    @patch("web.routes_ops_device.score_all_devices", return_value=[])
    def test_detail_special_cases(self, mock_scores, client):
        now = time.time()

        dev = DeviceState(first_seen=now, last_seen=now)
        dev.signal_history = deque()
        dev.channels_seen = set()
        dev.ssids_probed = set()
        with state.lock:
            state.device_history["DE:AD:BE:11:22:33"] = dev

        resp = client.get("/api/device/DE:AD:BE:11:22:33/detail")
        data = json.loads(resp.data)
        assert data["bandit"] is not None
        assert data["bandit"]["type"] == "pwnagotchi"

        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev
        resp = client.get("/api/device/aa:bb:cc:dd:ee:01/detail")
        assert json.loads(resp.data)["bssid"] == "AA:BB:CC:DD:EE:01"


class TestRiskAPI:
    @patch("web.routes_core.score_all_devices")
    @patch("web.routes_core.get_top_risks")
    def test_risk_endpoints(self, mock_top, mock_scores, client):
        mock_scores.return_value = [
            {"bssid": "AA:BB:CC:DD:EE:01", "total": 80, "label": "HIGH"},
            {"bssid": "AA:BB:CC:DD:EE:02", "total": 20, "label": "LOW"},
        ]
        resp = client.get("/api/risk/scores")
        assert len(json.loads(resp.data)) == 2

        mock_top.return_value = [{"bssid": "AA:BB:CC:DD:EE:01", "total": 80}]
        resp = client.get("/api/risk/top?n=5")
        assert len(json.loads(resp.data)) == 1
        mock_top.assert_called_once_with(5)


class TestNotesAPI:
    @patch("web.routes_ops_notes.db_read")
    def test_notes_crud(self, mock_db, client):
        mock_db.return_value = []
        resp = client.get("/api/notes")
        assert resp.status_code == 200

        resp = client.post("/api/notes",
                          data=json.dumps({"note": "New note", "operator": "jake"}),
                          content_type="application/json")
        assert resp.status_code == 200
        assert json.loads(resp.data)["status"] == "created"

        resp = client.post("/api/notes",
                          data=json.dumps({}),
                          content_type="application/json")
        assert resp.status_code == 400

    @patch("web.routes_ops_notes.db_read")
    def test_notes_investigation_id_fallback(self, mock_db, client):
        """Missing investigation_id column returns empty, not all notes."""
        mock_db.side_effect = Exception("no such column: investigation_id")
        resp = client.get("/api/notes?investigation_id=inv-123")
        assert json.loads(resp.data) == []
        assert mock_db.call_count == 1

    @patch("web.routes_ops_notes.db_read")
    def test_notes_mission_fallback_preserves_filter(self, mock_db, client):
        """Mission filter preserved in fallback query."""
        mock_db.side_effect = [
            Exception("no such column: title"),
            [("id1", "2024-01-01", "op1", "note text", False, "recon")],
        ]
        resp = client.get("/api/notes?mission=recon")
        data = json.loads(resp.data)
        assert len(data) == 1
        fallback_call = mock_db.call_args_list[1]
        assert "mission = ?" in fallback_call[0][0]


class TestZonesAPI:
    def test_zones_endpoints_no_engine(self, client):
        state.zone_engine = None
        for endpoint in ["summary", "geofences"]:
            resp = client.get(f"/api/zones/{endpoint}")
            assert resp.status_code in [200, 503]


class TestBaselinesAPI:
    def test_baselines(self, client):
        resp = client.get("/api/baselines")
        assert resp.status_code == 200


class TestIdentitiesAPI:
    def test_identities_with_engine(self, client):
        mock_engine = MagicMock()
        mock_ident = MagicMock()
        mock_ident.last_seen = time.time()
        mock_engine.get_all_identities.return_value = [mock_ident]
        mock_engine.to_dict.return_value = {
            "identity_id": "id1", "macs": ["AA:BB"], "label": "Phone"
        }
        state.identity_engine = mock_engine

        resp = client.get("/api/identities")
        data = json.loads(resp.data)
        assert data["total"] == 1
        assert data["identities"][0]["identity_id"] == "id1"


class TestRulesAPI:
    def test_toggle_with_engine(self, client):
        mock_engine = MagicMock()
        mock_engine.toggle_rule.return_value = {"rule_id": "test_rule", "enabled": False}
        state.rules_engine = mock_engine

        resp = client.post("/api/rules/test_rule/toggle",
                          headers={"X-Confirm": "yes"})
        assert resp.status_code == 200
        data = json.loads(resp.data)
        assert data["rule_id"] == "test_rule"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
