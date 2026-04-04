"""
Sprint 17 — API endpoint tests for new detection modules, CRUD endpoints,
and device detail composite endpoint.

Tests the routes added in Sprints 14–15:
  cross_protocol, attack_chains, probe_intel, ble_clusters,
  deauth stats, device detail, risk scores, notes CRUD,
  baselines, zones, identities.

Run: python -m pytest tests/test_api_sprint17.py -v
"""

import json
import time
import unittest
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


# ─── Base ──────────────────────────────────────────────────────────

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class APITestBase(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True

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
            state.cross_protocol_engine = None
            state.attack_chain_engine = None
            state.probe_intel_engine = None
            state.ble_cluster_engine = None
            state.deauth_source_tracker.clear()

    def tearDown(self):
        for p in self.db_patchers:
            p.stop()


# ═══════════════════════════════════════════════════════════════════
#  1. Cross-Protocol API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestCrossProtocolAPI(APITestBase):

    def test_links_no_engine(self):
        resp = self.client.get("/api/cross_protocol/links")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.data), [])

    def test_links_with_engine(self):
        mock_engine = MagicMock()
        mock_engine.get_links.return_value = [
            {"wifi_mac": "AA:BB:CC:DD:EE:01", "ble_mac": "11:22:33:44:55:66",
             "confidence": 0.85, "evidence": 3}
        ]
        state.cross_protocol_engine = mock_engine

        resp = self.client.get("/api/cross_protocol/links")
        data = json.loads(resp.data)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["wifi_mac"], "AA:BB:CC:DD:EE:01")
        self.assertAlmostEqual(data[0]["confidence"], 0.85)
        mock_engine.get_links.assert_called_once()

    def test_links_min_confidence_param(self):
        mock_engine = MagicMock()
        mock_engine.get_links.return_value = []
        state.cross_protocol_engine = mock_engine

        self.client.get("/api/cross_protocol/links?min_confidence=0.5")
        mock_engine.get_links.assert_called_once_with(0.5)

    def test_cluster_no_engine_returns_503(self):
        resp = self.client.get("/api/cross_protocol/cluster/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 503)

    def test_cluster_not_found_returns_404(self):
        mock_engine = MagicMock()
        mock_engine.get_device_cluster.return_value = {}
        state.cross_protocol_engine = mock_engine

        resp = self.client.get("/api/cross_protocol/cluster/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 404)

    def test_cluster_found(self):
        mock_engine = MagicMock()
        mock_engine.get_device_cluster.return_value = {
            "macs": ["AA:BB:CC:DD:EE:01", "11:22:33:44:55:66"],
            "links": 2,
        }
        state.cross_protocol_engine = mock_engine

        resp = self.client.get("/api/cross_protocol/cluster/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIn("AA:BB:CC:DD:EE:01", data["macs"])


# ═══════════════════════════════════════════════════════════════════
#  2. Attack Chain API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestAttackChainAPI(APITestBase):

    def test_chains_no_engine(self):
        resp = self.client.get("/api/attack_chains")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.data), [])

    def test_chains_with_engine(self):
        mock_engine = MagicMock()
        mock_engine.get_recent_chains.return_value = [
            {"template": "EVIL_TWIN", "completed": True, "steps": 3}
        ]
        state.attack_chain_engine = mock_engine

        resp = self.client.get("/api/attack_chains")
        data = json.loads(resp.data)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["template"], "EVIL_TWIN")

    def test_chains_n_param(self):
        mock_engine = MagicMock()
        mock_engine.get_recent_chains.return_value = []
        state.attack_chain_engine = mock_engine

        self.client.get("/api/attack_chains?n=5")
        mock_engine.get_recent_chains.assert_called_once_with(5)

    def test_stats_no_engine(self):
        resp = self.client.get("/api/attack_chains/stats")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["templates"], 0)
        self.assertEqual(data["active_chains"], 0)

    def test_stats_with_engine(self):
        mock_engine = MagicMock()
        mock_engine.get_statistics.return_value = {
            "templates": 5, "active_chains": 2, "completed_total": 10
        }
        state.attack_chain_engine = mock_engine

        resp = self.client.get("/api/attack_chains/stats")
        data = json.loads(resp.data)
        self.assertEqual(data["templates"], 5)
        self.assertEqual(data["active_chains"], 2)
        self.assertEqual(data["completed_total"], 10)


# ═══════════════════════════════════════════════════════════════════
#  3. Probe Intelligence API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestProbeIntelAPI(APITestBase):

    def test_profile_no_engine(self):
        resp = self.client.get("/api/probe_intel/profile/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 503)

    def test_profile_not_found(self):
        mock_engine = MagicMock()
        mock_engine.get_profile.return_value = None
        state.probe_intel_engine = mock_engine

        resp = self.client.get("/api/probe_intel/profile/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 404)

    def test_profile_found(self):
        mock_engine = MagicMock()
        mock_engine.get_profile.return_value = {
            "mac": "AA:BB:CC:DD:EE:01",
            "ssids": {"HomeNet": 5, "CafeWifi": 2},
            "first_seen": 1000.0,
        }
        state.probe_intel_engine = mock_engine

        resp = self.client.get("/api/probe_intel/profile/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["mac"], "AA:BB:CC:DD:EE:01")
        self.assertIn("HomeNet", data["ssids"])

    def test_clusters_no_engine(self):
        resp = self.client.get("/api/probe_intel/clusters")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.data), [])

    def test_rotations_no_engine(self):
        resp = self.client.get("/api/probe_intel/rotations")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.data), [])

    def test_network_no_engine(self):
        resp = self.client.get("/api/probe_intel/network/TestSSID")
        self.assertEqual(resp.status_code, 503)

    def test_network_found(self):
        mock_engine = MagicMock()
        mock_engine.get_network_intel.return_value = {
            "ssid": "TestSSID",
            "device_count": 3,
            "category": "corporate",
        }
        state.probe_intel_engine = mock_engine

        resp = self.client.get("/api/probe_intel/network/TestSSID")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["ssid"], "TestSSID")
        self.assertEqual(data["device_count"], 3)


# ═══════════════════════════════════════════════════════════════════
#  4. BLE Cluster API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestBLEClusterAPI(APITestBase):

    def test_clusters_no_engine(self):
        resp = self.client.get("/api/ble_clusters")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.data), [])

    def test_clusters_with_engine(self):
        mock_engine = MagicMock()
        mock_engine.get_clusters.return_value = [
            {"cluster_id": "c1", "macs": ["AA:BB", "CC:DD"], "confidence": 0.9}
        ]
        state.ble_cluster_engine = mock_engine

        resp = self.client.get("/api/ble_clusters")
        data = json.loads(resp.data)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["cluster_id"], "c1")

    def test_mac_cluster_no_engine(self):
        resp = self.client.get("/api/ble_clusters/mac/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 503)

    def test_mac_cluster_not_found(self):
        mock_engine = MagicMock()
        mock_engine.get_cluster_for_mac.return_value = None
        state.ble_cluster_engine = mock_engine

        resp = self.client.get("/api/ble_clusters/mac/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 404)

    def test_stats_no_engine(self):
        resp = self.client.get("/api/ble_clusters/stats")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["active_fingerprints"], 0)
        self.assertEqual(data["clusters"], 0)

    def test_stats_with_engine(self):
        mock_engine = MagicMock()
        mock_engine.get_statistics.return_value = {
            "active_fingerprints": 42, "clusters": 8,
            "disappeared_buffer": 5, "rotation_events": 3,
        }
        state.ble_cluster_engine = mock_engine

        resp = self.client.get("/api/ble_clusters/stats")
        data = json.loads(resp.data)
        self.assertEqual(data["active_fingerprints"], 42)
        self.assertEqual(data["clusters"], 8)


# ═══════════════════════════════════════════════════════════════════
#  5. Deauth Stats API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestDeauthAPI(APITestBase):

    @patch("analysis.get_deauth_statistics")
    def test_deauth_stats_for_mac(self, mock_stats):
        mock_stats.return_value = {
            "total": 42, "window_60s": 10, "window_300s": 30,
            "targets": ["BB:CC:DD:EE:FF:00"],
        }
        resp = self.client.get("/api/deauth/stats/AA:BB:CC:DD:EE:01")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["total"], 42)
        self.assertEqual(data["window_60s"], 10)
        mock_stats.assert_called_once_with("AA:BB:CC:DD:EE:01")

    def test_top_sources_empty(self):
        resp = self.client.get("/api/deauth/top_sources")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data, [])


# ═══════════════════════════════════════════════════════════════════
#  6. Device Detail Composite Endpoint
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestDeviceDetailAPI(APITestBase):

    @patch("web.routes_ops.score_all_devices", return_value=[])
    def test_detail_unknown_device(self, mock_scores):
        resp = self.client.get("/api/device/AA:BB:CC:DD:EE:01/detail")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertIsNone(data["risk"])
        self.assertEqual(data["alerts"], [])
        self.assertEqual(data["signal_history"], [])
        self.assertIsNone(data["beacon_jitter"])
        self.assertIsNone(data["bandit"])

    @patch("web.routes_ops.score_all_devices")
    def test_detail_with_device(self, mock_scores):
        mock_scores.return_value = [
            {"bssid": "AA:BB:CC:DD:EE:01", "total": 45, "factors": {}}
        ]
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.vendor = "Cisco"
        dev.last_ssid = "TestNet"
        dev.signal_history = deque([-50, -55, -60], maxlen=500)
        dev.channels_seen = {6, 11}
        dev.ssids_probed = {"Net1", "Net2"}
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev

        resp = self.client.get("/api/device/AA:BB:CC:DD:EE:01/detail")
        data = json.loads(resp.data)
        self.assertEqual(data["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertIsNotNone(data["risk"])
        self.assertEqual(data["risk"]["total"], 45)
        self.assertEqual(len(data["signal_history"]), 3)

    @patch("web.routes_ops.score_all_devices", return_value=[])
    def test_detail_beacon_jitter(self, mock_scores):
        """Device with beacon timestamps gets jitter data."""
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.vendor = ""
        dev.last_ssid = ""
        dev.signal_history = deque()
        dev.channels_seen = set()
        dev.ssids_probed = set()
        # ~100ms intervals with some jitter
        dev.beacon_timestamps = deque(
            [now + i * 0.1024 for i in range(50)], maxlen=200
        )
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev

        resp = self.client.get("/api/device/AA:BB:CC:DD:EE:01/detail")
        data = json.loads(resp.data)
        jitter = data["beacon_jitter"]
        self.assertIsNotNone(jitter)
        self.assertAlmostEqual(jitter["mean_interval_ms"], 102.4, delta=5.0)
        self.assertGreater(jitter["sample_count"], 10)

    @patch("web.routes_ops.score_all_devices", return_value=[])
    def test_detail_bandit_pwnagotchi_oui(self, mock_scores):
        """Device with Pwnagotchi OUI gets bandit flag."""
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.vendor = ""
        dev.last_ssid = ""
        dev.signal_history = deque()
        dev.channels_seen = set()
        dev.ssids_probed = set()
        with state.lock:
            state.device_history["DE:AD:BE:11:22:33"] = dev

        resp = self.client.get("/api/device/DE:AD:BE:11:22:33/detail")
        data = json.loads(resp.data)
        self.assertIsNotNone(data["bandit"])
        self.assertEqual(data["bandit"]["type"], "pwnagotchi")

    @patch("web.routes_ops.score_all_devices", return_value=[])
    def test_detail_bssid_case_insensitive(self, mock_scores):
        """URL bssid is case-insensitive."""
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.vendor = ""
        dev.last_ssid = ""
        dev.signal_history = deque()
        dev.channels_seen = set()
        dev.ssids_probed = set()
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = dev

        resp = self.client.get("/api/device/aa:bb:cc:dd:ee:01/detail")
        data = json.loads(resp.data)
        self.assertEqual(data["bssid"], "AA:BB:CC:DD:EE:01")


# ═══════════════════════════════════════════════════════════════════
#  7. Risk Scores API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestRiskAPI(APITestBase):

    @patch("web.routes_core.score_all_devices")
    def test_risk_scores_empty(self, mock_scores):
        mock_scores.return_value = []
        resp = self.client.get("/api/risk/scores")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.data), [])

    @patch("web.routes_core.score_all_devices")
    def test_risk_scores_with_data(self, mock_scores):
        mock_scores.return_value = [
            {"bssid": "AA:BB:CC:DD:EE:01", "total": 80, "label": "HIGH"},
            {"bssid": "AA:BB:CC:DD:EE:02", "total": 20, "label": "LOW"},
        ]
        resp = self.client.get("/api/risk/scores")
        data = json.loads(resp.data)
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["total"], 80)

    @patch("web.routes_core.get_top_risks")
    def test_risk_top(self, mock_top):
        mock_top.return_value = [
            {"bssid": "AA:BB:CC:DD:EE:01", "total": 80}
        ]
        resp = self.client.get("/api/risk/top?n=5")
        data = json.loads(resp.data)
        self.assertEqual(len(data), 1)
        mock_top.assert_called_once_with(5)


# ═══════════════════════════════════════════════════════════════════
#  8. Notes CRUD API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestNotesAPI(APITestBase):

    def test_notes_list_empty(self):
        resp = self.client.get("/api/notes")
        self.assertEqual(resp.status_code, 200)

    @patch("web.routes_ops.db_read")
    def test_notes_list_with_data(self, mock_db):
        mock_db.return_value = [
            ("id1", "Test note", "operator1", "2024-01-01", None, False),
        ]
        resp = self.client.get("/api/notes")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)

    def test_create_note(self):
        resp = self.client.post("/api/notes",
                                data=json.dumps({"note": "New note", "operator": "jake"}),
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["status"], "created")
        self.assertIn("id", data)

    def test_create_note_missing_text(self):
        resp = self.client.post("/api/notes",
                                data=json.dumps({}),
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.data)
        self.assertIn("error", data)

    @patch("web.routes_ops.db_read")
    def test_notes_investigation_id_fallback_returns_empty(self, mock_db):
        """Regression: on pre-migration DB, investigation_id filter must not
        silently broaden into an unscoped read.  The fallback should return []
        rather than all notes when investigation_id was requested but the
        legacy schema lacks that column."""
        # First call (full columns) raises to simulate missing column
        # Second call should NOT happen — we return empty instead
        mock_db.side_effect = Exception("no such column: investigation_id")
        resp = self.client.get("/api/notes?investigation_id=inv-123")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data, [], "investigation_id fallback must return empty, not all notes")
        # db_read should only be called once (the failed primary query)
        self.assertEqual(mock_db.call_count, 1)

    @patch("web.routes_ops.db_read")
    def test_notes_mission_fallback_preserves_filter(self, mock_db):
        """Regression: on pre-migration DB, mission filter must be preserved
        in the fallback query path."""
        # First call raises, second succeeds with core columns
        mock_db.side_effect = [
            Exception("no such column: title"),
            [("id1", "2024-01-01", "op1", "note text", False, "recon")],
        ]
        resp = self.client.get("/api/notes?mission=recon")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(len(data), 1)
        # Verify the fallback query included the mission filter
        fallback_call = mock_db.call_args_list[1]
        fallback_sql = fallback_call[0][0]
        self.assertIn("mission = ?", fallback_sql)
        self.assertIn("recon", fallback_call[0][1])


# ═══════════════════════════════════════════════════════════════════
#  9. Zones / Geofence API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestZonesAPI(APITestBase):

    def test_summary_no_engine(self):
        state.zone_engine = None
        resp = self.client.get("/api/zones/summary")
        # Returns 503 when no zone engine
        self.assertIn(resp.status_code, [200, 503])

    def test_geofences_no_engine(self):
        state.zone_engine = None
        resp = self.client.get("/api/zones/geofences")
        self.assertIn(resp.status_code, [200, 503])

    def test_create_geofence_no_engine(self):
        state.zone_engine = None
        resp = self.client.post("/api/zones/geofences",
                                data=json.dumps({
                                    "name": "test",
                                    "lat": 41.0, "lon": -95.0,
                                    "radius_m": 50,
                                }),
                                content_type="application/json",
                                headers={"X-Confirm": "yes"})
        # Should fail gracefully (503 or similar)
        self.assertIn(resp.status_code, [200, 400, 503])


# ═══════════════════════════════════════════════════════════════════
#  10. Baselines API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestBaselinesAPI(APITestBase):

    def test_list_baselines(self):
        resp = self.client.get("/api/baselines")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertIsInstance(data, list)

    def test_compare_no_baseline(self):
        resp = self.client.get("/api/baselines/compare")
        self.assertEqual(resp.status_code, 200)


# ═══════════════════════════════════════════════════════════════════
#  11. Identities API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestIdentitiesAPI(APITestBase):

    def test_list_no_engine(self):
        state.identity_engine = None
        resp = self.client.get("/api/identities")
        self.assertEqual(resp.status_code, 503)
        data = json.loads(resp.data)
        self.assertIn("error", data)

    def test_single_identity_no_engine(self):
        state.identity_engine = None
        resp = self.client.get("/api/identities/some-id")
        self.assertEqual(resp.status_code, 503)

    def test_list_with_engine(self):
        mock_engine = MagicMock()
        # Route calls .last_seen on each identity for sorting,
        # so return objects with a last_seen attribute
        mock_ident = MagicMock()
        mock_ident.last_seen = time.time()
        mock_engine.get_all_identities.return_value = [mock_ident]
        mock_engine.to_dict.return_value = {
            "identity_id": "id1", "macs": ["AA:BB"], "label": "Phone"
        }
        state.identity_engine = mock_engine

        resp = self.client.get("/api/identities")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["total"], 1)
        self.assertEqual(len(data["identities"]), 1)
        self.assertEqual(data["identities"][0]["identity_id"], "id1")


# ═══════════════════════════════════════════════════════════════════
#  12. Rules Toggle & Hits API
# ═══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestRulesAPI(APITestBase):

    def test_toggle_no_engine(self):
        resp = self.client.post("/api/rules/test_rule/toggle",
                                headers={"X-Confirm": "yes"})
        self.assertEqual(resp.status_code, 500)

    def test_toggle_with_engine(self):
        mock_engine = MagicMock()
        mock_engine.toggle_rule.return_value = {"rule_id": "test_rule", "enabled": False}
        state.rules_engine = mock_engine

        resp = self.client.post("/api/rules/test_rule/toggle",
                                headers={"X-Confirm": "yes"})
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["rule_id"], "test_rule")
        self.assertFalse(data["enabled"])

    def test_toggle_requires_confirmation(self):
        resp = self.client.post("/api/rules/test_rule/toggle")
        self.assertEqual(resp.status_code, 403)

    @patch("web.routes_core.db_read")
    def test_rule_hits(self, mock_db):
        mock_db.side_effect = [
            [(1,)],  # COUNT query
            [("2024-01-01", "rule1", "Test Rule", "AA:BB", "HIGH", "details")],
        ]
        resp = self.client.get("/api/rules/hits")
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        self.assertIn("data", body)
        self.assertIsInstance(body["data"], list)
        self.assertEqual(len(body["data"]), 1)
        self.assertEqual(body["pagination"]["total"], 1)


if __name__ == "__main__":
    unittest.main()
