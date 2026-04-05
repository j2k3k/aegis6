"""
Tests for mesh visualization API endpoints.
Covers /api/mesh/viz/topology, /api/mesh/viz/timeline, /api/mesh/viz/scores.
"""
import json
import time
import unittest
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import AlertRecord
from config import CONFIG

try:
    from flask import Flask
    from web.mesh_viz import register_mesh_viz
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class MeshVizTestBase(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__,
            template_folder=os.path.join(os.path.dirname(__file__), "..", "web", "templates"),
            static_folder=os.path.join(os.path.dirname(__file__), "..", "web", "static"),
        )
        self.app.config["TESTING"] = True
        self._saved_mesh_viz_enabled = CONFIG.get("mesh_viz_enabled")
        CONFIG["mesh_viz_enabled"] = True
        register_mesh_viz(self.app)
        self.client = self.app.test_client()

        # Save state
        self._saved = {}
        with state.lock:
            self._saved["vendor_cluster_tracker"] = dict(state.vendor_cluster_tracker)
            self._saved["dual_role_tracker"] = dict(state.dual_role_tracker)
            self._saved["broadcast_relay_tracker"] = dict(state.broadcast_relay_tracker)
            self._saved["suspicion_tracker"] = dict(state.suspicion_tracker)
            self._saved["detection_hits"] = dict(state.detection_hits)
            self._saved["sustained_flow_tracker"] = dict(state.sustained_flow_tracker)
            self._saved["mac_clusters"] = dict(state.mac_clusters)
            self._saved["device_history"] = dict(state.device_history)
            self._saved["authorized_devices"] = set(state.authorized_devices)
            self._saved["recent_alerts"] = list(state.recent_alerts)
            self._saved["near_miss_tracker"] = dict(state.near_miss_tracker)
            self._saved["hidden_ssid_map"] = dict(state.hidden_ssid_map)
            self._saved["esp_vendor_ies"] = dict(state.esp_vendor_ies)
            self._saved["detected_chains"] = list(state.detected_chains)

            # Clear for tests
            state.vendor_cluster_tracker.clear()
            state.dual_role_tracker.clear()
            state.broadcast_relay_tracker.clear()
            state.suspicion_tracker.clear()
            state.detection_hits.clear()
            state.sustained_flow_tracker.clear()
            state.mac_clusters.clear()
            state.device_history.clear()
            state.authorized_devices.clear()
            state.recent_alerts.clear()
            state.near_miss_tracker.clear()
            state.hidden_ssid_map.clear()
            state.esp_vendor_ies.clear()
            state.detected_chains.clear()

    def tearDown(self):
        with state.lock:
            state.vendor_cluster_tracker.clear()
            state.vendor_cluster_tracker.update(self._saved["vendor_cluster_tracker"])
            state.dual_role_tracker.clear()
            state.dual_role_tracker.update(self._saved["dual_role_tracker"])
            state.broadcast_relay_tracker.clear()
            state.broadcast_relay_tracker.update(self._saved["broadcast_relay_tracker"])
            state.suspicion_tracker.clear()
            state.suspicion_tracker.update(self._saved["suspicion_tracker"])
            state.detection_hits.clear()
            state.detection_hits.update(self._saved["detection_hits"])
            state.sustained_flow_tracker.clear()
            state.sustained_flow_tracker.update(self._saved["sustained_flow_tracker"])
            state.mac_clusters.clear()
            state.mac_clusters.update(self._saved["mac_clusters"])
            state.device_history.clear()
            state.device_history.update(self._saved["device_history"])
            state.authorized_devices.clear()
            state.authorized_devices.update(self._saved["authorized_devices"])
            state.recent_alerts.clear()
            state.recent_alerts.extend(self._saved["recent_alerts"])
            state.near_miss_tracker.clear()
            state.near_miss_tracker.update(self._saved["near_miss_tracker"])
            state.hidden_ssid_map.clear()
            state.hidden_ssid_map.update(self._saved["hidden_ssid_map"])
            state.esp_vendor_ies.clear()
            state.esp_vendor_ies.update(self._saved["esp_vendor_ies"])
            state.detected_chains.clear()
            state.detected_chains.extend(self._saved["detected_chains"])
        if self._saved_mesh_viz_enabled is not None:
            CONFIG["mesh_viz_enabled"] = self._saved_mesh_viz_enabled
        else:
            CONFIG.pop("mesh_viz_enabled", None)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestStatusAndEnableEndpoints(MeshVizTestBase):

    def test_status_returns_installed_true(self):
        resp = self.client.get("/api/mesh/viz/status")
        data = json.loads(resp.data)
        self.assertTrue(data["installed"])
        self.assertTrue(data["available"])

    def test_status_disabled(self):
        CONFIG["mesh_viz_enabled"] = False
        resp = self.client.get("/api/mesh/viz/status")
        data = json.loads(resp.data)
        self.assertTrue(data["installed"])
        self.assertFalse(data["available"])
        self.assertIn("not enabled", data["reason"])

    def test_enable_toggle(self):
        CONFIG["mesh_viz_enabled"] = False
        with patch("config.save_config"):
            resp = self.client.post("/api/mesh/viz/enable",
                data=json.dumps({"enabled": True}),
                content_type="application/json",
                headers={"X-Confirm": "yes"})
        data = json.loads(resp.data)
        self.assertTrue(data["mesh_viz_enabled"])
        self.assertTrue(CONFIG["mesh_viz_enabled"])

    def test_disable_toggle(self):
        CONFIG["mesh_viz_enabled"] = True
        with patch("config.save_config"):
            resp = self.client.post("/api/mesh/viz/enable",
                data=json.dumps({"enabled": False}),
                content_type="application/json",
                headers={"X-Confirm": "yes"})
        data = json.loads(resp.data)
        self.assertFalse(data["mesh_viz_enabled"])
        self.assertFalse(CONFIG["mesh_viz_enabled"])

    def test_disabled_flag_blocks_data_endpoints(self):
        CONFIG["mesh_viz_enabled"] = False
        for path in (
            "/api/mesh/viz/topology",
            "/api/mesh/viz/timeline",
            "/api/mesh/viz/scores",
            "/api/mesh/esp-lite",
        ):
            with self.subTest(path=path):
                resp = self.client.get(path)
                self.assertEqual(resp.status_code, 403)
                data = json.loads(resp.data)
                self.assertIn("disabled", data["error"].lower())


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestTopologyEndpoint(MeshVizTestBase):

    def test_empty_topology(self):
        resp = self.client.get("/api/mesh/viz/topology")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["nodes"], [])
        self.assertEqual(data["edges"], [])
        self.assertIn("timestamp", data)

    def test_oui_cluster_nodes_and_edges(self):
        now = time.time()
        with state.lock:
            state.vendor_cluster_tracker["AA:BB:CC"] = {
                "macs": {"AA:BB:CC:11:22:33", "AA:BB:CC:44:55:66"},
                "vendor": "TestVendor",
                "known_mesh": False,
                "first_seen": now,
                "last_seen": now,
            }
        resp = self.client.get("/api/mesh/viz/topology")
        data = json.loads(resp.data)
        self.assertEqual(len(data["nodes"]), 2)
        self.assertEqual(len(data["edges"]), 1)
        self.assertEqual(data["edges"][0]["type"], "oui_cluster")
        # Nodes should have indicators
        for node in data["nodes"]:
            self.assertIn("oui_cluster", node["indicators"])

    def test_dual_role_node(self):
        now = time.time()
        mac = "DD:EE:FF:11:22:33"
        with state.lock:
            state.dual_role_tracker[mac] = {
                "ap_seen": True, "client_seen": True,
                "ap_count": 5, "client_count": 5,
                "first_seen": now, "last_seen": now,
            }
        resp = self.client.get("/api/mesh/viz/topology")
        data = json.loads(resp.data)
        self.assertEqual(len(data["nodes"]), 1)
        self.assertIn("dual_role", data["nodes"][0]["indicators"])
        self.assertEqual(data["nodes"][0]["ap_count"], 5)

    def test_broadcast_relay_node(self):
        now = time.time()
        mac = "11:22:33:44:55:66"
        with state.lock:
            state.broadcast_relay_tracker[mac] = deque(maxlen=200)
            for i in range(20):
                is_bc = i < 10
                state.broadcast_relay_tracker[mac].append((now - i, is_bc, 100))
        resp = self.client.get("/api/mesh/viz/topology")
        data = json.loads(resp.data)
        self.assertEqual(len(data["nodes"]), 1)
        self.assertIn("broadcast_relay", data["nodes"][0]["indicators"])

    def test_suspicion_attached_to_node(self):
        now = time.time()
        mac = "AA:BB:CC:11:22:33"
        with state.lock:
            state.vendor_cluster_tracker["AA:BB:CC"] = {
                "macs": {mac},
                "vendor": "Test",
                "known_mesh": False,
                "first_seen": now,
                "last_seen": now,
            }
            state.suspicion_tracker[mac] = {
                "score": 42,
                "reasons": {"oui_cluster", "dual_role"},
                "first_flagged": now - 60,
                "last_flagged": now,
            }
        resp = self.client.get("/api/mesh/viz/topology")
        data = json.loads(resp.data)
        node = data["nodes"][0]
        self.assertIsNotNone(node.get("suspicion"))
        self.assertEqual(node["suspicion"]["score"], 42)

    def test_sustained_flow_edges(self):
        now = time.time()
        src, dst = "AA:AA:AA:11:11:11", "BB:BB:BB:22:22:22"
        with state.lock:
            state.sustained_flow_tracker[(src, dst)] = deque(maxlen=200)
            for i in range(30):
                state.sustained_flow_tracker[(src, dst)].append(
                    (now - 30 + i, 500))
        resp = self.client.get("/api/mesh/viz/topology")
        data = json.loads(resp.data)
        flow_edges = [e for e in data["edges"] if e["type"] == "sustained_flow"]
        self.assertEqual(len(flow_edges), 1)
        self.assertIn("fps", flow_edges[0]["label"])


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestTimelineEndpoint(MeshVizTestBase):

    def test_empty_timeline(self):
        resp = self.client.get("/api/mesh/viz/timeline")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["events"], [])

    def test_recent_alerts_included(self):
        now = time.time()
        alert = AlertRecord(
            timestamp=now - 10,
            bssid="AA:BB:CC:DD:EE:FF",
            anomaly_type="ROGUE_MESH",
            severity="HIGH",
            details="Test mesh detection",
        )
        with state.lock:
            state.recent_alerts.append(alert)
        resp = self.client.get("/api/mesh/viz/timeline")
        data = json.loads(resp.data)
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(data["events"][0]["type"], "ROGUE_MESH")

    def test_near_miss_events_included(self):
        now = time.time()
        mac = "11:22:33:44:55:66"
        with state.lock:
            state.near_miss_tracker[mac] = deque(maxlen=50)
            state.near_miss_tracker[mac].append((now - 5, 35))
        resp = self.client.get("/api/mesh/viz/timeline")
        data = json.loads(resp.data)
        near_miss_events = [e for e in data["events"] if e["type"] == "NEAR_MISS"]
        self.assertEqual(len(near_miss_events), 1)

    def test_suspicion_flag_events(self):
        now = time.time()
        mac = "AA:BB:CC:11:22:33"
        with state.lock:
            state.suspicion_tracker[mac] = {
                "score": 25,
                "reasons": {"oui_cluster"},
                "first_flagged": now - 30,
                "last_flagged": now - 5,
            }
        resp = self.client.get("/api/mesh/viz/timeline")
        data = json.loads(resp.data)
        susp_events = [e for e in data["events"] if e["type"] == "SUSPICION_FLAG"]
        self.assertEqual(len(susp_events), 1)

    def test_old_events_excluded(self):
        """Events older than the timeline window should be excluded."""
        now = time.time()
        old_alert = AlertRecord(
            timestamp=now - 7200,  # 2 hours ago
            bssid="AA:BB:CC:DD:EE:FF",
            anomaly_type="OLD_EVENT",
            severity="LOW",
            details="Old",
        )
        with state.lock:
            state.recent_alerts.append(old_alert)
        resp = self.client.get("/api/mesh/viz/timeline")
        data = json.loads(resp.data)
        self.assertEqual(len(data["events"]), 0)

    def test_events_sorted_by_timestamp(self):
        now = time.time()
        with state.lock:
            state.recent_alerts.append(AlertRecord(
                timestamp=now - 20, bssid="A", anomaly_type="T1",
                severity="LOW", details="first"))
            state.recent_alerts.append(AlertRecord(
                timestamp=now - 5, bssid="B", anomaly_type="T2",
                severity="LOW", details="second"))
        resp = self.client.get("/api/mesh/viz/timeline")
        data = json.loads(resp.data)
        timestamps = [e["timestamp"] for e in data["events"]]
        self.assertEqual(timestamps, sorted(timestamps))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestScoresEndpoint(MeshVizTestBase):

    def test_empty_scores(self):
        resp = self.client.get("/api/mesh/viz/scores")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["devices"], [])

    def test_device_with_hidden_ssid_scored(self):
        now = time.time()
        mac = "AA:BB:CC:11:22:33"
        with state.lock:
            state.suspicion_tracker[mac] = {
                "score": 10, "reasons": {"test"},
                "first_flagged": now, "last_flagged": now,
            }
            state.hidden_ssid_map[mac] = "<HIDDEN>"
        resp = self.client.get("/api/mesh/viz/scores")
        data = json.loads(resp.data)
        self.assertEqual(len(data["devices"]), 1)
        self.assertIn("hidden_ssid", data["devices"][0]["breakdown"])
        self.assertEqual(data["devices"][0]["breakdown"]["hidden_ssid"], 25)

    def test_authorized_device_excluded(self):
        now = time.time()
        mac = "AA:BB:CC:11:22:33"
        with state.lock:
            state.suspicion_tracker[mac] = {
                "score": 10, "reasons": {"test"},
                "first_flagged": now, "last_flagged": now,
            }
            state.hidden_ssid_map[mac] = "<HIDDEN>"
            state.authorized_devices.add(mac)
        resp = self.client.get("/api/mesh/viz/scores")
        data = json.loads(resp.data)
        self.assertEqual(len(data["devices"]), 0)

    def test_devices_sorted_by_score_desc(self):
        now = time.time()
        # Device with more signals should rank higher
        mac1 = "AA:BB:CC:11:11:11"
        mac2 = "DD:EE:FF:22:22:22"
        with state.lock:
            state.suspicion_tracker[mac1] = {
                "score": 5, "reasons": {"a"},
                "first_flagged": now, "last_flagged": now,
            }
            state.suspicion_tracker[mac2] = {
                "score": 10, "reasons": {"a", "b"},
                "first_flagged": now, "last_flagged": now,
            }
            state.hidden_ssid_map[mac1] = "<HIDDEN>"
            state.hidden_ssid_map[mac2] = "<HIDDEN>"
            # mac2 also has dual role
            state.dual_role_tracker[mac2] = {
                "ap_seen": True, "client_seen": True,
                "ap_count": 5, "client_count": 5,
                "first_seen": now, "last_seen": now,
            }
        resp = self.client.get("/api/mesh/viz/scores")
        data = json.loads(resp.data)
        self.assertGreaterEqual(len(data["devices"]), 2)
        scores = [d["total_score"] for d in data["devices"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_oui_cluster_scoring(self):
        now = time.time()
        mac1 = "AA:BB:CC:11:11:11"
        mac2 = "AA:BB:CC:22:22:22"
        with state.lock:
            state.vendor_cluster_tracker["AA:BB:CC"] = {
                "macs": {mac1, mac2},
                "vendor": "Test",
                "known_mesh": True,
                "first_seen": now,
                "last_seen": now,
            }
        resp = self.client.get("/api/mesh/viz/scores")
        data = json.loads(resp.data)
        # Both should have oui_cluster scoring
        for dev in data["devices"]:
            self.assertIn("oui_cluster", dev["breakdown"])
            self.assertEqual(dev["breakdown"]["oui_cluster"], 25)
            self.assertIn("known_mesh_oui", dev["breakdown"])

    def test_score_capped_at_50_devices(self):
        """Response should contain at most 50 devices."""
        now = time.time()
        with state.lock:
            for i in range(60):
                mac = f"AA:BB:CC:{i:02X}:{i:02X}:00"
                state.suspicion_tracker[mac] = {
                    "score": 5, "reasons": {"test"},
                    "first_flagged": now, "last_flagged": now,
                }
                state.hidden_ssid_map[mac] = "<HIDDEN>"
        resp = self.client.get("/api/mesh/viz/scores")
        data = json.loads(resp.data)
        self.assertLessEqual(len(data["devices"]), 50)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestBuildNode(MeshVizTestBase):

    def test_build_node_with_device(self):
        from web.mesh_viz import _build_node
        now = time.time()
        dev = MagicMock()
        dev.last_ssid = "TestSSID"
        dev.he_capable = True
        dev.signal_history = [-50, -48, -52]
        dev.last_seen = now - 5
        dev.vendor = "TestCorp"
        dev.security = "WPA3"

        node = _build_node("AA:BB:CC:DD:EE:FF", dev, now)
        self.assertEqual(node["id"], "AA:BB:CC:DD:EE:FF")
        self.assertTrue(node["he_capable"])
        self.assertEqual(node["signal_dbm"], -52)
        self.assertEqual(node["ssid"], "TestSSID")
        self.assertFalse(node["authorized"])

    def test_build_node_without_device(self):
        from web.mesh_viz import _build_node
        now = time.time()
        node = _build_node("AA:BB:CC:DD:EE:FF", None, now)
        self.assertEqual(node["signal_dbm"], -100)
        self.assertFalse(node["he_capable"])
        self.assertFalse(node["authorized"])

    def test_build_node_authorized(self):
        from web.mesh_viz import _build_node
        now = time.time()
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        node = _build_node("AA:BB:CC:DD:EE:FF", None, now)
        self.assertTrue(node["authorized"])


if __name__ == "__main__":
    unittest.main()
