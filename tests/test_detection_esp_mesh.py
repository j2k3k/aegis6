"""Tests for detection/esp_mesh.py"""

import time
from collections import defaultdict
from unittest.mock import MagicMock, patch

import pytest

from detection import esp_mesh
from state import state


class TestPhyCapabilities:
    """PHY capability parsing."""

    @pytest.mark.parametrize("ie_id,info_prefix,expected", [
        (45, b'\x01\x00', "has_ht"),
        (191, b'\x00\x00', "has_vht"),
        (255, b'\x23', "has_he"),
    ])
    def test_parse_phy(self, ie_id, info_prefix, expected):
        """Parse IE types."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.ID = ie_id
        elt.info = info_prefix + b'\x00' * 20
        elt.payload = MagicMock()
        elt.payload.getlayer.return_value = None
        pkt.getlayer.return_value = elt

        result = esp_mesh.parse_phy_capabilities(pkt)
        assert result[expected] is True

    def test_parse_phy_no_elements(self):
        """Handle missing IEs."""
        pkt = MagicMock()
        pkt.getlayer.side_effect = Exception("No layer")
        result = esp_mesh.parse_phy_capabilities(pkt)
        assert result["has_ht"] is False and result["has_vht"] is False

    @pytest.mark.parametrize("cap_bytes,width", [(b'\x02\x00', 1), (b'\x00\x00', 0)])
    def test_parse_phy_channel_width(self, cap_bytes, width):
        """Channel width from HT capability."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.ID = 45
        elt.info = cap_bytes + b'\x00' * 24
        elt.payload = MagicMock()
        elt.payload.getlayer.return_value = None
        pkt.getlayer.return_value = elt
        assert esp_mesh.parse_phy_capabilities(pkt)["channel_width_set"] == width


class TestEspressifOUI:
    """OUI detection."""

    @pytest.mark.parametrize("mac,result", [
        ("18:FE:34:AA:BB:CC", True),
        ("E0:98:06:AA:BB:CC", True),
        ("18:fe:34:aa:bb:cc", True),
        ("18-FE-34-AA-BB-CC", True),
        ("AA:BB:CC:DD:EE:FF", False),
    ])
    def test_is_espressif_oui(self, mac, result):
        """OUI detection."""
        assert esp_mesh.is_espressif_oui(mac) is result


class TestESP32Fingerprint:
    """Fingerprint scoring."""

    @pytest.mark.parametrize("oui,phy,min_score", [
        ("18:FE:34:AA:BB:CC", {"has_ht": True, "has_vht": False, "has_he": False, "channel_width_set": 0}, 75),
        ("18:FE:34:AA:BB:CC", {"has_ht": True, "has_vht": True, "has_he": False, "channel_width_set": 1}, 40),
        ("AA:BB:CC:DD:EE:FF", {"has_ht": False, "has_vht": False, "has_he": False, "channel_width_set": 0}, 0),
    ])
    def test_score_esp32_fingerprint(self, oui, phy, min_score):
        """Score by OUI and PHY."""
        score, evidence = esp_mesh.score_esp32_fingerprint(oui, phy)
        assert score >= min_score and score <= 100
        if min_score > 50:
            assert len(evidence) > 0


class TestMeshLiteVendorIE:
    """Vendor IE parsing."""

    @pytest.mark.parametrize("ie_data,subtype,layer", [
        (b'\xe0\x98\x06\x04\x01\x02\x03\x05\x05MeshA', 0x04, 2),
        (b'\xe0\x98\x06\x04\x01\x00\x02\x10', 0x04, 0),
        (b'\xe0\x98\x06\x08\x01\x02\x03', 0x08, -1),
    ])
    def test_parse_mesh_lite_vendor_ie(self, ie_data, subtype, layer):
        """Parse vendor IE."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.ID = 221
        elt.info = ie_data
        elt.payload = MagicMock()
        elt.payload.getlayer.return_value = None
        pkt.getlayer.return_value = elt

        result = esp_mesh.parse_mesh_lite_vendor_ie(pkt)
        assert result is not None
        assert result["subtype"] == subtype and result["layer"] == layer

    def test_parse_mesh_lite_ie_non_espressif(self):
        """Reject non-Espressif OUI."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.ID = 221
        elt.info = b'\x00\x11\x22\x04\x01\x02\x03'
        elt.payload = MagicMock()
        elt.payload.getlayer.return_value = None
        pkt.getlayer.return_value = elt
        assert esp_mesh.parse_mesh_lite_vendor_ie(pkt) is None

    def test_parse_mesh_lite_ie_missing(self):
        """Handle missing IE."""
        pkt = MagicMock()
        pkt.getlayer.side_effect = Exception("No layer")
        assert esp_mesh.parse_mesh_lite_vendor_ie(pkt) is None


class TestMeshAssociation:
    """Association tracking."""

    def test_track_mesh_association_tods(self, reset_state):
        """Track ToDS."""
        with state.lock:
            state.mesh_lite_tree = {"child_to_parent": {}, "parent_to_children": defaultdict(set)}
            state.dual_role_tracker = {"AA:BB:CC:DD:EE:FF": {"ap_seen": True, "client_seen": True}}

        esp_mesh.track_mesh_association(
            src="AA:BB:CC:DD:EE:FF", dst="11:22:33:44:55:66", bssid="11:22:33:44:55:66",
            to_ds=1, from_ds=0, timestamp=time.time()
        )

    def test_track_mesh_association_4addr(self, reset_state):
        """Track 4-address."""
        with state.lock:
            state.mesh_lite_tree = {"child_to_parent": {}, "parent_to_children": defaultdict(set)}

        esp_mesh.track_mesh_association(
            src="AA:BB:CC:DD:EE:FF", dst="11:22:33:44:55:66", bssid="11:22:33:44:55:66",
            to_ds=1, from_ds=1, timestamp=time.time()
        )

    @pytest.mark.parametrize("delta,expected", [(100, True), (400, False)])
    def test_check_reparenting(self, reset_state, delta, expected):
        """Re-parenting window."""
        now = time.time()
        with state.lock:
            state.mesh_lite_tree = {
                "reparent_history": {
                    "AA:BB:CC:DD:EE:FF": [{
                        "from_parent": "11:22:33:44:55:66",
                        "to_parent": "22:33:44:55:66:77",
                        "timestamp": now - delta,
                    }]
                }
            }

        result = esp_mesh.check_reparenting("AA:BB:CC:DD:EE:FF", now)
        if expected:
            assert result is not None
        else:
            assert result is None


class TestMeshLiteBeacon:
    """Beacon recording."""

    def test_record_mesh_lite_beacon_full(self, reset_state):
        """Full detection."""
        phy = {"has_ht": True, "has_vht": False, "has_he": False, "channel_width_set": 0}
        vie = {"subtype": 0x04, "layer": 1, "child_count": 2, "max_children": 5, "mesh_ssid": "Test", "version": 1}
        pkt = MagicMock()

        with patch.object(esp_mesh, "parse_mesh_lite_vendor_ie", return_value=vie):
            result = esp_mesh.record_mesh_lite_beacon("18:FE:34:AA:BB:CC", pkt, time.time(), phy)
            assert result is not None and "ESP-Mesh-Lite" in result

    def test_record_mesh_lite_beacon_esp32_only(self, reset_state):
        """ESP32 fingerprint only."""
        phy = {"has_ht": True, "has_vht": False, "has_he": False, "channel_width_set": 0}
        pkt = MagicMock()
        with patch.object(esp_mesh, "parse_mesh_lite_vendor_ie", return_value=None):
            esp_mesh.record_mesh_lite_beacon("18:FE:34:AA:BB:CC", pkt, time.time(), phy)


class TestMeshTopology:
    """Topology reconstruction."""

    def test_reconstruct_topology_single_root(self, reset_state):
        """Single root."""
        with state.lock:
            state.mesh_lite_nodes = {
                "AA:BB:CC:DD:EE:00": {"bssid": "AA:BB:CC:DD:EE:00", "layer": 0, "child_count": 2, "esp32_score": 80},
                "AA:BB:CC:DD:EE:01": {"bssid": "AA:BB:CC:DD:EE:01", "layer": 1, "child_count": 1, "esp32_score": 75},
            }
            state.mesh_lite_tree = {
                "child_to_parent": {"AA:BB:CC:DD:EE:01": "AA:BB:CC:DD:EE:00"},
                "parent_to_children": {"AA:BB:CC:DD:EE:00": {"AA:BB:CC:DD:EE:01"}},
                "reparent_history": {},
            }

        topo = esp_mesh.reconstruct_mesh_topology(time.time())
        assert topo is not None and topo["node_count"] == 2 and topo["is_rootless"] is False

    def test_reconstruct_topology_multiple(self, reset_state):
        """Multiple nodes."""
        with state.lock:
            state.mesh_lite_nodes = {
                "AA:BB:CC:DD:EE:00": {"bssid": "AA:BB:CC:DD:EE:00", "layer": -1, "child_count": 1, "esp32_score": 75, "evidence": []},
                "AA:BB:CC:DD:EE:01": {"bssid": "AA:BB:CC:DD:EE:01", "layer": -1, "child_count": 1, "esp32_score": 75, "evidence": []},
                "AA:BB:CC:DD:EE:02": {"bssid": "AA:BB:CC:DD:EE:02", "layer": -1, "child_count": 0, "esp32_score": 75, "evidence": []},
            }
            state.mesh_lite_tree = {
                "child_to_parent": {"AA:BB:CC:DD:EE:00": "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02": "AA:BB:CC:DD:EE:01"},
                "parent_to_children": {"AA:BB:CC:DD:EE:01": {"AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:02"}},
                "reparent_history": {},
            }

        topo = esp_mesh.reconstruct_mesh_topology(time.time())
        assert topo is not None and topo["node_count"] == 3 and len(topo["edges"]) == 2

    def test_reconstruct_topology_empty(self, reset_state):
        """No nodes."""
        assert esp_mesh.reconstruct_mesh_topology(time.time()) is None


class TestMeshScoring:
    """Mesh scoring."""

    def test_score_esp_mesh_lite_high(self, reset_state):
        """High score."""
        now = time.time()
        with state.lock:
            state.mesh_lite_nodes = {
                "AA:BB:CC:DD:EE:FF": {
                    "bssid": "AA:BB:CC:DD:EE:FF", "layer": 1, "child_count": 2,
                    "esp32_score": 75, "esp32_evidence": "HT-only", "ie_subtype": 0x04,
                }
            }
            state.mesh_lite_tree = {
                "child_to_parent": {"AA:BB:CC:DD:EE:FF": "11:22:33:44:55:66"},
                "parent_to_children": {"11:22:33:44:55:66": {"AA:BB:CC:DD:EE:FF"}},
                "reparent_history": {},
            }
            state.dual_role_tracker = {
                "AA:BB:CC:DD:EE:FF": {"ap_seen": True, "client_seen": True, "ap_count": 100, "client_count": 50}
            }

        score, evidence = esp_mesh.score_esp_mesh_lite("AA:BB:CC:DD:EE:FF", now)
        assert score >= 60 and len(evidence) > 0

    def test_score_esp_mesh_lite_low(self, reset_state):
        """Low score."""
        with state.lock:
            state.mesh_lite_nodes = {
                "AA:BB:CC:DD:EE:FF": {"bssid": "AA:BB:CC:DD:EE:FF", "layer": -1, "child_count": 0, "esp32_score": 20, "esp32_evidence": ""}
            }
            state.mesh_lite_tree = {}

        score, _ = esp_mesh.score_esp_mesh_lite("AA:BB:CC:DD:EE:FF", time.time())
        assert score < 30

    def test_score_esp_mesh_lite_unknown(self, reset_state):
        """Unknown node."""
        score, evidence = esp_mesh.score_esp_mesh_lite("AA:BB:CC:DD:EE:FF", time.time())
        assert score == 0 and len(evidence) == 0


class TestMeshLiteSummary:
    """Mesh summary."""

    def test_mesh_lite_summary_detected(self, reset_state):
        """Summary for detected mesh."""
        with state.lock:
            state.mesh_lite_nodes = {
                "AA:BB:CC:DD:EE:00": {"bssid": "AA:BB:CC:DD:EE:00", "layer": 0},
                "AA:BB:CC:DD:EE:01": {"bssid": "AA:BB:CC:DD:EE:01", "layer": 1},
            }
            state.mesh_lite_topology = {
                "is_rootless": False, "max_depth": 1, "timestamp": time.time(),
                "nodes": {"AA:BB:CC:DD:EE:00": {"role": "root"}, "AA:BB:CC:DD:EE:01": {"role": "relay"}},
            }
            state.mesh_lite_tree = {"reparent_history": {}}

        summary = esp_mesh.get_mesh_lite_summary()
        assert summary["detected"] is True and summary["node_count"] == 2 and summary["is_rootless"] is False

    def test_mesh_lite_summary_empty(self, reset_state):
        """Summary for no mesh."""
        summary = esp_mesh.get_mesh_lite_summary()
        assert summary["detected"] is False and summary["node_count"] == 0
