"""Tests for external mesh network detection.
Covers: EasyMesh IE parsing, mesh cluster building, external classification, and EXTERNAL_MESH rule evaluator.
"""

import time
from scapy.layers.dot11 import Dot11Beacon, Dot11Elt

from state import state
from detection.mesh import (
    detect_easymesh_ie, build_mesh_clusters, eval_external_mesh,
    eval_suspicious_mesh,
    _EASYMESH_OUI, _EASYMESH_MULTIAP_TYPE, _COMMERCIAL_MESH_VENDORS,
)
from rules.eval_mesh import _eval_external_mesh, _eval_suspicious_mesh
from models import DeviceState


def _make_easymesh_pkt(role_byte=0xE0):
    """Build a beacon with Wi-Fi Alliance Multi-AP vendor IE."""
    ie_data = _EASYMESH_OUI + bytes([_EASYMESH_MULTIAP_TYPE, role_byte])
    pkt = Dot11Beacon() / Dot11Elt(ID=0, info=b"TestMesh")
    pkt = pkt / Dot11Elt(ID=221, info=ie_data)
    return pkt


def _make_plain_beacon(ssid=b"TestNet"):
    return Dot11Beacon() / Dot11Elt(ID=0, info=ssid)


def _reset_state():
    with state.lock:
        state.ssid_bssid_map.clear()
        state.beacon_hash_baseline.clear()
        state.mesh_beacons.clear()
        state.esp_vendor_ies.clear()
        state.authorized_devices.clear()
        state.device_history.clear()
        state.mesh_clusters.clear()
        state.vendor_cluster_tracker.clear()


class TestDetectEasymeshIE:
    def test_detects_easymesh_roles_and_edges(self):
        # Fronthaul
        pkt = _make_easymesh_pkt(role_byte=0x80)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:01", pkt)
        assert "EasyMesh" in result and "fronthaul-BSS" in result

        # Backhaul
        pkt = _make_easymesh_pkt(role_byte=0x20)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:02", pkt)
        assert "backhaul-STA" in result

        # Combined
        pkt = _make_easymesh_pkt(role_byte=0xA0)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:03", pkt)
        assert "backhaul-STA" in result and "fronthaul-BSS" in result

        # Authorized skipped
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:04")
        pkt = _make_easymesh_pkt(role_byte=0x80)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:04", pkt)
        assert result is None

        # Plain beacon returns None
        pkt = _make_plain_beacon()
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:05", pkt)
        assert result is None

        # Stores in tracker
        pkt = _make_easymesh_pkt(role_byte=0x80)
        detect_easymesh_ie("AA:BB:CC:DD:EE:06", pkt)
        with state.lock:
            ies = state.esp_vendor_ies.get("AA:BB:CC:DD:EE:06")
        assert (_EASYMESH_OUI.hex(), _EASYMESH_MULTIAP_TYPE) in ies


class TestBuildMeshClusters:
    def test_clustering_and_single_bssid(self):
        with state.lock:
            state.ssid_bssid_map["NeighborNet"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborNet"].add(("F0:72:EA:11:22:02", "WPA2"))
            state.ssid_bssid_map["NeighborNet"].add(("F0:72:EA:11:22:03", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert clusters["NeighborNet::F0:72:EA"]["node_count"] == 3

        # Single BSSID doesn't cluster
        _reset_state()
        with state.lock:
            state.ssid_bssid_map["Solo"].add(("AA:BB:CC:11:22:01", "WPA2"))
        clusters = build_mesh_clusters(time.time())
        assert len(clusters) == 0

    def test_different_oui_and_hidden_ssid(self):
        with state.lock:
            state.ssid_bssid_map["SharedSSID"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["SharedSSID"].add(("F0:72:EA:11:22:02", "WPA2"))
            state.ssid_bssid_map["SharedSSID"].add(("74:AC:B9:33:44:01", "WPA2"))
            state.ssid_bssid_map["SharedSSID"].add(("74:AC:B9:33:44:02", "WPA2"))
            state.ssid_bssid_map["<HIDDEN>"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["<HIDDEN>"].add(("AA:BB:CC:11:22:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert len(clusters) == 2  # Only the SharedSSID ones
        assert "SharedSSID::F0:72:EA" in clusters
        assert "SharedSSID::74:AC:B9" in clusters

    def test_beacon_hash_and_markers(self):
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:02", "WPA2"))
            state.beacon_hash_baseline["54:AF:97:11:22:01"] = "abc123"
            state.beacon_hash_baseline["54:AF:97:11:22:02"] = "abc123"
            state.mesh_beacons["54:AF:97:11:22:01"] = {"mesh_config": True}

        clusters = build_mesh_clusters(time.time())
        cid = "MeshNet::54:AF:97"
        assert clusters[cid]["unique_hashes"] == 1
        assert clusters[cid]["is_802_11s"] is True


class TestMeshClassification:
    def test_classification_levels_authorized_partial_external(self):
        # All authorized
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")
            state.authorized_devices.add("AA:BB:CC:11:22:02")

        clusters = build_mesh_clusters(time.time())
        assert clusters["OurNet::AA:BB:CC"]["classification"] == "authorized"

        # Some authorized (partial)
        _reset_state()
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")

        clusters = build_mesh_clusters(time.time())
        assert clusters["OurNet::AA:BB:CC"]["classification"] == "partial"

    def test_suspicious_and_external_classification(self):
        # Suspicious
        with state.lock:
            state.authorized_devices.add("FF:FF:FF:00:00:01")
            dev = DeviceState(first_seen=time.time(), last_seen=time.time())
            dev.last_ssid = "CorpNet"
            state.device_history["FF:FF:FF:00:00:01"] = dev

            state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert clusters["CorpNet::AA:BB:CC"]["classification"] == "suspicious"

        # External
        _reset_state()
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert clusters["NeighborWiFi::F0:72:EA"]["classification"] == "external"


class TestEvalExternalMesh:
    def test_external_alerts_and_exclusions(self):
        # Alert on external
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        result = eval_external_mesh("F0:72:EA:11:22:01", time.time())
        assert "External mesh" in result

        # No alert for authorized
        _reset_state()
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")
            state.authorized_devices.add("AA:BB:CC:11:22:02")

        build_mesh_clusters(time.time())
        result = eval_external_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is None

        # No alert for suspicious
        _reset_state()
        with state.lock:
            state.authorized_devices.add("FF:FF:FF:00:00:01")
            dev = DeviceState(first_seen=time.time(), last_seen=time.time())
            dev.last_ssid = "CorpNet"
            state.device_history["FF:FF:FF:00:00:01"] = dev
            state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        result = eval_external_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is None

    def test_hash_and_rule_evaluator(self):
        # Test beacon hash
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:02", "WPA2"))
            state.beacon_hash_baseline["54:AF:97:11:22:01"] = "samehash"
            state.beacon_hash_baseline["54:AF:97:11:22:02"] = "samehash"

        build_mesh_clusters(time.time())
        result = eval_external_mesh("54:AF:97:11:22:01", time.time())
        assert "identical beacon fingerprints" in result

        # Test rule evaluator
        _reset_state()
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        triggered, details = _eval_external_mesh("F0:72:EA:11:22:01", dev, {})
        assert triggered is True and "External mesh" in details

        # Test authorized skip
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:11:22:01")
        triggered, _ = _eval_external_mesh("AA:BB:CC:11:22:01", dev, {})
        assert triggered is False

    def test_vendors_mesh_types_and_state_update(self):
        # Vendor lookup
        assert _COMMERCIAL_MESH_VENDORS.get("F0:72:EA") == "eero"
        assert _COMMERCIAL_MESH_VENDORS.get("74:AC:B9") == "UniFi"
        assert _COMMERCIAL_MESH_VENDORS.get("54:AF:97") == "Deco"

        # 802.11s detection
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.mesh_beacons["AA:BB:CC:11:22:01"] = {"mesh_config": True}

        build_mesh_clusters(time.time())
        result = eval_external_mesh("AA:BB:CC:11:22:01", time.time())
        assert "802.11s" in result
        assert "MeshNet::AA:BB:CC" in state.mesh_clusters


def _setup_suspicious_cluster():
    """Helper: create a suspicious cluster (authorized SSID, unauthorized nodes)."""
    with state.lock:
        state.authorized_devices.add("FF:FF:FF:00:00:01")
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.last_ssid = "CorpNet"
        state.device_history["FF:FF:FF:00:00:01"] = dev

        state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
        state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:02", "WPA2"))

    build_mesh_clusters(time.time())


class TestEvalSuspiciousMesh:
    def test_alerts_on_suspicious_and_skips_others(self):
        _setup_suspicious_cluster()
        result = eval_suspicious_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is not None
        assert "Suspicious mesh" in result
        assert "AA:BB:CC:11:22:02" in result

        # Test external doesn't alert
        with state.lock:
            state.ssid_bssid_map.clear()
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))
        build_mesh_clusters(time.time())
        result = eval_suspicious_mesh("F0:72:EA:11:22:01", time.time())
        assert result is None

    def test_no_alert_for_authorized_cluster(self):
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")
            state.authorized_devices.add("AA:BB:CC:11:22:02")

        build_mesh_clusters(time.time())
        result = eval_suspicious_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is None

    def test_rule_evaluator_behavior(self):
        _setup_suspicious_cluster()
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        triggered, details = _eval_suspicious_mesh("AA:BB:CC:11:22:01", dev, {})
        assert triggered is True

        # Test authorized
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:11:22:01")
        triggered, _ = _eval_suspicious_mesh("AA:BB:CC:11:22:01", dev, {})
        assert triggered is False

        # Test no dev
        triggered, _ = _eval_suspicious_mesh("AA:BB:CC:11:22:01", None, {})
        assert triggered is False
