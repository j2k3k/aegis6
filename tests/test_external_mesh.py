"""
Tests for external mesh network detection.
Covers: EasyMesh IE parsing, mesh cluster building, external classification,
and the EXTERNAL_MESH rule evaluator.
"""

import time
import pytest
from unittest.mock import MagicMock, patch
from collections import defaultdict
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt

from state import state
from detection.mesh import (
    detect_easymesh_ie, build_mesh_clusters, eval_external_mesh,
    eval_suspicious_mesh,
    _EASYMESH_OUI, _EASYMESH_MULTIAP_TYPE, _COMMERCIAL_MESH_VENDORS,
    _get_oui_prefix,
)
from rules.eval_mesh import _eval_external_mesh, _eval_suspicious_mesh
from models import DeviceState


# ── Helpers ────────────────────────────────────────────────────────

def _make_easymesh_pkt(role_byte=0xE0):
    """Build a beacon with Wi-Fi Alliance Multi-AP vendor IE."""
    # OUI 50:6F:9A, subtype 0x1B, role byte
    ie_data = _EASYMESH_OUI + bytes([_EASYMESH_MULTIAP_TYPE, role_byte])
    pkt = Dot11Beacon() / Dot11Elt(ID=0, info=b"TestMesh")
    pkt = pkt / Dot11Elt(ID=221, info=ie_data)
    return pkt


def _make_plain_beacon(ssid=b"TestNet"):
    """Build a plain beacon with just SSID."""
    return Dot11Beacon() / Dot11Elt(ID=0, info=ssid)


def _reset_state():
    """Reset relevant state dicts for test isolation."""
    with state.lock:
        state.ssid_bssid_map.clear()
        state.beacon_hash_baseline.clear()
        state.mesh_beacons.clear()
        state.esp_vendor_ies.clear()
        state.authorized_devices.clear()
        state.device_history.clear()
        state.mesh_clusters.clear()
        state.vendor_cluster_tracker.clear()


@pytest.fixture(autouse=True)
def clean_state():
    _reset_state()
    yield
    _reset_state()


# ═══════════════════════════════════════════════════════════════════
#  EasyMesh IE Parsing
# ═══════════════════════════════════════════════════════════════════

class TestDetectEasymeshIE:
    def test_detects_easymesh_fronthaul_bss(self):
        """Fronthaul BSS role (bit 7) should be detected."""
        pkt = _make_easymesh_pkt(role_byte=0x80)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:01", pkt)
        assert result is not None
        assert "EasyMesh" in result
        assert "fronthaul-BSS" in result

    def test_detects_easymesh_backhaul_sta(self):
        """Backhaul STA role (bit 5) should be detected."""
        pkt = _make_easymesh_pkt(role_byte=0x20)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:02", pkt)
        assert result is not None
        assert "backhaul-STA" in result

    def test_detects_easymesh_combined_role(self):
        """Combined backhaul-STA + fronthaul-BSS (0xA0)."""
        pkt = _make_easymesh_pkt(role_byte=0xA0)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:03", pkt)
        assert result is not None
        assert "backhaul-STA" in result
        assert "fronthaul-BSS" in result

    def test_skips_authorized_device(self):
        """Authorized devices should not generate alerts."""
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:04")
        pkt = _make_easymesh_pkt(role_byte=0x80)
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:04", pkt)
        assert result is None

    def test_no_easymesh_ie_returns_none(self):
        """Beacon without EasyMesh IE should return None."""
        pkt = _make_plain_beacon()
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:05", pkt)
        assert result is None

    def test_stores_in_vendor_ie_tracker(self):
        """EasyMesh IE should be recorded in esp_vendor_ies."""
        pkt = _make_easymesh_pkt(role_byte=0x80)
        detect_easymesh_ie("AA:BB:CC:DD:EE:06", pkt)
        with state.lock:
            ies = state.esp_vendor_ies.get("AA:BB:CC:DD:EE:06")
        assert ies is not None
        assert (_EASYMESH_OUI.hex(), _EASYMESH_MULTIAP_TYPE) in ies


# ═══════════════════════════════════════════════════════════════════
#  Mesh Cluster Building
# ═══════════════════════════════════════════════════════════════════

class TestBuildMeshClusters:
    def test_groups_same_ssid_same_oui(self):
        """2+ BSSIDs with same SSID + same OUI → cluster."""
        with state.lock:
            state.ssid_bssid_map["NeighborNet"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborNet"].add(("F0:72:EA:11:22:02", "WPA2"))
            state.ssid_bssid_map["NeighborNet"].add(("F0:72:EA:11:22:03", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert len(clusters) == 1
        cid = "NeighborNet::F0:72:EA"
        assert cid in clusters
        assert clusters[cid]["node_count"] == 3
        assert clusters[cid]["vendor"] == "eero"

    def test_no_cluster_for_single_bssid(self):
        """Single BSSID should not form a cluster."""
        with state.lock:
            state.ssid_bssid_map["Solo"].add(("AA:BB:CC:11:22:01", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert len(clusters) == 0

    def test_different_oui_separate_clusters(self):
        """Same SSID but different OUIs → separate clusters."""
        with state.lock:
            state.ssid_bssid_map["SharedSSID"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["SharedSSID"].add(("F0:72:EA:11:22:02", "WPA2"))
            state.ssid_bssid_map["SharedSSID"].add(("74:AC:B9:33:44:01", "WPA2"))
            state.ssid_bssid_map["SharedSSID"].add(("74:AC:B9:33:44:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert len(clusters) == 2
        assert "SharedSSID::F0:72:EA" in clusters
        assert "SharedSSID::74:AC:B9" in clusters

    def test_hidden_ssid_excluded(self):
        """Hidden SSIDs should not be clustered."""
        with state.lock:
            state.ssid_bssid_map["<HIDDEN>"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["<HIDDEN>"].add(("AA:BB:CC:11:22:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert len(clusters) == 0

    def test_beacon_hash_tracking(self):
        """Cluster should include beacon hash info."""
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:02", "WPA2"))
            state.beacon_hash_baseline["54:AF:97:11:22:01"] = "abc123"
            state.beacon_hash_baseline["54:AF:97:11:22:02"] = "abc123"

        clusters = build_mesh_clusters(time.time())
        cid = "MeshNet::54:AF:97"
        assert cid in clusters
        assert clusters[cid]["unique_hashes"] == 1  # identical firmware

    def test_802_11s_marker_detected(self):
        """Cluster with 802.11s mesh beacons should be flagged."""
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.mesh_beacons["AA:BB:CC:11:22:01"] = {"mesh_config": True}

        clusters = build_mesh_clusters(time.time())
        cid = "MeshNet::AA:BB:CC"
        assert clusters[cid]["is_802_11s"] is True

    def test_easymesh_marker_detected(self):
        """Cluster with EasyMesh IE should be flagged."""
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.esp_vendor_ies["AA:BB:CC:11:22:01"].add(
                (_EASYMESH_OUI.hex(), _EASYMESH_MULTIAP_TYPE))

        clusters = build_mesh_clusters(time.time())
        cid = "MeshNet::AA:BB:CC"
        assert clusters[cid]["is_easymesh"] is True


# ═══════════════════════════════════════════════════════════════════
#  External Classification
# ═══════════════════════════════════════════════════════════════════

class TestMeshClassification:
    def test_authorized_classification(self):
        """All-authorized cluster → 'authorized'."""
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")
            state.authorized_devices.add("AA:BB:CC:11:22:02")

        clusters = build_mesh_clusters(time.time())
        assert clusters["OurNet::AA:BB:CC"]["classification"] == "authorized"

    def test_partial_classification(self):
        """Some authorized, some not → 'partial'."""
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")

        clusters = build_mesh_clusters(time.time())
        assert clusters["OurNet::AA:BB:CC"]["classification"] == "partial"

    def test_suspicious_classification(self):
        """Unknown nodes but SSID matches authorized network → 'suspicious'."""
        with state.lock:
            # Authorized AP with this SSID
            state.authorized_devices.add("FF:FF:FF:00:00:01")
            dev = DeviceState(
                first_seen=time.time(), last_seen=time.time(),
            )
            dev.last_ssid = "CorpNet"
            state.device_history["FF:FF:FF:00:00:01"] = dev

            # Unknown cluster using same SSID
            state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert clusters["CorpNet::AA:BB:CC"]["classification"] == "suspicious"

    def test_external_classification(self):
        """Unknown SSID, all unauthorized → 'external'."""
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        clusters = build_mesh_clusters(time.time())
        assert clusters["NeighborWiFi::F0:72:EA"]["classification"] == "external"


# ═══════════════════════════════════════════════════════════════════
#  External Mesh Alert Generation
# ═══════════════════════════════════════════════════════════════════

class TestEvalExternalMesh:
    def test_alerts_on_external_cluster_member(self):
        """BSSID in an external cluster should trigger alert."""
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        result = eval_external_mesh("F0:72:EA:11:22:01", time.time())
        assert result is not None
        assert "External mesh" in result
        assert "NeighborWiFi" in result
        assert "eero" in result

    def test_no_alert_for_authorized(self):
        """Authorized cluster should not trigger."""
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")
            state.authorized_devices.add("AA:BB:CC:11:22:02")

        build_mesh_clusters(time.time())
        result = eval_external_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is None

    def test_no_alert_for_suspicious(self):
        """Suspicious (same SSID as known) should not trigger external."""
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

    def test_identical_beacon_hash_noted(self):
        """Clusters with identical beacon hashes should note it."""
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("54:AF:97:11:22:02", "WPA2"))
            state.beacon_hash_baseline["54:AF:97:11:22:01"] = "samehash"
            state.beacon_hash_baseline["54:AF:97:11:22:02"] = "samehash"

        build_mesh_clusters(time.time())
        result = eval_external_mesh("54:AF:97:11:22:01", time.time())
        assert result is not None
        assert "identical beacon fingerprints" in result

    def test_rule_evaluator_integration(self):
        """_eval_external_mesh rule wrapper should work end-to-end."""
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        triggered, details = _eval_external_mesh("F0:72:EA:11:22:01", dev, {})
        assert triggered is True
        assert "External mesh" in details

    def test_rule_evaluator_skips_authorized(self):
        """Rule evaluator should skip authorized BSSIDs."""
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:11:22:01")
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        triggered, _ = _eval_external_mesh("AA:BB:CC:11:22:01", dev, {})
        assert triggered is False

    def test_commercial_mesh_vendors_lookup(self):
        """Known commercial mesh OUIs should be identified."""
        assert _COMMERCIAL_MESH_VENDORS.get("F0:72:EA") == "eero"
        assert _COMMERCIAL_MESH_VENDORS.get("74:AC:B9") == "UniFi"
        assert _COMMERCIAL_MESH_VENDORS.get("54:AF:97") == "Deco"
        assert _COMMERCIAL_MESH_VENDORS.get("68:D7:9A") == "Nest WiFi"

    def test_mesh_type_802_11s(self):
        """External cluster with 802.11s markers should note mesh type."""
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.mesh_beacons["AA:BB:CC:11:22:01"] = {"mesh_config": True}

        build_mesh_clusters(time.time())
        result = eval_external_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is not None
        assert "802.11s" in result

    def test_mesh_type_easymesh(self):
        """External cluster with EasyMesh IE should note mesh type."""
        with state.lock:
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["MeshNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.esp_vendor_ies["AA:BB:CC:11:22:01"].add(
                (_EASYMESH_OUI.hex(), _EASYMESH_MULTIAP_TYPE))

        build_mesh_clusters(time.time())
        result = eval_external_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is not None
        assert "EasyMesh" in result

    def test_state_mesh_clusters_updated(self):
        """build_mesh_clusters should update state.mesh_clusters."""
        with state.lock:
            state.ssid_bssid_map["Net1"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["Net1"].add(("AA:BB:CC:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        with state.lock:
            assert "Net1::AA:BB:CC" in state.mesh_clusters


# ═══════════════════════════════════════════════════════════════════
#  Suspicious Mesh Alert Generation
# ═══════════════════════════════════════════════════════════════════

def _setup_suspicious_cluster():
    """Helper: create a suspicious cluster (authorized SSID, unauthorized nodes)."""
    with state.lock:
        # Authorized AP broadcasting "CorpNet"
        state.authorized_devices.add("FF:FF:FF:00:00:01")
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.last_ssid = "CorpNet"
        state.device_history["FF:FF:FF:00:00:01"] = dev

        # Unauthorized nodes using same SSID
        state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
        state.ssid_bssid_map["CorpNet"].add(("AA:BB:CC:11:22:02", "WPA2"))

    build_mesh_clusters(time.time())


class TestEvalSuspiciousMesh:
    def test_alerts_on_suspicious_cluster_member(self):
        """BSSID in a suspicious cluster should trigger alert."""
        _setup_suspicious_cluster()
        result = eval_suspicious_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is not None
        assert "Suspicious mesh" in result
        assert "CorpNet" in result

    def test_no_alert_for_external(self):
        """External cluster should not trigger suspicious alert."""
        with state.lock:
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:01", "WPA2"))
            state.ssid_bssid_map["NeighborWiFi"].add(("F0:72:EA:11:22:02", "WPA2"))

        build_mesh_clusters(time.time())
        result = eval_suspicious_mesh("F0:72:EA:11:22:01", time.time())
        assert result is None

    def test_no_alert_for_authorized_cluster(self):
        """Authorized cluster should not trigger suspicious alert."""
        with state.lock:
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:01", "WPA2"))
            state.ssid_bssid_map["OurNet"].add(("AA:BB:CC:11:22:02", "WPA2"))
            state.authorized_devices.add("AA:BB:CC:11:22:01")
            state.authorized_devices.add("AA:BB:CC:11:22:02")

        build_mesh_clusters(time.time())
        result = eval_suspicious_mesh("AA:BB:CC:11:22:01", time.time())
        assert result is None

    def test_rule_evaluator_integration(self):
        """_eval_suspicious_mesh rule wrapper should work end-to-end."""
        _setup_suspicious_cluster()
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        triggered, details = _eval_suspicious_mesh("AA:BB:CC:11:22:01", dev, {})
        assert triggered is True
        assert "Suspicious mesh" in details

    def test_rule_evaluator_skips_authorized(self):
        """Rule evaluator should skip authorized BSSIDs."""
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:11:22:01")
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        triggered, _ = _eval_suspicious_mesh("AA:BB:CC:11:22:01", dev, {})
        assert triggered is False

    def test_rule_evaluator_skips_no_dev(self):
        """Rule evaluator should return False when dev is None."""
        triggered, _ = _eval_suspicious_mesh("AA:BB:CC:11:22:01", None, {})
        assert triggered is False

    def test_suspicious_includes_node_list(self):
        """Alert detail should list the cluster BSSIDs."""
        _setup_suspicious_cluster()
        result = eval_suspicious_mesh("AA:BB:CC:11:22:01", time.time())
        assert "AA:BB:CC:11:22:01" in result
        assert "AA:BB:CC:11:22:02" in result
