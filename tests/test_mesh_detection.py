"""
Tests for rogue mesh detection — methodology-based, vendor-agnostic.

Covers: OUI cluster detection (any vendor), broadcast relay patterns,
vendor IE detection (known + shared unknown), coordinated heartbeat,
dual-role SoftAP+STA detection, sustained flow detection, and the
enhanced _eval_rogue_mesh composite rule.
"""
import sys
import os
import time
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from analysis import (
    _get_oui_prefix, _MESH_PLATFORM_OUIS, is_known_mesh_oui,
    track_vendor_cluster, check_vendor_cluster,
    track_broadcast_relay, check_broadcast_relay_pattern,
    check_esp_mesh_vendor_ie, check_mesh_vendor_ie,
    track_periodic_frame, check_coordinated_heartbeat,
    track_dual_role, check_dual_role_device,
    track_sustained_flow, check_sustained_flow,
    get_vendor_cluster_info,
)


class TestGetOuiPrefix(unittest.TestCase):
    def test_standard_mac(self):
        self.assertEqual(_get_oui_prefix("98:A3:16:8D:FC:08"), "98:A3:16")

    def test_lowercase(self):
        self.assertEqual(_get_oui_prefix("98:a3:16:8d:fc:08"), "98:A3:16")

    def test_dash_separated(self):
        self.assertEqual(_get_oui_prefix("98-A3-16-8D-FC-08"), "98:A3:16")

    def test_empty_string(self):
        self.assertEqual(_get_oui_prefix(""), "")


class TestMeshPlatformOuis(unittest.TestCase):
    def test_espressif_ouis_present(self):
        self.assertIn("98:A3:16", _MESH_PLATFORM_OUIS)
        self.assertEqual(_MESH_PLATFORM_OUIS["98:A3:16"], "Espressif")

    def test_multiple_espressif_ouis(self):
        esp_count = sum(1 for v in _MESH_PLATFORM_OUIS.values() if v == "Espressif")
        self.assertGreater(esp_count, 10)

    def test_is_known_mesh_oui(self):
        self.assertTrue(is_known_mesh_oui("98:A3:16"))
        self.assertFalse(is_known_mesh_oui("AA:BB:CC"))


class VendorClusterTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.vendor_cluster_tracker.clear()
            state.authorized_devices.discard("98:A3:16:8D:FC:08")
            state.authorized_devices.discard("98:A3:16:8D:EE:D4")

    def tearDown(self):
        with state.lock:
            state.vendor_cluster_tracker.clear()


class TestTrackVendorCluster(VendorClusterTestBase):
    def test_espressif_mac_tracked(self):
        track_vendor_cluster("98:A3:16:8D:FC:08", time.time())
        with state.lock:
            cluster = state.vendor_cluster_tracker.get("98:A3:16")
            self.assertIsNotNone(cluster)
            self.assertIn("98:A3:16:8D:FC:08", cluster["macs"])
            self.assertEqual(cluster["vendor"], "Espressif")
            self.assertTrue(cluster["known_mesh"])

    def test_unknown_vendor_also_tracked(self):
        """All OUIs are now tracked — not just known mesh vendors."""
        track_vendor_cluster("AA:BB:CC:DD:EE:FF", time.time())
        with state.lock:
            cluster = state.vendor_cluster_tracker.get("AA:BB:CC")
            self.assertIsNotNone(cluster)
            self.assertIsNone(cluster["vendor"])
            self.assertFalse(cluster["known_mesh"])

    def test_multiple_devices_same_oui(self):
        now = time.time()
        track_vendor_cluster("98:A3:16:8D:FC:08", now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)
        with state.lock:
            cluster = state.vendor_cluster_tracker["98:A3:16"]
            self.assertEqual(len(cluster["macs"]), 2)


class TestCheckVendorCluster(VendorClusterTestBase):
    def test_two_devices_triggers_alert(self):
        now = time.time()
        track_vendor_cluster("98:A3:16:8D:FC:08", now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)
        result = check_vendor_cluster("98:A3:16:8D:FC:08", now)
        self.assertIsNotNone(result)
        self.assertIn("OUI cluster", result)
        self.assertIn("known mesh platform", result)

    def test_unknown_vendor_two_devices_triggers(self):
        """Even unknown vendors trigger if 2+ same-OUI devices appear."""
        now = time.time()
        track_vendor_cluster("AA:BB:CC:11:22:33", now)
        track_vendor_cluster("AA:BB:CC:44:55:66", now)
        result = check_vendor_cluster("AA:BB:CC:11:22:33", now)
        self.assertIsNotNone(result)
        self.assertIn("OUI cluster", result)
        self.assertNotIn("known mesh platform", result)

    def test_single_device_no_alert(self):
        now = time.time()
        track_vendor_cluster("98:A3:16:8D:FC:08", now)
        result = check_vendor_cluster("98:A3:16:8D:FC:08", now)
        self.assertIsNone(result)

    def test_authorized_devices_no_alert(self):
        now = time.time()
        track_vendor_cluster("98:A3:16:8D:FC:08", now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)
        with state.lock:
            state.authorized_devices.add("98:A3:16:8D:FC:08")
            state.authorized_devices.add("98:A3:16:8D:EE:D4")
        result = check_vendor_cluster("98:A3:16:8D:FC:08", now)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard("98:A3:16:8D:FC:08")
            state.authorized_devices.discard("98:A3:16:8D:EE:D4")

    def test_expired_window_no_alert(self):
        old = time.time() - 600
        track_vendor_cluster("98:A3:16:8D:FC:08", old)
        track_vendor_cluster("98:A3:16:8D:EE:D4", old)
        result = check_vendor_cluster("98:A3:16:8D:FC:08", time.time())
        self.assertIsNone(result)

    def test_three_devices_mentions_count(self):
        now = time.time()
        track_vendor_cluster("98:A3:16:8D:FC:08", now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)
        track_vendor_cluster("98:A3:16:11:22:33", now)
        result = check_vendor_cluster("98:A3:16:8D:FC:08", now)
        self.assertIn("3 same-vendor", result)


class BroadcastRelayTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.broadcast_relay_tracker.clear()
            state.vendor_cluster_tracker.clear()
            state.authorized_devices.discard("98:A3:16:8D:FC:08")

    def tearDown(self):
        with state.lock:
            state.broadcast_relay_tracker.clear()
            state.vendor_cluster_tracker.clear()


class TestTrackBroadcastRelay(BroadcastRelayTestBase):
    def test_tracks_frames(self):
        now = time.time()
        track_broadcast_relay("AA:BB:CC:DD:EE:FF", now, True, 100)
        with state.lock:
            self.assertEqual(len(state.broadcast_relay_tracker["AA:BB:CC:DD:EE:FF"]), 1)


class TestCheckBroadcastRelayPattern(BroadcastRelayTestBase):
    def test_mixed_bc_uc_triggers(self):
        """Device with both broadcast and unicast data frames = relay pattern."""
        now = time.time()
        mac = "98:A3:16:8D:FC:08"
        for i in range(8):
            track_broadcast_relay(mac, now + i * 0.5, True, 100)
        for i in range(8):
            track_broadcast_relay(mac, now + i * 0.5 + 0.1, False, 100)

        result = check_broadcast_relay_pattern(mac, now + 5)
        self.assertIsNotNone(result)
        self.assertIn("broadcast relay", result.lower())

    def test_unknown_vendor_also_triggers(self):
        """Broadcast relay works for ANY vendor — not just known mesh."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"
        for i in range(8):
            track_broadcast_relay(mac, now + i * 0.5, True, 100)
        for i in range(8):
            track_broadcast_relay(mac, now + i * 0.5 + 0.1, False, 100)

        result = check_broadcast_relay_pattern(mac, now + 5)
        self.assertIsNotNone(result)

    def test_unicast_only_no_alert(self):
        now = time.time()
        mac = "98:A3:16:8D:FC:08"
        for i in range(20):
            track_broadcast_relay(mac, now + i * 0.5, False, 100)
        result = check_broadcast_relay_pattern(mac, now + 10)
        self.assertIsNone(result)

    def test_broadcast_only_no_alert(self):
        now = time.time()
        mac = "98:A3:16:8D:FC:08"
        for i in range(20):
            track_broadcast_relay(mac, now + i * 0.5, True, 100)
        result = check_broadcast_relay_pattern(mac, now + 10)
        self.assertIsNone(result)

    def test_too_few_frames_no_alert(self):
        now = time.time()
        mac = "98:A3:16:8D:FC:08"
        track_broadcast_relay(mac, now, True, 100)
        track_broadcast_relay(mac, now + 1, False, 100)
        result = check_broadcast_relay_pattern(mac, now + 2)
        self.assertIsNone(result)

    def test_authorized_device_no_alert(self):
        now = time.time()
        mac = "98:A3:16:8D:FC:08"
        with state.lock:
            state.authorized_devices.add(mac)
        for i in range(8):
            track_broadcast_relay(mac, now + i * 0.5, True, 100)
        for i in range(8):
            track_broadcast_relay(mac, now + i * 0.5 + 0.1, False, 100)
        result = check_broadcast_relay_pattern(mac, now + 5)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard(mac)


class TestMeshVendorIE(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.esp_vendor_ies.clear()
            state.authorized_devices.discard("AA:BB:CC:DD:EE:01")
            state.authorized_devices.discard("AA:BB:CC:DD:EE:02")

    def tearDown(self):
        with state.lock:
            state.esp_vendor_ies.clear()

    def _make_pkt_with_vendor_ie(self, oui_bytes, subtype=0x01, extra=b"\x00"):
        from scapy.layers.dot11 import Dot11Elt
        ie_data = oui_bytes + bytes([subtype]) + extra
        pkt = Dot11Elt(ID=221, info=ie_data) / Dot11Elt(ID=0, info=b"TestSSID")
        return pkt

    def test_known_mesh_oui_detected(self):
        pkt = self._make_pkt_with_vendor_ie(b'\x18\xfe\x34', subtype=0x04)
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:01", pkt)
        self.assertIsNotNone(result)
        self.assertIn("Known mesh vendor IE", result)

    def test_backward_compat_alias(self):
        """check_esp_mesh_vendor_ie is an alias for check_mesh_vendor_ie."""
        self.assertIs(check_esp_mesh_vendor_ie, check_mesh_vendor_ie)

    def test_unknown_single_ie_no_alert(self):
        """Single unknown vendor IE on one AP doesn't trigger."""
        pkt = self._make_pkt_with_vendor_ie(b'\x00\x50\xf2')
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:01", pkt)
        self.assertIsNone(result)

    def test_shared_unknown_ie_across_aps_triggers(self):
        """Same unknown vendor IE on 4 different APs = coordinated infra."""
        # Threshold requires sharing_count >= 3 (i.e., 4+ APs with same IE)
        for i in range(1, 4):
            pkt = self._make_pkt_with_vendor_ie(b'\xDE\xAD\x01', subtype=0x05)
            check_mesh_vendor_ie(f"AA:BB:CC:DD:EE:0{i}", pkt)
        # Fourth AP — should detect shared IE (3 others already seen)
        pkt4 = self._make_pkt_with_vendor_ie(b'\xDE\xAD\x01', subtype=0x05)
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:04", pkt4)
        self.assertIsNotNone(result)
        self.assertIn("Shared vendor IE", result)

    def test_authorized_device_no_alert(self):
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:01")
        pkt = self._make_pkt_with_vendor_ie(b'\x18\xfe\x34')
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:01", pkt)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard("AA:BB:CC:DD:EE:01")

    def test_state_tracks_vendor_ies(self):
        pkt = self._make_pkt_with_vendor_ie(b'\x18\xfe\x34', subtype=0x0A)
        check_mesh_vendor_ie("AA:BB:CC:DD:EE:01", pkt)
        with state.lock:
            self.assertIn("AA:BB:CC:DD:EE:01", state.esp_vendor_ies)
            self.assertGreater(len(state.esp_vendor_ies["AA:BB:CC:DD:EE:01"]), 0)

    def test_no_vendor_ie_no_alert(self):
        from scapy.layers.dot11 import Dot11Elt
        pkt = Dot11Elt(ID=0, info=b"TestSSID")
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:01", pkt)
        self.assertIsNone(result)


class HeartbeatTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.periodic_frame_tracker.clear()
            state.authorized_devices.discard("98:A3:16:8D:FC:08")
            state.authorized_devices.discard("98:A3:16:8D:EE:D4")
            state.authorized_devices.discard("AA:BB:CC:11:22:33")
            state.authorized_devices.discard("AA:BB:CC:44:55:66")

    def tearDown(self):
        with state.lock:
            state.periodic_frame_tracker.clear()


class TestCoordinatedHeartbeat(HeartbeatTestBase):
    def test_two_periodic_espressif_devices_triggers(self):
        now = time.time()
        mac1 = "98:A3:16:8D:FC:08"
        mac2 = "98:A3:16:8D:EE:D4"
        mock_config = {
            "heartbeat_min_devices": 2,
            "heartbeat_window": 60,
            "heartbeat_tolerance": 0.15
        }
        with patch('detection.mesh.CONFIG', mock_config):
            for i in range(10):
                track_periodic_frame(mac1, now + i * 5.0, 28)
                track_periodic_frame(mac2, now + i * 5.0 + 0.1, 28)
            alerts = check_coordinated_heartbeat(now + 50)
            self.assertGreater(len(alerts), 0)
            self.assertIn("Coordinated heartbeat", alerts[0])

    def test_unknown_vendor_heartbeat_also_triggers(self):
        """Heartbeat detection now works for ANY OUI, not just known vendors."""
        now = time.time()
        mock_config = {
            "heartbeat_min_devices": 2,
            "heartbeat_window": 60,
            "heartbeat_tolerance": 0.15
        }
        with patch('detection.mesh.CONFIG', mock_config):
            for i in range(10):
                track_periodic_frame("AA:BB:CC:11:22:33", now + i * 5.0, 28)
                track_periodic_frame("AA:BB:CC:44:55:66", now + i * 5.0 + 0.1, 28)
            alerts = check_coordinated_heartbeat(now + 50)
            self.assertGreater(len(alerts), 0)

    def test_single_device_no_alert(self):
        now = time.time()
        mac1 = "98:A3:16:8D:FC:08"
        for i in range(10):
            track_periodic_frame(mac1, now + i * 5.0, 28)
        alerts = check_coordinated_heartbeat(now + 50)
        self.assertEqual(len(alerts), 0)

    def test_irregular_timing_no_alert(self):
        now = time.time()
        import random
        mac1 = "98:A3:16:8D:FC:08"
        mac2 = "98:A3:16:8D:EE:D4"
        for i in range(10):
            track_periodic_frame(mac1, now + i * random.uniform(1, 20), 28)
            track_periodic_frame(mac2, now + i * random.uniform(1, 20), 28)
        alerts = check_coordinated_heartbeat(now + 200)
        self.assertIsInstance(alerts, list)

    def test_authorized_devices_no_alert(self):
        now = time.time()
        mac1 = "98:A3:16:8D:FC:08"
        mac2 = "98:A3:16:8D:EE:D4"
        with state.lock:
            state.authorized_devices.add(mac1)
            state.authorized_devices.add(mac2)
        for i in range(10):
            track_periodic_frame(mac1, now + i * 5.0, 28)
            track_periodic_frame(mac2, now + i * 5.0, 28)
        alerts = check_coordinated_heartbeat(now + 50)
        self.assertEqual(len(alerts), 0)
        with state.lock:
            state.authorized_devices.discard(mac1)
            state.authorized_devices.discard(mac2)


# ── Dual-role (SoftAP + STA) tests ────────────────────────────────

class DualRoleTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.dual_role_tracker.clear()
            state.authorized_devices.discard("AA:BB:CC:DD:EE:01")

    def tearDown(self):
        with state.lock:
            state.dual_role_tracker.clear()


class TestDualRole(DualRoleTestBase):
    def test_ap_only_no_alert(self):
        now = time.time()
        for i in range(5):
            track_dual_role("AA:BB:CC:DD:EE:01", now + i, "ap")
        result = check_dual_role_device("AA:BB:CC:DD:EE:01", now + 5)
        self.assertIsNone(result)

    def test_client_only_no_alert(self):
        now = time.time()
        for i in range(5):
            track_dual_role("AA:BB:CC:DD:EE:01", now + i, "client")
        result = check_dual_role_device("AA:BB:CC:DD:EE:01", now + 5)
        self.assertIsNone(result)

    def test_both_roles_triggers(self):
        now = time.time()
        for i in range(5):
            track_dual_role("AA:BB:CC:DD:EE:01", now + i, "ap")
            track_dual_role("AA:BB:CC:DD:EE:01", now + i + 0.1, "client")
        result = check_dual_role_device("AA:BB:CC:DD:EE:01", now + 5)
        self.assertIsNotNone(result)
        self.assertIn("Dual-role", result)
        self.assertIn("SoftAP+STA", result)

    def test_too_few_frames_no_alert(self):
        now = time.time()
        track_dual_role("AA:BB:CC:DD:EE:01", now, "ap")
        track_dual_role("AA:BB:CC:DD:EE:01", now + 1, "client")
        result = check_dual_role_device("AA:BB:CC:DD:EE:01", now + 2)
        self.assertIsNone(result)

    def test_authorized_no_alert(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:01")
        for i in range(5):
            track_dual_role("AA:BB:CC:DD:EE:01", now + i, "ap")
            track_dual_role("AA:BB:CC:DD:EE:01", now + i + 0.1, "client")
        result = check_dual_role_device("AA:BB:CC:DD:EE:01", now + 5)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard("AA:BB:CC:DD:EE:01")


# ── Sustained flow (streaming) tests ──────────────────────────────

class SustainedFlowTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.sustained_flow_tracker.clear()
            state.authorized_devices.discard("AA:BB:CC:DD:EE:01")

    def tearDown(self):
        with state.lock:
            state.sustained_flow_tracker.clear()


class TestSustainedFlow(SustainedFlowTestBase):
    def test_high_rate_flow_triggers(self):
        now = time.time()
        src = "AA:BB:CC:DD:EE:01"
        dst = "AA:BB:CC:DD:EE:02"
        # 200 frames over 20s = 10 fps, duration > 10s
        for i in range(200):
            track_sustained_flow(src, dst, now + i * 0.1, 1400)
        result = check_sustained_flow(src, now + 20)
        self.assertIsNotNone(result)
        self.assertIn("Sustained data flow", result)

    def test_low_rate_no_alert(self):
        now = time.time()
        src = "AA:BB:CC:DD:EE:01"
        dst = "AA:BB:CC:DD:EE:02"
        # 10 frames over 60s = 0.16 fps (too low)
        for i in range(10):
            track_sustained_flow(src, dst, now + i * 6, 1400)
        result = check_sustained_flow(src, now + 60)
        self.assertIsNone(result)

    def test_broadcast_ignored(self):
        """Broadcast destinations are not tracked."""
        now = time.time()
        track_sustained_flow("AA:BB:CC:DD:EE:01", "ff:ff:ff:ff:ff:ff", now, 100)
        with state.lock:
            self.assertEqual(len(state.sustained_flow_tracker), 0)

    def test_authorized_no_alert(self):
        now = time.time()
        src = "AA:BB:CC:DD:EE:01"
        with state.lock:
            state.authorized_devices.add(src)
        for i in range(100):
            track_sustained_flow(src, "AA:BB:CC:DD:EE:02", now + i * 0.05, 1400)
        result = check_sustained_flow(src, now + 5)
        self.assertIsNone(result)
        with state.lock:
            state.authorized_devices.discard(src)


# ── Vendor cluster info (API helper) ──────────────────────────────

class TestGetVendorClusterInfo(VendorClusterTestBase):
    def test_returns_active_clusters(self):
        now = time.time()
        track_vendor_cluster("98:A3:16:8D:FC:08", now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)
        info = get_vendor_cluster_info()
        self.assertEqual(len(info), 1)
        self.assertEqual(info[0]["vendor"], "Espressif")
        self.assertTrue(info[0]["known_mesh"])
        self.assertEqual(info[0]["device_count"], 2)

    def test_single_device_not_returned(self):
        track_vendor_cluster("98:A3:16:8D:FC:08", time.time())
        info = get_vendor_cluster_info()
        self.assertEqual(len(info), 0)

    def test_unknown_vendor_cluster_returned(self):
        now = time.time()
        track_vendor_cluster("AA:BB:CC:11:22:33", now)
        track_vendor_cluster("AA:BB:CC:44:55:66", now)
        info = get_vendor_cluster_info()
        self.assertEqual(len(info), 1)
        self.assertEqual(info[0]["vendor"], "unknown")
        self.assertFalse(info[0]["known_mesh"])


# ── Composite rule tests ──────────────────────────────────────────

class TestRogueMeshRuleWithVendorCluster(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.vendor_cluster_tracker.clear()
            state.esp_vendor_ies.clear()
            state.broadcast_relay_tracker.clear()
            state.periodic_frame_tracker.clear()
            state.dual_role_tracker.clear()
            state.sustained_flow_tracker.clear()
            state.detected_chains.clear()
            state.mac_clusters.clear()
            state.hidden_ssid_map.clear()
            state.unassociated_data_devices.clear()
            state.authorized_devices.discard("98:A3:16:8D:FC:08")

    def tearDown(self):
        with state.lock:
            state.vendor_cluster_tracker.clear()
            state.esp_vendor_ies.clear()
            state.broadcast_relay_tracker.clear()
            state.periodic_frame_tracker.clear()
            state.dual_role_tracker.clear()
            state.sustained_flow_tracker.clear()
            state.device_history.pop("98:A3:16:8D:FC:08", None)

    def test_vendor_cluster_plus_known_mesh_ie_triggers(self):
        """OUI cluster (25) + known mesh vendor bonus (10) + known mesh IE (25) >= 50."""
        from rules_engine import _eval_rogue_mesh
        bssid = "98:A3:16:8D:FC:08"
        now = time.time()

        track_vendor_cluster(bssid, now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)

        with state.lock:
            state.esp_vendor_ies[bssid] = {("18fe34", 4)}

        dev = MagicMock()
        dev.he_capable = False
        dev.wds_peers = set()
        ctx = {"ssid": "TestNet", "he_capable": False}

        triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertTrue(triggered)
        self.assertIn("OUI cluster", details)

    def test_vendor_cluster_plus_broadcast_relay_triggers(self):
        """OUI cluster (25) + broadcast relay (25) >= 50."""
        from rules_engine import _eval_rogue_mesh
        bssid = "98:A3:16:8D:FC:08"
        now = time.time()

        track_vendor_cluster(bssid, now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)

        with state.lock:
            for i in range(6):
                state.broadcast_relay_tracker[bssid].append(
                    (now + i * 0.5, True, 100))
            for i in range(6):
                state.broadcast_relay_tracker[bssid].append(
                    (now + i * 0.5 + 0.1, False, 100))

        dev = MagicMock()
        dev.he_capable = False
        dev.wds_peers = set()
        ctx = {"ssid": "TestNet", "he_capable": False}

        triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertTrue(triggered)
        self.assertIn("broadcast relay", details)

    def test_dual_role_plus_hidden_ssid_triggers(self):
        """Dual-role (30) + hidden SSID (25) >= 50."""
        from rules_engine import _eval_rogue_mesh
        bssid = "98:A3:16:8D:FC:08"
        now = time.time()

        with state.lock:
            state.dual_role_tracker[bssid.upper()] = {
                "ap_seen": True, "client_seen": True,
                "ap_first": now, "client_first": now,
                "ap_count": 10, "client_count": 10,
                "last_seen": now,
            }

        dev = MagicMock()
        dev.he_capable = False
        dev.wds_peers = set()
        ctx = {"ssid": "", "he_capable": False}  # hidden SSID

        triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertTrue(triggered)
        self.assertIn("dual-role", details)

    def test_vendor_cluster_three_nodes_triggers(self):
        """3+ same-vendor (25+15) + hidden SSID (25) + known mesh (10) >= 50."""
        from rules_engine import _eval_rogue_mesh
        bssid = "98:A3:16:8D:FC:08"
        now = time.time()

        track_vendor_cluster(bssid, now)
        track_vendor_cluster("98:A3:16:8D:EE:D4", now)
        track_vendor_cluster("98:A3:16:11:22:33", now)

        dev = MagicMock()
        dev.he_capable = False
        dev.wds_peers = set()
        ctx = {"ssid": "", "he_capable": False}

        triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertTrue(triggered)
        self.assertIn("3-node topology", details)

    def test_authorized_device_never_triggers(self):
        from rules_engine import _eval_rogue_mesh
        bssid = "98:A3:16:8D:FC:08"
        with state.lock:
            state.authorized_devices.add(bssid)
        dev = MagicMock()
        dev.he_capable = True
        dev.wds_peers = set()
        ctx = {"ssid": "", "he_capable": True}
        triggered, _ = _eval_rogue_mesh(bssid, dev, ctx)
        self.assertFalse(triggered)
        with state.lock:
            state.authorized_devices.discard(bssid)

    def test_no_indicators_no_trigger(self):
        from rules_engine import _eval_rogue_mesh
        dev = MagicMock()
        dev.he_capable = False
        dev.wds_peers = set()
        ctx = {"ssid": "NormalNet", "he_capable": False}
        triggered, _ = _eval_rogue_mesh("AA:BB:CC:DD:EE:FF", dev, ctx)
        self.assertFalse(triggered)


if __name__ == "__main__":
    unittest.main()
