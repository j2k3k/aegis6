import time, unittest
from unittest.mock import MagicMock, patch

from state import state
from detection.mesh import (
    _is_authorized_inline, check_mesh_beacon, check_mesh_action_frame,
    _get_oui_prefix, is_known_mesh_oui, track_vendor_cluster, check_vendor_cluster,
    track_broadcast_relay, check_broadcast_relay_pattern, check_mesh_vendor_ie,
    check_coordinated_heartbeat, track_periodic_frame, track_dual_role,
    check_dual_role_device, check_ie_fingerprint_mesh, track_new_ap,
    check_multi_channel_mesh, track_frame_size, check_frame_size_bimodal,
    detect_easymesh_ie, build_mesh_clusters, eval_external_mesh, eval_suspicious_mesh,
    check_rssi_spatial_consistency, _EASYMESH_OUI, _EASYMESH_MULTIAP_TYPE,
)


class T(unittest.TestCase):
    def setUp(self):
        with state.lock:
            self.s = {k: (dict if isinstance(getattr(state, k), dict) else set)(getattr(state, k))
                     for k in ["authorized_devices", "mesh_beacons", "mesh_action_sources",
                              "vendor_cluster_tracker", "broadcast_relay_tracker", "dual_role_tracker",
                              "esp_vendor_ies", "periodic_frame_tracker", "mac_clusters", "hidden_ssid_map",
                              "new_ap_tracker", "frame_size_tracker", "ssid_bssid_map", "device_history",
                              "mesh_clusters", "ap_rssi_baseline", "beacon_hash_baseline"]}
            for k in self.s:
                getattr(state, k).clear()

    def tearDown(self):
        with state.lock:
            for k, v in self.s.items():
                getattr(state, k).clear()
                getattr(state, k).update(v)

    def _b(self, cfg=False, mid=None):
        p, e = MagicMock(), []
        if cfg:
            x = MagicMock()
            x.ID, x.info = 113, b"\x00" * 7
            e.append(x)
        if mid:
            x = MagicMock()
            x.ID = 114
            x.info = mid if isinstance(mid, bytes) else mid.encode()
            e.append(x)
        for i, x in enumerate(e):
            x.payload = MagicMock()
            x.payload.getlayer = MagicMock(return_value=e[i+1] if i+1 < len(e) else None)
        p.getlayer = MagicMock(return_value=e[0] if e else None)
        return p

    def _v(self, ies):
        p, e = MagicMock(), []
        for o, s in ies:
            x = MagicMock()
            x.ID = 221
            x.info = o + bytes([s])
            e.append(x)
        for i, x in enumerate(e):
            x.payload = MagicMock()
            x.payload.getlayer = MagicMock(return_value=e[i+1] if i+1 < len(e) else None)
        p.getlayer = MagicMock(return_value=e[0] if e else None)
        return p


class TestOUI(T):
    def test_oui_formats(self):
        self.assertEqual(_get_oui_prefix("18:FE:34:AA:BB:CC"), "18:FE:34")
        self.assertEqual(_get_oui_prefix("18-FE-34-AA-BB-CC"), "18:FE:34")
        self.assertEqual(_get_oui_prefix("18:fe:34:aa:bb:cc"), "18:FE:34")
        self.assertEqual(_get_oui_prefix(""), "")

    def test_known_oui(self):
        self.assertTrue(is_known_mesh_oui("18:FE:34"))
        self.assertTrue(is_known_mesh_oui("E7:B0:1A"))
        self.assertFalse(is_known_mesh_oui("AA:BB:CC"))


class TestAuth(T):
    def test_auth_checks(self):
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        self.assertTrue(_is_authorized_inline("AA:BB:CC:DD:EE:FF"))
        self.assertTrue(_is_authorized_inline("aa:bb:cc:dd:ee:ff"))
        self.assertFalse(_is_authorized_inline("XX:XX:XX:XX:XX:XX"))

    def test_auth_la_bit(self):
        with state.lock:
            state.authorized_devices.add("A8:BB:CC:DD:EE:FF")
        self.assertTrue(_is_authorized_inline("AA:BB:CC:DD:EE:FF"))


class TestBeacon(T):
    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_beacon_auth(self, m):
        m.return_value = True
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(check_mesh_beacon("AA:BB:CC:DD:EE:FF", self._b(cfg=True, mid=b"Test")))

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_beacon_unauth(self, m):
        m.return_value = False
        result = check_mesh_beacon("AA:BB:CC:DD:EE:FF", self._b(cfg=True, mid=b"Test"))
        self.assertIsNotNone(result)
        self.assertIn("802.11s mesh beacon", result)

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_beacon_no_cfg(self, m):
        m.return_value = False
        self.assertIsNone(check_mesh_beacon("AA:BB:CC:DD:EE:FF", self._b(cfg=False)))


class TestAction(T):
    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_action_unauth(self, m):
        m.return_value = False
        r = check_mesh_action_frame("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF", 13, time.time())
        self.assertIn("Mesh Path Selection", r)
        r = check_mesh_action_frame("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF", 14, time.time())
        self.assertIn("Multihop", r)
        r = check_mesh_action_frame("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF", 15, time.time())
        self.assertIn("Self-Protected", r)

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_action_other(self, m):
        m.return_value = False
        self.assertIsNone(check_mesh_action_frame("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF", 10, time.time()))


class TestVendor(T):
    def test_vendor_pair(self):
        now = time.time()
        track_vendor_cluster("18:FE:34:AA:BB:CC", now)
        track_vendor_cluster("18:FE:34:DD:EE:FF", now)
        result = check_vendor_cluster("18:FE:34:AA:BB:CC", now)
        self.assertIsNotNone(result)
        self.assertIn("OUI cluster", result)

    def test_vendor_single(self):
        track_vendor_cluster("18:FE:34:AA:BB:CC", time.time())
        result = check_vendor_cluster("18:FE:34:AA:BB:CC", time.time())
        self.assertIsNone(result)

    def test_vendor_auth(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("18:FE:34:AA:BB:CC")
            state.authorized_devices.add("18:FE:34:DD:EE:FF")
        track_vendor_cluster("18:FE:34:AA:BB:CC", now)
        track_vendor_cluster("18:FE:34:DD:EE:FF", now)
        self.assertIsNone(check_vendor_cluster("18:FE:34:AA:BB:CC", now))

    def test_vendor_window(self):
        now = time.time()
        old = now - 400
        track_vendor_cluster("18:FE:34:AA:BB:CC", old)
        track_vendor_cluster("18:FE:34:DD:EE:FF", old)
        self.assertIsNone(check_vendor_cluster("18:FE:34:AA:BB:CC", now))

    def test_vendor_unknown(self):
        now = time.time()
        track_vendor_cluster("AA:BB:CC:AA:BB:CC", now)
        track_vendor_cluster("AA:BB:CC:DD:EE:FF", now)
        result = check_vendor_cluster("AA:BB:CC:AA:BB:CC", now)
        self.assertIsNotNone(result)
        self.assertIn("unknown vendor", result)


class TestRelay(T):
    def test_relay_on(self):
        mac, now = "AA:BB:CC:DD:EE:FF", time.time()
        for i in range(7):
            track_broadcast_relay(mac, now - 60 + i, True, 100)
        for i in range(7):
            track_broadcast_relay(mac, now - 60 + i, False, 1000)
        result = check_broadcast_relay_pattern(mac, now)
        self.assertIsNotNone(result)
        self.assertIn("Broadcast relay pattern", result)

    def test_relay_off(self):
        mac, now = "AA:BB:CC:DD:EE:FF", time.time()
        for i in range(5):
            track_broadcast_relay(mac, now - 30 + i, True, 100)
        self.assertIsNone(check_broadcast_relay_pattern(mac, now))

    def test_relay_auth(self):
        mac, now = "AA:BB:CC:DD:EE:FF", time.time()
        with state.lock:
            state.authorized_devices.add(mac)
        for i in range(7):
            track_broadcast_relay(mac, now - 30 + i, True, 100)
        for i in range(7):
            track_broadcast_relay(mac, now - 30 + i, False, 1000)
        self.assertIsNone(check_broadcast_relay_pattern(mac, now))


class TestDual(T):
    def test_dual_on(self):
        now = time.time()
        for i in range(3):
            track_dual_role("AA:BB:CC:DD:EE:FF", now + i, "ap")
            track_dual_role("AA:BB:CC:DD:EE:FF", now + i, "client")
        result = check_dual_role_device("AA:BB:CC:DD:EE:FF", now)
        self.assertIsNotNone(result)
        self.assertIn("Dual-role device", result)

    def test_dual_off(self):
        now = time.time()
        for i in range(3):
            track_dual_role("AA:BB:CC:DD:EE:FF", now + i, "ap")
        self.assertIsNone(check_dual_role_device("AA:BB:CC:DD:EE:FF", now))
        track_dual_role("AA:BB:CC:DD:EE:FF", now, "client")
        self.assertIsNone(check_dual_role_device("AA:BB:CC:DD:EE:FF", now))

    def test_dual_auth(self):
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        now = time.time()
        for i in range(3):
            track_dual_role("AA:BB:CC:DD:EE:FF", now + i, "ap")
            track_dual_role("AA:BB:CC:DD:EE:FF", now + i, "client")
        self.assertIsNone(check_dual_role_device("AA:BB:CC:DD:EE:FF", now))


class TestIE(T):
    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_ie_esp(self, m):
        m.return_value = False
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:FF", self._v([(b'\xe0\x98\x06', 0x01)]))
        self.assertIsNotNone(result)
        self.assertIn("Known mesh vendor IE", result)

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_ie_none(self, m):
        m.return_value = False
        p = MagicMock()
        p.getlayer = MagicMock(return_value=None)
        self.assertIsNone(check_mesh_vendor_ie("AA:BB:CC:DD:EE:FF", p))

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_ie_shared(self, m):
        m.return_value = False
        with state.lock:
            for i in range(3):
                state.esp_vendor_ies[f"AA:BB:CC:DD:EE:{i:02X}"].add(("aabbcc", 0x42))
        result = check_mesh_vendor_ie("AA:BB:CC:DD:EE:FF", self._v([(b'\xaa\xbb\xcc', 0x42)]))
        self.assertIsNotNone(result)
        self.assertIn("Shared vendor IE", result)


class TestHB(T):
    @patch.dict("detection.mesh.CONFIG", {
        "heartbeat_min_devices": 2, "heartbeat_window": 120, "heartbeat_tolerance": 0.3,
    })
    def test_hb_multi(self):
        now = time.time()
        for j in range(2):
            mac = f"18:FE:34:AA:BB:{j:02X}"
            for i in range(5):
                track_periodic_frame(mac, now - 60 + i * 5, 100)
        result = check_coordinated_heartbeat(now)
        self.assertTrue(any("Coordinated heartbeat" in r for r in result))

    def test_hb_single(self):
        now = time.time()
        for i in range(5):
            track_periodic_frame("18:FE:34:AA:BB:CC", now - 60 + i * 5, 100)
        self.assertEqual(len(check_coordinated_heartbeat(now)), 0)

    def test_hb_few(self):
        now = time.time()
        for j in range(2):
            mac = f"18:FE:34:AA:BB:{j:02X}"
            for i in range(3):
                track_periodic_frame(mac, now - 60 + i * 5, 100)
        self.assertEqual(len(check_coordinated_heartbeat(now)), 0)


class TestFP(T):
    def test_fp_on(self):
        now = time.time()
        with state.lock:
            state.mac_clusters["c"] = {"AA:BB:CC:11:11:11", "AA:BB:CC:22:22:22"}
            state.hidden_ssid_map["AA:BB:CC:11:11:11"] = ""
            state.hidden_ssid_map["AA:BB:CC:22:22:22"] = ""
        result = check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", now)
        self.assertIsNotNone(result)
        self.assertIn("IE fingerprint cluster", result)

    def test_fp_off(self):
        now = time.time()
        with state.lock:
            state.mac_clusters["c"] = {"AA:BB:CC:11:11:11"}
            state.hidden_ssid_map["AA:BB:CC:11:11:11"] = ""
        self.assertIsNone(check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", now))

    def test_fp_auth(self):
        now = time.time()
        with state.lock:
            state.mac_clusters["c"] = {"AA:BB:CC:11:11:11", "AA:BB:CC:22:22:22"}
            state.hidden_ssid_map["AA:BB:CC:11:11:11"] = ""
            state.hidden_ssid_map["AA:BB:CC:22:22:22"] = ""
            state.authorized_devices.add("AA:BB:CC:11:11:11")
            state.authorized_devices.add("AA:BB:CC:22:22:22")
        self.assertIsNone(check_ie_fingerprint_mesh("AA:BB:CC:11:11:11", now))


class TestMC(T):
    def test_mc_on(self):
        now = time.time()
        track_new_ap("AP:01:01:01:01:01", 1, now, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
        track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
        result = check_multi_channel_mesh("AP:01:01:01:01:01", now)
        self.assertIsNotNone(result)
        self.assertIn("Multi-channel", result)

    def test_mc_off(self):
        now = time.time()
        track_new_ap("AP:01:01:01:01:01", 6, now, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
        track_new_ap("AP:03:03:03:03:03", 6, now, True, False)
        self.assertIsNone(check_multi_channel_mesh("AP:01:01:01:01:01", now))

    def test_mc_window(self):
        now = time.time()
        old = now - 400
        track_new_ap("AP:01:01:01:01:01", 1, old, True, False)
        track_new_ap("AP:02:02:02:02:02", 6, old, True, False)
        track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
        self.assertIsNone(check_multi_channel_mesh("AP:03:03:03:03:03", now))


class TestFS(T):
    def test_fs_on(self):
        mac = "AA:BB:CC:DD:EE:FF"
        for _ in range(25):
            track_frame_size(mac, 48)
        for _ in range(25):
            track_frame_size(mac, 1400)
        for _ in range(3):
            track_frame_size(mac, 300)
        result = check_frame_size_bimodal(mac)
        self.assertIsNotNone(result)
        self.assertIn("Bimodal", result)

    def test_fs_off(self):
        mac = "AA:BB:CC:DD:EE:FF"
        for _ in range(60):
            track_frame_size(mac, 1200)
        self.assertIsNone(check_frame_size_bimodal(mac))

    def test_fs_auth(self):
        mac = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.authorized_devices.add(mac)
        for _ in range(25):
            track_frame_size(mac, 48)
        for _ in range(25):
            track_frame_size(mac, 1400)
        for _ in range(3):
            track_frame_size(mac, 300)
        self.assertIsNone(check_frame_size_bimodal(mac))


class TestClust(T):
    def test_clust_auth(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("AP:01:01:01:01:01")
            state.authorized_devices.add("AP:02:02:02:02:02")
            state.ssid_bssid_map["Net"] = {("AP:01:01:01:01:01", "WPA2"), ("AP:02:02:02:02:02", "WPA2")}
        clusters = build_mesh_clusters(now)
        for c in clusters.values():
            if c["ssid"] == "Net":
                self.assertEqual(c["classification"], "authorized")

    def test_clust_ext(self):
        now = time.time()
        with state.lock:
            state.ssid_bssid_map["Net"] = {("AP:01:01:01:01:01", "WPA2"), ("AP:02:02:02:02:02", "WPA2")}
        clusters = build_mesh_clusters(now)
        for c in clusters.values():
            if c["ssid"] == "Net":
                self.assertEqual(c["classification"], "external")

    def test_clust_partial(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("AP:01:01:01:01:01")
            state.ssid_bssid_map["Net"] = {("AP:01:01:01:01:01", "WPA2"), ("AP:02:02:02:02:02", "WPA2")}
        clusters = build_mesh_clusters(now)
        for c in clusters.values():
            if c["ssid"] == "Net":
                self.assertEqual(c["classification"], "partial")

    def test_eval_ext(self):
        now = time.time()
        with state.lock:
            state.ssid_bssid_map["Ext"] = {("AP:01:01:01:01:01", "WPA2"), ("AP:01:01:01:02:02", "WPA2")}
        build_mesh_clusters(now)
        result = eval_external_mesh("AP:01:01:01:01:01", now)
        self.assertIsNotNone(result)
        self.assertIn("External mesh", result)

    def test_eval_sus(self):
        now = time.time()
        with state.lock:
            state.authorized_devices.add("Net:11:22:33:44:55:66")
            state.device_history["Net:11:22:33:44:55:66"] = MagicMock(last_ssid="Known")
            state.ssid_bssid_map["Known"] = {("AP:01:01:01:01:01", "WPA2"), ("AP:01:01:01:02:02", "WPA2")}
        build_mesh_clusters(now)
        result = eval_suspicious_mesh("AP:01:01:01:01:01", now)
        self.assertIsNotNone(result)
        self.assertIn("Suspicious mesh", result)


class TestRSSI(T):
    def test_rssi_near(self):
        now = time.time()
        cid = "Test::AA:BB:CC"
        with state.lock:
            state.mesh_clusters[cid] = {
                "ssid": "Test", "bssids": {"AP:01:01:01:01:01", "AP:02:02:02:02:02"},
                "node_count": 2, "classification": "external", "beacon_hashes": {},
                "unique_hashes": 0, "is_802_11s": False, "is_easymesh": False, "auth_count": 0, "timestamp": now}
            state.ap_rssi_baseline["AP:01:01:01:01:01"] = [-65, -64, -63, -65, -64]
            state.ap_rssi_baseline["AP:02:02:02:02:02"] = [-67, -68, -67, -66, -67]
        result = check_rssi_spatial_consistency(cid)
        self.assertTrue(result["co_located"])
        self.assertLessEqual(result["spread"], 10)

    def test_rssi_far(self):
        now = time.time()
        cid = "Test::AA:BB:CC"
        with state.lock:
            state.mesh_clusters[cid] = {
                "ssid": "Test", "bssids": {"AP:01:01:01:01:01", "AP:02:02:02:02:02"},
                "node_count": 2, "classification": "external", "beacon_hashes": {},
                "unique_hashes": 0, "is_802_11s": False, "is_easymesh": False, "auth_count": 0, "timestamp": now}
            state.ap_rssi_baseline["AP:01:01:01:01:01"] = [-55, -54, -53, -55, -54]
            state.ap_rssi_baseline["AP:02:02:02:02:02"] = [-75, -76, -75, -74, -75]
        result = check_rssi_spatial_consistency(cid)
        self.assertFalse(result["co_located"])
        self.assertGreater(result["spread"], 10)

    def test_rssi_few(self):
        now = time.time()
        cid = "Test::AA:BB:CC"
        with state.lock:
            state.mesh_clusters[cid] = {
                "ssid": "Test", "bssids": {"AP:01:01:01:01:01", "AP:02:02:02:02:02"},
                "node_count": 2, "classification": "external", "beacon_hashes": {},
                "unique_hashes": 0, "is_802_11s": False, "is_easymesh": False, "auth_count": 0, "timestamp": now}
            state.ap_rssi_baseline["AP:01:01:01:01:01"] = [-65, -64]
        self.assertIsNone(check_rssi_spatial_consistency(cid))


class TestEM(T):
    def _em(self, role):
        p = MagicMock()
        e = MagicMock()
        e.ID = 221
        e.info = _EASYMESH_OUI + bytes([_EASYMESH_MULTIAP_TYPE, role])
        e.payload = MagicMock()
        e.payload.getlayer = MagicMock(return_value=None)
        p.getlayer = MagicMock(return_value=e)
        return p

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_em_role(self, m):
        m.return_value = False
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:FF", self._em(0x20))
        self.assertIsNotNone(result)
        self.assertIn("EasyMesh", result)
        self.assertIn("backhaul-STA", result)

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_em_multi(self, m):
        m.return_value = False
        result = detect_easymesh_ie("AA:BB:CC:DD:EE:FF", self._em(0xE0))
        self.assertIsNotNone(result)
        self.assertIn("backhaul-STA", result)
        self.assertIn("backhaul-BSS", result)
        self.assertIn("fronthaul-BSS", result)

    @patch('analysis.mac_utils.is_authorized_or_mesh_sibling')
    def test_em_auth(self, m):
        m.return_value = True
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(detect_easymesh_ie("AA:BB:CC:DD:EE:FF", self._em(0x20)))


if __name__ == "__main__":
    unittest.main()
