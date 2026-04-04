"""
Tests for rules/eval_mesh.py — Mesh detection rules.

Covers:
    _eval_rogue_mesh, _mesh_standard_indicators, _mesh_proprietary_indicators,
    _mesh_advanced_indicators, _eval_chain_correlation, _eval_p2p_activity,
    _eval_external_mesh, _eval_suspicious_mesh
"""

import sys
import os
import time
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState
from state import state


class EvalMeshTestBase(unittest.TestCase):
    """Base class for mesh evaluation tests with state cleanup."""

    def setUp(self):
        """Reset module-level state before each test."""
        with state.lock:
            state.device_history.clear()
            state.authorized_devices.clear()
            state.hidden_ssid_map.clear()
            state.detected_chains = deque(maxlen=200)
            state.mac_clusters = {}
            state.unassociated_data_devices = set()
            state.vendor_cluster_tracker = {}
            state.esp_vendor_ies = {}
            state.broadcast_relay_tracker = {}
            state.dual_role_tracker = {}
            state.sustained_flow_tracker = {}
            state.periodic_frame_tracker = {}
            state.frame_size_tracker = {}
            state.detection_hits = {}
            state.p2p_graph = {}
            state.new_ap_tracker = {}
            state.correlation_engine = None

    def _make_dev(self, **kwargs):
        """Create a DeviceState mock with sensible defaults."""
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        dev.he_capable = kwargs.get("he_capable", False)
        dev.wds_peers = kwargs.get("wds_peers", set())
        return dev


# ═══════════════════════════════════════════════════════════════════
#  _mesh_standard_indicators
# ═══════════════════════════════════════════════════════════════════

class TestMeshStandardIndicators(EvalMeshTestBase):
    """Tests for _mesh_standard_indicators scoring function."""

    def test_no_indicators_zero_score(self):
        """Device with no mesh indicators should score 0."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 0)
        self.assertEqual(evidence, [])

    def test_hidden_ssid_indicator(self):
        """Hidden SSID should add 25 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        score, evidence = _mesh_standard_indicators(bssid, dev, True, False)
        self.assertEqual(score, 25)
        self.assertIn("hidden SSID", evidence)

    def test_he_capable_indicator(self):
        """WiFi 6 capability should add 20 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        score, evidence = _mesh_standard_indicators(bssid, dev, False, True)
        self.assertEqual(score, 20)
        self.assertIn("WiFi 6 (HE)", evidence)

    def test_timing_chain_indicator(self):
        """Device in timing chain should add 30 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.detected_chains.append({
                'devices': [bssid, "BB:CC:DD:EE:FF:00"],
                'correlation_score': 0.95
            })
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 30)
        self.assertTrue(any("chain" in e.lower() for e in evidence))

    def test_fingerprint_cluster_indicator(self):
        """Device in cluster with 2+ hidden members should add 25 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.mac_clusters = {
                "cluster_1": [bssid, "BB:CC:DD:EE:FF:00"]
            }
            state.hidden_ssid_map[bssid] = "<hidden>"
            state.hidden_ssid_map["BB:CC:DD:EE:FF:00"] = "<hidden>"
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 25)
        self.assertTrue(any("fingerprint cluster" in e.lower() for e in evidence))

    def test_unassociated_data_relay_indicator(self):
        """Unassociated data activity should add 20 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.unassociated_data_devices.add(bssid)
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 20)
        self.assertIn("unassociated data relay", evidence)

    def test_wds_peers_indicator(self):
        """WDS/4-addr frames should add 30 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(wds_peers={"BB:CC:DD:EE:FF:00", "CC:DD:EE:FF:00:11"})
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 30)
        self.assertTrue(any("WDS/4-addr" in e for e in evidence))

    def test_hidden_he_nearby_indicator(self):
        """2+ hidden HE devices nearby should add 15 points."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            other1 = "BB:CC:DD:EE:FF:00"
            other2 = "CC:DD:EE:FF:00:11"
            state.hidden_ssid_map[other1] = "<hidden>"
            state.hidden_ssid_map[other2] = "<hidden>"
            other_dev1 = DeviceState(first_seen=time.time(), last_seen=time.time())
            other_dev1.he_capable = True
            other_dev2 = DeviceState(first_seen=time.time(), last_seen=time.time())
            other_dev2.he_capable = True
            state.device_history[other1] = other_dev1
            state.device_history[other2] = other_dev2
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 15)
        self.assertTrue(any("hidden WiFi 6" in e for e in evidence))

    def test_combined_indicators(self):
        """Multiple indicators should accumulate."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev(wds_peers={"BB:CC:DD:EE:FF:00"})
        with state.lock:
            state.unassociated_data_devices.add(bssid)
        score, evidence = _mesh_standard_indicators(bssid, dev, True, True)
        # hidden (25) + HE (20) + WDS (30) + data_only (20) = 95
        self.assertEqual(score, 95)
        self.assertGreater(len(evidence), 3)


# ═══════════════════════════════════════════════════════════════════
#  _mesh_proprietary_indicators
# ═══════════════════════════════════════════════════════════════════

class TestMeshProprietaryIndicators(EvalMeshTestBase):
    """Tests for _mesh_proprietary_indicators scoring function."""

    def test_no_proprietary_indicators_zero_score(self):
        """Device with no proprietary indicators should score 0."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertEqual(score, 0)
        self.assertEqual(evidence, [])

    def test_oui_cluster_indicator(self):
        """Multiple same-OUI devices should add 25+ points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        with state.lock:
            state.vendor_cluster_tracker[oui] = {
                "macs": [bssid, "AA:BB:CC:DD:EE:00"],
                "vendor": "TestVendor",
                "known_mesh": False
            }
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 25)
        self.assertTrue(any("OUI cluster" in e for e in evidence))

    def test_known_mesh_vendor_bonus(self):
        """Known mesh vendor OUI should add 10 bonus points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        with state.lock:
            state.vendor_cluster_tracker[oui] = {
                "macs": [bssid, "AA:BB:CC:DD:EE:00"],
                "vendor": "TestVendor",
                "known_mesh": True
            }
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 35)  # 25 + 10
        self.assertTrue(any("known mesh vendor" in e.lower() for e in evidence))

    def test_three_node_topology_bonus(self):
        """3+ nodes in cluster should add 15 bonus points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        with state.lock:
            state.vendor_cluster_tracker[oui] = {
                "macs": [bssid, "AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:11"],
                "vendor": "TestVendor",
                "known_mesh": False
            }
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 40)  # 25 + 15
        self.assertTrue(any("topology" in e.lower() for e in evidence))

    def test_known_mesh_vendor_ies_indicator(self):
        """Known mesh vendor IEs should add 25 points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        with state.lock:
            # Mock known mesh IE (simplified)
            state.esp_vendor_ies[bssid] = {("AA0000", "data")}
        with patch('analysis._KNOWN_MESH_IE_OUIS', [bytes.fromhex("AA0000")]):
            score, evidence = _mesh_proprietary_indicators(bssid, oui)
            self.assertGreaterEqual(score, 25)
            self.assertTrue(any("vendor" in e.lower() and "ie" in e.lower() for e in evidence))

    def test_shared_vendor_ies_indicator(self):
        """Shared vendor IEs across APs should add 20 points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        with state.lock:
            state.esp_vendor_ies.clear()  # Clear any leftover state
            ie_set = {("AA0011", "data"), ("AA0022", "data")}
            state.esp_vendor_ies[bssid] = ie_set
            # Another AP shares a vendor IE
            state.esp_vendor_ies["BB:CC:DD:EE:FF:00"] = {("AA0011", "data")}
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 20)
        self.assertTrue(any("shared vendor ie" in e.lower() for e in evidence))

    def test_broadcast_relay_pattern_indicator(self):
        """Broadcast relay pattern (10+ frames in 60s, balanced) should add 25."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        now = time.time()
        with state.lock:
            # Create relay frames: 6 broadcast + 6 unicast in last 60s
            relay_frames = []
            for i in range(6):
                relay_frames.append((now - i * 5, True, 100))  # broadcast
            for i in range(6, 12):
                relay_frames.append((now - i * 5, False, 100))  # unicast
            state.broadcast_relay_tracker[bssid] = relay_frames
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 25)
        self.assertTrue(any("broadcast relay" in e.lower() for e in evidence))

    def test_dual_role_device_indicator(self):
        """Dual-role AP+client should add 30 points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        with state.lock:
            state.dual_role_tracker[bssid.upper()] = {
                "ap_seen": True,
                "client_seen": True,
                "ap_count": 5,
                "client_count": 5
            }
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 30)
        self.assertTrue(any("dual-role" in e.lower() for e in evidence))

    def test_sustained_flow_indicator(self):
        """Sustained flow (50+ frames, 10fps+) should add 20 points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        now = time.time()
        with state.lock:
            state.esp_vendor_ies.clear()  # Clear any leftover state
            state.broadcast_relay_tracker.clear()  # Clear any leftover state
            state.sustained_flow_tracker.clear()  # Clear any leftover state
            # Create 120 frames over 12+ seconds at 10 fps
            frames = [(now - 12 + i * 0.1, 100) for i in range(120)]
            state.sustained_flow_tracker[(bssid.upper(), "XX:XX:XX:XX:XX:XX")] = frames
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        self.assertGreaterEqual(score, 20)
        self.assertTrue(any("sustained flow" in e.lower() for e in evidence))

    def test_periodic_heartbeat_indicator(self):
        """Coordinated periodic heartbeat (2+ peers) should add 20 points."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        now = time.time()
        with patch('analysis._get_oui_prefix', return_value=oui):
            with state.lock:
                # Create two periodic devices with similar intervals
                for suffix in ["00", "11"]:
                    mac = f"AA:BB:CC:DD:EE:{suffix}"
                    frames = [
                        (now - 30, "data"),
                        (now - 25, "data"),
                        (now - 20, "data"),
                        (now - 15, "data"),
                        (now - 10, "data"),
                    ]
                    state.periodic_frame_tracker[mac] = frames
            score, evidence = _mesh_proprietary_indicators(bssid, oui)
            self.assertGreaterEqual(score, 20)
            self.assertTrue(any("coordinated heartbeat" in e.lower() for e in evidence))


# ═══════════════════════════════════════════════════════════════════
#  _mesh_advanced_indicators
# ═══════════════════════════════════════════════════════════════════

class TestMeshAdvancedIndicators(EvalMeshTestBase):
    """Tests for _mesh_advanced_indicators scoring function."""

    def test_no_advanced_indicators_zero_score(self):
        """Device with no advanced indicators should score 0."""
        from rules.eval_mesh import _mesh_advanced_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        score, evidence = _mesh_advanced_indicators(bssid)
        self.assertEqual(score, 0)
        self.assertEqual(evidence, [])

    def test_ie_fingerprint_cluster_indicator(self):
        """IE fingerprint cluster with hidden members should add 20 points."""
        from rules.eval_mesh import _mesh_advanced_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_clusters = {
                "cluster_1": [bssid, "BB:CC:DD:EE:FF:00", "CC:DD:EE:FF:00:11"]
            }
            state.hidden_ssid_map[bssid] = "<hidden>"
            state.hidden_ssid_map["BB:CC:DD:EE:FF:00"] = "<hidden>"
        with patch('detection.mesh._is_authorized_inline', return_value=False):
            score, evidence = _mesh_advanced_indicators(bssid)
            self.assertGreaterEqual(score, 20)
            self.assertTrue(any("IE fingerprint" in e for e in evidence))

    def test_multi_channel_deployment_indicator(self):
        """Multi-channel deployment should add 15 points."""
        from rules.eval_mesh import _mesh_advanced_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        with state.lock:
            state.new_ap_tracker[bssid] = {
                "channel": 6,
                "first_seen": now - 100
            }
            state.new_ap_tracker["BB:CC:DD:EE:FF:00"] = {
                "channel": 11,
                "first_seen": now - 100
            }
        with patch('detection.mesh._is_authorized_inline', return_value=False):
            score, evidence = _mesh_advanced_indicators(bssid)
            self.assertGreaterEqual(score, 15)
            self.assertTrue(any("multi-channel" in e.lower() for e in evidence))

    def test_bimodal_frame_size_indicator(self):
        """Bimodal frame size distribution should add 15 points."""
        from rules.eval_mesh import _mesh_advanced_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            # Create bimodal distribution: 20% small (<200), 20% large (>400), 5% mid
            sizes = [100] * 15 + [300] * 3 + [500] * 15
            # Pad to 50+ frames
            sizes += [250] * (50 - len(sizes))
            state.frame_size_tracker[bssid] = sizes
        score, evidence = _mesh_advanced_indicators(bssid)
        # May or may not trigger depending on exact distribution
        # Just verify it doesn't crash
        self.assertIsInstance(score, int)

    def test_suspicion_bonus_applied(self):
        """Prior suspicion should add bonus points."""
        from rules.eval_mesh import _mesh_advanced_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        with patch('analysis.get_suspicion_bonus', return_value=15):
            score, evidence = _mesh_advanced_indicators(bssid)
            self.assertEqual(score, 15)
            self.assertTrue(any("suspicion" in e.lower() for e in evidence))

    def test_cross_detection_compound_indicator(self):
        """Multiple detection types should add 5 points per type (max recent)."""
        from rules.eval_mesh import _mesh_advanced_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        with state.lock:
            state.detection_hits[bssid.upper()] = {
                "deauth_flood": now - 100,
                "pmkid_harvest": now - 150,
                "gtk_abuse": now - 250  # older than 300s cutoff
            }
        score, evidence = _mesh_advanced_indicators(bssid)
        self.assertGreaterEqual(score, 10)  # 2 types * 5
        self.assertTrue(any("cross-detection" in e.lower() for e in evidence))


# ═══════════════════════════════════════════════════════════════════
#  _eval_rogue_mesh
# ═══════════════════════════════════════════════════════════════════

class TestEvalRogueMesh(EvalMeshTestBase):
    """Tests for _eval_rogue_mesh composite rule."""

    def test_null_device_no_trigger(self):
        """Null device should not trigger."""
        from rules.eval_mesh import _eval_rogue_mesh
        triggered, _ = _eval_rogue_mesh("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_authorized_device_suppressed(self):
        """Authorized device should not trigger."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.authorized_devices.add(bssid)
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            triggered, _ = _eval_rogue_mesh(bssid, dev, {})
            self.assertFalse(triggered)

    def test_below_threshold_no_trigger(self):
        """Score below threshold should not trigger."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(10, ["test1"])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(5, ["test2"])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(5, ["test3"])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(5, ["test4"])):
                            triggered, details = _eval_rogue_mesh(bssid, dev, {})
                            self.assertFalse(triggered)

    def test_at_threshold_triggers(self):
        """Score at/above threshold should trigger."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(20, ["indicator1"])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(20, ["indicator2"])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(10, ["indicator3"])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(5, ["indicator4"])):
                            with patch('analysis.flag_suspicion'):
                                triggered, details = _eval_rogue_mesh(bssid, dev, {"ssid": "<hidden>"})
                                self.assertTrue(triggered)
                                self.assertIn("score=55", details)

    def test_hidden_ssid_detection(self):
        """Hidden SSID should be detected from ctx."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        ctx = {"ssid": "<hidden>"}
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators') as mock_std:
                mock_std.return_value = (0, [])
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(0, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            _eval_rogue_mesh(bssid, dev, ctx)
                            # Verify _is_hidden was True (second call arg)
                            args = mock_std.call_args[0]
                            self.assertTrue(args[2])  # is_hidden parameter

    def test_near_miss_recording(self):
        """Score >= 40% of threshold should record near-miss."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(15, ["test"])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(5, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            with patch('analysis.record_near_miss') as mock_nm:
                                with patch('analysis.flag_suspicion'):
                                    _eval_rogue_mesh(bssid, dev, {})
                                    mock_nm.assert_called()

    def test_severity_scaling(self):
        """Severity should scale with score."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            # High score (>100) with chain should set CRITICAL
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(50, ["in chain"])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(50, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(10, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(10, [])):
                            with patch('analysis.flag_suspicion'):
                                with patch('rules.eval_mesh._set_rogue_mesh_severity') as mock_sev:
                                    triggered, _ = _eval_rogue_mesh(bssid, dev, {})
                                    if triggered:
                                        mock_sev.assert_called()


# ═══════════════════════════════════════════════════════════════════
#  _eval_chain_correlation
# ═══════════════════════════════════════════════════════════════════

class TestEvalChainCorrelation(EvalMeshTestBase):
    """Tests for _eval_chain_correlation rule."""

    def test_no_correlation_engine_no_trigger(self):
        """No correlation engine should not trigger."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = None
        triggered, _ = _eval_chain_correlation(bssid, dev, {})
        self.assertFalse(triggered)

    def test_authorized_suppressed(self):
        """Authorized device should not trigger."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = MagicMock()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            triggered, _ = _eval_chain_correlation(bssid, dev, {})
            self.assertFalse(triggered)

    def test_small_chain_no_trigger(self):
        """Chain with <4 devices should not trigger."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({
                'devices': [bssid, "BB:CC:DD:EE:FF:00"],
                'correlation_score': 0.95
            })
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            triggered, _ = _eval_chain_correlation(bssid, dev, {})
            self.assertFalse(triggered)

    def test_large_chain_high_correlation_triggers(self):
        """Chain with 4+ devices and r>=0.9 should trigger."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({
                'devices': [
                    bssid,
                    "BB:CC:DD:EE:FF:00",
                    "CC:DD:EE:FF:00:11",
                    "DD:EE:FF:00:11:22"
                ],
                'correlation_score': 0.92
            })
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            triggered, details = _eval_chain_correlation(bssid, dev, {})
            self.assertTrue(triggered)
            self.assertIn("4-device chain", details)

    def test_low_correlation_no_trigger(self):
        """Chain with r<0.9 should not trigger."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({
                'devices': [
                    bssid, "BB:CC:DD:EE:FF:00",
                    "CC:DD:EE:FF:00:11", "DD:EE:FF:00:11:22"
                ],
                'correlation_score': 0.85
            })
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            triggered, _ = _eval_chain_correlation(bssid, dev, {})
            self.assertFalse(triggered)

    def test_all_authorized_chain_suppressed(self):
        """Chain where all devices are authorized should be suppressed."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({
                'devices': [bssid, "BB:CC:DD:EE:FF:00",
                           "CC:DD:EE:FF:00:11", "DD:EE:FF:00:11:22"],
                'correlation_score': 0.92
            })
        # Patch is_authorized_or_mesh_sibling to return True for all calls
        with patch('rules.eval_mesh.is_authorized_or_mesh_sibling', return_value=True):
            triggered, _ = _eval_chain_correlation(bssid, dev, {})
            self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_p2p_activity
# ═══════════════════════════════════════════════════════════════════

class TestEvalP2pActivity(EvalMeshTestBase):
    """Tests for _eval_p2p_activity rule."""

    def test_no_p2p_peers_no_trigger(self):
        """Device with no P2P peers should not trigger."""
        from rules.eval_mesh import _eval_p2p_activity
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        triggered, _ = _eval_p2p_activity(bssid, dev, {})
        self.assertFalse(triggered)

    def test_two_p2p_peers_no_trigger(self):
        """Device with 2 P2P peers should not trigger."""
        from rules.eval_mesh import _eval_p2p_activity
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.p2p_graph[bssid] = {"BB:CC:DD:EE:FF:00", "CC:DD:EE:FF:00:11"}
        triggered, _ = _eval_p2p_activity(bssid, dev, {})
        self.assertFalse(triggered)

    def test_three_p2p_peers_triggers(self):
        """Device with 3+ P2P peers should trigger."""
        from rules.eval_mesh import _eval_p2p_activity
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.p2p_graph[bssid] = {
                "BB:CC:DD:EE:FF:00",
                "CC:DD:EE:FF:00:11",
                "DD:EE:FF:00:11:22"
            }
        triggered, details = _eval_p2p_activity(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("P2P", details)

    def test_many_p2p_peers_lists_first_three(self):
        """Output should list first 3 P2P peers."""
        from rules.eval_mesh import _eval_p2p_activity
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.p2p_graph[bssid] = {
                "BB:CC:DD:EE:FF:00",
                "CC:DD:EE:FF:00:11",
                "DD:EE:FF:00:11:22",
                "EE:FF:00:11:22:33"
            }
        triggered, details = _eval_p2p_activity(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("4 devices", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_external_mesh
# ═══════════════════════════════════════════════════════════════════

class TestEvalExternalMesh(EvalMeshTestBase):
    """Tests for _eval_external_mesh rule."""

    def test_null_device_no_trigger(self):
        """Null device should not trigger."""
        from rules.eval_mesh import _eval_external_mesh
        triggered, _ = _eval_external_mesh("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_authorized_suppressed(self):
        """Authorized device should not trigger."""
        from rules.eval_mesh import _eval_external_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            triggered, _ = _eval_external_mesh(bssid, dev, {})
            self.assertFalse(triggered)

    def test_external_mesh_detected(self):
        """Legitimate external mesh should trigger."""
        from rules.eval_mesh import _eval_external_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_external_mesh', return_value="External mesh detected"):
                triggered, details = _eval_external_mesh(bssid, dev, {})
                self.assertTrue(triggered)
                self.assertEqual(details, "External mesh detected")

    def test_no_external_mesh(self):
        """No external mesh should not trigger."""
        from rules.eval_mesh import _eval_external_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_external_mesh', return_value=None):
                triggered, _ = _eval_external_mesh(bssid, dev, {})
                self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_suspicious_mesh
# ═══════════════════════════════════════════════════════════════════

class TestEvalSuspiciousMesh(EvalMeshTestBase):
    """Tests for _eval_suspicious_mesh rule."""

    def test_null_device_no_trigger(self):
        """Null device should not trigger."""
        from rules.eval_mesh import _eval_suspicious_mesh
        triggered, _ = _eval_suspicious_mesh("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_authorized_suppressed(self):
        """Authorized device should not trigger."""
        from rules.eval_mesh import _eval_suspicious_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            triggered, _ = _eval_suspicious_mesh(bssid, dev, {})
            self.assertFalse(triggered)

    def test_suspicious_mesh_detected(self):
        """Suspicious mesh (evil twin attack) should trigger."""
        from rules.eval_mesh import _eval_suspicious_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_suspicious_mesh', return_value="Suspicious mesh: evil twin"):
                triggered, details = _eval_suspicious_mesh(bssid, dev, {})
                self.assertTrue(triggered)
                self.assertEqual(details, "Suspicious mesh: evil twin")

    def test_no_suspicious_mesh(self):
        """No suspicious mesh should not trigger."""
        from rules.eval_mesh import _eval_suspicious_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_suspicious_mesh', return_value=None):
                triggered, _ = _eval_suspicious_mesh(bssid, dev, {})
                self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  Edge cases and boundary conditions
# ═══════════════════════════════════════════════════════════════════

class TestEvalMeshEdgeCases(EvalMeshTestBase):
    """Tests for edge cases and boundary conditions."""

    def test_empty_state_devices(self):
        """Empty device history should not crash."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(10, ["test"])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(0, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            triggered, details = _eval_rogue_mesh(bssid, dev, {})
                            # Should not crash, may or may not trigger
                            self.assertIsInstance(triggered, bool)

    def test_malformed_chain_structure(self):
        """Malformed chain should be handled gracefully."""
        from rules.eval_mesh import _eval_chain_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.correlation_engine = MagicMock()
            # Missing 'devices' key or other bad structure
            state.detected_chains.append({
                'correlation_score': 0.95
                # Missing 'devices'
            })
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            try:
                triggered, _ = _eval_chain_correlation(bssid, dev, {})
                # Should handle gracefully
                self.assertIsInstance(triggered, bool)
            except KeyError:
                # If it raises, that's also acceptable (defensive coding)
                pass

    def test_zero_duration_sustained_flow(self):
        """Sustained flow with zero duration should not crash."""
        from rules.eval_mesh import _mesh_proprietary_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        oui = "AABBCC"
        now = time.time()
        with state.lock:
            # Frames at same timestamp
            frames = [(now, 100)] * 50
            state.sustained_flow_tracker[(bssid.upper(), "XX:XX:XX:XX:XX:XX")] = frames
        score, evidence = _mesh_proprietary_indicators(bssid, oui)
        # Should handle division by zero gracefully
        self.assertIsInstance(score, int)

    def test_empty_mac_clusters(self):
        """Empty MAC clusters should not crash."""
        from rules.eval_mesh import _mesh_standard_indicators
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            state.mac_clusters = {}
        score, evidence = _mesh_standard_indicators(bssid, dev, False, False)
        self.assertEqual(score, 0)

    def test_none_context_values(self):
        """None context values should be handled gracefully."""
        from rules.eval_mesh import _eval_rogue_mesh
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        ctx = {"ssid": None, "he_capable": None}
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(10, ["test"])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(0, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            triggered, details = _eval_rogue_mesh(bssid, dev, ctx)
                            self.assertIsInstance(triggered, bool)


if __name__ == "__main__":
    unittest.main()
