"""
Tests for rules/eval_attack.py — Active attack detection rules.

Covers: _eval_deauth_flood, _eval_pmkid_harvest, _eval_gtk_abuse,
        _eval_port_stealing, _eval_gateway_bounce, _eval_broadcast_reflection,
        _eval_mac_spoofing, _eval_mesh_beacon
"""

import sys
import os
import time
import unittest
from collections import deque

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState, AlertRecord
from state import state


class EvalAttackTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.authorized_devices.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.mac_seq_tracker.clear()
            state.mac_bssid_map.clear()
            state.ssid_bssid_map.clear()
            state.ap_broadcast_rate.clear()
            state.ap_broadcast_baseline.clear()
            state.broadcast_reflection_tracker.clear()
            state.mesh_beacons.clear()
            state.mesh_action_sources.clear()
            state.known_gateways.clear()
            state.pmkid_attempts.clear()

    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        if "times" in kwargs:
            dev.times = kwargs["times"]
        return dev


# ═══════════════════════════════════════════════════════════════════
#  _eval_deauth_flood
# ═══════════════════════════════════════════════════════════════════

class TestEvalDeauthFlood(EvalAttackTestBase):

    def test_no_deauth_device(self):
        from rules.eval_attack import _eval_deauth_flood
        dev = self._make_dev()
        triggered, _ = _eval_deauth_flood("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_below_threshold(self):
        from rules.eval_attack import _eval_deauth_flood
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        deauth_dev = DeviceState(first_seen=now - 10, last_seen=now)
        deauth_dev.times = [now - i for i in range(5)]
        with state.lock:
            state.device_history[f"deauth_{bssid}"] = deauth_dev
        dev = self._make_dev()
        triggered, _ = _eval_deauth_flood(bssid, dev, {})
        self.assertFalse(triggered)

    def test_above_threshold_triggers(self):
        from rules.eval_attack import _eval_deauth_flood
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        deauth_dev = DeviceState(first_seen=now - 10, last_seen=now)
        # CONFIG: window=10s, threshold=50 → need 50+ deauths in 10s
        deauth_dev.times = [now - i * 0.1 for i in range(60)]
        with state.lock:
            state.device_history[f"deauth_{bssid}"] = deauth_dev
        dev = self._make_dev()
        triggered, details = _eval_deauth_flood(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("deauths", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_pmkid_harvest
# ═══════════════════════════════════════════════════════════════════

class TestEvalPmkidHarvest(EvalAttackTestBase):

    def test_low_attempts_no_trigger(self):
        from rules.eval_attack import _eval_pmkid_harvest
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.pmkid_attempts[bssid] = 2
        dev = self._make_dev()
        triggered, _ = _eval_pmkid_harvest(bssid, dev, {})
        self.assertFalse(triggered)

    def test_high_attempts_triggers(self):
        from rules.eval_attack import _eval_pmkid_harvest
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.pmkid_attempts[bssid] = 10
        dev = self._make_dev()
        triggered, details = _eval_pmkid_harvest(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("PMKID", details)

    def test_sweep_pattern_triggers(self):
        from rules.eval_attack import _eval_pmkid_harvest
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        state.pmkid_sweep_tracker = {
            "CC:DD:EE:FF:00:11": {
                bssid: [now - 5],
                "11:22:33:44:55:66": [now - 3],
                "22:33:44:55:66:77": [now - 1],
            }
        }
        dev = self._make_dev()
        triggered, details = _eval_pmkid_harvest(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("sweep", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_gtk_abuse
# ═══════════════════════════════════════════════════════════════════

class TestEvalGtkAbuse(EvalAttackTestBase):

    def test_authorized_suppressed(self):
        from rules.eval_attack import _eval_gtk_abuse
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.authorized_devices.add(bssid)
        dev = self._make_dev()
        triggered, _ = _eval_gtk_abuse(bssid, dev, {})
        self.assertFalse(triggered)

    def test_no_rate_history(self):
        from rules.eval_attack import _eval_gtk_abuse
        dev = self._make_dev()
        triggered, _ = _eval_gtk_abuse("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_broadcast_burst_triggers(self):
        from rules.eval_attack import _eval_gtk_abuse
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        # 150 broadcast frames in last 5s (above floor of 100)
        rate = [now - i * 0.03 for i in range(150)]
        # Plus older baseline (~10 per 5s)
        rate += [now - 10 - i * 0.5 for i in range(50)]
        with state.lock:
            state.ap_broadcast_rate[bssid] = rate
        dev = self._make_dev()
        triggered, details = _eval_gtk_abuse(bssid, dev, {"ssid": ""})
        self.assertTrue(triggered)
        self.assertIn("Broadcast burst", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_port_stealing
# ═══════════════════════════════════════════════════════════════════

class TestEvalPortStealing(EvalAttackTestBase):

    def test_single_bssid_no_trigger(self):
        from rules.eval_attack import _eval_port_stealing
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_bssid_map[bssid] = {"AP1"}
        dev = self._make_dev()
        triggered, _ = _eval_port_stealing(bssid, dev, {})
        self.assertFalse(triggered)

    def test_three_bssids_with_sn_anomalies_triggers(self):
        from rules.eval_attack import _eval_port_stealing
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_bssid_map[bssid] = {"AP1", "AP2", "AP3"}
            state.mac_seq_tracker[bssid] = {"anomalies": 20}
        dev = self._make_dev()
        triggered, details = _eval_port_stealing(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("3 BSSIDs", details)

    def test_three_bssids_low_anomalies_no_trigger(self):
        from rules.eval_attack import _eval_port_stealing
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_bssid_map[bssid] = {"AP1", "AP2", "AP3"}
            state.mac_seq_tracker[bssid] = {"anomalies": 1}  # below CONFIG threshold (3)
        dev = self._make_dev()
        triggered, _ = _eval_port_stealing(bssid, dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_gateway_bounce
# ═══════════════════════════════════════════════════════════════════

class TestEvalGatewayBounce(EvalAttackTestBase):

    def test_no_gateways(self):
        from rules.eval_attack import _eval_gateway_bounce
        dev = self._make_dev()
        triggered, _ = _eval_gateway_bounce("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_two_recent_bounces_triggers(self):
        from rules.eval_attack import _eval_gateway_bounce
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        with state.lock:
            state.known_gateways.add("GW:GW:GW:GW:GW:GW")
            for i in range(3):
                alert = AlertRecord(
                    timestamp=now - i * 10,
                    bssid=bssid, anomaly_type="GATEWAY_BOUNCE",
                    severity="high", details="bounce",
                )
                state.recent_alerts.append(alert)
        dev = self._make_dev()
        triggered, details = _eval_gateway_bounce(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("gateway bounce", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_broadcast_reflection
# ═══════════════════════════════════════════════════════════════════

class TestEvalBroadcastReflection(EvalAttackTestBase):

    def test_no_tracker_data(self):
        from rules.eval_attack import _eval_broadcast_reflection
        dev = self._make_dev()
        triggered, _ = _eval_broadcast_reflection("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_above_threshold_triggers(self):
        from rules.eval_attack import _eval_broadcast_reflection
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        with state.lock:
            state.broadcast_reflection_tracker[bssid] = [now - i for i in range(20)]
        dev = self._make_dev()
        triggered, details = _eval_broadcast_reflection(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("broadcast reflection", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_mac_spoofing
# ═══════════════════════════════════════════════════════════════════

class TestEvalMacSpoofing(EvalAttackTestBase):

    def test_no_anomalies(self):
        from rules.eval_attack import _eval_mac_spoofing
        dev = self._make_dev()
        triggered, _ = _eval_mac_spoofing("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_two_indicators_triggers(self):
        from rules.eval_attack import _eval_mac_spoofing
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_seq_tracker[bssid] = {"anomalies": 10, "rssi_jumps": 15}
            state.mac_bssid_map[bssid] = {"AP1", "AP2"}
        dev = self._make_dev()
        triggered, details = _eval_mac_spoofing(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("MAC spoofing", details)

    def test_single_indicator_no_trigger(self):
        from rules.eval_attack import _eval_mac_spoofing
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_seq_tracker[bssid] = {"anomalies": 10, "rssi_jumps": 2}
        dev = self._make_dev()
        triggered, _ = _eval_mac_spoofing(bssid, dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_mesh_beacon
# ═══════════════════════════════════════════════════════════════════

class TestEvalMeshBeacon(EvalAttackTestBase):

    def setUp(self):
        super().setUp()
        # Clear module-level cooldown hash to prevent cross-test suppression
        import rules.eval_attack as ea
        ea._mesh_cluster_hashes.clear()

    def test_no_mesh_info(self):
        from rules.eval_attack import _eval_mesh_beacon
        dev = self._make_dev()
        triggered, _ = _eval_mesh_beacon("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_authorized_suppressed(self):
        from rules.eval_attack import _eval_mesh_beacon
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.authorized_devices.add(bssid)
            state.mesh_beacons[bssid] = {"mesh_id": "rogue_mesh"}
        dev = self._make_dev()
        triggered, _ = _eval_mesh_beacon(bssid, dev, {})
        self.assertFalse(triggered)

    def test_mesh_beacon_triggers(self):
        from rules.eval_attack import _eval_mesh_beacon
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mesh_beacons[bssid] = {"mesh_id": "rogue_mesh", "hidden": False}
        dev = self._make_dev()
        triggered, details = _eval_mesh_beacon(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("mesh", details.lower())

    def test_hidden_mesh_beacon(self):
        from rules.eval_attack import _eval_mesh_beacon
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mesh_beacons[bssid] = {"mesh_id": "", "hidden": True}
        dev = self._make_dev()
        triggered, details = _eval_mesh_beacon(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("hidden", details)

    def test_mesh_action_frames(self):
        from rules.eval_attack import _eval_mesh_beacon
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mesh_action_sources[bssid] = {13, 15}
        dev = self._make_dev()
        triggered, details = _eval_mesh_beacon(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("action frames", details)


if __name__ == "__main__":
    unittest.main()
