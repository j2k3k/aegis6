"""
Tests for rules/eval_anomaly.py — Anomaly and policy detection rules.

Covers: _eval_signal_anomaly, _eval_burst_exfil, _eval_unauthorized_device,
        _eval_rapid_channel_hop, _eval_open_network, _eval_wep_network,
        _eval_unassociated_data, _eval_distributed_burst, _eval_covert_channel,
        _eval_trigger_anomaly, _eval_mac_derand_cluster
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


class EvalAnomalyTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.authorized_devices.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.ssid_bssid_map.clear()
            state.mac_seq_tracker.clear()
            state.mac_bssid_map.clear()
            state.mac_clusters.clear()
            state.unassociated_data_devices.clear()
            state.data_only_devices.clear()
            state.nav_anomaly_hits.clear()
            state.trigger_frame_stats.clear()
            state.ie_fingerprint_to_macs.clear()

    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(
            first_seen=kwargs.get("first_seen", now - 60),
            last_seen=kwargs.get("last_seen", now),
        )
        if "signal_history" in kwargs:
            dev.signal_history = deque(kwargs["signal_history"], maxlen=200)
        if "channels_seen" in kwargs:
            dev.channels_seen = deque(kwargs["channels_seen"], maxlen=50)
        if "ssids_probed" in kwargs:
            dev.ssids_probed = set(kwargs["ssids_probed"])
        for attr in ("security", "vendor", "last_ssid", "he_capable", "mfp_capable",
                     "frame_count", "beacon_seen", "device_class", "device_class_label"):
            if attr in kwargs:
                setattr(dev, attr, kwargs[attr])
        return dev


# ═══════════════════════════════════════════════════════════════════
#  _eval_signal_anomaly
# ═══════════════════════════════════════════════════════════════════

class TestEvalSignalAnomaly(EvalAnomalyTestBase):

    def test_none_dev(self):
        from rules.eval_anomaly import _eval_signal_anomaly
        triggered, _ = _eval_signal_anomaly("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_too_few_samples(self):
        from rules.eval_anomaly import _eval_signal_anomaly
        dev = self._make_dev(signal_history=[-60, -62, -61])
        triggered, _ = _eval_signal_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_normal_variance_no_trigger(self):
        from rules.eval_anomaly import _eval_signal_anomaly
        # Normal indoor signal: std dev ~5 dBm, variance ~25
        signals = [-60 + (i % 10 - 5) for i in range(30)]
        dev = self._make_dev(signal_history=signals)
        triggered, _ = _eval_signal_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_extreme_variance_triggers(self):
        from rules.eval_anomaly import _eval_signal_anomaly
        # Two transmitters: interleaved bimodal RSSI so last-N window sees both
        signals = [(-30 if i % 2 == 0 else -80) for i in range(30)]
        dev = self._make_dev(signal_history=signals)
        triggered, details = _eval_signal_anomaly("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("variance", details.lower())


# ═══════════════════════════════════════════════════════════════════
#  _eval_burst_exfil
# ═══════════════════════════════════════════════════════════════════

class TestEvalBurstExfil(EvalAnomalyTestBase):

    def test_none_dev(self):
        from rules.eval_anomaly import _eval_burst_exfil
        triggered, _ = _eval_burst_exfil("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_no_burst_log(self):
        from rules.eval_anomaly import _eval_burst_exfil
        dev = self._make_dev()
        triggered, _ = _eval_burst_exfil("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_below_threshold(self):
        from rules.eval_anomaly import _eval_burst_exfil
        dev = self._make_dev()
        now = time.time()
        dev.burst_log = [(now - 1, 1000), (now - 2, 1000)]  # 2KB
        triggered, _ = _eval_burst_exfil("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_above_threshold_triggers(self):
        from rules.eval_anomaly import _eval_burst_exfil
        dev = self._make_dev()
        now = time.time()
        # 60MB in 5 seconds → well above 50MB threshold
        dev.burst_log = [(now - i * 0.5, 12_000_000) for i in range(5)]
        triggered, details = _eval_burst_exfil("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("Mbps", details)


# ═══════════════════════════════════════════════════════════════════
#  _eval_unauthorized_device
# ═══════════════════════════════════════════════════════════════════

class TestEvalUnauthorizedDevice(EvalAnomalyTestBase):

    def test_none_dev(self):
        from rules.eval_anomaly import _eval_unauthorized_device
        triggered, _ = _eval_unauthorized_device("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_authorized_device_no_trigger(self):
        from rules.eval_anomaly import _eval_unauthorized_device
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        dev = self._make_dev(first_seen=time.time() - 10)
        triggered, _ = _eval_unauthorized_device("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_new_unauthorized_triggers(self):
        from rules.eval_anomaly import _eval_unauthorized_device
        dev = self._make_dev(first_seen=time.time() - 30)
        triggered, details = _eval_unauthorized_device(
            "AA:BB:CC:DD:EE:FF", dev, {"vendor": "Espressif", "ssid": "EvilNet"}
        )
        self.assertTrue(triggered)
        self.assertIn("Espressif", details)

    def test_old_device_no_trigger(self):
        from rules.eval_anomaly import _eval_unauthorized_device
        dev = self._make_dev(first_seen=time.time() - 120)
        triggered, _ = _eval_unauthorized_device("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_rapid_channel_hop
# ═══════════════════════════════════════════════════════════════════

class TestEvalRapidChannelHop(EvalAnomalyTestBase):

    def test_none_dev(self):
        from rules.eval_anomaly import _eval_rapid_channel_hop
        triggered, _ = _eval_rapid_channel_hop("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_too_few_entries(self):
        from rules.eval_anomaly import _eval_rapid_channel_hop
        dev = self._make_dev()
        dev.channel_history = [(time.time(), 6)]
        triggered, _ = _eval_rapid_channel_hop("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_sustained_hopping_triggers(self):
        from rules.eval_anomaly import _eval_rapid_channel_hop
        dev = self._make_dev()
        now = time.time()
        # 10 unique channels over 15 seconds
        dev.channel_history = [(now - 15 + i * 1.5, i + 1) for i in range(10)]
        triggered, details = _eval_rapid_channel_hop("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertTrue(triggered)
        self.assertIn("channels", details)

    def test_authorized_device_suppressed(self):
        from rules.eval_anomaly import _eval_rapid_channel_hop
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        dev = self._make_dev()
        now = time.time()
        dev.channel_history = [(now - 15 + i * 1.5, i + 1) for i in range(10)]
        triggered, _ = _eval_rapid_channel_hop("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_open_network / _eval_wep_network
# ═══════════════════════════════════════════════════════════════════

class TestEvalOpenNetwork(EvalAnomalyTestBase):

    def test_open_network_triggers(self):
        from rules.eval_anomaly import _eval_open_network
        dev = self._make_dev(first_seen=time.time() - 30)
        triggered, details = _eval_open_network(
            "AA:BB:CC:DD:EE:FF", dev, {"security": "OPEN", "ssid": "FreeWifi"}
        )
        self.assertTrue(triggered)
        self.assertIn("FreeWifi", details)

    def test_open_network_long_lived_suppressed(self):
        from rules.eval_anomaly import _eval_open_network
        dev = self._make_dev(first_seen=time.time() - 3600)
        triggered, _ = _eval_open_network(
            "AA:BB:CC:DD:EE:FF", dev, {"security": "OPEN", "ssid": "HotelWifi"}
        )
        self.assertFalse(triggered)

    def test_authorized_device_suppressed(self):
        from rules.eval_anomaly import _eval_open_network
        with state.lock:
            state.authorized_devices.add("AA:BB:CC:DD:EE:FF")
        dev = self._make_dev(first_seen=time.time() - 10)
        triggered, _ = _eval_open_network(
            "AA:BB:CC:DD:EE:FF", dev, {"security": "OPEN", "ssid": "TestNet"}
        )
        self.assertFalse(triggered)

    def test_wpa2_no_trigger(self):
        from rules.eval_anomaly import _eval_open_network
        dev = self._make_dev()
        triggered, _ = _eval_open_network(
            "AA:BB:CC:DD:EE:FF", dev, {"security": "WPA2", "ssid": "SecureNet"}
        )
        self.assertFalse(triggered)

    def test_dual_bssid_captive_portal_suppressed(self):
        """If another BSSID has same SSID but secured, suppress open alert."""
        from rules.eval_anomaly import _eval_open_network
        with state.lock:
            state.ssid_bssid_map["CaptiveNet"] = {
                ("11:22:33:44:55:66", "WPA2"),
                ("AA:BB:CC:DD:EE:FF", "OPEN"),
            }
        dev = self._make_dev(first_seen=time.time() - 10)
        triggered, _ = _eval_open_network(
            "AA:BB:CC:DD:EE:FF", dev, {"security": "OPEN", "ssid": "CaptiveNet"}
        )
        self.assertFalse(triggered)


class TestEvalWepNetwork(EvalAnomalyTestBase):

    def test_wep_triggers(self):
        from rules.eval_anomaly import _eval_wep_network
        triggered, details = _eval_wep_network(
            "AA:BB:CC:DD:EE:FF", None, {"security": "WEP", "ssid": "OldNet"}
        )
        self.assertTrue(triggered)
        self.assertIn("WEP", details)

    def test_wpa2_no_trigger(self):
        from rules.eval_anomaly import _eval_wep_network
        triggered, _ = _eval_wep_network(
            "AA:BB:CC:DD:EE:FF", None, {"security": "WPA2", "ssid": "SecureNet"}
        )
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_unassociated_data
# ═══════════════════════════════════════════════════════════════════

class TestEvalUnassociatedData(EvalAnomalyTestBase):

    def test_none_dev(self):
        from rules.eval_anomaly import _eval_unassociated_data
        triggered, _ = _eval_unassociated_data("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_not_in_set(self):
        from rules.eval_anomaly import _eval_unassociated_data
        dev = self._make_dev()
        triggered, _ = _eval_unassociated_data("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_triggers_when_data_only(self):
        from rules.eval_anomaly import _eval_unassociated_data
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.unassociated_data_devices.add(bssid)
            state.data_only_devices[bssid] = time.time() - 120
        dev = self._make_dev()
        dev.frame_count = 100
        triggered, details = _eval_unassociated_data(
            bssid, dev, {"vendor": "Espressif"}
        )
        self.assertTrue(triggered)
        self.assertIn("Data-only", details)

    def test_low_frame_count_suppressed(self):
        from rules.eval_anomaly import _eval_unassociated_data
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.unassociated_data_devices.add(bssid)
            state.data_only_devices[bssid] = time.time() - 120
        dev = self._make_dev()
        dev.frame_count = 10  # Below 50 threshold
        triggered, _ = _eval_unassociated_data(bssid, dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_covert_channel
# ═══════════════════════════════════════════════════════════════════

class TestEvalCovertChannel(EvalAnomalyTestBase):

    @patch("analysis.check_sn_gap_pattern", return_value="SN gap pattern detected")
    @patch("analysis.check_beacon_timing_anomaly", return_value="timing jitter +2σ")
    def test_all_three_indicators_triggers(self, mock_timing, mock_sn):
        from rules.eval_anomaly import _eval_covert_channel
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        with state.lock:
            state.nav_anomaly_hits[bssid] = [now - i for i in range(15)]
        dev = self._make_dev()
        triggered, details = _eval_covert_channel(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("Covert channel", details)

    @patch("analysis.check_sn_gap_pattern", return_value=None)
    @patch("analysis.check_beacon_timing_anomaly", return_value="timing jitter")
    def test_two_indicators_no_trigger(self, mock_timing, mock_sn):
        """Timing + NAV = 2 indicators, but need all 3 to fire."""
        from rules.eval_anomaly import _eval_covert_channel
        bssid = "AA:BB:CC:DD:EE:FF"
        # Only 2 NAV hits — below the 10-hit threshold, so NAV won't count
        now = time.time()
        with state.lock:
            state.nav_anomaly_hits[bssid] = [now - i for i in range(3)]
        dev = self._make_dev()
        triggered, _ = _eval_covert_channel(bssid, dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_trigger_anomaly
# ═══════════════════════════════════════════════════════════════════

class TestEvalTriggerAnomaly(EvalAnomalyTestBase):

    def test_too_few_stats(self):
        from rules.eval_anomaly import _eval_trigger_anomaly
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.trigger_frame_stats[bssid] = [
                {"timestamp": time.time(), "trigger_type": 1, "user_count": 5}
            ]
        dev = self._make_dev()
        triggered, _ = _eval_trigger_anomaly(bssid, dev, {})
        self.assertFalse(triggered)

    def test_unusual_trigger_type_fires(self):
        from rules.eval_anomaly import _eval_trigger_anomaly
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        stats = [
            {"timestamp": now - i, "trigger_type": 7, "user_count": 5}
            for i in range(15)
        ]
        with state.lock:
            state.trigger_frame_stats[bssid] = stats
        dev = self._make_dev()
        triggered, details = _eval_trigger_anomaly(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("Unusual trigger", details)

    def test_normal_trigger_types_no_fire(self):
        from rules.eval_anomaly import _eval_trigger_anomaly
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()
        stats = [
            {"timestamp": now - i, "trigger_type": 1, "user_count": 5}
            for i in range(15)
        ]
        with state.lock:
            state.trigger_frame_stats[bssid] = stats
        dev = self._make_dev()
        triggered, _ = _eval_trigger_anomaly(bssid, dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_mac_derand_cluster
# ═══════════════════════════════════════════════════════════════════

class TestEvalMacDerandCluster(EvalAnomalyTestBase):

    def test_not_in_cluster(self):
        from rules.eval_anomaly import _eval_mac_derand_cluster
        dev = self._make_dev()
        triggered, _ = _eval_mac_derand_cluster("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_small_cluster_no_trigger(self):
        from rules.eval_anomaly import _eval_mac_derand_cluster
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            state.mac_clusters["cluster1"] = {"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"}
        dev = self._make_dev()
        triggered, _ = _eval_mac_derand_cluster(bssid, dev, {})
        self.assertFalse(triggered)

    def test_large_cluster_triggers(self):
        from rules.eval_anomaly import _eval_mac_derand_cluster
        bssid = "AA:BB:CC:DD:EE:FF"
        members = {bssid, "11:22:33:44:55:66", "22:33:44:55:66:77",
                   "33:44:55:66:77:88", "44:55:66:77:88:99"}
        with state.lock:
            state.mac_clusters["cluster1"] = members
            state.ie_fingerprint_to_macs["fp1"] = {bssid, "11:22:33:44:55:66"}
        dev = self._make_dev()
        triggered, details = _eval_mac_derand_cluster(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("de-randomization", details)


if __name__ == "__main__":
    unittest.main()
