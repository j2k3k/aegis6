"""
Tests for aegis6.state_eviction — TTL-based state eviction.
"""

import time
import unittest
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState, BLEDevice
from state_eviction import evict_stale_state, _evict_dict_deques, _evict_deque_entries, DEFAULT_TTLS


class EvictionTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.mac_seq_tracker.clear()
            state.mac_bssid_map.clear()
            state.tods_burst_tracker.clear()
            state.ap_broadcast_rate.clear()
            state.broadcast_reflection_tracker.clear()
            state.ble_devices.clear()
            state.gateway_to_ds_events.clear()


class TestEvictDequeEntries(unittest.TestCase):
    def test_removes_old_entries(self):
        d = deque([1.0, 2.0, 3.0, 10.0, 20.0])
        _evict_deque_entries(d, 5.0)
        self.assertEqual(list(d), [10.0, 20.0])

    def test_empty_deque(self):
        d = deque()
        _evict_deque_entries(d, 5.0)
        self.assertEqual(len(d), 0)

    def test_nothing_to_evict(self):
        d = deque([10.0, 20.0])
        _evict_deque_entries(d, 5.0)
        self.assertEqual(len(d), 2)


class TestEvictDictDeques(unittest.TestCase):
    def test_removes_stale_keys(self):
        collection = {
            "a": deque([1.0, 2.0]),
            "b": deque([100.0, 200.0]),
        }
        removed = _evict_dict_deques(collection, 50.0)
        self.assertEqual(removed, 1)
        self.assertNotIn("a", collection)
        self.assertIn("b", collection)

    def test_trims_entries_within_key(self):
        collection = {"x": deque([1.0, 2.0, 100.0, 200.0])}
        _evict_dict_deques(collection, 50.0)
        self.assertEqual(list(collection["x"]), [100.0, 200.0])

    def test_empty_collection(self):
        collection = {}
        removed = _evict_dict_deques(collection, 50.0)
        self.assertEqual(removed, 0)


class TestEvictDeviceHistory(EvictionTestBase):
    def test_evicts_stale_devices(self):
        now = time.time()
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:01"] = DeviceState(
                first_seen=now - 7200, last_seen=now - 7200)
            state.device_history["AA:BB:CC:DD:EE:02"] = DeviceState(
                first_seen=now - 10, last_seen=now - 10)

        counts = evict_stale_state()
        self.assertEqual(counts["device_history"], 1)
        self.assertNotIn("AA:BB:CC:DD:EE:01", state.device_history)
        self.assertIn("AA:BB:CC:DD:EE:02", state.device_history)

    def test_preserves_deauth_prefixed(self):
        now = time.time()
        with state.lock:
            state.device_history["deauth_old"] = DeviceState(
                first_seen=now - 7200, last_seen=now - 7200)

        counts = evict_stale_state()
        self.assertEqual(counts["device_history"], 0)
        self.assertIn("deauth_old", state.device_history)

    def test_no_eviction_when_all_fresh(self):
        now = time.time()
        with state.lock:
            state.device_history["fresh1"] = DeviceState(
                first_seen=now, last_seen=now)

        counts = evict_stale_state()
        self.assertEqual(counts["device_history"], 0)


class TestEvictMacSeqTracker(EvictionTestBase):
    def test_evicts_stale_trackers(self):
        now = time.time()
        with state.lock:
            state.mac_seq_tracker["AA:BB:CC:DD:EE:01"] = {
                "last_seq": 100, "last_time": now - 1200}
            state.mac_seq_tracker["AA:BB:CC:DD:EE:02"] = {
                "last_seq": 200, "last_time": now - 10}

        counts = evict_stale_state()
        self.assertEqual(counts["mac_seq_tracker"], 1)
        self.assertNotIn("AA:BB:CC:DD:EE:01", state.mac_seq_tracker)


class TestEvictMacBssidMap(EvictionTestBase):
    def test_evicts_orphaned_entries(self):
        """mac_bssid_map entries with no corresponding seq tracker are evicted."""
        with state.lock:
            state.mac_bssid_map["orphan"] = {"AP1"}
            state.mac_seq_tracker["tracked"] = {"last_time": time.time()}
            state.mac_bssid_map["tracked"] = {"AP2"}

        counts = evict_stale_state()
        self.assertEqual(counts["mac_bssid_map"], 1)
        self.assertNotIn("orphan", state.mac_bssid_map)
        self.assertIn("tracked", state.mac_bssid_map)


class TestEvictBurstTrackers(EvictionTestBase):
    def test_evicts_stale_bursts(self):
        now = time.time()
        with state.lock:
            state.tods_burst_tracker["old_mac"] = deque([now - 600, now - 500])
            state.tods_burst_tracker["new_mac"] = deque([now - 1, now])

        counts = evict_stale_state()
        self.assertEqual(counts["tods_burst_tracker"], 1)
        self.assertNotIn("old_mac", state.tods_burst_tracker)
        self.assertIn("new_mac", state.tods_burst_tracker)


class TestEvictBroadcastRate(EvictionTestBase):
    def test_evicts_stale_rate_entries(self):
        now = time.time()
        with state.lock:
            state.ap_broadcast_rate["old_ap"] = deque([now - 600])
            state.ap_broadcast_rate["new_ap"] = deque([now])

        counts = evict_stale_state()
        self.assertEqual(counts["ap_broadcast_rate"], 1)


class TestEvictBLEDevices(EvictionTestBase):
    def test_evicts_stale_ble(self):
        now = time.time()
        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:01"] = BLEDevice(
                mac="AA:BB:CC:DD:EE:01", name="Old", rssi=-70,
                vendor="", first_seen=now - 7200, last_seen=now - 7200)
            state.ble_devices["AA:BB:CC:DD:EE:02"] = BLEDevice(
                mac="AA:BB:CC:DD:EE:02", name="New", rssi=-60,
                vendor="", first_seen=now, last_seen=now)

        counts = evict_stale_state()
        self.assertEqual(counts["ble_devices"], 1)
        self.assertNotIn("AA:BB:CC:DD:EE:01", state.ble_devices)
        self.assertIn("AA:BB:CC:DD:EE:02", state.ble_devices)


class TestEvictGatewayEvents(EvictionTestBase):
    def test_trims_old_events(self):
        now = time.time()
        with state.lock:
            for t in [now - 300, now - 200, now - 10, now]:
                state.gateway_to_ds_events.append({"timestamp": t})

        evict_stale_state()
        # Events older than 120s should be trimmed
        remaining = list(state.gateway_to_ds_events)
        for evt in remaining:
            self.assertGreater(evt["timestamp"], now - 121)


class TestEvictFullPass(EvictionTestBase):
    def test_full_eviction_returns_counts(self):
        counts = evict_stale_state()
        self.assertIsInstance(counts, dict)
        for key in ["device_history", "mac_seq_tracker", "mac_bssid_map",
                     "tods_burst_tracker", "ap_broadcast_rate",
                     "broadcast_reflection_tracker", "ble_devices"]:
            self.assertIn(key, counts)

    def test_mixed_stale_and_fresh(self):
        now = time.time()
        with state.lock:
            # Stale device
            state.device_history["stale"] = DeviceState(
                first_seen=now - 7200, last_seen=now - 7200)
            # Fresh device
            state.device_history["fresh"] = DeviceState(
                first_seen=now, last_seen=now)
            # Stale BLE
            state.ble_devices["stale_ble"] = BLEDevice(
                mac="stale_ble", name="X", rssi=-90,
                vendor="", first_seen=now - 7200, last_seen=now - 7200)
            # Fresh burst tracker
            state.tods_burst_tracker["fresh_burst"] = deque([now])

        counts = evict_stale_state()
        self.assertEqual(counts["device_history"], 1)
        self.assertEqual(counts["ble_devices"], 1)
        self.assertIn("fresh", state.device_history)
        self.assertIn("fresh_burst", state.tods_burst_tracker)


class TestDefaultTTLs(unittest.TestCase):
    def test_all_ttls_positive(self):
        for key, ttl in DEFAULT_TTLS.items():
            self.assertGreater(ttl, 0, f"{key} TTL should be positive")

    def test_expected_keys(self):
        expected = {"device_history", "mac_seq_tracker", "mac_bssid_map",
                    "tods_burst_tracker", "ap_broadcast_rate",
                    "ap_rssi_baseline", "broadcast_reflection_tracker",
                    "probe_tracker", "ble_devices"}
        self.assertEqual(set(DEFAULT_TTLS.keys()), expected)


if __name__ == "__main__":
    unittest.main()
