"""Test Suite for State Scaling and Pruning — Finding #9"""

import time
import pytest
from models import DeviceState


class TestPruneCoreScaling:
    def test_prune_core_reduces_device_count(self):
        from state import state
        now = time.time()
        for i in range(10000):
            mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
            dev = DeviceState(first_seen=now - 7200, last_seen=now - 7200)
            with state.lock:
                state.device_history[mac] = dev

        with state.lock:
            assert len(state.device_history) == 10000
            pruned = state.prune_core(now, max_device_age=3600)

        with state.lock:
            assert len(state.device_history) == 0
            assert pruned == 10000

    def test_prune_core_preserves_recent_devices(self):
        from state import state
        now = time.time()

        for i in range(5000):
            mac_old = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
            dev_old = DeviceState(first_seen=now - 7200, last_seen=now - 7200)
            with state.lock:
                state.device_history[mac_old] = dev_old

        for i in range(5000):
            mac_new = f"BB:BB:BB:BB:{i//256:02X}:{i%256:02X}"
            dev_new = DeviceState(first_seen=now - 300, last_seen=now - 300)
            with state.lock:
                state.device_history[mac_new] = dev_new

        with state.lock:
            pruned = state.prune_core(now, max_device_age=3600)

        with state.lock:
            assert len(state.device_history) == 5000
            assert pruned == 5000

    def test_prune_core_deauth_entries_separate_threshold(self):
        from state import state
        now = time.time()

        mac = "AA:BB:CC:DD:EE:FF"
        dev_normal = DeviceState(first_seen=now - 7200, last_seen=now - 7200)
        with state.lock:
            state.device_history[mac] = dev_normal
            state.device_history["deauth_" + mac] = DeviceState(
                first_seen=now - 120, last_seen=now - 120
            )

        with state.lock:
            pruned = state.prune_core(now, max_device_age=3600, max_deauth_age=60)

        with state.lock:
            assert pruned == 2


@pytest.mark.parametrize("tracker_name,max_size", [
    ("suspicion_tracker", 5000),
    ("detection_hits", 5000),
    ("vendor_cluster_tracker", 5000),
])
class TestPruneUnboundedSizeCaps:
    def test_prune_unbounded_cap(self, tracker_name, max_size):
        from state import state
        now = time.time()

        with state.lock:
            tracker = getattr(state, tracker_name)
            for i in range(6000):
                if tracker_name == "suspicion_tracker":
                    mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                    tracker[mac] = {"count": 1, "last_flagged": now - i}
                elif tracker_name == "detection_hits":
                    tracker[f"detection_{i}"] = {"timestamp": now - i}
                else:  # vendor_cluster_tracker
                    mac = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
                    tracker[mac] = {"count": 1, "last_seen": now - i}

            assert len(tracker) == 6000
            state.prune_unbounded(max_size=max_size)

        with state.lock:
            assert len(getattr(state, tracker_name)) <= max_size


class TestPruneAirsnitchLargeDict:
    def test_prune_airsnitch_mac_seq_tracker(self):
        from state import state
        now = time.time()

        with state.lock:
            for i in range(2000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.mac_seq_tracker[mac] = {"last_time": now - 1200, "seq": 0}

            assert len(state.mac_seq_tracker) == 2000
            state.prune_airsnitch(now, max_age=600)

        with state.lock:
            assert len(state.mac_seq_tracker) == 0

    def test_prune_airsnitch_mac_bssid_map_orphaned(self):
        from state import state

        with state.lock:
            state.mac_bssid_map["AA:BB:CC:DD:EE:FF"] = {"AP1", "AP2"}
            state.mac_bssid_map["11:22:33:44:55:66"] = {"AP3"}
            assert len(state.mac_bssid_map) == 2

        with state.lock:
            state.prune_airsnitch(time.time(), max_age=600)
            assert len(state.mac_bssid_map) == 0

    def test_prune_airsnitch_mesh_beacons(self):
        from state import state
        now = time.time()

        with state.lock:
            for i in range(1000):
                bssid = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.mesh_beacons[bssid] = {"last_seen": now - 1200, "type": "MESH"}

            state.prune_airsnitch(now, max_age=600)
            assert len(state.mesh_beacons) == 0


class TestMemoryStatsAccuracy:
    def test_memory_stats_reflects_count(self):
        from state import state
        now = time.time()

        with state.lock:
            for i in range(100):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.device_history[mac] = DeviceState(first_seen=now, last_seen=now)

        assert state.memory_stats()["device_history"] == 100

        # Test probe_tracker
        with state.lock:
            for i in range(50):
                mac = f"FF:EE:DD:CC:{i//256:02X}:{i%256:02X}"
                state.probe_tracker[mac] = {"SSID1", "SSID2"}

        assert state.memory_stats()["probe_tracker"] == 50

    def test_memory_stats_post_prune_core_and_unbounded(self):
        from state import state
        now = time.time()

        with state.lock:
            for i in range(500):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                dev = DeviceState(first_seen=now - 7200, last_seen=now - 7200)
                state.device_history[mac] = dev

        assert state.memory_stats()["device_history"] == 500

        with state.lock:
            state.prune_core(now, max_device_age=3600)

        assert state.memory_stats()["device_history"] == 0

        # Test prune_unbounded
        with state.lock:
            for i in range(6000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {"count": 1, "last_flagged": now - i}

        assert state.memory_stats()["suspicion_tracker"] == 6000

        with state.lock:
            state.prune_unbounded(max_size=5000)

        assert state.memory_stats()["suspicion_tracker"] <= 5000


class TestEnforceMemoryBounds:
    def test_enforce_memory_bounds_all_trackers(self):
        from state import state
        now = time.time()

        # Test suspicion_tracker
        with state.lock:
            for i in range(12000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {"count": 1, "last_flagged": now - i}

            state.enforce_memory_bounds()

        with state.lock:
            limit = state._detection.TRACKER_LIMITS.get("suspicion_tracker", 10000)
            assert len(state.suspicion_tracker) <= limit

        # Test detection_hits
        with state.lock:
            for i in range(60000):
                state.detection_hits[f"detection_{i}"] = {i: time.time()}

            state.enforce_memory_bounds()

        with state.lock:
            limit = state._detection.TRACKER_LIMITS.get("detection_hits", 50000)
            assert len(state.detection_hits) <= limit

    def test_enforce_memory_bounds_returns_evicted_and_preserves(self):
        from state import state
        now = time.time()

        with state.lock:
            for i in range(11000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {"count": 1, "last_flagged": now - i}

            evicted = state.enforce_memory_bounds()
            assert evicted >= 1000

        # Test newer entries preserved
        with state.lock:
            for i in range(5500):
                mac_old = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac_old] = {"count": 1, "last_flagged": now - 10000}

            for i in range(5500):
                mac_new = f"BB:BB:BB:BB:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac_new] = {"count": 1, "last_flagged": now - 10}

            state.enforce_memory_bounds()

        with state.lock:
            remaining_new = sum(
                1 for k in state.suspicion_tracker if k.startswith("BB:BB:BB:BB")
            )
            assert remaining_new > 0
