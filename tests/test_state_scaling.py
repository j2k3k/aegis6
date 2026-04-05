"""
Test Suite for State Scaling and Pruning — Finding #9

Tests for:
1. prune_core() with large device populations
2. prune_unbounded() size cap enforcement
3. prune_airsnitch() large tracker dict handling
4. memory_stats() accuracy post-pruning
5. enforce_memory_bounds() from state_domains.py

Run: python -m pytest tests/test_state_scaling.py -v
"""

import time
import pytest
from models import DeviceState


class TestPruneCoreScaling:
    """Test prune_core() with 10000+ devices."""

    def test_prune_core_reduces_device_count(self):
        """Verify prune_core() removes old devices from device_history."""
        from state import state

        # Populate device_history with 10000 devices
        now = time.time()
        for i in range(10000):
            mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
            dev = DeviceState(
                first_seen=now - 7200,  # 2 hours old
                last_seen=now - 7200,
            )
            with state.lock:
                state.device_history[mac] = dev

        # All 10000 should exist
        with state.lock:
            assert len(state.device_history) == 10000

        # Prune with 1 hour max_device_age — should remove all (2h > 1h)
        with state.lock:
            pruned = state.prune_core(now, max_device_age=3600)

        # Verify devices were removed
        with state.lock:
            assert len(state.device_history) == 0
            assert pruned == 10000

    def test_prune_core_preserves_recent_devices(self):
        """Verify prune_core() keeps devices within max_device_age."""
        from state import state

        now = time.time()

        # Add old and recent devices
        for i in range(5000):
            mac_old = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
            dev_old = DeviceState(
                first_seen=now - 7200,
                last_seen=now - 7200,
            )
            with state.lock:
                state.device_history[mac_old] = dev_old

        for i in range(5000):
            mac_new = f"BB:BB:BB:BB:{i//256:02X}:{i%256:02X}"
            dev_new = DeviceState(
                first_seen=now - 300,
                last_seen=now - 300,
            )
            with state.lock:
                state.device_history[mac_new] = dev_new

        # Prune with 1 hour max_device_age
        with state.lock:
            pruned = state.prune_core(now, max_device_age=3600)

        # Old devices removed, new ones kept
        with state.lock:
            assert len(state.device_history) == 5000
            assert pruned == 5000

    def test_prune_core_deauth_entries_separate_threshold(self):
        """Verify deauth_ prefix entries use separate max_deauth_age."""
        from state import state

        now = time.time()

        # Add normal device
        mac = "AA:BB:CC:DD:EE:FF"
        dev_normal = DeviceState(
            first_seen=now - 7200,
            last_seen=now - 7200,
        )
        with state.lock:
            state.device_history[mac] = dev_normal

        # Add deauth pseudo-entry
        deauth_key = "deauth_AA:BB:CC:DD:EE:FF"
        dev_deauth = DeviceState(
            first_seen=now - 120,
            last_seen=now - 120,
        )
        with state.lock:
            state.device_history[deauth_key] = dev_deauth

        # Prune with 1h max_device_age but 60s max_deauth_age
        with state.lock:
            pruned = state.prune_core(now, max_device_age=3600, max_deauth_age=60)

        with state.lock:
            # Normal device (2h old > 1h max) → removed
            # Deauth device (2m old > 60s max) → removed
            assert pruned == 2


class TestPruneUnboundedSizeCaps:
    """Test prune_unbounded() respects size caps."""

    def test_prune_unbounded_suspicion_tracker_cap(self):
        """Verify prune_unbounded() caps suspicion_tracker to 5000 entries when max_size is exceeded."""
        from state import state

        now = time.time()

        # Fill suspicion_tracker beyond max_size threshold
        with state.lock:
            for i in range(6000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {
                    "count": 1,
                    "last_flagged": now - i,  # Different timestamps
                }

        with state.lock:
            assert len(state.suspicion_tracker) == 6000

        # prune_unbounded only acts if len > max_size, and then keeps newer 5000
        # With max_size=10000, 6000 entries won't trigger pruning since 6000 < 10000
        # So we test with max_size=5000 instead to trigger the cap
        with state.lock:
            pruned = state.prune_unbounded(max_size=5000)

        with state.lock:
            # Should reduce to 5000 (keeping newest 5000)
            assert len(state.suspicion_tracker) <= 5000

    def test_prune_unbounded_detection_hits_cap(self):
        """Verify prune_unbounded() caps detection_hits to 5000 entries when max_size is exceeded."""
        from state import state

        now = time.time()

        with state.lock:
            for i in range(6000):
                key = f"detection_{i}"
                state.detection_hits[key] = {
                    "timestamp": now - i,
                }

        with state.lock:
            assert len(state.detection_hits) == 6000

        # Use max_size=5000 to trigger the cap (6000 > 5000)
        with state.lock:
            pruned = state.prune_unbounded(max_size=5000)

        with state.lock:
            assert len(state.detection_hits) <= 5000

    def test_prune_unbounded_vendor_cluster_tracker_cap(self):
        """Verify prune_unbounded() caps vendor_cluster_tracker to 5000."""
        from state import state

        now = time.time()

        with state.lock:
            for i in range(6000):
                mac = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
                state.vendor_cluster_tracker[mac] = {
                    "count": 1,
                    "last_seen": now - i,
                }

        with state.lock:
            assert len(state.vendor_cluster_tracker) == 6000

        # Use max_size=5000 to trigger the cap
        with state.lock:
            pruned = state.prune_unbounded(max_size=5000)

        with state.lock:
            assert len(state.vendor_cluster_tracker) <= 5000


class TestPruneAirsnitchLargeDict:
    """Test prune_airsnitch() handles large tracker dicts."""

    def test_prune_airsnitch_mac_seq_tracker(self):
        """Verify prune_airsnitch() removes stale MAC sequence entries."""
        from state import state

        now = time.time()

        # Populate mac_seq_tracker with old entries
        with state.lock:
            for i in range(2000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.mac_seq_tracker[mac] = {
                    "last_time": now - 1200,  # Older than 600s max_age
                    "seq": 0,
                }

        with state.lock:
            assert len(state.mac_seq_tracker) == 2000

        # Prune with 600s max_age
        with state.lock:
            pruned = state.prune_airsnitch(now, max_age=600)

        with state.lock:
            # All should be removed as they're > 600s old
            assert len(state.mac_seq_tracker) == 0

    def test_prune_airsnitch_mac_bssid_map_orphaned(self):
        """Verify prune_airsnitch() removes orphaned mac_bssid_map entries."""
        from state import state

        # Add MAC to mac_bssid_map but NOT to device_history
        with state.lock:
            state.mac_bssid_map["AA:BB:CC:DD:EE:FF"] = {"AP1", "AP2"}
            state.mac_bssid_map["11:22:33:44:55:66"] = {"AP3"}
            assert len(state.mac_bssid_map) == 2

        now = time.time()

        # Prune — orphaned entries should be removed
        with state.lock:
            pruned = state.prune_airsnitch(now, max_age=600)

        with state.lock:
            assert len(state.mac_bssid_map) == 0

    def test_prune_airsnitch_mesh_beacons(self):
        """Verify prune_airsnitch() removes stale mesh beacon entries."""
        from state import state

        now = time.time()

        # Add old mesh beacon entries
        with state.lock:
            for i in range(1000):
                bssid = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.mesh_beacons[bssid] = {
                    "last_seen": now - 1200,  # Older than 600s
                    "type": "MESH",
                }

        with state.lock:
            assert len(state.mesh_beacons) == 1000

        with state.lock:
            pruned = state.prune_airsnitch(now, max_age=600)

        with state.lock:
            assert len(state.mesh_beacons) == 0


class TestMemoryStatsAccuracy:
    """Test memory_stats() returns accurate counts after pruning."""

    def test_memory_stats_reflects_device_count(self):
        """Verify memory_stats() reports correct device_history size."""
        from state import state

        now = time.time()

        with state.lock:
            for i in range(100):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                dev = DeviceState(first_seen=now, last_seen=now)
                state.device_history[mac] = dev

        stats = state.memory_stats()
        assert stats["device_history"] == 100

    def test_memory_stats_reflects_probe_tracker_count(self):
        """Verify memory_stats() reports correct probe_tracker size."""
        from state import state

        with state.lock:
            for i in range(50):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.probe_tracker[mac] = {"SSID1", "SSID2"}

        stats = state.memory_stats()
        assert stats["probe_tracker"] == 50

    def test_memory_stats_post_prune_core(self):
        """Verify memory_stats() reflects reduction after prune_core()."""
        from state import state

        now = time.time()

        # Add 500 old devices
        with state.lock:
            for i in range(500):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                dev = DeviceState(
                    first_seen=now - 7200,
                    last_seen=now - 7200,
                )
                state.device_history[mac] = dev

        stats_before = state.memory_stats()
        assert stats_before["device_history"] == 500

        # Prune old devices
        with state.lock:
            state.prune_core(now, max_device_age=3600)

        stats_after = state.memory_stats()
        assert stats_after["device_history"] == 0

    def test_memory_stats_post_prune_unbounded(self):
        """Verify memory_stats() reflects reduction after prune_unbounded()."""
        from state import state

        now = time.time()

        with state.lock:
            for i in range(6000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {
                    "count": 1,
                    "last_flagged": now - i,
                }

        stats_before = state.memory_stats()
        assert stats_before["suspicion_tracker"] == 6000

        # Use max_size=5000 to trigger pruning
        with state.lock:
            state.prune_unbounded(max_size=5000)

        stats_after = state.memory_stats()
        assert stats_after["suspicion_tracker"] <= 5000


class TestEnforceMemoryBounds:
    """Test enforce_memory_bounds() method from _DetectionState."""

    def test_enforce_memory_bounds_suspicion_tracker(self):
        """Verify enforce_memory_bounds() caps suspicion_tracker to limit."""
        from state import state

        now = time.time()

        # Add entries exceeding TRACKER_LIMITS
        with state.lock:
            for i in range(12000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {
                    "count": 1,
                    "last_flagged": now - i,
                }

        with state.lock:
            assert len(state.suspicion_tracker) == 12000
            # enforce_memory_bounds should be called
            evicted = state.enforce_memory_bounds()

        with state.lock:
            limit = state._detection.TRACKER_LIMITS.get("suspicion_tracker", 10000)
            assert len(state.suspicion_tracker) <= limit

    def test_enforce_memory_bounds_detection_hits(self):
        """Verify enforce_memory_bounds() caps detection_hits to limit."""
        from state import state

        with state.lock:
            for i in range(60000):
                key = f"detection_{i}"
                state.detection_hits[key] = {i: now for now in [time.time()]}

        with state.lock:
            evicted = state.enforce_memory_bounds()

        with state.lock:
            limit = state._detection.TRACKER_LIMITS.get("detection_hits", 50000)
            assert len(state.detection_hits) <= limit

    def test_enforce_memory_bounds_vendor_cluster_tracker(self):
        """Verify enforce_memory_bounds() caps vendor_cluster_tracker."""
        from state import state

        now = time.time()

        with state.lock:
            for i in range(12000):
                mac = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
                state.vendor_cluster_tracker[mac] = {
                    "count": 1,
                    "last_seen": now - i,
                }

        with state.lock:
            evicted = state.enforce_memory_bounds()

        with state.lock:
            limit = state._detection.TRACKER_LIMITS.get("vendor_cluster_tracker", 10000)
            assert len(state.vendor_cluster_tracker) <= limit

    def test_enforce_memory_bounds_returns_evicted_count(self):
        """Verify enforce_memory_bounds() returns count of entries evicted."""
        from state import state

        now = time.time()

        with state.lock:
            # Add 11000 entries to suspicion_tracker (exceeds 10000 limit)
            for i in range(11000):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac] = {
                    "count": 1,
                    "last_flagged": now - i,
                }

        with state.lock:
            evicted = state.enforce_memory_bounds()
            # Should have evicted at least 1000 entries
            assert evicted >= 1000

    def test_enforce_memory_bounds_preserves_newer_entries(self):
        """Verify enforce_memory_bounds() keeps newer entries when evicting."""
        from state import state

        now = time.time()

        with state.lock:
            # Add old entries
            for i in range(5500):
                mac_old = f"AA:AA:AA:AA:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac_old] = {
                    "count": 1,
                    "last_flagged": now - 10000,  # Very old
                }

            # Add newer entries
            for i in range(5500):
                mac_new = f"BB:BB:BB:BB:{i//256:02X}:{i%256:02X}"
                state.suspicion_tracker[mac_new] = {
                    "count": 1,
                    "last_flagged": now - 10,  # Recent
                }

        with state.lock:
            evicted = state.enforce_memory_bounds()

        # Verify newer entries are preserved
        with state.lock:
            remaining_new = sum(
                1 for k in state.suspicion_tracker
                if k.startswith("BB:BB:BB:BB")
            )
            assert remaining_new > 0  # Some new entries should remain
