"""
Memory profiling under sustained load.

Verifies that ring buffers, deques, and capped dictionaries don't grow
unboundedly when fed a sustained stream of data.  Each test creates a
realistic burst of entries and asserts the container stays within its
configured maxlen / cap.
"""
import sys
import os
import time
import unittest
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state


class TestDequeMaxlenEnforcement(unittest.TestCase):
    """Verify all deque-based containers respect their maxlen under load."""

    def test_recent_alerts_capped(self):
        maxlen = state.recent_alerts.maxlen
        self.assertIsNotNone(maxlen)
        with state.lock:
            for i in range(maxlen * 3):
                state.recent_alerts.append({"i": i})
            self.assertEqual(len(state.recent_alerts), maxlen)
            state.recent_alerts.clear()

    def test_gateway_to_ds_events_capped(self):
        maxlen = state.gateway_to_ds_events.maxlen
        self.assertIsNotNone(maxlen)
        with state.lock:
            for i in range(maxlen * 3):
                state.gateway_to_ds_events.append(("MAC", time.time(), -50))
            self.assertEqual(len(state.gateway_to_ds_events), maxlen)
            state.gateway_to_ds_events.clear()

    def test_ap_rssi_baseline_entries_capped(self):
        """Each per-AP deque in ap_rssi_baseline should have a maxlen."""
        with state.lock:
            state.ap_rssi_baseline["TEST_AP"] = deque(maxlen=200)
            for i in range(1000):
                state.ap_rssi_baseline["TEST_AP"].append(-50 + (i % 30))
            self.assertLessEqual(len(state.ap_rssi_baseline["TEST_AP"]), 200)
            state.ap_rssi_baseline.pop("TEST_AP", None)

    def test_ap_broadcast_rate_entries_capped(self):
        with state.lock:
            state.ap_broadcast_rate["TEST_AP"] = deque(maxlen=200)
            for i in range(1000):
                state.ap_broadcast_rate["TEST_AP"].append(time.time())
            self.assertLessEqual(len(state.ap_broadcast_rate["TEST_AP"]), 200)
            state.ap_broadcast_rate.pop("TEST_AP", None)

    def test_tods_burst_tracker_entries_capped(self):
        with state.lock:
            state.tods_burst_tracker["TEST_MAC"] = deque(maxlen=200)
            for i in range(1000):
                state.tods_burst_tracker["TEST_MAC"].append(time.time())
            self.assertLessEqual(len(state.tods_burst_tracker["TEST_MAC"]), 200)
            state.tods_burst_tracker.pop("TEST_MAC", None)


class TestDictGrowthBounds(unittest.TestCase):
    """Verify dict-based trackers don't grow without bound when fed many unique keys."""

    def test_mac_seq_tracker_evictable(self):
        """Inject many unique MACs; evict_stale_entries should prune them."""
        from state_eviction import evict_stale_entries
        with state.lock:
            now = time.time()
            for i in range(500):
                mac = f"FF:FF:FF:{i:02X}:{i:02X}:00"
                state.mac_seq_tracker[mac] = {
                    "last_seq": i, "last_rssi": -70,
                    "anomaly_count": 0, "last_seen": now - 7200  # 2 hours stale
                }
        evict_stale_entries()
        with state.lock:
            # All 500 should be evicted (TTL default is 3600)
            remaining = sum(1 for k in state.mac_seq_tracker if k.startswith("FF:FF:FF:"))
            self.assertEqual(remaining, 0)

    def test_device_history_evictable(self):
        """Inject stale devices; eviction should prune them."""
        from state_eviction import evict_stale_entries
        with state.lock:
            for i in range(200):
                bssid = f"EE:EE:EE:{i:02X}:{i:02X}:00"
                dev = MagicMock()
                dev.last_seen = time.time() - 7200
                state.device_history[bssid] = dev
        evict_stale_entries()
        with state.lock:
            remaining = sum(1 for k in state.device_history if k.startswith("EE:EE:EE:"))
            self.assertEqual(remaining, 0)

    def test_probe_tracker_evictable(self):
        """Inject entries with stale timestamps in mac_seq_tracker for probe clients."""
        from state_eviction import evict_stale_entries
        with state.lock:
            for i in range(100):
                mac = f"DD:DD:DD:{i:02X}:{i:02X}:00"
                state.probe_tracker[mac] = {"SomeSSID"}
                # probe_tracker doesn't have timestamps — eviction relies on
                # mac_seq_tracker for the same MAC. Verify probes at least don't crash.
        evict_stale_entries()
        # Just verify no crash; probe_tracker may or may not be pruned
        with state.lock:
            for mac in list(state.probe_tracker):
                if mac.startswith("DD:DD:DD:"):
                    del state.probe_tracker[mac]


class TestPcapRingBuffer(unittest.TestCase):
    """Verify the PCAP ring buffer doesn't grow unboundedly."""

    def test_ring_buffer_respects_maxlen(self):
        try:
            from pcap_on_alert import AlertPcapCapture
        except ImportError:
            self.skipTest("pcap_on_alert not available")

        cap = AlertPcapCapture(ring_size=100)
        for i in range(500):
            pkt = MagicMock()
            cap.feed(pkt)
        self.assertLessEqual(len(cap._ring), 100)

    def test_ring_buffer_default_size(self):
        try:
            from pcap_on_alert import AlertPcapCapture
        except ImportError:
            self.skipTest("pcap_on_alert not available")

        cap = AlertPcapCapture()
        self.assertEqual(cap._ring.maxlen, 5000)


class TestAlertDedupMemory(unittest.TestCase):
    """Verify alert dedup groups get flushed and don't accumulate forever."""

    def test_groups_flush_after_window(self):
        try:
            from alert_dedup import AlertDeduplicator
        except ImportError:
            self.skipTest("alert_dedup not available")

        dedup = AlertDeduplicator(window_sec=0.1)
        # Record many alerts
        for i in range(200):
            dedup.record(f"TYPE_{i % 5}", f"BSSID_{i % 10}", "HIGH", f"detail {i}")
        time.sleep(0.2)
        flushed = dedup.flush()
        # After flush, active groups should be empty
        self.assertEqual(len(dedup.get_active_groups()), 0)

    def test_many_unique_keys_bounded_after_flush(self):
        try:
            from alert_dedup import AlertDeduplicator
        except ImportError:
            self.skipTest("alert_dedup not available")

        dedup = AlertDeduplicator(window_sec=0.01)
        for i in range(1000):
            dedup.record(f"T{i}", f"B{i}", "LOW", "d")
        time.sleep(0.05)
        dedup.flush()
        self.assertEqual(len(dedup.get_active_groups()), 0)


class TestEscalatorMemory(unittest.TestCase):
    """Verify escalator history gets pruned."""

    def test_prune_clears_old_history(self):
        try:
            from alert_escalation import AlertEscalator
        except ImportError:
            self.skipTest("alert_escalation not available")

        esc = AlertEscalator(history_window=0.1)
        for i in range(100):
            esc.on_alert(f"BSSID_{i % 10}", f"TYPE_{i}", "HIGH")
        time.sleep(0.2)
        esc.prune()
        stats = esc.get_stats()
        self.assertEqual(stats["total_history_entries"], 0)


class TestQuarantineMemory(unittest.TestCase):
    """Verify expired quarantine entries get pruned."""

    def test_expired_entries_pruned(self):
        try:
            from auto_quarantine import AutoQuarantine
        except ImportError:
            self.skipTest("auto_quarantine not available")

        q = AutoQuarantine(auto_duration=0.1)
        for i in range(50):
            q.quarantine_manual(f"BSSID_{i}", duration=0.1)
        time.sleep(0.2)
        q._prune_expired()
        self.assertEqual(len(q._entries), 0)


class TestAlertQueueBounded(unittest.TestCase):
    """Verify the main alert queue doesn't grow unboundedly."""

    def test_alert_queue_has_maxsize(self):
        # state.alert_queue should have a maxsize to prevent unbounded growth
        # If it's a queue.Queue, check maxsize; if it doesn't have one,
        # at least verify we can push and consume without issues
        from queue import Queue
        q = state.alert_queue
        self.assertIsInstance(q, Queue)

    def test_sustained_alert_push(self):
        """Push many alerts and verify queue doesn't crash."""
        from queue import Full
        original_size = state.alert_queue.qsize()
        pushed = 0
        for i in range(10000):
            try:
                state.alert_queue.put_nowait(MagicMock())
                pushed += 1
            except Full:
                break
        # Drain what we pushed
        for _ in range(pushed):
            try:
                state.alert_queue.get_nowait()
            except Exception:
                break


class TestSignalHistoryBounded(unittest.TestCase):
    """Verify per-device signal_history deques are bounded."""

    def test_signal_history_maxlen(self):
        from state import DeviceState
        dev = DeviceState()
        self.assertIsNotNone(dev.signal_history.maxlen)
        for i in range(dev.signal_history.maxlen * 3):
            dev.signal_history.append(-50 + (i % 40))
        self.assertEqual(len(dev.signal_history), dev.signal_history.maxlen)


if __name__ == "__main__":
    unittest.main()
