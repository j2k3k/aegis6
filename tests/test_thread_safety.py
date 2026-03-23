"""
Tests for thread safety and graceful shutdown across Aegis-6 modules.

Verifies:
- All background threads respect state.shutdown
- Concurrent state mutations don't corrupt data
- Module singletons handle concurrent access
"""

import time
import threading
import unittest
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState, BLEDevice, AlertRecord


class TestStateLockSafety(unittest.TestCase):
    """Verify that concurrent state mutations don't corrupt data."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.ble_devices.clear()

    def test_concurrent_device_writes(self):
        """Multiple threads adding devices simultaneously."""
        errors = []
        now = time.time()

        def add_devices(thread_id):
            try:
                for i in range(50):
                    bssid = f"AA:BB:CC:{thread_id:02X}:{i:02X}:00"
                    with state.lock:
                        state.device_history[bssid] = DeviceState(
                            first_seen=now, last_seen=now)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=add_devices, args=(t,))
                   for t in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)
        self.assertEqual(len(state.device_history), 250)

    def test_concurrent_alert_emission(self):
        """Multiple threads emitting alerts via state.emit_alert."""
        # Bypass startup grace period by backdating start_time
        state.start_time = time.time() - 120
        # Clear escalator to prevent SUSTAINED_ATTACK meta-alerts from prior tests
        try:
            from alert_escalation import alert_escalator
            alert_escalator.clear()
        except ImportError:
            pass
        # Drain any leftover alerts
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

        errors = []

        def emit_alerts(thread_id):
            try:
                for i in range(20):
                    state.emit_alert(
                        anomaly_type=f"TEST_{thread_id}",
                        bssid=f"AA:BB:CC:DD:{thread_id:02X}:{i:02X}",
                        severity="HIGH",
                        details=f"Thread {thread_id} alert {i}",
                        cooldown=0,  # No cooldown for test
                    )
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=emit_alerts, args=(t,))
                   for t in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)
        # All 100 alerts should be queued (escalator may add meta-alerts)
        total = 0
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()
            total += 1
        self.assertGreaterEqual(total, 100)

    def test_concurrent_ble_updates(self):
        """Multiple threads updating BLE devices."""
        errors = []
        now = time.time()

        def update_ble(thread_id):
            try:
                for i in range(30):
                    mac = f"AA:BB:CC:{thread_id:02X}:{i:02X}:00"
                    with state.lock:
                        state.ble_devices[mac] = BLEDevice(
                            mac=mac, name=f"Dev-{thread_id}-{i}",
                            rssi=-60, vendor="", first_seen=now,
                            last_seen=now)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=update_ble, args=(t,))
                   for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)
        self.assertEqual(len(state.ble_devices), 120)


class TestGracefulShutdown(unittest.TestCase):
    """Verify background threads stop cleanly on shutdown signal."""

    def setUp(self):
        state.shutdown.clear()

    def tearDown(self):
        state.shutdown.clear()

    def test_webhook_delivery_stops(self):
        from webhook import WebhookDelivery
        with patch("webhook.CONFIG", {
            "alert_webhook": "https://example.com/hook",
            "webhook_batch_interval": 0.1,
            "webhook_max_batch": 5,
            "webhook_format": "generic",
        }):
            d = WebhookDelivery()
            d.start()
            self.assertTrue(d._running)

            d.stop()
            self.assertFalse(d._running)

    def test_oui_updater_respects_shutdown(self):
        """OUI updater loop should exit when shutdown is set."""
        from oui_updater import _updater_loop

        state.shutdown.set()
        # _updater_loop should return quickly since shutdown is already set
        t = threading.Thread(target=_updater_loop, daemon=True)
        t.start()
        t.join(timeout=10)
        self.assertFalse(t.is_alive())

    def test_state_eviction_loop_respects_shutdown(self):
        """State eviction loop should exit on shutdown."""
        from state_eviction import eviction_loop

        state.shutdown.set()
        t = threading.Thread(target=eviction_loop, args=(0.1,), daemon=True)
        t.start()
        t.join(timeout=10)
        self.assertFalse(t.is_alive())


class TestAlertDedupThreadSafety(unittest.TestCase):
    def test_concurrent_record(self):
        from alert_dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        errors = []

        def record_alerts(tid):
            try:
                for i in range(50):
                    dedup.record(f"TYPE_{tid}", f"BSSID_{i}", "HIGH")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=record_alerts, args=(t,))
                   for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)
        self.assertEqual(dedup.get_stats()["total_recorded"], 200)

    def test_concurrent_flush(self):
        from alert_dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        for i in range(100):
            dedup.record("X", f"B{i % 10}", "HIGH")

        errors = []

        def flush_loop():
            try:
                for _ in range(10):
                    dedup.flush(min_count=1)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=flush_loop) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)


class TestAlertEscalatorThreadSafety(unittest.TestCase):
    def test_concurrent_alerts(self):
        from alert_escalation import AlertEscalator
        esc = AlertEscalator()
        errors = []

        def send_alerts(tid):
            try:
                for i in range(30):
                    esc.on_alert(f"TYPE_{tid}", f"BSSID_{i % 5}", "HIGH")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=send_alerts, args=(t,))
                   for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)


class TestQuarantineThreadSafety(unittest.TestCase):
    def test_concurrent_quarantine_checks(self):
        from auto_quarantine import AutoQuarantine
        q = AutoQuarantine()
        q.quarantine_manual("AA:BB")
        errors = []

        def check_loop():
            try:
                for _ in range(100):
                    q.is_quarantined("AA:BB")
                    q.is_quarantined("CC:DD")
                    q.get_quarantined()
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=check_loop) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)


class TestPcapOnAlertThreadSafety(unittest.TestCase):
    def test_concurrent_feed(self):
        from pcap_on_alert import AlertPcapCapture
        with patch("pcap_on_alert.CONFIG", {
            "alert_pcap_enabled": True,
            "alert_pcap_ring_size": 500,
            "pcap_dir": "/tmp",
        }):
            cap = AlertPcapCapture()
            errors = []

            def feed_loop(tid):
                try:
                    for i in range(100):
                        pkt = MagicMock()
                        pkt.time = time.time()
                        pkt.addr1 = f"AA:BB:{tid:02X}:{i:02X}:00:00"
                        cap.feed(pkt)
                except Exception as e:
                    errors.append(e)

            threads = [threading.Thread(target=feed_loop, args=(t,))
                       for t in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5)

            self.assertEqual(len(errors), 0)
            self.assertEqual(cap.get_stats()["total_fed"], 400)


class TestCorrelationThreadSafety(unittest.TestCase):
    def test_concurrent_add_event(self):
        from correlation import CorrelationEngine
        from models import TransmitEvent
        ce = CorrelationEngine()
        errors = []

        def add_events(tid):
            try:
                now = time.time()
                for i in range(50):
                    ce.add_event(TransmitEvent(
                        timestamp=now + i * 0.01,
                        bssid=f"DEV_{tid}",
                        frame_size=100,
                        signal_dbm=-60,
                        channel=6,
                    ))
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=add_events, args=(t,))
                   for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(errors), 0)
        total_events = sum(len(v) for v in ce.tx_events.values())
        self.assertEqual(total_events, 200)


if __name__ == "__main__":
    unittest.main()
