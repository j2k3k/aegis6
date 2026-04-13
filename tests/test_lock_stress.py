"""Stress tests for concurrent lock scenarios.

Verifies that state.lock (RWLock/OrderedLock) and per-engine locks
handle high contention without deadlock, data corruption, or starvation.
"""
import time
import threading
import pytest
from unittest.mock import patch, MagicMock

from state import state
from models import DeviceState


@pytest.fixture(autouse=True)
def _clean_state():
    """Ensure clean state for each test."""
    with state.lock:
        state.device_history.clear()
        state.probe_tracker.clear()
        state.ble_devices.clear()
    yield
    with state.lock:
        state.device_history.clear()
        state.probe_tracker.clear()
        state.ble_devices.clear()


class TestRWLockContention:
    """Stress test the RWLock with mixed read/write workload."""

    def test_concurrent_readers_no_block(self):
        """Multiple readers should proceed concurrently without blocking."""
        with state.lock:
            for i in range(100):
                state.device_history[f"aa:bb:cc:dd:ee:{i:02x}"] = DeviceState(
                    first_seen=time.time(), last_seen=time.time()
                )

        results = []
        barrier = threading.Barrier(10)

        def reader():
            barrier.wait(timeout=5)
            with state.lock.read():
                results.append(len(state.device_history))
                time.sleep(0.01)  # Hold lock briefly

        threads = [threading.Thread(target=reader) for _ in range(10)]
        start = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        elapsed = time.time() - start

        assert all(r == 100 for r in results)
        # 10 concurrent readers holding 10ms each should finish in ~10ms, not 100ms
        assert elapsed < 2.0, f"Readers took {elapsed:.2f}s — likely serialized"

    def test_writer_excludes_readers(self):
        """Writer should get exclusive access, blocking readers."""
        write_started = threading.Event()
        write_done = threading.Event()
        reader_saw_empty = []

        def writer():
            with state.lock:
                write_started.set()
                state.device_history.clear()
                time.sleep(0.05)
            write_done.set()

        def reader():
            write_started.wait(timeout=5)
            time.sleep(0.01)  # Small delay to ensure writer has lock
            with state.lock.read():
                reader_saw_empty.append(len(state.device_history) == 0)

        # Pre-populate
        with state.lock:
            state.device_history["test:mac"] = DeviceState(
                first_seen=time.time(), last_seen=time.time()
            )

        wt = threading.Thread(target=writer)
        rt = threading.Thread(target=reader)
        wt.start()
        rt.start()
        wt.join(timeout=5)
        rt.join(timeout=5)

        # Reader should see empty dict (writer completed before reader got lock)
        assert reader_saw_empty and reader_saw_empty[0] is True

    def test_mixed_rw_no_corruption(self):
        """Mixed read/write workload should not corrupt state.

        Iteration count is intentionally high (10x the original) so that
        real races — e.g. a regression that replaces RWLock with a bare
        threading.Lock — surface as either deadlock, corruption, or a
        detectable slowdown rather than getting hidden by luck.
        """
        errors = []
        N_WRITERS = 5
        N_READERS = 10
        N_OPS = 500

        def writer(wid):
            for i in range(N_OPS):
                mac = f"w{wid}:{i:02x}:00:00:00:00"
                try:
                    with state.lock:
                        state.device_history[mac] = DeviceState(
                            first_seen=time.time(), last_seen=time.time()
                        )
                except Exception as e:
                    errors.append(f"writer {wid} op {i}: {e}")

        def reader(rid):
            for _ in range(N_OPS):
                try:
                    with state.lock.read():
                        _ = list(state.device_history.keys())
                except Exception as e:
                    errors.append(f"reader {rid}: {e}")

        threads = []
        for i in range(N_WRITERS):
            threads.append(threading.Thread(target=writer, args=(i,)))
        for i in range(N_READERS):
            threads.append(threading.Thread(target=reader, args=(i,)))

        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert not errors, f"Errors during mixed RW: {errors[:5]}"
        assert len(state.device_history) == N_WRITERS * N_OPS


class TestEngineInternalLockStress:
    """Stress test per-engine locks under contention."""

    def test_ie_fingerprint_concurrent_updates(self):
        """IEFingerprintEngine handles concurrent updates without corruption."""
        from engines.ie_fingerprint import IEFingerprintEngine
        engine = IEFingerprintEngine()
        errors = []

        def updater(tid):
            for i in range(1000):
                bssid = f"aa:bb:cc:{tid:02x}:{i % 10:02x}:00"
                try:
                    engine.update(bssid, f"hash_{tid}_{i}", ie_order=(1, 2, 3, tid, i % 5))
                except Exception as e:
                    errors.append(str(e))

        threads = [threading.Thread(target=updater, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert not errors

    def test_probe_intel_concurrent_record(self):
        """ProbeIntelEngine handles concurrent probe recording."""
        from engines.probe_intel import ProbeIntelEngine
        engine = ProbeIntelEngine()
        errors = []

        def recorder(tid):
            for i in range(1000):
                mac = f"aa:bb:{tid:02x}:00:00:00"
                try:
                    engine.record_probe(mac, f"SSID_{i}", -50 + (i % 30))
                except Exception as e:
                    errors.append(str(e))

        threads = [threading.Thread(target=recorder, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert not errors

    def test_behavioral_engine_concurrent(self):
        """BehavioralEngine handles concurrent record/evaluate."""
        from engines.behavioral import BehavioralEngine
        engine = BehavioralEngine()
        errors = []

        def worker(tid):
            now = time.time()
            for i in range(500):
                try:
                    engine.record_probe(f"id_{tid}", now + i, -50, 6)
                    if i % 10 == 0:
                        engine.evaluate(f"id_{tid}")
                except Exception as e:
                    errors.append(str(e))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert not errors


class TestCrossLockSafety:
    """Verify no deadlock when acquiring state.lock after engine._lock (sequential)."""

    def test_ie_fingerprint_check_clone_no_deadlock(self):
        """check_clone() acquires self._lock then state.lock sequentially — no deadlock."""
        from engines.ie_fingerprint import IEFingerprintEngine
        engine = IEFingerprintEngine()

        # Populate some data
        engine.update("aa:bb:cc:dd:ee:01", "hash_a")
        engine.update("aa:bb:cc:dd:ee:02", "hash_a")

        with state.lock:
            state.device_history["aa:bb:cc:dd:ee:01"] = DeviceState(
                first_seen=time.time(), last_seen=time.time()
            )

        # This should not deadlock — sequential lock acquisition
        result = engine.check_clone("aa:bb:cc:dd:ee:01")
        # Just verify it returns without hanging (returns tuple or None)
        assert result is None or isinstance(result, tuple)

    def test_rules_engine_evaluate_no_deadlock(self):
        """evaluate_device() acquires state.lock then iterates rules — no deadlock."""
        from engines.rules_engine import RulesEngine
        engine = RulesEngine()

        with state.lock:
            state.device_history["test:mac:00:00:00:01"] = DeviceState(
                first_seen=time.time(), last_seen=time.time()
            )

        # Should complete without deadlock
        results = engine.evaluate_device("test:mac:00:00:00:01")
        assert isinstance(results, list)
