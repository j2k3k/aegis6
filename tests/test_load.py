"""Load and throughput tests — gated behind @pytest.mark.load.

These don't run in normal CI ('-m "not slow and not load and not chaos"').
Run explicitly with: pytest -m load

Targets:
  - packet_handler throughput (synthetic frames/sec)
  - sustained alert dispatch (no queue overflow)
  - device_history under sustained insert pressure
  - state.memory_stats() under realistic device counts
"""

import time
import threading
import pytest
from collections import deque

from state import state
from models import DeviceState

pytestmark = pytest.mark.load


@pytest.fixture(autouse=True)
def clean_state():
    """Reset before/after every load test — these tests pollute device_history."""
    with state.lock:
        state.device_history.clear()
        state.recent_alerts.clear()
        state.probe_tracker.clear()
        try:
            state.alert_queue.queue.clear()  # type: ignore[attr-defined]
        except Exception:
            pass
    yield
    with state.lock:
        state.device_history.clear()
        state.recent_alerts.clear()
        state.probe_tracker.clear()


# ──────────────────────────────────────────────────────────────────
#  Device insert throughput
# ──────────────────────────────────────────────────────────────────

class TestDeviceInsertThroughput:
    def test_10k_devices_under_5s(self):
        """Inserting 10,000 devices into device_history must complete in <5s.

        This is a regression guard for the post-flatten state — there's no
        domain forwarding overhead anymore, so a meaningful slowdown means
        someone added a per-insert hot-path cost.
        """
        now = time.time()
        start = time.monotonic()

        with state.lock:
            for i in range(10_000):
                bssid = f"AA:BB:CC:{i // 65536:02X}:{(i // 256) % 256:02X}:{i % 256:02X}"
                dev = DeviceState(first_seen=now - 100, last_seen=now)
                dev.signal_history.append(-60)
                dev.frame_count = 1
                state.device_history[bssid] = dev

        elapsed = time.monotonic() - start
        assert elapsed < 5.0, f"10k inserts took {elapsed:.2f}s (>5s budget)"
        with state.lock:
            assert len(state.device_history) == 10_000


# ──────────────────────────────────────────────────────────────────
#  Sustained alert emission
# ──────────────────────────────────────────────────────────────────

class TestAlertThroughput:
    def test_5k_alerts_no_queue_overflow(self):
        """Emitting 5000 alerts in tight loop — recent_alerts capped, queue holds up."""
        # The recent_alerts deque has a maxlen; verify it caps and we don't crash
        before = len(state.recent_alerts)
        start = time.monotonic()

        for i in range(5000):
            try:
                state.emit_alert(
                    anomaly_type=f"LOAD_TEST_{i % 10}",
                    bssid=f"aa:bb:cc:dd:ee:{i % 256:02x}",
                    severity="MEDIUM" if i % 2 else "HIGH",
                    details=f"load test alert {i}",
                    cooldown=0,
                )
            except Exception as e:
                pytest.fail(f"emit_alert raised at iter {i}: {e}")

        elapsed = time.monotonic() - start
        assert elapsed < 10.0, f"5k alerts took {elapsed:.2f}s (>10s budget)"

        # recent_alerts is bounded — must not grow unbounded
        max_capacity = state.recent_alerts.maxlen
        assert max_capacity is not None
        assert len(state.recent_alerts) <= max_capacity


# ──────────────────────────────────────────────────────────────────
#  Memory stats under realistic device count
# ──────────────────────────────────────────────────────────────────

class TestMemoryStatsScaling:
    def test_memory_stats_under_5k_devices(self):
        """memory_stats() must complete in <500ms with 5000 devices."""
        now = time.time()
        with state.lock:
            for i in range(5000):
                bssid = f"AA:BB:CC:{i // 65536:02X}:{(i // 256) % 256:02X}:{i % 256:02X}"
                dev = DeviceState(first_seen=now - 3600, last_seen=now)
                dev.signal_history = deque([-60] * 50, maxlen=200)
                dev.frame_count = 100
                state.device_history[bssid] = dev

        # Run memory_stats 10 times (it's called periodically)
        start = time.monotonic()
        for _ in range(10):
            stats = state.memory_stats()
        elapsed = time.monotonic() - start

        assert elapsed < 5.0, f"10x memory_stats with 5k devices took {elapsed:.2f}s"
        assert stats["device_history"] == 5000


# ──────────────────────────────────────────────────────────────────
#  Concurrent device writes
# ──────────────────────────────────────────────────────────────────

class TestConcurrentWriteThroughput:
    def test_8_threads_writing_devices(self):
        """8 threads × 1000 inserts each — no race, no corruption."""
        now = time.time()
        errors = []

        def worker(tid):
            try:
                for i in range(1000):
                    bssid = f"AA:BB:CC:{tid:02X}:{i // 256:02X}:{i % 256:02X}"
                    with state.lock:
                        state.device_history[bssid] = DeviceState(
                            first_seen=now, last_seen=now,
                        )
            except Exception as e:
                errors.append((tid, e))

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
        start = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        elapsed = time.monotonic() - start

        assert not errors, f"Worker errors: {errors[:3]}"
        assert elapsed < 30.0, f"8x1k concurrent inserts took {elapsed:.2f}s"
        with state.lock:
            assert len(state.device_history) == 8000


# ──────────────────────────────────────────────────────────────────
#  Risk scoring under load
# ──────────────────────────────────────────────────────────────────

class TestRiskScoringThroughput:
    def test_score_500_devices_under_5s(self):
        """score_all_devices on 500 populated devices must complete in <5s."""
        from engines.risk_scoring import score_all_devices, invalidate_score_cache

        invalidate_score_cache()
        now = time.time()
        with state.lock:
            for i in range(500):
                bssid = f"AA:BB:CC:{i // 65536:02X}:{(i // 256) % 256:02X}:{i % 256:02X}"
                dev = DeviceState(first_seen=now - 600, last_seen=now)
                dev.signal_history = deque([-60] * 30, maxlen=200)
                dev.frame_count = 50
                dev.security = "WPA2"
                dev.mfp_capable = True
                state.device_history[bssid] = dev

        start = time.monotonic()
        results = score_all_devices()
        elapsed = time.monotonic() - start

        assert elapsed < 5.0, f"score_all_devices on 500 devices took {elapsed:.2f}s"
        assert len(results) > 0


# ──────────────────────────────────────────────────────────────────
#  Pruning throughput
# ──────────────────────────────────────────────────────────────────

class TestPruneThroughput:
    def test_prune_10k_stale_under_2s(self):
        """sweep_stale_entries must clear 10k stale devices in <2s."""
        old = time.time() - 86400  # 1 day ago
        with state.lock:
            for i in range(10_000):
                bssid = f"AA:BB:CC:{i // 65536:02X}:{(i // 256) % 256:02X}:{i % 256:02X}"
                dev = DeviceState(first_seen=old, last_seen=old)
                state.device_history[bssid] = dev

        # Pass an empty active_bssids set so everything is considered prunable
        start = time.monotonic()
        state.sweep_stale_entries(active_bssids=set(), max_age=3600)
        elapsed = time.monotonic() - start

        assert elapsed < 2.0, f"Pruning 10k stale entries took {elapsed:.2f}s"


# ──────────────────────────────────────────────────────────────────
#  Concurrent mixed read/write load
# ──────────────────────────────────────────────────────────────────

class TestConcurrentMixedLoad:
    def test_readers_and_writers_no_corruption(self):
        """4 writer threads + 4 reader threads — no races, no corruption.

        Exercises the RWLock shared-read / exclusive-write path under
        realistic contention (readers should run concurrently, writers
        must be serialized).
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed

        now = time.time()
        errors = []
        read_counts = []

        def writer(tid):
            try:
                for i in range(500):
                    bssid = f"CC:DD:EE:{tid:02X}:{i // 256:02X}:{i % 256:02X}"
                    with state.lock:
                        state.device_history[bssid] = DeviceState(
                            first_seen=now, last_seen=now,
                        )
            except Exception as e:
                errors.append(("writer", tid, e))

        def reader(tid):
            count = 0
            try:
                for _ in range(500):
                    with state.lock.read():
                        count += len(state.device_history)
            except Exception as e:
                errors.append(("reader", tid, e))
            read_counts.append(count)

        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = []
            for t in range(4):
                futures.append(pool.submit(writer, t))
                futures.append(pool.submit(reader, t))
            for f in as_completed(futures):
                f.result()  # re-raise any exception
        elapsed = time.monotonic() - start

        assert not errors, f"Thread errors: {errors[:3]}"
        assert elapsed < 30.0, f"Mixed r/w took {elapsed:.2f}s"
        # All writers should have inserted their devices
        with state.lock.read():
            total = len(state.device_history)
        assert total == 2000, f"Expected 2000 devices, got {total}"
