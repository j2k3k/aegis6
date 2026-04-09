"""Tests for utils.metrics — lightweight lock/engine timing instrumentation."""

import time
import threading
import pytest
from utils.metrics import (
    lock_timer, engine_timer, get_metrics_snapshot, reset_metrics,
    _Histogram, _Counter,
)


@pytest.fixture(autouse=True)
def clean_metrics():
    """Reset metrics before and after each test."""
    reset_metrics()
    yield
    reset_metrics()


class TestCounter:
    def test_basic_increment(self):
        c = _Counter()
        assert c.value == 0
        c.inc()
        assert c.value == 1
        c.inc(5)
        assert c.value == 6

    def test_thread_safety(self):
        c = _Counter()
        threads = [threading.Thread(target=lambda: [c.inc() for _ in range(1000)]) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert c.value == 10000


class TestHistogram:
    def test_basic_observe(self):
        h = _Histogram(maxlen=100)
        h.observe(0.010)
        h.observe(0.020)
        snap = h.snapshot()
        assert snap["count"] == 2
        assert snap["mean_ms"] == pytest.approx(15.0, abs=0.1)
        assert snap["max_ms"] == pytest.approx(20.0, abs=0.1)

    def test_empty_snapshot(self):
        h = _Histogram()
        snap = h.snapshot()
        assert snap["count"] == 0
        assert snap["mean_ms"] == 0

    def test_ring_buffer_overflow(self):
        h = _Histogram(maxlen=10)
        for i in range(20):
            h.observe(float(i))
        snap = h.snapshot()
        assert snap["count"] == 20  # total count preserved
        # p99 computed from last 10 samples only (10..19)
        assert snap["p99_ms"] >= 18000  # 19 * 1000


class TestLockTimer:
    def test_records_wait_metric(self):
        with lock_timer("test_lock", "write"):
            time.sleep(0.001)

        snap = get_metrics_snapshot()
        assert "test_lock:write" in snap["locks"]
        wait = snap["locks"]["test_lock:write"]["wait"]
        assert wait["count"] == 1

    def test_no_contention_fast(self):
        with lock_timer("fast_lock", "read"):
            pass
        snap = get_metrics_snapshot()
        assert snap["locks"]["fast_lock:read"]["wait"]["count"] == 1


class TestEngineTimer:
    def test_records_duration(self):
        with engine_timer("test_engine"):
            time.sleep(0.005)

        snap = get_metrics_snapshot()
        assert "test_engine" in snap["engines"]
        assert snap["engines"]["test_engine"]["count"] == 1
        assert snap["engines"]["test_engine"]["mean_ms"] >= 4.0

    def test_multiple_observations(self):
        for _ in range(10):
            with engine_timer("multi_engine"):
                pass

        snap = get_metrics_snapshot()
        assert snap["engines"]["multi_engine"]["count"] == 10

    def test_exception_still_records(self):
        with pytest.raises(ValueError):
            with engine_timer("error_engine"):
                raise ValueError("test")

        snap = get_metrics_snapshot()
        assert snap["engines"]["error_engine"]["count"] == 1


class TestRWLockInstrumentation:
    def test_named_rwlock_collects_metrics(self):
        from utils.locks import RWLock
        lock = RWLock(name="test_rw")

        with lock.read():
            pass
        with lock:
            pass

        snap = get_metrics_snapshot()
        assert "test_rw:read" in snap["locks"]
        assert "test_rw:write" in snap["locks"]
        assert snap["locks"]["test_rw:read"]["wait"]["count"] == 1
        assert snap["locks"]["test_rw:write"]["wait"]["count"] == 1

    def test_unnamed_rwlock_no_metrics(self):
        from utils.locks import RWLock
        lock = RWLock()  # no name

        with lock.read():
            pass
        with lock:
            pass

        snap = get_metrics_snapshot()
        # No metrics should appear for unnamed locks
        for key in snap["locks"]:
            assert "None" not in key

    def test_write_context_manager_hold_time(self):
        from utils.locks import RWLock
        lock = RWLock(name="hold_test")

        with lock:
            time.sleep(0.005)

        snap = get_metrics_snapshot()
        hold = snap["locks"]["hold_test:write"]["hold"]
        assert hold["count"] == 1
        assert hold["mean_ms"] >= 4.0


class TestGetMetricsSnapshot:
    def test_empty_snapshot(self):
        snap = get_metrics_snapshot()
        assert snap == {"locks": {}, "engines": {}}

    def test_combined_snapshot(self):
        with lock_timer("combo_lock", "write"):
            pass
        with engine_timer("combo_engine"):
            pass

        snap = get_metrics_snapshot()
        assert "combo_lock:write" in snap["locks"]
        assert "combo_engine" in snap["engines"]
