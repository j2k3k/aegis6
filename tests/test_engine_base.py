"""Tests for engines/base.py — ThreadSafeEngine base class."""

import threading
import pytest

from engines.base import ThreadSafeEngine


class TestThreadSafeEngine:
    def test_has_lock(self):
        engine = ThreadSafeEngine()
        assert isinstance(engine._lock, type(threading.Lock()))

    def test_separate_instances_have_separate_locks(self):
        a = ThreadSafeEngine()
        b = ThreadSafeEngine()
        assert a._lock is not b._lock

    def test_prune_stale_default_returns_zero(self):
        engine = ThreadSafeEngine()
        assert engine.prune_stale() == 0
        assert engine.prune_stale(now=1000.0) == 0

    def test_get_status_default(self):
        engine = ThreadSafeEngine()
        status = engine.get_status()
        assert status == {"status": "running"}

    def test_reset_default_noop(self):
        engine = ThreadSafeEngine()
        engine.reset()  # should not raise


class TestSubclassing:
    def test_subclass_inherits_lock(self):
        class MyEngine(ThreadSafeEngine):
            def __init__(self):
                super().__init__()
                self._data = {}

        engine = MyEngine()
        assert hasattr(engine, '_lock')
        assert engine._data == {}

    def test_subclass_can_override_prune(self):
        class PruningEngine(ThreadSafeEngine):
            def __init__(self):
                super().__init__()
                self._items = {"a": 1, "b": 2}

            def prune_stale(self, now=None):
                with self._lock:
                    count = len(self._items)
                    self._items.clear()
                    return count

        engine = PruningEngine()
        assert engine.prune_stale() == 2
        assert engine.prune_stale() == 0

    def test_subclass_can_override_status(self):
        class StatusEngine(ThreadSafeEngine):
            def __init__(self):
                super().__init__()
                self._count = 0

            def get_status(self):
                return {"status": "running", "count": self._count}

        engine = StatusEngine()
        assert engine.get_status()["count"] == 0

    def test_subclass_lock_protects_state(self):
        class CounterEngine(ThreadSafeEngine):
            def __init__(self):
                super().__init__()
                self._count = 0

            def increment(self):
                with self._lock:
                    self._count += 1

        engine = CounterEngine()
        threads = [threading.Thread(target=engine.increment) for _ in range(100)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert engine._count == 100
