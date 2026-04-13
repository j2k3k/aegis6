"""
Lightweight in-process metrics for Aegis-6.

Tracks lock contention (wait time, hold time) and engine cycle durations
with minimal overhead. No external dependencies — just atomic counters
and a ring buffer of recent samples.

Usage:
    from utils.metrics import lock_timer, engine_timer, get_metrics_snapshot

    with lock_timer("state.lock", "write"):
        # ... critical section ...

    with engine_timer("rules_engine"):
        # ... engine cycle ...

    snapshot = get_metrics_snapshot()  # dict of all metrics
"""

import threading
import time
from collections import deque
from contextlib import contextmanager
from typing import Optional


# ── Metric Storage ───────────────────────────────────────────────────

_SAMPLE_WINDOW = 1000  # keep last N samples per metric


class _Counter:
    """Thread-safe monotonic counter."""
    __slots__ = ("_value", "_lock")

    def __init__(self):
        self._value = 0
        self._lock = threading.Lock()

    def inc(self, n=1):
        with self._lock:
            self._value += n

    @property
    def value(self):
        return self._value


class _Histogram:
    """Thread-safe ring buffer of duration samples with running stats.

    Note: ``count``, ``mean_ms``, and ``max_ms`` are all-time aggregates.
    Only ``p99_ms`` is computed from the windowed ring buffer.
    """
    __slots__ = ("_samples", "_lock", "_count", "_total", "_max")

    def __init__(self, maxlen=_SAMPLE_WINDOW):
        self._samples: deque[float] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._count = 0
        self._total = 0.0
        self._max = 0.0

    def observe(self, value: float):
        with self._lock:
            self._samples.append(value)
            self._count += 1
            self._total += value
            if value > self._max:
                self._max = value

    def snapshot(self) -> dict:
        with self._lock:
            if self._count == 0:
                return {"count": 0, "mean_ms": 0, "max_ms": 0, "p99_ms": 0}
            samples = sorted(self._samples)
            p99_idx = max(0, int(len(samples) * 0.99) - 1)
            return {
                "count": self._count,
                "mean_ms": round(self._total / self._count * 1000, 3),
                "max_ms": round(self._max * 1000, 3),
                "p99_ms": round(samples[p99_idx] * 1000, 3),
            }


# ── Global Registry ──────────────────────────────────────────────────

_lock_wait: dict[str, _Histogram] = {}   # key: "state.lock:write"
_lock_hold: dict[str, _Histogram] = {}
_lock_contentions: dict[str, _Counter] = {}
_engine_cycles: dict[str, _Histogram] = {}
_registry_lock = threading.Lock()


def _get_or_create(registry, key, factory):
    """Get existing metric or create a new one (double-checked locking)."""
    if key not in registry:
        with _registry_lock:
            if key not in registry:
                registry[key] = factory()
    return registry[key]


# ── Public API ───────────────────────────────────────────────────────

@contextmanager
def lock_timer(lock_name: str, mode: str = "write"):
    """Measure total time spent inside a lock-protected section.

    Records the full duration from entry to exit (wait + hold combined).
    For separate wait/hold breakdown, use a named RWLock instead — its
    built-in instrumentation splits the two automatically.

    Usage for plain threading.Lock or other non-instrumented locks::

        with lock_timer("my_lock", "write"):
            with my_lock:
                ...  # total time measured

    Note: Named RWLock (``RWLock(name="state.lock")``) already records
    wait and hold separately — no need to also wrap with lock_timer.
    """
    key = f"{lock_name}:{mode}"
    wait_hist = _get_or_create(_lock_wait, key, _Histogram)
    contention = _get_or_create(_lock_contentions, key, _Counter)

    t0 = time.monotonic()
    yield  # caller acquires the lock and does work here
    elapsed = time.monotonic() - t0

    if elapsed > 0.001:  # >1ms = contention
        contention.inc()
    wait_hist.observe(elapsed)


@contextmanager
def engine_timer(engine_name: str):
    """Time an engine processing cycle.

    Usage:
        with engine_timer("rules_engine"):
            triggered = state.rules_engine.evaluate_device(bssid, ctx)
    """
    hist = _get_or_create(_engine_cycles, engine_name, _Histogram)
    t0 = time.monotonic()
    try:
        yield
    finally:
        hist.observe(time.monotonic() - t0)


def get_metrics_snapshot() -> dict:
    """Return a snapshot of all collected metrics.

    Returns:
        {
            "locks": {
                "state.lock:write": {
                    "wait": {"count": N, "mean_ms": ..., "max_ms": ..., "p99_ms": ...},
                    "contentions": N,
                },
                ...
            },
            "engines": {
                "rules_engine": {"count": N, "mean_ms": ..., "max_ms": ..., "p99_ms": ...},
                ...
            },
        }
    """
    locks = {}
    all_keys = set(list(_lock_wait.keys()) + list(_lock_hold.keys()))
    for key in sorted(all_keys):
        entry = {}
        if key in _lock_wait:
            entry["wait"] = _lock_wait[key].snapshot()
        if key in _lock_hold:
            entry["hold"] = _lock_hold[key].snapshot()
        if key in _lock_contentions:
            entry["contentions"] = _lock_contentions[key].value
        locks[key] = entry

    engines = {}
    for name in sorted(_engine_cycles.keys()):
        engines[name] = _engine_cycles[name].snapshot()

    return {"locks": locks, "engines": engines}


def reset_metrics():
    """Clear all metrics. Useful for tests."""
    global _lock_wait, _lock_hold, _lock_contentions, _engine_cycles
    with _registry_lock:
        _lock_wait.clear()
        _lock_hold.clear()
        _lock_contentions.clear()
        _engine_cycles.clear()
