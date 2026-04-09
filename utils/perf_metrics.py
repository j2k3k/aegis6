"""Lightweight performance instrumentation for Aegis-6.

Tracks lock contention, handler latency, and engine cycle times with
minimal overhead. All counters are thread-safe (atomic int operations).

Usage:
    from utils.perf_metrics import perf

    # Time a handler:
    with perf.timer("handler.beacon"):
        process_beacon(pkt)

    # Time lock wait:
    with perf.lock_timer("state.lock"):
        with state.lock:
            ...

    # Get stats for /api/perf endpoint:
    stats = perf.snapshot()
"""

import time
import threading
from collections import defaultdict
from typing import Dict, Any
from contextlib import contextmanager


class PerfMetrics:
    """Thread-safe performance metrics collector.

    Tracks per-name counters:
      - count: number of invocations
      - total_sec: cumulative wall-clock seconds
      - max_sec: worst-case latency
      - last_sec: most recent measurement

    Memory footprint: ~200 bytes per tracked name. With 50 handlers +
    20 engines + 5 locks = 75 names = ~15KB total. Negligible.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._metrics: Dict[str, Dict[str, float]] = defaultdict(
            lambda: {"count": 0, "total_sec": 0.0, "max_sec": 0.0, "last_sec": 0.0}
        )

    @contextmanager
    def timer(self, name: str):
        """Time a block and record under 'name'.

        Usage:
            with perf.timer("handler.beacon"):
                handle_beacon(pkt)
        """
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = time.monotonic() - start
            self._record(name, elapsed)

    @contextmanager
    def lock_timer(self, lock_name: str):
        """Time lock acquisition wait (from request to acquire).

        Usage:
            with perf.lock_timer("state.lock"):
                with state.lock:
                    ...  # lock_timer measures time waiting for lock only
        """
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = time.monotonic() - start
            self._record(f"lock.{lock_name}", elapsed)

    def record(self, name: str, elapsed_sec: float) -> None:
        """Record an externally-measured duration."""
        self._record(name, elapsed_sec)

    def _record(self, name: str, elapsed: float) -> None:
        """Thread-safe recording of a measurement."""
        with self._lock:
            m = self._metrics[name]
            m["count"] += 1
            m["total_sec"] += elapsed
            if elapsed > m["max_sec"]:
                m["max_sec"] = elapsed
            m["last_sec"] = elapsed

    def snapshot(self) -> Dict[str, Any]:
        """Return a point-in-time copy of all metrics.

        Returns dict of name -> {count, total_sec, avg_sec, max_sec, last_sec}.
        Suitable for JSON serialization to /api/perf endpoint.
        """
        with self._lock:
            result = {}
            for name, m in sorted(self._metrics.items()):
                count = m["count"]
                result[name] = {
                    "count": count,
                    "total_sec": round(m["total_sec"], 6),
                    "avg_sec": round(m["total_sec"] / count, 6) if count > 0 else 0.0,
                    "max_sec": round(m["max_sec"], 6),
                    "last_sec": round(m["last_sec"], 6),
                }
            return result

    def reset(self) -> None:
        """Clear all metrics (useful for tests)."""
        with self._lock:
            self._metrics.clear()

    def get_slow_operations(self, threshold_sec: float = 1.0) -> Dict[str, Any]:
        """Return operations where max latency exceeds threshold.

        Useful for health dashboard alerts.
        """
        with self._lock:
            return {
                name: {
                    "count": m["count"],
                    "max_sec": round(m["max_sec"], 6),
                    "avg_sec": round(m["total_sec"] / m["count"], 6) if m["count"] > 0 else 0.0,
                }
                for name, m in self._metrics.items()
                if m["max_sec"] >= threshold_sec
            }


# Global singleton
perf = PerfMetrics()
