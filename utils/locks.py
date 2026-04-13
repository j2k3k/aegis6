"""
Thread synchronization utilities for Aegis-6.

This module provides advanced locking primitives to improve concurrency and
prevent deadlocks in multi-threaded state access patterns.

Lock types:
  RWLock      -- Reader-writer lock; bare `with lock:` = exclusive (write),
                 `with lock.read():` = shared read access.
  OrderedLock -- Debug wrapper that enforces lock acquisition ordering.
"""

import threading
import logging
import time
from contextlib import contextmanager
from typing import Optional

logger = logging.getLogger(__name__)

# Debug mode: enable lock ordering checks (set via environment or config)
DEBUG_LOCK_ORDERING = False


class RWLock:
    """Reader-Writer Lock for concurrent read access with exclusive writes.

    Allows multiple readers to hold the lock simultaneously, but ensures
    exclusive access for writers. Writers take priority over new readers
    to prevent write starvation.

    Backward-compatible with threading.Lock context manager:
      - ``with lock:``         is equivalent to ``with lock.write():``
      - ``with lock.read():``  allows concurrent readers

    Optional instrumentation: pass ``name="state.lock"`` to collect
    wait/hold duration metrics via ``utils.metrics``. Unnamed locks
    have zero instrumentation overhead.

    Usage:
        lock = RWLock()

        with lock.read():
            # Multiple threads can be here simultaneously
            snapshot = data.copy()

        with lock.write():
            # Only one thread here, and no readers are running
            data[key] = value

        # Backward compatible: bare context manager = write lock
        with lock:
            data[key] = value
    """

    def __init__(self, name: Optional[str] = None):
        """Initialize the read-write lock.

        Args:
            name: Optional name for metrics collection (e.g., "state.lock").
                  When set, lock wait and hold times are recorded to utils.metrics.
        """
        self._read_ready = threading.Condition(threading.RLock())
        self._readers = 0
        self._writers_waiting = 0
        self._name = name
        self._tls = threading.local()  # per-instance thread-local for __enter__/acquire
        self._metrics = None
        if name:
            try:
                from utils.metrics import _get_or_create, _lock_wait, _lock_hold, _Histogram
                self._metrics = {
                    "read_wait": _get_or_create(_lock_wait, f"{name}:read", _Histogram),
                    "read_hold": _get_or_create(_lock_hold, f"{name}:read", _Histogram),
                    "write_wait": _get_or_create(_lock_wait, f"{name}:write", _Histogram),
                    "write_hold": _get_or_create(_lock_hold, f"{name}:write", _Histogram),
                }
            except Exception:
                self._metrics = None

    @contextmanager
    def read(self):
        """Acquire read lock (allows concurrent readers)."""
        t0 = time.monotonic() if self._metrics else 0
        with self._read_ready:
            # Wait if writers are waiting (write starvation prevention)
            while self._writers_waiting > 0:
                self._read_ready.wait()
            self._readers += 1
        if self._metrics:
            self._metrics["read_wait"].observe(time.monotonic() - t0)
            t_hold = time.monotonic()
        try:
            yield
        finally:
            if self._metrics:
                self._metrics["read_hold"].observe(time.monotonic() - t_hold)
            with self._read_ready:
                self._readers -= 1
                if self._readers == 0:
                    self._read_ready.notify_all()

    @contextmanager
    def write(self):
        """Acquire write lock (exclusive access)."""
        t0 = time.monotonic() if self._metrics else 0
        with self._read_ready:
            self._writers_waiting += 1
            # Wait for all readers to finish
            while self._readers > 0:
                self._read_ready.wait()
            self._writers_waiting -= 1
        if self._metrics:
            self._metrics["write_wait"].observe(time.monotonic() - t0)
            t_hold = time.monotonic()
        try:
            yield
        finally:
            if self._metrics:
                self._metrics["write_hold"].observe(time.monotonic() - t_hold)
            with self._read_ready:
                self._read_ready.notify_all()

    # --- Backward compatibility with threading.Lock ---
    # Bare `with state.lock:` acquires write (exclusive) lock, delegating
    # to write() so starvation prevention and metrics are consistent.
    # The context manager generator is stored in per-instance thread-local
    # storage (stack) so concurrent threads on the same lock don't clobber
    # each other, and multiple RWLock instances don't share state.

    def __enter__(self):
        """Context manager entry: acquire exclusive (write) lock via write()."""
        cm = self.write()
        cm.__enter__()
        # Per-instance, per-thread stack so __exit__ retrieves the correct gen.
        tls = self._tls
        if not hasattr(tls, 'write_cms'):
            tls.write_cms = {}
        stack = tls.write_cms.setdefault(id(self), [])
        stack.append(cm)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit: release exclusive (write) lock via write()."""
        cm = self._tls.write_cms[id(self)].pop()
        return cm.__exit__(exc_type, exc_val, exc_tb)

    def acquire(self, blocking=True, timeout=-1):
        """Acquire exclusive (write) lock. Compatible with threading.Lock API.

        Unlike __enter__, this implements the full blocking/timeout protocol
        directly (write() doesn't support non-blocking acquire).
        """
        t0 = time.monotonic() if self._metrics else 0
        acquired = self._read_ready.acquire(timeout=timeout if timeout >= 0 else -1)
        if not acquired:
            return False
        self._writers_waiting += 1
        while self._readers > 0:
            if not blocking:
                self._writers_waiting -= 1
                self._read_ready.release()
                return False
            self._read_ready.wait()
        self._writers_waiting -= 1
        if self._metrics:
            self._metrics["write_wait"].observe(time.monotonic() - t0)
            tls = self._tls
            if not hasattr(tls, 'hold_start'):
                tls.hold_start = {}
            tls.hold_start[id(self)] = time.monotonic()
        return True

    def release(self):
        """Release exclusive (write) lock. Compatible with threading.Lock API."""
        if self._metrics:
            tls = self._tls
            hold_start = getattr(tls, 'hold_start', {}).pop(id(self), None)
            if hold_start is not None:
                self._metrics["write_hold"].observe(time.monotonic() - hold_start)
        self._read_ready.notify_all()
        self._read_ready.release()


class OrderedLock:
    """Debug-mode lock wrapper that enforces lock ordering to prevent deadlocks.

    In debug mode (DEBUG_LOCK_ORDERING=True), this wrapper tracks which locks
    a thread holds and validates that they are acquired in the correct order.
    Attempting to acquire a lock with lower priority while holding one with
    higher priority raises an AssertionError.

    Lock priority is determined by the 'order' parameter (lower number = higher
    priority). Always acquire locks in ascending order by priority number.

    Semantic equivalence with RWLock
    --------------------------------
    OrderedLock delegates its actual locking to an internal RWLock, so
    ``.read()`` really is a shared read and ``.write()`` is an exclusive
    write. This matters for tests: if OrderedLock serialized reads (as a
    previous revision did via plain ``threading.Lock``), any race that
    requires two concurrent readers could never surface in debug mode but
    could still fire in production. By wrapping RWLock, debug runs exercise
    the same concurrency model production uses, while still catching
    ordering violations.

    Examples of correct and incorrect usage:

    CORRECT: Acquire in priority order (1 before 2)
        with state.lock:              # order=1
            with state.alert_lock:    # order=2
                pass

    INCORRECT: Violates lock order (would deadlock)
        with state.alert_lock:        # order=2 acquired first
            with state.lock:          # order=1 — WRONG! Lower order must come first
                pass

    Usage:
        # Define in state initialization:
        self.lock = OrderedLock("state.lock", order=1)
        self.alert_lock = OrderedLock("state.alert_lock", order=2)

        # Use like normal locks:
        with self.lock:
            # ... critical section
    """

    # Thread-local storage tracking which locks (by order) each thread holds
    _thread_locks = threading.local()

    def __init__(self, name: str, order: int):
        """Initialize an ordered lock.

        Args:
            name: Human-readable lock name (e.g., "state.lock")
            order: Priority level (lower number = higher priority, must be
                   acquired first). If acquiring multiple locks, always
                   acquire in ascending order.
        """
        # Underlying lock is a real RWLock so read()/write() preserve their
        # concurrency semantics even when debug ordering is enabled.
        self._rwlock = RWLock(name=name)
        self.name = name
        self.order = order

    def _get_held_locks(self) -> dict[str, int]:
        """Get dict of locks held by current thread."""
        if not hasattr(self._thread_locks, 'locks'):
            self._thread_locks.locks = {}
        held: dict[str, int] = self._thread_locks.locks
        return held

    def _check_order(self) -> None:
        """Raise AssertionError if acquiring self would violate the lock hierarchy."""
        if not DEBUG_LOCK_ORDERING:
            return
        held = self._get_held_locks()
        # Cannot acquire a lower-order (higher-priority) lock while holding a
        # higher-order (lower-priority) one.
        for held_name, held_order in held.items():
            if held_order > self.order:
                raise AssertionError(
                    f"Lock ordering violation: attempting to acquire {self.name} "
                    f"(order={self.order}) while holding {held_name} (order={held_order}). "
                    f"Always acquire locks in descending order by priority (ascending by order number)."
                )

    def _track(self) -> None:
        """Record that the current thread holds this lock."""
        if DEBUG_LOCK_ORDERING:
            self._get_held_locks()[self.name] = self.order

    def _untrack(self) -> None:
        """Record that the current thread has released this lock."""
        if DEBUG_LOCK_ORDERING:
            held = self._get_held_locks()
            if self.name in held:
                del held[self.name]

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        """Acquire the lock (exclusive / write), enforcing lock ordering in debug mode.

        Args:
            blocking: If True, block until lock is acquired.
            timeout: Timeout in seconds (-1 = infinite).

        Returns:
            True if lock was acquired, False if timeout expired.

        Raises:
            AssertionError: In debug mode, if this would violate lock ordering.
        """
        self._check_order()
        acquired: bool = self._rwlock.acquire(blocking=blocking, timeout=timeout)
        if acquired:
            self._track()
        return acquired

    def release(self):
        """Release the lock (exclusive / write)."""
        self._rwlock.release()
        self._untrack()

    def __enter__(self):
        """Context manager entry: acquire exclusive lock."""
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit: release exclusive lock."""
        self.release()
        return False

    @contextmanager
    def read(self):
        """Acquire the lock in shared (read) mode.

        Unlike the previous revision of OrderedLock (which treated read as
        exclusive), this now delegates to an underlying RWLock so multiple
        threads can hold the read lock simultaneously even in debug mode —
        matching production semantics so concurrent-read races can surface
        under test.
        """
        self._check_order()
        with self._rwlock.read():
            self._track()
            try:
                yield
            finally:
                self._untrack()

    @contextmanager
    def write(self):
        """Acquire the lock in exclusive (write) mode."""
        self._check_order()
        with self._rwlock.write():
            self._track()
            try:
                yield
            finally:
                self._untrack()


def enable_debug_lock_ordering(enabled: bool = True):
    """Enable or disable lock ordering validation in debug mode.

    Call this early in application startup if you want to validate lock
    ordering. Useful for catching subtle deadlock bugs during development.

    Example:
        from utils.locks import enable_debug_lock_ordering
        enable_debug_lock_ordering(True)  # Check ordering during tests
    """
    global DEBUG_LOCK_ORDERING
    DEBUG_LOCK_ORDERING = enabled
    if enabled:
        logger.info("Lock ordering validation enabled (debug mode)")
    else:
        logger.info("Lock ordering validation disabled")
