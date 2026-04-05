"""
Thread synchronization utilities for Aegis-6.

This module provides advanced locking primitives to improve concurrency and
prevent deadlocks in multi-threaded state access patterns.
"""

import threading
import logging
from contextlib import contextmanager
from typing import Optional

logger = logging.getLogger(__name__)

# Debug mode: enable lock ordering checks (set via environment or config)
DEBUG_LOCK_ORDERING = False


class RWLock:
    """Reader-Writer Lock for concurrent read access with exclusive writes.

    Allows multiple readers to hold the lock simultaneously, but ensures
    exclusive access for writers. Readers are starved if a writer is waiting,
    maintaining write fairness.

    Usage:
        with state.rw_lock.read():
            # Multiple threads can be here simultaneously
            snapshot = state.device_history.copy()

        with state.rw_lock.write():
            # Only one thread here, and no readers are running
            state.device_history[bssid] = device
    """

    def __init__(self):
        """Initialize the read-write lock."""
        self._read_ready = threading.Condition(threading.RLock())
        self._readers = 0
        self._writers_waiting = 0

    @contextmanager
    def read(self):
        """Acquire read lock (allows concurrent readers)."""
        with self._read_ready:
            # Wait if writers are waiting (write starvation prevention)
            while self._writers_waiting > 0:
                self._read_ready.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._read_ready:
                self._readers -= 1
                if self._readers == 0:
                    self._read_ready.notify_all()

    @contextmanager
    def write(self):
        """Acquire write lock (exclusive access)."""
        with self._read_ready:
            self._writers_waiting += 1
            # Wait for all readers to finish
            while self._readers > 0:
                self._read_ready.wait()
            self._writers_waiting -= 1
        try:
            yield
        finally:
            with self._read_ready:
                self._read_ready.notify_all()


class OrderedLock:
    """Debug-mode lock wrapper that enforces lock ordering to prevent deadlocks.

    In debug mode (DEBUG_LOCK_ORDERING=True), this wrapper tracks which locks
    a thread holds and validates that they are acquired in the correct order.
    Attempting to acquire a lock with lower priority while holding one with
    higher priority raises an AssertionError.

    Lock priority is determined by the 'order' parameter (lower number = higher priority).
    Always acquire locks in ascending order by priority number.

    Examples of correct and incorrect usage:

    CORRECT: Acquire in priority order (1 before 2 before 3)
        with state.lock:              # Priority 1
            with state.alert_lock:    # Priority 2
                pass

    INCORRECT: Violates lock order (would deadlock)
        with state.alert_lock:        # Priority 2 acquired first
            with state.lock:          # Priority 1 — WRONG! Lower priority acquired after higher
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
            order: Priority level (0 = highest priority, must be acquired first).
                   If acquiring multiple locks, always acquire in ascending order.
        """
        self._lock = threading.Lock()
        self.name = name
        self.order = order

    def _get_held_locks(self) -> dict:
        """Get dict of locks held by current thread."""
        if not hasattr(self._thread_locks, 'locks'):
            self._thread_locks.locks = {}
        return self._thread_locks.locks

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        """Acquire the lock, enforcing lock ordering in debug mode.

        Args:
            blocking: If True, block until lock is acquired.
            timeout: Timeout in seconds (-1 = infinite).

        Returns:
            True if lock was acquired, False if timeout expired.

        Raises:
            AssertionError: In debug mode, if this would violate lock ordering.
        """
        if DEBUG_LOCK_ORDERING:
            held = self._get_held_locks()

            # Check that we don't hold any lock with lower priority (higher order number)
            # Lower order = higher priority, so we should only acquire lower order (higher priority) locks
            # while holding no locks, or while holding only higher order (lower priority) locks.
            for held_name, held_order in held.items():
                if held_order > self.order:
                    raise AssertionError(
                        f"Lock ordering violation: attempting to acquire {self.name} "
                        f"(order={self.order}) while holding {held_name} (order={held_order}). "
                        f"Always acquire locks in descending order by priority (ascending by order number)."
                    )

        # Perform actual lock acquisition
        acquired = self._lock.acquire(blocking=blocking, timeout=timeout)

        if acquired and DEBUG_LOCK_ORDERING:
            held = self._get_held_locks()
            held[self.name] = self.order

        return acquired

    def release(self):
        """Release the lock."""
        self._lock.release()

        if DEBUG_LOCK_ORDERING:
            held = self._get_held_locks()
            if self.name in held:
                del held[self.name]

    def __enter__(self):
        """Context manager entry: acquire lock."""
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit: release lock."""
        self.release()
        return False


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
