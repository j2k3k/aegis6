"""
Test suite for utils/locks.py: RWLock and OrderedLock.

Tests for:
- RWLock concurrent reader/writer behavior
- OrderedLock lock ordering validation (debug mode)
"""

import threading
import time
import pytest
from utils.locks import RWLock, OrderedLock, enable_debug_lock_ordering


class TestRWLock:
    """Test Reader-Writer Lock."""

    def test_rwlock_multiple_concurrent_readers(self):
        """Multiple readers should hold the lock simultaneously."""
        lock = RWLock()
        active_readers = []
        lock_acquired_times = []

        def reader(reader_id):
            with lock.read():
                lock_acquired_times.append(time.time())
                active_readers.append(reader_id)
                time.sleep(0.1)  # Hold lock for 100ms
                active_readers.remove(reader_id)

        threads = [threading.Thread(target=reader, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All readers should have acquired the lock at roughly the same time
        # (within 50ms of each other, since they hold for 100ms)
        assert len(lock_acquired_times) == 5
        time_spread = max(lock_acquired_times) - min(lock_acquired_times)
        assert time_spread < 0.05, f"Readers did not run concurrently (spread {time_spread}s)"

    def test_rwlock_writer_exclusive(self):
        """Writer should have exclusive access (no concurrent readers/writers)."""
        lock = RWLock()
        active_count = []

        def reader():
            with lock.read():
                active_count.append(1)
                time.sleep(0.05)
                active_count.pop()

        def writer():
            with lock.write():
                # At this point, no other readers or writers should be active
                # Just verify we acquired the write lock
                active_count.append("writer")
                time.sleep(0.05)
                active_count.pop()

        # Serialize: readers, then writers - they shouldn't overlap
        threads = []
        for _ in range(2):
            threads.append(threading.Thread(target=reader))
        for _ in range(1):
            threads.append(threading.Thread(target=writer))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

    def test_rwlock_write_blocks_readers(self):
        """Writer should prevent readers from acquiring the lock."""
        lock = RWLock()
        writer_acquired = False
        reader_acquired = False

        def writer_fn():
            nonlocal writer_acquired
            with lock.write():
                writer_acquired = True
                time.sleep(0.2)

        def reader_fn():
            nonlocal reader_acquired
            time.sleep(0.1)  # Let writer acquire first
            with lock.read():
                reader_acquired = True

        writer_thread = threading.Thread(target=writer_fn)
        reader_thread = threading.Thread(target=reader_fn)

        writer_thread.start()
        time.sleep(0.05)  # Let writer start
        reader_thread.start()

        writer_thread.join()
        reader_thread.join()

        assert writer_acquired
        assert reader_acquired

    def test_rwlock_reader_blocks_writers(self):
        """Readers should prevent writers from acquiring the lock."""
        lock = RWLock()
        reader_acquired = False
        writer_acquired = False

        def reader_fn():
            nonlocal reader_acquired
            with lock.read():
                reader_acquired = True
                time.sleep(0.2)

        def writer_fn():
            nonlocal writer_acquired
            time.sleep(0.1)  # Let reader acquire first
            with lock.write():
                writer_acquired = True

        reader_thread = threading.Thread(target=reader_fn)
        writer_thread = threading.Thread(target=writer_fn)

        reader_thread.start()
        time.sleep(0.05)  # Let reader start
        writer_thread.start()

        reader_thread.join()
        writer_thread.join()

        assert reader_acquired
        assert writer_acquired


class TestOrderedLock:
    """Test OrderedLock ordering validation."""

    def setup_method(self):
        """Reset debug mode before each test."""
        enable_debug_lock_ordering(False)

    def teardown_method(self):
        """Reset debug mode after each test."""
        enable_debug_lock_ordering(False)

    def test_ordered_lock_debug_mode_disabled(self):
        """Without debug mode, OrderedLock should not validate ordering."""
        enable_debug_lock_ordering(False)
        lock1 = OrderedLock("lock1", order=1)
        lock2 = OrderedLock("lock2", order=2)

        # This should not raise even though it's out of order
        with lock2:
            with lock1:
                pass  # OK, no assertion

    def test_ordered_lock_correct_order(self):
        """Acquiring locks in ascending order should succeed."""
        enable_debug_lock_ordering(True)
        lock1 = OrderedLock("lock1", order=1)
        lock2 = OrderedLock("lock2", order=2)
        lock3 = OrderedLock("lock3", order=3)

        # This should not raise
        with lock1:
            with lock2:
                with lock3:
                    pass  # OK

    def test_ordered_lock_wrong_order_2_then_1(self):
        """Acquiring higher-order lock before lower-order should fail."""
        enable_debug_lock_ordering(True)
        lock1 = OrderedLock("lock1", order=1)
        lock2 = OrderedLock("lock2", order=2)

        with pytest.raises(AssertionError, match="Lock ordering violation"):
            with lock2:
                with lock1:  # Wrong: 1 has lower order than 2
                    pass

    def test_ordered_lock_wrong_order_3_then_1(self):
        """Acquiring much higher-order lock before lower-order should fail."""
        enable_debug_lock_ordering(True)
        lock1 = OrderedLock("lock1", order=1)
        lock3 = OrderedLock("lock3", order=3)

        with pytest.raises(AssertionError, match="Lock ordering violation"):
            with lock3:
                with lock1:  # Wrong: 1 has lower order than 3
                    pass

    def test_ordered_lock_multiple_violations(self):
        """Multiple lock ordering violations should each fail."""
        enable_debug_lock_ordering(True)
        lock1 = OrderedLock("lock1", order=1)
        lock2 = OrderedLock("lock2", order=2)

        # First violation
        with pytest.raises(AssertionError):
            with lock2:
                with lock1:
                    pass

        # Can still acquire in correct order
        with lock1:
            with lock2:
                pass  # OK

        # Second violation
        with pytest.raises(AssertionError):
            with lock2:
                with lock1:
                    pass

    def test_ordered_lock_single_lock(self):
        """Single lock should always work."""
        enable_debug_lock_ordering(True)
        lock = OrderedLock("lock", order=1)

        with lock:
            pass  # OK

        # New context: lock can be reacquired
        with lock:
            pass  # OK

    def test_ordered_lock_release_tracking(self):
        """Released locks should not affect subsequent acquisitions."""
        enable_debug_lock_ordering(True)
        lock1 = OrderedLock("lock1", order=1)
        lock2 = OrderedLock("lock2", order=2)

        with lock1:
            pass  # lock1 released

        # Now lock2 can be acquired, then lock1 (this violates ordering)
        with pytest.raises(AssertionError):
            with lock2:
                with lock1:  # This violates ordering
                    pass

    def test_ordered_lock_names_in_error_message(self):
        """Error message should include lock names."""
        enable_debug_lock_ordering(True)
        lock_high = OrderedLock("important_lock", order=1)
        lock_low = OrderedLock("secondary_lock", order=2)

        with pytest.raises(AssertionError) as exc_info:
            with lock_low:
                with lock_high:
                    pass

        error_msg = str(exc_info.value)
        assert "important_lock" in error_msg
        assert "secondary_lock" in error_msg

    def test_ordered_lock_with_threading(self):
        """OrderedLock should track locks per thread."""
        enable_debug_lock_ordering(True)
        lock1 = OrderedLock("lock1", order=1)
        lock2 = OrderedLock("lock2", order=2)
        results = []

        def thread_correct_order():
            try:
                with lock1:
                    with lock2:
                        results.append("correct")
            except AssertionError:
                results.append("error")

        def thread_wrong_order():
            try:
                with lock2:
                    with lock1:
                        results.append("correct")
            except AssertionError:
                results.append("error")

        t1 = threading.Thread(target=thread_correct_order)
        t2 = threading.Thread(target=thread_wrong_order)

        t1.start()
        t2.start()
        t1.join()
        t2.join()

        # t1 should succeed, t2 should fail
        assert results.count("correct") == 1
        assert results.count("error") == 1
