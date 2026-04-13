"""Test helpers — polling waiters that replace fixed time.sleep() calls.

Why: every fixed sleep is a flakiness vector. Slow CI, busy machine, GIL
contention — all push real timing past the test's hard-coded delay. The
fix is *poll* on the condition that actually matters.
"""

import time
from typing import Callable, Any


def wait_for(
    condition: Callable[[], Any],
    timeout: float = 5.0,
    poll: float = 0.005,
    message: str = "",
) -> Any:
    """Poll `condition()` until it returns truthy or timeout elapses.

    Returns the truthy value (so tests can use it directly).
    Raises AssertionError on timeout, including the optional message.

    Args:
        condition: callable returning a value (truthy = done)
        timeout: maximum seconds to wait (default 5s)
        poll: seconds between polls (default 5ms — fast feedback)
        message: text shown on AssertionError if timeout hit

    Examples:
        # Wait for a thread to set a flag
        wait_for(lambda: state.ble_active is True)

        # Wait for a counter and use the result
        n = wait_for(lambda: state.write_queue.qsize() if state.write_queue.qsize() > 0 else None)

        # Custom timeout
        wait_for(lambda: detector.is_ready(), timeout=10.0,
                 message="detector never reported ready")
    """
    deadline = time.monotonic() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"wait_for() timed out after {timeout}s"
                + (f": {message}" if message else "")
            )
        time.sleep(poll)


def wait_until_equal(
    getter: Callable[[], Any],
    expected: Any,
    timeout: float = 5.0,
    poll: float = 0.005,
    message: str = "",
) -> None:
    """Poll `getter()` until it returns exactly `expected` or timeout.

    Distinguished from wait_for() by checking equality (not truthiness),
    so it works with values like 0, False, "" that wait_for() can't wait for.
    """
    deadline = time.monotonic() + timeout
    last_seen: Any = None
    while True:
        last_seen = getter()
        if last_seen == expected:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"wait_until_equal() timed out after {timeout}s: "
                f"expected {expected!r}, last saw {last_seen!r}"
                + (f" ({message})" if message else "")
            )
        time.sleep(poll)
