"""ThreadSafeEngine — base class for engines with internal locks.

Lock Semantics
==============
Aegis-6 uses two lock layers:

1. **state.lock** (global RWLock) — protects shared mutable state:
   ``device_history``, ``ble_devices``, ``probe_tracker``, etc.
   - ``with state.lock:`` for writes
   - ``with state.lock.read():`` for concurrent reads

2. **self._lock** (per-engine Lock) — protects engine-internal data:
   profiles, caches, counters, background thread state.

Deadlock Prevention
-------------------
NEVER hold ``self._lock`` while acquiring ``state.lock`` (or vice versa).
Always release one lock before acquiring the other:

    # CORRECT: sequential acquisition
    with self._lock:
        snapshot = dict(self._internal_data)
    with state.lock.read():
        dev = state.device_history.get(bssid)

    # WRONG: nested acquisition — DEADLOCK RISK
    with self._lock:
        with state.lock:  # <-- never do this
            ...

Subclass Pattern
----------------
Subclass ``ThreadSafeEngine`` to get a pre-configured ``self._lock`` and
standard ``prune_stale()`` / ``get_status()`` hooks::

    class MyEngine(ThreadSafeEngine):
        def __init__(self):
            super().__init__()
            self._data = {}

        def update(self, key, value):
            with self._lock:
                self._data[key] = value

        def prune_stale(self, now=None):
            with self._lock:
                # remove old entries
                ...
"""

import threading
import time
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class ThreadSafeEngine:
    """Base class for engines that maintain internal thread-safe state.

    Provides:
      - ``self._lock``: a ``threading.Lock`` for internal data protection
      - ``prune_stale(now)``: override to implement age-based cleanup
      - ``get_status()``: override to return engine health/metrics
      - ``reset()``: override to clear all internal state

    LOCK INVARIANT: self._lock must NEVER be held when acquiring state.lock.
    """

    def __init__(self):
        self._lock = threading.Lock()

    def prune_stale(self, now: Optional[float] = None) -> int:
        """Remove expired entries. Returns count removed. Override in subclass."""
        return 0

    def get_status(self) -> dict:
        """Return engine health/metrics dict. Override in subclass."""
        return {"status": "running"}

    def reset(self) -> None:
        """Clear all internal state. Override in subclass."""
        pass
