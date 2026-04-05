"""
Aegis-6 Global Runtime State

All shared mutable state lives here. Thread-safe access via state.lock.

Architecture: GlobalState composes domain classes from state_domains.py
and proxies attribute access via __getattr__. All existing `state.foo`
patterns work unchanged — see state_domains.py for domain groupings.

═══════════════════════════════════════════════════════════════════════════════
LOCK HIERARCHY DOCUMENTATION
═══════════════════════════════════════════════════════════════════════════════

Aegis-6 uses four synchronization primitives to prevent deadlock and race
conditions. Always acquire locks in the order specified below; never acquire
a lower-numbered lock while holding a higher-numbered one.

LOCK ORDER (from highest to lowest priority):
  1. state.lock (primary global lock)
  2. state.alert_lock
  3. state.service_lock
  4. state.gps_cache_lock (lowest priority)

DETAILED LOCK RESPONSIBILITIES:

  ├─ Level 1: state.lock (main global state lock)
  │  ├─ Protected data structures:
  │  │  • device_history (all device tracking info)
  │  │  • authorized_devices (whitelisted MAC addresses)
  │  │  • muted_ouis / muted_ssids (suppression lists)
  │  │  • All detection state (_detection domain attributes)
  │  │  • p2p_sessions, p2p_graph (correlation chains)
  │  │  • gps_track (GPS history)
  │  │  • Learning mode state (learning_mode, learned_devices)
  │  ├─ Held by: device handlers, detection engines, learning engine, pruning
  │  ├─ Typical duration: <100ms (snapshot operations)
  │  └─ Example: acquiring device_history snapshot, checking SSID muting
  │
  ├─ Level 2: state.alert_lock (alert emission and cooldowns)
  │  ├─ Protected data structures:
  │  │  • _alert_cooldowns (per-anomaly-type-bssid timestamps)
  │  │  • recent_alerts (alert deque)
  │  │  • _alert_callbacks (callback list)
  │  ├─ Held by: emit_alert(), alert dedup, escalation
  │  ├─ Typical duration: <10ms (check and update)
  │  └─ Rule: Hold ONLY alert_lock, never acquire state.lock while holding this
  │     (reverse operation: acquire state.lock first, then alert_lock if needed)
  │
  ├─ Level 3: state.service_lock (service status dictionary)
  │  ├─ Protected data structures:
  │  │  • service_status (status dict for all services)
  │  ├─ Held by: engine_init, status reporting, health checks
  │  ├─ Typical duration: <5ms (read/write status)
  │  └─ Rule: Never acquire state.lock or alert_lock while holding this
  │
  └─ Level 4: state.gps_cache_lock (GPS position cache)
     ├─ Protected data structures:
     │  • gps_cache (atomic GPS position dict {lat, lon, alt, speed, heading, ...})
     ├─ Held by: GPS handlers, location-based filtering
     ├─ Typical duration: <5ms (atomic dict swap)
     └─ Rule: Never acquire higher-numbered locks while holding this

ADDING NEW LOCKS
────────────────────────────────────────────────────────────────────────────
When introducing a new synchronization primitive:

  1. Assign it a priority level (lower number = higher priority)
  2. Insert it into the lock hierarchy above in the appropriate position
  3. Document which modules use it
  4. Update this docstring
  5. Audit all existing lock acquisition code to respect the new order
  6. Use OrderedLock from utils.locks for debug-mode validation (see below)

DEBUG-MODE LOCK ORDERING VALIDATION — Finding #8 MITIGATION
────────────────────────────────────────────────────────────────────────────
To catch deadlock bugs during development and testing, use OrderedLock from
utils/locks.py to wrap synchronization primitives. This is incremental: you can
wrap new locks without changing existing code.

EXAMPLE: Wrapping existing locks incrementally
  from utils.locks import OrderedLock, enable_debug_lock_ordering

  # At startup or in tests:
  enable_debug_lock_ordering(True)

  # Then wrap each lock (can be done one at a time):
  self.lock = OrderedLock("state.lock", order=1)
  self.alert_lock = OrderedLock("state.alert_lock", order=2)
  self.service_lock = OrderedLock("state.service_lock", order=3)
  self.gps_cache_lock = OrderedLock("state.gps_cache_lock", order=4)

When enabled, OrderedLock validates that locks are acquired in the correct
order (by priority number, ascending) and raises AssertionError if violated.
This is invaluable for CI/test environments to catch subtle race condition
and potential deadlock bugs.

CURRENT STATUS: OrderedLock utility is available in utils/locks.py but not yet
integrated into state.py. Wrapping state.lock, alert_lock, service_lock, and
gps_cache_lock with OrderedLock can be done incrementally as part of future
refactoring work. The utility is ready to use immediately in tests.

EXAMPLE: CORRECT vs INCORRECT ACQUISITION
────────────────────────────────────────────────────────────────────────────
CORRECT: Acquire in priority order
  with state.lock:                    # Level 1: acquire outer lock
      dev = state.device_history.get(bssid)
      with state.alert_lock:          # Level 2: can safely nest
          if _should_emit_alert(dev):
              emit_alert(...)         # checks cooldown

INCORRECT: Violates lock order (DEADLOCK RISK)
  with state.alert_lock:              # Level 2: acquired first (oops!)
      key = f"{anomaly_type}:{bssid}"
      with state.lock:                # Level 1: acquiring lower-priority lock!
          # DEADLOCK: if another thread has state.lock and tries alert_lock
          dev = state.device_history.get(bssid)

INCORRECT: Holding state.lock across I/O (STALLING OTHER THREADS)
  with state.lock:                    # Very bad: holding during I/O
      ze = state.zone_engine
      ze.should_suppress_alert(...)   # Slow I/O call — blocks all device processing!

CORRECT: Release lock for I/O
  with state.lock:
      ze = state.zone_engine          # Just grab reference under lock
  # Release lock before slow I/O
  if ze and ze.should_suppress_alert(...):  # I/O outside lock
      return

MODULES AND THEIR LOCK USAGE
────────────────────────────────────────────────────────────────────────────
state.lock:
  • wifi_handler.py — device tracking updates
  • ble_handler.py — BLE device state updates
  • detection/airsnitch.py — MAC sequence tracking
  • detection/ (all detection engines) — state updates
  • analysis/ — device fingerprinting and analysis
  • agent_tools.py — agent queries to device state
  • database.py — device sync to persistent store
  • learning_engine.py — learning mode state updates

state.alert_lock:
  • state.emit_alert() — cooldown check-then-update
  • alerts/dedup.py — deduplication state
  • alerts/escalation.py — escalation state
  • alerts/lifecycle.py — lifecycle tracking

state.service_lock:
  • engine_init.py — initialization status updates
  • health checks — service availability reporting
  • orchestrator.py — multi-service coordination

state.gps_cache_lock:
  • gps_handler.py — atomic cache updates
  • location_filters.py — safe cache snapshots

═══════════════════════════════════════════════════════════════════════════════
"""
from __future__ import annotations

import time
import threading
import logging
import queue
from queue import Queue
from typing import Dict, Optional, Any
from collections import deque

from config import CONFIG
from models import AlertRecord, DeviceState
from state_domains import (
    _DeviceTracking, _EngineRegistry, _SensorHardware,
    _AlertState, _DetectionState, _OperatorConfig,
)
from utils.locks import RWLock, OrderedLock, enable_debug_lock_ordering

logger = logging.getLogger(__name__)


class GlobalState:
    # Domain instances stored under these names (used by __getattr__)
    _DOMAIN_ATTRS = (
        "_devices", "_engines", "_sensor", "_alerts",
        "_detection", "_operator",
    )

    def __init__(self):
        # ── Synchronization primitives (stay on self) ─────────
        # Lock ordering (always acquire in this order to avoid deadlock):
        #   1. state.lock          — main lock for device_history, authorized_devices,
        #                            muted_ouis/ssids, detection state, p2p chains
        #   2. state.alert_lock    — alert emission cooldowns and dedup
        #   3. state.service_lock  — service_status dict (in state_domains._OperatorConfig)
        #   4. state.gps_cache_lock — GPS cache (in state_domains._SensorHardware)
        # Never acquire a lower-numbered lock while holding a higher-numbered one.

        # Debug mode integration: Use OrderedLock when debug=True to validate lock ordering
        debug_mode = CONFIG.get("debug", False)
        if debug_mode:
            enable_debug_lock_ordering(True)
            self.lock = OrderedLock("state.lock", order=1)
            self.alert_lock = OrderedLock("state.alert_lock", order=2)
        else:
            self.lock = threading.Lock()
            self.alert_lock = threading.Lock()

        # ── Read-write lock for high-frequency read paths ─────
        # Allows concurrent readers (e.g., query_devices, memory_stats) but exclusive
        # writers. Use with state.rw_lock.read() / state.rw_lock.write().
        #
        # INCREMENTAL ADOPTION STRATEGY (Finding #5):
        # - Reads that don't modify state use state.rw_lock.read()
        # - Writes continue using state.lock (backward compatible)
        # - The rw_lock and lock are independent: state.lock holders have implicit
        #   write access; state.rw_lock.read() holders have explicit read access
        #
        # Hot read paths that have been converted to use rw_lock.read():
        #   - memory_stats() — reads all trackers (high frequency)
        #   - get_device_snapshot() — snapshots device_history (frequent)
        #   - get_device() — single device lookup (frequent)
        #   - Query tools in agent_tools.py (frequent calls)
        #
        # All write operations continue using state.lock, ensuring backward
        # compatibility while allowing reader concurrency. Future work could
        # convert write paths to use state.rw_lock.write() for further improvement.
        # See INCREMENTAL IMPROVEMENT note in Finding #5 of tech debt audit.
        self.rw_lock = RWLock()

        self.shutdown = threading.Event()
        self.gps_reload = threading.Event()  # Signal GPS poller to restart with new config
        self.start_time: float = time.time()

        # ── Write / signal queues ─────────────────────────────
        self.write_queue: Queue = Queue(maxsize=10000)
        self.signal_queue: Queue = Queue(maxsize=5000)
        self.alert_queue: Queue = Queue(maxsize=50000)
        self._alert_queue_full_count: int = 0

        # ── PCAP replay packet timestamp ────────────────────
        # Set by pcap_replay._replay_loop() before each packet_handler() call.
        # When set (> 0), emit_alert uses this instead of time.time() so alerts
        # carry the original capture timestamp from the PCAP file.
        self.replay_packet_time: float = 0.0

        # ── Domain composition ────────────────────────────────
        self._devices = _DeviceTracking()
        self._engines = _EngineRegistry()
        self._sensor = _SensorHardware()
        self._alerts = _AlertState()
        self._detection = _DetectionState()
        self._operator = _OperatorConfig()

        self._domain_instances = (
            self._devices, self._engines, self._sensor,
            self._alerts, self._detection, self._operator,
        )

    def __getattr__(self, name):
        """Proxy attribute access to domain classes.

        Only called when normal lookup (instance __dict__, class MRO) fails.
        Once an attribute is written directly on self (e.g. state.X = val),
        subsequent reads find it on the instance without hitting this method.
        """
        # Guard: dunder names and _domain_instances itself to prevent
        # infinite recursion during __init__ / pickling / deepcopy.
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        # Search domains
        for domain in self.__dict__.get("_domain_instances", ()):
            try:
                return getattr(domain, name)
            except AttributeError:
                continue
        raise AttributeError(
            f"'{type(self).__name__}' has no attribute '{name}'"
        )

    # ── Service status (thread-safe) ─────────────────────────

    def set_service_status(self, name: str, status: dict) -> None:
        """Thread-safe update to service_status[name]."""
        with self.service_lock:
            self.service_status[name] = status

    def get_service_status_snapshot(self) -> dict[str, Any]:
        """Thread-safe copy of all service statuses."""
        with self.service_lock:
            return dict(self.service_status)

    # ── GPS helpers ──────────────────────────────────────────

    def set_gps_cache_atomic(self, **kwargs: Any) -> None:
        """Atomically update GPS cache by building new dict and swapping reference."""
        with self.gps_cache_lock:
            new_cache = dict(self.gps_cache)
            new_cache.update(kwargs)
            self.gps_cache = new_cache

    def get_gps_track_fresh(self, max_age: float = 30.0) -> deque:
        """Return GPS track points not older than max_age seconds."""
        with self.lock:
            now = time.time()
            result = deque(maxlen=self.gps_track.maxlen)
            for point in self.gps_track:
                if now - point.timestamp <= max_age:
                    result.append(point)
            return result

    def get_gps_if_fresh(self, max_age: float = 30.0) -> dict[str, Any] | None:
        """Return GPS cache dict only if timestamp is within max_age seconds."""
        with self.gps_cache_lock:
            now = time.time()
            timestamp = self.gps_cache.get("timestamp", 0)
            if timestamp > 0 and now - timestamp <= max_age:
                return dict(self.gps_cache)
            return None

    # ── Device accessors ─────────────────────────────────────

    def get_device(self, bssid: str) -> DeviceState | None:
        """Thread-safe single device lookup.

        OPTIMIZATION: Uses read lock for concurrent reader access (frequent lookup).
        """
        with self.rw_lock.read():
            return self._devices.device_history.get(bssid)

    def get_device_snapshot(self) -> dict[str, DeviceState]:
        """Thread-safe shallow copy of device_history.

        OPTIMIZATION: Uses read lock for concurrent reader access (frequent operation).
        """
        with self.rw_lock.read():
            return dict(self._devices.device_history)

    # ── Alert emission ───────────────────────────────────────

    def emit_alert(self, anomaly_type: str, bssid: str, severity: str,
                   details: str = "", cooldown: float = 30.0) -> None:
        """Thread-safe alert emission with per-type+bssid cooldown."""
        from utils.validation import sanitize_alert_details
        details = sanitize_alert_details(details)

        # Startup grace period
        from config import CONFIG
        grace_sec = CONFIG.get("startup_grace_period", 60)
        if grace_sec > 0 and severity != "CRITICAL":
            uptime = time.time() - self.start_time
            if uptime < grace_sec:
                return

        # SSID-based suppression
        with self.lock:
            if self.muted_ssids:
                dev = self.device_history.get(bssid)
                if dev:
                    dev_ssid = getattr(dev, 'last_ssid', '')
                    if dev_ssid and dev_ssid in self.muted_ssids:
                        return
            # Snapshot zone_engine reference under lock to avoid holding lock during call
            ze = self.zone_engine

        # Zone-based suppression (outside lock to avoid holding it during potentially slow call)
        if ze:
            try:
                if ze.should_suppress_alert(bssid, anomaly_type):
                    logger.debug(
                        f"Alert suppressed by zone policy: {anomaly_type} for {bssid}"
                    )
                    return
            except Exception as e:
                logger.debug(f"State update failed: {e}")

        key = f"{anomaly_type}:{bssid}"
        now = time.time()
        # Use PCAP packet timestamp when replaying, wall clock otherwise
        alert_ts = self.replay_packet_time if self.replay_packet_time > 0 else now

        # Atomic check-then-update under alert_lock
        with self.alert_lock:
            last = self._alert_cooldowns.get(key, 0)
            if now - last < cooldown:
                return
            self._alert_cooldowns[key] = now

            alert = AlertRecord(
                timestamp=alert_ts, bssid=bssid,
                anomaly_type=anomaly_type, severity=severity,
                details=details,
            )
            try:
                self.alert_queue.put_nowait(alert)
            except queue.Full:
                self._alert_queue_full_count += 1
                if self._alert_queue_full_count <= 1 or self._alert_queue_full_count % 100 == 0:
                    logger.warning("Alert queue full (dropped %d so far), dropping oldest to make room",
                                   self._alert_queue_full_count)
                try:
                    self.alert_queue.get_nowait()
                    self.alert_queue.put_nowait(alert)
                except queue.Empty as e:
                    logger.debug(f"Queue operation timed out: {e}")
            self.recent_alerts.append(alert)

        # Alert lifecycle
        if self.alert_lifecycle:
            try:
                identity_id = None
                if self.identity_engine:
                    p = self.identity_engine.get_identity(bssid)
                    identity_id = p.identity_id if p else None
                self.alert_lifecycle.create_alert(
                    anomaly_type, bssid, severity, details, identity_id)
            except Exception as e:
                logger.warning(f"Alert lifecycle error: {e}")

        # Fire registered callbacks
        for cb in self._alert_callbacks:
            try:
                cb(anomaly_type, bssid, severity, details)
            except Exception as e:
                logger.warning(f"Alert callback error: {e}")

    # ── Memory stats ─────────────────────────────────────────

    def memory_stats(self) -> dict[str, int]:
        """Thread-safe summary of all in-memory data structure sizes.

        OPTIMIZATION: Uses read lock for concurrent reader access (high-frequency metric).
        """
        # Read lock allows concurrent readers without blocking writes
        with self.rw_lock.read():
            stats = {
                "device_history": len(self.device_history),
                "ble_devices": len(self.ble_devices),
                "probe_tracker": len(self.probe_tracker),
                "mac_seq_tracker": len(self.mac_seq_tracker),
                "mac_bssid_map": len(self.mac_bssid_map),
                "mac_fingerprints": len(self.mac_fingerprints),
                "suspicion_tracker": len(self.suspicion_tracker),
                "detection_hits": len(self.detection_hits),
                "chain_candidates": len(self.chain_candidates),
                "vendor_cluster_tracker": len(self.vendor_cluster_tracker),
                "deauth_source_tracker": len(self.deauth_source_tracker),
                "mac_to_identity": len(self.mac_to_identity),
            }
        with self.alert_lock:
            stats["alert_cooldowns"] = len(self._alert_cooldowns)
            stats["recent_alerts"] = len(self.recent_alerts)
        stats["write_queue"] = self.write_queue.qsize()
        stats["alert_queue"] = self.alert_queue.qsize()
        return stats

    def check_memory_pressure(self) -> dict[str, Any]:
        """Check tracker sizes against configured limits and return pressure status.

        Returns a dict with:
            status: "ok" | "warning" | "critical"
            warnings: list of tracker names at warning/critical levels
            total_tracked_objects: sum of all tracker sizes
            tracker_sizes: dict mapping tracker name -> {current_size, limit, percent_used}

        Warning threshold: 80% of TRACKER_LIMITS
        Critical threshold: 95% of TRACKER_LIMITS
        """
        stats = self.memory_stats()

        # Get tracker limits from _DetectionState
        limits = getattr(self._detection, 'TRACKER_LIMITS', {})

        status = "ok"
        warnings = []
        tracker_sizes = {}

        # Check each tracked tracker
        for tracker_name, limit in limits.items():
            current = stats.get(tracker_name, 0)
            if current > 0:
                percent_used = (current / limit) * 100 if limit > 0 else 0
                tracker_sizes[tracker_name] = {
                    "current_size": current,
                    "limit": limit,
                    "percent_used": round(percent_used, 1),
                }

                # Check thresholds
                if percent_used >= 95:
                    status = "critical"
                    warnings.append(f"{tracker_name}: {current}/{limit} (95%+ critical)")
                elif percent_used >= 80:
                    if status != "critical":
                        status = "warning"
                    warnings.append(f"{tracker_name}: {current}/{limit} (80%+ warning)")

        total_tracked = sum(stats.values())

        return {
            "status": status,
            "warnings": warnings,
            "total_tracked_objects": total_tracked,
            "tracker_sizes": tracker_sizes,
        }


    # ── Pruning helper methods ───────────────────────────────

    def _prune_tracker_by_age(self, tracker: dict[str, Any], cutoff: float,
                              time_field: str | None = None) -> int:
        """Remove tracker entries older than cutoff timestamp.

        For dicts where values are plain timestamps, compare directly.
        For dicts where values are deques/lists of timestamps, filter the deque.

        Args:
            tracker: dict to prune (modified in-place)
            cutoff: timestamp; entries with timestamp < cutoff are removed
            time_field: if set, values are objects with this field (e.g. "last_seen").
                       if None, values are assumed to be direct timestamps or deques.

        Returns:
            count of pruned entries.
        """
        pruned = 0
        keys_to_delete = []

        for key, value in tracker.items():
            # Handle deque of timestamps
            if isinstance(value, deque):
                # Filter deque to keep only timestamps >= cutoff
                original_len = len(value)
                while value and value[0] <= cutoff:
                    value.popleft()
                pruned += original_len - len(value)
                # Mark empty deques for deletion
                if not value:
                    keys_to_delete.append(key)
            # Handle object with time_field
            elif time_field and hasattr(value, time_field):
                ts = getattr(value, time_field, 0)
                if ts <= cutoff:
                    keys_to_delete.append(key)
            # Handle dict values with time_field
            elif time_field and isinstance(value, dict):
                ts = value.get(time_field, 0)
                if ts <= cutoff:
                    keys_to_delete.append(key)
            # Handle direct timestamp values
            else:
                try:
                    if float(value) <= cutoff:
                        keys_to_delete.append(key)
                except (TypeError, ValueError) as e:
                    logger.debug(f"State conversion failed: {e}")

        for key in keys_to_delete:
            del tracker[key]
            pruned += 1

        return pruned

    def _prune_tracker_by_size(self, tracker: dict[str, Any], max_size: int) -> int:
        """Remove oldest entries if tracker exceeds max_size.

        For plain dicts, evicts keys in order (arbitrary but deterministic).
        For deque values, pops from left. Returns count of pruned entries.

        Args:
            tracker: dict to prune (modified in-place)
            max_size: maximum allowed size; if exceeded, oldest entries removed

        Returns:
            count of pruned entries.
        """
        if len(tracker) <= max_size:
            return 0

        excess = len(tracker) - max_size
        keys_to_delete = list(tracker.keys())[:excess]

        for key in keys_to_delete:
            del tracker[key]

        return excess

    # ── Pruning methods ──────────────────────────────────────

    def prune_core(self, now: float, max_device_age: float = 3600,
                   max_deauth_age: float = 60, max_probe_clients: int = 500) -> int:
        """Prune device_history, deauth entries, probe_tracker, p2p_sessions, ble_devices.

        Lock: must be called under self.lock (caller's responsibility).
        Note: This is a write operation; when called under self.lock, it implicitly
        has write permission to device_history and related structures.
        Returns: count of pruned entries.
        """
        pruned = 0

        # Device history — prune old entries by last_seen timestamp
        cutoff_device = now - max_device_age
        pruned += self._prune_tracker_by_age(
            self.device_history, cutoff_device, time_field='last_seen'
        )

        # Deauth pseudo-entries — separate logic for deauth_ prefixed keys
        # (same dict but different age threshold)
        stale_deauth = [k for k, dev in self.device_history.items()
                        if k.startswith("deauth_") and now - dev.last_seen > max_deauth_age]
        for k in stale_deauth:
            del self.device_history[k]
            pruned += 1

        # Probe tracker — capped by size
        pruned += self._prune_tracker_by_size(self.probe_tracker, max_probe_clients)

        # P2P sessions — prune by age
        pruned += self._prune_tracker_by_age(
            self.p2p_sessions, cutoff_device, time_field='last_seen'
        )

        # BLE devices — prune by age
        pruned += self._prune_tracker_by_age(
            self.ble_devices, cutoff_device, time_field='last_seen'
        )

        return pruned

    def prune_airsnitch(self, now: float, max_age: float = 600,
                        max_size: int = 1000) -> int:
        """Prune AirSnitch tracking dictionaries.

        Lock: must be called under self.lock (caller's responsibility).
        Returns: count of pruned entries.
        """
        pruned = 0
        det = self._detection
        cutoff = now - max_age

        # mac_seq_tracker (dict with "last_time" field)
        pruned += self._prune_tracker_by_age(
            det.mac_seq_tracker, cutoff, time_field='last_time'
        )

        # mac_bssid_map (orphaned entries)
        stale_bssid = [mac for mac in det.mac_bssid_map
                       if mac not in self.device_history
                       and mac not in det.mac_seq_tracker]
        for mac in stale_bssid[:200]:
            del det.mac_bssid_map[mac]
            pruned += 1

        # tods_burst_tracker (deque of timestamps)
        pruned += self._prune_tracker_by_age(det.tods_burst_tracker, cutoff)

        # broadcast_reflection_tracker (deque of timestamps)
        pruned += self._prune_tracker_by_age(det.broadcast_reflection_tracker, cutoff)

        # Capped trackers (size-based eviction)
        for tracker in (det.ap_broadcast_rate, det.ap_rssi_baseline,
                        det.ap_broadcast_baseline):
            pruned += self._prune_tracker_by_size(tracker, max_size)

        # Mesh tracking (dict with "last_seen" field)
        pruned += self._prune_tracker_by_age(
            det.mesh_beacons, cutoff, time_field='last_seen'
        )

        # Mesh action sources (orphaned entries)
        stale_mesh_act = [m for m in det.mesh_action_sources
                          if m not in self.device_history]
        for m in stale_mesh_act[:200]:
            del det.mesh_action_sources[m]
            pruned += 1

        return pruned

    def prune_unbounded(self, max_size: int = 10000) -> int:
        """Prune size-capped dictionaries by evicting LRU/oldest entries.

        Lock: must be called under self.lock (caller's responsibility).
        Returns: count of pruned entries.
        """
        pruned = 0
        det = self._detection
        op = self._operator

        # Trackers with custom sort keys (by timestamp field)
        _CAPS = [
            (det.suspicion_tracker, lambda x: x[1].get("last_flagged", 0), 5000),
            (det.detection_hits, lambda x: max(x[1].values()) if x[1] else 0, 5000),
            (det.vendor_cluster_tracker, lambda x: x[1].get("last_seen", 0), 5000),
            (det.new_ap_tracker, lambda x: x[1].get("first_seen", 0), 5000),
            (op.learned_devices, lambda x: x[1].get("first_seen", 0), 5000),
        ]
        for tracker, sort_key, keep in _CAPS:
            if len(tracker) > max_size:
                evict = sorted(tracker.items(), key=sort_key)[:-keep]
                for k, _ in evict:
                    del tracker[k]
                pruned += len(evict)

        # Smaller dicts — hard-cap to max_size using simple eviction
        for tracker in (det.clock_skew_cache, det.sn_continuity_candidates,
                        det.ie_fingerprint_to_macs, det.beacon_hash_baseline,
                        det.dual_role_tracker, det.esp_vendor_ies,
                        det.mac_to_identity, det.probe_response_tracker):
            pruned += self._prune_tracker_by_size(tracker, max_size)

        # AirSnitch bounded trackers
        for tracker in (det.ap_broadcast_baseline, det.ap_broadcast_rate,
                        det.ap_rssi_baseline):
            pruned += self._prune_tracker_by_size(tracker, max_size)

        # SSID / deauth / flow trackers
        for tracker in (self.ssid_bssid_map,
                        det.deauth_source_tracker,
                        det.sustained_flow_tracker):
            pruned += self._prune_tracker_by_size(tracker, max_size)

        return pruned

    def prune_cooldowns(self, now: float, max_age: float = 300) -> int:
        """Prune expired alert cooldowns.

        Lock: uses self.alert_lock.
        Returns: count of pruned cooldown entries.
        """
        with self.alert_lock:
            stale = [k for k, t in self._alert_cooldowns.items()
                     if now - t > max_age]
            for k in stale:
                del self._alert_cooldowns[k]
            return len(stale)

    # ── Debug repr ───────────────────────────────────────────

    def __repr__(self) -> str:
        uptime = int(time.time() - self.start_time)
        return (
            f"<GlobalState devices={len(self.device_history)} "
            f"ble={len(self.ble_devices)} alerts={len(self.recent_alerts)} "
            f"uptime={uptime}s monitor={'ON' if self.monitor_mode_active else 'OFF'}>"
        )


state = GlobalState()
