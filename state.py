"""
Aegis-6 Global Runtime State

All shared mutable state lives here. Thread-safe access via state.lock.

Architecture: GlobalState composes domain classes from state_domains.py
and proxies attribute access via __getattr__. All existing `state.foo`
patterns work unchanged — see state_domains.py for domain groupings.
"""
import time
import threading
import logging
import queue
from queue import Queue
from typing import Dict, Optional
from collections import deque

from models import AlertRecord
from state_domains import (
    _DeviceTracking, _EngineRegistry, _SensorHardware,
    _AlertState, _DetectionState, _OperatorConfig,
)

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
        self.lock = threading.Lock()
        self.alert_lock = threading.Lock()
        self.shutdown = threading.Event()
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

    def set_service_status(self, name: str, status: dict):
        """Thread-safe update to service_status[name]."""
        with self.service_lock:
            self.service_status[name] = status

    def get_service_status_snapshot(self) -> dict:
        """Thread-safe copy of all service statuses."""
        with self.service_lock:
            return dict(self.service_status)

    # ── GPS helpers ──────────────────────────────────────────

    def set_gps_cache_atomic(self, **kwargs):
        """Atomically update GPS cache by building new dict and swapping reference."""
        with self.gps_cache_lock:
            new_cache = dict(self.gps_cache)
            new_cache.update(kwargs)
            self.gps_cache = new_cache

    def get_gps_track_fresh(self, max_age: float = 30.0) -> 'deque':
        """Return GPS track points not older than max_age seconds."""
        with self.lock:
            now = time.time()
            result = deque(maxlen=self.gps_track.maxlen)
            for point in self.gps_track:
                if now - point.timestamp <= max_age:
                    result.append(point)
            return result

    def get_gps_if_fresh(self, max_age: float = 30.0) -> Optional[Dict]:
        """Return GPS cache dict only if timestamp is within max_age seconds."""
        with self.gps_cache_lock:
            now = time.time()
            timestamp = self.gps_cache.get("timestamp", 0)
            if timestamp > 0 and now - timestamp <= max_age:
                return dict(self.gps_cache)
            return None

    # ── Device accessors ─────────────────────────────────────

    def get_device(self, bssid: str):
        """Thread-safe single device lookup."""
        with self.lock:
            return self._devices.device_history.get(bssid)

    def get_device_snapshot(self) -> dict:
        """Thread-safe shallow copy of device_history."""
        with self.lock:
            return dict(self._devices.device_history)

    # ── Alert emission ───────────────────────────────────────

    def emit_alert(self, anomaly_type: str, bssid: str, severity: str,
                   details: str = "", cooldown: float = 30.0):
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
            except Exception:
                pass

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
                except queue.Empty:
                    pass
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

    def memory_stats(self) -> Dict[str, int]:
        """Thread-safe summary of all in-memory data structure sizes."""
        with self.lock:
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

    # ── Pruning methods ──────────────────────────────────────

    def prune_core(self, now: float, max_device_age: float = 3600,
                   max_deauth_age: float = 60, max_probe_clients: int = 500) -> int:
        """Prune device_history, deauth entries, probe_tracker, p2p_sessions, ble_devices.

        Lock: must be called under self.lock (caller's responsibility).
        Returns: count of pruned entries.
        """
        pruned = 0

        # Device history
        stale = [b for b, d in self.device_history.items()
                 if now - d.last_seen > max_device_age]
        for b in stale:
            del self.device_history[b]
            pruned += 1

        # Deauth pseudo-entries
        stale_deauth = [k for k, dev in self.device_history.items()
                        if k.startswith("deauth_") and now - dev.last_seen > max_deauth_age]
        for k in stale_deauth:
            del self.device_history[k]
            pruned += 1

        # Probe tracker
        if len(self.probe_tracker) > max_probe_clients:
            excess = len(self.probe_tracker) - max_probe_clients
            for key in list(self.probe_tracker.keys())[:excess]:
                del self.probe_tracker[key]
            pruned += excess

        # P2P sessions
        stale_p2p = [k for k, v in self.p2p_sessions.items()
                     if hasattr(v, 'last_seen') and now - v.last_seen > max_device_age]
        for k in stale_p2p:
            del self.p2p_sessions[k]
            pruned += 1

        # BLE devices
        stale_ble = [mac for mac, d in self.ble_devices.items()
                     if now - d.last_seen > max_device_age]
        for mac in stale_ble:
            del self.ble_devices[mac]
            pruned += 1

        return pruned

    def prune_airsnitch(self, now: float, max_age: float = 600,
                        max_size: int = 1000) -> int:
        """Prune AirSnitch tracking dictionaries.

        Lock: must be called under self.lock (caller's responsibility).
        Returns: count of pruned entries.
        """
        pruned = 0
        det = self._detection

        # mac_seq_tracker
        stale = [mac for mac, t in det.mac_seq_tracker.items()
                 if now - t.get("last_time", 0) > max_age]
        for mac in stale:
            del det.mac_seq_tracker[mac]
            pruned += 1

        # mac_bssid_map (orphaned entries)
        stale_bssid = [mac for mac in det.mac_bssid_map
                       if mac not in self.device_history
                       and mac not in det.mac_seq_tracker]
        for mac in stale_bssid[:200]:
            del det.mac_bssid_map[mac]
            pruned += 1

        # tods_burst_tracker
        stale_burst = [mac for mac, dq in det.tods_burst_tracker.items()
                       if not dq or (now - max(dq) > max_age)]
        for mac in stale_burst:
            del det.tods_burst_tracker[mac]
            pruned += 1

        # broadcast_reflection_tracker
        stale_bcast = [mac for mac, dq in det.broadcast_reflection_tracker.items()
                       if not dq or (now - max(dq) > max_age)]
        for mac in stale_bcast:
            del det.broadcast_reflection_tracker[mac]
            pruned += 1

        # Capped trackers
        for tracker in (det.ap_broadcast_rate, det.ap_rssi_baseline,
                        det.ap_broadcast_baseline):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        # Mesh tracking
        stale_mesh = [b for b, info in det.mesh_beacons.items()
                      if now - info.get("last_seen", 0) > max_age]
        for b in stale_mesh:
            del det.mesh_beacons[b]
            pruned += 1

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

        # Smaller dicts — hard-cap to max_size
        for tracker in (det.clock_skew_cache, det.sn_continuity_candidates,
                        det.ie_fingerprint_to_macs, det.beacon_hash_baseline,
                        det.dual_role_tracker, det.esp_vendor_ies,
                        det.mac_to_identity, det.probe_response_tracker):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        # AirSnitch bounded trackers
        for tracker in (det.ap_broadcast_baseline, det.ap_broadcast_rate,
                        det.ap_rssi_baseline):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        # SSID / deauth / flow trackers
        for tracker in (self.ssid_bssid_map,
                        det.deauth_source_tracker,
                        det.sustained_flow_tracker):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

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
