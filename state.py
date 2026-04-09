"""Aegis-6 global runtime state. Thread-safe access via state.lock.

Lock hierarchy (always acquire in order):
  1. state.lock — device_history, authorized_devices, muted_ouis/ssids, detection, p2p, gps_track
  2. state.alert_lock — alert cooldowns, dedup
  3. state.service_lock — service_status
  4. state.gps_cache_lock — GPS cache
"""
from __future__ import annotations

import time
import threading
import logging
import queue
from queue import Queue
from typing import Dict, Optional, Any
from collections import deque

import config
from models import AlertRecord, DeviceState
from state_domains import (
    _DeviceTracking, _EngineRegistry, _SensorHardware,
    _AlertState, _DetectionState, _OperatorConfig,
)
from utils.locks import RWLock, OrderedLock, enable_debug_lock_ordering

logger = logging.getLogger(__name__)


class GlobalState:
    _DOMAIN_ATTRS = (
        "_devices", "_engines", "_sensor", "_alerts",
        "_detection", "_operator",
    )

    def __init__(self):
        debug_mode = config.CONFIG.get("debug", False)
        if debug_mode:
            enable_debug_lock_ordering(True)
            self.lock = OrderedLock("state.lock", order=1)
            self.alert_lock = OrderedLock("state.alert_lock", order=2)
        else:
            self.lock = RWLock(name="state.lock")
            self.alert_lock = threading.Lock()

        # Backward compat alias — all code should use state.lock directly
        self.rw_lock = self.lock
        self.shutdown = threading.Event()
        self.gps_reload = threading.Event()
        self.start_time: float = time.time()

        self.write_queue: Queue = Queue(maxsize=10000)
        self.signal_queue: Queue = Queue(maxsize=5000)
        self.alert_queue: Queue = Queue(maxsize=50000)
        self._alert_queue_full_count: int = 0
        self.replay_packet_time: float = 0.0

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
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        for domain in self.__dict__.get("_domain_instances", ()):
            try:
                return getattr(domain, name)
            except AttributeError:
                continue
        raise AttributeError(f"'{type(self).__name__}' has no attribute '{name}'")

    def set_service_status(self, name: str, status: dict) -> None:
        with self.service_lock:
            self.service_status[name] = status

    def get_service_status_snapshot(self) -> dict[str, Any]:
        with self.service_lock:
            return dict(self.service_status)

    def set_gps_cache_atomic(self, **kwargs: Any) -> None:
        with self.gps_cache_lock:
            new_cache = dict(self.gps_cache)
            new_cache.update(kwargs)
            self.gps_cache = new_cache

    def get_gps_track_fresh(self, max_age: float = 30.0) -> deque:
        with self.lock:
            now = time.time()
            result = deque(maxlen=self.gps_track.maxlen)
            for point in self.gps_track:
                if now - point.timestamp <= max_age:
                    result.append(point)
            return result

    def get_gps_if_fresh(self, max_age: float = 30.0) -> dict[str, Any] | None:
        with self.gps_cache_lock:
            now = time.time()
            timestamp = self.gps_cache.get("timestamp", 0)
            if timestamp > 0 and now - timestamp <= max_age:
                return dict(self.gps_cache)
            return None

    def get_device(self, bssid: str) -> DeviceState | None:
        """Get a device snapshot; uses read lock for thread safety.

        LOCKS: Acquires rw_lock.read() (reads device_history).
        """
        with self.lock.read():
            return self._devices.device_history.get(bssid)

    def get_device_snapshot(self) -> dict[str, DeviceState]:
        """Get full device_history snapshot; snapshot-release pattern.

        LOCKS: Acquires rw_lock.read() (reads device_history).
        """
        with self.lock.read():
            return dict(self._devices.device_history)

    def emit_alert(self, anomaly_type: str, bssid: str, severity: str,
                   details: str = "", cooldown: float = 30.0) -> None:
        """Emit an alert event with cooldown and post-filter suppression.

        LOCKS: Acquires state.lock (reads muted_ssids, device_history), then state.alert_lock (reads/writes _alert_cooldowns, recent_alerts).
        """
        from utils.validation import sanitize_alert_details
        details = sanitize_alert_details(details)

        grace_sec = config.CONFIG.get("startup_grace_period", 60)
        if grace_sec > 0 and severity != "CRITICAL":
            uptime = time.time() - self.start_time
            if uptime < grace_sec:
                return

        with self.lock:
            if self.muted_ssids:
                dev = self.device_history.get(bssid)
                if dev and (dev_ssid := getattr(dev, 'last_ssid', '')):
                    if dev_ssid in self.muted_ssids:
                        return
            ze = self.zone_engine

        if ze:
            try:
                if ze.should_suppress_alert(bssid, anomaly_type):
                    return
            except Exception as e:
                logger.debug(f"Zone suppression check failed: {e}")

        # Post-filter: NRA + HAF + UFP false positive suppression
        if self.alert_post_filter:
            try:
                should_pass, confidence, reason = self.alert_post_filter.should_pass(
                    anomaly_type, bssid, severity, details
                )
                if not should_pass:
                    logger.debug(
                        f"Alert post-filter suppressed: {anomaly_type}:{bssid} "
                        f"(confidence={confidence:.2f}, reason={reason})"
                    )
                    return
            except Exception as e:
                logger.debug(f"Post-filter check failed: {e}")

        key = f"{anomaly_type}:{bssid}"
        now = time.time()
        alert_ts = self.replay_packet_time if self.replay_packet_time > 0 else now

        with self.alert_lock:
            last = self._alert_cooldowns.get(key, 0)
            if now - last < cooldown:
                return
            self._alert_cooldowns[key] = now

            alert = AlertRecord(timestamp=alert_ts, bssid=bssid,
                                anomaly_type=anomaly_type, severity=severity, details=details)
            try:
                self.alert_queue.put_nowait(alert)
            except queue.Full:
                self._alert_queue_full_count += 1
                if self._alert_queue_full_count <= 1 or self._alert_queue_full_count % 100 == 0:
                    logger.warning("Alert queue full (dropped %d), dropping oldest",
                                   self._alert_queue_full_count)
                try:
                    self.alert_queue.get_nowait()
                    self.alert_queue.put_nowait(alert)
                except queue.Empty as e:
                    logger.debug(f"Queue operation failed: {e}")
            self.recent_alerts.append(alert)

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

        for cb in self._alert_callbacks:
            try:
                cb(anomaly_type, bssid, severity, details)
            except Exception as e:
                logger.warning(f"Alert callback error: {e}")

    def memory_stats(self) -> dict[str, int]:
        """Return memory usage statistics for all trackers.

        LOCKS: Acquires rw_lock.read(), then state.alert_lock (reads tracker sizes).
        """
        with self.lock.read():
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
        stats = self.memory_stats()
        limits = getattr(self._detection, 'TRACKER_LIMITS', {})

        status = "ok"
        warnings = []
        tracker_sizes = {}

        for tracker_name, limit in limits.items():
            current = stats.get(tracker_name, 0)
            if current > 0:
                percent_used = (current / limit) * 100 if limit > 0 else 0
                tracker_sizes[tracker_name] = {
                    "current_size": current,
                    "limit": limit,
                    "percent_used": round(percent_used, 1),
                }
                if percent_used >= 95:
                    status = "critical"
                    warnings.append(f"{tracker_name}: {current}/{limit} (95%+ critical)")
                elif percent_used >= 80:
                    if status != "critical":
                        status = "warning"
                    warnings.append(f"{tracker_name}: {current}/{limit} (80%+ warning)")

        return {
            "status": status,
            "warnings": warnings,
            "total_tracked_objects": sum(stats.values()),
            "tracker_sizes": tracker_sizes,
        }

    def _prune_tracker_by_age(self, tracker: dict[str, Any], cutoff: float,
                              time_field: str | None = None) -> int:
        pruned = 0
        keys_to_delete = []

        for key, value in tracker.items():
            should_delete = False
            if isinstance(value, deque):
                original_len = len(value)
                while value and value[0] <= cutoff:
                    value.popleft()
                pruned += original_len - len(value)
                should_delete = not value
            elif time_field:
                ts = 0
                if hasattr(value, time_field):
                    ts = getattr(value, time_field, 0)
                elif isinstance(value, dict):
                    ts = value.get(time_field, 0)
                should_delete = ts <= cutoff
            else:
                try:
                    should_delete = float(value) <= cutoff
                except (TypeError, ValueError):
                    pass
            if should_delete:
                keys_to_delete.append(key)

        for key in keys_to_delete:
            del tracker[key]
            pruned += 1
        return pruned

    def _prune_tracker_by_size(self, tracker: dict[str, Any], max_size: int) -> int:
        if len(tracker) <= max_size:
            return 0
        excess = len(tracker) - max_size
        for key in list(tracker.keys())[:excess]:
            del tracker[key]
        return excess

    def prune_core(self, now: float, max_device_age: float = 3600,
                   max_deauth_age: float = 60, max_probe_clients: int = 500) -> int:
        pruned = 0
        cutoff_device = now - max_device_age
        pruned += self._prune_tracker_by_age(
            self.device_history, cutoff_device, time_field='last_seen'
        )
        stale_deauth = [k for k, dev in self.device_history.items()
                        if k.startswith("deauth_") and now - dev.last_seen > max_deauth_age]
        pruned += len(stale_deauth)
        for k in stale_deauth:
            del self.device_history[k]
        pruned += self._prune_tracker_by_size(self.probe_tracker, max_probe_clients)
        pruned += self._prune_tracker_by_age(self.p2p_sessions, cutoff_device, time_field='last_seen')
        pruned += self._prune_tracker_by_age(self.ble_devices, cutoff_device, time_field='last_seen')
        return pruned

    def prune_airsnitch(self, now: float, max_age: float = 600, max_size: int = 1000) -> int:
        pruned = 0
        det = self._detection
        cutoff = now - max_age

        pruned += self._prune_tracker_by_age(det.mac_seq_tracker, cutoff, time_field='last_time')
        stale_bssid = [mac for mac in det.mac_bssid_map
                       if mac not in self.device_history and mac not in det.mac_seq_tracker]
        pruned += min(len(stale_bssid), 200)
        for mac in stale_bssid[:200]:
            del det.mac_bssid_map[mac]

        pruned += self._prune_tracker_by_age(det.tods_burst_tracker, cutoff)
        pruned += self._prune_tracker_by_age(det.broadcast_reflection_tracker, cutoff)

        for tracker in (det.ap_broadcast_rate, det.ap_rssi_baseline, det.ap_broadcast_baseline):
            pruned += self._prune_tracker_by_size(tracker, max_size)

        pruned += self._prune_tracker_by_age(det.mesh_beacons, cutoff, time_field='last_seen')
        stale_mesh_act = [m for m in det.mesh_action_sources if m not in self.device_history]
        pruned += min(len(stale_mesh_act), 200)
        for m in stale_mesh_act[:200]:
            del det.mesh_action_sources[m]

        # Prune stale chain candidates (TTL = 1 hour)
        chain_cutoff = now - 3600
        stale_chains = [k for k, v in det.chain_candidates.items()
                        if getattr(v, 'last_detected', 0) < chain_cutoff]
        for k in stale_chains:
            del det.chain_candidates[k]
        pruned += len(stale_chains)
        return pruned

    def prune_unbounded(self, max_size: int = 10000) -> int:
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
                pruned += len(evict)
                for k, _ in evict:
                    del tracker[k]

        for tracker in (det.clock_skew_cache, det.sn_continuity_candidates,
                        det.ie_fingerprint_to_macs, det.beacon_hash_baseline,
                        det.dual_role_tracker, det.esp_vendor_ies,
                        det.mac_to_identity, det.probe_response_tracker,
                        det.ap_broadcast_baseline, det.ap_broadcast_rate,
                        det.ap_rssi_baseline, self.ssid_bssid_map,
                        det.deauth_source_tracker, det.sustained_flow_tracker):
            pruned += self._prune_tracker_by_size(tracker, max_size)
        return pruned

    def prune_cooldowns(self, now: float, max_age: float = 300) -> int:
        """Remove stale alert cooldowns.

        LOCKS: Acquires state.alert_lock (reads/writes _alert_cooldowns).
        """
        with self.alert_lock:
            stale = [k for k, t in self._alert_cooldowns.items() if now - t > max_age]
            for k in stale:
                del self._alert_cooldowns[k]
            return len(stale)

    def __repr__(self) -> str:
        uptime = int(time.time() - self.start_time)
        return (
            f"<GlobalState devices={len(self.device_history)} "
            f"ble={len(self.ble_devices)} alerts={len(self.recent_alerts)} "
            f"uptime={uptime}s monitor={'ON' if self.monitor_mode_active else 'OFF'}>"
        )


state = GlobalState()
