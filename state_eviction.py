"""
Aegis-6 State TTL Eviction

Prevents unbounded memory growth during long scans by evicting stale entries
from time-windowed state collections.

Run as a background thread via eviction_loop().
"""

import time
import logging
import threading
from collections import deque

from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.eviction")

# Default TTLs (seconds) — override via aegis6.yaml
DEFAULT_TTLS = {
    "device_history": 3600,          # 1 hour for inactive devices
    "mac_seq_tracker": 600,          # 10 min for SN trackers
    "mac_bssid_map": 600,
    "tods_burst_tracker": 300,       # 5 min for burst trackers
    "ap_broadcast_rate": 300,
    "ap_rssi_baseline": 600,
    "broadcast_reflection_tracker": 300,
    "probe_tracker": 1800,           # 30 min for probe history
    "ble_devices": 1800,
}


def _evict_deque_entries(d: deque, cutoff: float):
    """Remove entries older than cutoff from a time-stamped deque."""
    while d and d[0] < cutoff:
        d.popleft()


def _evict_dict_deques(collection: dict, cutoff: float):
    """Evict old entries from dict[key] = deque(timestamps)."""
    stale_keys = []
    for key, dq in collection.items():
        # Remove old timestamps
        while dq and dq[0] < cutoff:
            dq.popleft()
        if not dq:
            stale_keys.append(key)
    for key in stale_keys:
        del collection[key]
    return len(stale_keys)


def _evict_device_trackers(now: float, counts: dict):
    """Evict stale device and BLE entries."""
    # ── device_history: evict devices not seen in TTL ──────────
    ttl = CONFIG.get("eviction_device_ttl", DEFAULT_TTLS["device_history"])
    cutoff = now - ttl
    stale = [k for k, v in state.device_history.items()
             if v.last_seen < cutoff and not k.startswith("deauth_")]
    for k in stale:
        del state.device_history[k]
    counts["device_history"] = len(stale)

    # ── BLE devices: evict stale BLE entries ──────────────────
    ttl = CONFIG.get("eviction_ble_ttl", DEFAULT_TTLS["ble_devices"])
    cutoff = now - ttl
    stale = [k for k, v in state.ble_devices.items()
             if v.last_seen < cutoff]
    for k in stale:
        del state.ble_devices[k]
    counts["ble_devices"] = len(stale)


def _evict_mac_trackers(now: float, counts: dict):
    """Evict inactive MAC sequence and BSSID map entries."""
    # ── mac_seq_tracker: evict inactive trackers ──────────────
    ttl = CONFIG.get("eviction_seq_tracker_ttl", DEFAULT_TTLS["mac_seq_tracker"])
    cutoff = now - ttl
    stale = [k for k, v in state.mac_seq_tracker.items()
             if v.get("last_time", 0) < cutoff]
    for k in stale:
        del state.mac_seq_tracker[k]
    counts["mac_seq_tracker"] = len(stale)

    # ── mac_bssid_map: evict MACs with no recent seq activity ─
    ttl = CONFIG.get("eviction_mac_bssid_ttl", DEFAULT_TTLS["mac_bssid_map"])
    cutoff = now - ttl
    stale = [k for k in state.mac_bssid_map
             if k not in state.mac_seq_tracker]
    for k in stale:
        del state.mac_bssid_map[k]
    counts["mac_bssid_map"] = len(stale)


def _evict_rate_and_burst_trackers(now: float, counts: dict):
    """Evict stale burst rate and reflection tracker deques."""
    # ── tods_burst_tracker: evict stale burst deques ──────────
    ttl = CONFIG.get("eviction_burst_ttl", DEFAULT_TTLS["tods_burst_tracker"])
    cutoff = now - ttl
    counts["tods_burst_tracker"] = _evict_dict_deques(
        state.tods_burst_tracker, cutoff)

    # ── ap_broadcast_rate: evict stale rate deques ────────────
    ttl = DEFAULT_TTLS["ap_broadcast_rate"]
    cutoff = now - ttl
    counts["ap_broadcast_rate"] = _evict_dict_deques(
        state.ap_broadcast_rate, cutoff)

    # ── broadcast_reflection_tracker ──────────────────────────
    ttl = DEFAULT_TTLS["broadcast_reflection_tracker"]
    cutoff = now - ttl
    counts["broadcast_reflection_tracker"] = _evict_dict_deques(
        state.broadcast_reflection_tracker, cutoff)


def _evict_event_streams(now: float, counts: dict):
    """Evict old event stream entries and vendor cluster trackers."""
    # ── gateway_to_ds_events: trim old events ─────────────────
    # deque has maxlen=1000 but also trim by time
    while (state.gateway_to_ds_events and
           state.gateway_to_ds_events[0].get("timestamp", 0) < now - 120):
        state.gateway_to_ds_events.popleft()

    # ── vendor_cluster_tracker: evict stale clusters ────────
    vc_ttl = CONFIG.get("vendor_cluster_window", 300)
    stale = [k for k, v in state.vendor_cluster_tracker.items()
             if now - v["last_seen"] > vc_ttl * 2]
    for k in stale:
        del state.vendor_cluster_tracker[k]
    counts["vendor_cluster_tracker"] = len(stale)


def _evict_relay_and_frame_trackers(now: float, counts: dict):
    """Evict stale relay and periodic frame tracker entries."""
    # ── broadcast_relay_tracker: evict stale deques ─────────
    # Entries are (timestamp, is_broadcast, frame_size) tuples
    stale_keys = []
    cutoff_br = now - 120
    for key, dq in state.broadcast_relay_tracker.items():
        while dq and dq[0][0] < cutoff_br:
            dq.popleft()
        if not dq:
            stale_keys.append(key)
    for key in stale_keys:
        del state.broadcast_relay_tracker[key]
    counts["broadcast_relay_tracker"] = len(stale_keys)

    # ── periodic_frame_tracker: evict stale deques ──────────
    # Entries are (timestamp, frame_size) tuples
    stale_keys = []
    cutoff_pf = now - 300
    for key, dq in state.periodic_frame_tracker.items():
        while dq and dq[0][0] < cutoff_pf:
            dq.popleft()
        if not dq:
            stale_keys.append(key)
    for key in stale_keys:
        del state.periodic_frame_tracker[key]
    counts["periodic_frame_tracker"] = len(stale_keys)


def _evict_device_dependent_trackers(now: float, counts: dict):
    """Evict entries that depend on device_history or relay tracking."""
    # ── esp_vendor_ies: evict if device no longer tracked ───
    stale = [k for k in state.esp_vendor_ies
             if k not in state.device_history]
    for k in stale:
        del state.esp_vendor_ies[k]
    counts["esp_vendor_ies"] = len(stale)

    # ── frame_size_tracker: evict stale (120s) ─────────────
    stale_fs = [k for k in state.frame_size_tracker
                if k not in state.device_history
                and k not in state.broadcast_relay_tracker]
    for k in stale_fs:
        del state.frame_size_tracker[k]
    counts["frame_size_tracker"] = len(stale_fs)


def _evict_behavior_trackers(now: float, counts: dict):
    """Evict stale dual-role, sustained flow, near-miss, and AP detection entries."""
    # ── dual_role_tracker: evict stale entries (120s) ──────
    cutoff_dr = now - 120
    stale_dr = [k for k, v in state.dual_role_tracker.items()
                if v.get("last_seen", 0) < cutoff_dr]
    for k in stale_dr:
        del state.dual_role_tracker[k]
    counts["dual_role_tracker"] = len(stale_dr)

    # ── sustained_flow_tracker: evict stale flows (120s) ──
    stale_flows = []
    cutoff_sf = now - 120
    for pair, dq in state.sustained_flow_tracker.items():
        while dq and dq[0][0] < cutoff_sf:
            dq.popleft()
        if not dq:
            stale_flows.append(pair)
    for pair in stale_flows:
        del state.sustained_flow_tracker[pair]
    counts["sustained_flow_tracker"] = len(stale_flows)

    # ── near_miss_tracker: evict stale entries (600s) ──────
    cutoff_nm = now - 600
    stale_nm = []
    for mac, dq in state.near_miss_tracker.items():
        while dq and dq[0][0] < cutoff_nm:
            dq.popleft()
        if not dq:
            stale_nm.append(mac)
    for mac in stale_nm:
        del state.near_miss_tracker[mac]
    counts["near_miss_tracker"] = len(stale_nm)

    # ── new_ap_tracker: evict old entries (600s) ───────────
    cutoff_na = now - 600
    stale_na = [k for k, v in state.new_ap_tracker.items()
                if v["first_seen"] < cutoff_na]
    for k in stale_na:
        del state.new_ap_tracker[k]
    counts["new_ap_tracker"] = len(stale_na)

    # ── detection_hits: evict stale (600s) ─────────────────
    cutoff_dh = now - 600
    stale_dh = []
    for mac, hits in state.detection_hits.items():
        hits_pruned = {dt: ts for dt, ts in hits.items()
                      if ts >= cutoff_dh}
        if not hits_pruned:
            stale_dh.append(mac)
        else:
            state.detection_hits[mac] = hits_pruned
    for mac in stale_dh:
        del state.detection_hits[mac]
    counts["detection_hits"] = len(stale_dh)


def evict_stale_state():
    """
    Single eviction pass. Removes stale entries from all tracked collections.
    Returns dict of eviction counts.

    Delegates to focused helper functions for different eviction groups.
    """
    now = time.time()
    counts = {}

    with state.lock:
        _evict_device_trackers(now, counts)
        _evict_mac_trackers(now, counts)
        _evict_rate_and_burst_trackers(now, counts)
        _evict_event_streams(now, counts)
        _evict_relay_and_frame_trackers(now, counts)
        _evict_device_dependent_trackers(now, counts)
        _evict_behavior_trackers(now, counts)

        # NOTE: suspicion_tracker is INTENTIONALLY not evicted —
        # it's a "sticky bit" that persists across eviction cycles.
        # Only manual authorization clears suspicion.

    total = sum(counts.values())
    if total > 0:
        logger.info(f"Eviction pass: {total} stale entries removed — {counts}")
    return counts


def eviction_loop(interval: float = 60.0):
    """
    Background thread target. Runs eviction passes periodically.
    """
    logger.info(f"State eviction loop started (interval={interval}s)")
    while not state.shutdown.is_set():
        try:
            evict_stale_state()
        except Exception as e:
            logger.error(f"Eviction error: {e}")
        state.shutdown.wait(interval)
