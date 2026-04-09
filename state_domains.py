"""Domain classes for GlobalState composition."""

import threading
from collections import defaultdict, deque
from typing import Any, Dict, Set, Tuple, Optional, List, Callable

from config import CONFIG
from models import (
    DeviceState, BLEDevice, P2PSession,
    ChainCandidate, MACFingerprint,
)
from utils.locks import OrderedLock


class _DeviceTracking:
    """Core device and identity tracking state."""
    __slots__ = (
        "device_history", "hidden_ssid_map", "deauth_tracker",
        "probe_tracker", "pmkid_attempts", "ble_devices",
        "ssid_bssid_map", "authorized_devices",
        "mac_fingerprints", "mac_clusters", "fp_hash_index", "bss_colors",
        "association_map", "unassociated_data_devices", "data_only_devices",
        "shared_probe_ssids", "p2p_sessions", "p2p_graph", "rpa_resolve_log",
    )

    def __init__(self):
        self.device_history: Dict[str, DeviceState] = {}
        self.hidden_ssid_map: Dict[str, str] = {}
        self.deauth_tracker: Dict[str, Tuple[int, float]] = {}
        self.probe_tracker: Dict[str, Set[str]] = defaultdict(set)
        self.pmkid_attempts: Dict[str, int] = defaultdict(int)
        self.ble_devices: Dict[str, BLEDevice] = {}
        self.ssid_bssid_map: Dict[str, set] = defaultdict(set)
        self.authorized_devices: Set[str] = set()
        self.mac_fingerprints: Dict[str, MACFingerprint] = {}
        self.mac_clusters: Dict[str, set] = defaultdict(set)
        self.fp_hash_index: Dict[str, set] = defaultdict(set)
        self.bss_colors: Dict[int, set] = defaultdict(set)
        self.association_map: Dict[str, str] = {}
        self.unassociated_data_devices: Set[str] = set()
        self.data_only_devices: Dict[str, float] = {}
        self.shared_probe_ssids: Dict[str, Set[str]] = defaultdict(set)
        self.p2p_sessions: Dict[Tuple[str, str], P2PSession] = {}
        self.p2p_graph: Dict[str, Set[str]] = defaultdict(set)
        self.rpa_resolve_log: deque = deque(maxlen=100)


class _EngineRegistry:
    """Optional analysis engine references (initialized in main.py)."""
    __slots__ = (
        "rules_engine", "identity_engine", "behavioral_engine",
        "alert_lifecycle", "channel_scheduler", "zone_engine",
        "hunt_mode", "cross_protocol_engine", "attack_chain_engine",
        "probe_intel_engine", "ble_cluster_engine",
        "autoencoder_engine", "adversarial_detector",
        "rsn_compare_engine", "deauth_baseline",
        "correlation_engine", "burst_detector",
        "btrpa_bridge", "channel_analyzer", "credential_leak_engine",
        "ml_profiler_engine", "alert_post_filter", "ie_fingerprint_engine",
        "bayesian_scorer",
        "temporal_correlation_engine", "c2_detector",
    )

    def __init__(self):
        for attr in self.__slots__:
            setattr(self, attr, None)


class _SensorHardware:
    """Physical sensor, GPS, and hardware state."""
    __slots__ = (
        "current_channel", "current_channel_6g", "channel_activity",
        "gps_cache", "gps_cache_lock", "oui_db",
        "monitor_mode_active", "monitor_mode_6g_active", "ble_active",
        "pcap_writer", "pcap_active", "pcap_file", "pcap_start_time",
        "hw_status", "service_status", "service_lock",
        "setup_complete", "sensor_positions",
    )

    def __init__(self):
        self.current_channel: int = 1
        self.current_channel_6g: int = 0
        self.channel_activity: Dict[int, float] = defaultdict(float)
        self.gps_cache: Dict = {
            "lat": 0.0, "lon": 0.0, "alt": 0.0,
            "speed": 0.0, "heading": 0.0,
            "mode": 0, "timestamp": 0,
        }
        debug_mode = CONFIG.get("debug", False)
        self.gps_cache_lock = (
            OrderedLock("state.gps_cache_lock", order=4)
            if debug_mode else threading.Lock()
        )
        self.oui_db: Dict[str, str] = {}
        self.monitor_mode_active: bool = False
        self.monitor_mode_6g_active: bool = False
        self.ble_active: bool = False
        self.pcap_writer = None
        self.pcap_active: bool = False
        self.pcap_file: Optional[str] = None
        self.pcap_start_time: float = 0.0
        self.hw_status: Dict = {}
        self.service_status: Dict[str, Dict] = {}
        self.service_lock = (
            OrderedLock("state.service_lock", order=3)
            if debug_mode else threading.Lock()
        )
        self.setup_complete: bool = False
        self.sensor_positions: Dict[str, Dict] = {}


class _AlertState:
    """Alert queue, cooldowns, and notification callbacks."""
    __slots__ = ("recent_alerts", "_alert_cooldowns", "_alert_callbacks")

    def __init__(self):
        self.recent_alerts: deque = deque(maxlen=500)
        self._alert_cooldowns: Dict[str, float] = {}
        self._alert_callbacks: List[Callable] = []


class _DetectionState:
    """AirSnitch, mesh, vendor clusters, suspicion, and MAC de-randomization."""

    TRACKER_LIMITS = {
        "suspicion_tracker": 10000, "detection_hits": 50000,
        "new_ap_tracker": 10000, "beacon_hash_baseline": 10000,
        "mac_to_identity": 10000, "vendor_cluster_tracker": 10000,
        "dual_role_tracker": 10000, "clock_skew_cache": 10000,
        "_beacon_hash_history": 10000, "ie_fingerprint_to_macs": 10000,
        "sn_continuity_candidates": 10000, "wps_uuid_to_macs": 10000,
        "mesh_lite_nodes": 10000, "mesh_lite_tree": 10000,
        "mesh_clusters": 10000, "ml_profiles": 10000,
        "smoke_signals_tracker": 10000,
    }

    __slots__ = (
        "mac_bssid_map", "mac_seq_tracker", "ap_broadcast_baseline",
        "ap_broadcast_rate", "ap_rssi_baseline", "gateway_to_ds_events",
        "broadcast_reflection_tracker", "tods_burst_tracker", "known_gateways",
        "mesh_beacons", "mesh_action_sources", "mesh_clusters",
        "mesh_lite_nodes", "mesh_lite_tree", "mesh_lite_topology",
        "vendor_cluster_tracker", "broadcast_relay_tracker",
        "periodic_frame_tracker", "esp_vendor_ies", "dual_role_tracker",
        "sustained_flow_tracker", "suspicion_tracker", "near_miss_tracker",
        "frame_size_tracker", "new_ap_tracker", "detection_hits",
        "nav_anomaly_hits", "mac_to_identity", "ie_fingerprint_to_macs",
        "sn_continuity_candidates", "wps_uuid_to_macs", "trigger_frame_stats",
        "beacon_hash_baseline", "_beacon_hash_history", "tsf_tracker",
        "clock_skew_cache", "pmkid_sweep_tracker", "eapol_handshake_tracker",
        "kr00k_disassoc_tracker", "reassoc_tracker", "assoc_flood_tracker",
        "disassoc_flood_tracker", "rogue_classifications", "deauth_source_tracker",
        "probe_response_tracker", "chain_candidates", "reported_chains",
        "detected_chains",
        "chan_switch_tracker", "auth_flood_tracker", "wps_auth_tracker",
        "ml_profiles", "eap_method_tracker",
        "smoke_signals_tracker", "smoke_signals_mac_pairs",
    )

    def __init__(self):
        # --- Baselines: AP broadcast/RSSI/beacon norms ---
        self.mac_bssid_map: Dict[str, Set[str]] = defaultdict(set)
        self.mac_seq_tracker: Dict[str, Dict] = {}
        self.ap_broadcast_baseline: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        self.ap_broadcast_rate: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.ap_rssi_baseline: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        self.beacon_hash_baseline: Dict[str, str] = {}
        self._beacon_hash_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))
        self.tsf_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.clock_skew_cache: Dict[str, dict] = {}

        # --- Mesh: beacons, clusters, topology ---
        self.mesh_beacons: Dict[str, Dict] = {}
        self.mesh_action_sources: Dict[str, Set[int]] = defaultdict(set)
        self.mesh_clusters: Dict[str, Dict] = {}
        self.mesh_lite_nodes: Dict[str, Dict] = {}
        self.mesh_lite_tree: Dict[str, Any] = {}
        self.mesh_lite_topology: Optional[Dict] = None

        # --- Traffic analysis: relays, bursts, flows ---
        self.gateway_to_ds_events: deque = deque(maxlen=1000)
        self.broadcast_reflection_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        self.tods_burst_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.known_gateways: Set[str] = set()
        self.broadcast_relay_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        self.periodic_frame_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        self.sustained_flow_tracker: Dict[Tuple[str, str], deque] = defaultdict(
            lambda: deque(maxlen=200))

        # --- Device classification: vendor, identity, de-randomization ---
        self.vendor_cluster_tracker: Dict[str, Dict] = {}
        self.esp_vendor_ies: Dict[str, set] = defaultdict(set)
        self.dual_role_tracker: Dict[str, Dict] = {}
        self.mac_to_identity: Dict[str, str] = {}
        self.ie_fingerprint_to_macs: Dict[int, set] = defaultdict(set)
        self.sn_continuity_candidates: Dict[int, dict] = {}
        self.wps_uuid_to_macs: Dict[bytes, set] = defaultdict(set)
        self.rogue_classifications: Dict[str, Dict] = {}

        # --- Anomaly/suspicion tracking ---
        self.suspicion_tracker: Dict[str, Dict] = {}
        self.near_miss_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))
        self.frame_size_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.new_ap_tracker: Dict[str, Dict] = {}
        self.detection_hits: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.nav_anomaly_hits: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))
        self.trigger_frame_stats: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))

        # --- Attack tracking: auth floods, deauths, chains ---
        self.pmkid_sweep_tracker: Dict[str, Dict[str, deque]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=20)))
        self.eapol_handshake_tracker: Dict[Tuple[str, str], deque] = defaultdict(
            lambda: deque(maxlen=50))
        self.kr00k_disassoc_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=20))
        self.reassoc_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        self.assoc_flood_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.disassoc_flood_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.deauth_source_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.probe_response_tracker: Dict[str, Set[str]] = defaultdict(set)
        self.chain_candidates: Dict[Tuple, ChainCandidate] = {}
        self.reported_chains: Set[Tuple] = set()
        self.detected_chains: deque = deque(maxlen=200)

        # --- New attack trackers ---
        self.chan_switch_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.auth_flood_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.wps_auth_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))

        # --- EAP method tracking (populated by handle_eapol, used by T17) ---
        self.eap_method_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))

        # --- ML-based anomaly profiles (populated by MLProfilerEngine) ---
        self.ml_profiles: Dict[str, Dict[str, Any]] = {}

        # --- Covert mesh (Smoke Signals) tracking ---
        self.smoke_signals_tracker: Dict[str, Dict] = {}
        self.smoke_signals_mac_pairs: Set[Tuple[str, str]] = set()

    def sweep_stale_entries(self, active_bssids: set, max_age: float = 86400) -> int:
        """Remove tracking entries for inactive devices."""
        removed = 0
        for tracker in (
            self.mac_bssid_map, self.mac_seq_tracker, self.mesh_beacons,
            self.mesh_action_sources, self.mesh_clusters, self.mesh_lite_nodes,
            self.mesh_lite_tree, self.vendor_cluster_tracker, self.dual_role_tracker,
            self.suspicion_tracker, self.new_ap_tracker, self.detection_hits,
            self.beacon_hash_baseline, self._beacon_hash_history, self.clock_skew_cache,
            self.ml_profiles, self.smoke_signals_tracker,
        ):
            stale = [k for k in tracker if k not in active_bssids]
            for k in stale:
                del tracker[k]
            removed += len(stale)

        for tracker in (
            self.ap_broadcast_baseline, self.ap_broadcast_rate, self.ap_rssi_baseline,
            self.broadcast_reflection_tracker, self.tods_burst_tracker,
            self.near_miss_tracker, self.frame_size_tracker, self.nav_anomaly_hits,
            self.trigger_frame_stats, self.tsf_tracker, self.reassoc_tracker,
            self.deauth_source_tracker, self.probe_response_tracker,
            self.broadcast_relay_tracker, self.periodic_frame_tracker,
            self.esp_vendor_ies, self.assoc_flood_tracker, self.disassoc_flood_tracker,
            self.chan_switch_tracker, self.auth_flood_tracker, self.wps_auth_tracker,
            self.eap_method_tracker,
        ):
            stale = [k for k in tracker if k not in active_bssids]
            for k in stale:
                del tracker[k]
            removed += len(stale)
        return removed

    def enforce_memory_bounds(self) -> int:
        """Evict oldest entries from trackers exceeding configured limits."""
        evicted = 0
        _TIMESTAMPED = [
            (self.suspicion_tracker, "last_flagged"),
            (self.vendor_cluster_tracker, "last_seen"),
            (self.new_ap_tracker, "first_seen"),
            (self._beacon_hash_history, None),
        ]

        for tracker, ts_field in _TIMESTAMPED:
            tracker_name = None
            for name in ("suspicion_tracker", "vendor_cluster_tracker",
                         "new_ap_tracker", "_beacon_hash_history"):
                if name == "suspicion_tracker" and tracker is self.suspicion_tracker:
                    tracker_name = name
                    break
                elif name == "vendor_cluster_tracker" and tracker is self.vendor_cluster_tracker:
                    tracker_name = name
                    break
                elif name == "new_ap_tracker" and tracker is self.new_ap_tracker:
                    tracker_name = name
                    break
                elif name == "_beacon_hash_history" and tracker is self._beacon_hash_history:
                    tracker_name = name
                    break

            if tracker_name and len(tracker) > self.TRACKER_LIMITS[tracker_name]:
                limit = self.TRACKER_LIMITS[tracker_name]
                excess = len(tracker) - limit
                if ts_field:
                    try:
                        sorted_keys = sorted(
                            tracker.items(),
                            key=lambda x: x[1].get(ts_field, 0) if isinstance(x[1], dict) else 0
                        )
                        for key, _ in sorted_keys[:excess]:
                            del tracker[key]
                            evicted += 1
                    except (TypeError, AttributeError, KeyError):
                        for key in list(tracker.keys())[:excess]:
                            del tracker[key]
                            evicted += 1
                else:
                    for key in list(tracker.keys())[:excess]:
                        del tracker[key]
                        evicted += 1

        _SIMPLE_DICTS = [
            (self.detection_hits, "detection_hits"),
            (self.beacon_hash_baseline, "beacon_hash_baseline"),
            (self.mac_to_identity, "mac_to_identity"),
            (self.dual_role_tracker, "dual_role_tracker"),
            (self.clock_skew_cache, "clock_skew_cache"),
            (self.ie_fingerprint_to_macs, "ie_fingerprint_to_macs"),
            (self.sn_continuity_candidates, "sn_continuity_candidates"),
            (self.wps_uuid_to_macs, "wps_uuid_to_macs"),
            (self.mesh_lite_nodes, "mesh_lite_nodes"),
            (self.mesh_lite_tree, "mesh_lite_tree"),
            (self.mesh_clusters, "mesh_clusters"),
            (self.ml_profiles, "ml_profiles"),
        ]

        for tracker, tracker_name in _SIMPLE_DICTS:
            if tracker_name in self.TRACKER_LIMITS:
                limit = self.TRACKER_LIMITS[tracker_name]
                if len(tracker) > limit:
                    excess = len(tracker) - limit
                    for key in list(tracker.keys())[:excess]:
                        del tracker[key]
                    evicted += excess
        return evicted


class _OperatorConfig:
    """Operator preferences, missions, agent, and learning state."""
    __slots__ = (
        "muted_ouis", "muted_ssids", "muted_ssid_authorized_bssids",
        "custom_device_names", "gps_track", "operator_name", "agent",
        "situation_tracker", "active_baseline", "active_mission",
        "countermeasures_active", "attack_sources", "discovery_scan_requested",
        "last_discovery_scan", "discovery_scan_interval",
        "learning_mode", "learning_start", "learning_duration", "learned_devices",
    )

    def __init__(self):
        self.muted_ouis: Set[str] = set()
        self.muted_ssids: Set[str] = set()
        self.muted_ssid_authorized_bssids: Dict[str, Set[str]] = {}
        self.custom_device_names: Dict[str, str] = {}
        self.gps_track: deque = deque(maxlen=20000)
        self.operator_name: str = ""
        self.agent = None
        self.situation_tracker = None
        self.active_baseline = None
        self.active_mission = None
        self.countermeasures_active: bool = False
        self.attack_sources: Set[str] = set()
        self.discovery_scan_requested: bool = False
        self.last_discovery_scan: float = 0.0
        self.discovery_scan_interval: float = 300.0
        self.learning_mode: bool = False
        self.learning_start: float = 0.0
        self.learning_duration: float = 120.0
        self.learned_devices: Dict[str, Dict] = {}
