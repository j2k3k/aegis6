"""
Aegis-6 State Domain Classes

Organizational units for GlobalState. Each class groups related attributes
into a cohesive domain. GlobalState composes these and proxies attribute
access via __getattr__, so all existing `state.foo` access patterns work
unchanged.

Architecture:
    GlobalState
    ├── _DeviceTracking     — devices, BLE, SSID maps, fingerprints, P2P
    ├── _EngineRegistry     — optional analysis engine references
    ├── _SensorHardware     — channels, GPS, monitor mode, PCAP, HW status
    ├── _AlertState         — alert queue, cooldowns, callbacks
    ├── _DetectionState     — AirSnitch, mesh, vendor cluster, suspicion
    └── _OperatorConfig     — user prefs, missions, agent, learning
"""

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
        "shared_probe_ssids",
        "p2p_sessions", "p2p_graph",
        "rpa_resolve_log",
    )

    def __init__(self):
        # Device tracking (in-memory)
        self.device_history: Dict[str, DeviceState] = {}
        self.hidden_ssid_map: Dict[str, str] = {}
        self.deauth_tracker: Dict[str, Tuple[int, float]] = {}
        self.probe_tracker: Dict[str, Set[str]] = defaultdict(set)
        self.pmkid_attempts: Dict[str, int] = defaultdict(int)
        self.ble_devices: Dict[str, BLEDevice] = {}

        # SSID tracking
        self.ssid_bssid_map: Dict[str, set] = defaultdict(set)

        # Authorized devices (loaded from DB at init)
        self.authorized_devices: Set[str] = set()

        # MAC fingerprinting / clustering
        self.mac_fingerprints: Dict[str, MACFingerprint] = {}
        self.mac_clusters: Dict[str, set] = defaultdict(set)
        self.fp_hash_index: Dict[str, set] = defaultdict(set)
        self.bss_colors: Dict[int, set] = defaultdict(set)

        # Association tracking
        self.association_map: Dict[str, str] = {}
        self.unassociated_data_devices: Set[str] = set()
        self.data_only_devices: Dict[str, float] = {}

        # Shared probe SSID tracking
        self.shared_probe_ssids: Dict[str, Set[str]] = defaultdict(set)

        # P2P / correlation
        self.p2p_sessions: Dict[Tuple[str, str], P2PSession] = {}
        self.p2p_graph: Dict[str, Set[str]] = defaultdict(set)

        # BLE RPA resolution log
        self.rpa_resolve_log: deque = deque(maxlen=100)


class _EngineRegistry:
    """References to optional analysis engines. All default to None;
    initialized in main.py during startup."""

    __slots__ = (
        "rules_engine", "identity_engine", "behavioral_engine",
        "alert_lifecycle", "channel_scheduler", "zone_engine",
        "hunt_mode", "cross_protocol_engine", "attack_chain_engine",
        "probe_intel_engine", "ble_cluster_engine",
        "autoencoder_engine", "adversarial_detector",
        "rsn_compare_engine", "deauth_baseline",
        "correlation_engine", "burst_detector",
        "btrpa_bridge",
        "channel_analyzer",
        "credential_leak_engine",
    )

    def __init__(self):
        # Core engines
        self.rules_engine = None
        self.identity_engine = None
        self.behavioral_engine = None
        self.alert_lifecycle = None
        self.channel_scheduler = None
        self.zone_engine = None
        self.hunt_mode = None
        self.cross_protocol_engine = None
        self.attack_chain_engine = None
        self.probe_intel_engine = None
        self.ble_cluster_engine = None

        # Upgrade engines
        self.autoencoder_engine = None
        self.adversarial_detector = None
        self.rsn_compare_engine = None
        self.deauth_baseline = None

        # Correlation
        self.correlation_engine = None
        self.burst_detector = None

        # BLE RPA bridge
        self.btrpa_bridge = None

        # Channel state analyzer (Sprint 2)
        self.channel_analyzer = None

        # Credential leak checker
        self.credential_leak_engine = None


class _SensorHardware:
    """Physical sensor, GPS, and hardware state."""

    __slots__ = (
        "current_channel", "current_channel_6g", "channel_activity",
        "gps_cache", "gps_cache_lock",
        "oui_db",
        "monitor_mode_active", "monitor_mode_6g_active", "ble_active",
        "pcap_writer", "pcap_active", "pcap_file", "pcap_start_time",
        "hw_status", "service_status", "service_lock",
        "setup_complete",
        "sensor_positions",
    )

    def __init__(self):
        # Channel state
        self.current_channel: int = 1
        self.current_channel_6g: int = 0
        self.channel_activity: Dict[int, float] = defaultdict(float)

        # GPS cache (written atomically via dict swap)
        self.gps_cache: Dict = {
            "lat": 0.0, "lon": 0.0, "alt": 0.0,
            "speed": 0.0, "heading": 0.0,
            "mode": 0, "timestamp": 0,
        }
        # Use OrderedLock in debug mode for lock ordering validation
        debug_mode = CONFIG.get("debug", False)
        self.gps_cache_lock = (
            OrderedLock("state.gps_cache_lock", order=4)
            if debug_mode
            else threading.Lock()
        )

        # OUI database
        self.oui_db: Dict[str, str] = {}

        # Interface state
        self.monitor_mode_active: bool = False
        self.monitor_mode_6g_active: bool = False
        self.ble_active: bool = False

        # PCAP recording
        self.pcap_writer = None
        self.pcap_active: bool = False
        self.pcap_file: Optional[str] = None
        self.pcap_start_time: float = 0.0

        # Hardware status
        self.hw_status: Dict = {}
        self.service_status: Dict[str, Dict] = {}
        # Use OrderedLock in debug mode for lock ordering validation
        debug_mode = CONFIG.get("debug", False)
        self.service_lock = (
            OrderedLock("state.service_lock", order=3)
            if debug_mode
            else threading.Lock()
        )
        self.setup_complete: bool = False

        # Multi-adapter sensor positions (Sprint 9)
        # adapter_id -> {lat, lon, alt, label, updated_at}
        self.sensor_positions: Dict[str, Dict] = {}


class _AlertState:
    """Alert queue, cooldowns, and notification callbacks."""

    __slots__ = (
        "recent_alerts", "_alert_cooldowns", "_alert_callbacks",
    )

    def __init__(self):
        # Recent alerts ring buffer (dashboard + risk scoring)
        self.recent_alerts: deque = deque(maxlen=500)

        # Per anomaly_type:bssid cooldown timestamps
        self._alert_cooldowns: Dict[str, float] = {}

        # Registered callbacks (webhook, audio, etc.)
        self._alert_callbacks: List[Callable] = []


class _DetectionState:
    """AirSnitch attack detection, mesh tracking, vendor clusters,
    suspicion scoring, and MAC de-randomization state."""

    # Default size limits for tracker dictionaries
    TRACKER_LIMITS = {
        "suspicion_tracker": 10000,
        "detection_hits": 50000,
        "new_ap_tracker": 10000,
        "beacon_hash_baseline": 10000,
        "mac_to_identity": 10000,
        "vendor_cluster_tracker": 10000,
        "dual_role_tracker": 10000,
        "clock_skew_cache": 10000,
        "_beacon_hash_history": 10000,
        "ie_fingerprint_to_macs": 10000,
        "sn_continuity_candidates": 10000,
        "wps_uuid_to_macs": 10000,
        "mesh_lite_nodes": 10000,
        "mesh_lite_tree": 10000,
        "mesh_clusters": 10000,
    }

    __slots__ = (
        # AirSnitch
        "mac_bssid_map", "mac_seq_tracker",
        "ap_broadcast_baseline", "ap_broadcast_rate", "ap_rssi_baseline",
        "gateway_to_ds_events",
        "broadcast_reflection_tracker", "tods_burst_tracker",
        "known_gateways",
        # Mesh
        "mesh_beacons", "mesh_action_sources", "mesh_clusters",
        # ESP-Mesh-Lite detection
        "mesh_lite_nodes", "mesh_lite_tree", "mesh_lite_topology",
        # Vendor cluster / rogue mesh
        "vendor_cluster_tracker", "broadcast_relay_tracker",
        "periodic_frame_tracker", "esp_vendor_ies",
        "dual_role_tracker", "sustained_flow_tracker",
        # Suspicion
        "suspicion_tracker", "near_miss_tracker", "frame_size_tracker",
        # AP tracking
        "new_ap_tracker",
        # Detection correlation
        "detection_hits", "nav_anomaly_hits",
        # MAC de-randomization
        "mac_to_identity", "ie_fingerprint_to_macs",
        "sn_continuity_candidates", "wps_uuid_to_macs",
        # Beacon / clock skew
        "trigger_frame_stats", "beacon_hash_baseline", "_beacon_hash_history",
        "tsf_tracker", "clock_skew_cache",
        # PMKID
        "pmkid_sweep_tracker",
        # EAPOL 4-way handshake tracking (KRACK detection)
        "eapol_handshake_tracker",
        # Kr00k detection (disassoc reason 7 + zeroed encryption)
        "kr00k_disassoc_tracker",
        # Reassociation flood tracking
        "reassoc_tracker",
        # Association and disassociation flood tracking (Sprint 1)
        "assoc_flood_tracker", "disassoc_flood_tracker",
        # Rogue AP classifications
        "rogue_classifications",
        # Threat tool detection
        "deauth_source_tracker", "probe_response_tracker",
        # Chains
        "chain_candidates", "reported_chains", "detected_chains",
    )

    def __init__(self):
        # ── AirSnitch attack detection ───────────────────────────
        self.mac_bssid_map: Dict[str, Set[str]] = defaultdict(set)
        self.mac_seq_tracker: Dict[str, Dict] = {}
        self.ap_broadcast_baseline: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        self.ap_broadcast_rate: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.ap_rssi_baseline: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        self.gateway_to_ds_events: deque = deque(maxlen=1000)
        self.broadcast_reflection_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        self.tods_burst_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.known_gateways: Set[str] = set()

        # ── Mesh tracking ────────────────────────────────────────
        self.mesh_beacons: Dict[str, Dict] = {}
        self.mesh_action_sources: Dict[str, Set[int]] = defaultdict(set)
        self.mesh_clusters: Dict[str, Dict] = {}

        # ── ESP-Mesh-Lite detection ─────────────────────────────
        self.mesh_lite_nodes: Dict[str, Dict] = {}      # {bssid: node_info}
        self.mesh_lite_tree: Dict[str, Any] = {}         # parent/child relationships
        self.mesh_lite_topology: Optional[Dict] = None   # reconstructed topology

        # ── Vendor cluster / rogue mesh ──────────────────────────
        self.vendor_cluster_tracker: Dict[str, Dict] = {}
        self.broadcast_relay_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        self.periodic_frame_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        self.esp_vendor_ies: Dict[str, set] = defaultdict(set)
        self.dual_role_tracker: Dict[str, Dict] = {}
        self.sustained_flow_tracker: Dict[Tuple[str, str], deque] = defaultdict(
            lambda: deque(maxlen=200))

        # ── Suspicion tracking ───────────────────────────────────
        self.suspicion_tracker: Dict[str, Dict] = {}
        self.near_miss_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))
        self.frame_size_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))

        # ── AP tracking ──────────────────────────────────────────
        self.new_ap_tracker: Dict[str, Dict] = {}

        # ── Detection correlation ────────────────────────────────
        self.detection_hits: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.nav_anomaly_hits: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))

        # ── MAC de-randomization ─────────────────────────────────
        self.mac_to_identity: Dict[str, str] = {}
        self.ie_fingerprint_to_macs: Dict[int, set] = defaultdict(set)
        self.sn_continuity_candidates: Dict[int, dict] = {}
        self.wps_uuid_to_macs: Dict[bytes, set] = defaultdict(set)

        # ── Beacon / clock skew ──────────────────────────────────
        self.trigger_frame_stats: Dict[str, list] = defaultdict(list)
        self.beacon_hash_baseline: Dict[str, str] = {}
        self._beacon_hash_history: Dict[str, list] = {}
        self.tsf_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.clock_skew_cache: Dict[str, dict] = {}

        # ── PMKID sweep tracker ──────────────────────────────────
        # Note: nested defaultdicts require lock protection when accessing/modifying
        self.pmkid_sweep_tracker: Dict[str, Dict[str, deque]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=20)))

        # ── EAPOL 4-way handshake tracker (KRACK detection) ───
        # Key: (bssid, client_mac) → list of (msg_num, timestamp, replay_counter)
        self.eapol_handshake_tracker: Dict[Tuple[str, str], deque] = defaultdict(
            lambda: deque(maxlen=50))

        # ── Kr00k detection ───────────────────────────────────
        # Key: client_mac → deque of (timestamp, reason_code, bssid)
        self.kr00k_disassoc_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=20))

        # ── Reassociation flood tracker ───────────────────────
        # Key: bssid → deque of timestamps
        self.reassoc_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))

        # ── Association and disassociation flood trackers (Sprint 1) ──
        # Key: bssid → list of timestamps
        self.assoc_flood_tracker: Dict[str, list] = defaultdict(list)
        self.disassoc_flood_tracker: Dict[str, list] = defaultdict(list)

        # ── Rogue AP classifications ─────────────────────────────
        # bssid -> {category, explanation, confidence, timestamp}
        self.rogue_classifications: Dict[str, Dict] = {}

        # ── Threat tool detection ────────────────────────────────
        self.deauth_source_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self.probe_response_tracker: Dict[str, Set[str]] = defaultdict(set)

        # ── Chain detection ──────────────────────────────────────
        self.chain_candidates: Dict[Tuple, ChainCandidate] = {}
        self.reported_chains: Set[Tuple] = set()
        self.detected_chains: deque = deque(maxlen=200)

    def sweep_stale_entries(self, active_bssids: set, max_age: float = 86400):
        """Remove tracking entries for devices not seen recently.

        Call periodically (e.g. every hour) under state.lock to bound
        memory growth on long-running deployments.

        Args:
            active_bssids: Set of BSSIDs/MACs seen within the retention window.
            max_age: Not used directly — caller determines active set.
        Returns:
            Number of entries removed.
        """
        removed = 0

        # Dicts keyed by BSSID/MAC that grow unbounded
        for tracker in (
            self.mac_bssid_map, self.mac_seq_tracker,
            self.mesh_beacons, self.mesh_action_sources, self.mesh_clusters,
            self.mesh_lite_nodes, self.mesh_lite_tree,
            self.vendor_cluster_tracker, self.dual_role_tracker,
            self.suspicion_tracker, self.new_ap_tracker,
            self.detection_hits, self.beacon_hash_baseline,
            self._beacon_hash_history, self.clock_skew_cache,
        ):
            stale = [k for k in tracker if k not in active_bssids]
            for k in stale:
                del tracker[k]
            removed += len(stale)

        # defaultdict trackers (deques/sets keyed by BSSID)
        for tracker in (
            self.ap_broadcast_baseline, self.ap_broadcast_rate,
            self.ap_rssi_baseline, self.broadcast_reflection_tracker,
            self.tods_burst_tracker, self.near_miss_tracker,
            self.frame_size_tracker, self.nav_anomaly_hits,
            self.trigger_frame_stats, self.tsf_tracker,
            self.reassoc_tracker, self.deauth_source_tracker,
            self.probe_response_tracker, self.broadcast_relay_tracker,
            self.periodic_frame_tracker, self.esp_vendor_ies,
            self.assoc_flood_tracker, self.disassoc_flood_tracker,
        ):
            stale = [k for k in tracker if k not in active_bssids]
            for k in stale:
                del tracker[k]
            removed += len(stale)

        return removed

    def enforce_memory_bounds(self) -> int:
        """Enforce configured size limits on unbounded tracker dictionaries.

        Evicts oldest entries (by timestamp when available, else arbitrary) from
        trackers that exceed their configured limits. Useful for long-running
        deployments to prevent unbounded memory growth.

        Call periodically under state.lock. Returns count of entries evicted.
        """
        evicted = 0

        # Trackers with explicit timestamp-based eviction
        _TIMESTAMPED = [
            (self.suspicion_tracker, "last_flagged"),
            (self.vendor_cluster_tracker, "last_seen"),
            (self.new_ap_tracker, "first_seen"),
            (self._beacon_hash_history, None),  # No timestamp, use arbitrary
        ]

        for tracker, ts_field in _TIMESTAMPED:
            tracker_name = None
            for name, limit in self.TRACKER_LIMITS.items():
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

                if ts_field and ts_field in str(tracker):
                    # Try timestamp-based sorting
                    try:
                        sorted_keys = sorted(
                            tracker.items(),
                            key=lambda x: x[1].get(ts_field, 0) if isinstance(x[1], dict) else 0
                        )
                        for key, _ in sorted_keys[:excess]:
                            del tracker[key]
                            evicted += 1
                    except (TypeError, AttributeError, KeyError):
                        # Fallback to arbitrary eviction
                        for key in list(tracker.keys())[:excess]:
                            del tracker[key]
                            evicted += 1
                else:
                    # Arbitrary eviction for trackers without timestamp
                    for key in list(tracker.keys())[:excess]:
                        del tracker[key]
                        evicted += 1

        # Simple dict trackers — hard cap by removing first N keys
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
        "muted_ouis", "muted_ssids", "muted_ssid_authorized_bssids", "custom_device_names",
        "gps_track",
        "operator_name", "agent", "situation_tracker",
        "active_baseline", "active_mission",
        "countermeasures_active", "attack_sources",
        "discovery_scan_requested", "last_discovery_scan",
        "discovery_scan_interval",
        "learning_mode", "learning_start", "learning_duration",
        "learned_devices",
    )

    def __init__(self):
        # OUI / SSID muting & custom device names
        self.muted_ouis: Set[str] = set()
        self.muted_ssids: Set[str] = set()
        self.muted_ssid_authorized_bssids: Dict[str, Set[str]] = {}
        self.custom_device_names: Dict[str, str] = {}

        # GPS track log (24h at 5s intervals)
        self.gps_track: deque = deque(maxlen=20000)

        # Operator / auth
        self.operator_name: str = ""
        self.agent = None
        self.situation_tracker = None

        # Baselines / missions
        self.active_baseline = None
        self.active_mission = None
        self.countermeasures_active: bool = False
        self.attack_sources: Set[str] = set()

        # Discovery scan control
        self.discovery_scan_requested: bool = False
        self.last_discovery_scan: float = 0.0
        self.discovery_scan_interval: float = 300.0

        # Baseline learning
        self.learning_mode: bool = False
        self.learning_start: float = 0.0
        self.learning_duration: float = 120.0
        self.learned_devices: Dict[str, Dict] = {}
