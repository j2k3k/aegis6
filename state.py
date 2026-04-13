"""Aegis-6 global runtime state. Thread-safe access via state.lock.

Lock hierarchy (see THREADING.md for the full rules):

  Ordered (enforced by OrderedLock in debug mode — acquire low order first):
    1. state.lock       (order=1) — device_history, trackers, detection state
    2. state.alert_lock (order=2) — alert cooldowns, recent_alerts

  Independent (plain threading.Lock, NOT in the OrderedLock graph;
  do not hold while acquiring state.lock or state.alert_lock):
    - state.service_lock     — service_status dict
    - state.gps_cache_lock   — GPS position cache

Historical note:
    Previously this module split state across six domain classes in
    state_domains.py and forwarded attribute access via __getattr__. That
    architecture was logical grouping that mypy couldn't follow; every
    state.device_history access was an attribute-error in the type checker.
    v1.0.1 flattened the domain classes directly into GlobalState.__slots__
    and moved the two real methods (sweep_stale_entries, enforce_memory_bounds)
    onto GlobalState. Reset operations that previously constructed fresh
    domain instances now call reset_devices() / reset_detection() / etc.
"""
from __future__ import annotations

import time
import threading
import logging
import queue
from queue import Queue
from typing import Any, Callable, ClassVar, Optional
from collections import defaultdict, deque

import config
from models import (
    AlertRecord, DeviceState, BLEDevice, P2PSession,
    ChainCandidate, MACFingerprint,
)
from utils.locks import RWLock, OrderedLock, enable_debug_lock_ordering

logger = logging.getLogger(__name__)


class GlobalState:
    """Central shared-state object. All fields live directly on the class
    (previously split across 6 domain classes reached via __getattr__).

    Thread safety:
      - `state.lock` (RWLock or OrderedLock) protects everything in the
        DEVICE_FIELDS, ENGINE_FIELDS, SENSOR_FIELDS, DETECTION_FIELDS, and
        OPERATOR_FIELDS groups (except service_lock / gps_cache_lock /
        service_status / gps_cache — see the independent locks below).
      - `state.alert_lock` (threading.Lock or OrderedLock) protects
        recent_alerts, _alert_cooldowns, _alert_callbacks.
      - `state.service_lock` (independent) protects service_status.
      - `state.gps_cache_lock` (independent) protects gps_cache.
    """

    # ── Class-level type annotations ────────────────────────────────────────
    # __slots__ declares valid attribute names but does NOT give them types.
    # These annotations tell mypy the type of each slot so `state.device_history`
    # etc. resolve correctly. The annotations are declarations only (no `=`) so
    # they coexist with __slots__ without creating class-level default values.
    #
    # The types here use `Any` for many trackers where the value type is
    # heterogeneous enough that a tighter annotation would be a lie. The
    # tracker types are protected by `state.lock` regardless of what the
    # inner container looks like.

    # Locks + threading primitives
    lock: "RWLock | OrderedLock"
    alert_lock: "threading.Lock | OrderedLock"
    shutdown: threading.Event
    gps_reload: threading.Event
    start_time: float

    # Queues
    write_queue: Queue
    signal_queue: Queue
    alert_queue: Queue
    _alert_queue_full_count: int
    replay_packet_time: float

    # Device tracking (was _DeviceTracking)
    device_history: dict[str, DeviceState]
    hidden_ssid_map: dict[str, str]
    deauth_tracker: dict[str, tuple[int, float]]
    probe_tracker: dict[str, set[str]]
    pmkid_attempts: dict[str, int]
    ble_devices: dict[str, BLEDevice]
    ssid_bssid_map: dict[str, set]
    authorized_devices: set[str]
    mac_fingerprints: dict[str, MACFingerprint]
    mac_clusters: dict[str, set]
    fp_hash_index: dict[str, set]
    bss_colors: dict[int, set]
    association_map: dict[str, str]
    unassociated_data_devices: set[str]
    data_only_devices: dict[str, float]
    shared_probe_ssids: dict[str, set[str]]
    p2p_sessions: dict[tuple[str, str], P2PSession]
    p2p_graph: dict[str, set[str]]
    rpa_resolve_log: deque

    # Engine registry (was _EngineRegistry). All are Optional[SomeEngine] but
    # we use Any to avoid forcing imports of every engine class here.
    rules_engine: Any
    identity_engine: Any
    behavioral_engine: Any
    alert_lifecycle: Any
    channel_scheduler: Any
    zone_engine: Any
    hunt_mode: Any
    cross_protocol_engine: Any
    attack_chain_engine: Any
    probe_intel_engine: Any
    ble_cluster_engine: Any
    autoencoder_engine: Any
    adversarial_detector: Any
    rsn_compare_engine: Any
    deauth_baseline: Any
    correlation_engine: Any
    burst_detector: Any
    btrpa_bridge: Any
    channel_analyzer: Any
    credential_leak_engine: Any
    ml_profiler_engine: Any
    alert_post_filter: Any
    ie_fingerprint_engine: Any
    bayesian_scorer: Any
    temporal_correlation_engine: Any
    c2_detector: Any

    # Sensor hardware (was _SensorHardware)
    current_channel: int
    current_channel_6g: int
    channel_activity: dict[int, float]
    gps_cache: dict[str, Any]
    gps_cache_lock: "OrderedLock | threading.Lock"
    oui_db: dict[str, str]
    monitor_mode_active: bool
    monitor_mode_6g_active: bool
    ble_active: bool
    pcap_writer: Any
    pcap_active: bool
    pcap_file: Optional[str]
    pcap_start_time: float
    hw_status: dict[str, Any]
    service_status: dict[str, dict]
    service_lock: "OrderedLock | threading.Lock"
    setup_complete: bool
    sensor_positions: dict[str, dict]

    # Alert state (was _AlertState)
    recent_alerts: deque
    _alert_cooldowns: dict[str, float]
    _alert_callbacks: list[Callable]

    # Detection state (was _DetectionState). All trackers are keyed by
    # str (bssid/mac/ssid) or int (channel), values vary.
    mac_bssid_map: dict[str, set[str]]
    mac_seq_tracker: dict[str, dict]
    ap_broadcast_baseline: dict[str, deque]
    ap_broadcast_rate: dict[str, deque]
    ap_rssi_baseline: dict[str, deque]
    gateway_to_ds_events: deque
    broadcast_reflection_tracker: dict[str, deque]
    tods_burst_tracker: dict[str, deque]
    known_gateways: set[str]
    mesh_beacons: dict[str, dict]
    mesh_action_sources: dict[str, set[int]]
    mesh_clusters: dict[str, dict]
    mesh_lite_nodes: dict[str, dict]
    mesh_lite_tree: dict[str, Any]
    mesh_lite_topology: Optional[dict]
    vendor_cluster_tracker: dict[str, dict]
    broadcast_relay_tracker: dict[str, deque]
    periodic_frame_tracker: dict[str, deque]
    esp_vendor_ies: dict[str, set]
    dual_role_tracker: dict[str, dict]
    sustained_flow_tracker: dict[tuple[str, str], deque]
    suspicion_tracker: dict[str, dict]
    near_miss_tracker: dict[str, deque]
    frame_size_tracker: dict[str, deque]
    new_ap_tracker: dict[str, dict]
    detection_hits: dict[str, dict[str, float]]
    nav_anomaly_hits: dict[str, deque]
    mac_to_identity: dict[str, str]
    ie_fingerprint_to_macs: dict[int, set]
    sn_continuity_candidates: dict[int, dict]
    wps_uuid_to_macs: dict[bytes, set]
    trigger_frame_stats: dict[str, deque]
    beacon_hash_baseline: dict[str, str]
    _beacon_hash_history: dict[str, deque]
    tsf_tracker: dict[str, deque]
    clock_skew_cache: dict[str, dict]
    pmkid_sweep_tracker: dict[str, dict[str, deque]]
    eapol_handshake_tracker: dict[tuple[str, str], deque]
    kr00k_disassoc_tracker: dict[str, deque]
    reassoc_tracker: dict[str, deque]
    assoc_flood_tracker: dict[str, deque]
    disassoc_flood_tracker: dict[str, deque]
    rogue_classifications: dict[str, dict]
    deauth_source_tracker: dict[str, deque]
    probe_response_tracker: dict[str, set[str]]
    chain_candidates: dict[tuple, ChainCandidate]
    reported_chains: set[tuple]
    detected_chains: deque
    chan_switch_tracker: dict[str, deque]
    auth_flood_tracker: dict[str, deque]
    wps_auth_tracker: dict[str, deque]
    ml_profiles: dict[str, dict[str, Any]]
    eap_method_tracker: dict[str, deque]
    smoke_signals_tracker: dict[str, dict]
    smoke_signals_mac_pairs: set[tuple[str, str]]

    # Operator config (was _OperatorConfig)
    muted_ouis: set[str]
    muted_ssids: set[str]
    muted_ssid_authorized_bssids: dict[str, set[str]]
    custom_device_names: dict[str, str]
    gps_track: deque
    operator_name: str
    agent: Any
    situation_tracker: Any
    active_baseline: Any
    active_mission: Any
    mission_start_time: float
    countermeasures_active: bool
    attack_sources: set[str]
    discovery_scan_requested: bool
    last_discovery_scan: float
    last_discovery_scan_end: float
    discovery_scan_interval: float
    learning_mode: bool
    learning_start: float
    learning_duration: float
    learned_devices: dict[str, dict]
    device_brands: dict[str, Any]

    # Bounds for memory-pressure eviction (was _DetectionState.TRACKER_LIMITS).
    TRACKER_LIMITS: ClassVar[dict[str, int]] = {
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

    # Logical groupings used by reset_* methods and sweep_stale_entries.
    # Kept as class constants so callers that need to operate on "just the
    # detection fields" can iterate the right subset.
    DEVICE_FIELDS: ClassVar[tuple[str, ...]] = (
        "device_history", "hidden_ssid_map", "deauth_tracker", "probe_tracker",
        "pmkid_attempts", "ble_devices", "ssid_bssid_map", "authorized_devices",
        "mac_fingerprints", "mac_clusters", "fp_hash_index", "bss_colors",
        "association_map", "unassociated_data_devices", "data_only_devices",
        "shared_probe_ssids", "p2p_sessions", "p2p_graph", "rpa_resolve_log",
    )
    ENGINE_FIELDS: ClassVar[tuple[str, ...]] = (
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
    SENSOR_FIELDS: ClassVar[tuple[str, ...]] = (
        "current_channel", "current_channel_6g", "channel_activity",
        "gps_cache", "gps_cache_lock", "oui_db",
        "monitor_mode_active", "monitor_mode_6g_active", "ble_active",
        "pcap_writer", "pcap_active", "pcap_file", "pcap_start_time",
        "hw_status", "service_status", "service_lock",
        "setup_complete", "sensor_positions",
    )
    ALERT_FIELDS: ClassVar[tuple[str, ...]] = (
        "recent_alerts", "_alert_cooldowns", "_alert_callbacks",
    )
    DETECTION_FIELDS: ClassVar[tuple[str, ...]] = (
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
    OPERATOR_FIELDS: ClassVar[tuple[str, ...]] = (
        "muted_ouis", "muted_ssids", "muted_ssid_authorized_bssids",
        "custom_device_names", "gps_track", "operator_name", "agent",
        "situation_tracker", "active_baseline", "active_mission",
        "mission_start_time",
        "countermeasures_active", "attack_sources", "discovery_scan_requested",
        "last_discovery_scan", "last_discovery_scan_end", "discovery_scan_interval",
        "learning_mode", "learning_start", "learning_duration", "learned_devices",
        "device_brands",
    )

    __slots__ = (
        # Core threading primitives + queues
        "lock", "alert_lock", "shutdown", "gps_reload", "start_time",
        "write_queue", "signal_queue", "alert_queue",
        "_alert_queue_full_count", "replay_packet_time",
        # ── Device tracking (was _DeviceTracking) ──
        "device_history", "hidden_ssid_map", "deauth_tracker", "probe_tracker",
        "pmkid_attempts", "ble_devices", "ssid_bssid_map", "authorized_devices",
        "mac_fingerprints", "mac_clusters", "fp_hash_index", "bss_colors",
        "association_map", "unassociated_data_devices", "data_only_devices",
        "shared_probe_ssids", "p2p_sessions", "p2p_graph", "rpa_resolve_log",
        # ── Engine registry (was _EngineRegistry) ──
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
        # ── Sensor hardware (was _SensorHardware) ──
        "current_channel", "current_channel_6g", "channel_activity",
        "gps_cache", "gps_cache_lock", "oui_db",
        "monitor_mode_active", "monitor_mode_6g_active", "ble_active",
        "pcap_writer", "pcap_active", "pcap_file", "pcap_start_time",
        "hw_status", "service_status", "service_lock",
        "setup_complete", "sensor_positions",
        # ── Alert state (was _AlertState) ──
        "recent_alerts", "_alert_cooldowns", "_alert_callbacks",
        # ── Detection state (was _DetectionState) ──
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
        # ── Operator config (was _OperatorConfig) ──
        "muted_ouis", "muted_ssids", "muted_ssid_authorized_bssids",
        "custom_device_names", "gps_track", "operator_name", "agent",
        "situation_tracker", "active_baseline", "active_mission",
        "mission_start_time",
        "countermeasures_active", "attack_sources", "discovery_scan_requested",
        "last_discovery_scan", "last_discovery_scan_end", "discovery_scan_interval",
        "learning_mode", "learning_start", "learning_duration", "learned_devices",
        "device_brands",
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

        self.shutdown = threading.Event()
        self.gps_reload = threading.Event()
        self.start_time = time.time()

        self.write_queue = Queue(maxsize=10000)
        self.signal_queue = Queue(maxsize=5000)
        self.alert_queue = Queue(maxsize=50000)
        self._alert_queue_full_count = 0
        self.replay_packet_time = 0.0

        self.reset_devices()
        self.reset_engines()
        self.reset_sensor(debug_mode=debug_mode)
        self.reset_alerts()
        self.reset_detection()
        self.reset_operator()

    # ── Reset / init helpers ────────────────────────────────────────────────
    # Each reset_* method is called from __init__ to populate initial values
    # and can also be called at runtime (by tests, DB reset, pcap replay) to
    # return that domain's fields to their fresh-instance values.

    def reset_devices(self) -> None:
        """Initialize/reset device tracking fields."""
        self.device_history = {}
        self.hidden_ssid_map = {}
        self.deauth_tracker = {}
        self.probe_tracker = defaultdict(set)
        self.pmkid_attempts = defaultdict(int)
        self.ble_devices = {}
        self.ssid_bssid_map = defaultdict(set)
        self.authorized_devices = set()
        self.mac_fingerprints = {}
        self.mac_clusters = defaultdict(set)
        self.fp_hash_index = defaultdict(set)
        self.bss_colors = defaultdict(set)
        self.association_map = {}
        self.unassociated_data_devices = set()
        self.data_only_devices = {}
        self.shared_probe_ssids = defaultdict(set)
        self.p2p_sessions = {}
        self.p2p_graph = defaultdict(set)
        self.rpa_resolve_log = deque(maxlen=100)

    def reset_engines(self) -> None:
        """Initialize/reset engine references to None."""
        for attr in self.ENGINE_FIELDS:
            setattr(self, attr, None)

    def reset_sensor(self, debug_mode: bool | None = None) -> None:
        """Initialize/reset sensor hardware fields. Called with debug_mode
        from __init__; callers at runtime can omit it (will re-read config)."""
        if debug_mode is None:
            debug_mode = config.CONFIG.get("debug", False)
        self.current_channel = 1
        self.current_channel_6g = 0
        self.channel_activity = defaultdict(float)
        self.gps_cache = {
            "lat": 0.0, "lon": 0.0, "alt": 0.0,
            "speed": 0.0, "heading": 0.0,
            "mode": 0, "timestamp": 0,
        }
        self.gps_cache_lock = (
            OrderedLock("state.gps_cache_lock", order=4)
            if debug_mode else threading.Lock()
        )
        self.oui_db = {}
        self.monitor_mode_active = False
        self.monitor_mode_6g_active = False
        self.ble_active = False
        self.pcap_writer = None
        self.pcap_active = False
        self.pcap_file = None
        self.pcap_start_time = 0.0
        self.hw_status = {}
        self.service_status = {}
        self.service_lock = (
            OrderedLock("state.service_lock", order=3)
            if debug_mode else threading.Lock()
        )
        self.setup_complete = False
        self.sensor_positions = {}

    def reset_alerts(self, *, preserve_callbacks: bool = False) -> None:
        """Initialize/reset alert state. When preserve_callbacks=True, the
        existing _alert_callbacks list is kept (used by pcap_replay and
        database reset to avoid dropping registered callbacks)."""
        saved_callbacks: list[Callable] | None = None
        if preserve_callbacks:
            saved_callbacks = getattr(self, "_alert_callbacks", None)
        self.recent_alerts = deque(maxlen=500)
        self._alert_cooldowns = {}
        self._alert_callbacks = saved_callbacks if saved_callbacks is not None else []

    def reset_detection(self) -> None:
        """Initialize/reset detection trackers."""
        # --- Baselines: AP broadcast/RSSI/beacon norms ---
        self.mac_bssid_map = defaultdict(set)
        self.mac_seq_tracker = {}
        self.ap_broadcast_baseline = defaultdict(lambda: deque(maxlen=200))
        self.ap_broadcast_rate = defaultdict(lambda: deque(maxlen=500))
        self.ap_rssi_baseline = defaultdict(lambda: deque(maxlen=100))
        self.beacon_hash_baseline = {}
        self._beacon_hash_history = defaultdict(lambda: deque(maxlen=50))
        self.tsf_tracker = defaultdict(lambda: deque(maxlen=500))
        self.clock_skew_cache = {}
        # --- Mesh: beacons, clusters, topology ---
        self.mesh_beacons = {}
        self.mesh_action_sources = defaultdict(set)
        self.mesh_clusters = {}
        self.mesh_lite_nodes = {}
        self.mesh_lite_tree = {}
        self.mesh_lite_topology = None
        # --- Traffic analysis: relays, bursts, flows ---
        self.gateway_to_ds_events = deque(maxlen=1000)
        self.broadcast_reflection_tracker = defaultdict(lambda: deque(maxlen=100))
        self.tods_burst_tracker = defaultdict(lambda: deque(maxlen=500))
        self.known_gateways = set()
        self.broadcast_relay_tracker = defaultdict(lambda: deque(maxlen=200))
        self.periodic_frame_tracker = defaultdict(lambda: deque(maxlen=100))
        self.sustained_flow_tracker = defaultdict(lambda: deque(maxlen=200))
        # --- Device classification: vendor, identity, de-randomization ---
        self.vendor_cluster_tracker = {}
        self.esp_vendor_ies = defaultdict(set)
        self.dual_role_tracker = {}
        self.mac_to_identity = {}
        self.ie_fingerprint_to_macs = defaultdict(set)
        self.sn_continuity_candidates = {}
        self.wps_uuid_to_macs = defaultdict(set)
        self.rogue_classifications = {}
        # --- Anomaly/suspicion tracking ---
        self.suspicion_tracker = {}
        self.near_miss_tracker = defaultdict(lambda: deque(maxlen=50))
        self.frame_size_tracker = defaultdict(lambda: deque(maxlen=500))
        self.new_ap_tracker = {}
        self.detection_hits = defaultdict(dict)
        self.nav_anomaly_hits = defaultdict(lambda: deque(maxlen=50))
        self.trigger_frame_stats = defaultdict(lambda: deque(maxlen=200))
        # --- Attack tracking ---
        self.pmkid_sweep_tracker = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=20)))
        self.eapol_handshake_tracker = defaultdict(lambda: deque(maxlen=50))
        self.kr00k_disassoc_tracker = defaultdict(lambda: deque(maxlen=20))
        self.reassoc_tracker = defaultdict(lambda: deque(maxlen=200))
        self.assoc_flood_tracker = defaultdict(lambda: deque(maxlen=500))
        self.disassoc_flood_tracker = defaultdict(lambda: deque(maxlen=500))
        self.deauth_source_tracker = defaultdict(lambda: deque(maxlen=500))
        self.probe_response_tracker = defaultdict(set)
        self.chain_candidates = {}
        self.reported_chains = set()
        self.detected_chains = deque(maxlen=200)
        # --- New attack trackers ---
        self.chan_switch_tracker = defaultdict(lambda: deque(maxlen=500))
        self.auth_flood_tracker = defaultdict(lambda: deque(maxlen=500))
        self.wps_auth_tracker = defaultdict(lambda: deque(maxlen=500))
        # --- EAP method tracking (T17) ---
        self.eap_method_tracker = defaultdict(lambda: deque(maxlen=100))
        # --- ML-based anomaly profiles ---
        self.ml_profiles = {}
        # --- Covert mesh (Smoke Signals) tracking ---
        self.smoke_signals_tracker = {}
        self.smoke_signals_mac_pairs = set()

    def reset_operator(self) -> None:
        """Initialize/reset operator preferences, missions, learning state."""
        self.muted_ouis = set()
        self.muted_ssids = set()
        self.muted_ssid_authorized_bssids = {}
        self.custom_device_names = {}
        self.gps_track = deque(maxlen=20000)
        self.operator_name = ""
        self.agent = None
        self.situation_tracker = None
        self.active_baseline = None
        self.active_mission = None
        self.mission_start_time = 0.0
        self.countermeasures_active = False
        self.attack_sources = set()
        self.discovery_scan_requested = False
        self.last_discovery_scan = 0.0
        self.last_discovery_scan_end = 0.0
        self.discovery_scan_interval = 300.0
        self.learning_mode = False
        self.learning_start = 0.0
        self.learning_duration = 120.0
        self.learned_devices = {}
        self.device_brands = {}

    # ── Service / GPS helpers ───────────────────────────────────────────────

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
            result: deque = deque(maxlen=self.gps_track.maxlen)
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

        LOCKS: Acquires state.lock.read() (reads device_history).
        """
        with self.lock.read():
            return self.device_history.get(bssid)

    def get_device_snapshot(self) -> dict[str, DeviceState]:
        """Get full device_history snapshot; snapshot-release pattern.

        LOCKS: Acquires state.lock.read() (reads device_history).
        """
        with self.lock.read():
            return dict(self.device_history)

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

        LOCKS: Acquires state.lock.read(), then state.alert_lock (reads tracker sizes).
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
        limits = self.TRACKER_LIMITS

        status = "ok"
        warnings: list[str] = []
        tracker_sizes: dict[str, dict[str, Any]] = {}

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

    # ── Pruning helpers ─────────────────────────────────────────────────────

    def _prune_tracker_by_age(self, tracker: dict, cutoff: float,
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
                ts: float = 0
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

    def _prune_tracker_by_size(self, tracker: dict, max_size: int) -> int:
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
        cutoff = now - max_age

        pruned += self._prune_tracker_by_age(self.mac_seq_tracker, cutoff, time_field='last_time')
        stale_bssid = [mac for mac in self.mac_bssid_map
                       if mac not in self.device_history and mac not in self.mac_seq_tracker]
        pruned += min(len(stale_bssid), 200)
        for mac in stale_bssid[:200]:
            del self.mac_bssid_map[mac]

        pruned += self._prune_tracker_by_age(self.tods_burst_tracker, cutoff)
        pruned += self._prune_tracker_by_age(self.broadcast_reflection_tracker, cutoff)

        for tracker in (self.ap_broadcast_rate, self.ap_rssi_baseline, self.ap_broadcast_baseline):
            pruned += self._prune_tracker_by_size(tracker, max_size)

        pruned += self._prune_tracker_by_age(self.mesh_beacons, cutoff, time_field='last_seen')
        stale_mesh_act = [m for m in self.mesh_action_sources if m not in self.device_history]
        pruned += min(len(stale_mesh_act), 200)
        for m in stale_mesh_act[:200]:
            del self.mesh_action_sources[m]

        # Prune stale chain candidates (TTL = 1 hour)
        chain_cutoff = now - 3600
        stale_chains = [k for k, v in self.chain_candidates.items()
                        if getattr(v, 'last_detected', 0) < chain_cutoff]
        for k in stale_chains:
            del self.chain_candidates[k]
        pruned += len(stale_chains)
        return pruned

    def prune_unbounded(self, max_size: int = 10000) -> int:
        pruned = 0

        _CAPS: list[tuple[dict, Callable[[tuple[Any, Any]], Any], int]] = [
            (self.suspicion_tracker, lambda x: x[1].get("last_flagged", 0), 5000),
            (self.detection_hits, lambda x: max(x[1].values()) if x[1] else 0, 5000),
            (self.vendor_cluster_tracker, lambda x: x[1].get("last_seen", 0), 5000),
            (self.new_ap_tracker, lambda x: x[1].get("first_seen", 0), 5000),
            (self.learned_devices, lambda x: x[1].get("first_seen", 0), 5000),
        ]
        for tracker, sort_key, keep in _CAPS:
            if len(tracker) > max_size:
                evict = sorted(tracker.items(), key=sort_key)[:-keep]
                pruned += len(evict)
                for k, _ in evict:
                    del tracker[k]

        for tracker in (self.clock_skew_cache, self.sn_continuity_candidates,
                        self.ie_fingerprint_to_macs, self.beacon_hash_baseline,
                        self.dual_role_tracker, self.esp_vendor_ies,
                        self.mac_to_identity, self.probe_response_tracker,
                        self.ap_broadcast_baseline, self.ap_broadcast_rate,
                        self.ap_rssi_baseline, self.ssid_bssid_map,
                        self.deauth_source_tracker, self.sustained_flow_tracker):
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

    # ── Memory bounding (was _DetectionState.{sweep_stale_entries, enforce_memory_bounds}) ──

    def sweep_stale_entries(self, active_bssids: set, max_age: float = 86400) -> int:
        """Remove tracking entries for inactive devices."""
        removed = 0
        # Name-keyed trackers that should drop entries whose key is not in active_bssids
        _BSSID_KEYED = (
            "mac_bssid_map", "mac_seq_tracker", "mesh_beacons",
            "mesh_action_sources", "mesh_clusters", "mesh_lite_nodes",
            "mesh_lite_tree", "vendor_cluster_tracker", "dual_role_tracker",
            "suspicion_tracker", "new_ap_tracker", "detection_hits",
            "beacon_hash_baseline", "_beacon_hash_history", "clock_skew_cache",
            "ml_profiles", "smoke_signals_tracker",
            "ap_broadcast_baseline", "ap_broadcast_rate", "ap_rssi_baseline",
            "broadcast_reflection_tracker", "tods_burst_tracker",
            "near_miss_tracker", "frame_size_tracker", "nav_anomaly_hits",
            "trigger_frame_stats", "tsf_tracker", "reassoc_tracker",
            "deauth_source_tracker", "probe_response_tracker",
            "broadcast_relay_tracker", "periodic_frame_tracker",
            "esp_vendor_ies", "assoc_flood_tracker", "disassoc_flood_tracker",
            "chan_switch_tracker", "auth_flood_tracker", "wps_auth_tracker",
            "eap_method_tracker",
        )
        for name in _BSSID_KEYED:
            tracker = getattr(self, name)
            stale = [k for k in tracker if k not in active_bssids]
            for k in stale:
                del tracker[k]
            removed += len(stale)
        return removed

    def enforce_memory_bounds(self) -> int:
        """Evict oldest entries from trackers exceeding configured limits."""
        evicted = 0
        # (attr_name, timestamp_field or None for insertion-order eviction)
        _TIMESTAMPED: list[tuple[str, str | None]] = [
            ("suspicion_tracker", "last_flagged"),
            ("vendor_cluster_tracker", "last_seen"),
            ("new_ap_tracker", "first_seen"),
            ("_beacon_hash_history", None),
        ]

        for tracker_name, ts_field in _TIMESTAMPED:
            tracker = getattr(self, tracker_name)
            if len(tracker) <= self.TRACKER_LIMITS[tracker_name]:
                continue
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

        # Single-type dict trackers capped by insertion order
        _SIMPLE_DICT_NAMES: list[str] = [
            "detection_hits", "beacon_hash_baseline", "mac_to_identity",
            "dual_role_tracker", "clock_skew_cache", "ie_fingerprint_to_macs",
            "sn_continuity_candidates", "wps_uuid_to_macs", "mesh_lite_nodes",
            "mesh_lite_tree", "mesh_clusters", "ml_profiles",
        ]
        for tracker_name in _SIMPLE_DICT_NAMES:
            if tracker_name not in self.TRACKER_LIMITS:
                continue
            tracker = getattr(self, tracker_name)
            limit = self.TRACKER_LIMITS[tracker_name]
            if len(tracker) > limit:
                excess = len(tracker) - limit
                for key in list(tracker.keys())[:excess]:
                    del tracker[key]
                evicted += excess
        return evicted

    def __repr__(self) -> str:
        uptime = int(time.time() - self.start_time)
        return (
            f"<GlobalState devices={len(self.device_history)} "
            f"ble={len(self.ble_devices)} alerts={len(self.recent_alerts)} "
            f"uptime={uptime}s monitor={'ON' if self.monitor_mode_active else 'OFF'}>"
        )


state = GlobalState()
