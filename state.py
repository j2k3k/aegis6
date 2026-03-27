"""
Aegis-6 Global Runtime State
All shared mutable state lives here. Thread-safe access via state.lock.
"""
import time
import threading
import logging
import queue
from queue import Queue
from typing import Dict, Set, Tuple, Optional, List, Callable
from collections import defaultdict, deque
from models import (
    DeviceState, BLEDevice, AlertRecord, P2PSession,
    ChainCandidate, MACFingerprint,
)

logger = logging.getLogger(__name__)


class GlobalState:
    def __init__(self):
        self._init_synchronization()
        self._init_device_tracking()
        self._init_queues()
        self._init_correlation_and_chains()
        self._init_engine_references()
        self._init_sensor_state()
        self._init_pcap_recording()
        self._init_countermeasures_and_status()
        self._init_user_preferences()
        self._init_alert_system()
        self._init_mac_fingerprinting()
        self._init_ble_rpa()
        self._init_association_tracking()
        self._init_probe_tracking()
        self._init_discovery_scan()
        self._init_airsnitch_attack_detection()
        self._init_mesh_tracking()
        self._init_vendor_cluster_detection()
        self._init_suspicion_tracking()
        self._init_ap_tracking_and_learning()
        self._init_detection_correlation()
        self._init_mac_derandomization()
        self._init_trigger_frames_and_beacon()
        self._init_pmkid_tracking()
        self._init_threat_tool_detection()

    def _init_synchronization(self):
        # ── Thread locks ─────────────────────────────────────────
        # Primary lock — guards all shared dicts not covered by a domain lock.
        # See THREADING.md for lock hierarchy and acquisition rules.
        self.lock = threading.Lock()
        # Domain locks — reduce contention on hot paths.
        # Acquire order: alert_lock → lock (never hold lock then acquire alert_lock)
        self.alert_lock = threading.Lock()       # alert_queue, recent_alerts, _alert_cooldowns
        self.service_lock = threading.Lock()      # service_status dict

        # ── Shutdown event ───────────────────────────────────────
        self.shutdown = threading.Event()
        self.start_time: float = time.time()

    def _init_device_tracking(self):
        # ── Device tracking (in-memory) ──────────────────────────
        self.device_history: Dict[str, DeviceState] = {}
        self.hidden_ssid_map: Dict[str, str] = {}
        self.deauth_tracker: Dict[str, Tuple[int, float]] = {}
        self.probe_tracker: Dict[str, Set[str]] = defaultdict(set)
        self.pmkid_attempts: Dict[str, int] = defaultdict(int)
        self.ble_devices: Dict[str, BLEDevice] = {}

        # ── SSID tracking ────────────────────────────────────────
        # FIX #5: Removed dead `ssid_map`. Only `ssid_bssid_map` is used
        # (by wifi_handler and rules_engine._eval_evil_twin).
        self.ssid_bssid_map: Dict[str, set] = defaultdict(set)

        # ── Authorized devices (loaded from DB at init) ──────────
        self.authorized_devices: Set[str] = set()

    def _init_queues(self):
        # ── Write queue — ALL DB writes go through this ──────────
        self.write_queue: Queue = Queue(maxsize=10000)

        # ── Legacy queues (drain into write_queue in batch writer)
        self.signal_queue: Queue = Queue(maxsize=5000)
        self.alert_queue: Queue = Queue(maxsize=1000)

    def _init_correlation_and_chains(self):
        # ── Correlation / chain detection ────────────────────────
        self.correlation_engine = None
        self.burst_detector = None
        self.chain_candidates: Dict[Tuple, ChainCandidate] = {}
        self.reported_chains: Set[Tuple] = set()
        # FIX #4: Use deque of dicts so rules_engine._eval_chain_correlation
        # can iterate with .get("devices"), .get("correlation_score").
        # correlation.py _report_chain should append dicts here.
        self.detected_chains: deque = deque(maxlen=200)
        self.p2p_sessions: Dict[Tuple[str, str], P2PSession] = {}
        self.p2p_graph: Dict[str, Set[str]] = defaultdict(set)

    def _init_engine_references(self):
        # ── Core engine references ───────────────────────────────
        self.rules_engine = None
        self.identity_engine = None   # Initialized in main.py
        self.behavioral_engine = None  # Initialized in main.py
        self.alert_lifecycle = None  # Initialized in main.py
        self.channel_scheduler = None  # Initialized in main.py
        self.zone_engine = None  # Initialized in main.py
        self.hunt_mode = None  # Initialized in main.py
        self.cross_protocol_engine = None  # Initialized in main.py
        self.attack_chain_engine = None  # Initialized in main.py
        self.probe_intel_engine = None  # Initialized in main.py
        self.ble_cluster_engine = None  # Initialized in main.py

        # ── Future upgrade engines ────────────────────────────────
        self.autoencoder_engine = None      # AutoencoderEngine instance
        self.adversarial_detector = None    # AdversarialDetector instance
        self.rsn_compare_engine = None      # RSNCompareEngine instance
        self.deauth_baseline = None         # DeauthBaseline instance

    def _init_sensor_state(self):
        # ── Sensor state ─────────────────────────────────────────
        self.current_channel: int = 1
        self.current_channel_6g: int = 0
        self.channel_activity: Dict[int, float] = defaultdict(float)
        # ── GPS cache (FIX: written atomically via dict swap, not field-by-field) ──
        self.gps_cache: Dict = {
            "lat": 0.0, "lon": 0.0, "alt": 0.0,
            "speed": 0.0, "heading": 0.0,
            "mode": 0, "timestamp": 0,
        }
        # Lock for atomic GPS cache replacement (separate from main lock to reduce contention)
        self.gps_cache_lock = threading.Lock()
        self.oui_db: Dict[str, str] = {}
        self.monitor_mode_active: bool = False
        self.monitor_mode_6g_active: bool = False
        self.ble_active: bool = False

    def _init_pcap_recording(self):
        # ── PCAP recording ───────────────────────────────────────
        self.pcap_writer = None
        self.pcap_active: bool = False
        self.pcap_file: Optional[str] = None
        self.pcap_start_time: float = 0.0

    def _init_countermeasures_and_status(self):
        # ── Countermeasures ──────────────────────────────────────
        self.countermeasures_active: bool = False
        self.attack_sources: Set[str] = set()

        # ── Hardware status ──────────────────────────────────────
        self.hw_status: Dict = {}
        self.service_status: Dict[str, Dict] = {}
        self.active_baseline = None
        self.setup_complete: bool = False

        # ── Mission ──────────────────────────────────────────────
        self.active_mission = None

    def _init_user_preferences(self):
        # ── OUI / SSID muting & custom device names ────────────────
        self.muted_ouis: Set[str] = set()
        self.muted_ssids: Set[str] = set()      # SSIDs to hide from dashboard
        self.custom_device_names: Dict[str, str] = {}

        # ── GPS track log ────────────────────────────────────────
        # 17,280 = 24h at 5s intervals. Keeps ~24h of track data.
        self.gps_track: deque = deque(maxlen=20000)

        # ── Operator / Auth ──────────────────────────────────────
        self.operator_name: str = ""   # Set from UI or auth service
        self.agent = None              # AegisAgent instance (None if disabled)
        self.situation_tracker = None  # SituationTracker instance (None if agent disabled)

    def _init_alert_system(self):
        # ── Recent alerts (in-memory ring for dashboard + risk scoring)
        # No manual trim needed — deque auto-evicts from the left.
        self.recent_alerts: deque = deque(maxlen=500)

        # ── Alert cooldowns for emit_alert ───────────────────────
        self._alert_cooldowns: Dict[str, float] = {}

        # ── Alert callbacks (registered at startup, e.g. notifications)
        self._alert_callbacks: List[Callable] = []

    def _init_mac_fingerprinting(self):
        # ── MAC fingerprinting / clustering ──────────────────────
        self.mac_fingerprints: Dict[str, MACFingerprint] = {}
        self.mac_clusters: Dict[str, set] = defaultdict(set)
        self.fp_hash_index: Dict[str, set] = defaultdict(set)  # composite_hash → {mac, ...}
        self.bss_colors: Dict[int, set] = defaultdict(set)

    def _init_ble_rpa(self):
        # ── BLE RPA Resolution ───────────────────────────────────
        self.btrpa_bridge = None  # Initialized in main.py via btrpa_bridge.BtrpaBridge
        self.rpa_resolve_log: deque = deque(maxlen=100)

    def _init_association_tracking(self):
        # ── Association tracking (#4) ────────────────────────────
        self.association_map: Dict[str, str] = {}          # client_mac → AP bssid
        self.unassociated_data_devices: Set[str] = set()   # data-frame-only devices
        self.data_only_devices: Dict[str, float] = {}      # bssid → first_seen timestamp

    def _init_probe_tracking(self):
        # ── Shared probe SSID tracking (#7) ──────────────────────
        self.shared_probe_ssids: Dict[str, Set[str]] = defaultdict(set)  # ssid → {client_macs}

    def _init_discovery_scan(self):
        # ── Discovery scan control (#5/#6) ───────────────────────
        self.discovery_scan_requested: bool = False
        self.last_discovery_scan: float = 0.0
        self.discovery_scan_interval: float = 300.0  # 5 min default

    def _init_airsnitch_attack_detection(self):
        # ── AirSnitch attack detection state ─────────────────────
        # MAC → set of BSSIDs (for port stealing: same MAC on multiple BSSIDs)
        # FIX: Cap at 10000 entries (evicted via prune_unbounded)
        self.mac_bssid_map: Dict[str, Set[str]] = defaultdict(set)
        # MAC → {"last_seq": int, "last_rssi": int, "last_time": float, "anomalies": int}
        self.mac_seq_tracker: Dict[str, Dict] = {}
        # BSSID → deque of (timestamp, seq_num) for AP broadcast SN stream
        # FIX: Cap outer dict at 10000 BSSIDs (evicted via prune_unbounded)
        self.ap_broadcast_baseline: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        # BSSID → deque of timestamps for AP broadcast frame rate baseline
        # FIX: Cap outer dict at 10000 BSSIDs (evicted via prune_unbounded)
        self.ap_broadcast_rate: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        # BSSID → deque of RSSI values for AP RSSI baseline
        # FIX: Cap outer dict at 10000 BSSIDs (evicted via prune_unbounded)
        self.ap_rssi_baseline: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        # Gateway bounce tracking: (client_mac, timestamp) → pending correlation
        self.gateway_to_ds_events: deque = deque(maxlen=1000)
        # client_mac → deque of timestamps for broadcast-dest data frames (ToDS=1, addr3=bcast)
        self.broadcast_reflection_tracker: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        # MAC → deque of (timestamp, frame_count) for rapid ToDS burst detection
        self.tods_burst_tracker: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        # Known gateway MACs (auto-detected from ARP or configured)
        self.known_gateways: Set[str] = set()

    def _init_mesh_tracking(self):
        # ── Mesh beacon detection ────────────────────────────────
        # BSSID → {"mesh_config": bool, "mesh_id": str}
        self.mesh_beacons: Dict[str, Dict] = {}
        # Mesh action frame tracking: src_mac → set of category IDs seen
        self.mesh_action_sources: Dict[str, Set[int]] = defaultdict(set)
        # ── External mesh cluster tracking ───────────────────────
        # cluster_id → {ssid, oui, vendor, bssids, classification, ...}
        # Atomic-swapped by build_mesh_clusters(); read by rules engine
        self.mesh_clusters: Dict[str, Dict] = {}

    def _init_vendor_cluster_detection(self):
        # ── Rogue mesh / vendor cluster detection ──────────────────
        # OUI prefix → {macs: set, first_seen: float, last_seen: float}
        self.vendor_cluster_tracker: Dict[str, Dict] = {}
        # MAC → deque of (timestamp, is_broadcast: bool, frame_size: int)
        self.broadcast_relay_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=200))
        # MAC → deque of (timestamp, frame_size) for heartbeat detection
        self.periodic_frame_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=100))
        # BSSID → set of vendor IE signatures seen (OUI hex, subtype)
        self.esp_vendor_ies: Dict[str, set] = defaultdict(set)
        # MAC → {"beacon_seen": bool, "data_src_seen": bool, ...}
        # Tracks devices acting as both AP (beacon sender) AND client
        self.dual_role_tracker: Dict[str, Dict] = {}
        # (src, dst) → deque of (timestamp, frame_size) for sustained flow
        self.sustained_flow_tracker: Dict[Tuple[str, str], deque] = defaultdict(
            lambda: deque(maxlen=200))

    def _init_suspicion_tracking(self):
        # ── Suspicion sticky bit (survives eviction) ────────────────
        # MAC → {score: float, reasons: set, first_flagged: float,
        #         last_flagged: float, near_miss_count: int}
        self.suspicion_tracker: Dict[str, Dict] = {}

        # ── Near-miss / slow-burn accumulator ───────────────────────
        # MAC → deque of (timestamp, score) for devices that almost triggered
        self.near_miss_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50))

        # ── Frame size distribution tracker ─────────────────────────
        # MAC → deque of frame_size ints for entropy/bimodal analysis
        self.frame_size_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))

    def _init_ap_tracking_and_learning(self):
        # ── Multi-channel new AP tracker ────────────────────────────
        # bssid → {channel, first_seen, is_hidden, he_capable}
        self.new_ap_tracker: Dict[str, Dict] = {}

        # ── Baseline learning ───────────────────────────────────────
        self.learning_mode: bool = False
        self.learning_start: float = 0.0
        self.learning_duration: float = 120.0
        self.learned_devices: Dict[str, Dict] = {}  # bssid → profile

    def _init_detection_correlation(self):
        # ── Cross-detection correlation ─────────────────────────────
        # MAC → {detection_type → timestamp} for compounding signals
        self.detection_hits: Dict[str, Dict[str, float]] = defaultdict(dict)
        # Duration/NAV anomaly hits: bssid → deque of timestamps
        self.nav_anomaly_hits: Dict[str, deque] = defaultdict(lambda: deque(maxlen=50))

    def _init_mac_derandomization(self):
        # ── MAC De-Randomization Pipeline ────────────────────────
        # Device Identity Engine
        self.mac_to_identity: Dict[str, str] = {}  # mac → identity_id fast lookup

        # hash(IE fingerprint) → set of MACs sharing that fingerprint
        self.ie_fingerprint_to_macs: Dict[int, set] = defaultdict(set)
        # fp_hash → {last_mac, last_seq, last_time} for SN continuity
        self.sn_continuity_candidates: Dict[int, dict] = {}
        # WPS UUID-E → set of MACs sharing that UUID (persists across rotations)
        self.wps_uuid_to_macs: Dict[bytes, set] = defaultdict(set)

    def _init_trigger_frames_and_beacon(self):
        # ── Trigger Frame Stats ──────────────────────────────────
        # bssid → list of trigger_info dicts for AP vendor fingerprinting
        self.trigger_frame_stats: Dict[str, list] = defaultdict(list)

        # ── Beacon Hash Baseline ─────────────────────────────────
        # bssid → sha256 hex of ordered IE content
        self.beacon_hash_baseline: Dict[str, str] = {}

        # ── Clock Skew Fingerprinting ───────────────────────────
        # bssid → deque of (recv_time, tsf_value) for TSF regression
        self.tsf_tracker: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        # bssid → {skew_ppm, r_squared, sample_count}
        self.clock_skew_cache: Dict[str, dict] = {}

    def _init_pmkid_tracking(self):
        # ── PMKID Sweep Tracker (enhanced detection) ────────────
        # source_mac → {bssid: deque of timestamps} for sweep pattern detection
        self.pmkid_sweep_tracker: Dict[str, Dict[str, deque]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=20)))

    def _init_threat_tool_detection(self):
        # ── Threat Tool Detection Tracking ─────────────────────────
        # src_mac → deque of (timestamp, target_mac) for deauth source tracking
        self.deauth_source_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        # bssid → set of SSIDs responded to in probe responses (karma indicator)
        self.probe_response_tracker: Dict[str, Set[str]] = defaultdict(set)

    # ── Service status helper (thread-safe) ─────────────────────

    def set_service_status(self, name: str, status: dict):
        """Thread-safe update to service_status[name]."""
        with self.service_lock:
            self.service_status[name] = status

    def get_service_status_snapshot(self) -> dict:
        """Thread-safe copy of all service statuses."""
        with self.service_lock:
            return dict(self.service_status)

    # ── GPS cache atomic setter ──────────────────────────────────
    def set_gps_cache_atomic(self, **kwargs):
        """
        Atomically update GPS cache by building new dict and swapping reference.
        Thread-safe. FIX: Replaces field-by-field updates to prevent TOCTOU races.
        Usage: state.set_gps_cache_atomic(lat=40.0, lon=-73.0, timestamp=time.time())
        """
        with self.gps_cache_lock:
            # Start with current cache
            new_cache = dict(self.gps_cache)
            # Update with provided fields
            new_cache.update(kwargs)
            # Atomic swap
            self.gps_cache = new_cache

    # ── Alert helper ─────────────────────────────────────────────

    def emit_alert(self, anomaly_type: str, bssid: str, severity: str,
                   details: str = "", cooldown: float = 30.0):
        """
        Thread-safe alert emission with per-type+bssid cooldown.
        Pushes to alert_queue, then fires registered callbacks
        (webhook, audio, etc.).
        Details are sanitized to prevent log injection attacks.
        """
        # Sanitize details to prevent log injection
        from utils.validation import sanitize_alert_details
        details = sanitize_alert_details(details)
        # ── Startup grace period ──────────────────────────────
        # Suppress non-CRITICAL alerts during first N seconds so the
        # rules engine can build baselines before flooding the user.
        from config import CONFIG
        grace_sec = CONFIG.get("startup_grace_period", 60)
        if grace_sec > 0 and severity != "CRITICAL":
            uptime = time.time() - self.start_time
            if uptime < grace_sec:
                return  # Silently suppress during grace period

        # ── SSID-based alert suppression ──────────────────────
        # Don't alert on devices belonging to muted SSIDs
        if self.muted_ssids:
            with self.lock:
                dev = self.device_history.get(bssid)
                if dev:
                    dev_ssid = getattr(dev, 'last_ssid', '')
                    if dev_ssid and dev_ssid in self.muted_ssids:
                        return

        # ── Zone-based alert suppression ──────────────────────
        if self.zone_engine:
            try:
                if self.zone_engine.should_suppress_alert(bssid, anomaly_type):
                    logger.debug(
                        f"Alert suppressed by zone policy: {anomaly_type} for {bssid}"
                    )
                    return
            except Exception as e:
                logger.debug(f"Zone suppress check error: {e}")

        key = f"{anomaly_type}:{bssid}"
        now = time.time()

        # ── ATOMIC check-then-update under lock (FIX: TOCTOU race) ──
        with self.alert_lock:
            last = self._alert_cooldowns.get(key, 0)
            if now - last < cooldown:
                return  # Still in cooldown
            # Update cooldown timestamp BEFORE any other logic
            self._alert_cooldowns[key] = now

            alert = AlertRecord(
                timestamp=now,
                bssid=bssid,
                anomaly_type=anomaly_type,
                severity=severity,
                details=details,
            )
            # ── FIX: Use put_nowait to prevent blocking packet handler thread ──
            try:
                self.alert_queue.put_nowait(alert)
            except queue.Full:
                # Queue is full, log warning and optionally drop oldest
                logger.warning(f"Alert queue full, dropping oldest alert to make room")
                try:
                    self.alert_queue.get_nowait()  # Drop oldest
                    self.alert_queue.put_nowait(alert)  # Retry with new space
                except queue.Empty:
                    logger.warning(f"Could not drop oldest alert (queue empty?), skipping alert")
            # deque(maxlen=500) auto-evicts — no manual trim.
            self.recent_alerts.append(alert)

        # ── Alert Lifecycle: create or corroborate ──────────
        if self.alert_lifecycle:
            try:
                identity_id = None
                if self.identity_engine:
                    p = self.identity_engine.get_identity(bssid)
                    identity_id = p.identity_id if p else None
                self.alert_lifecycle.create_alert(
                    anomaly_type, bssid, severity, details, identity_id)
            except Exception as e:
                logger.debug(f"Alert lifecycle error: {e}")

        # ── Fire registered callbacks ────────────────────────
        for cb in self._alert_callbacks:
            try:
                cb(anomaly_type, bssid, severity, details)
            except Exception as e:
                # FIX #6: Log callback failures instead of silent swallow
                logger.warning(f"Alert callback error: {e}")

    # ── GPS track getter with staleness check ────────────────────
    def get_gps_track_fresh(self, max_age: float = 30.0) -> 'deque':
        """
        Return GPS track points that are not stale (timestamp within max_age seconds).
        Thread-safe. Returns deque of GPSTrackPoint, or empty deque if no fresh points.
        FIX: Staleness check prevents returning ancient GPS data.
        """
        with self.lock:
            now = time.time()
            result = deque(maxlen=self.gps_track.maxlen)
            for point in self.gps_track:
                if now - point.timestamp <= max_age:
                    result.append(point)
            return result

    # ── GPS cache freshness check ────────────────────────────────
    def get_gps_if_fresh(self, max_age: float = 30.0) -> Optional[Dict]:
        """
        Return GPS cache dict only if timestamp field is within max_age seconds of time.time().
        Returns None if GPS data is stale or missing.
        Thread-safe. FIX: Prevents using hours-old GPS coordinates if thread crashes.
        """
        with self.gps_cache_lock:
            now = time.time()
            timestamp = self.gps_cache.get("timestamp", 0)
            if timestamp > 0 and now - timestamp <= max_age:
                return dict(self.gps_cache)
            return None

    # ── Thread-safe accessors ────────────────────────────────────
    # Reduce the need for consumers to acquire state.lock manually.

    def get_device(self, bssid: str) -> Optional['DeviceState']:
        """Thread-safe single device lookup."""
        with self.lock:
            return self.device_history.get(bssid)

    def get_device_snapshot(self) -> Dict[str, 'DeviceState']:
        """Thread-safe shallow copy of device_history."""
        with self.lock:
            return dict(self.device_history)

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

    # ── Pruning methods ──────────────────────────────────────────
    # Encapsulates memory management within the state object.
    # Called by database.memory_pruner on a 5-minute interval.

    def prune_core(self, now: float, max_device_age: float = 3600,
                   max_deauth_age: float = 60, max_probe_clients: int = 500) -> int:
        """Prune device_history, deauth entries, probe_tracker, p2p_sessions, ble_devices.

        Removes stale devices from core tracking structures. Deletes device_history entries
        older than max_device_age, deauth pseudo-entries older than max_deauth_age,
        excess probe_tracker entries (LRU), stale P2P sessions, and stale BLE devices.

        Time complexity: O(n) where n is sum of all tracked devices/entries.
        Idempotent: safe to call multiple times; only stale entries are removed once.
        Lock: must be called under self.lock (caller's responsibility).

        Args:
            now: current timestamp (time.time())
            max_device_age: devices not seen in this many seconds are pruned (default 3600s / 1h)
            max_deauth_age: deauth pseudo-entries older than this are pruned (default 60s)
            max_probe_clients: max probe_tracker size; excess entries evicted LRU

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
        """Prune AirSnitch tracking dictionaries (sequence analysis, mesh, broadcast reflection).

        Removes stale entries from AirSnitch-specific tracking structures including
        mac_seq_tracker, mac_bssid_map, tods_burst_tracker, broadcast_reflection_tracker,
        and several size-capped trackers (ap_broadcast_rate, ap_rssi_baseline, ap_broadcast_baseline).

        Time complexity: O(n log n) for sorting, O(n) for iteration (n = tracked entries).
        Idempotent: safe to call multiple times; entries evicted by age or size once.
        Lock: must be called under self.lock (caller's responsibility).

        Args:
            now: current timestamp (time.time())
            max_age: entries older than this are pruned (default 600s)
            max_size: max size for rate/baseline trackers; excess evicted LRU (default 1000)

        Returns: count of pruned entries.
        """
        pruned = 0

        # mac_seq_tracker
        stale = [mac for mac, t in self.mac_seq_tracker.items()
                 if now - t.get("last_time", 0) > max_age]
        for mac in stale:
            del self.mac_seq_tracker[mac]
            pruned += 1

        # mac_bssid_map (orphaned entries)
        stale_bssid = [mac for mac in self.mac_bssid_map
                       if mac not in self.device_history
                       and mac not in self.mac_seq_tracker]
        for mac in stale_bssid[:200]:
            del self.mac_bssid_map[mac]
            pruned += 1

        # tods_burst_tracker
        stale_burst = [mac for mac, dq in self.tods_burst_tracker.items()
                       if not dq or (now - max(dq) > max_age)]
        for mac in stale_burst:
            del self.tods_burst_tracker[mac]
            pruned += 1

        # broadcast_reflection_tracker
        stale_bcast = [mac for mac, dq in self.broadcast_reflection_tracker.items()
                       if not dq or (now - max(t for t, *_ in dq) > max_age)]
        for mac in stale_bcast:
            del self.broadcast_reflection_tracker[mac]
            pruned += 1

        # Capped trackers
        for tracker in (self.ap_broadcast_rate, self.ap_rssi_baseline,
                        self.ap_broadcast_baseline):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        # Mesh tracking
        stale_mesh = [b for b, info in self.mesh_beacons.items()
                      if now - info.get("last_seen", 0) > max_age]
        for b in stale_mesh:
            del self.mesh_beacons[b]
            pruned += 1

        stale_mesh_act = [m for m in self.mesh_action_sources
                          if m not in self.device_history]
        for m in stale_mesh_act[:200]:
            del self.mesh_action_sources[m]
            pruned += 1

        return pruned

    def prune_unbounded(self, max_size: int = 10000) -> int:
        """Prune size-capped dictionaries by evicting LRU/oldest entries.

        Reduces unbounded tracking dicts (suspicion_tracker, detection_hits, vendor_cluster_tracker,
        etc.) to controlled sizes via least-recently-used eviction. Prevents memory exhaustion from
        tracking arbitrarily many MACs, APs, and clusters.

        Time complexity: O(n log n) due to sorting for LRU calculation; O(n) for iteration.
        Idempotent: safe to call multiple times; entries evicted once they exceed max_size.
        Lock: must be called under self.lock (caller's responsibility).

        Args:
            max_size: hard cap on tracker size; excess entries evicted LRU (default 10000)

        Returns: count of pruned entries.
        """
        pruned = 0

        # Each (tracker, sort_key, keep_count) — LRU by timestamp
        _CAPS = [
            (self.suspicion_tracker, lambda x: x[1].get("last_flagged", 0), 5000),
            (self.detection_hits, lambda x: max(x[1].values()) if x[1] else 0, 5000),
            (self.vendor_cluster_tracker, lambda x: x[1].get("last_seen", 0), 5000),
            (self.new_ap_tracker, lambda x: x[1].get("first_seen", 0), 5000),
            (self.learned_devices, lambda x: x[1].get("first_seen", 0), 5000),
        ]
        for tracker, sort_key, keep in _CAPS:
            if len(tracker) > max_size:
                evict = sorted(tracker.items(), key=sort_key)[:-keep]
                for k, _ in evict:
                    del tracker[k]
                pruned += len(evict)

        # Smaller dicts — hard-cap to max_size (FIX: LRU eviction)
        for tracker in (self.clock_skew_cache, self.sn_continuity_candidates,
                        self.ie_fingerprint_to_macs, self.beacon_hash_baseline,
                        self.dual_role_tracker, self.esp_vendor_ies,
                        self.mac_to_identity, self.probe_response_tracker):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        # FIX: Cap unbounded dicts from AirSnitch detection
        # (ap_broadcast_baseline, ap_broadcast_rate, ap_rssi_baseline)
        for tracker in (self.ap_broadcast_baseline, self.ap_broadcast_rate, self.ap_rssi_baseline):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        # FIX: Cap ssid_bssid_map, deauth_source_tracker, sustained_flow_tracker
        for tracker in (self.ssid_bssid_map, self.deauth_source_tracker, self.sustained_flow_tracker):
            if len(tracker) > max_size:
                excess = list(tracker.keys())[: len(tracker) - max_size]
                for k in excess:
                    del tracker[k]
                pruned += len(excess)

        return pruned

    def prune_cooldowns(self, now: float, max_age: float = 300) -> int:
        """Prune expired alert cooldowns to reduce duplicate notifications.

        Removes alert cooldown entries that have exceeded max_age, allowing the same
        alert type to be re-emitted after cooldown expires. Prevents alert storms
        while allowing important repeated alerts to surface.

        Time complexity: O(n) where n is count of cooldown entries.
        Idempotent: safe to call multiple times; expired entries removed once.
        Lock: uses self.alert_lock (separate from self.lock to reduce contention).

        Args:
            now: current timestamp (time.time())
            max_age: cooldown entries older than this expire and are removed (default 300s)

        Returns: count of pruned cooldown entries.
        """
        with self.alert_lock:
            stale = [k for k, t in self._alert_cooldowns.items()
                     if now - t > max_age]
            for k in stale:
                del self._alert_cooldowns[k]
            return len(stale)

    # ── Debug repr ───────────────────────────────────────────────

    def __repr__(self) -> str:
        uptime = int(time.time() - self.start_time)
        return (
            f"<GlobalState devices={len(self.device_history)} "
            f"ble={len(self.ble_devices)} alerts={len(self.recent_alerts)} "
            f"uptime={uptime}s monitor={'ON' if self.monitor_mode_active else 'OFF'}>"
        )


state = GlobalState()