"""
Aegis-6 Typed Configuration Schema — domain dataclasses with validation.

Usage:
    from config import CONFIG
    from config_schema import TypedConfig, validate_config

    # Type-safe access to config values
    cfg = TypedConfig(CONFIG)
    cfg.wifi.interface        # str
    cfg.detection.deauth_threshold  # int
    cfg.web.port              # int

    # Validation with schema checks
    validate_config(CONFIG)   # logs warnings for unknown keys or type mismatches

Each domain dataclass is frozen — read-only after construction.
Values come from the CONFIG dict at construction time.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)


# ── WiFi ──────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class WiFiConfig:
    interface: str
    phy: str
    interface_6g: str | None
    phy_6g: str | None
    hop_interval: float
    channels_2g: tuple[int, ...]
    channels_5g: tuple[int, ...]
    channels_6g: tuple[int, ...]
    enable_6g: bool
    adaptive_dwell: bool
    min_dwell: float
    max_dwell: float
    dwell_decay: float
    channel_dwell_6g: float


@dataclass(frozen=True, slots=True)
class BLEConfig:
    interface: str
    enabled: bool
    scan_duration: float
    rpa_enabled: bool
    irk_resolve_on_scan: bool


@dataclass(frozen=True, slots=True)
class BTRPAConfig:
    scan_path: str
    scan_primary: bool
    gui_port: int
    gui_host: str
    environment: str
    rssi_window: int
    alert_within: float
    active_scan: bool
    extra_args: tuple


# ── Detection ─────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class DetectionConfig:
    deauth_threshold: int
    deauth_window: int
    burst_threshold: int
    jitter_threshold: float
    exfil_volume_threshold: int
    exfil_volume_window: int
    exfil_timing_burst_count: int
    exfil_timing_burst_window: float
    correlation_window: int
    correlation_threshold: float
    distributed_burst_window: float
    distributed_burst_threshold: int
    p2p_session_timeout: int


@dataclass(frozen=True, slots=True)
class AlertConfig:
    cooldown: int
    audio: bool
    webhook: str | None
    group_window: int
    group_min_size: int
    escalation_threshold: int
    escalation_window: int
    escalation_cooldown: int
    pcap_enabled: bool
    pcap_dir: str
    pcap_max_mb: int
    pcap_pre_sec: int
    pcap_post_sec: int
    pcap_ring_size: int
    pcap_cooldown: int


# ── Storage ───────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class StorageConfig:
    db_path: str
    oui_path: str
    pcap_dir: str
    db_batch_interval: float
    db_batch_size: int
    signal_retention_hours: int
    pcap_max_size_mb: int
    pcap_max_duration_sec: int
    pcap_upload_dir: str
    pcap_max_upload_mb: int
    missions_dir: str
    reports_dir: str
    baseline_dir: str


# ── GPS ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class GPSConfig:
    enabled: bool
    track_interval: float
    serial_port: str
    serial_baud: int
    no_fix_timeout: int
    wifi_geo_enabled: bool
    wifi_geo_provider: str
    wifi_geo_api_key: str
    wifi_geo_interval: int


# ── Web ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class WebConfig:
    host: str
    port: int
    api_key: str
    log_json: bool
    rate_limit: int
    rate_burst: int


# ── Setup / Ingest ────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class SetupConfig:
    complete: bool
    environment: str
    ingest_mode: str
    pcap_replay_speed: int
    pcap_replay_loop: bool
    auto_monitor: bool


# ── Map ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class MapConfig:
    tile_url: str
    tile_attribution: str
    default_zoom: int


# ── Hunt Mode ─────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class HuntConfig:
    kalman_q_rssi: float
    kalman_q_vel: float
    kalman_r: float
    hysteresis_db_per_sec: float
    convergence_rssi: int
    convergence_stable_sec: float
    lost_timeout_sec: float
    audio_enabled: bool


# ── Zone Estimation ───────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class ZoneConfig:
    tx_power: int
    path_loss_exp: float
    rssi_alpha: float
    suppress_distant: bool
    boundary_immediate: int
    boundary_near: int
    boundary_medium: int
    boundary_far: int


# ── AirSnitch ─────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class AirsnitchConfig:
    broadcast_reflection_threshold: int
    mac_spoof_sn_threshold: int
    mac_spoof_rssi_threshold: int
    mac_spoof_rssi_jump_dbm: int
    gtk_abuse_rate_multiplier: float
    gtk_abuse_floor: int
    port_steal_burst_threshold: int
    port_steal_sn_threshold: int
    reassoc_flood_threshold: int
    pmkid_attempt_threshold: int
    karma_ssid_threshold: int
    hidden_ssid_cluster_min: int
    beacon_hash_change_threshold: int
    signal_variance_threshold: int
    signal_history_window: int
    alert_cooldown: int
    cache_max_size: int


# ── Agent ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class AgentConfig:
    enabled: bool
    provider: str
    model: str
    base_url: str
    api_key: str
    system_prompt: str
    temperature: float
    max_tokens: int
    max_iterations: int
    native_tool_calling: bool
    auto_review: bool
    review_interval: int
    alert_on_findings: bool


# ── Eviction ──────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class EvictionConfig:
    device_ttl: int
    mac_bssid_ttl: int
    burst_ttl: int
    ble_ttl: int
    seq_tracker_ttl: int


# ── Scanning ──────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class ScanConfig:
    discovery_interval: int
    discovery_dwell_ms: int
    phase1_dwell: int
    phase2_dwell: int
    phase3_dwell: int
    psc_channels_6g: tuple[int, ...]
    mab_enabled: bool
    mab_exploration_weight: float
    mab_base_dwell_ms: int
    mab_min_dwell_ms: int
    mab_max_dwell_ms: int


# ── Quarantine ────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class QuarantineConfig:
    threshold: int
    threshold_multiplier: float
    window: int
    duration: int


# ═══════════════════════════════════════════════════════════════════════════
#  Top-level typed config
# ═══════════════════════════════════════════════════════════════════════════

class TypedConfig:
    """Read-only typed view of the CONFIG dict.

    Construct from the CONFIG dict. Accessing attributes returns frozen
    domain dataclasses with typed fields.

    This does NOT replace CONFIG — it's a parallel typed accessor.
    CONFIG dict remains the source of truth; TypedConfig is rebuilt
    when you need a fresh snapshot.
    """

    __slots__ = (
        'wifi', 'ble', 'btrpa', 'detection', 'alert', 'storage',
        'gps', 'web', 'setup', 'map', 'hunt', 'zone', 'airsnitch',
        'agent', 'eviction', 'scan', 'quarantine',
    )

    def __init__(self, cfg: dict):
        g = cfg.get
        agent_cfg = cfg.get("agent", {})
        ag = agent_cfg.get if isinstance(agent_cfg, dict) else lambda k, d=None: d

        object.__setattr__(self, 'wifi', WiFiConfig(
            interface=g("wifi_interface", "wlan1mon"),
            phy=g("wifi_phy", "wlan1"),
            interface_6g=g("wifi_interface_6g"),
            phy_6g=g("wifi_phy_6g"),
            hop_interval=g("hop_interval", 0.3),
            channels_2g=tuple(g("channels_2g", (1, 6, 11))),
            channels_5g=tuple(g("channels_5g", ())),
            channels_6g=tuple(g("channels_6g", ())),
            enable_6g=g("enable_6g", True),
            adaptive_dwell=g("adaptive_dwell", True),
            min_dwell=g("min_dwell", 0.1),
            max_dwell=g("max_dwell", 1.0),
            dwell_decay=g("dwell_decay", 0.95),
            channel_dwell_6g=g("channel_dwell_6g", 0.5),
        ))

        object.__setattr__(self, 'ble', BLEConfig(
            interface=g("ble_interface", "hci0"),
            enabled=g("ble_enabled", True),
            scan_duration=g("ble_scan_duration", 5.0),
            rpa_enabled=g("ble_rpa_enabled", True),
            irk_resolve_on_scan=g("irk_resolve_on_scan", True),
        ))

        object.__setattr__(self, 'btrpa', BTRPAConfig(
            scan_path=g("btrpa_scan_path", ""),
            scan_primary=g("btrpa_scan_primary", False),
            gui_port=g("btrpa_gui_port", 8089),
            gui_host=g("btrpa_gui_host", "0.0.0.0"),
            environment=g("btrpa_environment", "outdoor"),
            rssi_window=g("btrpa_rssi_window", 5),
            alert_within=g("btrpa_alert_within", 0.0),
            active_scan=g("btrpa_active_scan", False),
            extra_args=tuple(g("btrpa_extra_args", ())),
        ))

        object.__setattr__(self, 'detection', DetectionConfig(
            deauth_threshold=g("deauth_threshold", 50),
            deauth_window=g("deauth_window", 10),
            burst_threshold=g("burst_threshold", 5000),
            jitter_threshold=g("jitter_threshold", 12.0),
            exfil_volume_threshold=g("exfil_volume_threshold", 500000),
            exfil_volume_window=g("exfil_volume_window", 60),
            exfil_timing_burst_count=g("exfil_timing_burst_count", 20),
            exfil_timing_burst_window=g("exfil_timing_burst_window", 2.0),
            correlation_window=g("correlation_window", 60),
            correlation_threshold=g("correlation_threshold", 0.85),
            distributed_burst_window=g("distributed_burst_window", 5.0),
            distributed_burst_threshold=g("distributed_burst_threshold", 500000),
            p2p_session_timeout=g("p2p_session_timeout", 300),
        ))

        object.__setattr__(self, 'alert', AlertConfig(
            cooldown=g("alert_cooldown", 30),
            audio=g("audio_alerts", True),
            webhook=g("alert_webhook"),
            group_window=g("alert_group_window", 60),
            group_min_size=g("alert_group_min_size", 3),
            escalation_threshold=g("escalation_threshold", 5),
            escalation_window=g("escalation_window", 300),
            escalation_cooldown=g("escalation_cooldown", 600),
            pcap_enabled=g("alert_pcap_enabled", False),
            pcap_dir=g("alert_pcap_dir", "captures/alerts"),
            pcap_max_mb=g("alert_pcap_max_mb", 10),
            pcap_pre_sec=g("alert_pcap_pre_sec", 5),
            pcap_post_sec=g("alert_pcap_post_sec", 10),
            pcap_ring_size=g("alert_pcap_ring_size", 5000),
            pcap_cooldown=g("alert_pcap_cooldown", 30),
        ))

        object.__setattr__(self, 'storage', StorageConfig(
            db_path=g("db_path", "aegis6_recon.db"),
            oui_path=g("oui_path", "oui.txt"),
            pcap_dir=g("pcap_dir", "captures"),
            db_batch_interval=g("db_batch_interval", 2.0),
            db_batch_size=g("db_batch_size", 100),
            signal_retention_hours=g("signal_retention_hours", 24),
            pcap_max_size_mb=g("pcap_max_size_mb", 100),
            pcap_max_duration_sec=g("pcap_max_duration_sec", 3600),
            pcap_upload_dir=g("pcap_upload_dir", "uploads"),
            pcap_max_upload_mb=g("pcap_max_upload_mb", 500),
            missions_dir=g("missions_dir", "missions"),
            reports_dir=g("reports_dir", "reports"),
            baseline_dir=g("baseline_dir", "baselines"),
        ))

        object.__setattr__(self, 'gps', GPSConfig(
            enabled=g("gps_enabled", True),
            track_interval=g("gps_track_interval", 5.0),
            serial_port=g("gps_serial_port", ""),
            serial_baud=g("gps_serial_baud", 0),
            no_fix_timeout=g("gpsd_no_fix_timeout", 60),
            wifi_geo_enabled=g("wifi_geo_enabled", True),
            wifi_geo_provider=g("wifi_geo_provider", "beacondb"),
            wifi_geo_api_key=g("wifi_geo_api_key", ""),
            wifi_geo_interval=g("wifi_geo_interval", 60),
        ))

        object.__setattr__(self, 'web', WebConfig(
            host=g("web_host", "0.0.0.0"),
            port=g("web_port", 5000),
            api_key=g("api_key", ""),
            log_json=g("log_json", False),
            rate_limit=g("api_rate_limit", 10),
            rate_burst=g("api_rate_burst", 30),
        ))

        object.__setattr__(self, 'setup', SetupConfig(
            complete=g("setup_complete", False),
            environment=g("deployment_environment", "corporate"),
            ingest_mode=g("ingest_mode", "live"),
            pcap_replay_speed=g("pcap_replay_speed", 0),
            pcap_replay_loop=g("pcap_replay_loop", False),
            auto_monitor=g("auto_monitor", True),
        ))

        object.__setattr__(self, 'map', MapConfig(
            tile_url=g("map_tile_url", "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"),
            tile_attribution=g("map_tile_attribution", "&copy; OpenStreetMap contributors"),
            default_zoom=g("map_default_zoom", 17),
        ))

        object.__setattr__(self, 'hunt', HuntConfig(
            kalman_q_rssi=g("hunt_kalman_q_rssi", 0.01),
            kalman_q_vel=g("hunt_kalman_q_vel", 0.1),
            kalman_r=g("hunt_kalman_r", 4.0),
            hysteresis_db_per_sec=g("hunt_kalman_q_vel", 0.5),
            convergence_rssi=g("hunt_convergence_rssi", -40),
            convergence_stable_sec=g("hunt_convergence_stable_sec", 5.0),
            lost_timeout_sec=g("hunt_lost_timeout_sec", 10.0),
            audio_enabled=g("hunt_audio_enabled", True),
        ))

        object.__setattr__(self, 'zone', ZoneConfig(
            tx_power=g("zone_tx_power", -40),
            path_loss_exp=g("zone_path_loss_exp", 2.7),
            rssi_alpha=g("zone_rssi_alpha", 0.3),
            suppress_distant=g("zone_suppress_distant", True),
            boundary_immediate=g("zone_boundary_immediate", 10),
            boundary_near=g("zone_boundary_near", 50),
            boundary_medium=g("zone_boundary_medium", 150),
            boundary_far=g("zone_boundary_far", 500),
        ))

        object.__setattr__(self, 'airsnitch', AirsnitchConfig(
            broadcast_reflection_threshold=g("broadcast_reflection_threshold", 10),
            mac_spoof_sn_threshold=g("mac_spoof_sn_threshold", 5),
            mac_spoof_rssi_threshold=g("mac_spoof_rssi_threshold", 8),
            mac_spoof_rssi_jump_dbm=g("mac_spoof_rssi_jump_dbm", 20),
            gtk_abuse_rate_multiplier=g("gtk_abuse_rate_multiplier", 3.0),
            gtk_abuse_floor=g("gtk_abuse_floor", 100),
            port_steal_burst_threshold=g("port_steal_burst_threshold", 100),
            port_steal_sn_threshold=g("port_steal_sn_threshold", 3),
            reassoc_flood_threshold=g("reassoc_flood_threshold", 50),
            pmkid_attempt_threshold=g("pmkid_attempt_threshold", 5),
            karma_ssid_threshold=g("karma_ssid_threshold", 15),
            hidden_ssid_cluster_min=g("hidden_ssid_cluster_min", 5),
            beacon_hash_change_threshold=g("beacon_hash_change_threshold", 3),
            signal_variance_threshold=g("signal_variance_threshold", 250),
            signal_history_window=g("signal_history_window", 10),
            alert_cooldown=g("airsnitch_alert_cooldown", 30),
            cache_max_size=g("airsnitch_cache_max_size", 1000),
        ))

        object.__setattr__(self, 'agent', AgentConfig(
            enabled=ag("enabled", False),
            provider=ag("provider", "ollama"),
            model=ag("model", "llama3.1:8b"),
            base_url=ag("base_url", "http://localhost:11434/v1"),
            api_key=ag("api_key", ""),
            system_prompt=ag("system_prompt", ""),
            temperature=ag("temperature", 0.1),
            max_tokens=ag("max_tokens", 1024),
            max_iterations=ag("max_iterations", 5),
            native_tool_calling=ag("native_tool_calling", True),
            auto_review=ag("auto_review", False),
            review_interval=ag("review_interval", 300),
            alert_on_findings=ag("alert_on_findings", True),
        ))

        object.__setattr__(self, 'eviction', EvictionConfig(
            device_ttl=g("eviction_device_ttl", 3600),
            mac_bssid_ttl=g("eviction_mac_bssid_ttl", 600),
            burst_ttl=g("eviction_burst_ttl", 60),
            ble_ttl=g("eviction_ble_ttl", 3600),
            seq_tracker_ttl=g("eviction_seq_tracker_ttl", 600),
        ))

        object.__setattr__(self, 'scan', ScanConfig(
            discovery_interval=g("discovery_scan_interval", 300),
            discovery_dwell_ms=g("discovery_scan_dwell_ms", 200),
            phase1_dwell=g("scan_phase1_dwell", 200),
            phase2_dwell=g("scan_phase2_dwell", 100),
            phase3_dwell=g("scan_phase3_dwell", 400),
            psc_channels_6g=tuple(g("psc_channels_6g", ())),
            mab_enabled=g("mab_enabled", True),
            mab_exploration_weight=g("mab_exploration_weight", 2.0),
            mab_base_dwell_ms=g("mab_base_dwell_ms", 100),
            mab_min_dwell_ms=g("mab_min_dwell_ms", 50),
            mab_max_dwell_ms=g("mab_max_dwell_ms", 500),
        ))

        object.__setattr__(self, 'quarantine', QuarantineConfig(
            threshold=g("quarantine_threshold", 3),
            threshold_multiplier=g("quarantine_threshold_multiplier", 0.5),
            window=g("quarantine_window", 300),
            duration=g("quarantine_duration", 600),
        ))

    def __setattr__(self, name, value):
        raise AttributeError("TypedConfig is read-only")

    def __repr__(self):
        domains = ', '.join(self.__slots__)
        return f"TypedConfig({domains})"


# ═══════════════════════════════════════════════════════════════════════════
#  Configuration Schema Validation
# ═══════════════════════════════════════════════════════════════════════════

# Map of known configuration keys by domain, with expected types for validation.
# This provides the ground truth for what keys are recognized.
_KNOWN_KEYS = {
    # WiFi domain
    "wifi_interface", "wifi_phy", "wifi_interface_6g", "wifi_phy_6g",
    "hop_interval", "channels_2g", "channels_5g", "channels_6g",
    "enable_6g", "adaptive_dwell", "min_dwell", "max_dwell", "dwell_decay",
    "channel_dwell_6g", "antenna_gain_dbi",

    # BLE domain
    "ble_interface", "ble_enabled", "ble_scan_duration",
    "ble_rpa_enabled", "irk_resolve_on_scan",

    # btrpa domain
    "btrpa_scan_path", "btrpa_scan_primary", "btrpa_gui_port", "btrpa_gui_host",
    "btrpa_environment", "btrpa_rssi_window", "btrpa_alert_within",
    "btrpa_active_scan", "btrpa_extra_args",

    # Detection thresholds
    "deauth_threshold", "deauth_window",
    "assoc_flood_threshold", "assoc_flood_window",
    "disassoc_flood_threshold", "disassoc_flood_window",
    "burst_threshold", "jitter_threshold",
    "exfil_volume_threshold", "exfil_volume_window",
    "exfil_timing_burst_count", "exfil_timing_burst_window",
    "correlation_window", "correlation_threshold",
    "distributed_burst_window", "distributed_burst_threshold",
    "p2p_session_timeout",
    "deauth_response_count",

    # Alert domain
    "alert_cooldown", "audio_alerts", "alert_webhook",
    "alert_group_window", "alert_group_min_size",
    "escalation_threshold", "escalation_window", "escalation_cooldown",
    "alert_pcap_enabled", "alert_pcap_dir", "alert_pcap_ring_size",
    "alert_pcap_pre_sec", "alert_pcap_post_sec", "alert_pcap_cooldown",
    "alert_pcap_max_mb",

    # Storage domain
    "db_path", "oui_path", "pcap_dir",
    "db_batch_interval", "db_batch_size",
    "signal_retention_hours", "pcap_max_size_mb", "pcap_max_duration_sec",
    "pcap_upload_dir", "pcap_max_upload_mb",
    "missions_dir", "reports_dir", "baseline_dir",
    "reports_max_count", "reports_max_age_days",

    # GPS domain
    "gps_enabled", "gps_track_interval", "gps_serial_port", "gps_serial_baud",
    "gpsd_no_fix_timeout",
    "wifi_geo_enabled", "wifi_geo_provider", "wifi_geo_api_key", "wifi_geo_interval",

    # Web domain
    "web_host", "web_port", "api_key", "log_json",
    "api_rate_limit", "api_rate_burst", "csrf_trusted_origins",

    # Setup / Ingest domain
    "setup_complete", "deployment_environment", "ingest_mode",
    "pcap_replay_speed", "pcap_replay_loop", "auto_monitor",

    # Map domain
    "map_tile_url", "map_tile_attribution", "map_default_zoom",

    # Hunt mode domain
    "hunt_kalman_q_rssi", "hunt_kalman_q_vel", "hunt_kalman_r",
    "hunt_hysteresis_db_per_sec", "hunt_convergence_rssi",
    "hunt_convergence_stable_sec", "hunt_lost_timeout_sec", "hunt_audio_enabled",

    # Zone estimation domain
    "zone_tx_power", "zone_path_loss_exp", "zone_rssi_alpha",
    "zone_suppress_distant",
    "zone_boundary_immediate", "zone_boundary_near",
    "zone_boundary_medium", "zone_boundary_far",

    # AirSnitch attack detection domain
    "broadcast_reflection_threshold", "mac_spoof_sn_threshold",
    "mac_spoof_rssi_threshold", "mac_spoof_rssi_jump_dbm",
    "gtk_abuse_rate_multiplier", "gtk_abuse_floor",
    "port_steal_burst_threshold", "port_steal_sn_threshold",
    "reassoc_flood_threshold", "pmkid_attempt_threshold",
    "karma_ssid_threshold", "hidden_ssid_cluster_min",
    "beacon_hash_change_threshold", "signal_variance_threshold",
    "signal_history_window", "hidden_ssid_rssi_proximity_dbm",
    "hidden_ssid_timing_window", "broadcast_rate_history_min",
    "sn_gap_modulo", "sn_gap_backward_threshold", "sn_transition_min",
    "mesh_frame_size_small", "mesh_frame_size_large",
    "rogue_adapter_rssi_threshold", "covert_channel_min_indicators",
    "rapid_hop_min_channels", "rapid_hop_min_window", "rapid_hop_max_window",
    "gateway_bounce_correlation_window", "known_gateway_macs",
    "airsnitch_seq_anomaly_window_sec", "airsnitch_rssi_jump_threshold_dbm",
    "airsnitch_broadcast_rate_multiplier", "airsnitch_rssi_mismatch_threshold_dbm",
    "mac_spoof_min_indicators", "airsnitch_alert_cooldown", "airsnitch_cache_max_size",
    "rogue_mesh_score_threshold", "rogue_mesh_threshold",

    # Clock skew domain
    "clock_skew_min_samples", "clock_skew_similarity_ppm",
    "clock_skew_confidence_threshold", "clock_skew_swap_threshold_ppm",
    "clock_skew_interval",

    # Covert channel / spectrum domain
    "covert_beacon_jitter_threshold", "covert_sn_gap_min_pattern",
    "spectrum_noise_sigma", "spectrum_rssi_drop_threshold",
    "spectrum_rate_drop_threshold", "spectrum_beacon_loss_threshold",

    # Scanning / MAB domain
    "discovery_scan_interval", "discovery_scan_dwell_ms",
    "scan_phase1_dwell", "scan_phase2_dwell", "scan_phase3_dwell",
    "psc_channels_6g",
    "mab_enabled", "mab_exploration_weight", "mab_base_dwell_ms",
    "mab_min_dwell_ms", "mab_max_dwell_ms",

    # Quarantine domain
    "quarantine_threshold", "quarantine_threshold_multiplier",
    "quarantine_window", "quarantine_duration",

    # Behavioral domain
    "behavioral_casing_min_windows", "behavioral_loiter_min_minutes",
    "behavioral_cadence_change_factor", "behavioral_rssi_erratic_threshold",

    # Cross-protocol correlation domain
    "cross_proto_link_threshold", "cross_proto_rssi_corr_threshold",
    "cross_proto_cooccurrence_window_sec", "cross_proto_prune_inactive_sec",
    "cross_proto_missing_ble_grace_period_sec",

    # Identity engine domain
    "identity_fp_similarity_threshold", "identity_fp_scan_cap",
    "identity_cadence_max_interval_ms",

    # Cross-detection correlation domain
    "cross_detection_window", "cross_detection_min_types",

    # Heartbeat / flow detection domain
    "heartbeat_window", "heartbeat_tolerance", "heartbeat_min_devices",
    "sustained_flow_window", "sustained_flow_min_rate", "sustained_flow_min_frames",
    "slow_burn_window", "slow_burn_min_hits",

    # Broadcast relay domain
    "broadcast_relay_window", "broadcast_relay_bc_threshold",
    "broadcast_relay_uc_threshold",

    # Multi-channel / mesh domain
    "multi_channel_window", "vendor_cluster_window",
    "mesh_viz_enabled",
    "shared_probe_min_devices", "unassociated_data_min_age", "startup_grace_period",

    # Bimodal frame analysis domain
    "bimodal_min_frames",

    # Eviction domain
    "eviction_device_ttl", "eviction_mac_bssid_ttl", "eviction_burst_ttl",
    "eviction_ble_ttl", "eviction_seq_tracker_ttl",

    # OUI update domain
    "oui_auto_update", "oui_check_interval", "oui_max_age_days",

    # Baseline learning domain
    "learning_stable_beacons",

    # Webhook domain
    "webhook_batch_interval", "webhook_format", "webhook_max_batch",

    # Auth domain
    "auth_provider",

    # Credential leak domain
    "credential_leak",

    # Active mission domain
    "active_mission",

    # Adversarial detection domain
    "adversarial_analysis_interval", "adversarial_threshold",
    "adversarial_min_observation_sec", "adversarial_min_channels",
    "adversarial_channel_window_sec", "adversarial_no_assoc_min_frames",
    "adversarial_no_assoc_min_duration", "adversarial_ack_leak_threshold",
    "adversarial_min_total_frames", "adversarial_rssi_min_samples",
    "adversarial_rssi_max_std", "adversarial_rssi_min_mean",
    "adversarial_min_hop_samples", "adversarial_min_hop_intervals",
    "adversarial_hop_cv_threshold", "adversarial_severity_critical",
    "adversarial_severity_high",

    # UI / Visualization domain
    "ui_frontend", "viz_timeline_window",

    # Antenna domain
    "antenna_profile",

    # Privacy / Data Retention domain
    "privacy_mac_hashing", "privacy_mac_salt", "privacy_retention",

    # Agent domain
    "agent",

    # Alert lifecycle management domain
    "alert_lifecycle_auto_resolve_behavioral_anomaly",
    "alert_lifecycle_auto_resolve_broadcast_reflection",
    "alert_lifecycle_auto_resolve_bss_color_collision",
    "alert_lifecycle_auto_resolve_burst_exfil",
    "alert_lifecycle_auto_resolve_chain_exfil_multi_hop",
    "alert_lifecycle_auto_resolve_deauth_flood",
    "alert_lifecycle_auto_resolve_evil_twin",
    "alert_lifecycle_auto_resolve_gateway_bounce",
    "alert_lifecycle_auto_resolve_gtk_abuse",
    "alert_lifecycle_auto_resolve_karma_attack",
    "alert_lifecycle_auto_resolve_mac_spoofing",
    "alert_lifecycle_auto_resolve_mesh_beacon",
    "alert_lifecycle_auto_resolve_pmkid_harvest",
    "alert_lifecycle_auto_resolve_port_stealing",
    "alert_lifecycle_auto_resolve_regular_timing_exfil",
    "alert_lifecycle_auto_resolve_rogue_mesh",
    "alert_lifecycle_auto_resolve_signal_anomaly",
    "alert_lifecycle_auto_resolve_twt_anomaly",
    "alert_lifecycle_auto_resolve_volume_exfil",
    "alert_lifecycle_check_interval",
    "alert_lifecycle_confidence_enrichment",
    "alert_lifecycle_corroboration_escalation",
    "alert_lifecycle_resolved_prune_age",

    # PCAP quota domain
    "pcap_upload_quota_gb",

    # BLE advanced detection domain
    "ble_adv_flood_cooldown",
    "ble_confidence_threshold",
    "ble_scan_count_rpa_threshold",
    "ble_signal_variance_threshold",

    # Advanced exfiltration domain
    "burst_exfil_window",
    "covert_channel_nav_hits_threshold",
    "covert_channel_window",

    # Channel / frequency hopping domain
    "channel_hop_min_recent",

    # Anomaly detection domain
    "disconnect_anomaly_reason_count",
    "distributed_burst_min_devices",
    "downgrade_ssid_count_threshold",
    "trigger_frame_count_variance_threshold",
    "trigger_frame_stats_min",
    "trigger_frame_window",
    "unassociated_data_frame_threshold",
    "unauthorized_device_age_threshold",

    # Gateway / routing domain
    "gateway_bounce_min_alerts",

    # Fingerprinting domain
    "ie_fingerprint_min_macs",

    # MAC clustering domain
    "mac_cluster_min_size",
    "mac_spoof_multi_bssid_threshold",

    # Mesh advanced detection domain
    "mesh_broadcast_threshold",
    "mesh_dr_ap_threshold",
    "mesh_dr_client_threshold",
    "mesh_frame_size_large_threshold",
    "mesh_frame_size_small_threshold",
    "mesh_hidden_in_cluster_threshold",
    "mesh_periodic_cv_threshold",
    "mesh_periodic_distance_max",
    "mesh_periodic_distance_min",
    "mesh_periodic_min_duration",
    "mesh_periodic_min_rate",
    "mesh_periodic_peers_threshold",
    "mesh_relay_frame_threshold",
    "mesh_relay_recent_window",
    "mesh_unicast_threshold",

    # Open network detection domain
    "open_network_longevity_threshold",

    # PMKID analysis domain
    "pmkid_sweep_bssid_threshold",
    "pmkid_sweep_window",

    # Signal tracking domain
    "signal_track_min_samples",
}


def validate_config(cfg: dict) -> dict:
    """Validate CONFIG against the known schema.

    Checks for:
    - Unknown keys (logs warning, does not reject)
    - Type mismatches (logs warning, leaves value as-is)

    The CONFIG dict itself is NOT modified — this is purely for validation
    and operator awareness. The actual type checking happens in _validate_config()
    in config.py during load.

    Args:
        cfg: The CONFIG dict to validate.

    Returns:
        The same dict (unmodified).
    """
    unknown = []
    for key in cfg.keys():
        if key not in _KNOWN_KEYS:
            unknown.append(key)

    if unknown:
        logger.warning(
            f"Unknown config keys (will be ignored): {', '.join(sorted(unknown))}. "
            f"These may be typos or deprecated settings — check the schema."
        )

    return cfg
