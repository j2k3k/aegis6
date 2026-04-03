"""
Aegis-6 Typed Configuration Schema — domain dataclasses with validation.

Usage:
    from config import CONFIG
    from config_schema import TypedConfig

    cfg = TypedConfig(CONFIG)
    cfg.wifi.interface        # str
    cfg.detection.deauth_threshold  # int
    cfg.web.port              # int

Each domain dataclass is frozen — read-only after construction.
Values come from the CONFIG dict at construction time.
"""
from __future__ import annotations

from dataclasses import dataclass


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
