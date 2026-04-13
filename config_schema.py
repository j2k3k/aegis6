"""Aegis-6 Typed Configuration Schema — domain dataclasses with validation."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, TypedDict

logger = logging.getLogger(__name__)

class ConfigDict(TypedDict, total=False):
    """Typed shape of the Aegis-6 CONFIG dict loaded from aegis6.yaml.

    total=False because aegis6.yaml may supply only a subset of keys.
    Generated from DEFAULTS at v1.0.1 — when adding a new CONFIG key,
    add it to BOTH this class and DEFAULTS (and to the TypedConfig
    dataclass in the typed_config() path if appropriate).
    """
    wifi_interface: str
    wifi_phy: str
    wifi_interface_6g: str | None
    wifi_phy_6g: str | None
    hop_interval: float
    channels_2g: tuple[int, ...]
    channels_5g: tuple[int, ...]
    channels_6g: tuple[int, ...]
    enable_6g: bool
    adaptive_dwell: bool
    min_dwell: float
    max_dwell: float
    dwell_decay: float
    ble_interface: str
    ble_enabled: bool
    ble_scan_duration: float
    ble_rpa_enabled: bool
    irk_resolve_on_scan: bool
    btrpa_scan_path: str
    btrpa_scan_primary: bool
    btrpa_gui_port: int
    btrpa_gui_host: str
    btrpa_environment: str
    btrpa_rssi_window: int
    btrpa_alert_within: float
    btrpa_active_scan: bool
    btrpa_extra_args: tuple[str, ...]
    deauth_threshold: int
    deauth_window: int
    deauth_ewma_alpha: float
    deauth_ewma_baseline_min: int
    deauth_ewma_threshold_mult: float
    deauth_ewma_min_baseline: float
    deauth_slow_cooldown: int
    assoc_flood_threshold: int
    assoc_flood_window: int
    disassoc_flood_threshold: int
    disassoc_flood_window: int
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
    alert_cooldown: int
    audio_alerts: bool
    deauth_response_count: int
    db_path: str
    oui_path: str
    pcap_dir: str
    db_batch_interval: float
    db_batch_size: int
    signal_retention_hours: int
    pcap_max_size_mb: int
    pcap_max_duration_sec: int
    gps_enabled: bool
    gps_track_interval: float
    gps_serial_port: str
    gps_serial_baud: int
    gpsd_no_fix_timeout: int
    wifi_geo_enabled: bool
    wifi_geo_provider: str
    wifi_geo_api_key: str
    wifi_geo_interval: int
    missions_dir: str
    reports_dir: str
    active_mission: Any | None
    baseline_dir: str
    map_tile_url: str
    map_tile_attribution: str
    map_default_zoom: int
    web_host: str
    web_port: int
    api_key: str
    log_json: bool
    api_rate_limit: int
    api_rate_burst: int
    csrf_trusted_origins: list[str]
    credential_leak: dict[str, Any]
    setup_complete: bool
    collection_armed: bool
    deployment_environment: str
    ingestion_filters: dict[str, Any]
    ingest_mode: str
    pcap_replay_speed: int
    pcap_replay_loop: bool
    pcap_upload_dir: str
    pcap_max_upload_mb: int
    pcap_upload_quota_gb: int
    reports_max_count: int
    reports_max_age_days: int
    alert_webhook: str | None
    antenna_gain_dbi: float
    discovery_scan_interval: int
    discovery_scan_dwell_ms: int
    mesh_viz_enabled: bool
    rogue_mesh_score_threshold: int
    shared_probe_min_devices: int
    unassociated_data_min_age: int
    startup_grace_period: int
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
    ie_fingerprint_mutation_threshold: int
    ie_fingerprint_stability_threshold: float
    ie_fingerprint_analysis_interval: int
    ie_fingerprint_mutation_window: int
    signal_variance_threshold: int
    signal_history_window: int
    hidden_ssid_rssi_proximity_dbm: int
    hidden_ssid_timing_window: int
    broadcast_rate_history_min: int
    sn_gap_modulo: int
    sn_gap_backward_threshold: int
    sn_transition_min: int
    mesh_frame_size_small: int
    mesh_frame_size_large: int
    rogue_adapter_rssi_threshold: int
    covert_channel_min_indicators: int
    rapid_hop_min_channels: int
    rapid_hop_min_window: int
    rapid_hop_max_window: int
    gateway_bounce_correlation_window: float
    known_gateway_macs: tuple[str, ...]
    sdr_clock_skew_threshold: float
    pwnagotchi_deauth_interval_min: float
    pwnagotchi_deauth_interval_max: float
    pwnagotchi_deauth_jitter_max: float
    marauder_rapid_ssid_count: int
    marauder_rapid_ssid_window: int
    marauder_deauth_beacon_combo: int
    hostapd_sn_reset_threshold: int
    hostapd_beacon_jitter_min_ms: float
    clock_skew_min_samples: int
    clock_skew_similarity_ppm: float
    clock_skew_confidence_threshold: float
    clock_skew_swap_threshold_ppm: float
    clock_skew_interval: int
    clock_skew_jitter_threshold_us: float
    covert_beacon_jitter_threshold: float
    covert_sn_gap_min_pattern: int
    chan_switch_detection_window: int
    chan_switch_detection_threshold: int
    csa_signal_drop_threshold: int
    csa_rssi_variance_spike: int
    csa_mc_mitm_window: int
    csa_deauth_combo_window: int
    auth_flood_window: int
    auth_flood_threshold: int
    wps_bruteforce_window: int
    wps_bruteforce_threshold: int
    krack_detection_window: int
    krack_msg3_threshold: int
    eap_downgrade_detection_window: int
    mc_mitm_channel_window: int
    mc_mitm_bridge_window: int
    mc_mitm_rssi_variance_threshold: float
    beacon_spoof_rssi_variance: int
    psc_channels_6g: tuple[int, ...]
    scan_phase1_dwell: int
    scan_phase2_dwell: int
    scan_phase3_dwell: int
    behavioral_casing_min_windows: int
    behavioral_loiter_min_minutes: int
    behavioral_cadence_change_factor: float
    behavioral_rssi_erratic_threshold: int
    mab_enabled: bool
    mab_exploration_weight: float
    mab_base_dwell_ms: int
    mab_min_dwell_ms: int
    mab_max_dwell_ms: int
    zone_tx_power: int
    zone_path_loss_exp: float
    zone_rssi_alpha: float
    zone_suppress_distant: bool
    hunt_kalman_q_rssi: float
    hunt_kalman_q_vel: float
    hunt_kalman_r: float
    hunt_hysteresis_db_per_sec: float
    hunt_convergence_rssi: int
    hunt_convergence_stable_sec: float
    hunt_lost_timeout_sec: float
    hunt_audio_enabled: bool
    spectrum_noise_sigma: float
    spectrum_rssi_drop_threshold: int
    spectrum_rate_drop_threshold: float
    spectrum_beacon_loss_threshold: float
    ui_frontend: str
    alert_pcap_enabled: bool
    alert_pcap_dir: str
    alert_pcap_ring_size: int
    alert_pcap_pre_sec: int
    alert_pcap_post_sec: int
    alert_pcap_cooldown: int
    alert_pcap_max_mb: int
    alert_group_window: int
    alert_group_min_size: int
    escalation_threshold: int
    escalation_window: int
    escalation_cooldown: int
    quarantine_threshold: int
    quarantine_threshold_multiplier: float
    quarantine_window: int
    quarantine_duration: int
    airsnitch_seq_anomaly_window_sec: int
    airsnitch_rssi_jump_threshold_dbm: int
    airsnitch_broadcast_rate_multiplier: int
    airsnitch_rssi_mismatch_threshold_dbm: int
    mac_spoof_min_indicators: int
    cross_proto_link_threshold: float
    cross_proto_rssi_corr_threshold: float
    cross_proto_cooccurrence_window_sec: float
    cross_proto_prune_inactive_sec: int
    cross_proto_missing_ble_grace_period_sec: int
    identity_fp_similarity_threshold: float
    identity_fp_scan_cap: int
    identity_cadence_max_interval_ms: int
    cross_detection_window: int
    cross_detection_min_types: int
    heartbeat_window: int
    heartbeat_tolerance: float
    heartbeat_min_devices: int
    sustained_flow_window: int
    sustained_flow_min_rate: int
    sustained_flow_min_frames: int
    slow_burn_window: int
    slow_burn_min_hits: int
    broadcast_relay_window: int
    broadcast_relay_bc_threshold: int
    broadcast_relay_uc_threshold: int
    multi_channel_window: int
    rogue_mesh_threshold: int
    commercial_mesh_reduction_enabled: bool
    chain_confidence_decay: float
    vendor_cluster_window: int
    bimodal_min_frames: int
    smoke_signals_threshold: int
    smoke_signals_cache_interval: float
    smoke_signals_vie_cohort_min: int
    smoke_signals_channel_cluster_min: int
    smoke_signals_phy_group_min: int
    smoke_signals_cluster_window: float
    eviction_device_ttl: int
    eviction_mac_bssid_ttl: int
    eviction_burst_ttl: int
    eviction_ble_ttl: int
    eviction_seq_tracker_ttl: int
    oui_auto_update: bool
    oui_check_interval: int
    oui_max_age_days: int
    learning_stable_beacons: int
    webhook_batch_interval: int
    webhook_format: str
    webhook_max_batch: int
    auth_provider: str
    agent: dict[str, Any]
    antenna_profile: str
    auto_monitor: bool
    channel_dwell_6g: float
    viz_timeline_window: int
    zone_boundary_immediate: int
    zone_boundary_near: int
    zone_boundary_medium: int
    zone_boundary_far: int
    adversarial_analysis_interval: int
    adversarial_threshold: int
    adversarial_min_observation_sec: int
    adversarial_min_channels: int
    adversarial_channel_window_sec: int
    adversarial_no_assoc_min_frames: int
    adversarial_no_assoc_min_duration: int
    adversarial_ack_leak_threshold: int
    adversarial_min_total_frames: int
    adversarial_rssi_min_samples: int
    adversarial_rssi_max_std: float
    adversarial_rssi_min_mean: int
    adversarial_min_hop_samples: int
    adversarial_min_hop_intervals: int
    adversarial_hop_cv_threshold: float
    adversarial_severity_critical: int
    adversarial_severity_high: int
    airsnitch_alert_cooldown: int
    airsnitch_cache_max_size: int
    privacy_mac_hashing: bool
    privacy_mac_salt: str
    privacy_retention: dict[str, int]
    alert_lifecycle_check_interval: int
    alert_lifecycle_resolved_prune_age: int
    alert_lifecycle_confidence_enrichment: float
    alert_lifecycle_corroboration_escalation: int
    alert_lifecycle_auto_resolve_deauth_flood: int
    alert_lifecycle_auto_resolve_burst_exfil: int
    alert_lifecycle_auto_resolve_regular_timing_exfil: int
    alert_lifecycle_auto_resolve_volume_exfil: int
    alert_lifecycle_auto_resolve_signal_anomaly: int
    alert_lifecycle_auto_resolve_bss_color_collision: int
    alert_lifecycle_auto_resolve_twt_anomaly: int
    alert_lifecycle_auto_resolve_broadcast_reflection: int
    alert_lifecycle_auto_resolve_gtk_abuse: int
    alert_lifecycle_auto_resolve_port_stealing: int
    alert_lifecycle_auto_resolve_gateway_bounce: int
    alert_lifecycle_auto_resolve_mac_spoofing: int
    alert_lifecycle_auto_resolve_behavioral_anomaly: int
    alert_lifecycle_auto_resolve_evil_twin: int
    alert_lifecycle_auto_resolve_karma_attack: int
    alert_lifecycle_auto_resolve_pmkid_harvest: int
    alert_lifecycle_auto_resolve_rogue_mesh: int
    alert_lifecycle_auto_resolve_mesh_beacon: int
    alert_lifecycle_auto_resolve_chain_exfil_multi_hop: int
    unauthorized_device_age_threshold: int
    burst_exfil_window: int
    open_network_longevity_threshold: int
    unassociated_data_frame_threshold: int
    distributed_burst_min_devices: int
    covert_channel_nav_hits_threshold: int
    covert_channel_window: int
    trigger_frame_stats_min: int
    trigger_frame_window: int
    trigger_frame_count_variance_threshold: float
    mac_cluster_min_size: int
    ie_fingerprint_min_macs: int
    signal_track_min_samples: int
    channel_hop_min_recent: int
    ble_signal_variance_threshold: int
    ble_scan_count_rpa_threshold: int
    ble_confidence_threshold: float
    ble_adv_flood_cooldown: int
    ble_flood_ewma_alpha: float
    ble_adv_flood_baseline_multiplier: float
    ble_adv_flood_absolute_threshold: float
    ble_rssi_close_threshold_dbm: int
    ble_rssi_anomaly_jump_threshold: int
    ble_rssi_proximity_cooldown_sec: int
    mesh_hidden_in_cluster_threshold: int
    mesh_relay_frame_threshold: int
    mesh_relay_recent_window: int
    mesh_broadcast_threshold: int
    mesh_unicast_threshold: int
    mesh_dr_ap_threshold: int
    mesh_dr_client_threshold: int
    mesh_periodic_min_duration: int
    mesh_periodic_min_rate: int
    mesh_periodic_distance_min: float
    mesh_periodic_distance_max: float
    mesh_periodic_cv_threshold: float
    mesh_periodic_peers_threshold: int
    mesh_frame_size_small_threshold: int
    mesh_frame_size_large_threshold: int
    downgrade_ssid_count_threshold: int
    disconnect_anomaly_reason_count: int
    pmkid_sweep_bssid_threshold: int
    pmkid_sweep_window: int
    gateway_bounce_min_alerts: int
    mac_spoof_multi_bssid_threshold: int
    post_filter_enabled: bool
    post_filter_pass_threshold: float
    post_filter_suppress_threshold: float
    post_filter_weight_haf: float
    post_filter_weight_nra: float
    post_filter_weight_corr: float
    post_filter_history_window_sec: int


# ConfigDict is kept above as documentation of the CONFIG schema (what keys
# exist and their types). DEFAULTS itself is untyped as `dict[str, Any]`
# because config.py's validator uses dynamic key access, which TypedDict
# rejects. Call sites that want real types use typed_config() which returns
# the domain-specific dataclasses defined later in this module.
DEFAULTS: dict[str, Any] = {
    # ── WiFi Interface ──────────────────────────────────────────────
    "wifi_interface": "wlan1mon",
    "wifi_phy": "wlan1",
    "wifi_interface_6g": None,
    "wifi_phy_6g": None,
    "hop_interval": 0.3,
    "channels_2g": (1, 6, 11),
    "channels_5g": (36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                    116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165),
    "channels_6g": (1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61),
    "enable_6g": True,

    "adaptive_dwell": True,
    "min_dwell": 0.1,
    "max_dwell": 1.0,
    "dwell_decay": 0.95,

    # ── BLE ─────────────────────────────────────────────────────────
    "ble_interface": "hci0",
    "ble_enabled": True,
    "ble_scan_duration": 5.0,

    "ble_rpa_enabled": True,
    "irk_resolve_on_scan": True,

    # ── BTRPA (BLE RPA Bridge) ─────────────────────────────────────
    "btrpa_scan_path": "",
    "btrpa_scan_primary": False,
    "btrpa_gui_port": 8089,
    "btrpa_gui_host": "0.0.0.0",
    "btrpa_environment": "outdoor",
    "btrpa_rssi_window": 5,
    "btrpa_alert_within": 0.0,
    "btrpa_active_scan": False,
    "btrpa_extra_args": (),

    # ── Deauth / Flood Detection ──────────────────────────────────
    "deauth_threshold": 20,
    "deauth_window": 10,
    "deauth_ewma_alpha": 0.1,
    "deauth_ewma_baseline_min": 600,
    "deauth_ewma_threshold_mult": 3.0,
    "deauth_ewma_min_baseline": 0.01,
    "deauth_slow_cooldown": 120,

    "assoc_flood_threshold": 50,
    "assoc_flood_window": 10,
    "disassoc_flood_threshold": 50,
    "disassoc_flood_window": 10,

    # ── Exfiltration / Burst Detection ─────────────────────────────
    "burst_threshold": 5000,
    "jitter_threshold": 12.0,

    "exfil_volume_threshold": 500000,
    "exfil_volume_window": 60,

    "exfil_timing_burst_count": 20,
    "exfil_timing_burst_window": 2.0,

    # ── Correlation ──────────────────────────────────────────────────
    "correlation_window": 60,
    "correlation_threshold": 0.85,

    "distributed_burst_window": 5.0,
    "distributed_burst_threshold": 500000,

    "p2p_session_timeout": 300,

    # ── Alerts ─────────────────────────────────────────────────────
    "alert_cooldown": 30,
    "audio_alerts": True,
    "deauth_response_count": 5,

    # ── Storage ────────────────────────────────────────────────────
    "db_path": "aegis6_recon.db",
    "oui_path": "oui.txt",
    "pcap_dir": "captures",
    "db_batch_interval": 2.0,
    "db_batch_size": 100,
    "signal_retention_hours": 24,

    "pcap_max_size_mb": 100,
    "pcap_max_duration_sec": 3600,

    # ── GPS ────────────────────────────────────────────────────────
    "gps_enabled": True,
    "gps_track_interval": 5.0,
    "gps_serial_port": "",
    "gps_serial_baud": 0,
    "gpsd_no_fix_timeout": 60,

    "wifi_geo_enabled": True,
    "wifi_geo_provider": "beacondb",
    "wifi_geo_api_key": "",
    "wifi_geo_interval": 60,

    "missions_dir": "missions",
    "reports_dir": "reports",
    "active_mission": None,

    "baseline_dir": "baselines",

    # ── Map / UI ────────────────────────────────────────────────────
    "map_tile_url": "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",
    "map_tile_attribution": "&copy; OpenStreetMap contributors",
    "map_default_zoom": 17,

    # ── Web Server ──────────────────────────────────────────────────
    "web_host": "127.0.0.1",
    "web_port": 5000,
    "api_key": "",
    "log_json": False,
    "api_rate_limit": 10,
    "api_rate_burst": 30,
    "csrf_trusted_origins": [],

    # ── Credential Leak Detection ───────────────────────────────────
    "credential_leak": {
        "enabled": True,
        "check_interval": 300,
        "prefix_len": 4,
        "api_timeout": 10,
    },

    # ── Setup / Environment ─────────────────────────────────────────
    "setup_complete": False,
    "collection_armed": False,
    "deployment_environment": "corporate",

    # ── Ingestion Filters ──────────────────────────────────────────
    "ingestion_filters": {
        "frame_types": {
            "beacons": True,
            "probes": True,
            "deauth": True,
            "management": True,
            "data": True,
            "control": True,
        },
        "device_classes": {
            "ap": True,
            "client": True,
            "mobile": True,
            "iot": True,
            "infrastructure": True,
            "attack-tool": True,
            "unknown": True,
        },
        "ble_enabled": True,
    },

    "ingest_mode": "live",
    "pcap_replay_speed": 0,
    "pcap_replay_loop": False,
    "pcap_upload_dir": "uploads",
    "pcap_max_upload_mb": 500,
    "pcap_upload_quota_gb": 10,
    "reports_max_count": 50,
    "reports_max_age_days": 30,

    "alert_webhook": None,

    "antenna_gain_dbi": 5.0,

    "discovery_scan_interval": 300,
    "discovery_scan_dwell_ms": 200,

    "mesh_viz_enabled": True,

    "rogue_mesh_score_threshold": 100,
    "shared_probe_min_devices": 3,
    "unassociated_data_min_age": 120,
    "startup_grace_period": 90,

    # ── AirSnitch Attack Detection ───────────────────────────────────
    "broadcast_reflection_threshold": 10,
    "mac_spoof_sn_threshold": 10,
    "mac_spoof_rssi_threshold": 8,
    "mac_spoof_rssi_jump_dbm": 20,

    "gtk_abuse_rate_multiplier": 3.0,
    "gtk_abuse_floor": 100,

    "port_steal_burst_threshold": 100,
    "port_steal_sn_threshold": 3,

    "reassoc_flood_threshold": 50,

    "pmkid_attempt_threshold": 5,

    "karma_ssid_threshold": 20,

    "hidden_ssid_cluster_min": 12,

    "beacon_hash_change_threshold": 4,

    "ie_fingerprint_mutation_threshold": 5,
    "ie_fingerprint_stability_threshold": 0.85,
    "ie_fingerprint_analysis_interval": 30,
    "ie_fingerprint_mutation_window": 120,

    "signal_variance_threshold": 250,

    "signal_history_window": 10,
    "hidden_ssid_rssi_proximity_dbm": 15,
    "hidden_ssid_timing_window": 60,
    "broadcast_rate_history_min": 10,
    "sn_gap_modulo": 4096,
    "sn_gap_backward_threshold": 2048,
    "sn_transition_min": 10,
    "mesh_frame_size_small": 200,
    "mesh_frame_size_large": 400,
    "rogue_adapter_rssi_threshold": -50,
    "covert_channel_min_indicators": 2,
    "rapid_hop_min_channels": 10,
    "rapid_hop_min_window": 5,
    "rapid_hop_max_window": 30,
    "gateway_bounce_correlation_window": 0.005,
    "known_gateway_macs": (),

    # ── Behavioral Signature Detection (Nzyme-style) ────────────────
    "sdr_clock_skew_threshold": 1.5,  # PPM: SDR has near-zero, hardware has 5-100 PPM drift
    "pwnagotchi_deauth_interval_min": 20.0,  # seconds: minimum for regular pattern detection
    "pwnagotchi_deauth_interval_max": 40.0,  # seconds: maximum for ~30s pattern
    "pwnagotchi_deauth_jitter_max": 8.0,  # seconds: max std dev for AI-detected regularity
    "marauder_rapid_ssid_count": 100,  # SSIDs: threshold for beacon spam signature
    "marauder_rapid_ssid_window": 60,  # seconds: time window for counting SSIDs
    "marauder_deauth_beacon_combo": 20,  # deauths/min: when combined with 5+ beacons = attack
    "hostapd_sn_reset_threshold": 2,  # number of resets to trigger detection
    "hostapd_beacon_jitter_min_ms": 3.0,  # milliseconds: OS scheduling jitter threshold

    "clock_skew_min_samples": 50,
    "clock_skew_similarity_ppm": 0.5,
    "clock_skew_confidence_threshold": 0.95,
    "clock_skew_swap_threshold_ppm": 2.0,
    "clock_skew_interval": 15,
    "clock_skew_jitter_threshold_us": 5.0,

    "covert_beacon_jitter_threshold": 500.0,
    "covert_sn_gap_min_pattern": 5,

    # ── WPA / WPS / KRACK / CSA Attack Detection ────────────────────
    "chan_switch_detection_window": 30,
    "chan_switch_detection_threshold": 3,
    "csa_signal_drop_threshold": 25,
    "csa_rssi_variance_spike": 150,
    "csa_mc_mitm_window": 30,
    "csa_deauth_combo_window": 60,
    "auth_flood_window": 10,
    "auth_flood_threshold": 100,
    "wps_bruteforce_window": 60,
    "wps_bruteforce_threshold": 10,
    "krack_detection_window": 30,
    "krack_msg3_threshold": 5,
    "eap_downgrade_detection_window": 300,
    "mc_mitm_channel_window": 120,
    "mc_mitm_bridge_window": 10,
    "mc_mitm_rssi_variance_threshold": 100.0,
    "beacon_spoof_rssi_variance": 150,

    # ── Scanning / Channel Scheduling ────────────────────────────────
    "psc_channels_6g": (5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229),

    "scan_phase1_dwell": 200,
    "scan_phase2_dwell": 100,
    "scan_phase3_dwell": 400,

    "behavioral_casing_min_windows": 3,
    "behavioral_loiter_min_minutes": 30,
    "behavioral_cadence_change_factor": 3.0,
    "behavioral_rssi_erratic_threshold": 15,

    "mab_enabled": True,
    "mab_exploration_weight": 2.0,
    "mab_base_dwell_ms": 100,
    "mab_min_dwell_ms": 50,
    "mab_max_dwell_ms": 500,

    # ── Zone Estimation ─────────────────────────────────────────────
    "zone_tx_power": -40,
    "zone_path_loss_exp": 2.7,
    "zone_rssi_alpha": 0.3,
    "zone_suppress_distant": True,

    # ── Hunt Mode ──────────────────────────────────────────────────
    "hunt_kalman_q_rssi": 0.01,
    "hunt_kalman_q_vel": 0.1,
    "hunt_kalman_r": 4.0,
    "hunt_hysteresis_db_per_sec": 0.5,
    "hunt_convergence_rssi": -40,
    "hunt_convergence_stable_sec": 5.0,
    "hunt_lost_timeout_sec": 10.0,
    "hunt_audio_enabled": True,

    # ── Spectrum Analysis ────────────────────────────────────────────
    "spectrum_noise_sigma": 3.0,
    "spectrum_rssi_drop_threshold": 15,
    "spectrum_rate_drop_threshold": 0.8,
    "spectrum_beacon_loss_threshold": 0.5,

    "ui_frontend": "kernelcon",

    "alert_pcap_enabled": False,
    "alert_pcap_dir": "captures/alerts",
    "alert_pcap_ring_size": 5000,
    "alert_pcap_pre_sec": 10,
    "alert_pcap_post_sec": 3,
    "alert_pcap_cooldown": 30,
    "alert_pcap_max_mb": 10,

    "alert_group_window": 60,
    "alert_group_min_size": 3,
    "escalation_threshold": 5,
    "escalation_window": 300,
    "escalation_cooldown": 600,

    "quarantine_threshold": 3,
    "quarantine_threshold_multiplier": 0.5,
    "quarantine_window": 300,
    "quarantine_duration": 600,

    "airsnitch_seq_anomaly_window_sec": 120,
    "airsnitch_rssi_jump_threshold_dbm": 15,
    "airsnitch_broadcast_rate_multiplier": 3,
    "airsnitch_rssi_mismatch_threshold_dbm": 15,
    "mac_spoof_min_indicators": 2,

    # ── Cross-Protocol Correlation ───────────────────────────────────
    "cross_proto_link_threshold": 0.55,
    "cross_proto_rssi_corr_threshold": 0.4,
    "cross_proto_cooccurrence_window_sec": 10.0,
    "cross_proto_prune_inactive_sec": 300,
    "cross_proto_missing_ble_grace_period_sec": 120,

    "identity_fp_similarity_threshold": 0.75,
    "identity_fp_scan_cap": 200,
    "identity_cadence_max_interval_ms": 60000,

    "cross_detection_window": 60,
    "cross_detection_min_types": 3,

    "heartbeat_window": 60,
    "heartbeat_tolerance": 0.15,
    "heartbeat_min_devices": 2,

    "sustained_flow_window": 30,
    "sustained_flow_min_rate": 5,
    "sustained_flow_min_frames": 50,

    "slow_burn_window": 600,
    "slow_burn_min_hits": 5,

    "broadcast_relay_window": 60,
    "broadcast_relay_bc_threshold": 5,
    "broadcast_relay_uc_threshold": 5,

    "multi_channel_window": 30,
    "rogue_mesh_threshold": 50,
    "commercial_mesh_reduction_enabled": True,
    "chain_confidence_decay": 0.85,
    "vendor_cluster_window": 300,

    "bimodal_min_frames": 50,

    # ── Smoke Signals (covert mesh-lite detection) ─────────────────
    "smoke_signals_threshold": 50,
    "smoke_signals_cache_interval": 5.0,
    "smoke_signals_vie_cohort_min": 3,
    "smoke_signals_channel_cluster_min": 3,
    "smoke_signals_phy_group_min": 3,
    "smoke_signals_cluster_window": 300.0,

    # ── Eviction / TTL ──────────────────────────────────────────────
    "eviction_device_ttl": 3600,
    "eviction_mac_bssid_ttl": 600,
    "eviction_burst_ttl": 60,
    "eviction_ble_ttl": 3600,
    "eviction_seq_tracker_ttl": 600,

    "oui_auto_update": False,
    "oui_check_interval": 86400,
    "oui_max_age_days": 90,

    "learning_stable_beacons": 10,

    "webhook_batch_interval": 5,
    "webhook_format": "json",
    "webhook_max_batch": 50,

    "auth_provider": "",

    "agent": {
        "enabled": False,
        "provider": "ollama",
        "model": "llama3.1:8b",
        "base_url": "http://localhost:11434/v1",
        "api_key": "",
        "system_prompt": "",
        "temperature": 0.1,
        "max_tokens": 1024,
        "max_iterations": 5,
        "native_tool_calling": True,
        "auto_review": False,
        "review_interval": 300,
        "alert_on_findings": True,
    },

    "antenna_profile": "omnidirectional",
    "auto_monitor": True,

    "channel_dwell_6g": 0.5,

    "viz_timeline_window": 300,

    "zone_boundary_immediate": 10,
    "zone_boundary_near": 50,
    "zone_boundary_medium": 150,
    "zone_boundary_far": 500,

    # ── Adversarial Detection ────────────────────────────────────────
    "adversarial_analysis_interval": 15,
    "adversarial_threshold": 40,
    "adversarial_min_observation_sec": 10,
    "adversarial_min_channels": 10,
    "adversarial_channel_window_sec": 10,
    "adversarial_no_assoc_min_frames": 10,
    "adversarial_no_assoc_min_duration": 30,
    "adversarial_ack_leak_threshold": 3,
    "adversarial_min_total_frames": 20,
    "adversarial_rssi_min_samples": 10,
    "adversarial_rssi_max_std": 2.0,
    "adversarial_rssi_min_mean": -50,
    "adversarial_min_hop_samples": 20,
    "adversarial_min_hop_intervals": 10,
    "adversarial_hop_cv_threshold": 0.1,
    "adversarial_severity_critical": 80,
    "adversarial_severity_high": 60,

    "airsnitch_alert_cooldown": 30,
    "airsnitch_cache_max_size": 1000,

    # ── Privacy ────────────────────────────────────────────────────
    "privacy_mac_hashing": False,
    "privacy_mac_salt": "",
    "privacy_retention": {
        "signals": 24,
        "ble_devices": 24,
        "alerts": 168,
        "gps_track": 48,
        "rule_hits": 168,
        "audit_log": 8760,
    },

    # ── Alert Lifecycle ────────────────────────────────────────────
    "alert_lifecycle_check_interval": 30,
    "alert_lifecycle_resolved_prune_age": 3600,
    "alert_lifecycle_confidence_enrichment": 0.8,
    "alert_lifecycle_corroboration_escalation": 5,
    "alert_lifecycle_auto_resolve_deauth_flood": 300,
    "alert_lifecycle_auto_resolve_burst_exfil": 300,
    "alert_lifecycle_auto_resolve_regular_timing_exfil": 600,
    "alert_lifecycle_auto_resolve_volume_exfil": 600,
    "alert_lifecycle_auto_resolve_signal_anomaly": 600,
    "alert_lifecycle_auto_resolve_bss_color_collision": 600,
    "alert_lifecycle_auto_resolve_twt_anomaly": 600,
    "alert_lifecycle_auto_resolve_broadcast_reflection": 300,
    "alert_lifecycle_auto_resolve_gtk_abuse": 600,
    "alert_lifecycle_auto_resolve_port_stealing": 300,
    "alert_lifecycle_auto_resolve_gateway_bounce": 300,
    "alert_lifecycle_auto_resolve_mac_spoofing": 600,
    "alert_lifecycle_auto_resolve_behavioral_anomaly": 900,
    "alert_lifecycle_auto_resolve_evil_twin": 3600,
    "alert_lifecycle_auto_resolve_karma_attack": 3600,
    "alert_lifecycle_auto_resolve_pmkid_harvest": 3600,
    "alert_lifecycle_auto_resolve_rogue_mesh": 0,
    "alert_lifecycle_auto_resolve_mesh_beacon": 0,
    "alert_lifecycle_auto_resolve_chain_exfil_multi_hop": 0,

    # ── Rules Engine Thresholds ─────────────────────────────────────
    "unauthorized_device_age_threshold": 60,
    "burst_exfil_window": 5,
    "open_network_longevity_threshold": 1800,
    "unassociated_data_frame_threshold": 50,
    "distributed_burst_min_devices": 4,
    "covert_channel_nav_hits_threshold": 10,
    "covert_channel_window": 60,
    "trigger_frame_stats_min": 10,
    "trigger_frame_window": 60,
    "trigger_frame_count_variance_threshold": 1.0,
    "mac_cluster_min_size": 4,
    "ie_fingerprint_min_macs": 2,
    "signal_track_min_samples": 15,
    "channel_hop_min_recent": 20,
    "ble_signal_variance_threshold": 200,
    "ble_scan_count_rpa_threshold": 2,
    "ble_confidence_threshold": 0.6,
    "ble_adv_flood_cooldown": 30,
    # Task 1: Adaptive BLE Flood Detection
    "ble_flood_ewma_alpha": 0.3,  # EWMA smoothing factor (0-1, higher = more responsive)
    "ble_adv_flood_baseline_multiplier": 5.0,  # Alert when rate > baseline × this
    "ble_adv_flood_absolute_threshold": 20.0,  # advs/sec — fallback when baseline not established
    # Task 2: Multi-Ecosystem Tracker Detection (tunables)
    # Service UUIDs and manufacturer patterns defined in eval_ble.py
    # Task 4: BLE RSSI Fingerprinting
    "ble_rssi_close_threshold_dbm": -45,  # Closer than this = proximity threat
    "ble_rssi_anomaly_jump_threshold": 20,  # dBm — sudden jump indicates spoofing/movement
    "ble_rssi_proximity_cooldown_sec": 300,  # Cooldown between proximity alerts per device
    "mesh_hidden_in_cluster_threshold": 2,
    "mesh_relay_frame_threshold": 10,
    "mesh_relay_recent_window": 60,
    "mesh_broadcast_threshold": 5,
    "mesh_unicast_threshold": 5,
    "mesh_dr_ap_threshold": 3,
    "mesh_dr_client_threshold": 3,
    "mesh_periodic_min_duration": 10,
    "mesh_periodic_min_rate": 10,
    "mesh_periodic_distance_min": 1.0,
    "mesh_periodic_distance_max": 30.0,
    "mesh_periodic_cv_threshold": 0.3,
    "mesh_periodic_peers_threshold": 2,
    "mesh_frame_size_small_threshold": 200,
    "mesh_frame_size_large_threshold": 400,
    "downgrade_ssid_count_threshold": 3,
    "disconnect_anomaly_reason_count": 2,
    "pmkid_sweep_bssid_threshold": 3,
    "pmkid_sweep_window": 60,
    "gateway_bounce_min_alerts": 2,
    "mac_spoof_multi_bssid_threshold": 3,

    # ── Alert Post-Filter (NRA + HAF + UFP) ─────────────────────────
    "post_filter_enabled": True,
    "post_filter_pass_threshold": 0.65,
    "post_filter_suppress_threshold": 0.35,
    "post_filter_weight_haf": 0.5,
    "post_filter_weight_nra": 0.35,
    "post_filter_weight_corr": 0.15,
    "post_filter_history_window_sec": 3600,
}

# ── Ingestion Filter Presets ───────────────────────────────────────
# Single source of truth — imported by web/routes_hardware.py

INGESTION_PRESETS = {
    "full_spectrum": {
        "frame_types": {"beacons": True, "probes": True, "deauth": True, "management": True, "data": True, "control": True},
        "device_classes": {"ap": True, "client": True, "mobile": True, "iot": True, "infrastructure": True, "attack-tool": True, "unknown": True},
        "ble_enabled": True,
    },
    "rogue_ap_hunt": {
        "frame_types": {"beacons": True, "probes": False, "deauth": True, "management": False, "data": False, "control": False},
        "device_classes": {"ap": True, "client": False, "mobile": False, "iot": False, "infrastructure": True, "attack-tool": True, "unknown": False},
        "ble_enabled": False,
    },
    "rogue_mesh_detection": {
        "frame_types": {"beacons": True, "probes": False, "deauth": True, "management": True, "data": False, "control": False},
        "device_classes": {"ap": True, "client": False, "mobile": False, "iot": True, "infrastructure": True, "attack-tool": True, "unknown": False},
        "ble_enabled": True,
    },
    "attack_detection": {
        "frame_types": {"beacons": True, "probes": False, "deauth": True, "management": True, "data": False, "control": False},
        "device_classes": {"ap": True, "client": False, "mobile": False, "iot": False, "infrastructure": False, "attack-tool": True, "unknown": True},
        "ble_enabled": False,
    },
    "client_tracking": {
        "frame_types": {"beacons": False, "probes": True, "deauth": False, "management": False, "data": True, "control": False},
        "device_classes": {"ap": False, "client": True, "mobile": True, "iot": False, "infrastructure": False, "attack-tool": False, "unknown": True},
        "ble_enabled": True,
    },
}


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

    def __post_init__(self):
        if not 1 <= self.gui_port <= 65535:
            raise ValueError(f"btrpa_gui_port must be 1-65535, got {self.gui_port}")
        if self.environment not in ("indoor", "outdoor", "urban", "suburban"):
            logger.warning(f"Unusual btrpa_environment: {self.environment}")


@dataclass(frozen=True, slots=True)
class DeauthConfig:
    """Deauthentication/disassociation detection thresholds."""
    threshold: int
    window: int
    ewma_alpha: float
    ewma_baseline_min: int
    ewma_threshold_mult: float
    ewma_min_baseline: float
    slow_cooldown: int

    def __post_init__(self):
        if self.threshold < 1:
            raise ValueError(f"deauth_threshold must be >= 1, got {self.threshold}")
        if self.window < 1:
            raise ValueError(f"deauth_window must be >= 1, got {self.window}")
        if not 0 < self.ewma_alpha <= 1:
            raise ValueError(f"deauth_ewma_alpha must be in (0, 1], got {self.ewma_alpha}")
        if self.ewma_threshold_mult < 1:
            raise ValueError(f"deauth_ewma_threshold_mult must be >= 1, got {self.ewma_threshold_mult}")


@dataclass(frozen=True, slots=True)
class FloodConfig:
    """Association/auth flood detection thresholds."""
    assoc_threshold: int
    assoc_window: int
    disassoc_threshold: int
    disassoc_window: int
    auth_window: int
    auth_threshold: int

    def __post_init__(self):
        for name in ('assoc_threshold', 'disassoc_threshold', 'auth_threshold'):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1, got {getattr(self, name)}")
        for name in ('assoc_window', 'disassoc_window', 'auth_window'):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1, got {getattr(self, name)}")


@dataclass(frozen=True, slots=True)
class ExfilConfig:
    """Exfiltration and burst detection thresholds."""
    volume_threshold: int
    volume_window: int
    timing_burst_count: int
    timing_burst_window: float
    burst_threshold: int
    jitter_threshold: float
    distributed_burst_window: float
    distributed_burst_threshold: int

    def __post_init__(self):
        if self.volume_threshold < 0:
            raise ValueError(f"exfil_volume_threshold must be >= 0, got {self.volume_threshold}")
        if self.volume_window < 1:
            raise ValueError(f"exfil_volume_window must be >= 1, got {self.volume_window}")


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    """Temporal correlation and P2P session thresholds."""
    window: int
    threshold: float
    p2p_session_timeout: int

    def __post_init__(self):
        if not 0 < self.threshold <= 1:
            raise ValueError(f"correlation_threshold must be in (0, 1], got {self.threshold}")


@dataclass(frozen=True, slots=True)
class WPAAttackConfig:
    """WPA/WPS/KRACK/CSA attack detection thresholds."""
    chan_switch_detection_window: int
    chan_switch_detection_threshold: int
    csa_signal_drop_threshold: int
    csa_rssi_variance_spike: int
    csa_mc_mitm_window: int
    csa_deauth_combo_window: int
    wps_bruteforce_window: int
    wps_bruteforce_threshold: int
    krack_detection_window: int
    krack_msg3_threshold: int
    beacon_spoof_rssi_variance: int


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


@dataclass(frozen=True, slots=True)
class WebConfig:
    host: str
    port: int
    api_key: str
    log_json: bool
    rate_limit: int
    rate_burst: int

    def __post_init__(self):
        if not 1 <= self.port <= 65535:
            raise ValueError(f"web_port must be 1-65535, got {self.port}")
        if self.rate_limit < 1:
            raise ValueError(f"api_rate_limit must be >= 1, got {self.rate_limit}")


@dataclass(frozen=True, slots=True)
class SetupConfig:
    complete: bool
    collection_armed: bool
    environment: str
    ingest_mode: str
    pcap_replay_speed: int
    pcap_replay_loop: bool
    auto_monitor: bool


@dataclass(frozen=True, slots=True)
class MapConfig:
    tile_url: str
    tile_attribution: str
    default_zoom: int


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

    def __post_init__(self):
        if not 0 < self.rssi_alpha <= 1:
            raise ValueError(f"zone_rssi_alpha must be in (0, 1], got {self.rssi_alpha}")
        if not (self.boundary_immediate < self.boundary_near < self.boundary_medium < self.boundary_far):
            raise ValueError(
                f"Zone boundaries must be strictly increasing: "
                f"{self.boundary_immediate} < {self.boundary_near} < "
                f"{self.boundary_medium} < {self.boundary_far}"
            )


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
    ie_fingerprint_mutation_threshold: int
    ie_fingerprint_stability_threshold: float
    ie_fingerprint_analysis_interval: int
    ie_fingerprint_mutation_window: int
    signal_variance_threshold: int
    signal_history_window: int
    alert_cooldown: int
    cache_max_size: int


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


@dataclass(frozen=True, slots=True)
class EvictionConfig:
    device_ttl: int
    mac_bssid_ttl: int
    burst_ttl: int
    ble_ttl: int
    seq_tracker_ttl: int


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


@dataclass(frozen=True, slots=True)
class QuarantineConfig:
    threshold: int
    threshold_multiplier: float
    window: int
    duration: int


class TypedConfig:
    """Read-only typed view of the CONFIG dict."""

    __slots__ = (
        'wifi', 'ble', 'btrpa', 'deauth', 'flood', 'exfil',
        'correlation', 'wpa_attack', 'alert', 'storage',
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

        object.__setattr__(self, 'deauth', DeauthConfig(
            threshold=g("deauth_threshold", 20),
            window=g("deauth_window", 10),
            ewma_alpha=g("deauth_ewma_alpha", 0.1),
            ewma_baseline_min=g("deauth_ewma_baseline_min", 600),
            ewma_threshold_mult=g("deauth_ewma_threshold_mult", 3.0),
            ewma_min_baseline=g("deauth_ewma_min_baseline", 0.01),
            slow_cooldown=g("deauth_slow_cooldown", 120),
        ))

        object.__setattr__(self, 'flood', FloodConfig(
            assoc_threshold=g("assoc_flood_threshold", 50),
            assoc_window=g("assoc_flood_window", 10),
            disassoc_threshold=g("disassoc_flood_threshold", 50),
            disassoc_window=g("disassoc_flood_window", 10),
            auth_window=g("auth_flood_window", 10),
            auth_threshold=g("auth_flood_threshold", 100),
        ))

        object.__setattr__(self, 'exfil', ExfilConfig(
            volume_threshold=g("exfil_volume_threshold", 500000),
            volume_window=g("exfil_volume_window", 60),
            timing_burst_count=g("exfil_timing_burst_count", 20),
            timing_burst_window=g("exfil_timing_burst_window", 2.0),
            burst_threshold=g("burst_threshold", 5000),
            jitter_threshold=g("jitter_threshold", 12.0),
            distributed_burst_window=g("distributed_burst_window", 5.0),
            distributed_burst_threshold=g("distributed_burst_threshold", 500000),
        ))

        object.__setattr__(self, 'correlation', CorrelationConfig(
            window=g("correlation_window", 60),
            threshold=g("correlation_threshold", 0.85),
            p2p_session_timeout=g("p2p_session_timeout", 300),
        ))

        object.__setattr__(self, 'wpa_attack', WPAAttackConfig(
            chan_switch_detection_window=g("chan_switch_detection_window", 30),
            chan_switch_detection_threshold=g("chan_switch_detection_threshold", 3),
            csa_signal_drop_threshold=g("csa_signal_drop_threshold", 25),
            csa_rssi_variance_spike=g("csa_rssi_variance_spike", 150),
            csa_mc_mitm_window=g("csa_mc_mitm_window", 30),
            csa_deauth_combo_window=g("csa_deauth_combo_window", 60),
            wps_bruteforce_window=g("wps_bruteforce_window", 60),
            wps_bruteforce_threshold=g("wps_bruteforce_threshold", 10),
            krack_detection_window=g("krack_detection_window", 30),
            krack_msg3_threshold=g("krack_msg3_threshold", 5),
            beacon_spoof_rssi_variance=g("beacon_spoof_rssi_variance", 150),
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
            collection_armed=g("collection_armed", False),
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
            hysteresis_db_per_sec=g("hunt_hysteresis_db_per_sec", 0.5),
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
            mac_spoof_sn_threshold=g("mac_spoof_sn_threshold", 10),
            mac_spoof_rssi_threshold=g("mac_spoof_rssi_threshold", 8),
            mac_spoof_rssi_jump_dbm=g("mac_spoof_rssi_jump_dbm", 20),
            gtk_abuse_rate_multiplier=g("gtk_abuse_rate_multiplier", 3.0),
            gtk_abuse_floor=g("gtk_abuse_floor", 100),
            port_steal_burst_threshold=g("port_steal_burst_threshold", 100),
            port_steal_sn_threshold=g("port_steal_sn_threshold", 3),
            reassoc_flood_threshold=g("reassoc_flood_threshold", 50),
            pmkid_attempt_threshold=g("pmkid_attempt_threshold", 5),
            karma_ssid_threshold=g("karma_ssid_threshold", 20),
            hidden_ssid_cluster_min=g("hidden_ssid_cluster_min", 12),
            beacon_hash_change_threshold=g("beacon_hash_change_threshold", 4),
            ie_fingerprint_mutation_threshold=g("ie_fingerprint_mutation_threshold", 5),
            ie_fingerprint_stability_threshold=g("ie_fingerprint_stability_threshold", 0.85),
            ie_fingerprint_analysis_interval=g("ie_fingerprint_analysis_interval", 30),
            ie_fingerprint_mutation_window=g("ie_fingerprint_mutation_window", 120),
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


_KNOWN_KEYS = {
    # WiFi
    "wifi_interface", "wifi_phy", "wifi_interface_6g", "wifi_phy_6g",
    "hop_interval", "channels_2g", "channels_5g", "channels_6g",
    "enable_6g", "adaptive_dwell", "min_dwell", "max_dwell", "dwell_decay",
    "channel_dwell_6g", "antenna_gain_dbi",
    # BLE
    "ble_interface", "ble_enabled", "ble_scan_duration",
    "ble_rpa_enabled", "irk_resolve_on_scan",
    # BTRPA
    "btrpa_scan_path", "btrpa_scan_primary", "btrpa_gui_port", "btrpa_gui_host",
    "btrpa_environment", "btrpa_rssi_window", "btrpa_alert_within",
    "btrpa_active_scan", "btrpa_extra_args",
    # Deauth Detection
    "deauth_threshold", "deauth_window",
    "deauth_ewma_alpha", "deauth_ewma_baseline_min", "deauth_ewma_threshold_mult",
    "deauth_ewma_min_baseline", "deauth_slow_cooldown", "deauth_response_count",
    # Flood Detection
    "assoc_flood_threshold", "assoc_flood_window",
    "disassoc_flood_threshold", "disassoc_flood_window",
    "auth_flood_window", "auth_flood_threshold",
    # Exfiltration Detection
    "burst_threshold", "jitter_threshold",
    "exfil_volume_threshold", "exfil_volume_window",
    "exfil_timing_burst_count", "exfil_timing_burst_window",
    "distributed_burst_window", "distributed_burst_threshold",
    # Correlation
    "correlation_window", "correlation_threshold",
    "p2p_session_timeout",
    # WPA/WPS/CSA Attack Detection
    "chan_switch_detection_window", "chan_switch_detection_threshold",
    "csa_signal_drop_threshold", "csa_rssi_variance_spike",
    "csa_mc_mitm_window", "csa_deauth_combo_window",
    "wps_bruteforce_window", "wps_bruteforce_threshold",
    "krack_detection_window", "krack_msg3_threshold",
    "beacon_spoof_rssi_variance",
    "eap_downgrade_detection_window",
    "mc_mitm_channel_window", "mc_mitm_bridge_window",
    "mc_mitm_rssi_variance_threshold",
    # Alert
    "alert_cooldown", "audio_alerts", "alert_webhook",
    "alert_group_window", "alert_group_min_size",
    "escalation_threshold", "escalation_window", "escalation_cooldown",
    "alert_pcap_enabled", "alert_pcap_dir", "alert_pcap_ring_size",
    "alert_pcap_pre_sec", "alert_pcap_post_sec", "alert_pcap_cooldown",
    "alert_pcap_max_mb",
    "post_filter_enabled", "post_filter_pass_threshold",
    "post_filter_suppress_threshold", "post_filter_weight_haf",
    "post_filter_weight_nra", "post_filter_weight_corr",
    "post_filter_history_window_sec",
    # Storage
    "db_path", "oui_path", "pcap_dir",
    "db_batch_interval", "db_batch_size",
    "signal_retention_hours", "pcap_max_size_mb", "pcap_max_duration_sec",
    "pcap_upload_dir", "pcap_max_upload_mb",
    "missions_dir", "reports_dir", "baseline_dir",
    "reports_max_count", "reports_max_age_days",
    # GPS
    "gps_enabled", "gps_track_interval", "gps_serial_port", "gps_serial_baud",
    "gpsd_no_fix_timeout",
    "wifi_geo_enabled", "wifi_geo_provider", "wifi_geo_api_key", "wifi_geo_interval",
    # Web
    "web_host", "web_port", "api_key", "log_json",
    "api_rate_limit", "api_rate_burst", "csrf_trusted_origins",
    # Setup
    "setup_complete", "collection_armed", "deployment_environment", "ingest_mode",
    "ingestion_filters",
    "pcap_replay_speed", "pcap_replay_loop", "auto_monitor",
    # Map
    "map_tile_url", "map_tile_attribution", "map_default_zoom",
    # Hunt
    "hunt_kalman_q_rssi", "hunt_kalman_q_vel", "hunt_kalman_r",
    "hunt_hysteresis_db_per_sec", "hunt_convergence_rssi",
    "hunt_convergence_stable_sec", "hunt_lost_timeout_sec", "hunt_audio_enabled",
    # Zone
    "zone_tx_power", "zone_path_loss_exp", "zone_rssi_alpha",
    "zone_suppress_distant",
    "zone_boundary_immediate", "zone_boundary_near",
    "zone_boundary_medium", "zone_boundary_far",
    # AirSnitch
    "broadcast_reflection_threshold", "mac_spoof_sn_threshold",
    "mac_spoof_rssi_threshold", "mac_spoof_rssi_jump_dbm",
    "gtk_abuse_rate_multiplier", "gtk_abuse_floor",
    "port_steal_burst_threshold", "port_steal_sn_threshold",
    "reassoc_flood_threshold", "pmkid_attempt_threshold",
    "karma_ssid_threshold", "hidden_ssid_cluster_min",
    "beacon_hash_change_threshold",
    "ie_fingerprint_mutation_threshold", "ie_fingerprint_stability_threshold",
    "ie_fingerprint_analysis_interval", "ie_fingerprint_mutation_window",
    "signal_variance_threshold",
    "signal_history_window", "hidden_ssid_rssi_proximity_dbm",
    "hidden_ssid_timing_window", "broadcast_rate_history_min",
    "sn_gap_modulo", "sn_gap_backward_threshold", "sn_transition_min",
    "mesh_frame_size_small", "mesh_frame_size_large",
    "rogue_adapter_rssi_threshold", "covert_channel_min_indicators",
    "rapid_hop_min_channels", "rapid_hop_min_window", "rapid_hop_max_window",
    "gateway_bounce_correlation_window", "known_gateway_macs",
    # Behavioral signature detection
    "sdr_clock_skew_threshold", "pwnagotchi_deauth_interval_min",
    "pwnagotchi_deauth_interval_max", "pwnagotchi_deauth_jitter_max",
    "marauder_rapid_ssid_count", "marauder_rapid_ssid_window",
    "marauder_deauth_beacon_combo", "hostapd_sn_reset_threshold",
    "hostapd_beacon_jitter_min_ms",
    "airsnitch_seq_anomaly_window_sec", "airsnitch_rssi_jump_threshold_dbm",
    "airsnitch_broadcast_rate_multiplier", "airsnitch_rssi_mismatch_threshold_dbm",
    "mac_spoof_min_indicators", "airsnitch_alert_cooldown", "airsnitch_cache_max_size",
    "rogue_mesh_score_threshold", "rogue_mesh_threshold",
    "commercial_mesh_reduction_enabled", "chain_confidence_decay",
    # Clock Skew
    "clock_skew_min_samples", "clock_skew_similarity_ppm",
    "clock_skew_confidence_threshold", "clock_skew_swap_threshold_ppm",
    "clock_skew_interval", "clock_skew_jitter_threshold_us",
    # Covert Channel / Spectrum
    "covert_beacon_jitter_threshold", "covert_sn_gap_min_pattern",
    "spectrum_noise_sigma", "spectrum_rssi_drop_threshold",
    "spectrum_rate_drop_threshold", "spectrum_beacon_loss_threshold",
    # Scanning / MAB
    "discovery_scan_interval", "discovery_scan_dwell_ms",
    "scan_phase1_dwell", "scan_phase2_dwell", "scan_phase3_dwell",
    "psc_channels_6g",
    "mab_enabled", "mab_exploration_weight", "mab_base_dwell_ms",
    "mab_min_dwell_ms", "mab_max_dwell_ms",
    # Quarantine
    "quarantine_threshold", "quarantine_threshold_multiplier",
    "quarantine_window", "quarantine_duration",
    # Behavioral
    "behavioral_casing_min_windows", "behavioral_loiter_min_minutes",
    "behavioral_cadence_change_factor", "behavioral_rssi_erratic_threshold",
    # Cross-protocol
    "cross_proto_link_threshold", "cross_proto_rssi_corr_threshold",
    "cross_proto_cooccurrence_window_sec", "cross_proto_prune_inactive_sec",
    "cross_proto_missing_ble_grace_period_sec",
    # Identity
    "identity_fp_similarity_threshold", "identity_fp_scan_cap",
    "identity_cadence_max_interval_ms",
    # Cross-detection
    "cross_detection_window", "cross_detection_min_types",
    # Heartbeat / Flow
    "heartbeat_window", "heartbeat_tolerance", "heartbeat_min_devices",
    "sustained_flow_window", "sustained_flow_min_rate", "sustained_flow_min_frames",
    "slow_burn_window", "slow_burn_min_hits",
    # Broadcast Relay
    "broadcast_relay_window", "broadcast_relay_bc_threshold",
    "broadcast_relay_uc_threshold",
    # Multi-channel / Mesh
    "multi_channel_window", "vendor_cluster_window",
    "mesh_viz_enabled",
    "shared_probe_min_devices", "unassociated_data_min_age", "startup_grace_period",
    # Bimodal Frame Analysis
    "bimodal_min_frames",
    # Smoke Signals (covert mesh-lite)
    "smoke_signals_threshold", "smoke_signals_cache_interval",
    "smoke_signals_vie_cohort_min", "smoke_signals_channel_cluster_min",
    "smoke_signals_phy_group_min", "smoke_signals_cluster_window",
    # Eviction
    "eviction_device_ttl", "eviction_mac_bssid_ttl", "eviction_burst_ttl",
    "eviction_ble_ttl", "eviction_seq_tracker_ttl",
    # OUI Update
    "oui_auto_update", "oui_check_interval", "oui_max_age_days",
    # Baseline Learning
    "learning_stable_beacons",
    # Webhook
    "webhook_batch_interval", "webhook_format", "webhook_max_batch",
    # Auth
    "auth_provider",
    # Credential Leak
    "credential_leak",
    # Active Mission
    "active_mission",
    # Adversarial Detection
    "adversarial_analysis_interval", "adversarial_threshold",
    "adversarial_min_observation_sec", "adversarial_min_channels",
    "adversarial_channel_window_sec", "adversarial_no_assoc_min_frames",
    "adversarial_no_assoc_min_duration", "adversarial_ack_leak_threshold",
    "adversarial_min_total_frames", "adversarial_rssi_min_samples",
    "adversarial_rssi_max_std", "adversarial_rssi_min_mean",
    "adversarial_min_hop_samples", "adversarial_min_hop_intervals",
    "adversarial_hop_cv_threshold", "adversarial_severity_critical",
    "adversarial_severity_high",
    # UI / Visualization
    "ui_frontend", "viz_timeline_window",
    # Antenna
    "antenna_profile",
    # Privacy / Data Retention
    "privacy_mac_hashing", "privacy_mac_salt", "privacy_retention",
    # Agent
    "agent",
    # Alert Lifecycle Management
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
    # PCAP Quota
    "pcap_upload_quota_gb",
    # BLE Advanced Detection
    "ble_adv_flood_cooldown",
    "ble_adv_flood_baseline_multiplier",  # Task 1: Adaptive flood detection
    "ble_adv_flood_absolute_threshold",   # Task 1: Adaptive flood detection
    "ble_confidence_threshold",
    "ble_flood_ewma_alpha",  # Task 1: EWMA smoothing for baseline
    "ble_rssi_anomaly_jump_threshold",  # Task 4: RSSI fingerprinting
    "ble_rssi_close_threshold_dbm",  # Task 4: RSSI fingerprinting
    "ble_rssi_proximity_cooldown_sec",  # Task 4: RSSI fingerprinting
    "ble_scan_count_rpa_threshold",
    "ble_signal_variance_threshold",
    # Advanced Exfiltration
    "burst_exfil_window",
    "covert_channel_nav_hits_threshold",
    "covert_channel_window",
    # Channel / Frequency Hopping
    "channel_hop_min_recent",
    # Anomaly Detection
    "disconnect_anomaly_reason_count",
    "distributed_burst_min_devices",
    "downgrade_ssid_count_threshold",
    "trigger_frame_count_variance_threshold",
    "trigger_frame_stats_min",
    "trigger_frame_window",
    "unassociated_data_frame_threshold",
    "unauthorized_device_age_threshold",
    # Gateway / Routing
    "gateway_bounce_min_alerts",
    # Fingerprinting
    "ie_fingerprint_min_macs",
    # MAC Clustering
    "mac_cluster_min_size",
    "mac_spoof_multi_bssid_threshold",
    # Mesh Advanced Detection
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
    # Open Network Detection
    "open_network_longevity_threshold",
    # PMKID Analysis
    "pmkid_sweep_bssid_threshold",
    "pmkid_sweep_window",
    # Signal Tracking
    "signal_track_min_samples",
}


def validate_config(cfg: dict) -> dict:
    """Validate CONFIG against known schema, warn on unknown keys."""
    unknown = [k for k in cfg.keys() if k not in _KNOWN_KEYS]
    if unknown:
        logger.warning(
            f"Unknown config keys (will be ignored): {', '.join(sorted(unknown))}. "
            f"These may be typos or deprecated settings — check the schema."
        )
    return cfg
