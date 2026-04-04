"""
Aegis-6 Configuration — loads from aegis6.yaml if present, else defaults.
"""

import os
import logging
from copy import deepcopy

from web.validators import _MAC_RE

logger = logging.getLogger(__name__)

DEFAULTS = {
    # WiFi - primary
    "wifi_interface": "wlan1mon",
    "wifi_phy": "wlan1",
    # WiFi - optional 6GHz
    "wifi_interface_6g": None,
    "wifi_phy_6g": None,
    "hop_interval": 0.3,
    "channels_2g": (1, 6, 11),
    "channels_5g": (36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                    116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165),
    "channels_6g": (1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61),
    "enable_6g": True,

    # Adaptive dwell
    "adaptive_dwell": True,
    "min_dwell": 0.1,
    "max_dwell": 1.0,
    "dwell_decay": 0.95,

    # BLE
    "ble_interface": "hci0",
    "ble_enabled": True,
    "ble_scan_duration": 5.0,

    # BLE RPA Resolution
    "ble_rpa_enabled": True,
    "irk_resolve_on_scan": True,

    # btrpa-scan Integration
    "btrpa_scan_path": "",
    "btrpa_scan_primary": False,
    "btrpa_gui_port": 8089,
    "btrpa_gui_host": "0.0.0.0",
    "btrpa_environment": "outdoor",
    "btrpa_rssi_window": 5,
    "btrpa_alert_within": 0.0,
    "btrpa_active_scan": False,
    "btrpa_extra_args": (),

    # Detection thresholds
    "deauth_threshold": 50,
    "deauth_window": 10,
    "burst_threshold": 5000,               # KB in 5s window (was 55KB — fired on normal browsing)
    "jitter_threshold": 12.0,
    "exfil_volume_threshold": 500000,
    "exfil_volume_window": 60,
    "exfil_timing_burst_count": 20,
    "exfil_timing_burst_window": 2.0,

    # Chain detection
    "correlation_window": 60,
    "correlation_threshold": 0.85,
    "distributed_burst_window": 5.0,
    "distributed_burst_threshold": 500000,  # bytes
    "p2p_session_timeout": 300,

    # Alert rate limiting
    "alert_cooldown": 30,

    # Audio alerts
    "audio_alerts": True,

    # Countermeasures
    "deauth_response_count": 5,

    # Storage
    "db_path": "aegis6_recon.db",
    "oui_path": "oui.txt",
    "pcap_dir": "captures",
    "db_batch_interval": 2.0,
    "db_batch_size": 100,
    "signal_retention_hours": 24,

    # PCAP rotation
    "pcap_max_size_mb": 100,
    "pcap_max_duration_sec": 3600,

    # GPS
    "gps_enabled": True,
    "gps_track_interval": 5.0,
    "gps_serial_port": "",      # auto-detect if empty, or set e.g. /dev/ttyUSB0 or COM3
    "gps_serial_baud": 0,       # auto-detect if 0, or set 4800 for BU-353N
    "gpsd_no_fix_timeout": 60,  # seconds to wait for gpsd fix before falling back to serial

    # WiFi-based geolocation fallback (for indoor / no-GPS-fix)
    "wifi_geo_enabled": True,           # enable WiFi geolocation when GPS has no fix
    "wifi_geo_provider": "beacondb",    # "beacondb" (free) or "google" (requires API key)
    "wifi_geo_api_key": "",             # API key for Google Geolocation API (if provider=google)
    "wifi_geo_interval": 60,            # seconds between WiFi geolocation lookups

    # Missions & profiles
    "missions_dir": "missions",
    "reports_dir": "reports",
    "active_mission": None,

    # Baseline
    "baseline_dir": "baselines",

    # Map - tile server (use local for offline)
    "map_tile_url": "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",
    "map_tile_attribution": "&copy; OpenStreetMap contributors",
    "map_default_zoom": 17,

    # Web
    "web_host": "127.0.0.1",
    "web_port": 5000,
    "api_key": "",              # set to require X-API-Key header on all API requests
    "log_json": False,          # set to true for structured JSON log output
    "api_rate_limit": 10,       # requests/sec per IP (0 to disable)
    "api_rate_burst": 30,       # max burst allowance per IP
    "csrf_trusted_origins": [], # extra origins for CSRF (e.g. ["http://192.168.1.37:5000"])

    # Credential leak detection (wpa-sec k-anonymity)
    "credential_leak": {
        "enabled": True,
        "check_interval": 300,  # seconds between batch API queries
        "prefix_len": 4,        # SHA-1 prefix chars sent (k-anonymity bucket)
        "api_timeout": 10,      # HTTP timeout
    },

    # Setup
    "setup_complete": False,
    "deployment_environment": "corporate",  # secure_facility|corporate|conference|field_ops|home_lab

    # Ingest mode: "live" (hardware sensors) or "pcap" (uploaded PCAP replay)
    "ingest_mode": "live",
    "pcap_replay_speed": 0,       # 0=max, 1=realtime, 2=2x
    "pcap_replay_loop": False,
    "pcap_upload_dir": "uploads",
    "pcap_max_upload_mb": 500,    # max PCAP upload size in MB per file
    "pcap_upload_quota_gb": 10,   # aggregate byte quota for upload directory (GB)
    "reports_max_count": 50,      # max number of report files before pruning oldest
    "reports_max_age_days": 30,   # auto-prune reports older than this

    # Webhook
    "alert_webhook": None,

    # Antenna Gain
    "antenna_gain_dbi": 5.0,
    
    # Discovery scan
    "discovery_scan_interval": 300,    # seconds between auto-scans
    "discovery_scan_dwell_ms": 200,    # dwell per channel on auto-scan (>102.4ms beacon interval)

    # Mesh visualization (optional add-on)
    "mesh_viz_enabled": True,

    # Mesh detection
    "rogue_mesh_score_threshold": 100, # minimum score to trigger ROGUE_MESH
    "shared_probe_min_devices": 3,     # min devices probing same SSID to alert
    "unassociated_data_min_age": 120,  # seconds before flagging unassociated device
    "startup_grace_period": 90,        # suppress non-CRITICAL alerts for N seconds after start

    # AirSnitch attack detection thresholds
    "broadcast_reflection_threshold": 10,   # max broadcast-dest frames/min before alert
    "mac_spoof_sn_threshold": 5,            # SN backward jumps to confirm spoofing
    "mac_spoof_rssi_threshold": 8,          # count of RSSI jumps to confirm spoofing
    "mac_spoof_rssi_jump_dbm": 20,          # dBm jump threshold (was 15 — too sensitive)
    "gtk_abuse_rate_multiplier": 3.0,       # broadcast rate multiplier vs baseline
    "gtk_abuse_floor": 100,                 # min broadcast frames/5s before GTK alert (was 30)
    "port_steal_burst_threshold": 100,      # ToDS frames in 2s for port stealing
    "port_steal_sn_threshold": 3,           # SN backward jumps for MAC cloning detection
    "reassoc_flood_threshold": 50,          # reassoc frames in window for flood detection
    "pmkid_attempt_threshold": 5,           # incomplete EAPOL exchanges (was 3)
    "karma_ssid_threshold": 15,             # SSIDs responded to before karma alert (was 5)
    "hidden_ssid_cluster_min": 5,           # min hidden SSID APs before cluster alert
    "beacon_hash_change_threshold": 3,      # IE structure changes before beacon spoof alert
    "signal_variance_threshold": 250,       # dBm² variance for signal anomaly (was 150)
    "signal_history_window": 10,             # recent signal samples for variance calc
    "hidden_ssid_rssi_proximity_dbm": 15,    # dBm range for hidden SSID proximity check
    "hidden_ssid_timing_window": 60,         # seconds for hidden SSID timing correlation
    "broadcast_rate_history_min": 10,        # min broadcast frames before GTK analysis
    "sn_gap_modulo": 4096,                   # sequence number wrap modulo
    "sn_gap_backward_threshold": 2048,       # SN gap indicating backward jump
    "sn_transition_min": 10,                 # min SN transitions for monotonicity check
    "mesh_frame_size_small": 200,            # frame size bin: small (control)
    "mesh_frame_size_large": 400,            # frame size bin: large (data)
    "rogue_adapter_rssi_threshold": -50,    # dBm — USB implant proximity (was -30)
    "covert_channel_min_indicators": 2,     # require 2+ indicators (was 1)
    "rapid_hop_min_channels": 8,            # unique channels for scanner detection (was 5)
    "rapid_hop_min_window": 5,              # minimum seconds of sustained hopping
    "rapid_hop_max_window": 30,             # maximum window to check
    "gateway_bounce_correlation_window": 0.005,  # 5ms RTT for local bounce detection
    "known_gateway_macs": (),               # manually configured gateway MACs

    # Phase 1C: Clock skew thresholds
    "clock_skew_min_samples": 50,           # minimum beacons before computing skew
    "clock_skew_similarity_ppm": 0.5,       # PPM tolerance for same-hardware match
    "clock_skew_confidence_threshold": 0.95, # min R² for reliable skew estimate
    "clock_skew_swap_threshold_ppm": 2.0,   # PPM delta to flag device swap
    "clock_skew_interval": 15,              # seconds between background analysis cycles

    # Phase 3: Covert channel detection
    "covert_beacon_jitter_threshold": 500.0,  # ms std dev for beacon timing anomaly
    "covert_sn_gap_min_pattern": 5,          # min structured SN gaps for alert

    # Phase 4: PSC channel list (6 GHz Preferred Scanning Channels)
    "psc_channels_6g": (5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229),
    # 3-phase adaptive scanning dwell times (ms)
    "scan_phase1_dwell": 200,   # Priority channels (1,6,11 + non-DFS 5G + PSC 6G)
    "scan_phase2_dwell": 100,   # Secondary (remaining 2.4G + DFS 5G + non-PSC 6G)
    "scan_phase3_dwell": 400,   # Adaptive revisit of active channels

    # Behavioral detection
    "behavioral_casing_min_windows": 3,
    "behavioral_loiter_min_minutes": 30,
    "behavioral_cadence_change_factor": 3.0,
    "behavioral_rssi_erratic_threshold": 15,

    # Multi-Armed Bandit channel scheduler
    "mab_enabled": True,
    "mab_exploration_weight": 2.0,
    "mab_base_dwell_ms": 100,
    "mab_min_dwell_ms": 50,
    "mab_max_dwell_ms": 500,

    # Zone estimation + geofencing
    "zone_tx_power": -40,
    "zone_path_loss_exp": 2.7,
    "zone_rssi_alpha": 0.3,
    "zone_suppress_distant": True,

    # Hunt Mode
    "hunt_kalman_q_rssi": 0.01,
    "hunt_kalman_q_vel": 0.1,
    "hunt_kalman_r": 4.0,
    "hunt_hysteresis_db_per_sec": 0.5,
    "hunt_convergence_rssi": -40,
    "hunt_convergence_stable_sec": 5.0,
    "hunt_lost_timeout_sec": 10.0,
    "hunt_audio_enabled": True,

    # UI frontend
    "ui_frontend": "kernelcon",  # "kernelcon" or "legacy"

    # ── Alert PCAP capture ────────────────────────────────────
    "alert_pcap_enabled": False,
    "alert_pcap_dir": "captures/alerts",
    "alert_pcap_max_mb": 10,
    "alert_pcap_pre_sec": 5,
    "alert_pcap_post_sec": 10,
    "alert_pcap_ring_size": 5000,
    "alert_pcap_cooldown": 30,

    # ── Alert dedup / grouping / escalation ───────────────────
    "alert_group_window": 60,
    "alert_group_min_size": 3,
    "escalation_threshold": 5,
    "escalation_window": 300,
    "escalation_cooldown": 600,

    # ── Auto-quarantine ───────────────────────────────────────
    "quarantine_threshold": 3,
    "quarantine_threshold_multiplier": 0.5,
    "quarantine_window": 300,
    "quarantine_duration": 600,

    # ── AirSnitch detection ────────────────────────────────────
    "airsnitch_seq_anomaly_window_sec": 120,
    "airsnitch_rssi_jump_threshold_dbm": 15,
    "airsnitch_broadcast_rate_multiplier": 3,
    "airsnitch_rssi_mismatch_threshold_dbm": 15,
    "mac_spoof_min_indicators": 2,

    # ── Cross-protocol correlation ──────────────────────────
    "cross_proto_link_threshold": 0.55,
    "cross_proto_rssi_corr_threshold": 0.4,
    "cross_proto_cooccurrence_window_sec": 10.0,
    "cross_proto_prune_inactive_sec": 300,
    "cross_proto_missing_ble_grace_period_sec": 120,

    # ── Identity engine ─────────────────────────────────────
    "identity_fp_similarity_threshold": 0.75,
    "identity_fp_scan_cap": 200,
    "identity_cadence_max_interval_ms": 60000,

    # ── Cross-detection correlation ───────────────────────────
    "cross_detection_window": 60,
    "cross_detection_min_types": 3,

    # ── Heartbeat / periodic beacon detection ─────────────────
    "heartbeat_window": 60,
    "heartbeat_tolerance": 0.15,
    "heartbeat_min_devices": 2,

    # ── Sustained flow detection ──────────────────────────────
    "sustained_flow_window": 30,
    "sustained_flow_min_rate": 5,
    "sustained_flow_min_frames": 50,

    # ── Slow-burn accumulation ────────────────────────────────
    "slow_burn_window": 600,
    "slow_burn_min_hits": 5,

    # ── Broadcast relay detection ─────────────────────────────
    "broadcast_relay_window": 60,
    "broadcast_relay_bc_threshold": 5,
    "broadcast_relay_uc_threshold": 5,

    # ── Multi-channel / mesh ──────────────────────────────────
    "multi_channel_window": 30,
    "rogue_mesh_threshold": 50,
    "vendor_cluster_window": 300,

    # ── Bimodal frame analysis ────────────────────────────────
    "bimodal_min_frames": 50,

    # ── State eviction TTLs ───────────────────────────────────
    "eviction_device_ttl": 3600,
    "eviction_mac_bssid_ttl": 600,
    "eviction_burst_ttl": 60,
    "eviction_ble_ttl": 3600,
    "eviction_seq_tracker_ttl": 600,

    # ── OUI auto-update ───────────────────────────────────────
    "oui_auto_update": False,
    "oui_check_interval": 86400,
    "oui_max_age_days": 90,

    # ── Baseline learning ─────────────────────────────────────
    "learning_stable_beacons": 10,

    # ── Webhook batching ──────────────────────────────────────
    "webhook_batch_interval": 5,
    "webhook_format": "json",
    "webhook_max_batch": 50,

    # ── Auth ──────────────────────────────────────────────────
    "auth_provider": "",

    # ── AI Agent (local-first via Ollama) ─────────────────────
    "agent": {
        "enabled": False,
        "provider": "ollama",
        "model": "llama3.1:8b",
        "base_url": "http://localhost:11434/v1",
        "api_key": "",                 # required for non-ollama providers
        "system_prompt": "",           # override default SYSTEM_PROMPT (empty = use default)
        "temperature": 0.1,           # low for deterministic tool-calling in demos
        "max_tokens": 1024,           # concise threat assessments, not essays
        "max_iterations": 5,          # 1-2 tool calls typical; cap runaway chains
        "native_tool_calling": True,
        "auto_review": False,
        "review_interval": 300,       # 5 min — avoids surprise runs mid-presentation
        "alert_on_findings": True,
    },

    # ── Antenna profile ───────────────────────────────────────
    "antenna_profile": "omnidirectional",

    # ── Auto monitor mode on startup ──────────────────────────
    "auto_monitor": True,

    # ── 6 GHz channel dwell ───────────────────────────────────
    "channel_dwell_6g": 0.5,

    # ── Visualization ─────────────────────────────────────────
    "viz_timeline_window": 300,

    # ── Zone boundaries (distance in feet) ─────────────────────
    "zone_boundary_immediate": 10,
    "zone_boundary_near": 50,
    "zone_boundary_medium": 150,
    "zone_boundary_far": 500,

    # ── Adversarial detection tuning ───────────────────────────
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

    # ── WiFi handler tuning ────────────────────────────────────
    "airsnitch_alert_cooldown": 30,
    "airsnitch_cache_max_size": 1000,
}


def _validate_config(cfg: dict[str, object]) -> dict[str, object]:
    """Validate and coerce config values. Logs errors for invalid values and falls back to defaults.

    Validates every DEFAULTS key by inferring expected type from the default value.
    Specific rules for ports, channel lists, MAC lists, and nested dicts.
    """
    # ── Auto-validate by type inference from DEFAULTS ─────────────
    # Build type expectations from DEFAULTS (skip None and complex types handled below)
    _SKIP_KEYS = {
        "channels_2g", "channels_5g", "channels_6g", "psc_channels_6g",
        "known_gateway_macs", "btrpa_extra_args", "agent",
        "active_mission", "alert_webhook",
        "wifi_interface_6g", "wifi_phy_6g",
    }
    errors = 0
    for key, default_val in DEFAULTS.items():
        if key in _SKIP_KEYS or default_val is None:
            continue
        val = cfg.get(key)
        if val is None:
            continue  # Not set, will use default
        if isinstance(default_val, bool):
            if not isinstance(val, bool):
                logger.error(f"Config '{key}' must be boolean, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
        elif isinstance(default_val, int) and not isinstance(default_val, bool):
            if not isinstance(val, (int, float)):
                logger.error(f"Config '{key}' must be numeric, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
            elif default_val > 0 and val <= 0:
                logger.error(f"Config '{key}' must be positive, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
        elif isinstance(default_val, float):
            if not isinstance(val, (int, float)):
                logger.error(f"Config '{key}' must be numeric, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
            elif default_val > 0 and val <= 0:
                logger.error(f"Config '{key}' must be positive, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
        elif isinstance(default_val, str):
            if not isinstance(val, str):
                logger.error(f"Config '{key}' must be string, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1

    if errors:
        logger.warning(f"Config validation: {errors} field(s) reset to defaults")

    # ── Port range ────────────────────────────────────────────────
    port = cfg.get("web_port")
    if port is not None and (not isinstance(port, int) or port < 1 or port > 65535):
        logger.error(f"Config 'web_port' out of range (1-65535), got {port} — using default")
        cfg["web_port"] = DEFAULTS["web_port"]

    # ── Channel lists: list/tuple of ints → tuple ─────────────────
    for key in ("channels_2g", "channels_5g", "channels_6g", "psc_channels_6g"):
        val = cfg.get(key)
        if val is not None:
            if not isinstance(val, (list, tuple)) or not all(isinstance(c, int) for c in val):
                logger.error(f"Config '{key}' must be a list/tuple of ints — using default")
                cfg[key] = DEFAULTS[key]
            elif isinstance(val, list):
                cfg[key] = tuple(val)

    # ── known_gateway_macs: list/tuple of MAC strings → tuple ─────
    gw = cfg.get("known_gateway_macs")
    if gw is not None:
        if not isinstance(gw, (list, tuple)) or not all(isinstance(m, str) for m in gw):
            logger.error("Config 'known_gateway_macs' must be a list/tuple of MAC strings — using default")
            cfg["known_gateway_macs"] = DEFAULTS["known_gateway_macs"]
        else:
            invalid = [m for m in gw if not _MAC_RE.match(m)]
            if invalid:
                logger.error(f"Config 'known_gateway_macs' contains invalid MACs: {invalid} — dropping them")
                gw = [m for m in gw if _MAC_RE.match(m)]
            cfg["known_gateway_macs"] = tuple(gw)

    # ── btrpa_extra_args: list/tuple → tuple ──────────────────────
    btrpa = cfg.get("btrpa_extra_args")
    if btrpa is not None:
        if isinstance(btrpa, list):
            cfg["btrpa_extra_args"] = tuple(btrpa)
        elif not isinstance(btrpa, tuple):
            logger.error("Config 'btrpa_extra_args' must be a list/tuple — using default")
            cfg["btrpa_extra_args"] = DEFAULTS["btrpa_extra_args"]

    # ── Agent sub-dict ────────────────────────────────────────────
    agent = cfg.get("agent")
    if agent is not None and not isinstance(agent, dict):
        logger.error(f"Config 'agent' must be a dict, got {type(agent).__name__} — using default")
        cfg["agent"] = deepcopy(DEFAULTS["agent"])

    return cfg


def _generate_api_key() -> str:
    """Generate a cryptographically secure API key."""
    import secrets
    return secrets.token_urlsafe(32)


def _get_key_file_path() -> str:
    """Return the path to the persistent API key file."""
    key_dir = os.path.join(os.path.expanduser("~"), ".aegis6")
    return os.path.join(key_dir, "api_key")


def save_api_key(key: str) -> None:
    """Write an API key to the persistent key file."""
    key_path = _get_key_file_path()
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    with open(key_path, "w") as f:
        f.write(key)
    # Set restrictive permissions on Unix (no-op on Windows)
    try:
        os.chmod(key_path, 0o600)
        os.chmod(os.path.dirname(key_path), 0o700)
    except OSError:
        pass  # Windows doesn't support Unix permissions
    logger.info("API key saved to %s", key_path)


def load_api_key() -> str:
    """Load API key from the persistent key file, or empty string."""
    key_path = _get_key_file_path()
    try:
        with open(key_path, "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def _apply_secret_overrides(cfg: dict[str, object]) -> None:
    """Apply environment variable overrides for secrets, with logging.

    Priority: env var > yaml > key file > auto-generate.
    """
    # api_key: env var → yaml value → key file → auto-generate
    #
    # NOTE: This runs at import time (before main.py configures logging).
    # The unconfigured root logger only shows WARNING+, so all api_key
    # status messages use logger.warning or print() to ensure visibility.
    api_key_env = os.environ.get("AEGIS6_API_KEY")
    if api_key_env is not None:
        if not isinstance(api_key_env, str):
            logger.error("AEGIS6_API_KEY must be a string — ignoring")
        else:
            cfg["api_key"] = api_key_env
            logger.warning("Security: api_key loaded from AEGIS6_API_KEY environment variable")
    elif cfg.get("api_key") not in ("", None):
        logger.warning("Security: api_key loaded from aegis6.yaml instead of AEGIS6_API_KEY environment variable")
    else:
        # Try persistent key file
        stored_key = load_api_key()
        if stored_key:
            cfg["api_key"] = stored_key
            key_path = _get_key_file_path()
            logger.warning("Security: api_key loaded from %s", key_path)
            print(f"  API key file: {key_path}")
        else:
            # Auto-generate and persist
            try:
                new_key = _generate_api_key()
                save_api_key(new_key)
                cfg["api_key"] = new_key
                logger.warning(
                    "Security: No API key configured — auto-generated and saved to %s",
                    _get_key_file_path()
                )
                # Print key prominently so the user can authenticate on first run
                print("\n" + "=" * 60)
                print("  AEGIS-6 API KEY (save this — required for login)")
                print(f"  {new_key}")
                print(f"  Stored in: {_get_key_file_path()}")
                print("=" * 60 + "\n")
            except Exception as e:
                logger.error("Failed to auto-generate API key: %s", e)
                logger.warning("Security: Running without API key — set AEGIS6_API_KEY or configure in aegis6.yaml")

    # wifi_geo_api_key: env var → yaml value → empty string
    geo_key_env = os.environ.get("AEGIS6_GEO_API_KEY")
    if geo_key_env is not None:
        if not isinstance(geo_key_env, str):
            logger.error("AEGIS6_GEO_API_KEY must be a string — ignoring")
        else:
            cfg["wifi_geo_api_key"] = geo_key_env
    elif cfg.get("wifi_geo_api_key") == "":
        logger.warning("Security: wifi_geo_api_key not set. Set AEGIS6_GEO_API_KEY environment variable if using Google geolocation")
    else:
        logger.warning("Security: wifi_geo_api_key loaded from aegis6.yaml instead of AEGIS6_GEO_API_KEY environment variable")


def _check_startup_warnings(cfg: dict[str, object]) -> None:
    """Check for security/configuration warnings at startup."""
    api_key = cfg.get("api_key", "")
    web_host = cfg.get("web_host", "")

    # Refuse non-loopback bind without auth
    if not api_key and web_host not in ("127.0.0.1", "localhost", "::1"):
        logger.error(
            "SECURITY: Refusing to bind to %s without authentication. "
            "Set api_key or use web_host=127.0.0.1", web_host
        )
        raise SystemExit(
            f"Aegis-6 will not start on {web_host} without an API key. "
            "Set AEGIS6_API_KEY or configure api_key in aegis6.yaml."
        )

    if web_host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "Security: Binding to %s (non-loopback). Ensure network is trusted.", web_host
        )


# Track which config keys the user explicitly set (in yaml or via Settings API).
# Keys in this set are never overwritten by threshold resolution.
_user_overrides: set[str] = set()

# Keys that are system-managed and should NOT be considered user overrides
# even when present in yaml (they were written by the environment preset or resolver).
_SYSTEM_MANAGED_KEYS = {
    "setup_complete", "baseline_setup_complete", "deployment_environment",
}


def get_user_overrides() -> set[str]:
    """Return the set of config keys explicitly set by the user."""
    return set(_user_overrides)


def restore_config_state(snapshot: dict[str, object], user_overrides: set[str]) -> None:
    """Restore CONFIG and override tracking after a failed persistence attempt."""
    global _user_overrides
    CONFIG.clear()
    CONFIG.update(snapshot)
    _user_overrides = set(user_overrides)


def mark_user_override(key: str) -> None:
    """Mark a config key as explicitly set by the user."""
    _user_overrides.add(key)


def clear_user_override(key: str) -> None:
    """Remove a user override, allowing threshold resolution to manage it."""
    _user_overrides.discard(key)


def load_config() -> dict[str, object]:
    global _user_overrides
    cfg: dict[str, object] = deepcopy(DEFAULTS)
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")

    if os.path.exists(yaml_path):
        try:
            import yaml
            with open(yaml_path, "r") as f:
                user_cfg = yaml.safe_load(f) or {}
            # Track which keys the user explicitly set in yaml.
            # Import threshold registry to filter — only detection thresholds
            # that differ from defaults are considered user overrides.
            from engines.threshold_resolver import THRESHOLD_REGISTRY
            for k, v in user_cfg.items():
                if k in _SYSTEM_MANAGED_KEYS:
                    continue
                if k in THRESHOLD_REGISTRY and v != DEFAULTS.get(k):
                    _user_overrides.add(k)
            cfg.update(user_cfg)
            logger.info(f"Loaded config from {yaml_path} "
                        f"({len(_user_overrides)} user overrides detected)")
        except ImportError:
            logger.warning("PyYAML not installed — using defaults")
        except Exception as e:
            logger.error(f"Config load error: {e}")
    else:
        logger.info("No aegis6.yaml found — creating from defaults")
        try:
            import yaml
            clean_cfg = _sanitize_for_yaml(cfg)
            # Strip secrets — they belong in key files, not yaml
            for secret_key in _YAML_SECRET_EXCLUSIONS:
                clean_cfg.pop(secret_key, None)
            with open(yaml_path, "w") as f:
                yaml.dump(clean_cfg, f, default_flow_style=False, sort_keys=False)
            logger.info(f"Created {yaml_path}")
        except ImportError:
            logger.warning("PyYAML not installed — cannot create aegis6.yaml")
        except Exception as e:
            logger.warning(f"Could not create aegis6.yaml: {e}")

    cfg = _validate_config(cfg)
    _apply_secret_overrides(cfg)
    _check_startup_warnings(cfg)
    return cfg


def _sanitize_for_yaml(obj):
    """Convert tuples to lists recursively so yaml.dump doesn't emit !!python/tuple tags."""
    if isinstance(obj, dict):
        return {k: _sanitize_for_yaml(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_yaml(item) for item in obj]
    return obj


# Keys that must NEVER be written to aegis6.yaml (they live in ~/.aegis6/)
_YAML_SECRET_EXCLUSIONS = {"api_key"}


def save_config(cfg: dict) -> bool:
    """Save config to aegis6.yaml.

    Secrets listed in _YAML_SECRET_EXCLUSIONS are stripped so they never
    end up in the on-disk yaml (which could be committed to version control).
    The canonical location for the API key is ~/.aegis6/api_key.
    """
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")
    try:
        import yaml
        clean_cfg = _sanitize_for_yaml(cfg)
        # Strip secrets — they belong in key files, not yaml
        for secret_key in _YAML_SECRET_EXCLUSIONS:
            clean_cfg.pop(secret_key, None)
        with open(yaml_path, "w") as f:
            yaml.dump(clean_cfg, f, default_flow_style=False, sort_keys=False)
        logger.info(f"Config saved to {yaml_path}")
        return True
    except ImportError:
        logger.warning("PyYAML not installed — cannot save config")
        return False
    except Exception as e:
        logger.error(f"Config save error: {e}")
        return False


CONFIG = load_config()

# Typed config accessor — frozen dataclass view of CONFIG.
# Import with: from config import typed_config
# Usage: typed_config().wifi.interface, typed_config().detection.deauth_threshold
# Rebuilt on each call to reflect any CONFIG mutations.
def typed_config():
    """Return a typed, read-only view of the current CONFIG dict."""
    from config_schema import TypedConfig
    return TypedConfig(CONFIG)


def config_update(key: str, value, persist: bool = False, is_user: bool = False) -> None:
    """
    Designated mutation path for CONFIG. Logs all changes for auditability.
    Use this instead of direct CONFIG[key] = value assignments.

    Args:
        key: Top-level config key to update.
        value: New value.
        persist: If True, also save to aegis6.yaml.
        is_user: If True, mark this as a user override (won't be overwritten
                 by threshold resolution).
    """
    old = CONFIG.get(key, "<unset>")
    CONFIG[key] = value
    logger.info(f"Config updated: {key}={value!r} (was {old!r})")
    if is_user:
        _user_overrides.add(key)
    if persist:
        save_config(CONFIG)


def resolve_thresholds(baseline=None) -> dict:
    """Recompute all detection thresholds from environment + baseline.

    Convenience wrapper that pulls environment from CONFIG and
    delegates to threshold_resolver.resolve_all().

    Args:
        baseline: Active baseline dict (state.active_baseline), or None.

    Returns:
        Provenance dict {key: source}.
    """
    from engines.threshold_resolver import resolve_all, compute_baseline_context
    env = CONFIG.get("deployment_environment", "corporate")
    ctx = compute_baseline_context(baseline)
    return resolve_all(CONFIG, DEFAULTS, _user_overrides, env, ctx)
