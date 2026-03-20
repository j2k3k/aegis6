"""
Aegis-6 Configuration — loads from aegis6.yaml if present, else defaults.
"""

import os
import logging

logger = logging.getLogger("aegis6.config")

DEFAULTS = {
    # WiFi - primary
    "wifi_interface": "wlan1mon",
    "wifi_phy": "wlan1",
    # WiFi - optional 6GHz
    "wifi_interface_6g": None,
    "wifi_phy_6g": None,
    "hop_interval": 0.3,
    "channels_2g": [1, 6, 11],
    "channels_5g": [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                    116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165],
    "channels_6g": [1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61],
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
    "btrpa_extra_args": [],

    # Detection thresholds
    "deauth_threshold": 50,
    "deauth_window": 10,
    "burst_threshold": 55,
    "jitter_threshold": 12.0,
    "exfil_volume_threshold": 500000,
    "exfil_volume_window": 60,
    "exfil_timing_burst_count": 20,
    "exfil_timing_burst_window": 2.0,

    # Chain detection
    "correlation_window": 60,
    "correlation_threshold": 0.7,
    "distributed_burst_window": 5.0,
    "distributed_burst_threshold": 50000,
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

    # PCAP rotation
    "pcap_max_size_mb": 100,
    "pcap_max_duration_sec": 3600,

    # GPS
    "gps_enabled": True,
    "gps_track_interval": 5.0,
    "gps_serial_port": "",      # auto-detect if empty, or set e.g. /dev/ttyUSB0
    "gps_serial_baud": 0,       # auto-detect if 0, or set 4800 for BU-353N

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
    "web_host": "0.0.0.0",
    "web_port": 5000,
    "api_key": "",              # set to require X-API-Key header on all API requests

    # Setup
    "setup_complete": False,

    # Webhook
    "alert_webhook": None,

    # Antenna Gain
    "antenna_gain_dbi": 5.0,
    
    # Discovery scan
    "discovery_scan_interval": 300,    # seconds between auto-scans
    "discovery_scan_dwell_ms": 100,    # dwell per channel on auto-scan

    # Mesh visualization (optional add-on)
    "mesh_viz_enabled": True,

    # Mesh detection
    "rogue_mesh_score_threshold": 50,  # minimum score to trigger ROGUE_MESH
    "shared_probe_min_devices": 3,     # min devices probing same SSID to alert
    "unassociated_data_min_age": 30,   # seconds before flagging unassociated device

    # AirSnitch attack detection thresholds
    "broadcast_reflection_threshold": 10,   # max broadcast-dest frames/min before alert
    "mac_spoof_sn_threshold": 5,            # SN backward jumps to confirm spoofing
    "mac_spoof_rssi_threshold": 5,          # RSSI jumps >15dBm to confirm spoofing
    "gtk_abuse_rate_multiplier": 3.0,       # broadcast rate multiplier vs baseline
    "port_steal_burst_threshold": 100,      # ToDS frames in 2s for port stealing
    "gateway_bounce_correlation_window": 0.005,  # 5ms RTT for local bounce detection
    "known_gateway_macs": [],               # manually configured gateway MACs

    # Phase 1C: Clock skew thresholds
    "clock_skew_min_samples": 50,           # minimum beacons before computing skew
    "clock_skew_similarity_ppm": 0.5,       # PPM tolerance for same-hardware match
    "clock_skew_confidence_threshold": 0.95, # min R² for reliable skew estimate

    # Phase 3: Covert channel detection
    "covert_beacon_jitter_threshold": 10.0,  # ms std dev for beacon timing anomaly
    "covert_sn_gap_min_pattern": 5,          # min structured SN gaps for alert

    # Phase 4: PSC channel list (6 GHz Preferred Scanning Channels)
    "psc_channels_6g": [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229],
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
}


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")

    if os.path.exists(yaml_path):
        try:
            import yaml
            with open(yaml_path, "r") as f:
                user_cfg = yaml.safe_load(f) or {}
            cfg.update(user_cfg)
            logger.info(f"Loaded config from {yaml_path}")
        except ImportError:
            logger.warning("PyYAML not installed — using defaults")
        except Exception as e:
            logger.error(f"Config load error: {e}")
    else:
        logger.info("No aegis6.yaml — using defaults")

    return cfg


def save_config(cfg: dict):
    """Save config to aegis6.yaml."""
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")
    try:
        import yaml
        with open(yaml_path, "w") as f:
            yaml.dump(cfg, f, default_flow_style=False, sort_keys=False)
        logger.info(f"Config saved to {yaml_path}")
        return True
    except ImportError:
        logger.warning("PyYAML not installed — cannot save config")
        return False
    except Exception as e:
        logger.error(f"Config save error: {e}")
        return False


CONFIG = load_config()