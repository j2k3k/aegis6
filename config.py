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

    # ── Adaptive Dwell Control ──────────────────────────────────
    # Adaptive dwell: dynamically adjusts channel time based on activity. Faster when
    # devices active, slower when quiet. Disable (False) for consistent timing.
    "adaptive_dwell": True,
    # Minimum dwell per channel: 100ms (must exceed 102.4ms beacon interval).
    # Decrease to 50ms for faster scanning; increase to 200ms for weaker signals.
    "min_dwell": 0.1,                       # seconds
    # Maximum dwell per channel: 1s caps time on busy channels.
    # Increase to 2s for dense networks; decrease to 0.5s for faster coverage.
    "max_dwell": 1.0,                       # seconds
    # Dwell decay: 0.95 multiplier reduces dwell on idle channels (10% per cycle).
    # Higher values (0.99) dwell longer on quiet channels; lower values (0.80) switch faster.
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

    # ── Detection Thresholds ─────────────────────────────────────
    # Deauthentication attack detection: 50 deauths in 10s is well above normal
    # roaming churn (~5/s). Increase if legitimate networks have high churn.
    "deauth_threshold": 50,                 # frame count
    "deauth_window": 10,                    # seconds; increase window for slower attacks

    # Association/disassociation flood detection (similar logic to deauth).
    # May trigger on DHCP renewal storms or band steering. Adjust per environment.
    "assoc_flood_threshold": 50,            # frames in window
    "assoc_flood_window": 10,               # seconds
    "disassoc_flood_threshold": 50,         # frames in window
    "disassoc_flood_window": 10,            # seconds

    # Data burst detection: 5 MB in 5s window detects exfil; was 55KB (too sensitive).
    # Normal browsing ~500KB/s, video streaming ~1-2MB/s. Increase for high-bandwidth networks.
    "burst_threshold": 5000,                # kilobytes in 5s window

    # Frame jitter (inter-arrival time variance): 12ms std dev flags timing anomalies
    # from covert channels or synchronized packet injection. Increase if legitimate
    # traffic has bursty timing patterns.
    "jitter_threshold": 12.0,               # milliseconds std dev

    # Exfiltration detection: 500 MB transferred in 60s window. Typical user upload
    # is ~10-50MB/hr. Increase for cloud backup scenarios.
    "exfil_volume_threshold": 500000,       # bytes
    "exfil_volume_window": 60,              # seconds

    # Exfiltration timing: 20 frames in 2s burst window detects rapid-fire packet injection.
    # Normal traffic varies; adjust if legitimate sources have bursty patterns.
    "exfil_timing_burst_count": 20,         # frame count
    "exfil_timing_burst_window": 2.0,       # seconds

    # ── Chain Detection / Cross-Protocol Correlation ──────────────
    # WiFi + BLE correlation: 0.85 threshold (high confidence) correlates same device
    # across protocols. Decrease to ~0.70 for faster detection with more false positives.
    "correlation_window": 60,               # seconds; window for RSSI correlation
    "correlation_threshold": 0.85,          # Pearson R² — increase for higher confidence

    # Distributed burst: 500KB in 5s across multiple APs suggests coordinated exfil.
    # Adjust threshold based on expected inter-AP bandwidth sharing.
    "distributed_burst_window": 5.0,        # seconds
    "distributed_burst_threshold": 500000,  # bytes

    # P2P session timeout: 300s (5 min) evicts idle peer-to-peer flows.
    # Increase for long-lived sessions (e.g., file sharing); decrease to tighten memory.
    "p2p_session_timeout": 300,             # seconds

    # ── Alert Rate Limiting & Feedback ──────────────────────────
    # Alert cooldown: 30s suppresses duplicate alerts for same signature.
    # Decrease to ~5s for high-priority threats; increase to 60+ for noisy environments.
    "alert_cooldown": 30,                   # seconds between duplicate alerts

    # Audio alerts: enables beep on threat detection. Set to False in quiet ops
    # (e.g., covert surveillance) or when audio output is unavailable.
    "audio_alerts": True,

    # Countermeasures: number of deauth frames to send in response to attack.
    # Increase to 10+ for stronger deterrent; decrease to 1 if airtime is congested.
    "deauth_response_count": 5,             # frames per countermeasure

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

    # ── AirSnitch Attack Detection Thresholds ───────────────────
    # Broadcast reflection: 10 broadcast frames/min to a unicast MAC = attack signal.
    # Normal networks rarely reflect; increase to 20+ for noisy RF environments.
    "broadcast_reflection_threshold": 10,   # frames/min

    # MAC spoofing via sequence number: 5 backward jumps confirm cloning.
    # Decrease to 3 for faster detection; increase to 8 for robustness.
    "mac_spoof_sn_threshold": 5,            # backward jump count

    # MAC spoofing via RSSI: 8 sudden jumps with consistent magnitude = spoofing.
    # Increase to 10+ if legitimate movement causes RSSI jitter.
    "mac_spoof_rssi_threshold": 8,          # jump count

    # RSSI jump magnitude: 20 dBm (~10x power change) indicates different transmitter.
    # Decrease to 15 dBm for detection of subtle power changes; increase to 25 dBm
    # if terrain causes rapid RSSI fluctuations.
    "mac_spoof_rssi_jump_dbm": 20,          # dBm

    # GTK abuse detection: 3x normal broadcast rate = attack. Baseline computed
    # from first 60s. Increase multiplier to 4.0 if networks have variable broadcast rates.
    "gtk_abuse_rate_multiplier": 3.0,       # rate multiplier vs baseline

    # GTK abuse minimum floor: 100 broadcast frames/5s. Avoids false positives
    # on quiet networks; decrease to 50 for lower-activity sites.
    "gtk_abuse_floor": 100,                 # frames/5s

    # Port stealing / Directed attacks: 100 ToDS frames in 2s suggests flooding.
    # Increase to 200 for congested networks; decrease to 50 for sensitive detection.
    "port_steal_burst_threshold": 100,      # frames in 2s window

    # MAC cloning via sequence gaps: 3 backward jumps = confirmed cloning.
    # Lower values (2) detect subtle cloning; higher values (4+) avoid false positives.
    "port_steal_sn_threshold": 3,           # backward jump count

    # Reassociation flood: 50 reassoc frames in window suggests DoS or forced roaming.
    # Increase to 100 for networks with high roaming; decrease to 25 for tight security.
    "reassoc_flood_threshold": 50,          # frame count

    # PMKID handshake attempts: 5 incomplete EAPOL exchanges = WPA cracking attempt.
    # Decrease to 3 for sensitive detection; increase to 8 for networks with auth failures.
    "pmkid_attempt_threshold": 5,           # incomplete exchanges

    # Karma SSID response: 15 different SSIDs responded to = Karma attack or
    # overly permissive AP. Decrease to 10 for sensitive detection of rogue APs.
    "karma_ssid_threshold": 15,             # unique SSID count

    # Hidden SSID clustering: 5 hidden APs with similar RSSI/timing = rogue cluster.
    # Increase to 8 to reduce false positives on legitimate multi-AP deployments.
    "hidden_ssid_cluster_min": 5,           # minimum AP count

    # Beacon IE changes: 3 structure alterations in sequence = spoofing/mutation.
    # Increase to 5 for networks with firmware updates; decrease to 2 for tight detection.
    "beacon_hash_change_threshold": 3,      # change count

    # RSSI variance detection: 250 dBm² = signal anomaly (random transmit power or multi-path).
    # Increase to 350 for urban/indoor sites; decrease to 150 for open RF.
    "signal_variance_threshold": 250,       # dBm² variance

    # Signal history window: 10 recent samples for variance calculation (rolling 5-10s).
    # Increase to 20 for smoother variance; decrease to 5 for faster response to changes.
    "signal_history_window": 10,            # sample count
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

    # ── 6 GHz Preferred Scanning Channels (PSC) ──────────────────
    # PSC list: 6 GHz channels for fast discovery (clients prefer PSC).
    # Modify only if non-standard region or custom deployment.
    "psc_channels_6g": (5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229),

    # ── 3-Phase Adaptive Scanning Dwell Times ────────────────────
    # Phase 1: Priority channels (2.4G 1/6/11 + non-DFS 5G + 6G PSC).
    # 200ms covers beacon interval + margin. Increase to 300ms for weak signals.
    "scan_phase1_dwell": 200,               # milliseconds

    # Phase 2: Secondary channels (remaining 2.4G + DFS 5G + non-PSC 6G).
    # 100ms dwell on lower-priority channels. Increase to 150ms for denser deployments.
    "scan_phase2_dwell": 100,               # milliseconds

    # Phase 3: Adaptive revisit of active channels detected in phases 1-2.
    # 400ms extended dwell for detailed analysis. Decrease to 250ms for faster full scans.
    "scan_phase3_dwell": 400,               # milliseconds

    # Behavioral detection
    "behavioral_casing_min_windows": 3,
    "behavioral_loiter_min_minutes": 30,
    "behavioral_cadence_change_factor": 3.0,
    "behavioral_rssi_erratic_threshold": 15,

    # ── Multi-Armed Bandit (MAB) Channel Scheduler ───────────────
    # MAB balances exploration (new channels) vs exploitation (active channels).
    # Disable (False) for static dwell; enable (True) for dynamic optimization.
    "mab_enabled": True,

    # Exploration weight: 2.0 = 2x bonus to unexplored channels.
    # Increase to 3.0+ to prioritize discovery of new networks; decrease to 1.0 for exploitation.
    "mab_exploration_weight": 2.0,          # multiplier

    # Base dwell: 100ms starting time for each channel.
    # Increase to 150ms for weak signals; decrease to 75ms for faster sweeps.
    "mab_base_dwell_ms": 100,               # milliseconds

    # Minimum dwell: 50ms floor (faster than phase 1).
    # Increase to 75ms for reliability; decrease to 25ms for ultra-fast scanning.
    "mab_min_dwell_ms": 50,                 # milliseconds

    # Maximum dwell: 500ms caps time on high-activity channels.
    # Increase to 1000ms for detailed analysis; decrease to 300ms for coverage speed.
    "mab_max_dwell_ms": 500,                # milliseconds

    # ── Zone Estimation & Geofencing ────────────────────────────
    # Transmit power reference: -40 dBm (100 µW) typical for WiFi.
    # Adjust to match your AP specifications; lower = more conservative distance estimates.
    "zone_tx_power": -40,                   # dBm (typical WiFi reference)

    # Path loss exponent: 2.7 (free space ~2.0, indoor ~3.0-4.0).
    # Increase to 3.0-3.5 for dense indoor environments; decrease to 2.0-2.4 for open RF.
    "zone_path_loss_exp": 2.7,

    # RSSI exponential smoothing: 0.3 blends new samples (lower = slower response).
    # Increase to 0.5+ for responsive distance updates; decrease to 0.1 for stable estimates.
    "zone_rssi_alpha": 0.3,

    # Suppress distant zones: True excludes APs >500m from zone map.
    # Set to False to include all detected APs in geofencing calculations.
    "zone_suppress_distant": True,

    # ── Hunt Mode (Signal-to-Target Localization) ───────────────
    # Kalman filter Q (RSSI process noise): 0.01 = smooth RSSI estimates.
    # Increase to 0.05 for responsive tracking; decrease to 0.005 for stable estimates.
    "hunt_kalman_q_rssi": 0.01,             # process noise (variance)

    # Kalman filter Q (velocity process noise): 0.1 predicts target motion.
    # Increase to 0.2-0.3 for unpredictable movement; decrease to 0.05 for slow drift.
    "hunt_kalman_q_vel": 0.1,               # process noise (variance)

    # Kalman filter R (measurement noise): 4.0 = high measurement trust.
    # Decrease to 2.0 for noisy RSSI; increase to 6.0+ for clean, stable signals.
    "hunt_kalman_r": 4.0,                   # measurement noise (variance)

    # Hysteresis: 0.5 dB/s prevents rapid relock during fade.
    # Increase to 1.0 dB/s for fast target transition; decrease to 0.2 dB/s for stability.
    "hunt_hysteresis_db_per_sec": 0.5,      # dB per second

    # RSSI convergence threshold: -40 dBm (within 10dB of tx power) = close proximity.
    # Decrease to -50 dBm for more sensitive detection; increase to -30 dBm for tight range.
    "hunt_convergence_rssi": -40,           # dBm; endpoint signal level

    # Convergence stability: 5s of consistent RSSI before declaring target found.
    # Increase to 10s for noisier RF; decrease to 2s for responsive hunt mode.
    "hunt_convergence_stable_sec": 5.0,     # seconds of stability

    # Lost target timeout: 10s without signal = target lost.
    # Increase to 15-20s for mobile targets; decrease to 3-5s for stationary hunts.
    "hunt_lost_timeout_sec": 10.0,          # seconds

    # Hunt audio feedback: True plays tone during active hunt.
    # Set to False in covert ops or quiet environments.
    "hunt_audio_enabled": True,

    # ── Spectrum Anomaly Detection ────────────────────────────
    # Noise outlier threshold: 3σ from mean = signal degradation or jamming.
    # Decrease to 2.5σ for sensitive noise detection; increase to 3.5σ for noisy bands.
    "spectrum_noise_sigma": 3.0,            # sigma multiplier

    # RSSI drop threshold: 15 dBm sudden loss = AP failure or jammer.
    # Decrease to 10 dBm for faster detection; increase to 20 dBm for robustness.
    "spectrum_rssi_drop_threshold": 15,     # dBm

    # Rate drop threshold: 0.8 (20% decrease) = traffic interception or congestion.
    # Decrease to 0.7 for sensitive detection; increase to 0.9 for high-variance networks.
    "spectrum_rate_drop_threshold": 0.8,    # fraction (0.0-1.0)

    # Beacon loss threshold: 0.5 (50% loss) = AP hijack or interference.
    # Decrease to 0.3 for fast detection; increase to 0.7 for noisy RF.
    "spectrum_beacon_loss_threshold": 0.5,  # fraction (0.0-1.0)

    # UI frontend
    "ui_frontend": "kernelcon",  # "kernelcon" or "legacy"

    # ── Alert PCAP capture ────────────────────────────────────
    "alert_pcap_enabled": True,
    "alert_pcap_dir": "captures/alerts",
    "alert_pcap_ring_size": 5000,
    "alert_pcap_pre_sec": 10,
    "alert_pcap_post_sec": 3,
    "alert_pcap_cooldown": 30,
    "alert_pcap_max_mb": 10,

    # ── Alert dedup / grouping / escalation ───────────────────
    "alert_group_window": 60,
    "alert_group_min_size": 3,
    "escalation_threshold": 5,
    "escalation_window": 300,
    "escalation_cooldown": 600,

    # ── Auto-Quarantine (Device Blocking) ────────────────────────
    # Quarantine threshold: 3 alerts (must be same severity or escalating).
    # Decrease to 2 for aggressive blocking; increase to 5 for conservative mode.
    "quarantine_threshold": 3,              # alert count

    # Threshold multiplier: 0.5 = cumulative escalation factor.
    # Lower values (0.3) lower the bar for each subsequent alert; higher (0.8) require more hits.
    "quarantine_threshold_multiplier": 0.5, # multiplier per escalation

    # Quarantine evaluation window: 300s (5 min) for alert accumulation.
    # Decrease to 60s for faster responses; increase to 600s for broader context.
    "quarantine_window": 300,               # seconds

    # Quarantine duration: 600s (10 min) blocks device from network.
    # Increase to 1800s+ for persistent threats; decrease to 60s for nuisance blocks.
    "quarantine_duration": 600,             # seconds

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

    # ── State Eviction TTLs (Memory Management) ──────────────────
    # Device TTL: 3600s (1 hr) = device evicted if no activity for 1 hour.
    # Decrease to 600s for tighter memory bounds; increase to 7200s+ for long-duration monitoring.
    "eviction_device_ttl": 3600,            # seconds

    # MAC/BSSID pair TTL: 600s (10 min) = connection history evicted after inactivity.
    # Decrease to 300s for volatile networks; increase to 1800s for stable deployments.
    "eviction_mac_bssid_ttl": 600,          # seconds

    # Burst state TTL: 60s (1 min) = very short-lived attack state.
    # Decrease to 30s for prompt cleanup; increase to 120s for analysis retention.
    "eviction_burst_ttl": 60,               # seconds

    # BLE device TTL: 3600s (1 hr) = same as WiFi for consistency.
    # Adjust independently if BLE devices have longer inactivity patterns.
    "eviction_ble_ttl": 3600,               # seconds

    # Sequence tracker TTL: 600s (10 min) = SN analysis state.
    # Decrease to 300s for tighter tracking; increase to 1200s for multi-hop analysis.
    "eviction_seq_tracker_ttl": 600,        # seconds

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

    # ── 6 GHz Channel Dwell ─────────────────────────────────────
    # 6 GHz dwell time: 0.5s extended dwell (slower than 2.4/5 GHz).
    # Increase to 1.0s for detailed 6 GHz analysis; decrease to 0.3s for faster coverage.
    "channel_dwell_6g": 0.5,                # seconds

    # ── Visualization ────────────────────────────────────────────
    # Timeline window: 300s (5 min) of historical data in UI.
    # Increase to 600s for longer scrollback; decrease to 120s for real-time focus.
    "viz_timeline_window": 300,             # seconds

    # ── Zone Boundaries (Distance in Feet) ───────────────────────
    # Immediate zone: 10 ft = arm's length / contact proximity.
    # Adjust based on RF environment (10-30 ft typical for urban).
    "zone_boundary_immediate": 10,          # feet

    # Near zone: 50 ft = same room / adjacent office.
    # Adjust for your site layout (30-100 ft typical).
    "zone_boundary_near": 50,               # feet

    # Medium zone: 150 ft = same building / floor.
    # Adjust for building size (100-300 ft typical).
    "zone_boundary_medium": 150,            # feet

    # Far zone: 500 ft = same site / campus perimeter.
    # Adjust for site extent (300-1000 ft typical).
    "zone_boundary_far": 500,               # feet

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

    # ── Privacy & Data Retention ───────────────────────────────
    "privacy_mac_hashing": False,
    "privacy_mac_salt": "aegis6-default-salt",
    "privacy_retention": {
        "signals": 24,
        "ble_devices": 24,
        "alerts": 168,
        "gps_track": 48,
        "rule_hits": 168,
        "audit_log": 8760,
    },

    # ── Alert Lifecycle Management ─────────────────────────────────
    "alert_lifecycle_check_interval": 30,        # seconds between timeout checks
    "alert_lifecycle_resolved_prune_age": 3600,  # seconds: resolved alerts older than this are pruned
    "alert_lifecycle_confidence_enrichment": 0.8,  # confidence threshold for CREATED → ENRICHED state
    "alert_lifecycle_corroboration_escalation": 5,  # corroboration count for severity escalation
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
    "alert_lifecycle_auto_resolve_rogue_mesh": 0,  # never auto-resolve
    "alert_lifecycle_auto_resolve_mesh_beacon": 0,
    "alert_lifecycle_auto_resolve_chain_exfil_multi_hop": 0,
    # ── Detection Tuning: Magic Numbers extracted from rules ─────────
    # Unauthorized device detection
    "unauthorized_device_age_threshold": 60,     # seconds before flagging new device
    # Burst exfiltration detection (sustained traffic)
    "burst_exfil_window": 5,                     # seconds for burst window
    # Open network detection
    "open_network_longevity_threshold": 1800,   # 30 minutes: age threshold for infrastructure networks
    # Unassociated data detection
    "unassociated_data_frame_threshold": 50,    # min frame count before flagging data-only device
    # Distributed burst detection
    "distributed_burst_min_devices": 4,         # require 4+ devices for distributed burst
    # Covert channel detection
    "covert_channel_nav_hits_threshold": 10,   # NAV anomalies per 60s window
    "covert_channel_window": 60,                # seconds for covert channel window
    # Trigger frame anomaly detection
    "trigger_frame_stats_min": 10,              # min trigger frames before analysis
    "trigger_frame_window": 60,                 # seconds for trigger frame window
    "trigger_frame_count_variance_threshold": 1.0,  # coefficient of variance threshold
    # MAC de-randomization
    "mac_cluster_min_size": 4,                  # min MACs to trigger de-rand cluster alert
    "ie_fingerprint_min_macs": 2,               # min MACs linked via IE fingerprint
    # Multi-signal tracking
    "signal_track_min_samples": 15,             # min samples for multi-track analysis
    # Rapid channel hopping
    "channel_hop_min_recent": 20,               # look at last 20 hops for sustained pattern
    # BLE detection tuning
    "ble_signal_variance_threshold": 200,       # dBm² variance for BLE anomaly
    "ble_scan_count_rpa_threshold": 2,          # max scan count for RPA matching
    "ble_confidence_threshold": 0.6,            # confidence threshold for behavioral signals
    "ble_adv_flood_cooldown": 30,               # seconds between BLE flood alerts
    # Mesh detection
    "mesh_hidden_in_cluster_threshold": 2,      # min hidden SSIDs in cluster
    "mesh_relay_frame_threshold": 10,           # min relay frames before alert
    "mesh_relay_recent_window": 60,             # seconds for relay recent activity
    "mesh_broadcast_threshold": 5,              # broadcast frames for relay activity
    "mesh_unicast_threshold": 5,                # unicast frames for relay activity
    "mesh_dr_ap_threshold": 3,                  # AP count for data relay detection
    "mesh_dr_client_threshold": 3,              # client count for data relay detection
    "mesh_periodic_min_duration": 10,           # seconds min for periodic activity
    "mesh_periodic_min_rate": 10,               # frames per second for periodic activity
    "mesh_periodic_distance_min": 1.0,          # min RSSI distance (dBm) for periodic
    "mesh_periodic_distance_max": 30.0,         # max RSSI distance (dBm) for periodic
    "mesh_periodic_cv_threshold": 0.3,          # coefficient of variation for periodicity
    "mesh_periodic_peers_threshold": 2,         # min peer count for periodic pattern
    "mesh_frame_size_small_threshold": 200,     # bytes: small frame threshold
    "mesh_frame_size_large_threshold": 400,     # bytes: large frame threshold
    # Downgrade detection
    "downgrade_ssid_count_threshold": 3,        # SSID count for WPA3 downgrade check
    # Disconnect anomaly detection
    "disconnect_anomaly_reason_count": 2,       # distinct reason codes for anomaly
    # PMKID sweep detection
    "pmkid_sweep_bssid_threshold": 3,           # min BSSIDs for sweep pattern
    "pmkid_sweep_window": 60,                   # seconds for sweep detection
    # Gateway bounce detection
    "gateway_bounce_min_alerts": 2,             # min bounces in window for detection
    # MAC spoofing multi-bssid detection
    "mac_spoof_multi_bssid_threshold": 3,       # min BSSIDs for MAC spoofing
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

# Validate CONFIG against the schema — logs warnings for unknown keys.
# Finding #28: Config Schema Validation Partial — now complete with startup validation.
from config_schema import validate_config as _validate_schema
_validate_schema(CONFIG)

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
