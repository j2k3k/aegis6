"""
Aegis-6 Config Validator
Validates user-provided config values against expected types and ranges.
"""
import logging
from typing import Dict, List, Tuple

logger = logging.getLogger("aegis6.config_validator")

# (key, type, min, max, description)
VALIDATION_RULES = [
    # WiFi
    ("hop_interval", (int, float), 0.05, 10.0, "Channel hop interval in seconds"),
    ("deauth_threshold", int, 1, 10000, "Deauth frames to trigger alert"),
    ("deauth_window", (int, float), 1, 300, "Deauth detection window in seconds"),
    ("burst_threshold", (int, float), 1, 10000, "Burst threshold in KB"),
    ("jitter_threshold", (int, float), 0.1, 1000.0, "Jitter threshold in ms"),

    # BLE
    ("ble_scan_duration", (int, float), 0.5, 120.0, "BLE scan duration in seconds"),

    # btrpa
    ("btrpa_gui_port", int, 1024, 65535, "btrpa GUI port"),
    ("btrpa_rssi_window", int, 1, 100, "RSSI averaging window"),
    ("btrpa_alert_within", (int, float), 0.0, 1000.0, "Proximity alert distance in meters"),

    # Detection
    ("correlation_window", (int, float), 1, 600, "Correlation window in seconds"),
    ("correlation_threshold", (int, float), 0.0, 1.0, "Correlation threshold"),
    ("alert_cooldown", (int, float), 0, 3600, "Alert cooldown in seconds"),

    # Storage
    ("db_batch_interval", (int, float), 0.1, 60.0, "DB batch flush interval"),
    ("db_batch_size", int, 1, 10000, "DB batch size"),
    ("pcap_max_size_mb", (int, float), 1, 10000, "Max PCAP file size in MB"),

    # Scanning
    ("scan_phase1_dwell", int, 10, 5000, "Phase 1 dwell time in ms"),
    ("scan_phase2_dwell", int, 10, 5000, "Phase 2 dwell time in ms"),
    ("scan_phase3_dwell", int, 10, 5000, "Phase 3 dwell time in ms"),
    ("min_dwell", (int, float), 0.01, 10.0, "Minimum dwell time in seconds"),
    ("max_dwell", (int, float), 0.1, 30.0, "Maximum dwell time in seconds"),

    # GPS
    ("gps_track_interval", (int, float), 0.5, 300.0, "GPS track interval in seconds"),

    # Web
    ("web_port", int, 1024, 65535, "Web server port"),

    # Antenna
    ("antenna_gain_dbi", (int, float), -10.0, 50.0, "Antenna gain in dBi"),

    # AirSnitch
    ("broadcast_reflection_threshold", int, 1, 10000, "Broadcast reflection threshold"),
    ("mac_spoof_sn_threshold", int, 1, 1000, "MAC spoof SN threshold"),
    ("mac_spoof_rssi_threshold", int, 1, 1000, "MAC spoof RSSI threshold"),
    ("gtk_abuse_rate_multiplier", (int, float), 1.0, 100.0, "GTK abuse rate multiplier"),
    ("port_steal_burst_threshold", int, 1, 10000, "Port steal burst threshold"),

    # Clock skew
    ("clock_skew_min_samples", int, 5, 10000, "Min samples for clock skew"),
    ("clock_skew_similarity_ppm", (int, float), 0.01, 100.0, "Clock skew similarity in PPM"),
]

def validate_config(config: dict) -> Tuple[bool, List[str]]:
    """
    Validate config values against rules.
    Returns (all_valid, list_of_warning_strings).
    """
    warnings = []

    for rule in VALIDATION_RULES:
        key, expected_type, min_val, max_val, description = rule
        if key not in config:
            continue

        value = config[key]
        if value is None:
            continue

        # Type check
        if not isinstance(value, expected_type):
            warnings.append(
                f"Config '{key}': expected {expected_type.__name__ if isinstance(expected_type, type) else '/'.join(t.__name__ for t in expected_type)}, "
                f"got {type(value).__name__} ({value}) — {description}"
            )
            continue

        # Range check
        if value < min_val:
            warnings.append(
                f"Config '{key}': value {value} below minimum {min_val} — {description}"
            )
        elif value > max_val:
            warnings.append(
                f"Config '{key}': value {value} above maximum {max_val} — {description}"
            )

    # Channel list validation
    for ch_key in ("channels_2g", "channels_5g", "channels_6g"):
        if ch_key in config and config[ch_key] is not None:
            if not isinstance(config[ch_key], list):
                warnings.append(f"Config '{ch_key}': expected list, got {type(config[ch_key]).__name__}")
            elif not all(isinstance(c, int) for c in config[ch_key]):
                warnings.append(f"Config '{ch_key}': all channel numbers must be integers")

    # ── Cross-field logical checks ───────────────────────────────
    if config.get("min_dwell", 0) > config.get("max_dwell", 999):
        warnings.append("Config: min_dwell > max_dwell — dwell times are inverted")

    # Correlation window should be longer than BLE scan duration
    corr_win = config.get("correlation_window", 60)
    ble_dur = config.get("ble_scan_duration", 10)
    if corr_win < ble_dur:
        warnings.append(
            f"Config: correlation_window ({corr_win}s) < ble_scan_duration ({ble_dur}s) "
            f"— BLE events may not be captured within the correlation window"
        )

    # Alert cooldown of 0 disables all rate limiting (valid but notable)
    if config.get("alert_cooldown", 30) == 0:
        logger.info(
            "Config: alert_cooldown is 0 — alert rate limiting disabled"
        )

    # Startup grace period shouldn't be too long
    grace = config.get("startup_grace_period", 60)
    if grace > 300:
        warnings.append(
            f"Config: startup_grace_period ({grace}s) is very long — "
            f"non-CRITICAL alerts will be suppressed for {grace // 60}+ minutes"
        )

    # DB batch interval shouldn't exceed retention
    retention = config.get("signal_retention_hours", 24)
    if retention > 0 and retention < 1:
        warnings.append(
            f"Config: signal_retention_hours ({retention}) is very short — "
            f"signals will be pruned within an hour"
        )

    # Rate limit burst should be >= rate
    rate = config.get("api_rate_limit", 10)
    burst = config.get("api_rate_burst", 30)
    if rate > 0 and burst < rate:
        warnings.append(
            f"Config: api_rate_burst ({burst}) < api_rate_limit ({rate}) — "
            f"legitimate requests may be immediately throttled"
        )

    all_valid = len(warnings) == 0

    for w in warnings:
        logger.warning(w)

    if all_valid:
        logger.info("Config validation passed")
    else:
        logger.warning(f"Config validation found {len(warnings)} issue(s)")

    return all_valid, warnings
