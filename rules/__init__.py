"""
Aegis-6 Rules Module
Categorized rule evaluation functions for network security detection.
"""

from .eval_rogue import (
    _eval_evil_twin,
    _eval_karma_attack,
    _eval_hidden_ssid,
    _eval_shared_probe_ssid,
    _eval_clock_skew_mismatch,
    _eval_beacon_hash_change,
)

from .eval_attack import (
    _eval_deauth_flood,
    _eval_pmkid_harvest,
    _eval_gtk_abuse,
    _eval_port_stealing,
    _eval_gateway_bounce,
    _eval_broadcast_reflection,
    _eval_mac_spoofing,
    _eval_mesh_beacon,
    _has_recent_realtime_alert,
)

from .eval_anomaly import (
    _eval_signal_anomaly,
    _eval_burst_exfil,
    _eval_unauthorized_device,
    _eval_rapid_channel_hop,
    _eval_open_network,
    _eval_wep_network,
    _eval_unassociated_data,
    _eval_distributed_burst,
    _eval_covert_channel,
    _eval_trigger_anomaly,
    _eval_mac_derand_cluster,
)

from .eval_mesh import (
    _eval_rogue_mesh,
    _mesh_standard_indicators,
    _mesh_proprietary_indicators,
    _mesh_advanced_indicators,
    _eval_chain_correlation,
    _eval_p2p_activity,
)

from .eval_tools import (
    _eval_pineapple,
    _eval_flipper,
    _eval_evil_twin_tool,
    _eval_rogue_adapter,
    _eval_deauth_tool,
    _get_oui,
    HAK5_OUIS,
    ESP32_OUIS,
    ESP8266_OUIS,
    REALTEK_OUIS,
    ESPRESSIF_ALL,
)

from .eval_ble import (
    _eval_ble_rpa_resolved,
    _eval_ble_rssi_anomaly,
    _eval_ble_mac_randomization,
    _eval_findmy_tracker,
    _eval_behavioral,
)

__all__ = [
    # Rogue AP and evil twin detection
    "_eval_evil_twin",
    "_eval_karma_attack",
    "_eval_hidden_ssid",
    "_eval_shared_probe_ssid",
    "_eval_clock_skew_mismatch",
    "_eval_beacon_hash_change",

    # Active attack detection
    "_eval_deauth_flood",
    "_eval_pmkid_harvest",
    "_eval_gtk_abuse",
    "_eval_port_stealing",
    "_eval_gateway_bounce",
    "_eval_broadcast_reflection",
    "_eval_mac_spoofing",
    "_eval_mesh_beacon",
    "_has_recent_realtime_alert",

    # Anomaly and policy detection
    "_eval_signal_anomaly",
    "_eval_burst_exfil",
    "_eval_unauthorized_device",
    "_eval_rapid_channel_hop",
    "_eval_open_network",
    "_eval_wep_network",
    "_eval_unassociated_data",
    "_eval_distributed_burst",
    "_eval_covert_channel",
    "_eval_trigger_anomaly",
    "_eval_mac_derand_cluster",

    # Mesh detection
    "_eval_rogue_mesh",
    "_mesh_standard_indicators",
    "_mesh_proprietary_indicators",
    "_mesh_advanced_indicators",
    "_eval_chain_correlation",
    "_eval_p2p_activity",

    # Threat tool signatures
    "_eval_pineapple",
    "_eval_flipper",
    "_eval_evil_twin_tool",
    "_eval_rogue_adapter",
    "_eval_deauth_tool",
    "_get_oui",
    "HAK5_OUIS",
    "ESP32_OUIS",
    "ESP8266_OUIS",
    "REALTEK_OUIS",
    "ESPRESSIF_ALL",

    # BLE rules
    "_eval_ble_rpa_resolved",
    "_eval_ble_rssi_anomaly",
    "_eval_ble_mac_randomization",
    "_eval_findmy_tracker",
    "_eval_behavioral",
]
