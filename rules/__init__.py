"""
Aegis-6 Rules Module
Categorized rule evaluation functions for network security detection.
"""

import logging
from functools import wraps
from typing import Tuple

logger = logging.getLogger(__name__)


def rule_evaluator(func):
    """
    Decorator for rule evaluator functions.

    Wraps any _eval_* function to:
    - Catch KeyError/AttributeError and log + return (False, "")
    - Ensure ctx is always a dict (default to {} if None)
    - Log the rule name on exception for debugging

    This decorator standardizes error handling across all evaluators.
    """
    @wraps(func)
    def wrapper(bssid: str, dev, ctx: dict) -> Tuple[bool, str]:
        # Ensure ctx is always a dict
        if ctx is None:
            ctx = {}

        try:
            return func(bssid, dev, ctx)
        except (KeyError, AttributeError) as e:
            logger.debug(f"Rule {func.__name__} exception for {bssid}: {type(e).__name__}: {e}")
            return False, ""
        except Exception as e:
            logger.debug(f"Rule {func.__name__} unexpected exception for {bssid}: {e}")
            return False, ""

    return wrapper


from .eval_rogue import (
    _eval_evil_twin,
    _eval_karma_attack,
    _eval_hidden_ssid,
    _eval_shared_probe_ssid,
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
    _eval_unexpected_channel,
    _eval_open_network,
    _eval_wep_network,
    _eval_unassociated_data,
    _eval_distributed_burst,
    _eval_covert_channel,
    _eval_trigger_anomaly,
    _eval_mac_derand_cluster,
    _eval_multi_signal_track,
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
    _eval_findmy_tracker,
    _eval_behavioral,
    _eval_ble_adv_flood,
)

from .eval_downgrade import (
    _eval_wpa3_downgrade,
    _eval_ssid_confusion,
)

from .eval_network import (
    _eval_unexpected_bssid,
    _eval_crypto_change,
    _eval_network_channel_violation,
)

from .eval_disconnect import (
    _eval_disconnect_anomaly,
    _eval_unusual_reason_code,
)

from .eval_asset import (
    _eval_new_oui_prefix,
)

__all__ = [
    # Decorator for evaluator error handling
    "rule_evaluator",

    # Rogue AP and evil twin detection
    "_eval_evil_twin",
    "_eval_karma_attack",
    "_eval_hidden_ssid",
    "_eval_shared_probe_ssid",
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
    "_eval_unexpected_channel",
    "_eval_open_network",
    "_eval_wep_network",
    "_eval_unassociated_data",
    "_eval_distributed_burst",
    "_eval_covert_channel",
    "_eval_trigger_anomaly",
    "_eval_mac_derand_cluster",
    "_eval_multi_signal_track",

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
    "_eval_findmy_tracker",
    "_eval_behavioral",
    "_eval_ble_adv_flood",

    # Downgrade / protocol confusion rules
    "_eval_wpa3_downgrade",
    "_eval_ssid_confusion",

    # Monitored network rules (Sprint 5)
    "_eval_unexpected_bssid",
    "_eval_crypto_change",
    "_eval_network_channel_violation",

    # Disconnect anomaly rules (Sprint 6)
    "_eval_disconnect_anomaly",
    "_eval_unusual_reason_code",

    # Asset classification rules (Sprint 8)
    "_eval_new_oui_prefix",
]
