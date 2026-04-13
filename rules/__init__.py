"""Aegis-6 Rules Module — categorized rule evaluation functions.

Rule Registry
=============
New rules can use the ``@rule()`` decorator for auto-registration::

    from rules import rule, RuleCategory, Severity

    @rule("MY_NEW_RULE", "My New Rule",
          "Description of what this rule detects",
          category="ANOMALY", severity="HIGH",
          cooldown=120, points=20)
    def _eval_my_new_rule(bssid, dev, ctx):
        ...
        return fired, details

All decorated rules are collected in ``RULE_REGISTRY`` and merged into the
RulesEngine at init time alongside the existing ``DEFAULT_RULES`` list.
"""

import logging
from functools import wraps
from typing import Tuple, Dict, Any, Optional

logger = logging.getLogger(__name__)

# ── Rule Registry ─────────────────────────────────────────────────

# Maps rule_id -> {"id", "name", "description", "category", "severity",
#                   "cooldown", "points", "evaluate"}
RULE_REGISTRY: Dict[str, Dict[str, Any]] = {}


def rule(rule_id: str, name: str, description: str, *,
         category: str = "ANOMALY", severity: str = "MEDIUM",
         cooldown: float = 30.0, points: int = 0):
    """Decorator to register a rule evaluation function.

    Usage::

        @rule("MY_RULE", "My Rule Name", "Detects ...",
              category="ATTACK", severity="HIGH", cooldown=60, points=25)
        def _eval_my_rule(bssid, dev, ctx):
            return False, ""

    The function is wrapped with error handling (like ``rule_evaluator``)
    and registered in ``RULE_REGISTRY`` for auto-discovery by RulesEngine.
    """
    def decorator(func):
        @wraps(func)
        def wrapper(bssid: str, dev, ctx: dict) -> Tuple[bool, str]:
            if ctx is None:
                ctx = {}
            try:
                result = func(bssid, dev, ctx)
                # Normalize: accept (fired, details) tuple; anything else = no fire.
                if isinstance(result, tuple) and len(result) == 2:
                    return bool(result[0]), str(result[1])
                return False, ""
            except Exception as e:
                logger.debug(f"Rule {rule_id} ({func.__name__}) exception for {bssid}: {e}")
                return False, ""

        RULE_REGISTRY[rule_id] = {
            "id": rule_id,
            "name": name,
            "description": description,
            "category": category,
            "severity": severity,
            "cooldown": cooldown,
            "points": points,
            "evaluate": wrapper,
        }
        # Preserve the original function for direct calls / testing
        wrapper._rule_id = rule_id  # type: ignore[attr-defined]
        wrapper._rule_meta = RULE_REGISTRY[rule_id]  # type: ignore[attr-defined]
        return wrapper

    return decorator


def get_registered_rules() -> Dict[str, Dict[str, Any]]:
    """Return all rules registered via the @rule decorator."""
    return dict(RULE_REGISTRY)


def rule_evaluator(func):
    """Wrapper for _eval_* functions: catch errors, ensure ctx is dict."""
    @wraps(func)
    def wrapper(bssid: str, dev, ctx: dict) -> Tuple[bool, str]:
        if ctx is None:
            ctx = {}
        try:
            result = func(bssid, dev, ctx)
            if isinstance(result, tuple) and len(result) == 2:
                return bool(result[0]), str(result[1])
            return False, ""
        except (KeyError, AttributeError, Exception) as e:
            logger.debug(f"Rule {func.__name__} exception for {bssid}: {e}")
            return False, ""
    return wrapper


from .eval_rogue import (_eval_evil_twin, _eval_karma_attack, _eval_hidden_ssid,
                          _eval_shared_probe_ssid, _eval_beacon_hash_change)
from .eval_attack import (_eval_deauth_flood, _eval_pmkid_harvest, _eval_gtk_abuse,
                           _eval_port_stealing, _eval_gateway_bounce, _eval_broadcast_reflection,
                           _eval_mac_spoofing, _eval_mesh_beacon, _has_recent_realtime_alert)
from .eval_anomaly import (_eval_signal_anomaly, _eval_burst_exfil, _eval_unauthorized_device,
                            _eval_rapid_channel_hop, _eval_unexpected_channel, _eval_open_network,
                            _eval_wep_network, _eval_unassociated_data, _eval_distributed_burst,
                            _eval_covert_channel, _eval_trigger_anomaly, _eval_mac_derand_cluster,
                            _eval_multi_signal_track)
from .eval_mesh import (_eval_rogue_mesh, _mesh_standard_indicators, _mesh_proprietary_indicators,
                         _mesh_advanced_indicators, _eval_chain_correlation, _eval_p2p_activity)
from .eval_smoke_signals import _eval_smoke_signals
from .eval_tools import (_eval_pineapple, _eval_flipper, _eval_evil_twin_tool,
                          _eval_rogue_adapter, _eval_deauth_tool, _get_oui,
                          HAK5_OUIS, ESP32_OUIS, ESP8266_OUIS, REALTEK_OUIS, ESPRESSIF_ALL)
from .eval_ble import (_eval_ble_rpa_resolved, _eval_ble_rssi_anomaly, _eval_findmy_tracker,
                        _eval_behavioral, _eval_ble_adv_flood)
from .eval_downgrade import (_eval_wpa3_downgrade, _eval_ssid_confusion)
from .eval_network import (_eval_unexpected_bssid, _eval_crypto_change, _eval_network_channel_violation)
from .eval_disconnect import (_eval_disconnect_anomaly, _eval_unusual_reason_code)
from .eval_asset import (_eval_new_oui_prefix,)

__all__ = [
    "rule_evaluator",
    "_eval_evil_twin", "_eval_karma_attack", "_eval_hidden_ssid",
    "_eval_shared_probe_ssid", "_eval_beacon_hash_change",
    "_eval_deauth_flood", "_eval_pmkid_harvest", "_eval_gtk_abuse",
    "_eval_port_stealing", "_eval_gateway_bounce", "_eval_broadcast_reflection",
    "_eval_mac_spoofing", "_eval_mesh_beacon", "_has_recent_realtime_alert",
    "_eval_signal_anomaly", "_eval_burst_exfil", "_eval_unauthorized_device",
    "_eval_rapid_channel_hop", "_eval_unexpected_channel", "_eval_open_network",
    "_eval_wep_network", "_eval_unassociated_data", "_eval_distributed_burst",
    "_eval_covert_channel", "_eval_trigger_anomaly", "_eval_mac_derand_cluster",
    "_eval_multi_signal_track",
    "_eval_rogue_mesh", "_mesh_standard_indicators", "_mesh_proprietary_indicators",
    "_mesh_advanced_indicators", "_eval_chain_correlation", "_eval_p2p_activity",
    "_eval_smoke_signals",
    "_eval_pineapple", "_eval_flipper", "_eval_evil_twin_tool",
    "_eval_rogue_adapter", "_eval_deauth_tool", "_get_oui",
    "HAK5_OUIS", "ESP32_OUIS", "ESP8266_OUIS", "REALTEK_OUIS", "ESPRESSIF_ALL",
    "_eval_ble_rpa_resolved", "_eval_ble_rssi_anomaly", "_eval_findmy_tracker",
    "_eval_behavioral", "_eval_ble_adv_flood",
    "_eval_wpa3_downgrade", "_eval_ssid_confusion",
    "_eval_unexpected_bssid", "_eval_crypto_change", "_eval_network_channel_violation",
    "_eval_disconnect_anomaly", "_eval_unusual_reason_code",
    "_eval_new_oui_prefix",
]
