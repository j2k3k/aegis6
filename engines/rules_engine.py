"""
Aegis-6 Rule-Based Detection Engine
Configurable, composable rules that evaluate device state and generate alerts.
Each rule is a self-contained detection unit with conditions, severity, and cooldowns.

Rule evaluators have been extracted to focused modules:
  rules/eval_rogue.py   — Evil twin, karma, hidden SSID, clock skew, beacon hash
  rules/eval_attack.py  — Deauth, PMKID, GTK abuse, port stealing, gateway bounce
  rules/eval_anomaly.py — Signal, exfil, channel hop, covert channel, trigger
  rules/eval_mesh.py    — Rogue mesh, mesh indicators, chain correlation, P2P
  rules/eval_tools.py   — Pineapple, Flipper, evil twin tools, rogue adapter
  rules/eval_ble.py     — BLE RPA, RSSI anomaly, MAC randomization, behavioral
"""

from __future__ import annotations

import time
import logging
import threading
import queue
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Any, Tuple, Coroutine
from enum import Enum
from collections import defaultdict

from models import AlertRecord
from state import state
from alerts.dedup import alert_dedup

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Enums
# ═══════════════════════════════════════════════════════════════════

class Severity(Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RuleCategory(Enum):
    ROGUE_AP = "ROGUE_AP"
    ATTACK = "ATTACK"
    EXFILTRATION = "EXFILTRATION"
    ANOMALY = "ANOMALY"
    POLICY = "POLICY"
    CHAIN = "CHAIN"
    BLE = "BLE"


# ═══════════════════════════════════════════════════════════════════
#  Rule Definition
# ═══════════════════════════════════════════════════════════════════

@dataclass
class Rule:
    """A single detection rule."""
    id: str
    name: str
    description: str
    category: RuleCategory
    severity: Severity
    enabled: bool = True
    cooldown_sec: float = 30.0
    score_points: int = 0

    # (bssid, dev, context) -> (triggered: bool, details: str)
    evaluate: Callable[..., Tuple[bool, str]] = field(default=None, repr=False)

    # Internal tracking — guarded by _lock for cross-thread safety
    _last_fired: Dict[str, float] = field(default_factory=dict, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def can_fire(self, bssid: str) -> bool:
        with self._lock:
            last = self._last_fired.get(bssid, 0)
        return (time.time() - last) >= self.cooldown_sec

    def mark_fired(self, bssid: str) -> None:
        with self._lock:
            self._last_fired[bssid] = time.time()
            # Prevent unbounded growth — prune stale entries every 1000 BSSIDs
            if len(self._last_fired) > 1000:
                now = time.time()
                stale = [k for k, t in self._last_fired.items()
                         if now - t > self.cooldown_sec * 10]
                for k in stale:
                    del self._last_fired[k]

    def reset_cooldown(self) -> None:
        with self._lock:
            self._last_fired.clear()


# ═══════════════════════════════════════════════════════════════════
#  Import Rule Evaluators
# ═══════════════════════════════════════════════════════════════════

from rules.eval_rogue import (  # noqa: E402
    _eval_evil_twin, _eval_karma_attack, _eval_hidden_ssid,
    _eval_shared_probe_ssid, _eval_beacon_hash_change,
)
from rules.eval_rogue_classify import (  # noqa: E402
    _eval_rogue_classification,
)
from rules.eval_attack import (  # noqa: E402
    _eval_deauth_flood, _eval_pmkid_harvest,
    _eval_gtk_abuse, _eval_port_stealing, _eval_gateway_bounce,
    _eval_broadcast_reflection, _eval_mac_spoofing, _eval_mesh_beacon,
    _eval_assoc_flood, _eval_disassoc_flood,
)
from rules.eval_anomaly import (  # noqa: E402
    _eval_signal_anomaly, _eval_burst_exfil, _eval_rapid_channel_hop,
    _eval_unexpected_channel, _eval_unauthorized_device, _eval_open_network,
    _eval_wep_network, _eval_unassociated_data, _eval_distributed_burst,
    _eval_covert_channel, _eval_trigger_anomaly, _eval_mac_derand_cluster,
    _eval_multi_signal_track,
)
from rules.eval_mesh import (  # noqa: E402
    _eval_rogue_mesh, _eval_chain_correlation, _eval_p2p_activity,
    _eval_external_mesh, _eval_suspicious_mesh,
)
from rules.eval_tools import (  # noqa: E402
    _eval_pineapple, _eval_flipper, _eval_evil_twin_tool,
    _eval_rogue_adapter, _eval_deauth_tool,
)
from rules.eval_ble import (  # noqa: E402
    _eval_ble_rpa_resolved, _eval_ble_rssi_anomaly,
    _eval_findmy_tracker, _eval_behavioral,
    _eval_ble_proximity_alert, _eval_ble_wifi_correlation,
    _eval_ble_adv_flood,
)
from rules.eval_network import (  # noqa: E402
    _eval_unexpected_bssid, _eval_crypto_change,
    _eval_network_channel_violation,
)
from rules.eval_disconnect import (  # noqa: E402
    _eval_disconnect_anomaly, _eval_unusual_reason_code,
)
from rules.eval_asset import (  # noqa: E402
    _eval_new_oui_prefix,
)
from rules.eval_downgrade import (  # noqa: E402
    _eval_wpa3_downgrade, _eval_ssid_confusion,
)
from engines.spectrum_anomaly import (  # noqa: E402
    _eval_spectrum_anomaly,
)

# Import the @rule_evaluator decorator and apply it to the 4 new evaluators
from rules import rule_evaluator  # noqa: E402

# Apply decorator to evaluators for consistent error handling
_eval_assoc_flood = rule_evaluator(_eval_assoc_flood)
_eval_disassoc_flood = rule_evaluator(_eval_disassoc_flood)
_eval_rogue_classification = rule_evaluator(_eval_rogue_classification)
_eval_spectrum_anomaly = rule_evaluator(_eval_spectrum_anomaly)


# ═══════════════════════════════════════════════════════════════════
#  Rule Registry
# ═══════════════════════════════════════════════════════════════════

DEFAULT_RULES: List[Rule] = [
    Rule(
        id="BLE_RPA_RESOLVED", name="BLE RPA Identity Resolved",
        description="BLE device with randomized address resolved to known identity via IRK",
        category=RuleCategory.BLE, severity=Severity.INFO,
        cooldown_sec=300, score_points=3,
        evaluate=_eval_ble_rpa_resolved,
    ),
    # Rogue AP detection
    Rule(
        id="EVIL_TWIN", name="Evil Twin Detection",
        description="Multi-signal confidence-scored evil twin detection (clock skew, IE structure, SN, security, RSSI, jitter)",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=120, score_points=20,
        evaluate=_eval_evil_twin,
    ),
    Rule(
        id="KARMA_ATTACK", name="Karma/MANA Attack",
        description="AP responding to multiple unique SSIDs",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=60, score_points=25,
        evaluate=_eval_karma_attack,
    ),
    Rule(
        id="HIDDEN_SSID", name="Hidden SSID Broadcaster",
        description="Hidden SSID broadcast — escalates when clustered",
        category=RuleCategory.ROGUE_AP, severity=Severity.LOW,
        cooldown_sec=120, score_points=5,
        evaluate=_eval_hidden_ssid,
    ),
    Rule(
        id="ROGUE_CLASSIFY", name="Rogue AP Classification",
        description="Categorizes unauthorized APs: neighbor, on-wire, evil-twin, or misconfigured",
        category=RuleCategory.ROGUE_AP, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=15,
        evaluate=_eval_rogue_classification,
    ),

    # Attack detection
    Rule(
        id="DEAUTH_FLOOD", name="Deauthentication Flood",
        description="High rate of deauth frames indicating DoS attack",
        category=RuleCategory.ATTACK, severity=Severity.CRITICAL,
        cooldown_sec=15, score_points=35,
        evaluate=_eval_deauth_flood,
    ),
    Rule(
        id="PMKID_HARVEST", name="PMKID Credential Harvest",
        description="Repeated EAPOL key exchanges suggesting credential capture",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=60, score_points=25,
        evaluate=_eval_pmkid_harvest,
    ),
    Rule(
        id="KRACK_ATTACK", name="KRACK Key Reinstallation Attack",
        description="EAPOL msg3 retransmitted ≥5x (exceeds max vendor retry of 4) — CVE-2017-13077, patched since 2017",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=120, score_points=20,
    ),
    # KR00K_ATTACK removed — was security theater (reason-7 counting ≠ Kr00k).
    # Reason-7 disassocs still tracked for UNUSUAL_REASON_CODE statistical rule.
    # NOTE: REASSOC_FLOOD is emitted directly from handlers/mgmt.py via
    # enqueue_alert_nowait(), bypassing the rules engine evaluate loop.
    # This Rule entry exists only so the rule ID is registered for alert
    # dedup, risk scoring, and enable/disable via the UI.
    # Cooldown is managed by enqueue_alert_nowait's _alert_cooldowns dict.
    Rule(
        id="REASSOC_FLOOD", name="Reassociation Flood",
        description="≥20 reassoc requests in 10s to single AP — handler-emitted, not rules-engine-evaluated",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=30, score_points=20,
    ),
    Rule(
        id="ASSOC_FLOOD", name="Association Flood",
        description="High rate of association requests — DoS or AP table exhaustion",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=15, score_points=30,
        evaluate=_eval_assoc_flood,
    ),
    Rule(
        id="DISASSOC_FLOOD", name="Disassociation Flood",
        description="High rate of disassociation frames — DoS attack variant",
        category=RuleCategory.ATTACK, severity=Severity.CRITICAL,
        cooldown_sec=15, score_points=35,
        evaluate=_eval_disassoc_flood,
    ),

    # Exfiltration detection
    Rule(
        id="BURST_EXFIL", name="Burst Data Exfiltration",
        description="High-entropy burst traffic from single device",
        category=RuleCategory.EXFILTRATION, severity=Severity.HIGH,
        cooldown_sec=30, score_points=20,
        evaluate=_eval_burst_exfil,
    ),
    Rule(
        id="DISTRIBUTED_BURST", name="Distributed Burst Exfil",
        description="Coordinated burst traffic across 4+ devices (tuned for mesh environments)",
        category=RuleCategory.EXFILTRATION, severity=Severity.HIGH,
        cooldown_sec=60, score_points=30,
        evaluate=_eval_distributed_burst,
    ),

    # Anomaly detection
    Rule(
        id="SIGNAL_ANOMALY", name="Signal Strength Anomaly",
        description="Sudden RSSI variance suggesting spoofing or movement",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,
        cooldown_sec=60, score_points=10,
        evaluate=_eval_signal_anomaly,
    ),
    Rule(
        id="RAPID_CHANNEL_HOP", name="Rapid Channel Hopping",
        description="Device switching channels rapidly — potential scanner",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,
        cooldown_sec=60, score_points=15,
        evaluate=_eval_rapid_channel_hop,
    ),
    Rule(
        id="UNEXPECTED_CHANNEL", name="Unexpected Channel",
        description="SSID observed on a channel not in its baseline",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=120, score_points=20,
        evaluate=_eval_unexpected_channel,
    ),
    Rule(
        id="MULTI_SIGNAL_TRACK", name="Multiple Signal Tracks",
        description="BSSID has 2+ distinct RSSI clusters — possible evil twin or co-channel spoofing",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=180, score_points=25,
        evaluate=_eval_multi_signal_track,
    ),
    Rule(
        id="SPECTRUM_ANOMALY", name="Spectrum Anomaly",
        description="RF spectrum anomaly detected (noise spike, signal degradation, beacon loss) — possible jamming",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=60, score_points=25,
        evaluate=_eval_spectrum_anomaly,
    ),

    # Monitored network rules (Sprint 5)
    Rule(
        id="UNEXPECTED_BSSID", name="Unexpected BSSID on Monitored Network",
        description="BSSID advertises a monitored SSID but is not in the expected list",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=300, score_points=30,
        evaluate=_eval_unexpected_bssid,
    ),
    Rule(
        id="CRYPTO_CHANGE", name="Crypto Change on Monitored Network",
        description="Monitored network encryption type changed from expected",
        category=RuleCategory.ANOMALY, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=35,
        evaluate=_eval_crypto_change,
    ),
    Rule(
        id="NETWORK_CHANNEL_VIOLATION", name="Monitored Network Channel Violation",
        description="Monitored SSID observed on a channel not in its expected list",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,
        cooldown_sec=120, score_points=15,
        evaluate=_eval_network_channel_violation,
    ),

    # ── Disconnect Anomaly Rules (Sprint 6) ──────────────────────
    Rule(
        id="DISCONNECT_ANOMALY", name="Disconnect Rate Anomaly",
        description="Deauth/disassoc rate exceeds 3-sigma above per-BSSID baseline (adaptive, not fixed threshold)",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=60, score_points=30,
        evaluate=_eval_disconnect_anomaly,
    ),
    Rule(
        id="UNUSUAL_REASON_CODE", name="Suspicious Disconnect Reason Codes",
        description="High ratio of class 2/3 reason codes (6/7) — commonly injected by deauth attack tools",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=120, score_points=25,
        evaluate=_eval_unusual_reason_code,
    ),

    # ── Asset Classification Rules (Sprint 8) ────────────────────
    Rule(
        id="NEW_OUI_PREFIX", name="New Vendor OUI Detected",
        description="Previously unseen OUI prefix appeared — new device vendor in environment",
        category=RuleCategory.ANOMALY, severity=Severity.LOW,
        cooldown_sec=600, score_points=5,
        evaluate=_eval_new_oui_prefix,
    ),

    Rule(
        id="UNAUTHORIZED", name="Unauthorized Device",
        description="New device not in authorized list — informational only, does not contribute to risk score",
        category=RuleCategory.ANOMALY, severity=Severity.LOW,
        cooldown_sec=300, score_points=0,
        evaluate=_eval_unauthorized_device,
    ),

    # Policy violations
    Rule(
        id="OPEN_NETWORK", name="Open Network Detected",
        description="Unencrypted network in monitored area",
        category=RuleCategory.POLICY, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=10,
        evaluate=_eval_open_network,
    ),
    Rule(
        id="WEP_NETWORK", name="WEP Network Detected",
        description="WEP-encrypted network (trivially crackable)",
        category=RuleCategory.POLICY, severity=Severity.HIGH,
        cooldown_sec=300, score_points=15,
        evaluate=_eval_wep_network,
    ),

    # Chain detection
    Rule(
        id="CHAIN_CORRELATION", name="Timing Chain Correlation",
        description="Device is part of a timing-correlated exfil chain",
        category=RuleCategory.CHAIN, severity=Severity.CRITICAL,
        cooldown_sec=60, score_points=30,
        evaluate=_eval_chain_correlation,
    ),
    Rule(
        id="P2P_ACTIVITY", name="WiFi Direct P2P Activity",
        description="Device in P2P sessions with multiple peers",
        category=RuleCategory.CHAIN, severity=Severity.HIGH,
        cooldown_sec=120, score_points=20,
        evaluate=_eval_p2p_activity,
    ),
    Rule(
        id="ROGUE_MESH", name="Rogue WiFi 6 Mesh Network",
        description="Convergence of indicators suggesting a hidden rogue mesh (dynamic severity)",
        category=RuleCategory.CHAIN, severity=Severity.MEDIUM,
        cooldown_sec=120, score_points=15,
        evaluate=_eval_rogue_mesh,
    ),

    # Shared probe SSID
    Rule(
        id="SHARED_PROBE_SSID", name="Shared Probe for Unknown SSID",
        description="Multiple devices probing for same non-existent SSID",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=120, score_points=25,
        evaluate=_eval_shared_probe_ssid,
    ),

    # Unassociated data device
    Rule(
        id="UNASSOCIATED_DATA", name="Unassociated Data Device",
        description="Device sending data without associating to any known AP",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=15,
        evaluate=_eval_unassociated_data,
    ),

    # AirSnitch Client Isolation Bypass Detection
    Rule(
        id="GTK_ABUSE", name="GTK Abuse (Client Isolation Bypass)",
        description="Attacker using GTK to inject broadcast frames bypassing AP client isolation",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=120, score_points=25,
        evaluate=_eval_gtk_abuse,
    ),
    Rule(
        id="PORT_STEALING", name="Port Stealing Attack",
        description="Same MAC on multiple BSSIDs with rapid frame bursts — CAM table poisoning",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=30, score_points=25,
        evaluate=_eval_port_stealing,
    ),
    Rule(
        id="GATEWAY_BOUNCE", name="Gateway Bounce Attack",
        description="Correlated ToDS/FromDS frame pairs through gateway — L3 client isolation bypass",
        category=RuleCategory.ATTACK, severity=Severity.MEDIUM,
        cooldown_sec=60, score_points=20,
        evaluate=_eval_gateway_bounce,
    ),
    Rule(
        id="BROADCAST_REFLECTION", name="Broadcast Reflection Attack",
        description="Client sending broadcast-dest data frames (ToDS=1, addr3=broadcast) at high rate",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=30, score_points=30,
        evaluate=_eval_broadcast_reflection,
    ),
    Rule(
        id="MAC_SPOOFING", name="MAC Address Spoofing",
        description="Sequence number anomalies and RSSI jumps indicate two devices sharing one MAC",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=60, score_points=25,
        evaluate=_eval_mac_spoofing,
    ),
    Rule(
        id="MESH_BEACON", name="Unauthorized Mesh Network",
        description="802.11s mesh beacons (IE 113/114) or mesh action frames from unauthorized device",
        category=RuleCategory.CHAIN, severity=Severity.HIGH,
        cooldown_sec=120, score_points=30,
        evaluate=_eval_mesh_beacon,
    ),
    Rule(
        id="EXTERNAL_MESH", name="External Mesh Network Detected",
        description="Neighbor mesh network (same SSID + OUI, all unauthorized, unknown SSID) in airspace",
        category=RuleCategory.CHAIN, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=10,
        evaluate=_eval_external_mesh,
    ),
    Rule(
        id="SUSPICIOUS_MESH", name="Suspicious Mesh Network Detected",
        description="Mesh network using authorized SSID but all nodes unauthorized — potential evil twin mesh",
        category=RuleCategory.CHAIN, severity=Severity.HIGH,
        cooldown_sec=120, score_points=40,
        evaluate=_eval_suspicious_mesh,
    ),

    # CLOCK_SKEW_MISMATCH removed — now a signal in EVIL_TWIN confidence scorer.

    # MAC De-Randomization Cluster
    Rule(
        id="MAC_DERAND_CLUSTER", name="MAC De-Randomization Cluster",
        description="Multiple randomized MACs linked to same physical device via fingerprint + SN continuity",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=15,
        evaluate=_eval_mac_derand_cluster,
    ),

    # Trigger Frame Anomaly
    Rule(
        id="TRIGGER_ANOMALY", name="Trigger Frame Anomaly",
        description="Unusual WiFi 6 trigger frame patterns indicating rogue AP or attack tool",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=60, score_points=20,
        evaluate=_eval_trigger_anomaly,
    ),

    # Covert Channel Detection — research-quality, requires all 3 indicators
    Rule(
        id="COVERT_CHANNEL", name="Covert Channel Detected",
        description="All three indicators present: beacon timing anomaly + SN gap pattern + NAV abuse (research-quality)",
        category=RuleCategory.EXFILTRATION, severity=Severity.HIGH,
        cooldown_sec=300, score_points=20,
        evaluate=_eval_covert_channel,
    ),

    # Beacon Hash Change
    Rule(
        id="BEACON_HASH_CHANGE", name="Beacon Content Changed",
        description="AP beacon element hash changed from baseline — possible replacement or compromise",
        category=RuleCategory.ROGUE_AP, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=10,
        evaluate=_eval_beacon_hash_change,
    ),

    # BLE rules
    Rule(
        id="BLE_RSSI_ANOMALY", name="BLE RSSI Anomaly",
        description="BLE device with rapidly changing signal strength",
        category=RuleCategory.BLE, severity=Severity.MEDIUM,
        cooldown_sec=60, score_points=10,
        evaluate=_eval_ble_rssi_anomaly,
    ),
    # BLE_MAC_RANDOM removed — every modern phone uses BLE MAC randomization; pure noise.
    Rule(
        id="BLE_PROXIMITY_ALERT", name="Known BLE Device in Proximity",
        description="Resolved BLE identity entered close range (btrpa distance estimation)",
        category=RuleCategory.BLE, severity=Severity.MEDIUM,
        cooldown_sec=60, score_points=10,
        evaluate=_eval_ble_proximity_alert,
    ),
    Rule(
        id="BLE_WIFI_CORRELATION", name="BLE Identity Near WiFi Threat",
        description="Resolved BLE device detected near active evil twin or rogue AP",
        category=RuleCategory.BLE, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=45,
        evaluate=_eval_ble_wifi_correlation,
    ),
    Rule(
        id="FINDMY_TRACKER", name="Apple Find My / OpenHaystack Tracker",
        description="BLE device broadcasting Apple Offline Finding payload — AirTag, OpenHaystack clone, or DIY tracker",
        category=RuleCategory.BLE, severity=Severity.HIGH,
        cooldown_sec=300, score_points=25,
        evaluate=_eval_findmy_tracker,
    ),

    # Behavioral signatures
    Rule(
        id="BEHAVIORAL_ANOMALY", name="Behavioral Anomaly Detected",
        description="Device exhibits suspicious temporal behavior pattern (casing, loitering, cadence shift, erratic RSSI, shadow network)",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=300, score_points=30,
        evaluate=_eval_behavioral,
    ),

    # Threat tool signatures
    Rule(
        id="WIFI_PINEAPPLE", name="WiFi Pineapple Detected",
        description="Hak5 WiFi Pineapple or similar karma/PineAP attack platform",
        category=RuleCategory.ROGUE_AP, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=50,
        evaluate=_eval_pineapple,
    ),
    Rule(
        id="FLIPPER_WIFI", name="Flipper Zero WiFi Activity",
        description="ESP32-based attack tool with suspicious behavior",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=120, score_points=35,
        evaluate=_eval_flipper,
    ),
    Rule(
        id="EVIL_TWIN_TOOL", name="Evil Twin Attack Tooling",
        description="Automated evil twin attack infrastructure detected (hostapd-mana, wifiphisher)",
        category=RuleCategory.ROGUE_AP, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=50,
        evaluate=_eval_evil_twin_tool,
    ),
    Rule(
        id="ROGUE_USB_ADAPTER", name="Rogue USB WiFi Implant",
        description="Possible O.MG cable or USB WiFi implant (close-range, data-only, Espressif/Realtek)",
        category=RuleCategory.ANOMALY, severity=Severity.HIGH,
        cooldown_sec=300, score_points=40,
        evaluate=_eval_rogue_adapter,
    ),
    Rule(
        id="DEAUTH_TOOL", name="Deauthentication Tool Active",
        description="Dedicated deauth tool flooding the airspace",
        category=RuleCategory.ATTACK, severity=Severity.CRITICAL,
        cooldown_sec=60, score_points=50,
        evaluate=_eval_deauth_tool,
    ),

    # ── New rules: protocol downgrade / emerging attacks ────────────
    Rule(
        id="WPA3_DOWNGRADE", name="WPA3 Downgrade Attack",
        description="AP in baseline advertised WPA3/SAE but now seen with WPA2-only — "
                    "Dragonblood transition-mode downgrade (CVE-2019-9494 family)",
        category=RuleCategory.ATTACK, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=50,
        evaluate=_eval_wpa3_downgrade,
    ),
    Rule(
        id="SSID_CONFUSION", name="SSID Confusion (CVE-2023-52424)",
        description="Client migrated between SSIDs sharing credentials without deauth — "
                    "potential SSID confusion MitM (Vanhoef, WiSec 2024)",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=300, score_points=35,
        evaluate=_eval_ssid_confusion,
    ),
    Rule(
        id="BLE_ADV_FLOOD", name="BLE Advertising Flood / Notification Spam",
        description="Massive surge of BLE advertisements — Flipper Zero notification spam "
                    "or BLE DoS (DEF CON 31, BlueDoS SECRYPT 2024)",
        category=RuleCategory.BLE, severity=Severity.HIGH,
        cooldown_sec=60, score_points=25,
        evaluate=_eval_ble_adv_flood,
    ),
]


# ═══════════════════════════════════════════════════════════════════
#  Rules Engine
# ═══════════════════════════════════════════════════════════════════

class RulesEngine:
    """
    Evaluates all enabled rules against a device and generates alerts.
    Thread-safe — call evaluate_device() from any thread.
    """

    def __init__(self, rules: Optional[List[Rule]] = None):
        self.rules = {r.id: r for r in (rules or DEFAULT_RULES)}
        self._stats = defaultdict(int)
        logger.debug(f"Rules engine initialized with {len(self.rules)} rules "
                      f"({sum(1 for r in self.rules.values() if r.enabled)} enabled)")

    def evaluate_device(self, bssid: str, context: Optional[dict] = None) -> List[dict]:
        """
        Run all enabled rules against a device.
        Returns list of triggered rule results with details.
        """
        ctx = context or {}
        triggered = []

        with state.lock:
            dev = state.device_history.get(bssid)

        for rule in self.rules.values():
            if not rule.enabled:
                continue
            if not rule.can_fire(bssid):
                continue
            if rule.evaluate is None:
                continue

            try:
                fired, details = rule.evaluate(bssid, dev, ctx)
            except Exception as e:
                logger.debug(f"Rule {rule.id} error for {bssid}: {e}")
                continue

            if fired:
                rule.mark_fired(bssid)
                self._stats[rule.id] += 1

                result = {
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "category": rule.category.value,
                    "severity": rule.severity.value,
                    "score_points": rule.score_points,
                    "details": details,
                    "bssid": bssid,
                    "timestamp": time.time(),
                }
                triggered.append(result)

                # ── Alert dedup: absorb duplicates within 5-min window ──
                is_new = alert_dedup.record(
                    rule.id, bssid, rule.severity.value, details)
                if not is_new:
                    # Absorbed into existing group — skip emitting individual alert
                    logger.debug(f"RULE {rule.id} [{rule.severity.value}] {bssid}: deduped")
                    continue

                alert = AlertRecord(
                    timestamp=time.time(),
                    bssid=bssid,
                    anomaly_type=rule.id,
                    severity=rule.severity.value,
                    details=f"[{rule.name}] {details}",
                    channel=state.current_channel,
                )
                # ── FIX: Use put_nowait to prevent blocking packet handler thread ──
                try:
                    state.alert_queue.put_nowait(alert)
                except queue.Full:
                    state._alert_queue_full_count += 1
                    if state._alert_queue_full_count <= 1 or state._alert_queue_full_count % 100 == 0:
                        logger.warning("Alert queue full (rule %s, dropped %d so far)",
                                       rule.id, state._alert_queue_full_count)
                    try:
                        state.alert_queue.get_nowait()
                        state.alert_queue.put_nowait(alert)
                    except queue.Empty as e:
                        logger.debug(f"Failed to dequeue and requeue alert: {e}")

                logger.debug(f"RULE {rule.id} [{rule.severity.value}] {bssid}: {details}")

        return triggered

    def evaluate_all_devices(self) -> List[dict]:
        """Run rules against all tracked devices."""
        all_triggered = []

        # Snapshot all device data in a single lock acquisition to reduce contention
        with state.lock:
            snapshot = [
                (bssid, dev) for bssid, dev in state.device_history.items()
                if not bssid.startswith("deauth_")
            ]

        for bssid, dev in snapshot:
            # FIX #3: fall back to dev.ssids if ssids_probed is empty
            # so AP-broadcast SSIDs still feed EVIL_TWIN, OPEN_NETWORK, etc.
            ssid = ""
            if hasattr(dev, 'ssids_probed') and dev.ssids_probed:
                ssid = next(iter(dev.ssids_probed))
            elif hasattr(dev, 'ssids') and dev.ssids:
                ssid = next(iter(dev.ssids))

            ctx = {
                "ssid": ssid,
                "security": getattr(dev, 'security', 'OPEN'),
                "vendor": getattr(dev, 'vendor', 'Unknown'),
                "device_type": getattr(dev, 'device_type', 'WIFI'),
            }

            # Add channel info to context
            with state.lock:
                if hasattr(dev, 'channels_seen'):
                    ctx["channels_seen"] = list(dev.channels_seen)
                ctx["current_channel"] = state.current_channel

            results = self.evaluate_device(bssid, ctx)
            all_triggered.extend(results)

        return all_triggered

    def evaluation_loop(self, interval: float = 5.0):
        """
        Background thread target. Periodically evaluates all rules
        against all devices to catch slow-developing threats.
        """
        logger.debug(f"Rules evaluation loop started (interval={interval}s)")
        while not state.shutdown.is_set():
            try:
                from engines.pcap_replay import should_engines_run
                if should_engines_run():
                    triggered = self.evaluate_all_devices()
                    if triggered:
                        logger.debug(f"Periodic scan: {len(triggered)} rules triggered")
            except Exception as e:
                logger.error(f"Rules evaluation error: {e}")
            state.shutdown.wait(interval)

    # ── Rule Management ───────────────────────────────────────────

    def enable_rule(self, rule_id: str):
        if rule_id in self.rules:
            self.rules[rule_id].enabled = True
            logger.info(f"Rule {rule_id} enabled")

    def disable_rule(self, rule_id: str):
        if rule_id in self.rules:
            self.rules[rule_id].enabled = False
            logger.info(f"Rule {rule_id} disabled")

    def set_severity(self, rule_id: str, severity: Severity):
        if rule_id in self.rules:
            self.rules[rule_id].severity = severity

    def set_cooldown(self, rule_id: str, seconds: float):
        if rule_id in self.rules:
            self.rules[rule_id].cooldown_sec = seconds

    def add_rule(self, rule: Rule):
        self.rules[rule.id] = rule
        logger.info(f"Added custom rule: {rule.id}")

    def remove_rule(self, rule_id: str):
        if rule_id in self.rules:
            del self.rules[rule_id]
            logger.info(f"Removed rule: {rule_id}")

    def get_stats(self) -> Dict[str, Any]:
        """Return rule trigger statistics."""
        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
            "trigger_counts": dict(self._stats),
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "category": r.category.value,
                    "severity": r.severity.value,
                    "enabled": r.enabled,
                    "cooldown_sec": r.cooldown_sec,
                    "score_points": r.score_points,
                    "description": r.description,
                    "triggers": self._stats.get(r.id, 0),
                }
                for r in self.rules.values()
            ],
        }

    def get_rules_status(self):
        """Alias for get_stats() - used by API route."""
        return self.get_stats()

    def toggle_rule(self, rule_id: str) -> dict:
        """Toggle a rule on/off and return its new state."""
        if rule_id not in self.rules:
            return {"error": f"Rule {rule_id} not found"}
        rule = self.rules[rule_id]
        rule.enabled = not rule.enabled
        logger.info(f"Rule {rule_id} toggled to {'enabled' if rule.enabled else 'disabled'}")
        return {"id": rule_id, "enabled": rule.enabled}

    def get_rules_by_category(self, category: RuleCategory) -> List[Rule]:
        return [r for r in self.rules.values() if r.category == category]

    def reset_cooldowns(self):
        """Reset all cooldown timers."""
        for rule in self.rules.values():
            rule.reset_cooldown()
        logger.info("All rule cooldowns reset")
