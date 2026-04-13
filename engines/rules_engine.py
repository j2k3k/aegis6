"""Aegis-6 Rule-Based Detection Engine."""

from __future__ import annotations

import time
import logging
import threading
import queue
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Any, Tuple
from enum import Enum
from collections import defaultdict

from models import AlertRecord
from state import state
from alerts.dedup import alert_dedup
from engines.pcap_replay import should_engines_run

logger = logging.getLogger(__name__)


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


@dataclass
class Rule:
    """Single detection rule."""
    id: str
    name: str
    description: str
    category: RuleCategory
    severity: Severity
    enabled: bool = True
    cooldown_sec: float = 30.0
    score_points: int = 0
    evaluate: Optional[Callable[..., Tuple[bool, str]]] = field(default=None, repr=False)
    _last_fired: Dict[str, float] = field(default_factory=dict, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def can_fire(self, bssid: str) -> bool:
        with self._lock:
            last = self._last_fired.get(bssid, 0)
        return (time.time() - last) >= self.cooldown_sec

    def try_fire(self, bssid: str) -> bool:
        """Atomically check cooldown AND mark fired. Returns True if allowed."""
        now = time.time()
        with self._lock:
            last = self._last_fired.get(bssid, 0)
            if (now - last) < self.cooldown_sec:
                return False
            self._last_fired[bssid] = now
            if len(self._last_fired) > 1000:
                stale = [k for k, t in self._last_fired.items() if now - t > self.cooldown_sec * 10]
                for k in stale:
                    del self._last_fired[k]
        return True

    def mark_fired(self, bssid: str) -> None:
        with self._lock:
            self._last_fired[bssid] = time.time()
            if len(self._last_fired) > 1000:
                now = time.time()
                stale = [k for k, t in self._last_fired.items() if now - t > self.cooldown_sec * 10]
                for k in stale:
                    del self._last_fired[k]

    def reset_cooldown(self) -> None:
        with self._lock:
            self._last_fired.clear()


# Import rule evaluators
from rules.eval_rogue import (  # noqa: E402
    _eval_evil_twin, _eval_karma_attack, _eval_hidden_ssid,
    _eval_shared_probe_ssid, _eval_beacon_hash_change,
    _eval_ie_fingerprint_mutation, _eval_ie_fingerprint_clone,
    _eval_ie_order_mismatch, _eval_mana_quiet,
)
from rules.eval_rogue_classify import _eval_rogue_classification  # noqa: E402
from rules.eval_attack import (  # noqa: E402
    _eval_deauth_flood, _eval_deauth_slow, _eval_pmkid_harvest, _eval_gtk_abuse, _eval_port_stealing,
    _eval_gateway_bounce, _eval_broadcast_reflection, _eval_mac_spoofing,
    _eval_mesh_beacon, _eval_assoc_flood, _eval_disassoc_flood,
)
from rules.eval_anomaly import (  # noqa: E402
    _eval_signal_anomaly, _eval_burst_exfil, _eval_rapid_channel_hop,
    _eval_unexpected_channel, _eval_unauthorized_device, _eval_open_network,
    _eval_wep_network, _eval_unassociated_data, _eval_distributed_burst,
    _eval_covert_channel, _eval_trigger_anomaly, _eval_mac_derand_cluster,
    _eval_multi_signal_track, _eval_probe_burst,
)
from rules.eval_mesh import (  # noqa: E402
    _eval_rogue_mesh, _eval_chain_correlation, _eval_p2p_activity,
    _eval_external_mesh, _eval_suspicious_mesh,
)
from rules.eval_smoke_signals import _eval_smoke_signals  # noqa: E402
from rules.eval_tools import (  # noqa: E402
    _eval_pineapple, _eval_flipper, _eval_evil_twin_tool,
    _eval_rogue_adapter, _eval_deauth_tool, _eval_pwnagotchi,
    _eval_esp32_marauder_enhanced, _eval_hackrf_sdr, _eval_hostapd_fingerprint,
)
from rules.eval_ble import (  # noqa: E402
    _eval_ble_rpa_resolved, _eval_ble_rssi_anomaly, _eval_findmy_tracker,
    _eval_behavioral, _eval_ble_proximity_alert, _eval_ble_wifi_correlation,
    _eval_ble_adv_flood, _eval_unwanted_tracker, _eval_ble_rssi_fingerprinting,
)
from rules.eval_network import (  # noqa: E402
    _eval_unexpected_bssid, _eval_crypto_change, _eval_network_channel_violation,
)
from rules.eval_disconnect import (  # noqa: E402
    _eval_disconnect_anomaly, _eval_unusual_reason_code,
)
from rules.eval_asset import _eval_new_oui_prefix  # noqa: E402
from rules.eval_downgrade import (  # noqa: E402
    _eval_wpa3_downgrade, _eval_ssid_confusion,
)
from rules.eval_protocol import (  # noqa: E402
    _eval_chan_switch_abuse, _eval_auth_flood, _eval_wps_bruteforce,
    _eval_krack_replay, _eval_beacon_spoof,
)
from rules.eval_eap_downgrade import (  # noqa: E402
    _eval_eap_gtc_downgrade, _eval_eap_method_mismatch,
)
from detection.mc_mitm import (  # noqa: E402
    _eval_mc_mitm_channel_anomaly, _eval_mc_mitm_bridge,
)
from engines.spectrum_anomaly import _eval_spectrum_anomaly  # noqa: E402
from rules import rule_evaluator, RULE_REGISTRY  # noqa: E402

# Wrap evaluators with error handling
_eval_assoc_flood = rule_evaluator(_eval_assoc_flood)
_eval_disassoc_flood = rule_evaluator(_eval_disassoc_flood)
_eval_rogue_classification = rule_evaluator(_eval_rogue_classification)
_eval_spectrum_anomaly = rule_evaluator(_eval_spectrum_anomaly)



def _eval_synchronized_probing(bssid: str, dev: Any, ctx: dict) -> Tuple[bool, str]:
    """Evaluate synchronized probing (temporal correlation)."""
    if not state.temporal_correlation_engine:
        return False, ""
    detections = state.temporal_correlation_engine.get_detections()
    for det in detections:
        if det.get("type") == "SYNCHRONIZED_PROBING" and det.get("timestamp", 0) > time.time() - 300:
            return True, f"Synchronized probing group detected"
    return False, ""


def _eval_periodic_pattern(bssid: str, dev: Any, ctx: dict) -> Tuple[bool, str]:
    """Evaluate periodic traffic patterns (C2 beaconing)."""
    if not state.temporal_correlation_engine:
        return False, ""
    detections = state.temporal_correlation_engine.get_detections()
    for det in detections:
        if (det.get("type") == "PERIODIC_PATTERN" and
            det.get("bssid", "").lower() == bssid.lower() and
            det.get("timestamp", 0) > time.time() - 300):
            period = det.get("period_sec", 0)
            return True, f"Periodic pattern (period={period}s) suggests C2 beaconing"
    return False, ""


def _eval_correlated_events(bssid: str, dev: Any, ctx: dict) -> Tuple[bool, str]:
    """Evaluate correlated events (deauth+beacon timing)."""
    if not state.temporal_correlation_engine:
        return False, ""
    detections = state.temporal_correlation_engine.get_detections()
    for det in detections:
        if (det.get("type") == "CORRELATED_EVENTS" and
            det.get("bssid", "").lower() == bssid.lower() and
            det.get("timestamp", 0) > time.time() - 300):
            cooccur = det.get("cooccurrences", 0)
            return True, f"Correlated events detected ({cooccur} cooccurrences)"
    return False, ""


def _eval_c2_channel(bssid: str, dev: Any, ctx: dict) -> Tuple[bool, str]:
    """Evaluate C2 channel indicators."""
    if not state.c2_detector:
        return False, ""
    detections = state.c2_detector.get_detections()
    for det in detections:
        if (det.get("bssid", "").lower() == bssid.lower() and
            det.get("timestamp", 0) > time.time() - 300):
            score = det.get("c2_score", 0)
            return True, f"C2 channel indicators (score={score})"
    return False, ""


def _eval_feature_drift(bssid: str, dev: Any, ctx: dict) -> Tuple[bool, str]:
    """Evaluate ML feature drift (evasion detection)."""
    if not state.adversarial_detector:
        return False, ""
    detections = state.adversarial_detector.get_detections()
    for det in detections:
        if (det.get("type") == "FEATURE_DRIFT_DETECTED" and
            det.get("timestamp", 0) > time.time() - 600):
            return True, "ML feature drift detected — possible evasion attempt"
    return False, ""


def _eval_gradient_masking(bssid: str, dev: Any, ctx: dict) -> Tuple[bool, str]:
    """Evaluate gradient masking detection."""
    if not state.adversarial_detector:
        return False, ""
    detections = state.adversarial_detector.get_detections()
    for det in detections:
        if (det.get("type") == "GRADIENT_MASKING_DETECTED" and
            det.get("timestamp", 0) > time.time() - 600):
            ratio = det.get("boundary_ratio", 0)
            return True, f"Gradient masking detected ({ratio:.0%} at boundary)"
    return False, ""


def _rule(rule_id: str, name: str, desc: str, cat: RuleCategory, sev: Severity,
          cooldown: float = 30.0, points: int = 0, eval_fn: Callable | None = None,
          enabled: bool = True) -> Rule:
    """Helper to create rules concisely."""
    return Rule(id=rule_id, name=name, description=desc, category=cat, severity=sev,
                enabled=enabled, cooldown_sec=cooldown, score_points=points, evaluate=eval_fn)


DEFAULT_RULES: List[Rule] = [
    _rule("BLE_RPA_RESOLVED", "BLE RPA Identity Resolved",
          "BLE device with randomized address resolved to known identity via IRK",
          RuleCategory.BLE, Severity.INFO, 300, 3, _eval_ble_rpa_resolved),
    _rule("EVIL_TWIN", "Evil Twin Detection",
          "Multi-signal confidence-scored evil twin detection (clock skew, IE structure, SN, security, RSSI, jitter)",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 20, _eval_evil_twin),
    _rule("KARMA_ATTACK", "Karma/MANA Attack",
          "AP responding to multiple unique SSIDs",
          RuleCategory.ROGUE_AP, Severity.HIGH, 60, 25, _eval_karma_attack),
    _rule("MANA_QUIET", "MANA Quiet-Mode Evil Twin",
          "AP responding to probes without beacons — quiet-mode MANA/EAPHammer attack",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 25, _eval_mana_quiet),
    _rule("HIDDEN_SSID", "Hidden SSID Broadcaster",
          "Hidden SSID broadcast — escalates when clustered",
          RuleCategory.ROGUE_AP, Severity.LOW, 120, 5, _eval_hidden_ssid),
    _rule("ROGUE_CLASSIFY", "Rogue AP Classification",
          "Categorizes unauthorized APs: neighbor, on-wire, evil-twin, or misconfigured",
          RuleCategory.ROGUE_AP, Severity.MEDIUM, 300, 15, _eval_rogue_classification),
    _rule("DEAUTH_FLOOD", "Deauthentication Flood",
          "High rate of deauth frames indicating DoS attack",
          RuleCategory.ATTACK, Severity.CRITICAL, 15, 35, _eval_deauth_flood),
    _rule("DEAUTH_SLOW", "Slow Deauthentication Attack",
          "Persistent low-rate deauth frames over extended period (EWMA-based detection for low-and-slow DoS)",
          RuleCategory.ATTACK, Severity.MEDIUM, 60, 20, _eval_deauth_slow),
    _rule("PMKID_HARVEST", "PMKID Credential Harvest",
          "Repeated EAPOL key exchanges suggesting credential capture",
          RuleCategory.ATTACK, Severity.HIGH, 60, 25, _eval_pmkid_harvest),
    _rule("KRACK_ATTACK", "KRACK Key Reinstallation Attack",
          "EAPOL msg3 retransmitted ≥5x (exceeds max vendor retry of 4) — CVE-2017-13077",
          RuleCategory.ATTACK, Severity.HIGH, 120, 20, _eval_krack_replay),
    _rule("REASSOC_FLOOD", "Reassociation Flood",
          "≥20 reassoc requests in 10s to single AP — handler-emitted, not rules-engine-evaluated",
          RuleCategory.ATTACK, Severity.HIGH, 30, 20),
    _rule("ASSOC_FLOOD", "Association Flood",
          "High rate of association requests — DoS or AP table exhaustion",
          RuleCategory.ATTACK, Severity.HIGH, 15, 30, _eval_assoc_flood),
    _rule("DISASSOC_FLOOD", "Disassociation Flood",
          "High rate of disassociation frames — DoS attack variant",
          RuleCategory.ATTACK, Severity.CRITICAL, 15, 35, _eval_disassoc_flood),
    _rule("BURST_EXFIL", "Burst Data Exfiltration",
          "High-entropy burst traffic from single device",
          RuleCategory.EXFILTRATION, Severity.HIGH, 30, 20, _eval_burst_exfil),
    _rule("DISTRIBUTED_BURST", "Distributed Burst Exfil",
          "Coordinated burst traffic across 4+ devices (tuned for mesh environments)",
          RuleCategory.EXFILTRATION, Severity.HIGH, 60, 30, _eval_distributed_burst),
    _rule("SIGNAL_ANOMALY", "Signal Strength Anomaly",
          "Sudden RSSI variance suggesting spoofing or movement",
          RuleCategory.ANOMALY, Severity.MEDIUM, 60, 10, _eval_signal_anomaly),
    _rule("RAPID_CHANNEL_HOP", "Rapid Channel Hopping",
          "Device switching channels rapidly — potential scanner",
          RuleCategory.ANOMALY, Severity.MEDIUM, 60, 15, _eval_rapid_channel_hop),
    _rule("UNEXPECTED_CHANNEL", "Unexpected Channel",
          "SSID observed on a channel not in its baseline",
          RuleCategory.ANOMALY, Severity.HIGH, 120, 20, _eval_unexpected_channel),
    _rule("MULTI_SIGNAL_TRACK", "Multiple Signal Tracks",
          "BSSID has 2+ distinct RSSI clusters — possible evil twin or co-channel spoofing",
          RuleCategory.ANOMALY, Severity.HIGH, 180, 25, _eval_multi_signal_track),
    _rule("SPECTRUM_ANOMALY", "Spectrum Anomaly",
          "RF spectrum anomaly detected (noise spike, signal degradation, beacon loss) — possible jamming",
          RuleCategory.ANOMALY, Severity.HIGH, 60, 25, _eval_spectrum_anomaly),
    _rule("UNEXPECTED_BSSID", "Unexpected BSSID on Monitored Network",
          "BSSID advertises a monitored SSID but is not in the expected list",
          RuleCategory.ANOMALY, Severity.HIGH, 300, 30, _eval_unexpected_bssid),
    _rule("CRYPTO_CHANGE", "Crypto Change on Monitored Network",
          "Monitored network encryption type changed from expected",
          RuleCategory.ANOMALY, Severity.CRITICAL, 120, 35, _eval_crypto_change),
    _rule("NETWORK_CHANNEL_VIOLATION", "Monitored Network Channel Violation",
          "Monitored SSID observed on a channel not in its expected list",
          RuleCategory.ANOMALY, Severity.MEDIUM, 120, 15, _eval_network_channel_violation),
    _rule("DISCONNECT_ANOMALY", "Disconnect Rate Anomaly",
          "Deauth/disassoc rate exceeds 3-sigma above per-BSSID baseline (adaptive, not fixed threshold)",
          RuleCategory.ATTACK, Severity.HIGH, 60, 30, _eval_disconnect_anomaly),
    _rule("UNUSUAL_REASON_CODE", "Suspicious Disconnect Reason Codes",
          "High ratio of class 2/3 reason codes (6/7) — commonly injected by deauth attack tools",
          RuleCategory.ATTACK, Severity.HIGH, 120, 25, _eval_unusual_reason_code),
    _rule("NEW_OUI_PREFIX", "New Vendor OUI Detected",
          "Previously unseen OUI prefix appeared — new device vendor in environment",
          RuleCategory.ANOMALY, Severity.LOW, 600, 5, _eval_new_oui_prefix),
    _rule("UNAUTHORIZED", "Unauthorized Device",
          "New device not in authorized list — informational only, does not contribute to risk score",
          RuleCategory.ANOMALY, Severity.LOW, 300, 0, _eval_unauthorized_device),
    _rule("OPEN_NETWORK", "Open Network Detected",
          "Unencrypted network in monitored area",
          RuleCategory.POLICY, Severity.MEDIUM, 300, 10, _eval_open_network),
    _rule("WEP_NETWORK", "WEP Network Detected",
          "WEP-encrypted network (trivially crackable)",
          RuleCategory.POLICY, Severity.HIGH, 300, 15, _eval_wep_network),
    _rule("CHAIN_CORRELATION", "Timing Chain Correlation",
          "Device is part of a timing-correlated exfil chain",
          RuleCategory.CHAIN, Severity.CRITICAL, 60, 30, _eval_chain_correlation),
    _rule("P2P_ACTIVITY", "WiFi Direct P2P Activity",
          "Device in P2P sessions with multiple peers",
          RuleCategory.CHAIN, Severity.HIGH, 120, 20, _eval_p2p_activity),
    _rule("ROGUE_MESH", "Rogue WiFi 6 Mesh Network",
          "Convergence of indicators suggesting a hidden rogue mesh (dynamic severity)",
          RuleCategory.CHAIN, Severity.MEDIUM, 120, 15, _eval_rogue_mesh),
    _rule("SHARED_PROBE_SSID", "Shared Probe for Unknown SSID",
          "Multiple devices probing for same non-existent SSID",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 25, _eval_shared_probe_ssid),
    _rule("UNASSOCIATED_DATA", "Unassociated Data Device",
          "Device sending data without associating to any known AP",
          RuleCategory.ANOMALY, Severity.MEDIUM, 300, 15, _eval_unassociated_data),
    _rule("GTK_ABUSE", "GTK Abuse (Client Isolation Bypass)",
          "Attacker using GTK to inject broadcast frames bypassing AP client isolation",
          RuleCategory.ATTACK, Severity.HIGH, 120, 25, _eval_gtk_abuse),
    _rule("PORT_STEALING", "Port Stealing Attack",
          "Same MAC on multiple BSSIDs with rapid frame bursts — CAM table poisoning",
          RuleCategory.ATTACK, Severity.HIGH, 30, 25, _eval_port_stealing),
    _rule("GATEWAY_BOUNCE", "Gateway Bounce Attack",
          "Correlated ToDS/FromDS frame pairs through gateway — L3 client isolation bypass",
          RuleCategory.ATTACK, Severity.MEDIUM, 60, 20, _eval_gateway_bounce),
    _rule("BROADCAST_REFLECTION", "Broadcast Reflection Attack",
          "Client sending broadcast-dest data frames (ToDS=1, addr3=broadcast) at high rate",
          RuleCategory.ATTACK, Severity.HIGH, 30, 30, _eval_broadcast_reflection),
    _rule("MAC_SPOOFING", "MAC Address Spoofing",
          "Sequence number anomalies and RSSI jumps indicate two devices sharing one MAC",
          RuleCategory.ATTACK, Severity.HIGH, 60, 25, _eval_mac_spoofing),
    _rule("MESH_BEACON", "Unauthorized Mesh Network",
          "802.11s mesh beacons (IE 113/114) or mesh action frames from unauthorized device",
          RuleCategory.CHAIN, Severity.HIGH, 120, 30, _eval_mesh_beacon),
    _rule("EXTERNAL_MESH", "External Mesh Network Detected",
          "Neighbor mesh network (same SSID + OUI, all unauthorized, unknown SSID) in airspace",
          RuleCategory.CHAIN, Severity.MEDIUM, 300, 10, _eval_external_mesh),
    _rule("SUSPICIOUS_MESH", "Suspicious Mesh Network Detected",
          "Mesh network using authorized SSID but all nodes unauthorized — potential evil twin mesh",
          RuleCategory.CHAIN, Severity.HIGH, 120, 40, _eval_suspicious_mesh),
    _rule("SMOKE_SIGNALS", "Covert Mesh Network (Smoke Signals)",
          "LAA-MAC mesh-lite deployment: locally-administered MACs hiding OUI, keyed hex SSIDs, "
          "vendor IE cohort, split AP/STA addresses — evasion-resistant mesh detection",
          RuleCategory.CHAIN, Severity.HIGH, 120, 35, _eval_smoke_signals),
    _rule("MAC_DERAND_CLUSTER", "MAC De-Randomization Cluster",
          "Multiple randomized MACs linked to same physical device via fingerprint + SN continuity",
          RuleCategory.ANOMALY, Severity.MEDIUM, 300, 15, _eval_mac_derand_cluster),
    _rule("PROBE_BURST", "Probe Request Burst",
          "Device sending rapid burst of probe requests across many SSIDs — reconnaissance tool behavior",
          RuleCategory.ANOMALY, Severity.HIGH, 120, 20, _eval_probe_burst),
    _rule("TRIGGER_ANOMALY", "Trigger Frame Anomaly",
          "Unusual WiFi 6 trigger frame patterns indicating rogue AP or attack tool",
          RuleCategory.ROGUE_AP, Severity.HIGH, 60, 20, _eval_trigger_anomaly),
    _rule("COVERT_CHANNEL", "Covert Channel Detected",
          "All three indicators present: beacon timing anomaly + SN gap pattern + NAV abuse (research-quality)",
          RuleCategory.EXFILTRATION, Severity.HIGH, 300, 20, _eval_covert_channel),
    _rule("BEACON_HASH_CHANGE", "Beacon Content Changed",
          "AP beacon element hash changed from baseline — possible replacement or compromise",
          RuleCategory.ROGUE_AP, Severity.MEDIUM, 300, 10, _eval_beacon_hash_change),
    _rule("IE_FINGERPRINT_MUTATION", "IE Fingerprint Mutation",
          "AP beacon IE structure changed from baseline — indicates software AP or attack",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 18, _eval_ie_fingerprint_mutation),
    _rule("IE_FINGERPRINT_CLONE", "IE Fingerprint Clone Detected",
          "Two BSSIDs with identical IE fingerprint but different clock skew — hardware clone detected",
          RuleCategory.ROGUE_AP, Severity.CRITICAL, 120, 40, _eval_ie_fingerprint_clone),
    _rule("IE_ORDER_MISMATCH", "IE Order Mismatch",
          "Same-SSID BSSIDs have divergent IE ordering — different firmware/software stack",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 25, _eval_ie_order_mismatch),
    _rule("BLE_RSSI_ANOMALY", "BLE RSSI Anomaly",
          "BLE device with rapidly changing signal strength",
          RuleCategory.BLE, Severity.MEDIUM, 60, 10, _eval_ble_rssi_anomaly),
    _rule("BLE_PROXIMITY_ALERT", "Known BLE Device in Proximity",
          "Resolved BLE identity entered close range (btrpa distance estimation)",
          RuleCategory.BLE, Severity.MEDIUM, 60, 10, _eval_ble_proximity_alert),
    _rule("BLE_WIFI_CORRELATION", "BLE Identity Near WiFi Threat",
          "Resolved BLE device detected near active evil twin or rogue AP",
          RuleCategory.BLE, Severity.CRITICAL, 120, 45, _eval_ble_wifi_correlation),
    _rule("FINDMY_TRACKER", "Apple Find My / OpenHaystack Tracker",
          "BLE device broadcasting Apple Offline Finding payload — AirTag, OpenHaystack clone, or DIY tracker",
          RuleCategory.BLE, Severity.HIGH, 300, 25, _eval_findmy_tracker),
    _rule("BLE_UNWANTED_TRACKER", "Multi-Ecosystem BLE Tracker Detection",
          "Detects unwanted BLE trackers: Samsung SmartTag, Tile, Apple Find My, and generic proximity trackers (Task 2)",
          RuleCategory.BLE, Severity.HIGH, 300, 30, _eval_unwanted_tracker),
    _rule("BLE_RSSI_FINGERPRINT", "BLE RSSI Profile Anomaly",
          "BLE device exhibits proximity/location/signal anomalies: close range, sudden jumps, location changes (Task 4)",
          RuleCategory.BLE, Severity.MEDIUM, 60, 15, _eval_ble_rssi_fingerprinting),
    _rule("BEHAVIORAL_ANOMALY", "Behavioral Anomaly Detected",
          "Device exhibits suspicious temporal behavior pattern (casing, loitering, cadence shift, erratic RSSI, shadow network)",
          RuleCategory.ANOMALY, Severity.HIGH, 300, 30, _eval_behavioral),
    _rule("WIFI_PINEAPPLE", "WiFi Pineapple Detected",
          "Hak5 WiFi Pineapple or similar karma/PineAP attack platform",
          RuleCategory.ROGUE_AP, Severity.CRITICAL, 120, 50, _eval_pineapple),
    _rule("FLIPPER_WIFI", "Flipper Zero WiFi Activity",
          "ESP32-based attack tool with suspicious behavior",
          RuleCategory.ANOMALY, Severity.HIGH, 120, 35, _eval_flipper),
    _rule("EVIL_TWIN_TOOL", "Evil Twin Attack Tooling",
          "Automated evil twin attack infrastructure detected (hostapd-mana, wifiphisher)",
          RuleCategory.ROGUE_AP, Severity.CRITICAL, 120, 50, _eval_evil_twin_tool),
    _rule("ROGUE_USB_ADAPTER", "Rogue USB WiFi Implant",
          "Possible O.MG cable or USB WiFi implant (close-range, data-only, Espressif/Realtek)",
          RuleCategory.ANOMALY, Severity.HIGH, 300, 40, _eval_rogue_adapter),
    _rule("DEAUTH_TOOL", "Deauthentication Tool Active",
          "Dedicated deauth tool flooding the airspace",
          RuleCategory.ATTACK, Severity.CRITICAL, 60, 50, _eval_deauth_tool),
    _rule("PWNAGOTCHI", "Pwnagotchi AI WIDS Detected",
          "Raspberry Pi Zero running bettercap + AI (regular deauth intervals, probe patterns, monitor-mode behavior)",
          RuleCategory.ANOMALY, Severity.HIGH, 120, 45, _eval_pwnagotchi),
    _rule("ESP32_MARAUDER", "ESP32 Marauder Firmware Active",
          "Marauder attack firmware (beacon spam 100+ SSIDs/60s, concurrent deauth+beacon, AP scanner behavior)",
          RuleCategory.ATTACK, Severity.CRITICAL, 60, 50, _eval_esp32_marauder_enhanced),
    _rule("HACKRF_SDR", "HackRF / SDR Detected",
          "Software-defined radio characteristics (near-zero clock skew <1.5 PPM, sub-microsecond timing precision, abnormal beacon intervals)",
          RuleCategory.ANOMALY, Severity.HIGH, 180, 40, _eval_hackrf_sdr),
    _rule("HOSTAPD_FINGERPRINT", "hostapd Evil Twin Detected",
          "Open-source AP fingerprint (sequence number resets, beacon jitter from OS scheduling, missing vendor IEs, timing loops)",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 40, _eval_hostapd_fingerprint),
    _rule("WPA3_DOWNGRADE", "WPA3 Downgrade Attack",
          "AP in baseline advertised WPA3/SAE but now seen with WPA2-only — Dragonblood transition-mode downgrade (CVE-2019-9494 family)",
          RuleCategory.ATTACK, Severity.CRITICAL, 120, 50, _eval_wpa3_downgrade),
    _rule("SSID_CONFUSION", "SSID Confusion (CVE-2023-52424)",
          "Client migrated between SSIDs sharing credentials without deauth — potential SSID confusion MitM (Vanhoef, WiSec 2024)",
          RuleCategory.ATTACK, Severity.HIGH, 300, 35, _eval_ssid_confusion),
    _rule("BLE_ADV_FLOOD", "BLE Advertising Flood / Notification Spam",
          "Massive surge of BLE advertisements — Flipper Zero notification spam or BLE DoS (DEF CON 31, BlueDoS SECRYPT 2024)",
          RuleCategory.BLE, Severity.HIGH, 60, 25, _eval_ble_adv_flood),
    _rule("CHAN_SWITCH_ABUSE", "Forged Channel Switch Announcement",
          "Unauthorized source sending Channel Switch Announcement frames — MC-MitM setup (Vanhoef 2023)",
          RuleCategory.ATTACK, Severity.CRITICAL, 60, 45, _eval_chan_switch_abuse),
    _rule("AUTH_FLOOD", "Authentication Frame Flood",
          "High rate of auth frames — AP table exhaustion DoS (mdk4/wifijammer)",
          RuleCategory.ATTACK, Severity.HIGH, 15, 30, _eval_auth_flood),
    _rule("WPS_BRUTEFORCE", "WPS PIN Brute-Force",
          "Rapid WPS authentication attempts — Reaver/Bully/PixieWPS attack",
          RuleCategory.ATTACK, Severity.CRITICAL, 60, 40, _eval_wps_bruteforce),
    _rule("BEACON_SPOOF", "Beacon Frame Injection",
          "Forged beacons from second transmitter on same BSSID — RSSI variance + rate anomaly (WiSec 2020)",
          RuleCategory.ROGUE_AP, Severity.HIGH, 120, 30, _eval_beacon_spoof),
    _rule("SYNCHRONIZED_PROBING", "Synchronized Device Probing",
          "Multiple devices probing in lockstep — scripted attack (T8)",
          RuleCategory.ATTACK, Severity.HIGH, 300, 25, _eval_synchronized_probing),
    _rule("PERIODIC_PATTERN", "Periodic Traffic Pattern",
          "Device exhibits periodic traffic pattern (C2 beaconing intervals)",
          RuleCategory.EXFILTRATION, Severity.MEDIUM, 300, 20, _eval_periodic_pattern),
    _rule("CORRELATED_EVENTS", "Correlated Frame Events",
          "Deauth and beacon events consistently co-occur (T8)",
          RuleCategory.ATTACK, Severity.MEDIUM, 300, 15, _eval_correlated_events),
    _rule("C2_CHANNEL", "C2 Channel Detected",
          "Device traffic consistent with command-and-control channel (T17)",
          RuleCategory.EXFILTRATION, Severity.HIGH, 600, 30, _eval_c2_channel),
    _rule("FEATURE_DRIFT", "ML Feature Distribution Drift",
          "Feature distribution shifted significantly — evasion attempt (T25)",
          RuleCategory.ANOMALY, Severity.MEDIUM, 600, 15, _eval_feature_drift, enabled=False),
    _rule("GRADIENT_MASKING", "Gradient Masking / Boundary Probing",
          "Devices consistently score at ML decision boundary (T25)",
          RuleCategory.ANOMALY, Severity.MEDIUM, 600, 15, _eval_gradient_masking, enabled=False),
    # T17: EAP Downgrade Detection
    _rule("EAP_GTC_DOWNGRADE", "EAP-GTC Credential Downgrade",
          "Evil twin proposing EAP-GTC to harvest plaintext credentials (hostapd-wpe/EAPHammer)",
          RuleCategory.ATTACK, Severity.CRITICAL, 120, 45, _eval_eap_gtc_downgrade),
    _rule("EAP_METHOD_MISMATCH", "EAP Method Mismatch",
          "Rogue RADIUS proposing inconsistent EAP methods — strong and weak from same BSSID",
          RuleCategory.ATTACK, Severity.HIGH, 300, 30, _eval_eap_method_mismatch),
    # T25: MC-MitM Detection (Single-Pi)
    _rule("MC_MITM_CHANNEL", "MC-MitM Channel Anomaly",
          "BSSID on unexpected channel without CSA — MC-MitM setup (Thankappan 2024)",
          RuleCategory.ATTACK, Severity.CRITICAL, 120, 40, _eval_mc_mitm_channel_anomaly),
    _rule("MC_MITM_BRIDGE", "MC-MitM Bridge Detection",
          "BSSID on multiple channels with high RSSI variance — different transmitters (Thankappan 2024)",
          RuleCategory.ATTACK, Severity.HIGH, 300, 35, _eval_mc_mitm_bridge),
]


class RulesEngine:
    """Evaluates all enabled rules against a device and generates alerts.

    Merges rules from three sources (later entries override earlier):
      1. DEFAULT_RULES (the hardcoded list above)
      2. @rule()-decorated functions from RULE_REGISTRY
      3. Optional ``rules`` parameter (for testing)
    """

    def __init__(self, rules: Optional[List[Rule]] = None):
        if rules is not None:
            self.rules = {r.id: r for r in rules}
        else:
            self.rules = {r.id: r for r in DEFAULT_RULES}
            # Merge @rule()-decorated functions from the registry
            self._merge_registry_rules()
        self._stats: dict[str, int] = defaultdict(int)
        enabled_count = sum(1 for r in self.rules.values() if r.enabled)
        registry_count = len(RULE_REGISTRY)
        if registry_count:
            logger.debug(f"Rules engine: {len(self.rules)} rules ({enabled_count} enabled, "
                         f"{registry_count} from @rule registry)")
        else:
            logger.debug(f"Rules engine initialized with {len(self.rules)} rules ({enabled_count} enabled)")

    def _merge_registry_rules(self):
        """Merge @rule()-decorated functions into self.rules."""
        for rule_id, meta in RULE_REGISTRY.items():
            if rule_id in self.rules:
                continue  # DEFAULT_RULES takes precedence (explicit > auto)
            try:
                cat = RuleCategory[meta["category"]]
                sev = Severity[meta["severity"]]
            except KeyError:
                logger.warning(f"@rule {rule_id}: unknown category/severity, skipping")
                continue
            self.rules[rule_id] = Rule(
                id=rule_id, name=meta["name"], description=meta["description"],
                category=cat, severity=sev,
                cooldown_sec=meta["cooldown"], score_points=meta["points"],
                evaluate=meta["evaluate"],
            )

    def evaluate_device(self, bssid: str, context: Optional[dict] = None) -> List[dict]:
        """Run all enabled rules against a device. Returns list of triggered results."""
        ctx = context or {}
        triggered = []

        with state.lock:
            dev = state.device_history.get(bssid)

        for rule in self.rules.values():
            if not rule.enabled or not rule.can_fire(bssid) or rule.evaluate is None:
                continue

            try:
                fired, details = rule.evaluate(bssid, dev, ctx)
            except Exception as e:
                logger.debug(f"Rule {rule.id} error for {bssid}: {e}")
                continue

            if not fired:
                continue

            # Atomic cooldown gate: re-check + mark in one lock acquisition
            # to prevent double-fire from concurrent workers
            if not rule.try_fire(bssid):
                continue
            self._stats[rule.id] += 1
            triggered.append({
                "rule_id": rule.id, "rule_name": rule.name,
                "category": rule.category.value, "severity": rule.severity.value,
                "score_points": rule.score_points, "details": details,
                "bssid": bssid, "timestamp": time.time(),
            })

            is_new = alert_dedup.record(rule.id, bssid, rule.severity.value, details)
            if not is_new:
                logger.debug(f"RULE {rule.id} [{rule.severity.value}] {bssid}: deduped")
                continue

            alert = AlertRecord(
                timestamp=time.time(), bssid=bssid, anomaly_type=rule.id,
                severity=rule.severity.value, details=f"[{rule.name}] {details}",
                channel=state.current_channel,
            )
            try:
                state.alert_queue.put_nowait(alert)
            except queue.Full:
                state._alert_queue_full_count += 1
                if state._alert_queue_full_count <= 1 or state._alert_queue_full_count % 100 == 0:
                    logger.warning(f"Alert queue full (rule {rule.id}, dropped {state._alert_queue_full_count} so far)")
                try:
                    state.alert_queue.get_nowait()
                    state.alert_queue.put_nowait(alert)
                except queue.Empty as e:
                    logger.debug(f"Failed to dequeue and requeue alert: {e}")

            logger.debug(f"RULE {rule.id} [{rule.severity.value}] {bssid}: {details}")

        return triggered

    def evaluate_all_devices(self) -> List[dict]:
        """Run rules against all tracked devices (WiFi + BLE)."""
        all_triggered = []

        # WiFi devices
        with state.lock:
            snapshot = [(bssid, dev) for bssid, dev in state.device_history.items()
                        if not bssid.startswith("deauth_")]

        for bssid, dev in snapshot:
            ssid = ""
            if hasattr(dev, 'ssids_probed') and dev.ssids_probed:
                ssid = min(dev.ssids_probed)  # deterministic: lexicographic first
            elif hasattr(dev, 'ssids') and dev.ssids:
                ssid = min(dev.ssids)

            ctx = {
                "ssid": ssid,
                "security": getattr(dev, 'security', 'OPEN'),
                "vendor": getattr(dev, 'vendor', 'Unknown'),
                "device_type": getattr(dev, 'device_type', 'WIFI'),
                # Populate fields that tool-signature rules read from ctx
                "frame_count": getattr(dev, 'frame_count', 0),
                "beacon_count": getattr(dev, 'beacon_count', 0),
                "vendor_ie_count": getattr(dev, 'vendor_ie_count', 0),
            }

            with state.lock:
                if hasattr(dev, 'channels_seen'):
                    ctx["channels_seen"] = list(dev.channels_seen)
                ctx["current_channel"] = state.current_channel

            results = self.evaluate_device(bssid, ctx)
            all_triggered.extend(results)

        # BLE devices — enables _eval_ble_* rules to fire
        with state.lock:
            ble_snapshot = [(mac, dev) for mac, dev in state.ble_devices.items()]

        for mac, dev in ble_snapshot:
            ctx = {
                "ssid": "",
                "security": "",
                "vendor": getattr(dev, 'vendor', 'Unknown'),
                "device_type": "BLE",
                "ble_name": getattr(dev, 'name', ''),
                "ble_rssi": getattr(dev, 'rssi', 0),
                "is_rpa": getattr(dev, 'is_rpa', False),
            }
            results = self.evaluate_device(mac, ctx)
            all_triggered.extend(results)

        return all_triggered

    def evaluation_loop(self, interval: float = 5.0):
        """Background thread: periodically evaluates all rules against all devices."""
        logger.debug(f"Rules evaluation loop started (interval={interval}s)")
        while not state.shutdown.is_set():
            try:
                if should_engines_run():
                    triggered = self.evaluate_all_devices()
                    if triggered:
                        logger.debug(f"Periodic scan: {len(triggered)} rules triggered")
            except Exception as e:
                logger.error(f"Rules evaluation error: {e}")
            state.shutdown.wait(interval)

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
                    "id": r.id, "name": r.name, "category": r.category.value,
                    "severity": r.severity.value, "enabled": r.enabled,
                    "cooldown_sec": r.cooldown_sec, "score_points": r.score_points,
                    "description": r.description, "triggers": self._stats.get(r.id, 0),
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
