"""
Aegis-6 Rule-Based Detection Engine
Configurable, composable rules that evaluate device state and generate alerts.
Each rule is a self-contained detection unit with conditions, severity, and cooldowns.
"""

import time
import logging
import threading
import numpy as np
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Any, Tuple
from enum import Enum
from collections import defaultdict

from config import CONFIG
from models import AlertRecord, DeviceState
from state import state
from analysis import (
    compute_clock_skew, compare_clock_skew,
    check_beacon_timing_anomaly, check_sn_gap_pattern,
)

logger = logging.getLogger("aegis6.rules")


# ── Enums ─────────────────────────────────────────────────────────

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


# ── Rule Definition ───────────────────────────────────────────────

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

    def mark_fired(self, bssid: str):
        with self._lock:
            self._last_fired[bssid] = time.time()

    def reset_cooldown(self):
        with self._lock:
            self._last_fired.clear()


# ═══════════════════════════════════════════════════════════════════
#  Rule Evaluation Functions
# ═══════════════════════════════════════════════════════════════════

def _eval_ble_rpa_resolved(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when an RPA is resolved to a known identity."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    resolved = ctx.get("resolved_identity", "")
    if resolved:
        return True, f"RPA resolved to known identity: {resolved}"
    return False, ""


def _eval_evil_twin(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect same SSID from different BSSID with mismatched security."""
    ssid = ctx.get("ssid", "")
    security = ctx.get("security", "OPEN")
    if not ssid or ssid == "<hidden>":
        return False, ""

    # FIX #1: snapshot the set under lock to avoid iteration race
    with state.lock:
        known = set(state.ssid_bssid_map.get(ssid, set()))

    for known_bssid, known_sec in known:
        if known_bssid != bssid:
            if known_sec != security:
                return True, f"SSID '{ssid}' seen on {bssid} ({security}) vs {known_bssid} ({known_sec})"
            else:
                return True, f"SSID '{ssid}' on multiple BSSIDs: {bssid}, {known_bssid}"
    return False, ""


def _eval_deauth_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect deauthentication flood attacks."""
    key = f"deauth_{bssid}"
    now = time.time()
    window = CONFIG["deauth_window"]
    threshold = CONFIG["deauth_threshold"]

    with state.lock:
        deauth_dev = state.device_history.get(key)
        if not deauth_dev:
            return False, ""
        recent = [t for t in deauth_dev.times if now - t < window]

    count = len(recent)
    if count >= threshold:
        elapsed = now - min(recent) if recent else window
        rate = count / max(elapsed, 0.1)
        return True, f"{count} deauths in {elapsed:.1f}s ({rate:.0f}/s)"
    return False, ""


def _eval_karma_attack(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect Karma/MANA attacks — AP responding to many different SSIDs."""
    if not dev:
        return False, ""
    ssid_count = len(dev.ssids_probed)
    if ssid_count > 5:
        return True, f"AP responding to {ssid_count} different SSIDs"
    return False, ""

def _eval_shared_probe_ssid(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect multiple devices probing for the same unknown/non-existent SSID.
    This indicates devices searching for each other's mesh network.
    """
    with state.lock:
        # Check if this device probes for SSIDs that others also probe for
        probed = state.probe_tracker.get(bssid, set())
        if not probed:
            return False, ""

        suspicious_ssids = []
        for ssid in probed:
            clients_probing = state.shared_probe_ssids.get(ssid, set())
            if len(clients_probing) < 3:
                continue
            # Is this SSID actually broadcast by any known AP?
            known_aps = state.ssid_bssid_map.get(ssid, set())
            if not known_aps:
                # Unknown SSID probed by 3+ devices = mesh discovery
                suspicious_ssids.append((ssid, len(clients_probing)))

    if suspicious_ssids:
        worst = max(suspicious_ssids, key=lambda x: x[1])
        ssid_name, count = worst
        return True, (
            f"'{ssid_name}' probed by {count} devices but no AP broadcasts it "
            f"— possible mesh network discovery"
        )
    return False, ""

def _eval_signal_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect sudden RSSI variance indicating spoofing or rapid movement."""
    if not dev or len(dev.signal_history) < 5:
        return False, ""

    # FIX #2: numpy imported at top level
    recent = list(dev.signal_history)[-10:]
    variance = float(np.var(recent))

    if variance > 150:
        return True, f"Signal variance {variance:.0f} (last 10 readings: {recent[-3:]})"
    return False, ""


def _eval_burst_exfil(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect high-entropy burst traffic suggesting encrypted exfiltration."""
    if not dev:
        return False, ""

    now = time.time()
    if not hasattr(dev, 'burst_bytes'):
        return False, ""

    recent_bytes = sum(b for t, b in getattr(dev, 'burst_log', []) if now - t < 5)
    if recent_bytes > CONFIG.get("burst_threshold", 55) * 1000:
        return True, f"{recent_bytes / 1000:.0f}KB burst in 5s window"
    return False, ""


def _eval_pmkid_harvest(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect PMKID credential harvesting.

    Pattern: A source MAC sends single EAPOL-1 frames (no completed handshake)
    to multiple BSSIDs in succession — classic hashcat/hcxdumptool sweep.
    Also detects repeated EAPOL attempts to a single BSSID.

    Detection vectors:
    1. Simple threshold: >3 EAPOL attempts to single BSSID
    2. Sweep pattern: source MAC hitting 3+ BSSIDs with incomplete handshakes
    3. Timing: rapid EAPOL-1 frames (< 2s apart) without EAPOL-3/4 completion
    """
    now = time.time()
    with state.lock:
        attempts = state.pmkid_attempts.get(bssid, 0)

        # Check sweep pattern: same source hitting multiple BSSIDs
        # pmkid_sweep_tracker: {source_mac: {bssid: [timestamps]}}
        sweep = getattr(state, 'pmkid_sweep_tracker', {})
        sweep_sources = []
        for src_mac, targets in sweep.items():
            # Count BSSIDs hit in last 60 seconds
            recent_targets = {
                t_bssid for t_bssid, ts_list in targets.items()
                if any(now - t < 60 for t in ts_list)
            }
            if bssid in recent_targets and len(recent_targets) >= 3:
                sweep_sources.append((src_mac, len(recent_targets)))

    # Sweep detection (highest priority — most indicative of harvesting)
    if sweep_sources:
        src, count = sweep_sources[0]
        return True, (f"PMKID sweep: {src[:8]}… hit {count} BSSIDs "
                      f"with incomplete handshakes in 60s")

    # Simple threshold (still useful for targeted harvesting)
    if attempts > 3:
        return True, f"{attempts} incomplete EAPOL exchanges — possible PMKID harvest"

    return False, ""


def _eval_unauthorized_device(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Flag new devices not in the authorized list."""
    if not dev:
        return False, ""

    with state.lock:
        is_authorized = bssid in state.authorized_devices

    if is_authorized:
        return False, ""

    age = time.time() - dev.first_seen
    if age < 60:
        vendor = ctx.get("vendor", "Unknown")
        ssid = ctx.get("ssid", "")
        return True, f"New unauthorized device: {vendor} SSID='{ssid}'"
    return False, ""


def _eval_hidden_ssid(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Enhanced hidden SSID detection.
    Escalates severity when multiple hidden SSIDs cluster by timing/proximity.
    """
    ssid = ctx.get("ssid", "")
    if ssid not in ("", "<hidden>", "<HIDDEN>"):
        return False, ""

    if not dev or len(dev.signal_history) < 3:
        return False, ""

    # Count how many OTHER hidden SSID devices exist nearby (similar RSSI range)
    my_rssi = dev.signal_history[-1] if dev.signal_history else -100
    hidden_neighbors = 0
    timing_correlated = 0

    with state.lock:
        for other_bssid, other_ssid in state.hidden_ssid_map.items():
            if other_bssid == bssid:
                continue
            other_dev = state.device_history.get(other_bssid)
            if not other_dev or len(other_dev.signal_history) < 2:
                continue

            # Proximity check: RSSI within 15 dBm = likely same area
            other_rssi = other_dev.signal_history[-1] if other_dev.signal_history else -100
            if abs(my_rssi - other_rssi) < 15:
                hidden_neighbors += 1

            # Timing check: appeared within 60s of each other
            if abs(dev.first_seen - other_dev.first_seen) < 60:
                timing_correlated += 1

    # Escalate based on cluster size — single hidden SSIDs are common
    # and benign; only alert when clustering evidence exists
    if hidden_neighbors >= 3 and timing_correlated >= 2:
        return True, (
            f"Hidden SSID cluster: {hidden_neighbors + 1} hidden APs in proximity, "
            f"{timing_correlated + 1} appeared within 60s — possible rogue mesh"
        )
    elif hidden_neighbors >= 2:
        return True, f"Hidden SSID with {hidden_neighbors} nearby hidden APs"
    else:
        return False, ""

def _eval_open_network(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Policy: flag open (unencrypted) networks."""
    security = ctx.get("security", "OPEN")
    if security == "OPEN":
        ssid = ctx.get("ssid", "")
        if ssid and ssid != "<hidden>":
            return True, f"Open network '{ssid}' detected"
    return False, ""


def _eval_wep_network(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Policy: flag WEP networks (trivially crackable)."""
    security = ctx.get("security", "OPEN")
    if "WEP" in security:
        ssid = ctx.get("ssid", "")
        return True, f"WEP network '{ssid}' — trivially crackable"
    return False, ""


def _eval_rapid_channel_hop(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect device rapidly switching channels — potential scanner/attacker."""
    if not dev or not hasattr(dev, 'channel_history'):
        return False, ""

    ch_hist = getattr(dev, 'channel_history', [])
    if len(ch_hist) < 5:
        return False, ""

    recent = ch_hist[-10:]
    unique_channels = len(set(ch for _, ch in recent))
    time_span = recent[-1][0] - recent[0][0] if len(recent) > 1 else 999

    if unique_channels >= 5 and time_span < 10:
        return True, f"{unique_channels} channels in {time_span:.1f}s"
    return False, ""

def _mesh_standard_indicators(bssid: str, dev: DeviceState,
                               is_hidden: bool, he_capable: bool) -> Tuple[int, list]:
    """Score standard 802.11s mesh indicators. Returns (points, evidence)."""
    score = 0
    evidence = []

    if is_hidden:
        score += 25
        evidence.append("hidden SSID")

    if he_capable:
        score += 20
        evidence.append("WiFi 6 (HE)")

    # Timing correlation chain
    with state.lock:
        chains = getattr(state, 'detected_chains', [])
    for chain in chains:
        if bssid in chain.get('devices', []):
            chain_size = len(chain['devices'])
            corr = chain.get('correlation_score', 0)
            score += 30
            evidence.append(f"in {chain_size}-device chain (r={corr:.2f})")
            break

    # Fingerprint cluster with other hidden devices
    with state.lock:
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members:
                hidden_in_cluster = sum(
                    1 for m in members
                    if m in state.hidden_ssid_map or m == bssid)
                if hidden_in_cluster >= 2:
                    score += 25
                    evidence.append(f"fingerprint cluster ({hidden_in_cluster} hidden)")
                break

    # Unassociated data activity (relay behavior)
    with state.lock:
        is_data_only = bssid in state.unassociated_data_devices
    if is_data_only:
        score += 20
        evidence.append("unassociated data relay")

    # WDS/4-addr frames
    wds_peers = getattr(dev, 'wds_peers', set()) if dev else set()
    if wds_peers:
        score += 30
        evidence.append(f"WDS/4-addr frames to {len(wds_peers)} peers")

    # Nearby hidden HE devices
    hidden_he_nearby = 0
    with state.lock:
        for other_bssid in state.hidden_ssid_map:
            if other_bssid == bssid:
                continue
            other_dev = state.device_history.get(other_bssid)
            if other_dev and getattr(other_dev, 'he_capable', False):
                hidden_he_nearby += 1
    if hidden_he_nearby >= 2:
        score += 15
        evidence.append(f"{hidden_he_nearby} other hidden WiFi 6 APs nearby")

    return score, evidence


def _mesh_proprietary_indicators(bssid: str, oui: str) -> Tuple[int, list]:
    """Score proprietary mesh indicators (vendor-agnostic). Returns (points, evidence)."""
    from analysis import (_get_oui_prefix, _MESH_PLATFORM_OUIS,
                          is_known_mesh_oui, _KNOWN_MESH_IE_OUIS)
    score = 0
    evidence = []

    # OUI cluster: multiple same-OUI devices (any vendor)
    with state.lock:
        cluster = state.vendor_cluster_tracker.get(oui)
        if cluster and len(cluster["macs"]) >= 2:
            n = len(cluster["macs"])
            vendor = cluster.get("vendor") or "unknown"
            is_known = cluster.get("known_mesh", False)
            score += 25
            evidence.append(f"OUI cluster: {n} {vendor} devices")
            if is_known:
                score += 10
                evidence.append("known mesh vendor OUI")
            if n >= 3:
                score += 15
                evidence.append(f"{n}-node topology")

    # Vendor IEs in beacons
    with state.lock:
        vie_set = state.esp_vendor_ies.get(bssid)
        if vie_set:
            known_ie = any(
                bytes.fromhex(oh) in _KNOWN_MESH_IE_OUIS
                for oh, _ in vie_set
                if len(oh) == 6
            ) if vie_set else False
            if known_ie:
                score += 25
                evidence.append(f"known mesh vendor IEs ({len(vie_set)} types)")
            else:
                shared = False
                for sig in vie_set:
                    count = sum(
                        1 for ob, ie_s in state.esp_vendor_ies.items()
                        if ob != bssid and sig in ie_s
                    )
                    if count >= 1:
                        shared = True
                        break
                if shared:
                    score += 20
                    evidence.append(f"shared vendor IEs across APs")

    # Broadcast relay pattern (mesh forwarding behavior)
    with state.lock:
        relay_frames = state.broadcast_relay_tracker.get(bssid)
        if relay_frames and len(relay_frames) >= 10:
            now = relay_frames[-1][0]
            recent = [(t, bc, sz) for t, bc, sz in relay_frames
                      if now - t < 60]
            if len(recent) >= 10:
                bc = sum(1 for _, b, _ in recent if b)
                uc = len(recent) - bc
                if bc >= 5 and uc >= 5:
                    score += 25
                    evidence.append(
                        f"broadcast relay ({bc} bc + {uc} uc in 60s)")

    # Dual-role device (SoftAP + STA combo)
    with state.lock:
        dr = state.dual_role_tracker.get(bssid.upper())
        if dr and dr["ap_seen"] and dr["client_seen"]:
            if dr["ap_count"] >= 3 and dr["client_count"] >= 3:
                score += 30
                evidence.append(
                    f"dual-role AP+client ({dr['ap_count']} beacons, "
                    f"{dr['client_count']} data frames)")

    # Sustained data flow (streaming behavior)
    with state.lock:
        for pair, frames in state.sustained_flow_tracker.items():
            if pair[0] != bssid.upper():
                continue
            if len(frames) >= 50:
                recent = [(t, sz) for t, sz in frames]
                if recent:
                    dur = recent[-1][0] - recent[0][0]
                    if dur >= 10:
                        rate = len(recent) / dur
                        if rate >= 10:
                            score += 20
                            evidence.append(
                                f"sustained flow ({rate:.0f} fps for {dur:.0f}s)")
                            break

    # Coordinated periodic heartbeat
    with state.lock:
        periodic_peers = 0
        for mac, frames in state.periodic_frame_tracker.items():
            if _get_oui_prefix(mac) == oui and len(frames) >= 5:
                recent = [t for t, _ in frames][-10:]
                if len(recent) >= 4:
                    deltas = [recent[i+1] - recent[i]
                              for i in range(len(recent)-1)]
                    mean_d = sum(deltas) / len(deltas) if deltas else 0
                    if 1.0 < mean_d < 30.0:
                        var = sum((d - mean_d)**2 for d in deltas) / len(deltas)
                        cv = (var ** 0.5) / mean_d if mean_d else 999
                        if cv < 0.3:
                            periodic_peers += 1

        if periodic_peers >= 2:
            score += 20
            evidence.append(
                f"coordinated heartbeat ({periodic_peers} periodic devices)")

    return score, evidence


def _mesh_advanced_indicators(bssid: str) -> Tuple[int, list]:
    """Score advanced detection layers (Features 1-6). Returns (points, evidence)."""
    score = 0
    evidence = []

    # Feature 1: IE fingerprint cluster (MAC randomization evasion)
    with state.lock:
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members and len(members) >= 2:
                unauth_members = [m for m in members
                                  if m not in state.authorized_devices]
                hidden_members = [m for m in unauth_members
                                  if m in state.hidden_ssid_map]
                if len(hidden_members) >= 2:
                    score += 20
                    evidence.append(
                        f"IE fingerprint cluster ({len(members)} MACs, "
                        f"{len(hidden_members)} hidden)")
                break

    # Feature 2: Multi-channel deployment
    with state.lock:
        entry = state.new_ap_tracker.get(bssid)
        if entry:
            my_ch = entry["channel"]
            peer_channels = set()
            mc_cutoff = time.time() - 300
            for ob, oe in state.new_ap_tracker.items():
                if ob != bssid and oe["first_seen"] >= mc_cutoff:
                    if ob not in state.authorized_devices:
                        peer_channels.add(oe["channel"])
            if my_ch in peer_channels:
                peer_channels.discard(my_ch)
            if len(peer_channels) >= 1:
                n_ch = len(peer_channels) + 1
                score += 15
                evidence.append(f"multi-channel ({n_ch} channels)")

    # Feature 3: Bimodal frame size distribution
    with state.lock:
        sizes = state.frame_size_tracker.get(bssid)
        if sizes and len(sizes) >= 50:
            size_list = list(sizes)
            small = sum(1 for s in size_list if s < 200)
            large = sum(1 for s in size_list if s > 400)
            mid = sum(1 for s in size_list if 200 <= s <= 400)
            total = len(size_list)
            if (small / total >= 0.15 and large / total >= 0.15
                    and mid / total < 0.20):
                score += 15
                evidence.append("bimodal frame sizes (control+data)")

    # Feature 5: Suspicion sticky bit bonus
    from analysis import get_suspicion_bonus
    suspicion_bonus = get_suspicion_bonus(bssid)
    if suspicion_bonus > 0:
        score += suspicion_bonus
        evidence.append(f"prior suspicion (+{suspicion_bonus})")

    # Feature 6: Cross-detection compound
    with state.lock:
        hits = state.detection_hits.get(bssid.upper())
        if hits:
            cd_cutoff = time.time() - 300
            recent_types = [dt for dt, ts in hits.items() if ts >= cd_cutoff]
            if len(recent_types) >= 2:
                score += len(recent_types) * 5
                evidence.append(
                    f"cross-detection ({len(recent_types)} types)")

    return score, evidence


def _eval_rogue_mesh(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Composite rule: detect rogue mesh networks including ESP-MESH-LITE.

    Triggers when multiple indicators converge. Covers both standard
    802.11s mesh AND proprietary mesh platforms (ESP-MESH-LITE, etc.)
    that hide as normal SoftAP+STA combos.

    Scoring is split into three sub-evaluators:
      _mesh_standard_indicators   — hidden SSID, HE, chains, clusters, WDS
      _mesh_proprietary_indicators — OUI clusters, vendor IEs, relay, dual-role
      _mesh_advanced_indicators   — fingerprint clusters, multi-channel, bimodal
    """
    if not dev:
        return False, ""

    # Must not be authorized
    with state.lock:
        is_authorized = bssid in state.authorized_devices
    if is_authorized:
        return False, ""

    he_capable = ctx.get("he_capable", False) or getattr(dev, 'he_capable', False)

    ssid = ctx.get("ssid", "")
    is_hidden = ssid in ("", "<hidden>", "<HIDDEN>")
    if not is_hidden:
        with state.lock:
            is_hidden = bssid in state.hidden_ssid_map

    from analysis import _get_oui_prefix
    oui = _get_oui_prefix(bssid)

    # Accumulate scores from all three indicator groups
    s1, e1 = _mesh_standard_indicators(bssid, dev, is_hidden, he_capable)
    s2, e2 = _mesh_proprietary_indicators(bssid, oui)
    s3, e3 = _mesh_advanced_indicators(bssid)

    score = s1 + s2 + s3
    evidence = e1 + e2 + e3

    # ── Threshold evaluation ───────────────────────────────────────
    threshold = CONFIG.get("rogue_mesh_threshold", 50)

    if score >= threshold:
        # Flag suspicion for future evaluations (Feature 5)
        from analysis import flag_suspicion
        flag_suspicion(bssid, "rogue_mesh_trigger", score, time.time())
        return True, f"Rogue mesh indicators (score={score}): {', '.join(evidence)}"

    # Feature 4: Record near-miss for slow-burn detection
    if score >= threshold * 0.4:
        from analysis import record_near_miss, flag_suspicion
        record_near_miss(bssid, score, threshold, time.time())
        # Also flag light suspicion for near-misses
        if score >= threshold * 0.6:
            flag_suspicion(bssid, "near_miss", score, time.time())

    return False, ""

def _eval_chain_correlation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check if device is part of a detected timing-correlated chain."""
    if not state.correlation_engine:
        return False, ""

    with state.lock:
        chains = getattr(state, 'detected_chains', [])

    for chain in chains:
        if bssid in chain.get('devices', []):
            score = chain.get('correlation_score', 0)
            return True, f"Part of {len(chain['devices'])}-device chain (r={score:.2f})"
    return False, ""

def _eval_p2p_activity(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Flag devices involved in WiFi Direct P2P sessions."""
    with state.lock:
        peers = state.p2p_graph.get(bssid, set())

    if len(peers) >= 3:
        return True, f"P2P connections to {len(peers)} devices: {', '.join(list(peers)[:3])}"
    return False, ""

def _eval_unassociated_data(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Flag devices that send data frames but never associate to any known AP.
    Relay nodes in a rogue mesh may operate this way.
    """
    with state.lock:
        if bssid not in state.unassociated_data_devices:
            return False, ""
        first_data = state.data_only_devices.get(bssid, 0)

    min_age = CONFIG.get("unassociated_data_min_age", 60)
    age = time.time() - first_data
    if age < min_age:
        return False, ""

    # Require minimum frame count to avoid flagging devices seen only briefly
    frame_count = getattr(dev, 'frame_count', 0)
    if frame_count < 10:
        return False, ""

    vendor = ctx.get("vendor", "Unknown")
    he = ctx.get("he_capable", False)
    extra = " (WiFi 6)" if he else ""
    return True, f"Data-only device{extra}: {vendor}, no AP association after {age:.0f}s ({frame_count} frames)"

def _eval_distributed_burst(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Check if device is part of a distributed burst pattern."""
    if not state.burst_detector:
        return False, ""

    result = state.burst_detector.check_device(bssid)
    if result and result.get('triggered'):
        total = result.get('total_bytes', 0)
        devices = result.get('device_count', 0)
        return True, f"Distributed burst: {total / 1000:.0f}KB across {devices} devices"
    return False, ""


# ═══════════════════════════════════════════════════════════════════
#  AirSnitch Attack Detection Rules
#
#  Real-time detectors in wifi_handler.py fire immediate alerts.
#  These rule evals act as confirmation/escalation: they skip firing
#  if a recent real-time alert of the same type already covers this
#  device, preventing duplicate alerts.
# ═══════════════════════════════════════════════════════════════════


def _has_recent_realtime_alert(anomaly_type: str, bssid: str, window: float = 60) -> bool:
    """Check if a real-time alert already fired recently for this type+bssid."""
    now = time.time()
    for alert in state.recent_alerts:
        if (alert.anomaly_type == anomaly_type and
                alert.bssid == bssid and
                now - alert.timestamp < window):
            return True
    return False

def _eval_gtk_abuse(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect GTK abuse: attacker uses shared Group Temporal Key to inject
    broadcast frames that bypass AP-side client isolation.
    Checks for anomalous broadcast rates, RSSI mismatches, and SN gaps.
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("GTK_ABUSE", bssid):
            return False, ""

        rate_history = state.ap_broadcast_rate.get(bssid)
        if not rate_history or len(rate_history) < 10:
            return False, ""

        now = time.time()
        recent_count = sum(1 for t in rate_history if now - t < 5)
        older_count = sum(1 for t in rate_history if 5 <= now - t < 30)
        avg_rate = older_count / 5.0 if older_count > 0 else 2.0
        multiplier = CONFIG.get("gtk_abuse_rate_multiplier", 3.0)

        # Check for broadcast burst exceeding Nx baseline
        # Floor of 30 prevents false positives from normal broadcast traffic
        # (ARP, mDNS, DHCP can easily produce 15-20 broadcast frames in 5s)
        if recent_count > max(avg_rate * multiplier, 30):
            sn_history = state.ap_broadcast_baseline.get(bssid)
            sn_gaps = 0
            if sn_history and len(sn_history) >= 2:
                for i in range(1, len(sn_history)):
                    gap = (sn_history[i][1] - sn_history[i-1][1]) % 4096
                    if gap > 2048:
                        sn_gaps += 1

            details = (
                f"Broadcast burst: {recent_count}/5s (baseline ~{avg_rate:.1f}/5s)"
            )
            if sn_gaps > 0:
                details += f", {sn_gaps} SN discontinuities"
            return True, details

    return False, ""


def _eval_port_stealing(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect port stealing: same MAC appears on multiple BSSIDs simultaneously,
    with rapid ToDS frame bursts to maintain CAM table poisoning.

    Trackers are keyed by client MAC (addr2). Direct-match only —
    the real-time detector in handle_data_frame handles per-frame checks.
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("PORT_STEALING", bssid):
            return False, ""

        # Direct check: is this bssid itself on multiple BSSIDs?
        bssid_set = state.mac_bssid_map.get(bssid, set())
        if len(bssid_set) > 1:
            tracker = state.mac_seq_tracker.get(bssid, {})
            anomalies = tracker.get("anomalies", 0)

            burst_history = state.tods_burst_tracker.get(bssid)
            burst_rate = 0
            if burst_history:
                now = time.time()
                burst_rate = sum(1 for t in burst_history if now - t < 2.0)

            details = f"MAC {bssid} on {len(bssid_set)} BSSIDs: {bssid_set}"
            if burst_rate > 50:
                details += f", {burst_rate} ToDS frames in 2s"
            if anomalies > 0:
                details += f", {anomalies} SN backward jumps"
            return True, details

        # Indirect check: is any client MAC appearing on this bssid AND others?
        for mac, bssids in state.mac_bssid_map.items():
            if bssid in bssids and len(bssids) > 1:
                tracker = state.mac_seq_tracker.get(mac, {})
                anomalies = tracker.get("anomalies", 0)
                details = f"Client {mac} on {len(bssids)} BSSIDs: {bssids}"
                if anomalies > 0:
                    details += f", {anomalies} SN backward jumps"
                return True, details

    return False, ""


def _eval_gateway_bounce(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect gateway bouncing: escalation rule only.
    Real-time detection happens in handle_data_frame via check_gateway_bounce.
    This rule fires only when 2+ real-time alerts accumulate in 60s.
    """
    with state.lock:
        if not state.known_gateways:
            return False, ""

        recent_bounces = 0
        now = time.time()
        for alert in state.recent_alerts:
            if (alert.anomaly_type == "GATEWAY_BOUNCE" and
                    alert.bssid == bssid and
                    now - alert.timestamp < 60):
                recent_bounces += 1

    if recent_bounces >= 2:
        return True, f"{recent_bounces} gateway bounce patterns detected in 60s"
    return False, ""


def _eval_broadcast_reflection(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect broadcast reflection: client sends ToDS=1 frames with
    addr3=FF:FF:FF:FF:FF:FF. Near-zero false positive rate.
    Direct check only — no full-scan (real-time detector covers all clients).
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("BROADCAST_REFLECTION", bssid):
            return False, ""

        threshold = CONFIG.get("broadcast_reflection_threshold", 10)
        now = time.time()

        # Direct check on this bssid as a client MAC
        history = state.broadcast_reflection_tracker.get(bssid)
        if history:
            count = sum(1 for t in history if now - t < 60)
            if count > threshold:
                return True, (
                    f"Client {bssid} sent {count} broadcast-dest data frames in 60s "
                    f"(ToDS=1, addr3=ff:ff:ff:ff:ff:ff) — broadcast reflection attack"
                )

    return False, ""


def _eval_mac_spoofing(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect MAC spoofing via sequence number analysis and RSSI fingerprinting.
    Direct check only — no full-scan (real-time detector covers all clients).
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("MAC_SPOOFING", bssid):
            return False, ""

        sn_thresh = CONFIG.get("mac_spoof_sn_threshold", 5)
        rssi_thresh = CONFIG.get("mac_spoof_rssi_threshold", 5)

        tracker = state.mac_seq_tracker.get(bssid, {})
        sn_anomalies = tracker.get("anomalies", 0)
        rssi_jumps = tracker.get("rssi_jumps", 0)
        multi_bssid = len(state.mac_bssid_map.get(bssid, set())) > 1

        indicators = []
        if sn_anomalies >= sn_thresh:
            indicators.append(f"SN backward jumps: {sn_anomalies}")
        if rssi_jumps >= rssi_thresh:
            indicators.append(f"RSSI jumps >15dBm: {rssi_jumps}")
        if multi_bssid:
            indicators.append("present on multiple BSSIDs")

        if len(indicators) >= 2:
            return True, f"MAC spoofing on {bssid}: {'; '.join(indicators)}"

    return False, ""


def _eval_mesh_beacon(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect unauthorized 802.11s mesh networks via beacon IEs
    (Mesh Configuration IE 113, Mesh ID IE 114) and mesh action frames
    (categories 13/14/15).
    """
    with state.lock:
        # Skip if real-time detector already fired recently
        if _has_recent_realtime_alert("MESH_BEACON", bssid):
            return False, ""

        mesh_info = state.mesh_beacons.get(bssid)
        mesh_actions = state.mesh_action_sources.get(bssid, set())
        is_authorized = bssid in state.authorized_devices

    if is_authorized:
        return False, ""

    indicators = []
    if mesh_info:
        if mesh_info.get("hidden"):
            indicators.append("hidden mesh beacon (IE 113/114)")
        else:
            mesh_id = mesh_info.get("mesh_id", "")
            indicators.append(f"mesh beacon (mesh_id='{mesh_id}')")

    if mesh_actions:
        cat_names = {13: "Mesh Path", 14: "Multihop", 15: "Self-Protected"}
        cats = [cat_names.get(c, str(c)) for c in mesh_actions]
        indicators.append(f"mesh action frames: {', '.join(cats)}")

    if indicators:
        return True, f"Unauthorized mesh network: {'; '.join(indicators)}"
    return False, ""


# ═══════════════════════════════════════════════════════════════════
#  Phase 1C / Phase 4 / Phase 3 New Rule Evaluations
# ═══════════════════════════════════════════════════════════════════

def _eval_clock_skew_mismatch(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 1C: Two BSSIDs sharing an SSID but having different clock skews
    = rogue AP confirmed at hardware level. This catches evil twins that
    bypass all other heuristics.
    """
    ssid = ctx.get("ssid", "")
    if not ssid or ssid in ("", "<HIDDEN>", "<hidden>"):
        return False, ""

    skew = compute_clock_skew(bssid)
    if not skew or skew.get("sample_count", 0) < CONFIG.get("clock_skew_min_samples", 50):
        return False, ""

    with state.lock:
        known = set(state.ssid_bssid_map.get(ssid, set()))

    for known_bssid, _ in known:
        if known_bssid == bssid:
            continue
        similarity = compare_clock_skew(bssid, known_bssid)
        if similarity == 0.0:
            # No data yet for the other BSSID
            continue
        if similarity < 0.3:
            other_skew = compute_clock_skew(known_bssid)
            return True, (
                f"Clock skew mismatch for SSID '{ssid}': "
                f"{bssid}={skew['skew_ppm']:.1f}PPM vs "
                f"{known_bssid}={other_skew.get('skew_ppm', '?')}PPM — "
                f"different hardware (similarity={similarity:.2f})"
            )
    return False, ""


def _eval_beacon_hash_change(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 4A: Detect beacon content changes for known APs.
    If same BSSID but hash changes → firmware update or AP replacement/compromise.
    """
    current_hash = ctx.get("beacon_hash", "")
    if not current_hash:
        return False, ""

    with state.lock:
        baseline = state.beacon_hash_baseline.get(bssid)
        if not baseline:
            # First time — set baseline
            state.beacon_hash_baseline[bssid] = current_hash
            return False, ""
        if baseline == current_hash:
            return False, ""
        # Hash changed!
        old_hash = baseline
        state.beacon_hash_baseline[bssid] = current_hash

    return True, (
        f"Beacon content changed for {bssid}: "
        f"old={old_hash[:12]}… new={current_hash[:12]}… "
        f"— possible AP replacement or compromise"
    )


def _eval_covert_channel(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 3C: Detect covert channels via beacon timing anomalies,
    SN gap patterns, or Duration/NAV encoding.
    """
    indicators = []

    # Beacon timing anomaly
    timing_result = check_beacon_timing_anomaly(bssid)
    if timing_result:
        indicators.append(timing_result)

    # Sequence number gap pattern
    sn_result = check_sn_gap_pattern(bssid)
    if sn_result:
        indicators.append(sn_result)

    if indicators:
        return True, f"Covert channel indicators: {'; '.join(indicators)}"
    return False, ""


def _eval_trigger_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 3B: Detect anomalous trigger frame patterns.
    Unusual trigger types or very high client counts may indicate rogue AP.
    """
    with state.lock:
        stats = state.trigger_frame_stats.get(bssid, [])
        if len(stats) < 10:
            return False, ""
        recent = [s for s in stats if time.time() - s["timestamp"] < 60]

    if len(recent) < 5:
        return False, ""

    # Check for unusual trigger types
    types_seen = set(s["trigger_type"] for s in recent)
    # BFRP (1) and BSRP (4) are normal. Others at high rate are suspicious.
    unusual = types_seen - {0, 1, 4}
    if unusual:
        return True, (
            f"Unusual trigger frame types from {bssid}: {unusual} "
            f"({len(recent)} triggers in 60s)"
        )

    # Check for inconsistent client counts (sudden changes)
    counts = [s["user_count"] for s in recent if s["user_count"] > 0]
    if len(counts) >= 5:
        cv = float(np.std(counts) / max(np.mean(counts), 1))
        if cv > 1.0:
            return True, (
                f"Trigger frame client count variance on {bssid}: "
                f"CV={cv:.2f}, counts={counts[-5:]}"
            )

    return False, ""


def _eval_mac_derand_cluster(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 2: Alert when multiple randomized MACs are clustered to the same
    physical device, especially if combined with SN continuity evidence.
    """
    with state.lock:
        # Check if this MAC is part of a fingerprint cluster
        for cluster_id, members in state.mac_clusters.items():
            if bssid in members and len(members) >= 4:
                # Also check IE fingerprint linkage
                linked_fps = 0
                for fp_hash, macs in state.ie_fingerprint_to_macs.items():
                    if bssid in macs and len(macs) >= 2:
                        linked_fps += 1
                return True, (
                    f"MAC de-randomization: {len(members)} MACs clustered "
                    f"to same physical device (cluster={cluster_id[:8]}…, "
                    f"IE fingerprint links={linked_fps})"
                )
    return False, ""


def _eval_ble_rssi_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE devices with rapidly changing RSSI (relay/replay)."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    if not dev or len(dev.signal_history) < 5:
        return False, ""

    # FIX #2: numpy imported at top level
    recent = list(dev.signal_history)[-8:]
    variance = float(np.var(recent))

    if variance > 200:
        return True, f"BLE RSSI variance {variance:.0f}"
    return False, ""


def _eval_ble_mac_randomization(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect potential BLE MAC randomization patterns."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    try:
        first_octet = int(bssid.split(":")[0], 16)
        if first_octet & 0x02:  # Locally administered bit
            age = time.time() - dev.first_seen if dev else 0
            if dev and age < 30:
                return True, f"Locally-administered BLE MAC, age {age:.0f}s"
    except (ValueError, IndexError):
        pass
    return False, ""


# ═══════════════════════════════════════════════════════════════════
#  Known Attack Tool OUI Prefixes
# ═══════════════════════════════════════════════════════════════════

HAK5_OUIS = {"00:c0:ca"}
ESP32_OUIS = {"24:0a:c4", "24:6f:28", "24:62:ab", "30:ae:a4",
              "a4:cf:12", "ac:67:b2", "b4:e6:2d", "c8:c9:a3"}
ESP8266_OUIS = {"18:fe:34", "2c:3a:e8", "5c:cf:7f", "60:01:94",
                "84:f3:eb", "a0:20:a6", "dc:4f:22"}
REALTEK_OUIS = {"00:e0:4c", "48:02:86", "50:2b:73", "80:26:89"}
ESPRESSIF_ALL = ESP32_OUIS | ESP8266_OUIS


def _get_oui(mac: str) -> str:
    """Extract OUI prefix (first 3 octets) from a MAC address."""
    return mac.lower()[:8] if mac and len(mac) >= 8 else ""


# ═══════════════════════════════════════════════════════════════════
#  Threat Tool Detection Rules
# ═══════════════════════════════════════════════════════════════════

def _eval_pineapple(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect WiFi Pineapple or similar karma/PineAP attack platform.
    Requires OUI match + behavioral indicator (many SSIDs from one BSSID).
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    is_hak5 = oui in HAK5_OUIS

    # Check SSID pool: device beaconing many different SSIDs
    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0

    # Check probe response tracker: device responding to many different SSIDs
    with state.lock:
        response_ssids = len(state.probe_response_tracker.get(bssid, set()))

    # Hak5 OUI + any beacon activity = immediate flag
    if is_hak5 and dev.frame_count > 0:
        return True, (
            f"Hak5 OUI ({oui}) detected, {ssid_count} SSIDs beaconed, "
            f"{response_ssids} SSIDs in probe responses"
        )

    # Non-Hak5: require >10 SSIDs from single BSSID (PineAP karma mode)
    if ssid_count > 10:
        return True, (
            f"SSID pool attack: {ssid_count} SSIDs beaconed from {bssid} "
            f"(vendor: {ctx.get('vendor', '?')})"
        )

    # Probe response karma: >10 different SSIDs responded to
    if response_ssids > 10:
        return True, (
            f"Karma attack: {bssid} responded to {response_ssids} different "
            f"probe SSIDs (vendor: {ctx.get('vendor', '?')})"
        )

    return False, ""


def _eval_flipper(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect Flipper Zero WiFi activity (ESP32-based).
    Requires ESP32 OUI + behavioral indicator (deauth or beacon flooding).
    OUI alone is NOT sufficient — must combine with suspicious behavior.
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    if oui not in ESP32_OUIS:
        return False, ""

    indicators = []
    score = 0

    # Check for deauth activity from this device
    with state.lock:
        deauth_entries = state.deauth_source_tracker.get(bssid, [])
        now = time.time()
        recent_deauths = sum(1 for ts, _ in deauth_entries if now - ts < 60)
        if recent_deauths > 5:
            indicators.append(f"{recent_deauths} deauths/min")
            score += 40

    # Check for rapid SSID changes (beacon flooding)
    ssid_count = len(dev.ssids) if hasattr(dev, 'ssids') else 0
    if ssid_count > 5:
        indicators.append(f"{ssid_count} SSIDs")
        score += 30

    # Check for very short device age with high frame count (just appeared, blasting)
    age = now - dev.first_seen if dev.first_seen else 0
    if age < 60 and dev.frame_count > 50:
        indicators.append(f"{dev.frame_count} frames in {age:.0f}s")
        score += 20

    if score >= 40 and indicators:
        return True, (
            f"ESP32 ({oui}) with attack indicators: {', '.join(indicators)} "
            f"(score={score})"
        )

    return False, ""


def _eval_evil_twin_tool(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect automated evil twin attack tooling (hostapd-mana, wifiphisher).
    Extends basic evil twin detection with tool-specific signatures.
    """
    if not dev:
        return False, ""

    # hostapd-mana: responds to ALL probe requests with matching SSID
    with state.lock:
        response_ssids = state.probe_response_tracker.get(bssid, set())
        response_count = len(response_ssids)

    if response_count > 5:
        return True, (
            f"MANA-style karma: {bssid} responded to {response_count} "
            f"different probe SSIDs (automated attack infrastructure)"
        )

    # wifiphisher: deauth target + clone AP within 30s
    ssid = ctx.get("ssid", "")
    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            # Check if there was a recent deauth flood on an AP with same SSID
            known_pairs = state.ssid_bssid_map.get(ssid, set())
            for known_bssid, _ in known_pairs:
                if known_bssid == bssid:
                    continue
                # Check if the other AP saw deauth activity recently
                deauth_entries = state.deauth_source_tracker.get(known_bssid, [])
                now = time.time()
                recent = sum(1 for ts, _ in deauth_entries if now - ts < 30)
                if recent > 10:
                    # Deauth on other BSSID + new clone = wifiphisher pattern
                    age = now - dev.first_seen if dev.first_seen else 999
                    if age < 60:
                        return True, (
                            f"Wifiphisher pattern: deauths on {known_bssid} + "
                            f"new clone AP {bssid} for SSID '{ssid}' "
                            f"(appeared {age:.0f}s ago)"
                        )

    return False, ""


def _eval_rogue_adapter(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect rogue USB WiFi adapter / O.MG cable / USB implant.
    Requires: very close range + Espressif/Realtek OUI + data-only (no probes).
    """
    if not dev:
        return False, ""

    oui = _get_oui(bssid)
    if oui not in (ESPRESSIF_ALL | REALTEK_OUIS):
        return False, ""

    # Must be very close range (signal > -30 dBm implies physically plugged in)
    signal = ctx.get("signal_dbm", -100)
    if signal < -30:
        return False, ""

    # Must be sending data frames but never seen probe requests
    with state.lock:
        probed_ssids = state.probe_tracker.get(bssid, set())
        has_probes = len(probed_ssids) > 0

    if has_probes:
        return False, ""

    # Must have data frame activity
    if dev.frame_count < 10:
        return False, ""

    frame_type = ctx.get("frame_type", "")
    if frame_type == "DATA" or dev.frame_count > 20:
        return True, (
            f"Possible USB implant: {oui} OUI, signal={signal} dBm "
            f"(very close), {dev.frame_count} data frames, no probes"
        )

    return False, ""


def _eval_deauth_tool(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect dedicated deauth tool (ESP8266/ESP32 deauther, aireplay-ng).
    Requires: >50 deauths/min to broadcast OR >5 unique targets in 60s.
    """
    now = time.time()
    with state.lock:
        entries = state.deauth_source_tracker.get(bssid, [])
        recent = [(ts, target) for ts, target in entries if now - ts < 60]

    if not recent:
        return False, ""

    total_deauths = len(recent)
    broadcast_deauths = sum(
        1 for _, target in recent
        if target == "ff:ff:ff:ff:ff:ff" or target == ""
    )
    unique_targets = len(set(target for _, target in recent if target))

    indicators = []

    if broadcast_deauths > 50:
        indicators.append(f"{broadcast_deauths} broadcast deauths/min")
    if unique_targets > 5:
        indicators.append(f"targeting {unique_targets} unique victims")
    if total_deauths > 100:
        indicators.append(f"{total_deauths} total deauths/min")

    if indicators:
        oui = _get_oui(bssid)
        tool_hint = ""
        if oui in ESP8266_OUIS:
            tool_hint = " (ESP8266 deauther)"
        elif oui in ESP32_OUIS:
            tool_hint = " (ESP32 deauther)"

        return True, (
            f"Deauth tool active{tool_hint}: {', '.join(indicators)} from {bssid}"
        )

    return False, ""


def _eval_behavioral(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Evaluate behavioral signatures for the device's identity."""
    if not state.behavioral_engine or not state.identity_engine:
        return False, ""
    try:
        ident = state.identity_engine.get_identity(bssid)
        if not ident:
            return False, ""
        sigs = state.behavioral_engine.evaluate(ident.identity_id)
        # Filter for high-confidence signatures
        high_conf = [s for s in sigs if s["confidence"] > 0.6]
        if high_conf:
            best = max(high_conf, key=lambda s: s["confidence"])
            all_names = ", ".join(s["signature"] for s in high_conf)
            return True, f"[{all_names}] {best['details']} (conf={best['confidence']:.2f})"
    except Exception as e:
        logger.debug(f"Behavioral eval error for {bssid}: {e}")
    return False, ""


# ── Rule Registry ─────────────────────────────────────────────────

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
        description="Same SSID from different BSSID with security mismatch",
        category=RuleCategory.ROGUE_AP, severity=Severity.CRITICAL,
        cooldown_sec=60, score_points=30,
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
        category=RuleCategory.ROGUE_AP, severity=Severity.MEDIUM,  # was LOW
        cooldown_sec=60, score_points=10,  # was 5
        evaluate=_eval_hidden_ssid,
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
        description="Coordinated burst traffic across multiple devices",
        category=RuleCategory.EXFILTRATION, severity=Severity.CRITICAL,
        cooldown_sec=30, score_points=30,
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
        id="UNAUTHORIZED", name="Unauthorized Device",
        description="New device not in authorized list",
        category=RuleCategory.ANOMALY, severity=Severity.LOW,
        cooldown_sec=300, score_points=10,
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
    # Rogue mesh detection (#3)
    Rule(
        id="ROGUE_MESH", name="Rogue WiFi 6 Mesh Network",
        description="Convergence of indicators suggesting a hidden rogue mesh",
        category=RuleCategory.CHAIN, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=50,
        evaluate=_eval_rogue_mesh,
    ),

    # Shared probe SSID (#7)
    Rule(
        id="SHARED_PROBE_SSID", name="Shared Probe for Unknown SSID",
        description="Multiple devices probing for same non-existent SSID",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=120, score_points=25,
        evaluate=_eval_shared_probe_ssid,
    ),

    # Unassociated data device (#4/#5)
    Rule(
        id="UNASSOCIATED_DATA", name="Unassociated Data Device",
        description="Device sending data without associating to any known AP",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,  # was HIGH — too noisy for clients
        cooldown_sec=300, score_points=15,  # was 120s/20pts — one alert per 5min is enough
        evaluate=_eval_unassociated_data,
    ),
    # ── AirSnitch Client Isolation Bypass Detection ─────────────
    Rule(
        id="GTK_ABUSE", name="GTK Abuse (Client Isolation Bypass)",
        description="Attacker using GTK to inject broadcast frames bypassing AP client isolation",
        category=RuleCategory.ATTACK, severity=Severity.HIGH,
        cooldown_sec=120, score_points=25,  # was 30s — too spammy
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

    # ── Phase 1C: Clock Skew Detection ──────────────────────────
    Rule(
        id="CLOCK_SKEW_MISMATCH", name="Clock Skew Mismatch (Evil Twin)",
        description="Same SSID from different hardware confirmed via TSF clock drift analysis",
        category=RuleCategory.ROGUE_AP, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=50,
        evaluate=_eval_clock_skew_mismatch,
    ),

    # ── Phase 2: MAC De-Randomization Cluster ─────────────────
    Rule(
        id="MAC_DERAND_CLUSTER", name="MAC De-Randomization Cluster",
        description="Multiple randomized MACs linked to same physical device via fingerprint + SN continuity",
        category=RuleCategory.ANOMALY, severity=Severity.MEDIUM,
        cooldown_sec=300, score_points=15,
        evaluate=_eval_mac_derand_cluster,
    ),

    # ── Phase 3B: Trigger Frame Anomaly ───────────────────────
    Rule(
        id="TRIGGER_ANOMALY", name="Trigger Frame Anomaly",
        description="Unusual WiFi 6 trigger frame patterns indicating rogue AP or attack tool",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=60, score_points=20,
        evaluate=_eval_trigger_anomaly,
    ),

    # ── Phase 3C: Covert Channel Detection ────────────────────
    Rule(
        id="COVERT_CHANNEL", name="Covert Channel Detected",
        description="Hidden communication via beacon timing modulation, SN gap encoding, or NAV abuse",
        category=RuleCategory.EXFILTRATION, severity=Severity.CRITICAL,
        cooldown_sec=120, score_points=40,
        evaluate=_eval_covert_channel,
    ),

    # ── Phase 4A: Beacon Hash Change ─────────────────────────
    Rule(
        id="BEACON_HASH_CHANGE", name="Beacon Content Changed",
        description="AP beacon element hash changed from baseline — possible replacement or compromise",
        category=RuleCategory.ROGUE_AP, severity=Severity.HIGH,
        cooldown_sec=300, score_points=25,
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
    Rule(
        id="BLE_MAC_RANDOM", name="BLE MAC Randomization",
        description="New BLE device with locally-administered MAC",
        category=RuleCategory.BLE, severity=Severity.LOW,
        cooldown_sec=120, score_points=5,
        evaluate=_eval_ble_mac_randomization,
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
        logger.info(f"Rules engine initialized with {len(self.rules)} rules "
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

                alert = AlertRecord(
                    timestamp=time.time(),
                    bssid=bssid,
                    anomaly_type=rule.id,
                    severity=rule.severity.value,
                    details=f"[{rule.name}] {details}",
                )
                state.alert_queue.put(alert)

                logger.info(f"RULE {rule.id} [{rule.severity.value}] {bssid}: {details}")

        return triggered

    def evaluate_all_devices(self) -> List[dict]:
        """Run rules against all tracked devices."""
        all_triggered = []

        with state.lock:
            bssids = list(state.device_history.keys())

        for bssid in bssids:
            if bssid.startswith("deauth_"):
                continue

            with state.lock:
                dev = state.device_history.get(bssid)
            if not dev:
                continue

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

            results = self.evaluate_device(bssid, ctx)
            all_triggered.extend(results)

        return all_triggered

    def evaluation_loop(self, interval: float = 5.0):
        """
        Background thread target. Periodically evaluates all rules
        against all devices to catch slow-developing threats.
        """
        logger.info(f"Rules evaluation loop started (interval={interval}s)")
        while not state.shutdown.is_set():
            try:
                triggered = self.evaluate_all_devices()
                if triggered:
                    logger.info(f"Periodic scan: {len(triggered)} rules triggered")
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