"""
Rogue AP and evil twin detection rules.

Evil twin detection uses multi-signal confidence scoring rather than
binary heuristics. Each signal contributes points to a confidence score;
the aggregate determines alert severity. This approach is informed by:

  - Arackaparambil et al. (WiSec 2010): TSF clock skew fingerprinting
  - Yang et al. (IEEE TIFS 2012): ETSniffer multi-parameter correlation
  - Beacon IE structure comparison for detecting cloning tools
  - Sequence number analysis for detecting dual-transmitter spoofing
"""

import time
import logging
import numpy as np
from typing import Tuple, List

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling, compute_clock_skew, compare_clock_skew

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════

def _is_sequential_mac(mac_a: str, mac_b: str, max_distance: int = 4) -> bool:
    """Return True if two MACs differ by at most `max_distance` in the last 3 bytes."""
    try:
        a_bytes = bytes.fromhex(mac_a.replace(":", ""))
        b_bytes = bytes.fromhex(mac_b.replace(":", ""))
        a_suffix = int.from_bytes(a_bytes[3:], "big")
        b_suffix = int.from_bytes(b_bytes[3:], "big")
        return abs(a_suffix - b_suffix) <= max_distance
    except (ValueError, IndexError):
        return False


_SEC_RANK = {
    "OPEN": 0, "WEP": 1, "WPA": 2, "WPA2": 3,
    "WPA3": 4, "WPA2/WPA3": 4, "WPA3-SAE": 4,
}


def _sec_level(security: str) -> int:
    """Normalize a security string to a numeric rank."""
    base = security.split("+")[0] if "+" in security else security
    return _SEC_RANK.get(base, 2)


# ═══════════════════════════════════════════════════════════════════
#  Signal scoring functions — each returns (points, reason)
# ═══════════════════════════════════════════════════════════════════

def _sig_clock_skew(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Clock skew mismatch = different hardware oscillator."""
    similarity = compare_clock_skew(bssid, peer_bssid)
    if similarity == 0.0:
        return 0, ""  # Not enough data
    if similarity < 0.3:
        skew_a = compute_clock_skew(bssid)
        skew_b = compute_clock_skew(peer_bssid)
        ppm_a = skew_a.get("skew_ppm", "?") if skew_a else "?"
        ppm_b = skew_b.get("skew_ppm", "?") if skew_b else "?"
        return 40, f"clock_skew: {ppm_a}PPM vs {ppm_b}PPM (sim={similarity:.2f})"
    if similarity < 0.6:
        return 15, f"clock_skew: marginal similarity={similarity:.2f}"
    return 0, ""


def _sig_beacon_ie_structure(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Compare beacon IE type sets between two same-SSID BSSIDs.

    Cloning tools (hostapd, mana, wifiphisher) rarely replicate the full
    set of vendor-specific and capability IEs from the target AP.
    """
    with state.lock:
        my_ie = state.beacon_hash_baseline.get(bssid, "")
        peer_ie = state.beacon_hash_baseline.get(peer_bssid, "")
    if not my_ie or not peer_ie:
        return 0, ""
    if my_ie != peer_ie:
        return 35, f"beacon_ie: structure mismatch ({bssid[:8]} vs {peer_bssid[:8]})"
    return 0, ""


def _sig_sn_anomaly(bssid: str) -> Tuple[int, str]:
    """Sequence number monotonicity violations = two transmitters on one BSSID."""
    from detection.airsnitch import check_sn_monotonicity
    violations, transitions = check_sn_monotonicity(bssid, window_sec=60.0)
    if transitions < 10:
        return 0, ""  # Not enough data
    violation_rate = violations / transitions
    if violation_rate > 0.15:
        return 30, f"seq_num: {violations}/{transitions} backward jumps ({violation_rate:.0%})"
    if violation_rate > 0.05:
        return 15, f"seq_num: {violations}/{transitions} backward jumps ({violation_rate:.0%})"
    return 0, ""


def _sig_security_mismatch(security: str, peer_sec: str) -> Tuple[int, str]:
    """Security downgrade = classic evil twin; upgrade = less concerning."""
    if security == peer_sec:
        return 0, ""
    my_rank = _sec_level(security)
    peer_rank = _sec_level(peer_sec)
    if my_rank < peer_rank:
        return 20, f"security: DOWNGRADE {security} vs {peer_sec}"
    return 8, f"security: mismatch {security} vs {peer_sec}"


def _sig_vendor_mismatch(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Different OUI = different manufacturer."""
    my_oui = bssid[:8].upper()
    peer_oui = peer_bssid[:8].upper()
    if my_oui != peer_oui:
        return 15, f"vendor: different OUI ({my_oui} vs {peer_oui})"
    return 0, ""


def _sig_rssi_bimodal(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Two APs at different locations have different RSSI profiles."""
    with state.lock:
        dev_a = state.device_history.get(bssid)
        dev_b = state.device_history.get(peer_bssid)
    if not dev_a or not dev_b:
        return 0, ""
    sigs_a = list(dev_a.signal_history)
    sigs_b = list(dev_b.signal_history)
    if len(sigs_a) < 5 or len(sigs_b) < 5:
        return 0, ""
    mean_a = float(np.mean(sigs_a[-20:]))
    mean_b = float(np.mean(sigs_b[-20:]))
    delta = abs(mean_a - mean_b)
    # Same physical AP broadcasting multi-BSSID: delta < 5dBm
    # Different location: delta typically > 10dBm
    if delta > 15:
        return 10, f"rssi: {delta:.0f}dBm gap (mean {mean_a:.0f} vs {mean_b:.0f})"
    if delta > 8:
        return 5, f"rssi: {delta:.0f}dBm gap"
    return 0, ""


def _sig_beacon_jitter(bssid: str) -> Tuple[int, str]:
    """Elevated clock jitter = software AP (hostapd/Pineapple).

    Hardware APs have jitter < 50µs; software APs on general-purpose
    CPUs typically show > 200µs from scheduling variance.
    """
    skew = compute_clock_skew(bssid)
    if not skew or skew.get("sample_count", 0) < 30:
        return 0, ""
    jitter = skew.get("jitter_us", 0)
    if jitter > 500:
        return 10, f"jitter: {jitter:.0f}µs (software AP signature)"
    if jitter > 200:
        return 5, f"jitter: {jitter:.0f}µs (elevated)"
    return 0, ""


# ═══════════════════════════════════════════════════════════════════
#  Dampeners — reduce score for benign indicators
# ═══════════════════════════════════════════════════════════════════

def _dampener_same_vendor(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Same vendor OUI = more likely legitimate multi-AP setup."""
    if bssid[:8].upper() == peer_bssid[:8].upper():
        return -15, "same_vendor_oui"
    return 0, ""


def _dampener_sequential_mac(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Sequential MACs = multi-BSSID radio (one physical AP, multiple BSSIDs)."""
    if bssid[:8].upper() == peer_bssid[:8].upper() and _is_sequential_mac(bssid, peer_bssid):
        return -15, "sequential_mac"
    return 0, ""


def _dampener_both_established(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Both APs present and stable for a long time = less likely attack."""
    with state.lock:
        dev_a = state.device_history.get(bssid)
        dev_b = state.device_history.get(peer_bssid)
    if not dev_a or not dev_b:
        return 0, ""
    now = time.time()
    try:
        age_a = now - dev_a.first_seen
        age_b = now - dev_b.first_seen
        both_old = age_a > 600 and age_b > 600
    except (TypeError, AttributeError):
        return 0, ""
    # Both present 10+ minutes with stable signal
    if both_old:
        sigs_a = list(dev_a.signal_history)
        sigs_b = list(dev_b.signal_history)
        std_a = float(np.std(sigs_a[-20:])) if len(sigs_a) >= 5 else 99
        std_b = float(np.std(sigs_b[-20:])) if len(sigs_b) >= 5 else 99
        if std_a < 6.0 and std_b < 6.0:
            return -15, "both_stable_10min+"
    return 0, ""


def _dampener_authorized_sibling(peer_bssid: str) -> Tuple[int, str]:
    """Peer BSSID is authorized = this is a known AP, less suspicious."""
    if is_authorized_or_mesh_sibling(peer_bssid):
        return -10, "peer_authorized"
    return 0, ""


# ═══════════════════════════════════════════════════════════════════
#  Main confidence scorer
# ═══════════════════════════════════════════════════════════════════

def _score_evil_twin_pair(bssid: str, peer_bssid: str, ssid: str,
                          security: str, peer_sec: str) -> Tuple[int, List[str]]:
    """Compute confidence score for a (bssid, peer_bssid) pair sharing an SSID.

    Returns (score, [signal_reasons]).
    Positive signals add points; dampeners subtract.
    """
    signals = []
    total = 0

    # --- Positive signals ---
    for pts, reason in [
        _sig_clock_skew(bssid, peer_bssid),
        _sig_beacon_ie_structure(bssid, peer_bssid),
        _sig_sn_anomaly(bssid),
        _sig_security_mismatch(security, peer_sec),
        _sig_vendor_mismatch(bssid, peer_bssid),
        _sig_rssi_bimodal(bssid, peer_bssid),
        _sig_beacon_jitter(bssid),
    ]:
        if pts > 0:
            total += pts
            signals.append(f"+{pts} {reason}")

    # --- Dampeners ---
    for pts, reason in [
        _dampener_same_vendor(bssid, peer_bssid),
        _dampener_sequential_mac(bssid, peer_bssid),
        _dampener_both_established(bssid, peer_bssid),
        _dampener_authorized_sibling(peer_bssid),
    ]:
        if pts < 0:
            total += pts
            signals.append(f"{pts} {reason}")

    return max(total, 0), signals


def _eval_evil_twin(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Multi-signal confidence-scored evil twin detection.

    Compares this BSSID against all other BSSIDs broadcasting the same SSID.
    Each comparison produces a confidence score from multiple independent
    signals (clock skew, beacon IE structure, sequence numbers, security,
    vendor OUI, RSSI profile, beacon jitter) minus dampeners (same vendor,
    sequential MAC, long-lived stability, authorized sibling).

    Thresholds:
      >= 60  →  HIGH alert (strong evidence)
      >= 40  →  MEDIUM alert (moderate evidence, investigate)
      <  40  →  suppress (insufficient evidence)
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    ssid = ctx.get("ssid", "")
    security = ctx.get("security", "OPEN")
    if not ssid or ssid in ("<hidden>", "<HIDDEN>", ""):
        return False, ""

    with state.lock:
        known = set(state.ssid_bssid_map.get(ssid, set()))

    best_score = 0
    best_peer = ""
    best_signals: List[str] = []
    best_peer_sec = ""

    for known_bssid, known_sec in known:
        if known_bssid == bssid:
            continue
        # Skip if both are authorized — legitimate multi-AP
        if is_authorized_or_mesh_sibling(bssid) and is_authorized_or_mesh_sibling(known_bssid):
            continue

        score, signals = _score_evil_twin_pair(
            bssid, known_bssid, ssid, security, known_sec
        )
        if score > best_score:
            best_score = score
            best_peer = known_bssid
            best_signals = signals
            best_peer_sec = known_sec

    # Thresholds
    high_threshold = CONFIG.get("evil_twin_high_threshold", 60)
    med_threshold = CONFIG.get("evil_twin_med_threshold", 40)

    if best_score >= high_threshold:
        signal_summary = "; ".join(best_signals[:4])  # Top signals for readability
        return True, (
            f"Evil twin HIGH confidence ({best_score}pts): "
            f"SSID '{ssid}' on {bssid} ({security}) vs {best_peer} ({best_peer_sec}) "
            f"[{signal_summary}]"
        )
    if best_score >= med_threshold:
        signal_summary = "; ".join(best_signals[:3])
        return True, (
            f"Evil twin MEDIUM confidence ({best_score}pts): "
            f"SSID '{ssid}' on {bssid} ({security}) vs {best_peer} ({best_peer_sec}) "
            f"[{signal_summary}]"
        )
    return False, ""


def _eval_karma_attack(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect Karma/MANA attacks — AP responding to many different SSIDs."""
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    if not dev:
        return False, ""
    ssid_count = len(dev.ssids_probed)
    # Legitimate APs respond to a handful of SSIDs (multi-SSID configs).
    # Karma/MANA responds to ALL probes — threshold of 15+ filters normal behavior.
    karma_threshold = CONFIG.get("karma_ssid_threshold", 15)
    if ssid_count > karma_threshold:
        return True, f"AP responding to {ssid_count} different SSIDs (threshold: {karma_threshold})"
    return False, ""


def _eval_hidden_ssid(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Enhanced hidden SSID detection.
    Escalates severity when multiple hidden SSIDs cluster by timing/proximity.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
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

            # Proximity check: RSSI within configured dBm = likely same area
            rssi_prox = CONFIG.get("hidden_ssid_rssi_proximity_dbm", 15)
            other_rssi = other_dev.signal_history[-1] if other_dev.signal_history else -100
            if abs(my_rssi - other_rssi) < rssi_prox:
                hidden_neighbors += 1

            # Timing check: appeared within configured window of each other
            timing_win = CONFIG.get("hidden_ssid_timing_window", 60)
            if abs(dev.first_seen - other_dev.first_seen) < timing_win:
                timing_correlated += 1

    # Escalate based on cluster size — mesh networks normally have 5-10+
    # hidden BSSIDs (backhaul links). Only alert on truly anomalous clusters.
    min_cluster = CONFIG.get("hidden_ssid_cluster_min", 8)
    min_timing = CONFIG.get("hidden_ssid_timing_min", 5)
    if hidden_neighbors >= min_cluster and timing_correlated >= min_timing:
        # OUI diversity check: if all hidden BSSIDs share the same OUI,
        # this is almost certainly legitimate mesh backhaul (Ubiquiti, TP-Link, etc.)
        my_oui = bssid[:8].upper()
        neighbor_ouis = set()
        with state.lock:
            for other_bssid in state.hidden_ssid_map:
                if other_bssid != bssid:
                    neighbor_ouis.add(other_bssid[:8].upper())
        neighbor_ouis.add(my_oui)
        if len(neighbor_ouis) <= 1:
            # All same vendor — legitimate mesh backhaul, not rogue
            return False, ""

        return True, (
            f"Hidden SSID cluster: {hidden_neighbors + 1} hidden APs in proximity "
            f"from {len(neighbor_ouis)} vendors, "
            f"{timing_correlated + 1} appeared within 60s — possible rogue mesh"
        )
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


## _eval_clock_skew_mismatch REMOVED — integrated into EVIL_TWIN confidence scorer (_sig_clock_skew).


def _eval_beacon_hash_change(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 4A: Detect beacon *structural* changes for known APs.

    Raw beacon content hashes are useless — TIM bitmap, counters, and
    channel-switch IEs change every beacon interval. Instead, track the
    *set of IE type IDs* present. A structural change (IEs added or removed)
    indicates firmware change, AP replacement, or rogue impersonation.

    Only fires when the set of IE IDs changes 3+ times in 5 minutes —
    legitimate firmware upgrades happen once, not repeatedly.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    # Use IE structure (set of IE type IDs) instead of content hash
    ie_structure = ctx.get("beacon_ie_ids", "")
    if not ie_structure:
        # Fall back to beacon_hash if ie_ids not available (legacy compat)
        ie_structure = ctx.get("beacon_hash", "")
    if not ie_structure:
        return False, ""

    now = time.time()
    change_window = CONFIG.get("beacon_hash_change_window", 300)  # 5 min
    change_threshold = CONFIG.get("beacon_hash_change_threshold", 3)  # structural changes

    with state.lock:
        baseline = state.beacon_hash_baseline.get(bssid)
        if not baseline:
            state.beacon_hash_baseline[bssid] = ie_structure
            return False, ""
        if baseline == ie_structure:
            return False, ""

        # Track structural changes (not every hash — only when structure differs)
        if not hasattr(state, '_beacon_hash_history'):
            state._beacon_hash_history = {}
        history = state._beacon_hash_history.setdefault(bssid, [])
        history.append((now, ie_structure))
        # Prune old entries
        history[:] = [(t, h) for t, h in history if now - t < change_window]

        # Update baseline to latest
        state.beacon_hash_baseline[bssid] = ie_structure

        # Count distinct IE structures in window
        distinct = len(set(h for _, h in history))

    if distinct >= change_threshold:
        return True, (
            f"Beacon IE structure unstable for {bssid}: "
            f"{distinct} distinct IE layouts in {change_window}s "
            f"— possible AP replacement or compromise"
        )
    return False, ""
