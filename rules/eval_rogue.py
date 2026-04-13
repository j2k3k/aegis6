"""Rogue AP and evil twin detection rules."""

import time
import logging
import numpy as np
from typing import Tuple, List

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling, compute_clock_skew, compare_clock_skew

logger = logging.getLogger(__name__)


def _is_sequential_mac(mac_a: str, mac_b: str, max_distance: int = 4) -> bool:
    """Check if two MACs differ by at most max_distance in the last 3 bytes."""
    try:
        a_bytes = bytes.fromhex(mac_a.replace(":", ""))
        b_bytes = bytes.fromhex(mac_b.replace(":", ""))
        a_suffix = int.from_bytes(a_bytes[3:], "big")
        b_suffix = int.from_bytes(b_bytes[3:], "big")
        return abs(a_suffix - b_suffix) <= max_distance
    except (ValueError, IndexError):
        return False


_SEC_RANK = {"OPEN": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA3": 4, "WPA2/WPA3": 4, "WPA3-SAE": 4}

# Known enterprise vendor OUIs (first 6 chars: vendor:XX:XX)
_ENTERPRISE_VENDOR_OUIS = {
    "00:1B:21",  # Cisco
    "58:6D:8F",  # Cisco
    "AC:F3:11",  # Cisco
    "00:26:99",  # Aruba
    "00:0B:85",  # Aruba
    "14:CC:20",  # Aruba
    "00:1A:1E",  # Ruckus
    "00:13:10",  # Ruckus
    "04:F0:21",  # Ruckus
    "BC:37:3B",  # Ubiquiti
    "00:27:22",  # Ubiquiti
    "80:2A:A8",  # Ubiquiti
}

# Known mesh network vendor OUIs for hidden SSID clustering
# Hidden SSIDs are normal for mesh backhaul networks
_MESH_VENDOR_OUIS = {
    "00:18:01",  # eero (Amazon)
    "A8:1E:84",  # eero (Amazon)
    "AC:62:E6",  # eero (Amazon)
    "B0:B9:8A",  # Google Nest Wifi
    "5C:CF:7F",  # Google Nest Wifi
    "78:CA:39",  # Google Nest Wifi
    "BC:37:3B",  # Ubiquiti (backhaul)
    "00:27:22",  # Ubiquiti (backhaul)
    "2C:5A:3D",  # TP-Link Deco
    "BC:50:4D",  # TP-Link Deco
    "C4:6E:1F",  # Netgear Orbi
    "A0:04:60",  # Netgear Orbi
    "00:09:BF",  # ASUS AiMesh
    "0C:8B:FD",  # ASUS AiMesh
}


def _sec_level(security: str) -> int:
    """Normalize security string to numeric rank."""
    base = security.split("+")[0] if "+" in security else security
    return _SEC_RANK.get(base, 2)


def _sig_clock_skew(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Clock skew mismatch = different hardware oscillator.

    NOTE: Attackers can match clock skew characteristics through careful timing,
    so this has moderate reliability for evil twin detection. It's kept as a
    supporting signal but should not be the sole indicator. Based on academic
    research from Dartmouth, Columbia, and WiSec conference papers.
    """
    similarity = compare_clock_skew(bssid, peer_bssid)
    if similarity == 0.0:
        return 0, ""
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
    """Compare beacon IE type sets between same-SSID BSSIDs."""
    with state.lock:
        my_ie = state.beacon_hash_baseline.get(bssid, "")
        peer_ie = state.beacon_hash_baseline.get(peer_bssid, "")
    if not my_ie or not peer_ie:
        return 0, ""
    if my_ie != peer_ie:
        return 35, f"beacon_ie: structure mismatch ({bssid[:8]} vs {peer_bssid[:8]})"
    return 0, ""


def _sig_ie_order(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Compare IE ordering between same-SSID BSSIDs.

    Same model + firmware produces identical IE ordering. Evil twins built with
    different software (hostapd, mdk4, wifiphisher) diverge even when individual
    IEs are cloned, because the insertion order differs.

    Scored as a strong signal (30pts) because IE ordering is hard to replicate
    without matching the exact driver/firmware stack.
    """
    if not state.ie_fingerprint_engine:
        return 0, ""

    engine = state.ie_fingerprint_engine
    with engine._lock:
        profile_a = engine._profiles.get(bssid)
        profile_b = engine._profiles.get(peer_bssid)
        if not profile_a or not profile_b:
            return 0, ""
        order_a = profile_a.baseline_ie_order
        order_b = profile_b.baseline_ie_order

    if not order_a or not order_b:
        return 0, ""
    if order_a == order_b:
        return 0, ""

    # Measure divergence via positional symmetric difference
    set_a = set(enumerate(order_a))
    set_b = set(enumerate(order_b))
    diff = len(set_a ^ set_b)
    total = max(len(order_a), len(order_b), 1)
    divergence = diff / (2 * total)

    if divergence > 0.4:
        return 30, f"ie_order: {divergence:.0%} divergence ({len(order_a)} vs {len(order_b)} IEs)"
    if divergence > 0.2:
        return 20, f"ie_order: {divergence:.0%} divergence ({len(order_a)} vs {len(order_b)} IEs)"
    return 0, ""


def _sig_sn_anomaly(bssid: str) -> Tuple[int, str]:
    """Sequence number monotonicity violations = two transmitters on one BSSID.

    Strong indicator per academic research: sequence number violations require
    either cloned hardware or multiple physical transmitters. Attackers cannot
    easily spoof or match legitimate sequence patterns.
    """
    from detection.airsnitch import check_sn_monotonicity
    violations, transitions = check_sn_monotonicity(bssid, window_sec=60.0)
    if transitions < 10:
        return 0, ""
    violation_rate = violations / transitions
    if violation_rate > 0.15:
        return 25, f"seq_num: {violations}/{transitions} backward jumps ({violation_rate:.0%})"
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


def _sig_vendor_oui_beacon_mismatch(bssid: str) -> Tuple[int, str]:
    """Vendor OUI claims enterprise vendor but beacon lacks expected vendor-specific IEs.

    Attackers may spoof OUIs of known vendors to appear legitimate, but typically
    lack the proper vendor-specific information elements in beacons. This is a
    strong indicator of spoofing.
    """
    my_oui = bssid[:6].upper()
    # Normalize to colon format for comparison
    my_oui_normalized = f"{my_oui[0:2]}:{my_oui[2:4]}:{my_oui[4:6]}"

    # Check if the OUI claims to be from an enterprise vendor
    is_enterprise_oui = my_oui_normalized in _ENTERPRISE_VENDOR_OUIS

    if not is_enterprise_oui:
        return 0, ""

    # Check beacon IE structure for vendor-specific IEs
    with state.lock:
        beacon_ie = state.beacon_hash_baseline.get(bssid, "")

    # Look for vendor-specific IE patterns (typical for Cisco, Aruba, Ruckus, etc.)
    # Vendor-specific IEs are typically indicated in IE structure
    has_vendor_ie = (
        "221" in beacon_ie or  # Vendor Specific IE type
        "DD" in beacon_ie or   # Hex representation
        "vendor" in beacon_ie.lower()
    )

    if is_enterprise_oui and not has_vendor_ie:
        return 15, (
            f"vendor_oui_mismatch: OUI {my_oui_normalized} claims enterprise vendor "
            f"but beacon lacks vendor-specific IEs"
        )

    return 0, ""


def _sig_rssi_bimodal(bssid: str, peer_bssid: str) -> Tuple[int, str]:
    """Two APs at different locations have different RSSI profiles."""
    with state.lock:
        dev_a = state.device_history.get(bssid)
        dev_b = state.device_history.get(peer_bssid)
    if not dev_a or not dev_b or len(dev_a.signal_history) < 5 or len(dev_b.signal_history) < 5:
        return 0, ""
    sigs_a = list(dev_a.signal_history)[-20:]
    sigs_b = list(dev_b.signal_history)[-20:]
    delta = abs(float(np.mean(sigs_a)) - float(np.mean(sigs_b)))
    if delta > 15:
        return 10, f"rssi: {delta:.0f}dBm gap"
    if delta > 8:
        return 5, f"rssi: {delta:.0f}dBm gap"
    return 0, ""


def _sig_beacon_jitter(bssid: str) -> Tuple[int, str]:
    """Elevated clock jitter = software AP (hostapd/Pineapple).

    NOTE: Beacon jitter correlates with channel congestion and device load,
    not specifically with rogue APs. This is a minor supporting signal only.
    Academic research shows it has low reliability for evil twin detection.
    """
    skew = compute_clock_skew(bssid)
    if not skew or skew.get("sample_count", 0) < 30:
        return 0, ""
    jitter = skew.get("jitter_us", 0)
    if jitter > 500:
        return 3, f"jitter: {jitter:.0f}µs (potential software AP, low confidence)"
    if jitter > 200:
        return 2, f"jitter: {jitter:.0f}µs (elevated, minor signal)"
    return 0, ""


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
        if age_a > 600 and age_b > 600:
            sigs_a = list(dev_a.signal_history)[-20:]
            sigs_b = list(dev_b.signal_history)[-20:]
            std_a = float(np.std(sigs_a)) if len(sigs_a) >= 5 else 99
            std_b = float(np.std(sigs_b)) if len(sigs_b) >= 5 else 99
            if std_a < 6.0 and std_b < 6.0:
                return -15, "both_stable_10min+"
    except (TypeError, AttributeError):
        pass
    return 0, ""


def _dampener_authorized_sibling(peer_bssid: str) -> Tuple[int, str]:
    """Peer BSSID is authorized = this is a known AP, less suspicious."""
    if is_authorized_or_mesh_sibling(peer_bssid):
        return -10, "peer_authorized"
    return 0, ""


def _score_evil_twin_pair(bssid: str, peer_bssid: str, ssid: str,
                          security: str, peer_sec: str) -> Tuple[int, List[str]]:
    """Compute confidence score for (bssid, peer_bssid) pair sharing an SSID.

    Scoring based on academic research from Dartmouth, Columbia, and WiSec
    conference papers on evil twin and rogue AP detection.
    """
    signals = []
    total = 0

    for pts, reason in [
        _sig_clock_skew(bssid, peer_bssid),
        _sig_beacon_ie_structure(bssid, peer_bssid),
        _sig_ie_order(bssid, peer_bssid),
        _sig_sn_anomaly(bssid),
        _sig_security_mismatch(security, peer_sec),
        _sig_vendor_mismatch(bssid, peer_bssid),
        _sig_vendor_oui_beacon_mismatch(bssid),
        _sig_rssi_bimodal(bssid, peer_bssid),
        _sig_beacon_jitter(bssid),
        _dampener_same_vendor(bssid, peer_bssid),
        _dampener_sequential_mac(bssid, peer_bssid),
        _dampener_both_established(bssid, peer_bssid),
        _dampener_authorized_sibling(peer_bssid),
    ]:
        if pts != 0:
            total += pts
            signals.append(f"{'+' if pts > 0 else ''}{pts} {reason}")

    return max(total, 0), signals


def _eval_evil_twin(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Multi-signal confidence-scored evil twin detection."""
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
        if is_authorized_or_mesh_sibling(bssid) and is_authorized_or_mesh_sibling(known_bssid):
            continue

        score, signals = _score_evil_twin_pair(bssid, known_bssid, ssid, security, known_sec)
        if score > best_score:
            best_score = score
            best_peer = known_bssid
            best_signals = signals
            best_peer_sec = known_sec

    high_threshold = CONFIG.get("evil_twin_high_threshold", 60)
    med_threshold = CONFIG.get("evil_twin_med_threshold", 40)

    if best_score >= high_threshold:
        signal_summary = "; ".join(best_signals[:4])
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
    """Detect Karma/MANA attacks — AP responding to many different SSIDs.

    Modern devices (iOS 14+, Android 10+) mitigate KARMA by using broadcast
    probes instead of directed probes. MANA effectiveness is ~30% of what it was
    in older literature. Therefore, we require higher SSID counts to flag, since
    legitimate multi-SSID APs are common.
    """
    if is_authorized_or_mesh_sibling(bssid) or not dev:
        return False, ""
    ssid_count = len(dev.ssids_probed)
    karma_threshold = CONFIG.get("karma_ssid_threshold", 20)
    if ssid_count > karma_threshold:
        return True, f"AP responding to {ssid_count} different SSIDs (threshold: {karma_threshold})"
    return False, ""


def _eval_hidden_ssid(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Enhanced hidden SSID detection with clustering and mesh vendor exceptions.

    Research shows hidden SSIDs are normal for mesh backhaul networks (eero, Google Wifi,
    Ubiquiti, etc.). This detection has very high false positive risk. Legitimate mesh
    networks cluster multiple devices with hidden SSIDs in close proximity.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    ssid = ctx.get("ssid", "")
    if ssid not in ("", "<hidden>", "<HIDDEN>"):
        return False, ""

    if not dev or len(dev.signal_history) < 3:
        return False, ""

    my_rssi = dev.signal_history[-1] if dev.signal_history else -100
    hidden_neighbors = 0
    timing_correlated = 0

    with state.lock:
        for other_bssid, _other_ssid in state.hidden_ssid_map.items():
            if other_bssid == bssid:
                continue
            other_dev = state.device_history.get(other_bssid)
            if not other_dev or len(other_dev.signal_history) < 2:
                continue
            rssi_prox = CONFIG.get("hidden_ssid_rssi_proximity_dbm", 15)
            other_rssi = other_dev.signal_history[-1] if other_dev.signal_history else -100
            if abs(my_rssi - other_rssi) < rssi_prox:
                hidden_neighbors += 1
            timing_win = CONFIG.get("hidden_ssid_timing_window", 60)
            if abs(dev.first_seen - other_dev.first_seen) < timing_win:
                timing_correlated += 1

    min_cluster = CONFIG.get("hidden_ssid_cluster_min", 12)
    min_timing = CONFIG.get("hidden_ssid_timing_min", 5)
    if hidden_neighbors >= min_cluster and timing_correlated >= min_timing:
        my_oui = bssid[:6].upper()
        my_oui_normalized = f"{my_oui[0:2]}:{my_oui[2:4]}:{my_oui[4:6]}"
        neighbor_ouis = {my_oui_normalized}

        # Check if all devices in cluster are from known mesh vendors
        all_mesh_vendors = True
        with state.lock:
            for other_bssid in state.hidden_ssid_map:
                if other_bssid != bssid:
                    other_oui = other_bssid[:6].upper()
                    other_oui_normalized = f"{other_oui[0:2]}:{other_oui[2:4]}:{other_oui[4:6]}"
                    neighbor_ouis.add(other_oui_normalized)
                    if other_oui_normalized not in _MESH_VENDOR_OUIS:
                        all_mesh_vendors = False

        # If all vendors in the cluster are known mesh vendors, don't alert
        if all_mesh_vendors and my_oui_normalized in _MESH_VENDOR_OUIS:
            return False, ""

        return True, (
            f"Hidden SSID cluster: {hidden_neighbors + 1} hidden APs in proximity "
            f"from {len(neighbor_ouis)} vendors, "
            f"{timing_correlated + 1} appeared within 60s — possible rogue mesh"
        )
    return False, ""


def _eval_shared_probe_ssid(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect multiple devices probing for the same unknown SSID."""
    with state.lock:
        probed = state.probe_tracker.get(bssid, set())
        if not probed:
            return False, ""
        suspicious_ssids = []
        for ssid in probed:
            clients_probing = state.shared_probe_ssids.get(ssid, set())
            if len(clients_probing) >= 3:
                known_aps = state.ssid_bssid_map.get(ssid, set())
                if not known_aps:
                    suspicious_ssids.append((ssid, len(clients_probing)))
    if suspicious_ssids:
        ssid_name, count = max(suspicious_ssids, key=lambda x: x[1])
        return True, (
            f"'{ssid_name}' probed by {count} devices but no AP broadcasts it "
            f"— possible mesh network discovery"
        )
    return False, ""


def _eval_beacon_hash_change(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect beacon structural changes for known APs.

    Research shows IE (Information Element) changes are normal during:
    - Firmware updates and patches
    - Configuration changes (security, channels, SSID, etc.)
    - Environmental changes (channel switching, WPA3 upgrades)

    However, RAPID changes within seconds are more suspicious than gradual changes
    over minutes, as legitimate updates typically involve planned reconfigurations.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    ie_structure = ctx.get("beacon_ie_ids", "") or ctx.get("beacon_hash", "")
    if not ie_structure:
        return False, ""

    now = time.time()
    change_window = CONFIG.get("beacon_hash_change_window", 120)
    change_threshold = CONFIG.get("beacon_hash_change_threshold", 4)

    with state.lock:
        baseline = state.beacon_hash_baseline.get(bssid)
        if not baseline:
            state.beacon_hash_baseline[bssid] = ie_structure
            return False, ""
        if baseline == ie_structure:
            return False, ""

        history = state._beacon_hash_history[bssid]  # defaultdict(deque(maxlen=50))
        history.append((now, ie_structure))
        # Evict entries outside the change window (deque is already bounded)
        while history and history[0][0] < now - change_window:
            history.popleft()
        state.beacon_hash_baseline[bssid] = ie_structure
        distinct = len(set(h for _, h in history))

    if distinct >= change_threshold:
        return True, (
            f"Beacon IE structure unstable for {bssid}: "
            f"{distinct} distinct IE layouts in {change_window}s "
            f"— possible AP replacement or compromise"
        )
    return False, ""


def _eval_ie_fingerprint_mutation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect IE fingerprint mutations via the IE fingerprinting engine.

    A mutation indicates that the beacon IE structure (ordering, lengths) changed
    unexpectedly. This can indicate a software AP or an attack.

    ISP gateways and consumer routers legitimately mutate IEs (band steering,
    WMM parameter updates, channel switch announcements), so known commercial
    vendors get a higher threshold before alerting.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not state.ie_fingerprint_engine:
        return False, ""

    result = state.ie_fingerprint_engine.check_mutation(bssid)
    if result:
        mutation_count, reason = result

        # ISP gateways legitimately change IE structures — require more mutations
        from analysis.mesh_utils import COMMERCIAL_MESH_VENDORS, get_oui_prefix
        oui = get_oui_prefix(bssid)
        if oui in COMMERCIAL_MESH_VENDORS:
            vendor_mutation_min = CONFIG.get("ie_mutation_vendor_threshold", 15)
            if mutation_count < vendor_mutation_min:
                return False, ""

        return True, f"IE fingerprint mutation for {bssid}: {reason}"

    return False, ""


def _eval_ie_fingerprint_clone(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect clones: BSSIDs with identical IE fingerprint but different clock skew.

    A clone has the same IE structure as another BSSID but a noticeably different
    clock skew, indicating different hardware oscillators and thus a different device.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not state.ie_fingerprint_engine:
        return False, ""

    result = state.ie_fingerprint_engine.check_clone(bssid)
    if result:
        legitimate_bssid, reason = result
        return True, reason

    return False, ""


def _eval_ie_order_mismatch(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect IE ordering divergence between same-SSID BSSIDs.

    Same vendor/model/firmware produces identical IE ordering in beacons.
    A BSSID broadcasting the same SSID but with significantly different IE
    ordering is likely running different software — a strong evil twin indicator.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not state.ie_fingerprint_engine:
        return False, ""

    ssid = ctx.get("ssid", "")
    result = state.ie_fingerprint_engine.check_order_mismatch(bssid, ssid)
    if result:
        peer_bssid, reason = result
        return True, reason

    return False, ""


def _eval_mana_quiet(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect MANA/EAPHammer quiet-mode evil twin.

    Traditional beacon-based evil twin detection misses quiet-mode MANA because
    it doesn't broadcast (no beacons). However, it responds to directed probes
    and can respond to multiple SSIDs (Karma-like behavior).

    Quiet MANA characteristics:
    - Probe response rate >> beacon rate (or no beacons at all)
    - Responds to multiple SSIDs
    - Often appears on same channel as legitimate AP with matching SSID
    - May have RSSI characteristics (strength, jitter) different from beacon

    Detection logic:
    1. Check if device has received probe_response but few/no beacons
    2. Check if it responds to multiple SSIDs (Karma-like multi-SSID)
    3. Correlate with other evil twin signals (clock skew, IE structure)
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    bssid = bssid.upper()

    # Count beacons and probe responses
    with state.lock:
        probe_response_count = len(state.probe_response_tracker.get(bssid, set()))
        # Beacons are tracked indirectly: if beacon_seen is True, we've seen at least one
        beacon_seen = getattr(dev, 'beacon_seen', False)

    # If we've seen many probe responses but no beacons, suspicious
    if probe_response_count == 0:
        return False, ""

    if not beacon_seen and probe_response_count >= 3:
        # Has responded to 3+ probes but never broadcast a beacon
        # Typical of quiet-mode MANA
        logger.debug(
            f"MANA quiet-mode candidate: {bssid} has {probe_response_count} "
            f"probe responses but no beacons"
        )
        return True, (
            f"MANA quiet-mode candidate: {bssid} responded to {probe_response_count} "
            f"probe requests but has not broadcast any beacons — quiet-mode evil twin"
        )

    # Check for multi-SSID Karma-like behavior
    ssids_advertised = set()
    ssids_from_probes = set()

    # Get SSIDs from beacon (if any)
    if dev and dev.last_ssid:
        ssids_advertised.add(dev.last_ssid)

    # Get SSIDs from probe responses
    # Probe responses are indexed as BSSID→set of SSIDs (approximate check)
    with state.lock:
        # probe_response_tracker[bssid] is a Set[str] of SSIDs
        probed_ssids = state.probe_response_tracker.get(bssid, set())

    if probed_ssids:
        ssids_from_probes.update(probed_ssids)

    # Merge (in quiet mode, most SSIDs come from probes)
    all_ssids = ssids_advertised | ssids_from_probes
    all_ssids.discard("")
    all_ssids.discard("<HIDDEN>")

    # Karma = responds to multiple unique SSIDs with single BSSID
    multi_ssid_threshold = CONFIG.get("mana_quiet_multi_ssid_threshold", 2)
    if len(all_ssids) >= multi_ssid_threshold and probe_response_count >= 5:
        return True, (
            f"MANA Karma multi-SSID quiet mode: {bssid} responds to "
            f"{len(all_ssids)} distinct SSIDs ({', '.join(sorted(all_ssids))}) "
            f"with {probe_response_count} probe responses, no consistent beacon"
        )

    return False, ""
