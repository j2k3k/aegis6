"""
Rogue AP and evil twin detection rules.
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


def _is_sequential_mac(mac_a: str, mac_b: str, max_distance: int = 4) -> bool:
    """Return True if two MACs differ by at most `max_distance` in the last 3 bytes.

    Multi-BSSID radios allocate sequential addresses (e.g., ...7f:49 and ...7f:4a).
    Matching the first 3 bytes (OUI) is the caller's responsibility.
    """
    try:
        a_bytes = bytes.fromhex(mac_a.replace(":", ""))
        b_bytes = bytes.fromhex(mac_b.replace(":", ""))
        # Compare last 3 bytes as integers
        a_suffix = int.from_bytes(a_bytes[3:], "big")
        b_suffix = int.from_bytes(b_bytes[3:], "big")
        return abs(a_suffix - b_suffix) <= max_distance
    except (ValueError, IndexError):
        return False


def _eval_evil_twin(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect same SSID from different BSSID with mismatched security.

    Same-vendor + same-security + same-SSID APs now emit an INFO-level
    "INFRA_WHITELIST_PROMPT" event asking the user if they want to whitelist
    them as known infrastructure, instead of silently skipping.

    True EVIL_TWIN fires when security differs or vendor differs.
    """
    # Authorized infrastructure is trusted — skip
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""
    ssid = ctx.get("ssid", "")
    security = ctx.get("security", "OPEN")
    if not ssid or ssid == "<hidden>":
        return False, ""

    my_oui = bssid[:8].upper()

    # FIX #1: snapshot the set under lock to avoid iteration race
    with state.lock:
        known = set(state.ssid_bssid_map.get(ssid, set()))

    for known_bssid, known_sec in known:
        if known_bssid == bssid:
            continue
        same_oui = known_bssid[:8].upper() == my_oui
        if same_oui and known_sec == security:
            # Same vendor, same security — likely legitimate mesh/multi-AP
            # Instead of silently suppressing, emit a whitelist prompt
            _emit_whitelist_prompt(bssid, ssid, security, known_bssid, my_oui)
            continue
        if known_sec != security:
            if same_oui and _is_sequential_mac(bssid, known_bssid):
                # Same vendor OUI + sequential MACs + different security.
                # If the sibling is authorized, this is confirmed multi-BSSID
                # config (e.g., Ubiquiti OPEN + WPA3-SAE on same radio).
                sibling_authorized = is_authorized_or_mesh_sibling(known_bssid)
                if sibling_authorized:
                    _emit_whitelist_prompt(bssid, ssid, security, known_bssid, my_oui)
                    continue
                # Sibling not authorized — fire but note the same-OUI context
                return True, (
                    f"SSID '{ssid}' seen on {bssid} ({security}) vs {known_bssid} ({known_sec}) "
                    f"[same-OUI sequential MAC — may be multi-BSSID config, verify manually]"
                )
            # Prioritize security downgrades — attacker cloning with weaker security
            # is the classic evil twin pattern. Upgrades (OPEN→WPA3) are less concerning.
            sec_rank = {"OPEN": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA3": 4,
                        "WPA2/WPA3": 4, "WPA3-SAE": 4}
            new_rank = sec_rank.get(security.split("+")[0] if "+" in security else security, 2)
            known_rank = sec_rank.get(known_sec.split("+")[0] if "+" in known_sec else known_sec, 2)
            if new_rank < known_rank:
                return True, (
                    f"SSID '{ssid}' security DOWNGRADE: {bssid} ({security}) "
                    f"vs {known_bssid} ({known_sec}) — classic evil twin pattern"
                )
            # Security upgrade or lateral change — lower severity, still report
            return True, (
                f"SSID '{ssid}' security mismatch: {bssid} ({security}) "
                f"vs {known_bssid} ({known_sec})"
            )
        # Different OUI, same security — still suspicious
        if not same_oui:
            return True, f"SSID '{ssid}' on different-vendor BSSIDs: {bssid} vs {known_bssid}"
    return False, ""


# Track which BSSIDs we've already prompted for whitelist to avoid spamming
_whitelist_prompted = set()


def _emit_whitelist_prompt(bssid, ssid, security, sibling_bssid, oui):
    """Emit a one-time INFO alert asking user to whitelist same-vendor APs."""
    if bssid in _whitelist_prompted:
        return
    _whitelist_prompted.add(bssid)

    import queue as _q
    from models import AlertRecord
    vendor = ""
    with state.lock:
        dev = state.device_history.get(bssid)
        if dev:
            vendor = getattr(dev, 'vendor', 'Unknown')

    alert = AlertRecord(
        timestamp=time.time(),
        bssid=bssid,
        anomaly_type="INFRA_WHITELIST_PROMPT",
        severity="INFO",
        details=(f"Same-vendor AP detected: {bssid} ({vendor}) broadcasting "
                 f"'{ssid}' ({security}), matching {sibling_bssid}. "
                 f"Whitelist as known infrastructure?"),
    )
    try:
        state.alert_queue.put_nowait(alert)
    except _q.Full:
        pass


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


def _eval_clock_skew_mismatch(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Phase 1C: Two BSSIDs sharing an SSID but having different clock skews
    = rogue AP confirmed at hardware level. This catches evil twins that
    bypass all other heuristics.
    """
    from analysis import compute_clock_skew, compare_clock_skew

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
        # Two authorized APs sharing an SSID with different clock skews
        # is normal mesh behavior — not an evil twin
        if is_authorized_or_mesh_sibling(bssid) and is_authorized_or_mesh_sibling(known_bssid):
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
