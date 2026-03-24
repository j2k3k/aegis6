"""
Rogue AP and evil twin detection rules.
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger("aegis6.rules")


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


def _eval_karma_attack(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect Karma/MANA attacks — AP responding to many different SSIDs."""
    if not dev:
        return False, ""
    ssid_count = len(dev.ssids_probed)
    if ssid_count > 5:
        return True, f"AP responding to {ssid_count} different SSIDs"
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
