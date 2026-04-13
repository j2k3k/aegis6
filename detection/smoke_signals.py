"""Detect covert ESP-Mesh-Lite deployments using locally-administered MACs.

Targets attacks like "Smoke Signals" that evade standard mesh detection by:
  - Deriving locally-administered MACs (hiding Espressif OUI)
  - Using keyed SSID transforms (opaque 12-char hex strings)
  - Running mesh-lite (not 802.11s) with custom vendor IEs
  - Splitting AP/STA onto separate MACs (last-byte XOR 0x01)

Detection signals that do NOT rely on OUI matching:
  1. LAA flag + ESP32-class PHY fingerprint
  2. AP/STA MAC pairing (differ by 1 in last byte)
  3. Vendor IE cohort (multiple LAA MACs share same vendor IE signature)
  4. Hex SSID pattern (exactly 12 hex characters, high entropy)
  5. Same-channel LAA cluster (N+ LAA MACs appearing within time window)
  6. PHY homogeneity (identical HT caps across LAA cluster)
"""

from __future__ import annotations

import re
import time
import logging
from collections import defaultdict
from typing import Any, Optional

from state import state
from config import CONFIG
from analysis.mesh_utils import (
    extract_information_elements as _iterate_ies,
    ESPRESSIF_IE_OUI_BYTES,
    STANDARD_VENDOR_IE_OUIS,
    get_oui_prefix,
    is_authorized,
)
from analysis.mac_utils import is_mac_randomized as is_locally_administered

logger = logging.getLogger(__name__)

_HEX12_RE = re.compile(r'^[0-9a-f]{12}$')

# ── Cached aggregation state (rebuilt on interval, not per-score) ──
_cache_last_rebuild: float = 0.0
_cache_mac_pairs: set = set()          # {(mac_a, mac_b), ...}
_cache_vie_cohorts: dict = {}          # {(oui_hex, subtype): [bssid, ...]}
_cache_channel_clusters: dict = {}     # {channel: [bssid, ...]}
_cache_phy_groups: dict = {}           # {(ht_cap, width_20mhz): [bssid, ...]}


# ── Helpers ───────────────────────────────────────────────


def is_hex12_ssid(ssid: str) -> bool:
    """Check if SSID is exactly 12 lowercase hex characters."""
    return bool(ssid and _HEX12_RE.match(ssid))


def _mac_bytes_differ_by_one(mac_a: str, mac_b: str) -> bool:
    """Check if two MACs differ only in the LSB of the last byte (ESP-IDF AP/STA pattern)."""
    try:
        a = mac_a.upper().replace("-", ":").split(":")
        b = mac_b.upper().replace("-", ":").split(":")
        if len(a) != 6 or len(b) != 6:
            return False
        # First 5 bytes must match exactly
        if a[:5] != b[:5]:
            return False
        # Last byte must differ by exactly 1
        return abs(int(a[5], 16) - int(b[5], 16)) == 1
    except (ValueError, IndexError):
        return False


# ── Tracking ──────────────────────────────────────────────


def track_smoke_signals_beacon(bssid: str, ssid: str, channel: int,
                                pkt: Any, phy: dict, timestamp: float) -> None:
    """Track beacon from a potential covert mesh node.

    Called from beacon handler for every beacon. Only records LAA MACs
    with ESP32-class PHY characteristics.
    """
    if not is_locally_administered(bssid):
        return
    if is_authorized(bssid):
        return

    # ESP32-class PHY: HT capable, no VHT, no HE
    has_ht = phy.get("has_ht", False)
    has_vht = phy.get("has_vht", False)
    has_he = phy.get("has_he", False)
    if not has_ht or has_vht or has_he:
        return  # Not ESP32-class

    bssid_upper = bssid.upper()

    # Extract vendor IEs (non-standard only) — stored as list for JSON safety
    vendor_ie_sigs = []
    for eid, info in _iterate_ies(pkt):
        if eid == 221 and len(info) >= 4:
            oui = bytes(info[:3])
            subtype = info[3]
            if oui not in STANDARD_VENDOR_IE_OUIS:
                sig = [oui.hex(), subtype]
                if sig not in vendor_ie_sigs:
                    vendor_ie_sigs.append(sig)

    ht_cap = phy.get("ht_cap", 0)
    channel_width = phy.get("channel_width_set", 0)

    with state.lock:
        tracker = state.smoke_signals_tracker
        is_new = bssid_upper not in tracker
        node = tracker.get(bssid_upper, {})
        prev_count = node.get("beacon_count", 0)
        node.update({
            "bssid": bssid_upper,
            "ssid": ssid,
            "channel": channel,
            "ht_cap": ht_cap,
            "channel_width_20mhz": channel_width == 0,
            "vendor_ie_sigs": vendor_ie_sigs,
            "is_hex12_ssid": is_hex12_ssid(ssid),
            "last_seen": timestamp,
            "beacon_count": prev_count + 1,
        })
        if is_new:
            node["first_seen"] = timestamp
        tracker[bssid_upper] = node

        # Index MAC pair at insert time (O(n) amortized, not O(n²) at score time)
        if is_new:
            pairs = state.smoke_signals_mac_pairs
            for existing_mac in tracker:
                if existing_mac != bssid_upper and _mac_bytes_differ_by_one(bssid_upper, existing_mac):
                    lo, hi = sorted((bssid_upper, existing_mac))
                    pairs.add((lo, hi))


def _rebuild_caches(timestamp: float) -> None:
    """Rebuild aggregation caches from tracker state. Called at most once per interval."""
    global _cache_last_rebuild, _cache_vie_cohorts, _cache_channel_clusters, _cache_phy_groups

    interval = CONFIG.get("smoke_signals_cache_interval", 5.0)
    if timestamp - _cache_last_rebuild < interval:
        return

    vie_min = CONFIG.get("smoke_signals_vie_cohort_min", 3)
    ch_min = CONFIG.get("smoke_signals_channel_cluster_min", 3)
    phy_min = CONFIG.get("smoke_signals_phy_group_min", 3)
    cluster_window = CONFIG.get("smoke_signals_cluster_window", 300.0)
    cutoff = timestamp - cluster_window

    vie_groups: dict[tuple, list[str]] = defaultdict(list)
    ch_groups: dict[int, list[str]] = defaultdict(list)
    phy_groups: dict[tuple, list[str]] = defaultdict(list)

    with state.lock:
        for bssid, node in state.smoke_signals_tracker.items():
            # Vendor IE cohorts
            for sig in node.get("vendor_ie_sigs", []):
                vie_groups[tuple(sig)].append(bssid)
            # Channel clusters (only recent nodes)
            if node.get("first_seen", 0) >= cutoff:
                ch_groups[node.get("channel", 0)].append(bssid)
            # PHY homogeneity
            key = (node.get("ht_cap", 0), node.get("channel_width_20mhz", False))
            phy_groups[key].append(bssid)

    _cache_vie_cohorts = {sig: macs for sig, macs in vie_groups.items() if len(macs) >= vie_min}
    _cache_channel_clusters = {ch: macs for ch, macs in ch_groups.items() if len(macs) >= ch_min}
    _cache_phy_groups = {key: macs for key, macs in phy_groups.items() if len(macs) >= phy_min}
    _cache_last_rebuild = timestamp


# ── Composite Scoring ─────────────────────────────────────


def score_smoke_signals(bssid: str, timestamp: float) -> tuple[int, list[str]]:
    """Composite score for covert mesh-lite node (0–100+).

    Scoring:
      +15  LAA MAC (always true if we're scoring — precondition)
      +20  ESP32-class PHY (HT-only, no VHT/HE) — also precondition
      +15  Hex SSID (12 lowercase hex chars)
      +10  20MHz-only channel width
      +25  Vendor IE cohort (3+ LAA MACs share same non-standard vendor IE)
      +25  AP/STA MAC pair (differ by 1 in last byte)
      +20  Same-channel LAA cluster (3+ LAA MACs, same channel, within window)
      +15  PHY homogeneous group (3+ identical HT cap + width)
      +10  Espressif vendor IE OUI present
    """
    score = 0
    evidence = []
    bssid_upper = bssid.upper()

    # Snapshot node + pairs under a single lock acquisition
    with state.lock:
        node = state.smoke_signals_tracker.get(bssid_upper)
        if not node:
            return 0, []
        # Gate: require at least 2 beacons to reduce transient noise
        if node.get("beacon_count", 0) < 2:
            return 0, []
        # Copy what we need
        node = dict(node)
        mac_pairs = set(state.smoke_signals_mac_pairs)

    # Rebuild caches if stale (interval-gated, not per-call)
    _rebuild_caches(timestamp)

    # --- Preconditions (always satisfied if tracked) ---
    score += 15
    evidence.append("locally-administered MAC")

    score += 20
    evidence.append("ESP32-class PHY (HT-only)")

    # --- SSID ---
    if node.get("is_hex12_ssid"):
        score += 15
        evidence.append(f"hex12 SSID '{node['ssid']}'")

    # --- 20MHz ---
    if node.get("channel_width_20mhz"):
        score += 10
        evidence.append("20MHz-only")

    # --- Espressif vendor IE OUI ---
    for sig in node.get("vendor_ie_sigs", []):
        oui_hex, subtype = sig[0], sig[1]
        try:
            oui_bytes = bytes.fromhex(oui_hex)
            if oui_bytes in ESPRESSIF_IE_OUI_BYTES:
                score += 10
                evidence.append(f"Espressif vendor IE (OUI={oui_hex}, sub=0x{subtype:02x})")
                break
        except (ValueError, TypeError):
            continue

    # --- Vendor IE cohort (from cache) ---
    for sig, macs in _cache_vie_cohorts.items():
        if bssid_upper in macs:
            score += 25
            evidence.append(
                f"vendor IE cohort: {len(macs)} LAA MACs share "
                f"OUI={sig[0]} sub=0x{sig[1]:02x}")
            break

    # --- AP/STA MAC pair (from indexed pairs, O(1) lookup) ---
    for pair in mac_pairs:
        if bssid_upper in pair:
            partner = pair[1] if pair[0] == bssid_upper else pair[0]
            score += 25
            evidence.append(f"AP/STA MAC pair with {partner} (last-byte ±1)")
            break

    # --- Channel cluster (from cache) ---
    channel = node.get("channel", 0)
    if channel in _cache_channel_clusters and bssid_upper in _cache_channel_clusters[channel]:
        cluster_size = len(_cache_channel_clusters[channel])
        score += 20
        evidence.append(f"channel {channel} LAA cluster ({cluster_size} nodes)")

    # --- PHY homogeneity (from cache) ---
    phy_key = (node.get("ht_cap", 0), node.get("channel_width_20mhz", False))
    if phy_key in _cache_phy_groups and bssid_upper in _cache_phy_groups[phy_key]:
        group_size = len(_cache_phy_groups[phy_key])
        score += 15
        evidence.append(f"PHY homogeneous group ({group_size} identical)")

    return min(score, 155), evidence


def get_smoke_signals_summary() -> dict[str, Any]:
    """Summary of all tracked covert mesh candidates."""
    with state.lock:
        nodes = dict(state.smoke_signals_tracker)
        pair_count = len(state.smoke_signals_mac_pairs)

    if not nodes:
        return {"detected": False, "node_count": 0}

    channels: dict[str, int] = defaultdict(int)
    hex_ssid_count = 0
    for _bssid, node in nodes.items():
        channels[node.get("channel", 0)] += 1
        if node.get("is_hex12_ssid"):
            hex_ssid_count += 1

    _rebuild_caches(time.time())

    return {
        "detected": True,
        "node_count": len(nodes),
        "channels": dict(channels),
        "hex_ssid_nodes": hex_ssid_count,
        "vendor_ie_cohorts": len(_cache_vie_cohorts),
        "mac_pairs": pair_count,
    }
