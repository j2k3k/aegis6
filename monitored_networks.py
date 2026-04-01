"""
Aegis-6 Monitored Networks — Sprint 5

Define expected-state network definitions:
  - SSID → expected BSSIDs, channels, crypto, fingerprints
  - Alert on deviations (unexpected BSSID, crypto change, etc.)
  - Auto-discover from current scan state
  - JSON persistence

This is the nzyme-style "monitored network" workflow that Aegis-6 was missing.
"""

import json
import os
import time
import logging
import threading
from typing import Dict, List, Optional, Set, Tuple
from pathlib import Path

from config import CONFIG

logger = logging.getLogger(__name__)

# ── Persistence ───────────────────────────────────────────────────────────

_NETWORKS_FILE = "monitored_networks.json"
_lock = threading.Lock()
_networks: Dict[str, dict] = {}   # ssid → network definition


def _get_path() -> Path:
    d = Path(CONFIG.get("baseline_dir", "baselines"))
    d.mkdir(parents=True, exist_ok=True)
    return d / _NETWORKS_FILE


def load_networks():
    """Load monitored networks from disk."""
    global _networks
    p = _get_path()
    if not p.exists():
        return
    try:
        with open(p, "r") as f:
            data = json.load(f)
        with _lock:
            _networks = {n["ssid"]: n for n in data if "ssid" in n}
        logger.info(f"Loaded {len(_networks)} monitored networks")
    except Exception as e:
        logger.warning(f"Failed to load monitored networks: {e}")


def save_networks():
    """Persist monitored networks to disk."""
    with _lock:
        data = list(_networks.values())
    p = _get_path()
    try:
        with open(p, "w") as f:
            json.dump(data, f, indent=2, default=str)
    except Exception as e:
        logger.warning(f"Failed to save monitored networks: {e}")


# ── CRUD operations ───────────────────────────────────────────────────────

def get_all_networks() -> List[dict]:
    """Return all monitored network definitions."""
    with _lock:
        return list(_networks.values())


def get_network(ssid: str) -> Optional[dict]:
    """Get a specific monitored network by SSID."""
    with _lock:
        return _networks.get(ssid)


def add_network(definition: dict) -> dict:
    """Add or update a monitored network definition.

    Expected format:
    {
        "ssid": "CorpWiFi",
        "expected_bssids": ["AA:BB:CC:DD:EE:FF", ...],
        "expected_channels": [1, 6, 11],
        "expected_security": "WPA2",     # WPA2, WPA3, WPA2/WPA3, OPEN, etc.
        "expected_fingerprints": [...],   # optional IE hash fingerprints
        "notes": "Main corporate network",
        "enabled": true,
        "alert_on_new_bssid": true,
        "alert_on_crypto_change": true,
        "alert_on_unexpected_channel": true,
    }
    """
    ssid = definition.get("ssid", "").strip()
    if not ssid:
        return {"error": "ssid required"}

    net = {
        "ssid": ssid,
        "expected_bssids": [b.upper() for b in definition.get("expected_bssids", [])],
        "expected_channels": sorted(set(definition.get("expected_channels", []))),
        "expected_security": definition.get("expected_security", ""),
        "expected_fingerprints": definition.get("expected_fingerprints", []),
        "notes": definition.get("notes", ""),
        "enabled": definition.get("enabled", True),
        "alert_on_new_bssid": definition.get("alert_on_new_bssid", True),
        "alert_on_crypto_change": definition.get("alert_on_crypto_change", True),
        "alert_on_unexpected_channel": definition.get("alert_on_unexpected_channel", True),
        "created_at": definition.get("created_at", time.time()),
        "updated_at": time.time(),
    }

    with _lock:
        _networks[ssid] = net
    save_networks()
    return net


def remove_network(ssid: str) -> bool:
    """Remove a monitored network."""
    with _lock:
        if ssid in _networks:
            del _networks[ssid]
    save_networks()
    return True


def update_network(ssid: str, updates: dict) -> Optional[dict]:
    """Partial update to a monitored network."""
    with _lock:
        net = _networks.get(ssid)
        if not net:
            return None
        for key in ("expected_bssids", "expected_channels", "expected_security",
                     "expected_fingerprints", "notes", "enabled",
                     "alert_on_new_bssid", "alert_on_crypto_change",
                     "alert_on_unexpected_channel"):
            if key in updates:
                net[key] = updates[key]
        if "expected_bssids" in updates:
            net["expected_bssids"] = [b.upper() for b in net["expected_bssids"]]
        net["updated_at"] = time.time()
        _networks[ssid] = net
    save_networks()
    return net


# ── Auto-discovery ────────────────────────────────────────────────────────

def discover_networks() -> List[dict]:
    """Auto-discover networks from current scan state.

    Builds network definitions from ssid_bssid_map and device_history.
    Returns list of proposed definitions (not yet saved).
    """
    from state import state

    proposals = []

    # Snapshot both maps under lock to avoid RuntimeError on concurrent mutation
    with state.lock:
        ssid_map = {k: set(v) for k, v in state.ssid_bssid_map.items()}
        dev_channels = {
            bssid: set(dev.channels_seen)
            for bssid, dev in state.device_history.items()
            if hasattr(dev, 'channels_seen')
        }

    for ssid, bssid_set in ssid_map.items():
        if not ssid or ssid == "<HIDDEN>":
            continue

        bssids = set()
        securities = set()
        channels = set()

        for item in bssid_set:
            if isinstance(item, tuple):
                bssid, sec = item
            else:
                bssid = item
                sec = "OPEN"
            bssids.add(bssid.upper())
            securities.add(sec)

        # Gather channels from snapshot
        for bssid in bssids:
            channels.update(dev_channels.get(bssid, set()))

        # Determine primary security
        sec_str = "/".join(sorted(securities)) if securities else "OPEN"

        already_monitored = ssid in _networks

        proposals.append({
            "ssid": ssid,
            "expected_bssids": sorted(bssids),
            "expected_channels": sorted(channels),
            "expected_security": sec_str,
            "bssid_count": len(bssids),
            "already_monitored": already_monitored,
        })

    proposals.sort(key=lambda x: x["bssid_count"], reverse=True)
    return proposals


# ── Evaluation helpers (used by rules) ────────────────────────────────────

def check_bssid(ssid: str, bssid: str) -> Optional[dict]:
    """Check if a BSSID is expected for a monitored SSID.

    Returns anomaly dict if unexpected, None if OK or not monitored.
    """
    with _lock:
        net = _networks.get(ssid)
    if not net or not net.get("enabled") or not net.get("alert_on_new_bssid"):
        return None
    if not net["expected_bssids"]:
        return None  # no expected list = no check
    bssid = bssid.upper()
    if bssid not in net["expected_bssids"]:
        return {
            "ssid": ssid,
            "bssid": bssid,
            "expected_bssids": net["expected_bssids"],
            "anomaly": "unexpected_bssid",
        }
    return None


def check_security(ssid: str, bssid: str, observed_security: str) -> Optional[dict]:
    """Check if observed crypto matches expected for a monitored SSID.

    Returns anomaly dict if mismatch, None if OK.
    """
    with _lock:
        net = _networks.get(ssid)
    if not net or not net.get("enabled") or not net.get("alert_on_crypto_change"):
        return None
    expected = net.get("expected_security", "")
    if not expected:
        return None
    # Normalize for comparison
    obs = observed_security.upper().strip()
    exp = expected.upper().strip()
    # Allow partial match (WPA2 matches WPA2/WPA3)
    if obs in exp or exp in obs:
        return None
    return {
        "ssid": ssid,
        "bssid": bssid,
        "expected_security": expected,
        "observed_security": observed_security,
        "anomaly": "crypto_change",
    }


def check_channel(ssid: str, channel: int) -> Optional[dict]:
    """Check if channel is expected for a monitored SSID.

    Returns anomaly dict if unexpected, None if OK.
    """
    with _lock:
        net = _networks.get(ssid)
    if not net or not net.get("enabled") or not net.get("alert_on_unexpected_channel"):
        return None
    expected = net.get("expected_channels", [])
    if not expected:
        return None
    if channel not in expected:
        return {
            "ssid": ssid,
            "channel": channel,
            "expected_channels": expected,
            "anomaly": "unexpected_channel",
        }
    return None


def get_network_status() -> List[dict]:
    """Get current compliance status for all monitored networks.

    Checks each monitored network against current device state.
    """
    from state import state

    results = []
    for ssid, net in _networks.items():
        if not net.get("enabled"):
            continue

        violations = []
        observed_bssids = set()
        observed_channels = set()
        observed_security = set()

        # Get current BSSIDs for this SSID
        bssid_set = state.ssid_bssid_map.get(ssid, set())
        for item in bssid_set:
            if isinstance(item, tuple):
                bssid, sec = item
            else:
                bssid, sec = item, "OPEN"
            observed_bssids.add(bssid.upper())
            observed_security.add(sec)
            dev = state.device_history.get(bssid)
            if dev:
                observed_channels.update(dev.channels_seen)

        # Check for unexpected BSSIDs
        expected_bssids = set(net.get("expected_bssids", []))
        if expected_bssids:
            unexpected = observed_bssids - expected_bssids
            for b in unexpected:
                violations.append({"type": "unexpected_bssid", "bssid": b})
            missing = expected_bssids - observed_bssids
            for b in missing:
                violations.append({"type": "missing_bssid", "bssid": b})

        # Check crypto
        expected_sec = net.get("expected_security", "")
        if expected_sec:
            for sec in observed_security:
                if sec.upper() not in expected_sec.upper() and expected_sec.upper() not in sec.upper():
                    violations.append({"type": "crypto_mismatch", "observed": sec, "expected": expected_sec})

        # Check channels
        expected_ch = set(net.get("expected_channels", []))
        if expected_ch:
            unexpected_ch = observed_channels - expected_ch
            for ch in unexpected_ch:
                violations.append({"type": "unexpected_channel", "channel": ch})

        results.append({
            "ssid": ssid,
            "enabled": True,
            "expected_bssids": len(expected_bssids),
            "observed_bssids": len(observed_bssids),
            "expected_channels": sorted(net.get("expected_channels", [])),
            "observed_channels": sorted(observed_channels),
            "expected_security": expected_sec,
            "violations": violations,
            "violation_count": len(violations),
            "status": "violation" if violations else "compliant",
        })

    results.sort(key=lambda x: x["violation_count"], reverse=True)
    return results
