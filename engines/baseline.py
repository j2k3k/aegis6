"""
Aegis-6 Baseline Scanning
Capture a snapshot of the current RF environment and compare
future scans against it to highlight changes.

FIX: Uses canonical DeviceState field names (ssids_probed, channels_seen,
     signal_history) instead of backward-compat aliases.
"""

from __future__ import annotations

import os
import json
import time
import logging
import numpy as np
from typing import Dict, List, Optional, Tuple, Any

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


def _baselines_dir() -> str:
    d = str(CONFIG["baseline_dir"])
    os.makedirs(d, exist_ok=True)
    return d


def _baseline_path(name: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_ " else "_" for c in name)
    return os.path.join(_baselines_dir(), f"{safe}.json")


def list_baselines() -> List[dict[str, Any]]:
    """List all saved baselines."""
    d = _baselines_dir()
    results = []
    for f in sorted(os.listdir(d)):
        if f.endswith(".json"):
            try:
                with open(os.path.join(d, f), "r") as fh:
                    data = json.load(fh)
                    results.append({
                        "name": data.get("name", f[:-5]),
                        "created_at": data.get("created_at", 0),
                        "device_count": len(data.get("devices", {})),
                        "filename": f,
                    })
            except Exception as e:
                logger.debug(f"Skipping corrupt baseline file {f}: {e}")
                continue
    return results


def _get_device_ssid(dev: Any) -> str:
    """Get best SSID from a device using canonical fields."""
    if hasattr(dev, "last_ssid") and dev.last_ssid:
        return str(dev.last_ssid)
    if dev.ssids_probed:
        return str(next(iter(dev.ssids_probed)))
    return ""


def _get_device_avg_signal(dev: Any) -> float:
    """Get average of last 20 signal readings using canonical field."""
    if dev.signal_history:
        return float(np.mean(list(dev.signal_history)[-20:]))
    return -100.0


def _snapshot_device(bssid: str, dev: Any) -> dict[str, Any]:
    """Build a serializable dict from a DeviceState using canonical fields."""
    return {
        "bssid": bssid,
        "ssid": _get_device_ssid(dev),
        "vendor": dev.vendor,
        "security": dev.security,
        "he_capable": dev.he_capable,
        "mfp_capable": dev.mfp_capable,
        "channels": sorted(dev.channels_seen),
        "avg_signal": _get_device_avg_signal(dev),
    }


def capture_baseline(name: str) -> bool:
    """Snapshot current devices as a baseline."""
    devices = {}
    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue
            devices[bssid] = _snapshot_device(bssid, dev)
        gps_snapshot = dict(state.gps_cache)

    if not devices:
        logger.warning("No devices to baseline")
        return False

    data = {
        "name": name,
        "created_at": time.time(),
        "gps": gps_snapshot,
        "devices": devices,
    }

    try:
        path = _baseline_path(name)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        logger.info(f"Baseline saved: {name} ({len(devices)} devices)")
        return True
    except Exception as e:
        logger.error(f"Failed to save baseline: {e}")
        return False


def load_baseline(name: str) -> Optional[Dict[str, Any]]:
    """Load a baseline from disk."""
    path = _baseline_path(name)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r") as f:
            loaded: dict[str, Any] = json.load(f)
            return loaded
    except Exception as e:
        logger.error(f"Failed to load baseline: {e}")
        return None


def activate_baseline(name: str) -> bool:
    """Load a baseline for active comparison and recompute thresholds.

    Returns True only if baseline loaded AND thresholds recomputed.
    On threshold failure, the baseline is still set (detection works)
    but the caller is informed via False return.
    """
    data = load_baseline(name)
    if not data:
        return False
    state.active_baseline = data
    logger.info(f"Baseline activated: {name}")

    # Recompute detection thresholds with baseline context
    try:
        from config import resolve_thresholds, CONFIG, DEFAULTS
        resolve_thresholds(data)
        logger.info(f"Thresholds recomputed with baseline context "
                    f"({len(data.get('devices', {}))} devices)")
        # Field validation snapshot
        from engines.threshold_resolver import log_resolution_snapshot, compute_baseline_context
        ctx = compute_baseline_context(data)
        env = CONFIG.get("deployment_environment", "corporate")
        log_resolution_snapshot(CONFIG, DEFAULTS, env, ctx, trigger="baseline_activate")
    except Exception as e:
        logger.error(f"Threshold resolution after baseline activate failed: {e}")
        return False

    return True


def deactivate_baseline() -> bool:
    """Stop baseline comparison and recompute thresholds without baseline.

    Returns True if thresholds were successfully recomputed.
    """
    state.active_baseline = None
    logger.info("Baseline deactivated")

    # Recompute thresholds without baseline context
    try:
        from config import resolve_thresholds, CONFIG, DEFAULTS
        resolve_thresholds(None)
        logger.info("Thresholds recomputed without baseline context")
        from engines.threshold_resolver import log_resolution_snapshot
        env = CONFIG.get("deployment_environment", "corporate")
        log_resolution_snapshot(CONFIG, DEFAULTS, env, None, trigger="baseline_deactivate")
        return True
    except Exception as e:
        logger.error(f"Threshold resolution after baseline deactivate failed: {e}")
        return False


def compare_to_baseline() -> Dict[str, Any]:
    """
    Compare current environment to loaded baseline.
    Returns new devices, missing devices, and changed devices.
    """
    baseline = state.active_baseline
    if not baseline:
        return {"active": False}

    baseline_devs = baseline.get("devices", {})
    current_devs = {}

    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue
            current_devs[bssid] = _snapshot_device(bssid, dev)

    # New devices (in current, not in baseline)
    new_devices: list[dict[str, Any]] = []
    for bssid, cur_dev in current_devs.items():
        if bssid not in baseline_devs:
            new_devices.append(cur_dev)

    # Missing devices (in baseline, not in current)
    missing_devices: list[dict[str, Any]] = []
    for bssid, base_dev in baseline_devs.items():
        if bssid not in current_devs:
            missing_devices.append(base_dev)

    # Changed devices (in both, but different)
    changed_devices = []
    for bssid in set(baseline_devs) & set(current_devs):
        old = baseline_devs[bssid]
        new = current_devs[bssid]
        changes = []

        if old.get("security") != new.get("security"):
            changes.append(f"Security: {old.get('security')} → {new.get('security')}")
        if old.get("ssid") != new.get("ssid"):
            changes.append(f"SSID: {old.get('ssid')} → {new.get('ssid')}")
        if old.get("he_capable") != new.get("he_capable"):
            changes.append(f"WiFi6: {old.get('he_capable')} → {new.get('he_capable')}")
        if old.get("mfp_capable") != new.get("mfp_capable"):
            changes.append(f"MFP: {old.get('mfp_capable')} → {new.get('mfp_capable')}")

        sig_diff = abs(new.get("avg_signal", -100) - old.get("avg_signal", -100))
        if sig_diff > 15:
            changes.append(f"Signal: {old.get('avg_signal', -100):.0f} → "
                           f"{new.get('avg_signal', -100):.0f} dBm")

        if changes:
            changed_devices.append({**new, "changes": changes})

    # Emit alerts for significant changes
    for new_dev in new_devices:
        state.emit_alert("BASELINE_NEW_DEVICE", new_dev["bssid"], "MEDIUM",
                         f"New: {new_dev.get('ssid', '?')} ({new_dev.get('vendor', '?')})",
                         cooldown=120.0)

    for chg_dev in changed_devices:
        for change in chg_dev.get("changes", []):
            if "Security" in change:
                state.emit_alert("BASELINE_CHANGED_SECURITY", chg_dev["bssid"],
                                 "HIGH", change, cooldown=120.0)

    return {
        "active": True,
        "baseline_name": baseline.get("name", "?"),
        "baseline_date": baseline.get("created_at", 0),
        "baseline_device_count": len(baseline_devs),
        "current_device_count": len(current_devs),
        "new_devices": new_devices,
        "missing_devices": missing_devices,
        "changed_devices": changed_devices,
    }


def delete_baseline(name: str) -> bool:
    """Delete a saved baseline."""
    path = _baseline_path(name)
    try:
        if os.path.exists(path):
            os.remove(path)
            return True
    except Exception as e:
        logger.debug(f"Failed to delete baseline file {path}: {e}")
    return False


def check_drift() -> Tuple[float, Dict[str, Any]]:
    """
    Check baseline drift: compare current device count vs baseline device count.

    Returns:
        (drift_percentage, details_dict)
        If no baseline is active, returns (0.0, {"active": False})
    """
    baseline = state.active_baseline
    if not baseline:
        return 0.0, {"active": False}

    baseline_device_count = len(baseline.get("devices", {}))
    if baseline_device_count == 0:
        return 0.0, {"active": True, "baseline_device_count": 0, "drift": 0.0}

    current_device_count = 0
    with state.lock:
        for bssid in state.device_history.keys():
            if not bssid.startswith("deauth_"):
                current_device_count += 1

    drift_pct = abs(current_device_count - baseline_device_count) / baseline_device_count * 100.0

    details = {
        "active": True,
        "baseline_device_count": baseline_device_count,
        "current_device_count": current_device_count,
        "drift_percentage": drift_pct,
    }

    # Log warning if drift exceeds threshold
    max_drift = CONFIG.get("baseline_max_drift_percent", 20)
    if drift_pct > max_drift:
        logger.warning(f"Baseline drift detected: {drift_pct:.1f}% (baseline: "
                      f"{baseline_device_count} devices, current: {current_device_count})")
        state.emit_alert("BASELINE_DRIFT", "baseline",
                        "MEDIUM", f"Drift: {drift_pct:.1f}%", cooldown=300.0)

    return drift_pct, details


def check_baseline_age() -> Dict[str, Any]:
    """
    Check if active baseline is older than max_age_days.
    Emits warning if baseline is stale.

    Returns:
        dict with age_days, max_age_days, is_stale status
    """
    baseline = state.active_baseline
    if not baseline:
        return {"active": False}

    baseline_ts = baseline.get("created_at", 0)
    current_ts = time.time()
    age_seconds = current_ts - baseline_ts
    age_days = age_seconds / (24 * 3600)

    max_age_days = CONFIG.get("baseline_max_age_days", 30)
    is_stale = age_days > max_age_days

    details = {
        "active": True,
        "baseline_name": baseline.get("name", "?"),
        "age_days": age_days,
        "max_age_days": max_age_days,
        "is_stale": is_stale,
    }

    if is_stale:
        logger.warning(f"Baseline is stale: {age_days:.1f} days old "
                      f"(max: {max_age_days} days) — {baseline.get('name', '?')}")
        state.emit_alert("BASELINE_STALE", "baseline",
                        "LOW", f"Baseline age: {age_days:.1f} days", cooldown=86400.0)

    return details
