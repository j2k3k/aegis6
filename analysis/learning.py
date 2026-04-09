"""Learning mode — baseline environment capture."""
from __future__ import annotations
import time
import logging
from typing import List

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


def start_learning_mode(duration: float = 300.0):
    """
    Begin learning phase. During this period, all observed devices
    are recorded as 'normal' environment. After the duration,
    devices that remained stable are auto-whitelisted for reduced
    false positives.
    """
    with state.lock:
        state._operator.learning_mode = True
        state._operator.learning_start = time.time()
        state._operator.learning_duration = duration
        state._operator.learned_devices.clear()

    # Start autoencoder baseline collection alongside device learning
    if getattr(state, 'autoencoder_engine', None):
        state.autoencoder_engine.start_collection()

    logger.info(f"Learning mode started ({duration}s), "
                f"monitor={getattr(state, 'monitor_mode_active', 'unknown')}, "
                f"device_history={len(state.device_history)}")




def learn_device(bssid: str, ssid: str, vendor: str,
                 security: str, he_capable: bool, channel: int,
                 timestamp: float, signal_dbm: int = -100,
                 frequency: int = 2437):
    """Record a device observation during learning mode.
    Tracks RSSI samples + frequency for distance estimation."""
    # Fast path: skip lock acquisition if not learning
    # Read directly from domain to avoid instance-dict shadowing issues
    if not state._operator.learning_mode:
        return
    with state.lock:
        if not state._operator.learning_mode:
            return
        if bssid not in state._operator.learned_devices:
            state._operator.learned_devices[bssid] = {
                "ssid": ssid,
                "vendor": vendor,
                "security": security,
                "he_capable": he_capable,
                "channels": {channel},
                "first_seen": timestamp,
                "last_seen": timestamp,
                "beacon_count": 1,
                "rssi_samples": [signal_dbm],
                "frequency": frequency,
            }
        else:
            dev = state._operator.learned_devices[bssid]
            dev["last_seen"] = timestamp
            dev["beacon_count"] += 1
            dev["channels"].add(channel)
            dev["rssi_samples"].append(signal_dbm)
            if len(dev["rssi_samples"]) > 200:
                dev["rssi_samples"] = dev["rssi_samples"][-200:]
            if frequency:
                dev["frequency"] = frequency
            if ssid and ssid != "<HIDDEN>":
                dev["ssid"] = ssid


def finish_learning() -> List[str]:
    """
    End learning phase. Devices seen consistently throughout the
    learning period (beacon_count >= 10) are considered stable
    and eligible for auto-whitelist.

    Returns list of BSSIDs that are recommended for authorization.
    """
    stable_threshold = CONFIG.get("learning_stable_beacons", 10)
    recommendations = []

    with state.lock:
        state._operator.learning_mode = False
        for bssid, profile in state._operator.learned_devices.items():
            if bssid in state.authorized_devices:
                continue
            if profile["beacon_count"] >= stable_threshold:
                recommendations.append(bssid)

    total_learned = len(state._operator.learned_devices)
    logger.info(
        f"Learning complete: {total_learned} devices seen, "
        f"{len(recommendations)} stable (>={stable_threshold} beacons)"
    )

    # Auto-train autoencoder on collected baseline samples
    ae = getattr(state, 'autoencoder_engine', None)
    if ae and ae._collecting:
        try:
            result = ae.train()
            if "error" in result:
                logger.warning(f"Autoencoder auto-train: {result['error']}")
            else:
                logger.info(f"Autoencoder trained on baseline: "
                            f"loss={result.get('final_loss', '?')}, "
                            f"threshold={result.get('threshold', '?')}")
        except Exception as e:
            logger.warning(f"Autoencoder auto-train failed: {e}")

    return recommendations


def is_learned_device(bssid: str) -> bool:
    """Check if a device was seen during learning phase."""
    with state.lock:
        return bssid in state._operator.learned_devices
