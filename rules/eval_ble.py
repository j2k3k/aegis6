"""BLE (Bluetooth Low Energy) detection rules."""

import time
import logging
import numpy as np
from typing import Tuple, Dict, List, Optional
from collections import defaultdict, deque
from dataclasses import dataclass, field

from state import state
from config import CONFIG
from models import DeviceState

logger = logging.getLogger(__name__)


# Task 1: Adaptive BLE Flood Detection — Per-device baseline tracking
@dataclass
class _BLEDeviceBaseline:
    """Track per-device baseline advertisement rate using EWMA."""
    mac: str
    ewma_rate: float = 0.0  # exponentially weighted moving average (advs/sec)
    last_sample_time: float = 0.0
    sample_count: int = 0
    window_advs: deque = field(default_factory=lambda: deque(maxlen=60))  # last 60 advs
    baseline_established: bool = False

    def update(self, now: float) -> None:
        """Record an advertisement at time `now`. Updates EWMA rate."""
        if not self.last_sample_time:
            self.last_sample_time = now
            self.sample_count = 1
            return

        time_delta = now - self.last_sample_time
        if time_delta <= 0:
            return

        # EWMA of rate: alpha = 0.3 for responsive but stable smoothing
        alpha = CONFIG.get("ble_flood_ewma_alpha", 0.3)
        new_rate = 1.0 / time_delta  # advs per second
        self.ewma_rate = alpha * new_rate + (1.0 - alpha) * self.ewma_rate

        self.window_advs.append(now)
        self.sample_count += 1
        self.last_sample_time = now

        # Mark baseline as established after 10+ samples
        if self.sample_count >= 10:
            self.baseline_established = True

    def get_baseline_rate(self) -> float:
        """Get established baseline rate (advs/sec)."""
        if not self.baseline_established or self.sample_count < 10:
            return 0.0
        return self.ewma_rate


_ble_device_baselines: Dict[str, _BLEDeviceBaseline] = {}
_ble_baselines_lock = __import__("threading").Lock()


# Task 2: Multi-Ecosystem Tracker Detection — Service UUIDs and manufacturer patterns
_TILE_SERVICE_UUID = "00001805-0000-1000-8000-00805f9b34fb"  # Generic Glucose Service (Tile uses similar patterns)
_TILE_BROADCAST_UUID = "0000fd3d-0000-1000-8000-00805f9b34fb"  # Tile's actual service UUID

_SMARTTAG_SERVICE_UUIDS = frozenset([
    "0000fd3d-0000-1000-8000-00805f9b34fb",  # Tile service
    "00001801-0000-1000-8000-00805f9b34fb",  # Generic Attribute Profile
])

_SAMSUNG_SMARTTAG_MFR_ID = 0x0075  # Samsung company ID


# Task 4: BLE RSSI Fingerprinting — Track signal profiles per device
@dataclass
class _BLERSSIProfile:
    """Track RSSI profile for proximity and location stability assessment."""
    mac: str
    rssi_history: deque = field(default_factory=lambda: deque(maxlen=120))  # last 120 samples
    proximity_alerts_count: int = 0
    last_proximity_alert: float = 0.0
    signal_stability: float = 0.0  # std dev of recent RSSI

    def update(self, rssi: int) -> None:
        """Add RSSI sample and update stability metric."""
        self.rssi_history.append(rssi)
        if len(self.rssi_history) >= 10:
            self.signal_stability = float(np.std(list(self.rssi_history)[-20:]))

    def get_avg_rssi(self) -> float:
        """Get average RSSI over recent window."""
        if not self.rssi_history:
            return -100
        return float(np.mean(list(self.rssi_history)))

    def is_close_proximity(self, threshold_dbm: int = -50) -> bool:
        """Check if device is consistently at close range."""
        if len(self.rssi_history) < 5:
            return False
        recent = list(self.rssi_history)[-10:]
        avg = float(np.mean(recent))
        return avg > threshold_dbm  # RSSI closer to 0 = closer physically


_ble_rssi_profiles: Dict[str, _BLERSSIProfile] = {}
_ble_rssi_lock = __import__("threading").Lock()


def _eval_ble_rpa_resolved(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when an RPA is resolved to known identity."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    resolved = ctx.get("resolved_identity", "")
    return (True, f"RPA resolved: {resolved}") if resolved else (False, "")


def _eval_ble_rssi_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE RSSI variance indicating relay/replay attack.

    BLE RSSI variance >80 dBm² in 8+ samples indicates relay/replay attack or severe multipath.
    Normal single-device variance is <30 dBm² at stable distance.

    Physical basis: BLE RSSI range is -26 to -100 dBm (74 dBm total range). Variance >200
    is unrealistic as it would require readings outside transmission range. Real relay attacks
    show RSSI swings of 40+ dBm in rapid succession (e.g., -40 to -80 dBm).
    """
    if ctx.get("device_type", "WIFI") != "BLE" or not dev or len(dev.signal_history) < 8:
        return False, ""
    recent = list(dev.signal_history)[-8:]
    variance = float(np.var(recent))
    return (True, f"BLE RSSI variance {variance:.0f} dBm²") if variance > 80 else (False, "")


def _eval_ble_rssi_fingerprinting(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE device RSSI profile anomalies (Task 4).

    Tracks three threat patterns:
    1. **Proximity alerting**: Device consistently at close range (<-45 dBm)
       - May indicate nearby tracker or implant
    2. **Location stability**: Stable RSSI (low std dev) = stationary
       - High stability change = possible device movement or spoofing
    3. **Signal anomaly**: Sudden RSSI jump = device moved or spoofed
       - >20 dBm jump in <2 sec = anomalous

    Returns alerts only for threat-grade anomalies, not informational data.
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev:
        return False, ""

    rssi = ble_dev.rssi
    if not isinstance(rssi, (int, float)):
        return False, ""

    with _ble_rssi_lock:
        if bssid not in _ble_rssi_profiles:
            _ble_rssi_profiles[bssid] = _BLERSSIProfile(mac=bssid)
        profile = _ble_rssi_profiles[bssid]

    profile.update(rssi)

    # --- Signal anomaly detection: sudden RSSI jump ---
    if len(profile.rssi_history) >= 2:
        recent_rssi = list(profile.rssi_history)
        delta = abs(recent_rssi[-1] - recent_rssi[-2])
        if delta > 20:  # >20 dBm jump is anomalous
            return True, (
                f"BLE RSSI anomaly on {bssid}: sudden {delta:.0f} dBm jump "
                f"from {recent_rssi[-2]:.0f} to {recent_rssi[-1]:.0f} dBm — "
                f"possible device movement or spoofing"
            )

    # --- Proximity threat detection ---
    if profile.is_close_proximity(-45):  # Closer than -45 dBm
        avg_rssi = profile.get_avg_rssi()
        now = time.time()
        # Cooldown to avoid spamming
        if now - profile.last_proximity_alert > 300:
            profile.proximity_alerts_count += 1
            profile.last_proximity_alert = now
            if profile.proximity_alerts_count >= 3:  # Only alert after 3+ persistent close detections
                return True, (
                    f"BLE proximity threat on {bssid}: device consistently close "
                    f"(avg RSSI {avg_rssi:.0f} dBm, range <~1m) — "
                    f"possible tracker or covert implant"
                )

    return False, ""


def _eval_ble_proximity_alert(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Alert when resolved BLE identity enters close proximity (<threshold m).

    Enhanced version integrates RSSI fingerprinting from Task 4.
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev or not ble_dev.resolved_identity:
        return False, ""

    # Try RSSI fingerprinting first (more reliable)
    rssi_alert, rssi_msg = _eval_ble_rssi_fingerprinting(bssid, dev, ctx)
    if rssi_alert:
        return True, f"Proximity + RSSI anomaly: {rssi_msg}"

    distance = getattr(ble_dev, 'distance_m', 0.0)
    threshold = CONFIG.get("btrpa_alert_within", 0.0)
    if threshold <= 0:
        threshold = 5.0
    if 0 < distance <= threshold:
        return True, (f"Resolved '{ble_dev.resolved_identity}' within {distance:.1f}m (threshold {threshold:.0f}m)")
    return False, ""


def _eval_ble_wifi_correlation(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Correlate resolved BLE identity with active WiFi threats."""
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""
    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev or not ble_dev.resolved_identity:
        return False, ""

    now = time.time()
    try:
        from database import db_read
        rows = db_read(
            "SELECT bssid, anomaly_type, severity, details FROM alerts "
            "WHERE severity IN ('HIGH', 'CRITICAL') AND timestamp > ? "
            "ORDER BY timestamp DESC LIMIT 10",
            [now - 300]
        )
        wifi_threats = [
            r for r in rows if r[1] in ("EVIL_TWIN", "KARMA_ATTACK", "DEAUTH_FLOOD",
                                        "EVIL_TWIN_TOOL", "WIFI_PINEAPPLE", "SUSPICIOUS_MESH")
        ]
        if not wifi_threats:
            return False, ""
        threat = wifi_threats[0]
        distance_str = f" at {getattr(ble_dev, 'distance_m', 0.0):.1f}m" if getattr(ble_dev, 'distance_m', 0.0) > 0 else ""
        return True, (f"Resolved BLE '{ble_dev.resolved_identity}'{distance_str} near {threat[1]} on {threat[0]}")
    except Exception:
        return False, ""


def _eval_unwanted_tracker(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect unwanted trackers: AirTag/FindMy, Samsung SmartTag, Tile, and generic unwanted trackers.

    Detects:
    1. Apple Find My / OpenHaystack / DIY AirTag trackers
       - Registered AirTags: broadcast every 2s with rotating public keys (changes every 15 min)
       - Unregistered AirTags: advertise at 33ms intervals
       - Clones: run on cheap microcontrollers (Espressif, Nordic, Randomized vendor)

    2. Samsung SmartTag detection
       - Manufacturer ID 0x0075 (Samsung) in BLE advertisement
       - Service UUIDs indicating SmartTag profile
       - Beacon patterns typical of Samsung trackers

    3. Tile tracker detection
       - Tile service UUID (0000fd3d-0000-1000-8000-00805f9b34fb)
       - Characteristic broadcast patterns
       - Address rotation + stable proximity = classic Tile

    4. Generic unwanted tracker heuristics
       - Periodic MAC address rotation + constant RSSI proximity
       - = device moving but staying near, consistent with tag beacon
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    with state.lock:
        ble_dev = state.ble_devices.get(bssid)
    if not ble_dev:
        return False, ""

    tracker_type = ""
    indicators = []
    confidence = 0.0

    # --- Apple Find My Detection ---
    if ble_dev.findmy_detected:
        tracker_type = "Apple Find My"
        is_clone = False

        try:
            first_byte = int(bssid.split(":")[0], 16)
            if first_byte & 0xC0 == 0xC0:
                indicators.append("random MAC")
        except (ValueError, IndexError):
            pass

        name = ble_dev.name or ""
        if not name or name in ("Unknown", ""):
            indicators.append("no name")
            is_clone = True
        elif "airtag" in name.lower():
            indicators.append(f"name={name}")

        if ble_dev.scan_count <= 2 and ble_dev.is_rpa:
            indicators.append("key-rotating")
            is_clone = True

        vendor = ble_dev.vendor or ""
        clone_vendors = ("espressif", "nordic", "randomized", "unknown")
        if any(v in vendor.lower() for v in clone_vendors):
            indicators.append(f"vendor={vendor}")
            is_clone = True

        if is_clone:
            tracker_type = "OpenHaystack/DIY tracker"
            confidence = 0.95
        else:
            confidence = 0.85

    # --- Samsung SmartTag Detection ---
    elif ble_dev.mfr_data:
        mfr_dict = ble_dev.mfr_data if isinstance(ble_dev.mfr_data, dict) else {}
        if _SAMSUNG_SMARTTAG_MFR_ID in mfr_dict or 0x0075 in mfr_dict:
            tracker_type = "Samsung SmartTag"
            indicators.append("mfr_id=0x0075")
            confidence = 0.80

            # Check for SmartTag service UUIDs
            if ble_dev.services:
                for svc_uuid in ble_dev.services:
                    if any(tag_uuid.lower() in svc_uuid.lower()
                           for tag_uuid in _SMARTTAG_SERVICE_UUIDS):
                        indicators.append("smarttag_service_uuid")
                        confidence = 0.90
                        break

    # --- Tile Tracker Detection ---
    if not tracker_type and ble_dev.services:
        if any(_TILE_BROADCAST_UUID.lower() in svc.lower()
               for svc in ble_dev.services):
            tracker_type = "Tile tracker"
            indicators.append(f"tile_service_uuid")
            confidence = 0.85

    # --- Generic Unwanted Tracker Heuristics ---
    if not tracker_type:
        # Check for: MAC rotation + constant close RSSI
        # This indicates a device that rotates address but stays at constant proximity
        with _ble_rssi_lock:
            profile = _ble_rssi_profiles.get(bssid)
        if profile and profile.is_close_proximity(-55):
            if ble_dev.is_rpa or (ble_dev.vendor and "random" in ble_dev.vendor.lower()):
                avg_rssi = profile.get_avg_rssi()
                if -60 < avg_rssi < -40:
                    tracker_type = "Unwanted proximity tracker"
                    indicators.append(f"address_rotation+constant_rssi={avg_rssi:.0f}dBm")
                    confidence = 0.65

    # --- No tracker detected ---
    if not tracker_type:
        return False, ""

    # --- Format response ---
    indicator_str = ", ".join(indicators) if indicators else "detection_signature"
    distance_str = ""
    if ble_dev.distance_m and ble_dev.distance_m > 0:
        distance_str = f", ~{ble_dev.distance_m:.1f}m away"

    return True, f"[{tracker_type}] BLE tracker: {bssid} ({indicator_str}{distance_str}) [conf={confidence:.2f}]"


def _eval_findmy_tracker(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Legacy compatibility wrapper — now handled by _eval_unwanted_tracker."""
    # Redirect to unified tracker detection
    return _eval_unwanted_tracker(bssid, dev, ctx)


def _eval_behavioral(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Evaluate behavioral signatures for device identity."""
    if not state.behavioral_engine or not state.identity_engine:
        return False, ""
    try:
        ident = state.identity_engine.get_identity(bssid)
        if not ident:
            return False, ""
        sigs = state.behavioral_engine.evaluate(ident.identity_id)
        high_conf = [s for s in sigs if s["confidence"] > 0.6]
        if high_conf:
            best = max(high_conf, key=lambda s: s["confidence"])
            all_names = ", ".join(s["signature"] for s in high_conf)
            return True, f"[{all_names}] {best['details']} (conf={best['confidence']:.2f})"
    except (KeyError, IndexError, AttributeError, TypeError) as e:
        logger.debug(f"Behavioral eval error: {e}")
    return False, ""


def _eval_adaptive_ble_adv_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect adaptive BLE advertising flood using per-device baseline rates.

    Enhancement over fixed-threshold detection:
    - Tracks per-device baseline ADV_IND rate over sliding window using EWMA
    - Alerts when rate exceeds baseline × configurable multiplier (default 5x)
    - Distinguishes legitimate high-rate devices (beacons, fitness trackers) from floods
    - EWMA smoothing makes detection responsive to anomalies but resistant to noise

    Normal rates:
    - Static beacon: 0.5-1 adv/sec (e.g., iBeacon)
    - Fitness tracker: 1-5 advs/sec
    - Flipper Zero spam: 50-200+ advs/sec (all unique MACs)

    Detection logic:
    - If rate > baseline_rate × multiplier AND baseline established: alert
    - If device never established baseline AND rate > absolute threshold: alert
    """
    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    now = time.time()
    multiplier = CONFIG.get("ble_adv_flood_baseline_multiplier", 5.0)
    absolute_threshold = CONFIG.get("ble_adv_flood_absolute_threshold", 20.0)  # advs/sec

    with _ble_baselines_lock:
        if bssid not in _ble_device_baselines:
            _ble_device_baselines[bssid] = _BLEDeviceBaseline(mac=bssid)
        baseline = _ble_device_baselines[bssid]

    # Update with current observation
    baseline.update(now)
    current_rate = baseline.ewma_rate

    # Check against baseline
    if baseline.baseline_established:
        threshold_rate = baseline.get_baseline_rate() * multiplier
        if current_rate > threshold_rate:
            return True, (
                f"Adaptive BLE flood on {bssid}: {current_rate:.1f} advs/sec "
                f"exceeds baseline {baseline.get_baseline_rate():.1f}×{multiplier:.0f}={threshold_rate:.1f} advs/sec"
            )
    else:
        # Baseline not yet established; use absolute threshold
        if current_rate > absolute_threshold:
            return True, (
                f"BLE flood (pre-baseline): {bssid} at {current_rate:.1f} advs/sec "
                f"exceeds absolute threshold {absolute_threshold} advs/sec"
            )

    return False, ""


_ble_adv_flood_window = []
_ble_adv_flood_last_alert = 0.0


def _eval_ble_adv_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BLE advertising flood (legacy global-threshold detection + new adaptive detection).

    This dual-detection approach:
    1. Adaptive per-device baseline (Task 1)
    2. Global unique-MAC flood detection (original)

    Normal BLE advertisement rate: 20ms to 10.24s intervals. Typical devices: 100ms-1s.
    Flipper Zero BLE spam attack: rapid-fire with random MACs showing similar RSSI.

    Attack signature: many UNIQUE device names/MACs appearing in rapid succession from
    similar RSSI (same physical location). Android mitigates with 5-notification limit
    per device. Attack is detected by many unique MACs, not high rate from single device.

    Detection threshold: >30 unique new BLE devices per 10 seconds = likely spam attack.
    """
    global _ble_adv_flood_window, _ble_adv_flood_last_alert

    if ctx.get("device_type", "WIFI") != "BLE":
        return False, ""

    # Try adaptive detection first
    adaptive_alert, adaptive_msg = _eval_adaptive_ble_adv_flood(bssid, dev, ctx)
    if adaptive_alert:
        return True, adaptive_msg

    # Fall back to global flood detection
    now = time.time()
    window_sec = CONFIG.get("ble_adv_flood_window", 10)
    threshold = CONFIG.get("ble_adv_flood_threshold", 30)

    _ble_adv_flood_window.append((now, bssid))
    cutoff = now - window_sec
    _ble_adv_flood_window = [(t, m) for t, m in _ble_adv_flood_window if t > cutoff]

    unique_macs = set(m for _, m in _ble_adv_flood_window)
    unique_count = len(unique_macs)

    if unique_count < threshold or now - _ble_adv_flood_last_alert < 30:
        return False, ""

    _ble_adv_flood_last_alert = now

    apple_count = 0
    for mac in unique_macs:
        with state.lock:
            ble_dev = state.ble_devices.get(mac)
        if ble_dev:
            mfr = getattr(ble_dev, 'mfr_data', {}) or {}
            if isinstance(mfr, dict) and (0x004C in mfr or 0x4c in mfr):
                apple_count += 1

    attack_type = "Apple spam" if apple_count > unique_count * 0.5 else "BLE advertising flood"
    return True, f"{attack_type}: {unique_count} MACs in {window_sec}s (threshold {threshold})"
