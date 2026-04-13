"""Aegis-6 Hunt Mode — RF Device Homing System for locating rogue WiFi/BLE devices."""

from __future__ import annotations

import time
import math
import logging
import threading
import statistics
import subprocess
from enum import Enum
from collections import deque
from dataclasses import dataclass
from typing import Optional, List, Tuple, Any

from config import CONFIG

_state_ref = None

def _get_gps_cache() -> dict[str, Any]:
    global _state_ref
    if _state_ref is None:
        from state import state
        _state_ref = state
    return _state_ref.gps_cache

from web.validators import validate_interface, validate_channel

logger = logging.getLogger(__name__)


class HuntState(Enum):
    IDLE, ACQUIRING, TRACKING, CONVERGING, LOST = ("idle", "acquiring", "tracking", "converging", "lost")


class TrendDirection(Enum):
    WARMER, COLDER, STABLE = ("warmer", "colder", "stable")


class ProximityZone(Enum):
    VERY_CLOSE, CLOSE, MEDIUM, FAR, VERY_FAR = ("very_close", "close", "medium", "far", "very_far")


def classify_proximity(rssi: float) -> ProximityZone:
    if rssi > -40: return ProximityZone.VERY_CLOSE
    if rssi > -55: return ProximityZone.CLOSE
    if rssi > -70: return ProximityZone.MEDIUM
    if rssi > -85: return ProximityZone.FAR
    return ProximityZone.VERY_FAR


@dataclass
class HuntTarget:
    """Target device being hunted."""
    mac: str
    channel: int = 0
    device_type: str = "WIFI"
    ssid: str = ""
    vendor: str = ""
    antenna_mode: str = "omni"
    identity_id: Optional[str] = None
    reason: str = ""


@dataclass
class HuntTelemetry:
    """Real-time hunt telemetry snapshot."""
    state: str = "idle"
    target: Optional[dict] = None
    raw_rssi: int = -100
    filtered_rssi: float = -100.0
    rssi_velocity: float = 0.0
    trend: str = "stable"
    zone: str = "very_far"
    sample_rate: float = 0.0
    samples_total: int = 0
    duration_sec: float = 0.0
    peak_rssi: float = -100.0
    audio_enabled: bool = False
    audio_interval_ms: int = 2000


class SimpleKalman2D:
    """2-state Kalman filter tracking [RSSI, velocity] with no numpy dependency."""

    def __init__(self, initial_rssi: float = -70.0, q_rssi: float = 0.01,
                 q_vel: float = 0.1, r_meas: float = 4.0, dt: float = 0.1):
        self.dt = dt
        self.x = [initial_rssi, 0.0]
        self.P = [1.0, 0.0, 0.0, 1.0]
        self.Q = [q_rssi, 0.0, 0.0, q_vel]
        self.R = r_meas

    def predict(self) -> None:
        dt = self.dt
        x0 = self.x[0] + dt * self.x[1]
        x1 = self.x[1]
        self.x = [x0, x1]
        p00 = self.P[0] + dt * self.P[2] + dt * (self.P[1] + dt * self.P[3]) + self.Q[0]
        p01 = self.P[1] + dt * self.P[3] + self.Q[1]
        p10 = self.P[2] + dt * self.P[3] + self.Q[2]
        p11 = self.P[3] + self.Q[3]
        self.P = [p00, p01, p10, p11]

    def update(self, measurement: float) -> None:
        y = measurement - self.x[0]
        S = self.P[0] + self.R
        if S == 0: S = 1e-6
        K0, K1 = self.P[0] / S, self.P[2] / S
        self.x[0] += K0 * y
        self.x[1] += K1 * y
        self.P = [(1 - K0) * self.P[0], (1 - K0) * self.P[1],
                  self.P[2] - K1 * self.P[0], self.P[3] - K1 * self.P[1]]

    def process(self, measurement: float) -> Tuple[float, float]:
        self.predict()
        self.update(measurement)
        return self.x[0], self.x[1]


class AudioClicker:
    """Geiger-counter-style audio clicks with rate proportional to RSSI."""

    def __init__(self):
        self.enabled = False
        self.available = False
        self._sa = None
        self._click_obj = None
        self._last_click = 0.0
        self._interval_ms = 2000
        self._lock = threading.Lock()
        self._init_audio()

    def _init_audio(self) -> None:
        try:
            import simpleaudio as sa
            import struct
            sample_rate = 22050
            duration = 0.005
            n_samples = int(sample_rate * duration)
            samples = []
            for i in range(n_samples):
                t = i / sample_rate
                val = int(16000 * math.sin(2 * math.pi * 1000 * t) * math.exp(-t * 200))
                samples.append(struct.pack('<h', max(-32768, min(32767, val))))
            audio_data = b''.join(samples)
            click = sa.WaveObject(audio_data, 1, 2, sample_rate)
            self._sa, self._click_obj, self.available = sa, click, True
            logger.debug("Hunt audio: simpleaudio loaded")
        except ImportError:
            logger.debug("Hunt audio: simpleaudio not installed")
        except Exception as e:
            self._sa = self._click_obj = None
            self.available = False
            logger.warning(f"Hunt audio init failed: {e}")

    def update_interval(self, filtered_rssi: float) -> None:
        rssi_clamped = max(-90, min(-20, filtered_rssi))
        ratio = (rssi_clamped - (-90)) / 70.0
        self._interval_ms = int(2000 - ratio * 1950)

    def tick(self) -> None:
        if not self.enabled:
            return
        now = time.time()
        with self._lock:
            if (now - self._last_click) * 1000 >= self._interval_ms:
                self._last_click = now
                try:
                    if self._click_obj:
                        self._click_obj.play()
                except Exception as e:
                    logger.debug(f"Failed to play hunt click: {e}")
                    self._click_obj = None
                    self.available = False

    def stop(self) -> None:
        self.enabled = False

    @property
    def interval_ms(self) -> int:
        return self._interval_ms


class HuntModeEngine:
    """Core hunt mode engine with RSSI pipeline, trend detection, and audio output."""

    def __init__(self):
        self._lock = threading.Lock()
        self._state = HuntState.IDLE
        self._target: Optional[HuntTarget] = None
        self._kalman: Optional[SimpleKalman2D] = None
        self._audio = AudioClicker()
        self._raw_buffer: deque = deque(maxlen=7)
        self._filtered_rssi: float = -100.0
        self._rssi_velocity: float = 0.0
        self._trend = TrendDirection.STABLE
        self._zone = ProximityZone.VERY_FAR
        self._peak_rssi: float = -100.0
        self._start_time: float = 0.0
        self._last_sample_time: float = 0.0
        self._sample_count: int = 0
        self._samples_in_window: deque = deque(maxlen=100)
        self._stable_since: float = 0.0
        self._hysteresis = CONFIG.get("hunt_hysteresis_db_per_sec", 0.5)
        self._convergence_rssi = CONFIG.get("hunt_convergence_rssi", -40)
        self._convergence_stable_sec = CONFIG.get("hunt_convergence_stable_sec", 5.0)
        self._lost_timeout = CONFIG.get("hunt_lost_timeout_sec", 10.0)
        self._bearing = BearingScan()
        self._heatmap = HeatmapTrail()
        self._antenna_mode = "omni"
        self._bearing_lock_active: bool = False
        self._locked_bearing_deg: float = 0.0
        self._locked_bearing_confidence: float = 0.0
        self._bearing_lock_rssi_at_lock: float = -100.0
        self._bearing_lock_timestamp: float = 0.0
        self._bearing_guidance: str = ""

    @staticmethod
    def _normalize_antenna_mode(mode: str) -> str:
        return "directional" if str(mode).strip().lower() == "directional" else "omni"

    def _reset_bearing_lock(self) -> None:
        self._bearing_lock_active = False
        self._locked_bearing_deg = 0.0
        self._locked_bearing_confidence = 0.0
        self._bearing_lock_rssi_at_lock = -100.0
        self._bearing_lock_timestamp = 0.0
        self._bearing_guidance = ""

    def _reset_tracking_runtime(self) -> None:
        self._last_sample_time = 0.0
        self._sample_count = 0
        self._peak_rssi = -100.0
        self._filtered_rssi = -100.0
        self._rssi_velocity = 0.0
        self._trend = TrendDirection.STABLE
        self._zone = ProximityZone.VERY_FAR
        self._raw_buffer.clear()
        self._samples_in_window.clear()
        self._stable_since = 0.0
        self._bearing = BearingScan()
        self._heatmap = HeatmapTrail()
        self._reset_bearing_lock()

    def start_hunt(self, target: HuntTarget, enable_audio: bool = True) -> dict[str, Any]:
        """Begin hunting a target device."""
        with self._lock:
            if self._state != HuntState.IDLE:
                return {"error": "Hunt already active. Stop first."}
            target.antenna_mode = self._normalize_antenna_mode(target.antenna_mode)
            self._target = target
            self._state = HuntState.ACQUIRING
            self._start_time = time.time()
            self._reset_tracking_runtime()
            self._antenna_mode = target.antenna_mode
            q_rssi = CONFIG.get("hunt_kalman_q_rssi", 0.01)
            q_vel = CONFIG.get("hunt_kalman_q_vel", 0.1)
            r_meas = CONFIG.get("hunt_kalman_r", 4.0)
            self._kalman = SimpleKalman2D(initial_rssi=-70.0, q_rssi=q_rssi, q_vel=q_vel, r_meas=r_meas)
            self._audio.enabled = bool(enable_audio and self._audio.available)
            logger.info(f"Hunt started: {target.mac} ch={target.channel} type={target.device_type} audio={self._audio.enabled}")
            return {"status": "started", "target": target.mac, "channel": target.channel, "audio": self._audio.enabled}

    def stop_hunt(self) -> dict[str, Any]:
        """Stop the active hunt."""
        with self._lock:
            if self._state == HuntState.IDLE:
                return {"status": "already_idle"}
            mac = self._target.mac if self._target else "?"
            duration = time.time() - self._start_time
            samples = self._sample_count
            peak_rssi = self._peak_rssi
            self._state = HuntState.IDLE
            self._target = None
            self._start_time = 0.0
            self._audio.stop()
            self._kalman = None
            self._antenna_mode = "omni"
            self._reset_tracking_runtime()
            logger.info(f"Hunt stopped: {mac} after {duration:.0f}s, {samples} samples")
            return {"status": "stopped", "duration_sec": round(duration, 1), "samples": samples, "peak_rssi": round(peak_rssi, 1)}

    def feed_rssi(self, mac: str, rssi: int, timestamp: float = 0.0) -> None:
        """Feed an RSSI observation from wifi_handler or BLE scanner."""
        if not timestamp:
            timestamp = time.time()
        with self._lock:
            if self._state == HuntState.IDLE or not self._target or mac.lower() != self._target.mac.lower():
                return
            if self._kalman is None:
                # Kalman filter not initialized — hunt wasn't armed properly
                return
            self._raw_buffer.append(rssi)
            median_rssi = float(statistics.median(self._raw_buffer)) if len(self._raw_buffer) >= 3 else float(rssi)
            filtered, velocity = self._kalman.process(median_rssi)
            self._filtered_rssi = filtered
            self._rssi_velocity = velocity
            if velocity > self._hysteresis:
                self._trend = TrendDirection.WARMER
            elif velocity < -self._hysteresis:
                self._trend = TrendDirection.COLDER
            else:
                self._trend = TrendDirection.STABLE
            self._zone = classify_proximity(filtered)
            if filtered > self._peak_rssi:
                self._peak_rssi = filtered
            self._last_sample_time = timestamp
            self._sample_count += 1
            self._samples_in_window.append(timestamp)
            if self._state == HuntState.ACQUIRING:
                self._state = HuntState.TRACKING
            if filtered > self._convergence_rssi and abs(velocity) < self._hysteresis:
                if self._stable_since == 0:
                    self._stable_since = timestamp
                elif timestamp - self._stable_since > self._convergence_stable_sec:
                    self._state = HuntState.CONVERGING
            else:
                self._stable_since = 0.0
                if self._state == HuntState.CONVERGING:
                    self._state = HuntState.TRACKING
            try:
                gps = _get_gps_cache()
                if gps and gps.get("lat") is not None and gps.get("lon") is not None:
                    self._heatmap.record(gps["lat"], gps["lon"], filtered, timestamp)
            except Exception as e:
                logger.error(f"Failed to record GPS heatmap: {e}")
            self._audio.update_interval(filtered)
            self._audio.tick()
            self._update_bearing_guidance()

    def check_lost(self) -> None:
        """Check for signal loss."""
        with self._lock:
            if self._state in (HuntState.IDLE, HuntState.LOST) or self._last_sample_time <= 0:
                return
            gap = time.time() - self._last_sample_time
            if gap > self._lost_timeout:
                self._state = HuntState.LOST
                logger.warning(f"Hunt target lost: no samples for {gap:.0f}s")

    def get_telemetry(self) -> HuntTelemetry:
        """Get current hunt telemetry for dashboard."""
        with self._lock:
            now = time.time()
            recent = [t for t in self._samples_in_window if now - t < 5.0]
            rate = len(recent) / 5.0 if recent else 0.0
            target_dict = None
            if self._target:
                target_dict = {"mac": self._target.mac, "channel": self._target.channel,
                              "device_type": self._target.device_type, "ssid": self._target.ssid,
                              "vendor": self._target.vendor, "identity_id": self._target.identity_id,
                              "reason": self._target.reason}
            return HuntTelemetry(
                state=self._state.value, target=target_dict,
                raw_rssi=int(self._raw_buffer[-1]) if self._raw_buffer else -100,
                filtered_rssi=round(self._filtered_rssi, 1), rssi_velocity=round(self._rssi_velocity, 3),
                trend=self._trend.value, zone=self._zone.value, sample_rate=round(rate, 1),
                samples_total=self._sample_count,
                duration_sec=round(now - self._start_time, 1) if self._start_time else 0,
                peak_rssi=round(self._peak_rssi, 1), audio_enabled=self._audio.enabled,
                audio_interval_ms=self._audio.interval_ms)

    def start_bearing_scan(self, antenna_mode: str = "omni") -> dict[str, Any]:
        """Start a 360 degree bearing scan."""
        antenna_mode = self._normalize_antenna_mode(antenna_mode)
        self._antenna_mode = antenna_mode
        self._bearing.start_scan(antenna_mode)
        return {"status": "scanning", "antenna_mode": antenna_mode}

    def feed_bearing_sample(self, angle_deg: float) -> None:
        """Feed a rotation angle during bearing scan."""
        with self._lock:
            self._bearing.feed_sample(angle_deg, self._filtered_rssi)

    def stop_bearing_scan(self) -> dict[str, Any]:
        """Stop bearing scan and compute estimated bearing."""
        return self._bearing.stop_scan()

    def start_bearing_lock(self) -> dict[str, Any]:
        """Lock onto the bearing from the last scan result."""
        with self._lock:
            if self._state == HuntState.IDLE:
                return {"error": "No active hunt. Start a hunt first."}
            last_scan = self._bearing.to_dict()
            bearing = last_scan.get("estimated_bearing")
            if bearing is None:
                return {"error": "No bearing scan completed. Run a 360 scan first."}
            self._bearing_lock_active = True
            self._locked_bearing_deg = bearing
            self._locked_bearing_confidence = last_scan.get("bearing_confidence", 0.5)
            self._bearing_lock_rssi_at_lock = self._filtered_rssi
            self._bearing_lock_timestamp = time.time()
            self._bearing_guidance = "hold"
            return {"status": "locked", "bearing_deg": bearing, "confidence": self._locked_bearing_confidence,
                   "initial_rssi": round(self._filtered_rssi, 1)}

    def stop_bearing_lock(self) -> dict[str, Any]:
        """Release bearing lock."""
        with self._lock:
            was_active = self._bearing_lock_active
            self._bearing_lock_active = False
            self._bearing_guidance = ""
            return {"status": "released", "was_locked": was_active}

    def _update_bearing_guidance(self) -> None:
        """Update bearing guidance based on RSSI trend since lock."""
        if not self._bearing_lock_active:
            return
        delta_from_lock = self._filtered_rssi - self._bearing_lock_rssi_at_lock
        if self._rssi_velocity > self._hysteresis:
            self._bearing_guidance = "hold"
        elif self._rssi_velocity < -self._hysteresis:
            self._bearing_guidance = "reverse" if delta_from_lock < -3 else "sweep"
        else:
            if delta_from_lock > 3:
                self._bearing_guidance = "closing"
            elif delta_from_lock < -5:
                self._bearing_guidance = "reverse"
            else:
                self._bearing_guidance = "hold"

    def get_bearing_lock_state(self) -> dict[str, Any]:
        """Return bearing lock telemetry for the UI."""
        with self._lock:
            if not self._bearing_lock_active:
                return {"active": False}
            delta = self._filtered_rssi - self._bearing_lock_rssi_at_lock
            elapsed = time.time() - self._bearing_lock_timestamp
            return {"active": True, "bearing_deg": self._locked_bearing_deg,
                   "confidence": round(self._locked_bearing_confidence, 2),
                   "initial_rssi": round(self._bearing_lock_rssi_at_lock, 1),
                   "current_rssi": round(self._filtered_rssi, 1), "delta_rssi": round(delta, 1),
                   "guidance": self._bearing_guidance, "elapsed_sec": round(elapsed, 1),
                   "rssi_velocity": round(self._rssi_velocity, 3)}

    def get_telemetry_dict(self) -> dict[str, Any]:
        t = self.get_telemetry()
        return {"state": t.state, "target": t.target, "raw_rssi": t.raw_rssi,
               "filtered_rssi": t.filtered_rssi, "rssi_velocity": t.rssi_velocity,
               "trend": t.trend, "zone": t.zone, "sample_rate": t.sample_rate,
               "samples_total": t.samples_total, "duration_sec": t.duration_sec,
               "peak_rssi": t.peak_rssi, "audio_enabled": t.audio_enabled,
               "audio_interval_ms": t.audio_interval_ms, "antenna_mode": self._antenna_mode,
               "bearing": self._bearing.to_dict(), "bearing_lock": self.get_bearing_lock_state(),
               "heatmap_trail": self._heatmap.get_trail(recent=100),
               "antenna_guidance": ANTENNA_GUIDANCE.get(self._antenna_mode, ANTENNA_GUIDANCE["omni"])}

    @property
    def active(self) -> bool:
        return self._state != HuntState.IDLE

    @property
    def target_mac(self) -> Optional[str]:
        return self._target.mac if self._target else None

    @property
    def target_device_type(self) -> Optional[str]:
        return self._target.device_type if self._target else None


class AntennaMode(Enum):
    OMNI, DIRECTIONAL = ("omni", "directional")


class BearingScan:
    """Records RSSI samples during 360 degree rotation to estimate target bearing."""

    def __init__(self):
        self.scanning = False
        self.antenna_mode = AntennaMode.OMNI
        self.samples: List[Tuple[float, float]] = []
        self.estimated_bearing: Optional[float] = None
        self.bearing_confidence: float = 0.0
        self.scan_history: deque = deque(maxlen=10)
        self._lock = threading.Lock()

    def start_scan(self, antenna_mode: str = "omni") -> None:
        with self._lock:
            self.scanning = True
            self.antenna_mode = AntennaMode(antenna_mode)
            self.samples = []
            self.estimated_bearing = None
            self.bearing_confidence = 0.0

    def feed_sample(self, angle_deg: float, rssi: float) -> None:
        """Feed RSSI reading at known rotation angle."""
        with self._lock:
            if self.scanning:
                self.samples.append((angle_deg % 360, rssi))

    def stop_scan(self) -> dict[str, Any]:
        """Finish scan and compute bearing estimate."""
        with self._lock:
            self.scanning = False
            samples = self.samples
            self.samples = []
            if len(samples) < 8:
                return {"error": "Not enough samples (need 8+ readings)"}
            angles = [s[0] for s in samples]
            rssis = [s[1] for s in samples]
            if not rssis or not angles:
                return {"error": "Empty rssis or angles list"}
            if self.antenna_mode == AntennaMode.DIRECTIONAL:
                peak_idx = rssis.index(max(rssis))
                self.estimated_bearing = angles[peak_idx]
                avg_rssi = sum(rssis) / len(rssis)
                peak_margin = max(rssis) - avg_rssi
                self.bearing_confidence = min(1.0, peak_margin / 10.0)
            else:
                min_idx = rssis.index(min(rssis))
                self.estimated_bearing = (angles[min_idx] + 180) % 360
                avg_rssi = sum(rssis) / len(rssis)
                dip_margin = avg_rssi - min(rssis)
                self.bearing_confidence = min(1.0, dip_margin / 6.0)
            result = {"bearing_deg": round(self.estimated_bearing, 1),
                     "confidence": round(self.bearing_confidence, 2),
                     "method": self.antenna_mode.value, "samples": len(samples),
                     "peak_rssi": round(max(rssis), 1), "min_rssi": round(min(rssis), 1),
                     "compass_data": [{"angle": round(a, 1), "rssi": round(r, 1)} for a, r in samples]}
            self.scan_history.append(result)
            return result

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {"scanning": self.scanning, "antenna_mode": self.antenna_mode.value,
                   "sample_count": len(self.samples), "estimated_bearing": self.estimated_bearing,
                   "bearing_confidence": round(self.bearing_confidence, 2) if self.bearing_confidence else 0,
                   "scan_history": list(self.scan_history)[-3:]}


class HeatmapTrail:
    """Records (lat, lon, rssi) points as operator walks during a hunt."""

    def __init__(self, max_points: int = 500):
        self.points: deque = deque(maxlen=max_points)
        self._lock = threading.Lock()

    def record(self, lat: float, lon: float, rssi: float, timestamp: float = 0) -> None:
        if lat == 0 and lon == 0:
            return
        with self._lock:
            self.points.append({"lat": round(lat, 7), "lon": round(lon, 7),
                               "rssi": round(rssi, 1), "timestamp": timestamp or time.time()})

    def get_trail(self, recent: int = 0) -> List[dict[str, Any]]:
        with self._lock:
            if recent and len(self.points) > recent:
                return list(self.points)[-recent:]
            return list(self.points)

    def clear(self) -> None:
        with self._lock:
            self.points.clear()


ANTENNA_GUIDANCE = {
    "omni": {"name": "Omnidirectional (stock)",
            "suitable_for": ["proximity_tracking", "body_shielding_bearing"],
            "accuracy": "2-3 meter convergence",
            "bearing_method": "Body shielding (rotate in place, RSSI dip = body blocking target)",
            "tip": "Walk toward stronger signal. Lowest RSSI means target is behind you."},
    "directional": {"name": "Directional Panel/Yagi (e.g. APA-M25-6E)",
                   "suitable_for": ["proximity_tracking", "precision_bearing", "triangulation"],
                   "accuracy": "±15-30 degree bearing, sub-meter convergence",
                   "bearing_method": "Peak signal (rotate antenna slowly — max RSSI = target direction)",
                   "tip": "Rotate antenna 360 degrees. Dashboard shows peak bearing. Walk that direction, scan again to triangulate."},
}


def lock_channel(interface: str, channel: int) -> bool:
    """Lock WiFi interface to a specific channel for hunt mode."""
    try:
        try:
            interface = validate_interface(interface)
            channel = validate_channel(channel)
        except ValueError as e:
            logger.warning(f"Hunt: invalid interface/channel: {e}")
            return False
        result = subprocess.run(["iw", "dev", interface, "set", "channel", str(channel), "HT20"],
                               capture_output=True, timeout=5)
        if result.returncode == 0:
            logger.info(f"Hunt: channel locked to {channel} on {interface}")
            return True
        from analysis import get_frequency_from_channel
        freq = get_frequency_from_channel(channel)
        result = subprocess.run(["iw", "dev", interface, "set", "freq", str(freq)],
                               capture_output=True, timeout=5)
        if result.returncode == 0:
            logger.info(f"Hunt: channel locked to {channel} ({freq} MHz) on {interface}")
            return True
        logger.warning(f"Hunt: failed to lock channel {channel}: {result.stderr.decode()}")
        return False
    except Exception as e:
        logger.warning(f"Hunt: channel lock error: {e}")
        return False


def hunt_lost_checker() -> None:
    """Background thread: check for lost signal during active hunt."""
    from state import state
    while not state.shutdown.is_set():
        state.shutdown.wait(2)
        if state.shutdown.is_set():
            break
        hm = getattr(state, 'hunt_mode', None)
        if hm and hm.active:
            hm.check_lost()
            with hm._lock:
                if hm._audio.enabled:
                    hm._audio.tick()
