"""
Aegis-6 Hunt Mode — RF Device Homing System

Single-antenna "warmer/colder" RSSI gradient tracking for physically
locating rogue WiFi and BLE devices. Uses a median pre-filter → 2-state
Kalman filter pipeline to extract smooth RSSI trends, with audio Geiger-
counter clicks for hands-free operation.

Architecture:
  Phase 1: Target acquisition (MAC, channel, type)
  Phase 2: Channel lock + BPF filter setup
  Phase 3: RSSI pipeline (median → Kalman → trend → zone)
  Phase 4: Multi-modal output (audio clicks, dashboard telemetry)
  Phase 5: Convergence detection

btrpa pattern: if state.hunt_mode is None, all callers degrade gracefully.
"""

import time
import math
import logging
import threading
import statistics
import subprocess
from enum import Enum
from collections import deque
from dataclasses import dataclass
from typing import Optional, List, Tuple

from config import CONFIG

# Lazy singleton to avoid circular import; resolved once on first call
_state_ref = None

def _get_gps_cache() -> dict:
    global _state_ref
    if _state_ref is None:
        from state import state
        _state_ref = state
    return _state_ref.gps_cache
from web.validators import validate_interface, validate_channel

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Enums & Data Models
# ═══════════════════════════════════════════════════════════════════

class HuntState(Enum):
    IDLE = "idle"
    ACQUIRING = "acquiring"       # waiting for first RSSI sample
    TRACKING = "tracking"         # active hunt, RSSI flowing
    CONVERGING = "converging"     # very close, high stable RSSI
    LOST = "lost"                 # no samples for >10s


class TrendDirection(Enum):
    WARMER = "warmer"             # approaching target
    COLDER = "colder"             # receding from target
    STABLE = "stable"             # no significant change


class ProximityZone(Enum):
    VERY_CLOSE = "very_close"     # > -40 dBm
    CLOSE = "close"               # > -55 dBm
    MEDIUM = "medium"             # > -70 dBm
    FAR = "far"                   # > -85 dBm
    VERY_FAR = "very_far"         # < -85 dBm


def classify_proximity(rssi: float) -> ProximityZone:
    if rssi > -40:
        return ProximityZone.VERY_CLOSE
    if rssi > -55:
        return ProximityZone.CLOSE
    if rssi > -70:
        return ProximityZone.MEDIUM
    if rssi > -85:
        return ProximityZone.FAR
    return ProximityZone.VERY_FAR


@dataclass
class HuntTarget:
    """The device being hunted."""
    mac: str
    channel: int = 0
    device_type: str = "WIFI"     # WIFI or BLE
    ssid: str = ""
    vendor: str = ""
    antenna_mode: str = "omni"
    identity_id: Optional[str] = None
    reason: str = ""              # why hunting (alert type, etc.)


@dataclass
class HuntTelemetry:
    """Real-time telemetry snapshot for dashboard."""
    state: str = "idle"
    target: Optional[dict] = None
    raw_rssi: int = -100
    filtered_rssi: float = -100.0
    rssi_velocity: float = 0.0    # dB/s from Kalman state
    trend: str = "stable"
    zone: str = "very_far"
    sample_rate: float = 0.0      # samples/sec
    samples_total: int = 0
    duration_sec: float = 0.0
    peak_rssi: float = -100.0
    audio_enabled: bool = False
    audio_interval_ms: int = 2000


# ═══════════════════════════════════════════════════════════════════
#  Kalman Filter (lightweight, no numpy dependency)
# ═══════════════════════════════════════════════════════════════════

class SimpleKalman2D:
    """
    2-state Kalman filter tracking [RSSI, dRSSI/dt].
    Pure Python — no numpy required.

    After each update, self.x[0] = filtered RSSI, self.x[1] = RSSI velocity.
    """

    def __init__(self, initial_rssi: float = -70.0,
                 q_rssi: float = 0.01, q_vel: float = 0.1,
                 r_meas: float = 4.0, dt: float = 0.1):
        self.dt = dt
        # State: [rssi, velocity]
        self.x = [initial_rssi, 0.0]
        # Covariance matrix (2x2 as flat list [P00, P01, P10, P11])
        self.P = [1.0, 0.0, 0.0, 1.0]
        # Process noise
        self.Q = [q_rssi, 0.0, 0.0, q_vel]
        # Measurement noise
        self.R = r_meas

    def predict(self):
        """Prediction step: state extrapolation."""
        dt = self.dt
        # x_pred = F * x
        x0 = self.x[0] + dt * self.x[1]
        x1 = self.x[1]
        self.x = [x0, x1]
        # P_pred = F * P * F^T + Q
        p00 = self.P[0] + dt * self.P[2] + dt * (self.P[1] + dt * self.P[3]) + self.Q[0]
        p01 = self.P[1] + dt * self.P[3] + self.Q[1]
        p10 = self.P[2] + dt * self.P[3] + self.Q[2]
        p11 = self.P[3] + self.Q[3]
        self.P = [p00, p01, p10, p11]

    def update(self, measurement: float):
        """Measurement update: incorporate new RSSI reading."""
        # Innovation
        y = measurement - self.x[0]
        # Innovation covariance: S = H * P * H^T + R = P[0] + R
        S = self.P[0] + self.R
        if S == 0:
            S = 1e-6
        # Kalman gain: K = P * H^T / S
        K0 = self.P[0] / S
        K1 = self.P[2] / S
        # State update
        self.x[0] += K0 * y
        self.x[1] += K1 * y
        # Covariance update: P = (I - K*H) * P
        p00 = (1 - K0) * self.P[0]
        p01 = (1 - K0) * self.P[1]
        p10 = self.P[2] - K1 * self.P[0]
        p11 = self.P[3] - K1 * self.P[1]
        self.P = [p00, p01, p10, p11]

    def process(self, measurement: float) -> Tuple[float, float]:
        """Predict + update in one call. Returns (filtered_rssi, velocity)."""
        self.predict()
        self.update(measurement)
        return self.x[0], self.x[1]


# ═══════════════════════════════════════════════════════════════════
#  Audio Click Generator
# ═══════════════════════════════════════════════════════════════════

class AudioClicker:
    """
    Geiger-counter-style audio clicks. Rate proportional to RSSI:
      -90 dBm → 2000ms interval (slow clicks)
      -20 dBm → 50ms interval (rapid fire)

    Uses simpleaudio if available, falls back to system beep.
    """

    def __init__(self):
        self.enabled = False
        self.available = False
        self._sa = None
        self._click_obj = None
        self._last_click = 0.0
        self._interval_ms = 2000
        self._lock = threading.Lock()
        self._init_audio()

    def _init_audio(self):
        """Try to load simpleaudio and generate a click waveform."""
        try:
            import simpleaudio as sa
            import struct
            # Generate a short 5ms click at 1000 Hz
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
            # Only set state if everything succeeded
            self._sa = sa
            self._click_obj = click
            self.available = True
            logger.info("Hunt audio: simpleaudio loaded, click waveform ready")
        except ImportError:
            logger.info("Hunt audio: simpleaudio not installed (pip install simpleaudio)")
        except Exception as e:
            self._sa = None
            self._click_obj = None
            self.available = False
            logger.warning(f"Hunt audio init failed: {e}")

    def update_interval(self, filtered_rssi: float):
        """Map RSSI to click interval in ms."""
        # Linear interpolation: -90 → 2000ms, -20 → 50ms
        rssi_clamped = max(-90, min(-20, filtered_rssi))
        ratio = (rssi_clamped - (-90)) / (-20 - (-90))  # 0.0 (far) to 1.0 (close)
        self._interval_ms = int(2000 - ratio * 1950)     # 2000 → 50

    def tick(self):
        """Call frequently (~10Hz). Plays a click if interval has elapsed."""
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
                    logger.error(f"Failed to play hunt mode click sound: {e}")

    def stop(self):
        """Stop all audio."""
        self.enabled = False

    @property
    def interval_ms(self) -> int:
        return self._interval_ms


# ═══════════════════════════════════════════════════════════════════
#  Hunt Mode Engine
# ═══════════════════════════════════════════════════════════════════

class HuntModeEngine:
    """
    Core hunt mode engine. Manages target acquisition, RSSI pipeline,
    trend detection, and audio output.

    Thread-safe via internal lock.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._state = HuntState.IDLE
        self._target: Optional[HuntTarget] = None
        self._kalman: Optional[SimpleKalman2D] = None
        self._audio = AudioClicker()

        # RSSI pipeline state
        self._raw_buffer: deque = deque(maxlen=7)     # median pre-filter window
        self._filtered_rssi: float = -100.0
        self._rssi_velocity: float = 0.0
        self._trend = TrendDirection.STABLE
        self._zone = ProximityZone.VERY_FAR
        self._peak_rssi: float = -100.0

        # Timing
        self._start_time: float = 0.0
        self._last_sample_time: float = 0.0
        self._sample_count: int = 0
        self._samples_in_window: deque = deque(maxlen=100)  # for rate calc

        # Convergence detection
        self._stable_since: float = 0.0

        # Config
        self._hysteresis = CONFIG.get("hunt_hysteresis_db_per_sec", 0.5)
        self._convergence_rssi = CONFIG.get("hunt_convergence_rssi", -40)
        self._convergence_stable_sec = CONFIG.get("hunt_convergence_stable_sec", 5.0)
        self._lost_timeout = CONFIG.get("hunt_lost_timeout_sec", 10.0)

        # Bearing scan
        self._bearing = BearingScan()

        # GPS heatmap trail
        self._heatmap = HeatmapTrail()

        # Antenna mode
        self._antenna_mode = "omni"

        # Sprint 9 Phase C: Bearing lock state
        self._bearing_lock_active: bool = False
        self._locked_bearing_deg: float = 0.0
        self._locked_bearing_confidence: float = 0.0
        self._bearing_lock_rssi_at_lock: float = -100.0
        self._bearing_lock_timestamp: float = 0.0
        self._bearing_guidance: str = ""  # "hold", "sweep_left", "sweep_right"

    @staticmethod
    def _normalize_antenna_mode(mode: str) -> str:
        return "directional" if str(mode).strip().lower() == "directional" else "omni"

    def _reset_bearing_lock(self):
        self._bearing_lock_active = False
        self._locked_bearing_deg = 0.0
        self._locked_bearing_confidence = 0.0
        self._bearing_lock_rssi_at_lock = -100.0
        self._bearing_lock_timestamp = 0.0
        self._bearing_guidance = ""

    def _reset_tracking_runtime(self):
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

    # ── Start / Stop ──────────────────────────────────────────────

    def start_hunt(self, target: HuntTarget, enable_audio: bool = True) -> dict:
        """
        Begin hunting a target device.
        Returns {"status": "started"} or {"error": "..."}.
        """
        with self._lock:
            if self._state != HuntState.IDLE:
                return {"error": "Hunt already active. Stop first."}

            target.antenna_mode = self._normalize_antenna_mode(target.antenna_mode)
            self._target = target
            self._state = HuntState.ACQUIRING
            self._start_time = time.time()
            self._reset_tracking_runtime()
            self._antenna_mode = target.antenna_mode

            # Init Kalman
            q_rssi = CONFIG.get("hunt_kalman_q_rssi", 0.01)
            q_vel = CONFIG.get("hunt_kalman_q_vel", 0.1)
            r_meas = CONFIG.get("hunt_kalman_r", 4.0)
            self._kalman = SimpleKalman2D(
                initial_rssi=-70.0, q_rssi=q_rssi, q_vel=q_vel, r_meas=r_meas)

            # Audio
            self._audio.enabled = bool(enable_audio and self._audio.available)

            logger.info(
                f"Hunt started: {target.mac} ch={target.channel} "
                f"type={target.device_type} audio={self._audio.enabled}"
            )

            return {
                "status": "started",
                "target": target.mac,
                "channel": target.channel,
                "audio": self._audio.enabled,
            }

    def stop_hunt(self) -> dict:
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

            return {
                "status": "stopped",
                "duration_sec": round(duration, 1),
                "samples": samples,
                "peak_rssi": round(peak_rssi, 1),
            }

    # ── RSSI Feed ─────────────────────────────────────────────────

    def feed_rssi(self, mac: str, rssi: int, timestamp: float = 0.0):
        """
        Feed an RSSI observation. Called from wifi_handler or BLE scanner
        whenever a frame matching the hunt target is received.
        """
        if not timestamp:
            timestamp = time.time()

        with self._lock:
            if self._state == HuntState.IDLE:
                return
            if not self._target or mac.lower() != self._target.mac.lower():
                return

            # Phase 3: RSSI Pipeline
            # Step 1: Median pre-filter
            self._raw_buffer.append(rssi)
            if len(self._raw_buffer) < 3:
                median_rssi = float(rssi)
            else:
                median_rssi = float(statistics.median(self._raw_buffer))

            # Step 2: Kalman filter
            filtered, velocity = self._kalman.process(median_rssi)
            self._filtered_rssi = filtered
            self._rssi_velocity = velocity

            # Step 3: Trend classifier with hysteresis
            if velocity > self._hysteresis:
                self._trend = TrendDirection.WARMER
            elif velocity < -self._hysteresis:
                self._trend = TrendDirection.COLDER
            else:
                self._trend = TrendDirection.STABLE

            # Step 4: Proximity zone
            self._zone = classify_proximity(filtered)

            # Track peak
            if filtered > self._peak_rssi:
                self._peak_rssi = filtered

            # Timing
            self._last_sample_time = timestamp
            self._sample_count += 1
            self._samples_in_window.append(timestamp)

            # State transitions
            if self._state == HuntState.ACQUIRING:
                self._state = HuntState.TRACKING

            # Convergence detection
            if (filtered > self._convergence_rssi
                    and abs(velocity) < self._hysteresis):
                if self._stable_since == 0:
                    self._stable_since = timestamp
                elif timestamp - self._stable_since > self._convergence_stable_sec:
                    self._state = HuntState.CONVERGING
            else:
                self._stable_since = 0.0
                if self._state == HuntState.CONVERGING:
                    self._state = HuntState.TRACKING

            # GPS heatmap: record position + RSSI
            try:
                gps = _get_gps_cache()
                if gps and gps.get("lat") is not None and gps.get("lon") is not None:
                    self._heatmap.record(gps["lat"], gps["lon"], filtered, timestamp)
            except Exception as e:
                logger.error(f"Failed to record GPS heatmap position: {e}")

            # Audio update
            self._audio.update_interval(filtered)
            self._audio.tick()

            # Sprint 9: Update bearing lock guidance
            self._update_bearing_guidance()

    def check_lost(self):
        """Call periodically to detect signal loss."""
        with self._lock:
            if self._state in (HuntState.IDLE, HuntState.LOST):
                return
            if self._last_sample_time > 0:
                gap = time.time() - self._last_sample_time
                if gap > self._lost_timeout:
                    self._state = HuntState.LOST
                    logger.warning(
                        f"Hunt target lost: no samples for {gap:.0f}s"
                    )

    # ── Telemetry ─────────────────────────────────────────────────

    def get_telemetry(self) -> HuntTelemetry:
        """Get current hunt telemetry for dashboard."""
        with self._lock:
            # Compute sample rate
            now = time.time()
            recent = [t for t in self._samples_in_window if now - t < 5.0]
            rate = len(recent) / 5.0 if recent else 0.0

            target_dict = None
            if self._target:
                target_dict = {
                    "mac": self._target.mac,
                    "channel": self._target.channel,
                    "device_type": self._target.device_type,
                    "ssid": self._target.ssid,
                    "vendor": self._target.vendor,
                    "identity_id": self._target.identity_id,
                    "reason": self._target.reason,
                }

            return HuntTelemetry(
                state=self._state.value,
                target=target_dict,
                raw_rssi=int(self._raw_buffer[-1]) if self._raw_buffer else -100,
                filtered_rssi=round(self._filtered_rssi, 1),
                rssi_velocity=round(self._rssi_velocity, 3),
                trend=self._trend.value,
                zone=self._zone.value,
                sample_rate=round(rate, 1),
                samples_total=self._sample_count,
                duration_sec=round(now - self._start_time, 1) if self._start_time else 0,
                peak_rssi=round(self._peak_rssi, 1),
                audio_enabled=self._audio.enabled,
                audio_interval_ms=self._audio.interval_ms,
            )

    def start_bearing_scan(self, antenna_mode: str = "omni"):
        """Start a 360° bearing scan."""
        antenna_mode = self._normalize_antenna_mode(antenna_mode)
        self._antenna_mode = antenna_mode
        self._bearing.start_scan(antenna_mode)
        return {"status": "scanning", "antenna_mode": antenna_mode}

    def feed_bearing_sample(self, angle_deg: float):
        """Feed a rotation angle during bearing scan (uses current filtered RSSI)."""
        with self._lock:
            self._bearing.feed_sample(angle_deg, self._filtered_rssi)

    def stop_bearing_scan(self) -> dict:
        """Stop bearing scan and compute estimated bearing."""
        return self._bearing.stop_scan()

    # ── Bearing Lock (Sprint 9 Phase C) ──────────────────────────

    def start_bearing_lock(self) -> dict:
        """
        Lock onto the bearing from the last scan result.

        After locking, the engine tracks whether RSSI is improving (you're
        walking the right way) or degrading (turn around). Provides
        warmer/colder guidance relative to the locked bearing.
        """
        with self._lock:
            if self._state == HuntState.IDLE:
                return {"error": "No active hunt. Start a hunt first."}

            last_scan = self._bearing.to_dict()
            bearing = last_scan.get("estimated_bearing")
            if bearing is None:
                return {"error": "No bearing scan completed. Run a 360° scan first."}

            self._bearing_lock_active = True
            self._locked_bearing_deg = bearing
            self._locked_bearing_confidence = last_scan.get("bearing_confidence", 0.5)
            self._bearing_lock_rssi_at_lock = self._filtered_rssi
            self._bearing_lock_timestamp = time.time()
            self._bearing_guidance = "hold"

            return {
                "status": "locked",
                "bearing_deg": bearing,
                "confidence": self._locked_bearing_confidence,
                "initial_rssi": round(self._filtered_rssi, 1),
            }

    def stop_bearing_lock(self) -> dict:
        """Release bearing lock."""
        with self._lock:
            was_active = self._bearing_lock_active
            self._bearing_lock_active = False
            self._bearing_guidance = ""
            return {"status": "released", "was_locked": was_active}

    def _update_bearing_guidance(self):
        """
        Update bearing guidance based on RSSI trend since lock.

        Called during feed_rssi() when bearing lock is active.
        Compares current RSSI to the RSSI at time of lock + recent trend.
        """
        if not self._bearing_lock_active:
            return

        delta_from_lock = self._filtered_rssi - self._bearing_lock_rssi_at_lock

        if self._rssi_velocity > self._hysteresis:
            # Getting stronger — we're heading the right way
            self._bearing_guidance = "hold"
        elif self._rssi_velocity < -self._hysteresis:
            # Getting weaker — we should turn back toward bearing
            if delta_from_lock < -3:
                self._bearing_guidance = "reverse"
            else:
                self._bearing_guidance = "sweep"
        else:
            # Stable — keep going
            if delta_from_lock > 3:
                self._bearing_guidance = "closing"
            elif delta_from_lock < -5:
                self._bearing_guidance = "reverse"
            else:
                self._bearing_guidance = "hold"

    def get_bearing_lock_state(self) -> dict:
        """Return bearing lock telemetry for the UI."""
        with self._lock:
            if not self._bearing_lock_active:
                return {"active": False}

            delta = self._filtered_rssi - self._bearing_lock_rssi_at_lock
            elapsed = time.time() - self._bearing_lock_timestamp

            return {
                "active": True,
                "bearing_deg": self._locked_bearing_deg,
                "confidence": round(self._locked_bearing_confidence, 2),
                "initial_rssi": round(self._bearing_lock_rssi_at_lock, 1),
                "current_rssi": round(self._filtered_rssi, 1),
                "delta_rssi": round(delta, 1),
                "guidance": self._bearing_guidance,
                "elapsed_sec": round(elapsed, 1),
                "rssi_velocity": round(self._rssi_velocity, 3),
            }

    def get_telemetry_dict(self) -> dict:
        t = self.get_telemetry()
        return {
            "state": t.state,
            "target": t.target,
            "raw_rssi": t.raw_rssi,
            "filtered_rssi": t.filtered_rssi,
            "rssi_velocity": t.rssi_velocity,
            "trend": t.trend,
            "zone": t.zone,
            "sample_rate": t.sample_rate,
            "samples_total": t.samples_total,
            "duration_sec": t.duration_sec,
            "peak_rssi": t.peak_rssi,
            "audio_enabled": t.audio_enabled,
            "audio_interval_ms": t.audio_interval_ms,
            "antenna_mode": self._antenna_mode,
            "bearing": self._bearing.to_dict(),
            "bearing_lock": self.get_bearing_lock_state(),
            "heatmap_trail": self._heatmap.get_trail(recent=100),
            "antenna_guidance": ANTENNA_GUIDANCE.get(self._antenna_mode, ANTENNA_GUIDANCE["omni"]),
        }

    @property
    def active(self) -> bool:
        return self._state != HuntState.IDLE

    @property
    def target_mac(self) -> Optional[str]:
        return self._target.mac if self._target else None

    @property
    def target_device_type(self) -> Optional[str]:
        return self._target.device_type if self._target else None


# ═══════════════════════════════════════════════════════════════════
#  Bearing Scan Engine
# ═══════════════════════════════════════════════════════════════════

class AntennaMode(Enum):
    OMNI = "omni"               # stock omnidirectional
    DIRECTIONAL = "directional"  # panel/yagi attached


class BearingScan:
    """
    Records RSSI samples during a slow 360° rotation to estimate
    the bearing toward the target. Works with:
    - Directional antenna: peak RSSI = target bearing (±15-30°)
    - Omni + body shielding: RSSI minimum = body blocking target (~opposite bearing)

    Usage: start_scan() → operator rotates → feed_sample(angle, rssi) → stop_scan()
    """

    def __init__(self):
        self.scanning = False
        self.antenna_mode = AntennaMode.OMNI
        self.samples: List[Tuple[float, float]] = []  # (angle_deg, rssi)
        self.estimated_bearing: Optional[float] = None
        self.bearing_confidence: float = 0.0
        self.scan_history: deque = deque(maxlen=10)  # past scan results
        self._lock = threading.Lock()

    def start_scan(self, antenna_mode: str = "omni"):
        with self._lock:
            self.scanning = True
            self.antenna_mode = AntennaMode(antenna_mode)
            self.samples = []
            self.estimated_bearing = None
            self.bearing_confidence = 0.0

    def feed_sample(self, angle_deg: float, rssi: float):
        """Feed an RSSI reading at a known rotation angle (0-360°)."""
        with self._lock:
            if not self.scanning:
                return
            self.samples.append((angle_deg % 360, rssi))

    def stop_scan(self) -> dict:
        """
        Finish scan and compute bearing estimate.
        For directional antenna: bearing = angle of peak RSSI.
        For omni: bearing = opposite of RSSI minimum (body shielding).
        """
        with self._lock:
            self.scanning = False
            samples = self.samples
            self.samples = []  # Prevent double-processing
            if len(samples) < 8:
                return {"error": "Not enough samples (need 8+ readings around 360°)"}

            angles = [s[0] for s in samples]
            rssis = [s[1] for s in samples]

            if not rssis or not angles:
                return {"error": "Empty rssis or angles list"}

            if self.antenna_mode == AntennaMode.DIRECTIONAL:
                # Peak RSSI = target direction
                peak_idx = rssis.index(max(rssis))
                self.estimated_bearing = angles[peak_idx]
                # Confidence: how distinct is the peak from average?
                avg_rssi = sum(rssis) / len(rssis)
                peak_margin = max(rssis) - avg_rssi
                self.bearing_confidence = min(1.0, peak_margin / 10.0)
            else:
                # Omni + body shielding: RSSI minimum = body blocking target
                # Target is ~180° opposite the minimum
                min_idx = rssis.index(min(rssis))
                self.estimated_bearing = (angles[min_idx] + 180) % 360
                avg_rssi = sum(rssis) / len(rssis)
                dip_margin = avg_rssi - min(rssis)
                self.bearing_confidence = min(1.0, dip_margin / 6.0)

            result = {
                "bearing_deg": round(self.estimated_bearing, 1),
                "confidence": round(self.bearing_confidence, 2),
                "method": self.antenna_mode.value,
                "samples": len(samples),
                "peak_rssi": round(max(rssis), 1),
                "min_rssi": round(min(rssis), 1),
                "compass_data": [
                    {"angle": round(a, 1), "rssi": round(r, 1)}
                    for a, r in samples
                ],
            }
            self.scan_history.append(result)
            return result

    def to_dict(self) -> dict:
        with self._lock:
            return {
                "scanning": self.scanning,
                "antenna_mode": self.antenna_mode.value,
                "sample_count": len(self.samples),
                "estimated_bearing": self.estimated_bearing,
                "bearing_confidence": round(self.bearing_confidence, 2) if self.bearing_confidence else 0,
                "scan_history": list(self.scan_history)[-3:],
            }


# ═══════════════════════════════════════════════════════════════════
#  GPS Heatmap Trail
# ═══════════════════════════════════════════════════════════════════

class HeatmapTrail:
    """
    Records (lat, lon, rssi) points as the operator walks during a hunt.
    Used to render a color-coded trail on the map showing signal strength
    at each location visited.
    """

    def __init__(self, max_points: int = 500):
        self.points: deque = deque(maxlen=max_points)
        self._lock = threading.Lock()

    def record(self, lat: float, lon: float, rssi: float, timestamp: float = 0):
        if lat == 0 and lon == 0:
            return  # no GPS fix
        with self._lock:
            self.points.append({
                "lat": round(lat, 7),
                "lon": round(lon, 7),
                "rssi": round(rssi, 1),
                "timestamp": timestamp or time.time(),
            })

    def get_trail(self, recent: int = 0) -> List[dict]:
        with self._lock:
            if recent and len(self.points) > recent:
                return list(self.points)[-recent:]
            return list(self.points)

    def clear(self):
        with self._lock:
            self.points.clear()


# ═══════════════════════════════════════════════════════════════════
#  Antenna Guidance
# ═══════════════════════════════════════════════════════════════════

ANTENNA_GUIDANCE = {
    "omni": {
        "name": "Omnidirectional (stock)",
        "suitable_for": ["proximity_tracking", "body_shielding_bearing"],
        "accuracy": "2-3 meter convergence",
        "bearing_method": "Body shielding (rotate in place, RSSI dip = body blocking target)",
        "tip": "Walk toward stronger signal. For bearing: face different directions — lowest RSSI means target is behind you.",
    },
    "directional": {
        "name": "Directional Panel/Yagi (e.g. APA-M25-6E)",
        "suitable_for": ["proximity_tracking", "precision_bearing", "triangulation"],
        "accuracy": "±15-30° bearing, sub-meter convergence",
        "bearing_method": "Peak signal (rotate antenna slowly — maximum RSSI = target direction)",
        "tip": "Rotate the antenna slowly 360°. The dashboard will show peak bearing. Walk that direction, then scan again from new position to triangulate.",
    },
}


# ═══════════════════════════════════════════════════════════════════
#  Channel Lock Helper
# ═══════════════════════════════════════════════════════════════════

def lock_channel(interface: str, channel: int) -> bool:
    """Lock WiFi interface to a specific channel for hunt mode."""
    try:
        # Validate inputs to prevent command injection
        try:
            interface = validate_interface(interface)
            channel = validate_channel(channel)
        except ValueError as e:
            logger.warning(f"Hunt: invalid interface/channel: {e}")
            return False

        result = subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(channel), "HT20"],
            capture_output=True, timeout=5,
        )
        if result.returncode == 0:
            logger.info(f"Hunt: channel locked to {channel} on {interface}")
            return True
        # Try frequency for 6GHz
        from analysis import get_frequency_from_channel
        freq = get_frequency_from_channel(channel)
        result = subprocess.run(
            ["iw", "dev", interface, "set", "freq", str(freq)],
            capture_output=True, timeout=5,
        )
        if result.returncode == 0:
            logger.info(f"Hunt: channel locked to {channel} ({freq} MHz) on {interface}")
            return True
        logger.warning(f"Hunt: failed to lock channel {channel}: {result.stderr.decode()}")
        return False
    except Exception as e:
        logger.warning(f"Hunt: channel lock error: {e}")
        return False


# ═══════════════════════════════════════════════════════════════════
#  Background lost-signal checker
# ═══════════════════════════════════════════════════════════════════

def hunt_lost_checker():
    """Background thread: check for lost signal during active hunt."""
    from state import state
    while not state.shutdown.is_set():
        state.shutdown.wait(2)
        if state.shutdown.is_set():
            break
        hm = getattr(state, 'hunt_mode', None)
        if hm and hm.active:
            hm.check_lost()
            # Keep audio ticking even between samples
            with hm._lock:
                if hm._audio.enabled:
                    hm._audio.tick()
