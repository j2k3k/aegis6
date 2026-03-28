"""
Aegis-6 Autoencoder Anomaly Detection Engine

NumPy-only unsupervised anomaly detection. Trains on "normal" wireless
environment snapshots; at runtime, high reconstruction error signals
anomalous activity without needing labeled attack data.

Architecture:
  Encoder: input → 32 → 16 → 8  (ReLU activations)
  Decoder: 8 → 16 → 32 → input  (ReLU + Sigmoid output)

Training: Adam optimizer, MSE loss, ~50-200 epochs on baseline data.
Threshold: 99th percentile reconstruction error from training set.

Reference: "Efficient Real-Time Anomaly Detection in IoT Using
One-Class Autoencoder" (MDPI Electronics, 2025)
"""

import time
import math
import logging
import threading
import numpy as np
from collections import deque
from typing import Dict, List, Optional, Tuple

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)

# ── Feature extraction ──────────────────────────────────────────────

FEATURE_NAMES = [
    "device_count",          # Total devices seen in window
    "new_device_count",      # Devices first seen in this window
    "disappeared_count",     # Devices gone (were present, now absent)
    "mean_rssi",             # Mean RSSI across all devices
    "std_rssi",              # Std deviation of RSSI
    "max_rssi",              # Strongest signal
    "mean_jitter",           # Mean signal jitter
    "deauth_count",          # Deauth frames in window
    "probe_count",           # Probe requests in window
    "mgmt_frame_ratio",      # Management / total frames
    "data_frame_ratio",      # Data / total frames
    "channel_spread",        # Unique channels occupied
    "hidden_ssid_count",     # Devices with hidden SSIDs
    "open_network_count",    # Devices with OPEN security
    "ble_device_count",      # BLE devices in window
    "alert_count",           # Alerts emitted in window
]

NUM_FEATURES = len(FEATURE_NAMES)


def extract_features() -> np.ndarray:
    """
    Extract a feature vector from current state representing a 30-second
    time window of the wireless environment.
    """
    now = time.time()
    window = CONFIG.get("autoencoder_window_sec", 30)
    cutoff = now - window

    with state.lock:
        devices = list(state.device_history.values())
        ble = list(state.ble_devices.values())
        deauth_count = 0
        for mac, tracker in state.deauth_tracker.items():
            count, ts = tracker
            if ts > cutoff:
                deauth_count += count

    # Compute device-level stats
    rssis = []
    new_count = 0
    disappeared = 0
    hidden_count = 0
    open_count = 0
    channels = set()
    probe_count = 0
    mgmt_frames = 0
    data_frames = 0
    total_frames = 0

    for d in devices:
        if d.signal_dbm and d.signal_dbm < 0:
            rssis.append(d.signal_dbm)
        if d.first_seen and d.first_seen > cutoff:
            new_count += 1
        if d.last_seen and d.last_seen < cutoff:
            disappeared += 1
        if hasattr(d, 'last_ssid'):
            ssid = d.last_ssid or ''
            if not ssid or ssid == '<hidden>' or ssid == '<HIDDEN>':
                hidden_count += 1
        if hasattr(d, 'security') and d.security == 'OPEN':
            open_count += 1
        if hasattr(d, 'channel') and d.channel:
            channels.add(d.channel)
        fc = getattr(d, 'frame_count', 0) or 0
        total_frames += fc

    # Probe count from probe_tracker
    with state.lock:
        for mac, ssids in state.probe_tracker.items():
            probe_count += len(ssids)

    # Alert count from recent_alerts
    with state.alert_lock:
        alert_count = sum(1 for a in state.recent_alerts
                          if hasattr(a, 'timestamp') and a.timestamp > cutoff)

    rssi_arr = np.array(rssis) if rssis else np.array([-100.0])
    mean_rssi = float(np.mean(rssi_arr))
    std_rssi = float(np.std(rssi_arr))
    max_rssi = float(np.max(rssi_arr))

    # Jitter approximation: std of inter-device RSSI differences
    mean_jitter = std_rssi * 0.5  # Proxy for signal jitter

    # Frame ratios — compute from actual device frame counts + frame_type stats
    if total_frames > 0:
        # Beacons/probes/deauths are management frames; approximate via known counts
        mgmt_estimate = deauth_count + probe_count + len(devices)  # beacon per AP
        mgmt_ratio = min(mgmt_estimate / max(total_frames, 1), 1.0)
        data_ratio = 1.0 - mgmt_ratio
    else:
        mgmt_ratio = 0.3
        data_ratio = 0.7

    features = np.array([
        len(devices),          # device_count
        new_count,             # new_device_count
        disappeared,           # disappeared_count
        mean_rssi,             # mean_rssi
        std_rssi,              # std_rssi
        max_rssi,              # max_rssi
        mean_jitter,           # mean_jitter
        deauth_count,          # deauth_count
        probe_count,           # probe_count
        mgmt_ratio,            # mgmt_frame_ratio
        data_ratio,            # data_frame_ratio
        len(channels),         # channel_spread
        hidden_count,          # hidden_ssid_count
        open_count,            # open_network_count
        len(ble),              # ble_device_count
        alert_count,           # alert_count
    ], dtype=np.float64)

    return features


# ── NumPy-only autoencoder ──────────────────────────────────────────

def _relu(x):
    return np.maximum(0, x)

def _relu_deriv(x):
    return (x > 0).astype(np.float64)

def _sigmoid(x):
    return 1.0 / (1.0 + np.exp(-np.clip(x, -500, 500)))

def _sigmoid_deriv(x):
    s = _sigmoid(x)
    return s * (1.0 - s)


class Autoencoder:
    """3-layer encoder (input→32→16→8) + symmetric decoder, NumPy-only."""

    def __init__(self, input_dim: int = NUM_FEATURES, seed: int = 42):
        rng = np.random.RandomState(seed)
        # Xavier initialization
        self.W1 = rng.randn(input_dim, 32) * np.sqrt(2.0 / input_dim)
        self.b1 = np.zeros(32)
        self.W2 = rng.randn(32, 16) * np.sqrt(2.0 / 32)
        self.b2 = np.zeros(16)
        self.W3 = rng.randn(16, 8) * np.sqrt(2.0 / 16)
        self.b3 = np.zeros(8)
        # Decoder
        self.W4 = rng.randn(8, 16) * np.sqrt(2.0 / 8)
        self.b4 = np.zeros(16)
        self.W5 = rng.randn(16, 32) * np.sqrt(2.0 / 16)
        self.b5 = np.zeros(32)
        self.W6 = rng.randn(32, input_dim) * np.sqrt(2.0 / 32)
        self.b6 = np.zeros(input_dim)

        self.input_dim = input_dim
        self.trained = False
        self.threshold = 0.0
        self.mean = np.zeros(input_dim)
        self.std = np.ones(input_dim)

        # Adam state
        self._adam = {}
        for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
            self._adam[f"m_{name}"] = np.zeros_like(getattr(self, name))
            self._adam[f"v_{name}"] = np.zeros_like(getattr(self, name))
        self._adam_t = 0

    def _normalize(self, X: np.ndarray) -> np.ndarray:
        return (X - self.mean) / (self.std + 1e-8)

    def forward(self, X: np.ndarray) -> Tuple[np.ndarray, dict]:
        """Forward pass, returns (output, cache for backprop)."""
        X_norm = self._normalize(X)
        # Encoder
        z1 = X_norm @ self.W1 + self.b1
        a1 = _relu(z1)
        z2 = a1 @ self.W2 + self.b2
        a2 = _relu(z2)
        z3 = a2 @ self.W3 + self.b3
        a3 = _relu(z3)  # Bottleneck
        # Decoder
        z4 = a3 @ self.W4 + self.b4
        a4 = _relu(z4)
        z5 = a4 @ self.W5 + self.b5
        a5 = _relu(z5)
        z6 = a5 @ self.W6 + self.b6
        output = _sigmoid(z6)

        cache = {
            'X_norm': X_norm,
            'z1': z1, 'a1': a1, 'z2': z2, 'a2': a2, 'z3': z3, 'a3': a3,
            'z4': z4, 'a4': a4, 'z5': z5, 'a5': a5, 'z6': z6,
        }
        return output, cache

    def _backward(self, output: np.ndarray, cache: dict, lr: float = 0.001):
        """Backpropagation with Adam optimizer."""
        n = output.shape[0]
        X_norm = cache['X_norm']
        target = _sigmoid(X_norm)  # Target is normalized input through sigmoid

        # MSE gradient: d_loss/d_output = 2/n * (output - target)
        d_out = (2.0 / n) * (output - target) * _sigmoid_deriv(cache['z6'])

        grads = {}
        # Layer 6
        grads['W6'] = cache['a5'].T @ d_out
        grads['b6'] = d_out.sum(axis=0)
        d5 = (d_out @ self.W6.T) * _relu_deriv(cache['z5'])

        grads['W5'] = cache['a4'].T @ d5
        grads['b5'] = d5.sum(axis=0)
        d4 = (d5 @ self.W5.T) * _relu_deriv(cache['z4'])

        grads['W4'] = cache['a3'].T @ d4
        grads['b4'] = d4.sum(axis=0)
        d3 = (d4 @ self.W4.T) * _relu_deriv(cache['z3'])

        grads['W3'] = cache['a2'].T @ d3
        grads['b3'] = d3.sum(axis=0)
        d2 = (d3 @ self.W3.T) * _relu_deriv(cache['z2'])

        grads['W2'] = cache['a1'].T @ d2
        grads['b2'] = d2.sum(axis=0)
        d1 = (d2 @ self.W2.T) * _relu_deriv(cache['z1'])

        grads['W1'] = X_norm.T @ d1
        grads['b1'] = d1.sum(axis=0)

        # Adam update
        self._adam_t += 1
        beta1, beta2, eps = 0.9, 0.999, 1e-8
        for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
            g = grads[name]
            self._adam[f"m_{name}"] = beta1 * self._adam[f"m_{name}"] + (1 - beta1) * g
            self._adam[f"v_{name}"] = beta2 * self._adam[f"v_{name}"] + (1 - beta2) * g**2
            m_hat = self._adam[f"m_{name}"] / (1 - beta1**self._adam_t)
            v_hat = self._adam[f"v_{name}"] / (1 - beta2**self._adam_t)
            update = lr * m_hat / (np.sqrt(v_hat) + eps)
            current = getattr(self, name)
            setattr(self, name, current - update)

    def train(self, data: np.ndarray, epochs: int = 100, lr: float = 0.001) -> dict:
        """
        Train on an array of feature vectors (N × input_dim).
        Returns training stats. Stops early on NaN/Inf loss.
        """
        if data.shape[0] < 10:
            return {"error": "Need at least 10 samples"}

        # Compute normalization stats
        self.mean = np.mean(data, axis=0)
        self.std = np.std(data, axis=0)
        self.std[self.std < 1e-8] = 1.0  # Prevent div-by-zero

        losses = []
        previous_weights = None
        for epoch in range(epochs):
            # Save weights before backward pass
            if epoch > 0:
                previous_weights = {
                    'W1': self.W1.copy(), 'b1': self.b1.copy(),
                    'W2': self.W2.copy(), 'b2': self.b2.copy(),
                    'W3': self.W3.copy(), 'b3': self.b3.copy(),
                    'W4': self.W4.copy(), 'b4': self.b4.copy(),
                    'W5': self.W5.copy(), 'b5': self.b5.copy(),
                    'W6': self.W6.copy(), 'b6': self.b6.copy(),
                }

            output, cache = self.forward(data)
            target = _sigmoid(self._normalize(data))
            loss = float(np.mean((output - target) ** 2))

            # Check for NaN or Inf loss
            if np.isnan(loss) or np.isinf(loss):
                logger.warning(f"[autoencoder] Detected NaN/Inf loss at epoch {epoch}: {loss}")
                # Restore previous weights if available
                if previous_weights:
                    logger.info("[autoencoder] Restoring weights from previous epoch")
                    for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
                        setattr(self, name, previous_weights[name])
                    # Return last good loss
                    return {
                        "epochs": epoch,
                        "final_loss": losses[-1] if losses else 0,
                        "threshold": 0.0,
                        "samples": data.shape[0],
                        "error": "Training stopped: NaN/Inf detected, weights restored",
                    }
                else:
                    # No previous weights to restore, stop training
                    return {
                        "epochs": epoch,
                        "final_loss": losses[-1] if losses else 0,
                        "threshold": 0.0,
                        "samples": data.shape[0],
                        "error": "Training stopped: NaN/Inf detected at epoch 0",
                    }

            losses.append(loss)
            self._backward(output, cache, lr)

            if epoch % 20 == 0:
                logger.debug(f"[autoencoder] epoch {epoch}: loss={loss:.6f}")

        # Set threshold at 99th percentile of training reconstruction error
        output, _ = self.forward(data)
        target = _sigmoid(self._normalize(data))
        errors = np.mean((output - target) ** 2, axis=1)
        self.threshold = float(np.percentile(errors, 99))
        self.trained = True

        return {
            "epochs": epochs,
            "final_loss": losses[-1] if losses else 0,
            "threshold": self.threshold,
            "samples": data.shape[0],
        }

    def reconstruction_error(self, X: np.ndarray) -> np.ndarray:
        """Compute per-sample reconstruction error."""
        output, _ = self.forward(X)
        target = _sigmoid(self._normalize(X))
        return np.mean((output - target) ** 2, axis=1)

    def is_anomalous(self, features: np.ndarray) -> Tuple[bool, float]:
        """Check if a feature vector is anomalous. Returns (is_anomaly, error)."""
        if not self.trained:
            return False, 0.0
        if features.ndim == 1:
            features = features.reshape(1, -1)
        error = float(self.reconstruction_error(features)[0])
        return error > self.threshold, error

    def get_weights_dict(self) -> dict:
        """Serialize weights for persistence."""
        return {
            'W1': self.W1.tolist(), 'b1': self.b1.tolist(),
            'W2': self.W2.tolist(), 'b2': self.b2.tolist(),
            'W3': self.W3.tolist(), 'b3': self.b3.tolist(),
            'W4': self.W4.tolist(), 'b4': self.b4.tolist(),
            'W5': self.W5.tolist(), 'b5': self.b5.tolist(),
            'W6': self.W6.tolist(), 'b6': self.b6.tolist(),
            'mean': self.mean.tolist(), 'std': self.std.tolist(),
            'threshold': self.threshold, 'trained': self.trained,
        }

    def load_weights_dict(self, d: dict):
        """Restore weights from dict."""
        for key in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
            setattr(self, key, np.array(d[key]))
        self.mean = np.array(d['mean'])
        self.std = np.array(d['std'])
        self.threshold = d['threshold']
        self.trained = d['trained']


# ── Engine (thread-safe wrapper) ────────────────────────────────────

class AutoencoderEngine:
    """
    Manages autoencoder lifecycle: collect training samples during baseline,
    train when baseline completes, then score incoming snapshots at runtime.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._model = Autoencoder()
        self._training_data: List[np.ndarray] = []
        self._recent_scores: deque = deque(maxlen=200)
        self._last_check: float = 0
        self._check_interval: float = CONFIG.get("autoencoder_check_interval", 30)
        self._collecting: bool = False
        self._anomaly_count: int = 0
        self._total_checks: int = 0
        # Adaptive threshold via EWMA — tracks running error baseline and
        # adjusts threshold up if environment drifts, preventing chronic alerts
        self._ewma_error: float = 0.0
        self._ewma_alpha: float = CONFIG.get("autoencoder_ewma_alpha", 0.05)
        self._adaptive_threshold: bool = CONFIG.get("autoencoder_adaptive_threshold", True)

    def start_collection(self):
        """Start collecting training samples (call during baseline phase)."""
        with self._lock:
            self._collecting = True
            self._training_data = []
            logger.info("[autoencoder] Started baseline data collection")

    def collect_sample(self):
        """Collect a single feature snapshot for training."""
        with self._lock:
            if not self._collecting:
                return
        features = extract_features()
        with self._lock:
            self._training_data.append(features)

    def train(self) -> dict:
        """Train on collected samples. Call when baseline period ends."""
        with self._lock:
            self._collecting = False
            if len(self._training_data) < 10:
                return {"error": f"Only {len(self._training_data)} samples, need ≥10"}
            data = np.array(self._training_data)

        epochs = CONFIG.get("autoencoder_epochs", 100)
        lr = CONFIG.get("autoencoder_lr", 0.001)
        result = self._model.train(data, epochs=epochs, lr=lr)

        logger.info(f"[autoencoder] Training complete: {result}")
        return result

    def check(self) -> Optional[dict]:
        """
        Check current environment snapshot against trained model.
        Returns anomaly info dict if anomalous, else None.
        Throttled to run at most once per check_interval.
        """
        now = time.time()
        with self._lock:
            if now - self._last_check < self._check_interval:
                return None
            self._last_check = now

        if not self._model.trained:
            return None

        features = extract_features()
        is_anomaly, error = self._model.is_anomalous(features)

        # Adaptive threshold: adjust via EWMA if non-anomalous readings drift
        effective_threshold = self._model.threshold
        with self._lock:
            if self._adaptive_threshold and self._total_checks > 0:
                self._ewma_error = (self._ewma_alpha * error +
                                    (1 - self._ewma_alpha) * self._ewma_error)
                # If EWMA drifts above 80% of threshold, nudge threshold up
                # to prevent chronic false positives from environmental drift
                if self._ewma_error > self._model.threshold * 0.8 and not is_anomaly:
                    effective_threshold = self._ewma_error * 1.25
            self._total_checks += 1
            self._recent_scores.append({
                "timestamp": now,
                "error": error,
                "threshold": effective_threshold,
                "is_anomaly": is_anomaly,
            })
            if is_anomaly:
                self._anomaly_count += 1

        if is_anomaly:
            # Find which features contributed most to the error
            top_features = self._explain_anomaly(features)
            result = {
                "timestamp": now,
                "error": round(error, 6),
                "threshold": round(self._model.threshold, 6),
                "ratio": round(error / max(self._model.threshold, 1e-8), 2),
                "top_features": top_features,
            }

            # Emit alert if error is significantly above threshold
            if error > self._model.threshold * 2:
                state.emit_alert(
                    "AUTOENCODER_ANOMALY",
                    "ENVIRONMENT",
                    "HIGH" if error > self._model.threshold * 3 else "MEDIUM",
                    f"Reconstruction error {error:.4f} ({error/self._model.threshold:.1f}x threshold). "
                    f"Top factors: {', '.join(f['name'] for f in top_features[:3])}",
                    cooldown=120,
                )

            return result
        return None

    def _explain_anomaly(self, features: np.ndarray) -> List[dict]:
        """Identify which features deviate most from trained baseline."""
        normalized = (features - self._model.mean) / (self._model.std + 1e-8)
        deviations = []
        for i, name in enumerate(FEATURE_NAMES):
            dev = abs(float(normalized[i]))
            deviations.append({
                "name": name,
                "value": float(features[i]),
                "baseline_mean": float(self._model.mean[i]),
                "deviation_sigma": round(dev, 2),
            })
        deviations.sort(key=lambda d: d["deviation_sigma"], reverse=True)
        return deviations[:5]

    def get_statistics(self) -> dict:
        """Return engine stats for API."""
        with self._lock:
            recent = list(self._recent_scores)
        return {
            "trained": self._model.trained,
            "threshold": round(self._model.threshold, 6) if self._model.trained else None,
            "total_checks": self._total_checks,
            "anomaly_count": self._anomaly_count,
            "anomaly_rate": round(self._anomaly_count / max(self._total_checks, 1), 4),
            "training_samples": len(self._training_data),
            "collecting": self._collecting,
            "recent_scores": recent[-10:],
        }

    def get_model_info(self) -> dict:
        """Return model architecture info."""
        return {
            "architecture": "Encoder: 16→32→16→8 | Decoder: 8→16→32→16",
            "activation": "ReLU (hidden), Sigmoid (output)",
            "optimizer": "Adam",
            "features": FEATURE_NAMES,
            "feature_count": NUM_FEATURES,
            "adaptive_threshold": self._adaptive_threshold,
            "ewma_error": round(self._ewma_error, 6),
        }

    def save_model(self, path: str = "autoencoder_model.json") -> bool:
        """Persist trained model weights to disk for reuse across restarts."""
        if not self._model.trained:
            return False
        try:
            import json
            d = self._model.get_weights_dict()
            # Convert numpy arrays to lists for JSON serialization
            serializable = {}
            for k, v in d.items():
                if isinstance(v, np.ndarray):
                    serializable[k] = v.tolist()
                else:
                    serializable[k] = v
            serializable["ewma_error"] = self._ewma_error
            with open(path, 'w') as f:
                json.dump(serializable, f)
            logger.info(f"[autoencoder] Model saved to {path}")
            return True
        except Exception as e:
            logger.error(f"[autoencoder] Failed to save model: {e}")
            return False

    def load_model(self, path: str = "autoencoder_model.json") -> bool:
        """Load previously trained model weights from disk."""
        try:
            import json
            with open(path) as f:
                d = json.load(f)
            # Convert lists back to numpy arrays
            for k in d:
                if isinstance(d[k], list):
                    d[k] = np.array(d[k])
            self._ewma_error = d.pop("ewma_error", 0.0)
            self._model.load_weights_dict(d)
            logger.info(f"[autoencoder] Model loaded from {path}")
            return True
        except FileNotFoundError:
            return False
        except Exception as e:
            logger.error(f"[autoencoder] Failed to load model: {e}")
            return False
