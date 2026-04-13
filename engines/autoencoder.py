"""Aegis-6 autoencoder anomaly detection engine using NumPy-only unsupervised learning."""
from __future__ import annotations

import time
import logging
import threading
import numpy as np
from collections import deque
from typing import List, Optional, Tuple, Any

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)

FEATURE_NAMES = [
    "device_count", "new_device_count", "disappeared_count",
    "mean_rssi", "std_rssi", "max_rssi", "mean_jitter",
    "deauth_count", "probe_count", "mgmt_frame_ratio", "data_frame_ratio",
    "channel_spread", "hidden_ssid_count", "open_network_count",
    "ble_device_count", "alert_count",
    # Behavioral profile features
    "authorized_ratio", "randomized_mac_count", "multi_ssid_ap_count",
    "mean_frame_rate",
]

NUM_FEATURES = len(FEATURE_NAMES)


def extract_features() -> np.ndarray:
    """Extract 30-second feature vector from wireless environment state.

    LOCKS: Acquires state.lock (read), then state.alert_lock.
    Both are snapshot reads. The two critical sections are not nested —
    callers tolerate microsecond-scale inconsistency between the device
    snapshot and the alert count because the feature vector is smoothed
    over a 30-second window.
    """
    now = time.time()
    window = CONFIG.get("autoencoder_window_sec", 30)
    cutoff = now - window

    # Single consolidated snapshot of all state.lock-protected fields.
    # We compute immutable values (counts, sizes, copies) inside the lock
    # so processing outside the lock doesn't race on set/dict mutations.
    with state.lock.read():
        devices = list(state.device_history.values())
        ble = list(state.ble_devices.values())
        deauth_count = sum(count for count, ts in state.deauth_tracker.values() if ts > cutoff)
        probe_count = sum(len(ssids) for ssids in state.probe_tracker.values())
        authorized = set(state.authorized_devices)
        ssid_fanout_sizes = [len(bssids) for bssids in state.ssid_bssid_map.values()]

    with state.alert_lock:
        alert_count = sum(1 for a in state.recent_alerts
                         if hasattr(a, 'timestamp') and a.timestamp > cutoff)

    def _latest_rssi(d: Any) -> int:
        return d.signal_history[-1] if d.signal_history else -100
    rssis = [_latest_rssi(d) for d in devices if d.signal_history and _latest_rssi(d) < 0]
    rssi_arr = np.array(rssis) if rssis else np.array([-100.0])

    new_count = sum(1 for d in devices if d.first_seen and d.first_seen > cutoff)
    disappeared = sum(1 for d in devices if d.last_seen and d.last_seen < cutoff)
    hidden_count = sum(1 for d in devices if not getattr(d, 'last_ssid', '') or
                       d.last_ssid in ('<hidden>', '<HIDDEN>'))
    open_count = sum(1 for d in devices if getattr(d, 'security', None) == 'OPEN')
    channels = {d.channel for d in devices if hasattr(d, 'channel') and d.channel}
    total_frames = sum(getattr(d, 'frame_count', 0) or 0 for d in devices)

    mean_rssi = float(np.mean(rssi_arr))
    std_rssi = float(np.std(rssi_arr))
    max_rssi = float(np.max(rssi_arr))
    mean_jitter = std_rssi * 0.5

    if total_frames > 0:
        mgmt_estimate = deauth_count + probe_count + len(devices)
        mgmt_ratio = min(mgmt_estimate / max(total_frames, 1), 1.0)
        data_ratio = 1.0 - mgmt_ratio
    else:
        mgmt_ratio, data_ratio = 0.3, 0.7

    # Behavioral profile features
    n_devices = max(len(devices), 1)
    authorized_count = sum(1 for d in devices if getattr(d, 'mac', '') in authorized)
    authorized_ratio = authorized_count / n_devices
    randomized_count = sum(1 for d in devices
                          if getattr(d, 'mac', '') and
                          int(getattr(d, 'mac', '00')[0:2], 16) & 0x02)
    multi_ssid_count = sum(1 for size in ssid_fanout_sizes if size > 1)
    mean_frame_rate = total_frames / max(window, 1)

    return np.array([
        len(devices), new_count, disappeared, mean_rssi, std_rssi, max_rssi, mean_jitter,
        deauth_count, probe_count, mgmt_ratio, data_ratio, len(channels),
        hidden_count, open_count, len(ble), alert_count,
        authorized_ratio, randomized_count, multi_ssid_count, mean_frame_rate,
    ], dtype=np.float64)


def _relu(x: np.ndarray) -> np.ndarray:
    result: np.ndarray = np.maximum(0, x)
    return result

def _relu_deriv(x: np.ndarray) -> np.ndarray:
    result: np.ndarray = (x > 0).astype(np.float64)
    return result

def _sigmoid(x: np.ndarray) -> np.ndarray:
    result: np.ndarray = 1.0 / (1.0 + np.exp(-np.clip(x, -500, 500)))
    return result

def _sigmoid_deriv(x: np.ndarray) -> np.ndarray:
    s = _sigmoid(x)
    return s * (1.0 - s)


class Autoencoder:
    """3-layer encoder + symmetric decoder, NumPy-only."""

    def __init__(self, input_dim: int = NUM_FEATURES, seed: int = 42):
        rng = np.random.RandomState(seed)
        dims = [input_dim, 32, 16, 8]

        self.W1 = rng.randn(dims[0], dims[1]) * np.sqrt(2.0 / dims[0])
        self.b1 = np.zeros(dims[1])
        self.W2 = rng.randn(dims[1], dims[2]) * np.sqrt(2.0 / dims[1])
        self.b2 = np.zeros(dims[2])
        self.W3 = rng.randn(dims[2], dims[3]) * np.sqrt(2.0 / dims[2])
        self.b3 = np.zeros(dims[3])

        self.W4 = rng.randn(dims[3], dims[2]) * np.sqrt(2.0 / dims[3])
        self.b4 = np.zeros(dims[2])
        self.W5 = rng.randn(dims[2], dims[1]) * np.sqrt(2.0 / dims[2])
        self.b5 = np.zeros(dims[1])
        self.W6 = rng.randn(dims[1], dims[0]) * np.sqrt(2.0 / dims[1])
        self.b6 = np.zeros(dims[0])

        self.input_dim = input_dim
        self.trained = False
        self.threshold = 0.0
        self.mean = np.zeros(input_dim)
        self.std = np.ones(input_dim)

        self._adam = {}
        for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
            self._adam[f"m_{name}"] = np.zeros_like(getattr(self, name))
            self._adam[f"v_{name}"] = np.zeros_like(getattr(self, name))
        self._adam_t = 0

    def _normalize(self, X: np.ndarray) -> np.ndarray:
        return (X - self.mean) / (self.std + 1e-8)

    def forward(self, X: np.ndarray) -> tuple[np.ndarray, dict[str, Any]]:
        """Forward pass returning (output, cache)."""
        X_norm = self._normalize(X)
        z1 = X_norm @ self.W1 + self.b1
        a1 = _relu(z1)
        z2 = a1 @ self.W2 + self.b2
        a2 = _relu(z2)
        z3 = a2 @ self.W3 + self.b3
        a3 = _relu(z3)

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

    def _backward(self, output: np.ndarray, cache: dict[str, Any], lr: float = 0.001) -> None:
        """Backpropagation with Adam optimizer."""
        n = output.shape[0]
        X_norm = cache['X_norm']
        target = _sigmoid(X_norm)

        d_out = (2.0 / n) * (output - target) * _sigmoid_deriv(cache['z6'])

        grads = {}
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

    def train(self, data: np.ndarray, epochs: int = 100, lr: float = 0.001) -> dict[str, Any]:
        """Train on feature vectors, returns stats."""
        if data.shape[0] < 10:
            return {"error": "Need at least 10 samples"}

        self.mean = np.mean(data, axis=0)
        self.std = np.std(data, axis=0)
        self.std[self.std < 1e-8] = 1.0

        losses: list[Any] = []
        for epoch in range(epochs):
            previous_weights = {name: getattr(self, name).copy()
                               for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']} if epoch > 0 else None

            output, cache = self.forward(data)
            target = _sigmoid(self._normalize(data))
            loss = float(np.mean((output - target) ** 2))

            if np.isnan(loss) or np.isinf(loss):
                logger.warning(f"[autoencoder] NaN/Inf loss at epoch {epoch}")
                if previous_weights:
                    logger.info("[autoencoder] Weights restored")
                    for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
                        setattr(self, name, previous_weights[name])
                return {
                    "epochs": epoch,
                    "final_loss": losses[-1] if losses else 0,
                    "threshold": 0.0,
                    "samples": data.shape[0],
                    "error": f"Training stopped: NaN/Inf, weights {'restored' if previous_weights else 'at epoch 0'}",
                }

            losses.append(loss)
            self._backward(output, cache, lr)
            if epoch % 20 == 0:
                logger.debug(f"[autoencoder] epoch {epoch}: loss={loss:.6f}")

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
        """Per-sample reconstruction error."""
        output, _ = self.forward(X)
        target = _sigmoid(self._normalize(X))
        result: np.ndarray = np.mean((output - target) ** 2, axis=1)
        return result

    def is_anomalous(self, features: np.ndarray) -> tuple[bool, float]:
        """Check if feature vector is anomalous."""
        if not self.trained:
            return False, 0.0
        if features.ndim == 1:
            features = features.reshape(1, -1)
        error = float(self.reconstruction_error(features)[0])
        return error > self.threshold, error

    def get_weights_dict(self) -> dict[str, Any]:
        """Serialize weights for persistence."""
        return {
            name: getattr(self, name).tolist()
            for name in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']
        } | {
            'mean': self.mean.tolist(), 'std': self.std.tolist(),
            'threshold': self.threshold, 'trained': self.trained,
        }

    def load_weights_dict(self, d: dict[str, Any]) -> None:
        """Restore weights from dict."""
        for key in ['W1','b1','W2','b2','W3','b3','W4','b4','W5','b5','W6','b6']:
            setattr(self, key, np.array(d[key]))
        self.mean = np.array(d['mean'])
        self.std = np.array(d['std'])
        self.threshold = d['threshold']
        self.trained = d['trained']


class AutoencoderEngine:
    """Manages autoencoder lifecycle: collection, training, and scoring."""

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
        self._ewma_error: float = 0.0
        self._ewma_alpha: float = CONFIG.get("autoencoder_ewma_alpha", 0.05)
        self._adaptive_threshold: bool = CONFIG.get("autoencoder_adaptive_threshold", True)

    def start_collection(self) -> None:
        """Start collecting training samples."""
        with self._lock:
            self._collecting = True
            self._training_data = []
            logger.info("[autoencoder] Started baseline collection")

    def collect_sample(self) -> None:
        """Collect single feature snapshot."""
        with self._lock:
            if not self._collecting:
                return
        features = extract_features()
        with self._lock:
            self._training_data.append(features)

    def train(self) -> dict[str, Any]:
        """Train on collected samples."""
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

    def check(self) -> dict[str, Any] | None:
        """Check environment snapshot, returns anomaly info or None."""
        now = time.time()
        with self._lock:
            if now - self._last_check < self._check_interval:
                return None
            self._last_check = now

        if not self._model.trained:
            return None

        features = extract_features()
        is_anomaly, error = self._model.is_anomalous(features)

        effective_threshold = self._model.threshold
        with self._lock:
            if self._adaptive_threshold and self._total_checks > 0:
                self._ewma_error = (self._ewma_alpha * error +
                                    (1 - self._ewma_alpha) * self._ewma_error)
                if self._ewma_error > self._model.threshold * 0.8 and not is_anomaly:
                    effective_threshold = self._ewma_error * 1.25
            self._total_checks += 1
            self._recent_scores.append({
                "timestamp": now, "error": error,
                "threshold": effective_threshold, "is_anomaly": is_anomaly,
            })
            if is_anomaly:
                self._anomaly_count += 1

        if is_anomaly:
            top_features = self._explain_anomaly(features)
            result = {
                "timestamp": now,
                "error": round(error, 6),
                "threshold": round(self._model.threshold, 6),
                "ratio": round(error / max(self._model.threshold, 1e-8), 2),
                "top_features": top_features,
            }

            if error > self._model.threshold * 2:
                state.emit_alert(
                    "AUTOENCODER_ANOMALY", "ENVIRONMENT",
                    "HIGH" if error > self._model.threshold * 3 else "MEDIUM",
                    f"Reconstruction error {error:.4f} ({error/self._model.threshold:.1f}x threshold). "
                    f"Top factors: {', '.join(f['name'] for f in top_features[:3])}",
                    cooldown=120,
                )

            return result
        return None

    def _explain_anomaly(self, features: np.ndarray) -> list[dict[str, Any]]:
        """Identify features deviating most from baseline."""
        normalized = (features - self._model.mean) / (self._model.std + 1e-8)
        deviations: list[dict[str, Any]] = [
            {
                "name": name,
                "value": float(features[i]),
                "baseline_mean": float(self._model.mean[i]),
                "deviation_sigma": round(abs(float(normalized[i])), 2),
            }
            for i, name in enumerate(FEATURE_NAMES)
        ]
        # Cast the sort key to float so mypy sees a Comparable instead of the
        # dict's widened `object` value type.
        deviations.sort(key=lambda d: float(d["deviation_sigma"]), reverse=True)
        return deviations[:5]

    def get_statistics(self) -> dict[str, Any]:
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

    def get_model_info(self) -> dict[str, Any]:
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
        """Persist trained model to disk."""
        if not self._model.trained:
            return False
        try:
            import json
            d = self._model.get_weights_dict()
            serializable = {k: (v.tolist() if isinstance(v, np.ndarray) else v)
                           for k, v in d.items()}
            serializable["ewma_error"] = self._ewma_error
            with open(path, 'w') as f:
                json.dump(serializable, f)
            logger.info(f"[autoencoder] Model saved to {path}")
            return True
        except Exception as e:
            logger.error(f"[autoencoder] Failed to save: {e}")
            return False

    def load_model(self, path: str = "autoencoder_model.json") -> bool:
        """Load previously trained model."""
        try:
            import json
            with open(path) as f:
                d = json.load(f)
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
            logger.error(f"[autoencoder] Failed to load: {e}")
            return False
