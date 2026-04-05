"""Tests for Aegis-6 Autoencoder Anomaly Detection Engine."""

import pytest
import numpy as np
from unittest.mock import MagicMock, patch
from engines.autoencoder import (
    Autoencoder,
    AutoencoderEngine,
    extract_features,
    FEATURE_NAMES,
    NUM_FEATURES,
    _relu,
    _relu_deriv,
    _sigmoid,
    _sigmoid_deriv,
)


# ══════════════════════════════════════════════════════════════════════════════
# Activation Function Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestActivationFunctions:
    """Test activation functions."""

    @pytest.mark.parametrize("x,expected", [
        (np.array([1.0, 2.0, 3.0]), np.array([1.0, 2.0, 3.0])),
        (np.array([-1.0, -2.0, -3.0]), np.array([0.0, 0.0, 0.0])),
        (np.array([-1.0, 0.5, -2.0, 3.0]), np.array([0.0, 0.5, 0.0, 3.0])),
    ])
    def test_relu(self, x, expected):
        result = _relu(x)
        np.testing.assert_array_equal(result, expected)

    @pytest.mark.parametrize("x,expected", [
        (np.array([1.0, 2.0]), np.array([1.0, 1.0])),
        (np.array([-1.0, -2.0]), np.array([0.0, 0.0])),
    ])
    def test_relu_deriv(self, x, expected):
        result = _relu_deriv(x)
        np.testing.assert_array_equal(result, expected)

    def test_sigmoid_range(self):
        x = np.linspace(-10, 10, 100)
        result = _sigmoid(x)
        assert np.all(result >= 0) and np.all(result <= 1)

    def test_sigmoid_zero(self):
        assert abs(_sigmoid(0.0) - 0.5) < 1e-6

    def test_sigmoid_stable(self):
        x = np.array([-1000, 1000])
        result = _sigmoid(x)
        assert not np.any(np.isnan(result)) and not np.any(np.isinf(result))

    def test_sigmoid_deriv_range(self):
        x = np.linspace(-10, 10, 100)
        result = _sigmoid_deriv(x)
        assert np.all(result > 0) and np.all(result <= 0.25)


# ══════════════════════════════════════════════════════════════════════════════
# Autoencoder Initialization
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderInit:
    """Test Autoencoder initialization."""

    def test_init_default(self):
        ae = Autoencoder()
        assert ae.input_dim == NUM_FEATURES
        assert ae.W1.shape == (NUM_FEATURES, 32)
        assert ae.trained is False
        assert ae.threshold == 0.0

    def test_init_custom_dim(self):
        ae = Autoencoder(input_dim=10)
        assert ae.input_dim == 10
        assert ae.W1.shape == (10, 32)
        assert ae.W6.shape == (32, 10)

    def test_init_biases_zero(self):
        ae = Autoencoder()
        for bias_name in ['b1', 'b2', 'b3', 'b4', 'b5', 'b6']:
            np.testing.assert_array_equal(getattr(ae, bias_name),
                                         np.zeros_like(getattr(ae, bias_name)))

    def test_init_reproducible(self):
        ae1 = Autoencoder(seed=42)
        ae2 = Autoencoder(seed=42)
        np.testing.assert_array_equal(ae1.W1, ae2.W1)

    def test_init_different_seeds_differ(self):
        ae1 = Autoencoder(seed=42)
        ae2 = Autoencoder(seed=43)
        assert not np.array_equal(ae1.W1, ae2.W1)


# ══════════════════════════════════════════════════════════════════════════════
# Autoencoder Forward Pass
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderForward:
    """Test forward pass."""

    @pytest.mark.parametrize("batch_size", [1, 5, 10, 100])
    def test_forward_shape(self, batch_size):
        ae = Autoencoder()
        X = np.random.randn(batch_size, NUM_FEATURES)
        output, cache = ae.forward(X)
        assert output.shape == (batch_size, NUM_FEATURES)
        assert isinstance(cache, dict)

    def test_forward_output_range(self):
        ae = Autoencoder()
        X = np.random.randn(10, NUM_FEATURES)
        output, _ = ae.forward(X)
        assert np.all(output >= 0) and np.all(output <= 1)

    def test_forward_cache_complete(self):
        ae = Autoencoder()
        X = np.random.randn(3, NUM_FEATURES)
        _, cache = ae.forward(X)
        for key in ['X_norm', 'z1', 'a1', 'z2', 'a2', 'z3', 'a3', 'z4', 'a4', 'z5', 'a5', 'z6']:
            assert key in cache

    def test_forward_deterministic(self):
        ae = Autoencoder(seed=42)
        X = np.random.randn(5, NUM_FEATURES)
        output1, _ = ae.forward(X)
        output2, _ = ae.forward(X)
        np.testing.assert_array_equal(output1, output2)


# ══════════════════════════════════════════════════════════════════════════════
# Autoencoder Training
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderTraining:
    """Test training functionality."""

    def test_train_insufficient_samples(self):
        ae = Autoencoder()
        X = np.random.randn(5, NUM_FEATURES)
        result = ae.train(X, epochs=10)
        assert "error" in result

    def test_train_sufficient_samples(self):
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        result = ae.train(X, epochs=5)
        assert "error" not in result
        assert ae.trained is True
        assert "epochs" in result and result["epochs"] == 5

    def test_train_sets_stats(self):
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES) + 5.0
        ae.train(X, epochs=2)
        assert not np.allclose(ae.mean, 0)
        assert ae.threshold > 0

    def test_train_handles_zero_std(self):
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        X[:, 0] = 5.0
        result = ae.train(X, epochs=2)
        assert ae.trained is True


# ══════════════════════════════════════════════════════════════════════════════
# Autoencoder Anomaly Detection
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderAnomalyDetection:
    """Test anomaly detection."""

    def test_reconstruction_error_shape(self):
        ae = Autoencoder()
        ae.train(np.random.randn(20, NUM_FEATURES), epochs=5)
        errors = ae.reconstruction_error(np.random.randn(5, NUM_FEATURES))
        assert errors.shape == (5,) and np.all(errors >= 0)

    def test_is_anomalous_before_training(self):
        ae = Autoencoder()
        is_anom, error = ae.is_anomalous(np.random.randn(NUM_FEATURES))
        assert is_anom is False and error == 0.0

    def test_is_anomalous_after_training(self):
        ae = Autoencoder()
        ae.train(np.random.randn(20, NUM_FEATURES), epochs=5)
        is_anom, error = ae.is_anomalous(np.random.randn(NUM_FEATURES))
        assert isinstance(is_anom, (bool, np.bool_)) and error >= 0

    def test_is_anomalous_detects_outliers(self):
        ae = Autoencoder()
        X = np.random.randn(30, NUM_FEATURES) * 0.1
        ae.train(X, epochs=10)
        is_anom, _ = ae.is_anomalous(np.ones(NUM_FEATURES) * 100.0)
        assert is_anom is True


# ══════════════════════════════════════════════════════════════════════════════
# Autoencoder Serialization
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderSerialization:
    """Test weight serialization."""

    def test_get_load_weights(self):
        ae1 = Autoencoder()
        ae1.train(np.random.randn(20, NUM_FEATURES), epochs=5)
        weights = ae1.get_weights_dict()

        ae2 = Autoencoder()
        ae2.load_weights_dict(weights)

        assert ae2.trained == ae1.trained
        np.testing.assert_array_equal(ae2.W1, ae1.W1)

    def test_serialization_preserves_predictions(self):
        ae1 = Autoencoder()
        ae1.train(np.random.randn(20, NUM_FEATURES), epochs=5)
        X_test = np.random.randn(5, NUM_FEATURES)

        errors1, _ = ae1.forward(X_test)

        ae2 = Autoencoder()
        ae2.load_weights_dict(ae1.get_weights_dict())
        errors2, _ = ae2.forward(X_test)

        np.testing.assert_array_almost_equal(errors1, errors2)


# ══════════════════════════════════════════════════════════════════════════════
# AutoencoderEngine
# ══════════════════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_engine_config():
    return {
        "autoencoder_check_interval": 30,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.05,
        "autoencoder_adaptive_threshold": True,
    }


class TestAutoencoderEngine:
    """Test AutoencoderEngine."""

    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_engine_init(self, mock_config, mock_state, mock_engine_config):
        mock_config.get.side_effect = lambda k, d: mock_engine_config.get(k, d)
        engine = AutoencoderEngine()
        assert engine._collecting is False
        assert len(engine._training_data) == 0
        assert isinstance(engine._model, Autoencoder)

    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_start_stop_collection(self, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()

        engine.start_collection()
        assert engine._collecting is True

        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()
        assert engine._collecting is False

    @patch('engines.autoencoder.extract_features')
    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_collect_sample(self, mock_state, mock_config, mock_extract):
        mock_config.get.side_effect = lambda k, d: d
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()

        for _ in range(5):
            engine.collect_sample()

        assert len(engine._training_data) == 5

    @patch('engines.autoencoder.extract_features')
    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_collect_no_sample_when_stopped(self, mock_state, mock_config, mock_extract):
        mock_config.get.side_effect = lambda k, d: d
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        for _ in range(5):
            engine.collect_sample()
        assert len(engine._training_data) == 0

    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_train_insufficient_data(self, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(5)]
        result = engine.train()
        assert "error" in result

    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_train_sufficient_data(self, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        result = engine.train()
        assert "error" not in result
        assert engine._model.trained is True

    @patch('engines.autoencoder.extract_features')
    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_check_before_training(self, mock_state, mock_config, mock_extract):
        mock_config.get.side_effect = lambda k, d: d
        mock_extract.return_value = np.random.randn(NUM_FEATURES)
        engine = AutoencoderEngine()
        assert engine.check() is None

    @patch('engines.autoencoder.extract_features')
    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_check_after_training(self, mock_state, mock_config, mock_extract):
        mock_config.get.side_effect = lambda k, d: 0
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        initial_checks = engine._total_checks
        engine.check()
        assert engine._total_checks > initial_checks

    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_get_statistics(self, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        stats = engine.get_statistics()
        assert "trained" in stats
        assert "threshold" in stats
        assert "total_checks" in stats
        assert stats["trained"] is True

    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_get_model_info(self, mock_state, mock_config):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()
        info = engine.get_model_info()

        assert "architecture" in info
        assert "features" in info
        assert "feature_count" in info
        assert info["feature_count"] == NUM_FEATURES


# ══════════════════════════════════════════════════════════════════════════════
# Feature Extraction
# ══════════════════════════════════════════════════════════════════════════════

class TestFeatureExtraction:
    """Test feature extraction."""

    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_extract_features(self, mock_config, mock_state):
        mock_config.get.side_effect = lambda k, d: d
        mock_state.lock = MagicMock()
        mock_state.alert_lock = MagicMock()
        mock_state.device_history = {}
        mock_state.ble_devices = {}
        mock_state.deauth_tracker = {}
        mock_state.probe_tracker = {}
        mock_state.recent_alerts = []

        features = extract_features()
        assert features.shape == (NUM_FEATURES,)
        assert features.dtype == np.float64

    def test_feature_names(self):
        assert len(FEATURE_NAMES) == NUM_FEATURES
        assert len(set(FEATURE_NAMES)) == NUM_FEATURES


# ══════════════════════════════════════════════════════════════════════════════
# Adaptive Threshold & Persistence
# ══════════════════════════════════════════════════════════════════════════════

class TestAdaptiveThreshold:
    """Test adaptive threshold."""

    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_ewma_init(self, mock_config, mock_state):
        mock_config.get.side_effect = lambda k, d: {
            "autoencoder_adaptive_threshold": True,
            "autoencoder_ewma_alpha": 0.1,
        }.get(k, d)

        engine = AutoencoderEngine()
        assert engine._ewma_error == 0.0
        assert engine._adaptive_threshold is True

    @patch('engines.autoencoder.extract_features')
    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_ewma_update_on_check(self, mock_config, mock_state, mock_extract):
        mock_config.get.side_effect = lambda k, d: {
            "autoencoder_check_interval": 0,
            "autoencoder_ewma_alpha": 0.5,
            "autoencoder_adaptive_threshold": True,
        }.get(k, d)
        mock_extract.return_value = np.zeros(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine._model.trained = True
        engine._model.threshold = 1.0
        engine._model.mean = np.zeros(NUM_FEATURES)
        engine._model.std = np.ones(NUM_FEATURES)

        with patch.object(engine._model, "is_anomalous", return_value=(False, 0.3)):
            engine.check()
            engine.check()

        assert engine._ewma_error > 0


class TestModelPersistence:
    """Test save/load model."""

    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_save_load(self, mock_config, mock_state, tmp_path):
        mock_config.get.side_effect = lambda k, d: d

        engine = AutoencoderEngine()
        engine._training_data = [np.random.randn(NUM_FEATURES) * 0.1 for _ in range(50)]
        engine.train()

        path = str(tmp_path / "model.json")
        assert engine.save_model(path) is True

        engine2 = AutoencoderEngine()
        assert engine2.load_model(path) is True
        assert engine2._model.trained

    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_save_untrained_fails(self, mock_config, mock_state):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()
        assert engine.save_model("/tmp/nope.json") is False

    @patch('engines.autoencoder.state')
    @patch('engines.autoencoder.CONFIG')
    def test_load_nonexistent_fails(self, mock_config, mock_state):
        mock_config.get.side_effect = lambda k, d: d
        engine = AutoencoderEngine()
        assert engine.load_model("/tmp/does_not_exist_12345.json") is False


# ══════════════════════════════════════════════════════════════════════════════
# Integration
# ══════════════════════════════════════════════════════════════════════════════

class TestIntegration:
    """Full workflow tests."""

    def test_autoencoder_full_cycle(self):
        ae = Autoencoder()
        assert not ae.trained

        X_train = np.random.randn(50, NUM_FEATURES)
        ae.train(X_train, epochs=10)
        assert ae.trained

        errors = ae.reconstruction_error(X_train[:5])
        assert np.all(errors < ae.threshold * 1.5)

        anom_errors = ae.reconstruction_error(np.ones((5, NUM_FEATURES)) * 100.0)
        assert np.any(anom_errors > ae.threshold)

        weights = ae.get_weights_dict()
        ae2 = Autoencoder()
        ae2.load_weights_dict(weights)

        errors1 = ae.reconstruction_error(X_train[:10])
        errors2 = ae2.reconstruction_error(X_train[:10])
        np.testing.assert_array_almost_equal(errors1, errors2)

    @patch('engines.autoencoder.extract_features')
    @patch('engines.autoencoder.CONFIG')
    @patch('engines.autoencoder.state')
    def test_engine_full_workflow(self, mock_state, mock_config, mock_extract):
        mock_config.get.side_effect = lambda k, d: 0
        training_data = [np.random.randn(NUM_FEATURES) for _ in range(30)]
        mock_extract.side_effect = training_data + [np.random.randn(NUM_FEATURES)]

        engine = AutoencoderEngine()
        engine.start_collection()
        assert engine._collecting is True

        for _ in range(30):
            engine.collect_sample()
        assert len(engine._training_data) == 30

        result = engine.train()
        assert engine._model.trained is True
        assert "threshold" in result
        assert engine._collecting is False

        engine.check()
        assert engine._total_checks >= 1

        stats = engine.get_statistics()
        assert stats["trained"] is True
        assert stats["training_samples"] == 30
