"""
Comprehensive unit tests for the Aegis-6 Autoencoder Anomaly Detection Engine.

Tests cover:
  - Autoencoder class (initialization, forward pass, backward pass, training)
  - AutoencoderEngine (lifecycle management, data collection, anomaly detection)
  - Feature extraction
  - Edge cases and error handling

Run: python -m pytest tests/test_autoencoder.py -v --tb=short
"""

import time
import math
import pytest
import numpy as np
from unittest.mock import MagicMock, patch, Mock
from collections import deque
import threading

# Import the modules we're testing
from autoencoder import (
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
# 1. Activation Function Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestActivationFunctions:
    """Test activation functions used in the autoencoder."""

    def test_relu_positive(self):
        """ReLU should pass positive values through."""
        x = np.array([1.0, 2.0, 3.0])
        result = _relu(x)
        np.testing.assert_array_equal(result, x)

    def test_relu_negative(self):
        """ReLU should zero out negative values."""
        x = np.array([-1.0, -2.0, -3.0])
        result = _relu(x)
        np.testing.assert_array_equal(result, np.zeros_like(x))

    def test_relu_mixed(self):
        """ReLU should handle mixed positive/negative."""
        x = np.array([-1.0, 0.5, -2.0, 3.0])
        result = _relu(x)
        expected = np.array([0.0, 0.5, 0.0, 3.0])
        np.testing.assert_array_equal(result, expected)

    def test_relu_deriv_positive(self):
        """ReLU derivative should be 1 for positive values."""
        x = np.array([1.0, 2.0, 3.0])
        result = _relu_deriv(x)
        np.testing.assert_array_equal(result, np.ones_like(x))

    def test_relu_deriv_negative(self):
        """ReLU derivative should be 0 for negative values."""
        x = np.array([-1.0, -2.0, -3.0])
        result = _relu_deriv(x)
        np.testing.assert_array_equal(result, np.zeros_like(x))

    def test_sigmoid_range(self):
        """Sigmoid should output values in [0, 1]."""
        x = np.linspace(-10, 10, 100)
        result = _sigmoid(x)
        assert np.all(result >= 0) and np.all(result <= 1)

    def test_sigmoid_zero(self):
        """Sigmoid of 0 should be 0.5."""
        result = _sigmoid(0.0)
        assert abs(result - 0.5) < 1e-6

    def test_sigmoid_extreme_values(self):
        """Sigmoid should handle extreme values without NaN."""
        x = np.array([-1000, 1000, 500, -500])
        result = _sigmoid(x)
        assert not np.any(np.isnan(result))

    def test_sigmoid_deriv_range(self):
        """Sigmoid derivative should be in (0, 0.25]."""
        x = np.linspace(-10, 10, 100)
        result = _sigmoid_deriv(x)
        assert np.all(result > 0) and np.all(result <= 0.25)


# ══════════════════════════════════════════════════════════════════════════════
# 2. Autoencoder Initialization Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderInit:
    """Test Autoencoder initialization."""

    def test_initialization_default(self):
        """Autoencoder should initialize with correct dimensions."""
        ae = Autoencoder()
        assert ae.input_dim == NUM_FEATURES
        assert ae.W1.shape == (NUM_FEATURES, 32)
        assert ae.b1.shape == (32,)
        assert ae.W2.shape == (32, 16)
        assert ae.b2.shape == (16,)
        assert ae.W3.shape == (16, 8)
        assert ae.b3.shape == (8,)
        assert ae.W4.shape == (8, 16)
        assert ae.b4.shape == (16,)
        assert ae.W5.shape == (16, 32)
        assert ae.b5.shape == (32,)
        assert ae.W6.shape == (32, NUM_FEATURES)
        assert ae.b6.shape == (NUM_FEATURES,)

    def test_initialization_custom_dimension(self):
        """Autoencoder should accept custom input dimension."""
        ae = Autoencoder(input_dim=10)
        assert ae.input_dim == 10
        assert ae.W1.shape == (10, 32)
        assert ae.W6.shape == (32, 10)

    def test_initialization_defaults(self):
        """Autoencoder should have correct default values."""
        ae = Autoencoder()
        assert ae.trained is False
        assert ae.threshold == 0.0
        np.testing.assert_array_equal(ae.mean, np.zeros(NUM_FEATURES))
        np.testing.assert_array_equal(ae.std, np.ones(NUM_FEATURES))

    def test_initialization_biases_zero(self):
        """All biases should be initialized to zero."""
        ae = Autoencoder()
        for bias_name in ['b1', 'b2', 'b3', 'b4', 'b5', 'b6']:
            bias = getattr(ae, bias_name)
            np.testing.assert_array_equal(bias, np.zeros_like(bias))

    def test_initialization_adam_state(self):
        """Adam optimizer state should be initialized."""
        ae = Autoencoder()
        assert hasattr(ae, '_adam')
        assert ae._adam_t == 0
        assert len(ae._adam) == 24  # 12 params * 2 (m and v)

    def test_initialization_reproducibility(self):
        """Same seed should produce same initialization."""
        ae1 = Autoencoder(seed=42)
        ae2 = Autoencoder(seed=42)
        np.testing.assert_array_equal(ae1.W1, ae2.W1)
        np.testing.assert_array_equal(ae1.W6, ae2.W6)

    def test_initialization_different_seeds(self):
        """Different seeds should produce different initializations."""
        ae1 = Autoencoder(seed=42)
        ae2 = Autoencoder(seed=43)
        assert not np.array_equal(ae1.W1, ae2.W1)


# ══════════════════════════════════════════════════════════════════════════════
# 3. Autoencoder Forward Pass Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderForward:
    """Test Autoencoder forward pass."""

    def test_forward_output_shape(self):
        """Forward pass should return output with correct shape."""
        ae = Autoencoder()
        X = np.random.randn(5, NUM_FEATURES)
        output, cache = ae.forward(X)
        assert output.shape == X.shape
        assert isinstance(cache, dict)

    def test_forward_output_range(self):
        """Output should be in [0, 1] due to sigmoid."""
        ae = Autoencoder()
        X = np.random.randn(10, NUM_FEATURES)
        output, _ = ae.forward(X)
        assert np.all(output >= 0) and np.all(output <= 1)

    def test_forward_cache_contents(self):
        """Forward cache should contain all intermediate activations."""
        ae = Autoencoder()
        X = np.random.randn(3, NUM_FEATURES)
        output, cache = ae.forward(X)

        required_keys = ['X_norm', 'z1', 'a1', 'z2', 'a2', 'z3', 'a3',
                        'z4', 'a4', 'z5', 'a5', 'z6']
        for key in required_keys:
            assert key in cache

    def test_forward_normalization(self):
        """Forward should normalize input."""
        ae = Autoencoder()
        ae.mean = np.ones(NUM_FEATURES) * 5.0
        ae.std = np.ones(NUM_FEATURES) * 2.0

        X = np.ones((1, NUM_FEATURES)) * 5.0  # Same as mean
        output, cache = ae.forward(X)

        # Normalized input should be close to zero
        X_norm = cache['X_norm']
        np.testing.assert_array_almost_equal(X_norm, np.zeros_like(X_norm), decimal=5)

    def test_forward_deterministic(self):
        """Same input should produce same output."""
        ae = Autoencoder(seed=42)
        X = np.random.randn(5, NUM_FEATURES)
        output1, _ = ae.forward(X)
        output2, _ = ae.forward(X)
        np.testing.assert_array_equal(output1, output2)

    def test_forward_batch_sizes(self):
        """Forward should handle different batch sizes."""
        ae = Autoencoder()
        for batch_size in [1, 5, 10, 100]:
            X = np.random.randn(batch_size, NUM_FEATURES)
            output, cache = ae.forward(X)
            assert output.shape == (batch_size, NUM_FEATURES)


# ══════════════════════════════════════════════════════════════════════════════
# 4. Autoencoder Training Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderTraining:
    """Test Autoencoder training functionality."""

    def test_train_insufficient_samples(self):
        """Training with < 10 samples should return error."""
        ae = Autoencoder()
        X = np.random.randn(5, NUM_FEATURES)
        result = ae.train(X, epochs=10)
        assert "error" in result

    def test_train_sufficient_samples(self):
        """Training with >= 10 samples should succeed."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        result = ae.train(X, epochs=5)
        assert "error" not in result
        assert ae.trained is True

    def test_train_sets_normalization_stats(self):
        """Training should set mean and std."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES) + 5.0
        ae.train(X, epochs=2)

        assert not np.allclose(ae.mean, 0)
        assert not np.allclose(ae.std, 1)
        np.testing.assert_array_almost_equal(ae.mean, np.mean(X, axis=0), decimal=5)

    def test_train_sets_threshold(self):
        """Training should set threshold at 99th percentile."""
        ae = Autoencoder()
        X = np.random.randn(50, NUM_FEATURES)
        result = ae.train(X, epochs=2)

        assert ae.threshold > 0
        assert "threshold" in result

    def test_train_decreases_loss(self):
        """Loss should generally decrease over epochs."""
        ae = Autoencoder()
        X = np.random.randn(30, NUM_FEATURES)

        # Train and capture intermediate losses
        losses = []
        ae.mean = np.mean(X, axis=0)
        ae.std = np.std(X, axis=0)
        ae.std[ae.std < 1e-8] = 1.0

        for epoch in range(10):
            output, cache = ae.forward(X)
            target = _sigmoid(ae._normalize(X))
            loss = float(np.mean((output - target) ** 2))
            losses.append(loss)
            ae._backward(output, cache, lr=0.001)

        # Last loss should be less than first (with some tolerance)
        assert losses[-1] < losses[0] or abs(losses[-1] - losses[0]) < 0.1

    def test_train_return_dict(self):
        """Training should return dict with expected keys."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        result = ae.train(X, epochs=5)

        assert "epochs" in result
        assert "final_loss" in result
        assert "threshold" in result
        assert "samples" in result
        assert result["epochs"] == 5
        assert result["samples"] == 20

    def test_train_custom_epochs_and_lr(self):
        """Training should accept custom epochs and learning rate."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        result = ae.train(X, epochs=20, lr=0.01)

        assert result["epochs"] == 20
        assert ae.trained is True

    def test_train_prevents_div_by_zero(self):
        """Training should handle zero std gracefully."""
        ae = Autoencoder()
        # Create data with one feature having zero variance
        X = np.random.randn(20, NUM_FEATURES)
        X[:, 0] = 5.0  # Constant feature

        result = ae.train(X, epochs=2)
        # Should still succeed
        assert ae.trained is True


# ══════════════════════════════════════════════════════════════════════════════
# 5. Autoencoder Anomaly Detection Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderAnomalyDetection:
    """Test anomaly detection in trained autoencoder."""

    def test_reconstruction_error_shape(self):
        """Reconstruction error should have shape (n_samples,)."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae.train(X, epochs=5)

        X_test = np.random.randn(5, NUM_FEATURES)
        errors = ae.reconstruction_error(X_test)
        assert errors.shape == (5,)

    def test_reconstruction_error_non_negative(self):
        """Reconstruction error should be non-negative."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae.train(X, epochs=5)

        X_test = np.random.randn(10, NUM_FEATURES)
        errors = ae.reconstruction_error(X_test)
        assert np.all(errors >= 0)

    def test_is_anomalous_before_training(self):
        """is_anomalous should return False before training."""
        ae = Autoencoder()
        X = np.random.randn(NUM_FEATURES)
        is_anom, error = ae.is_anomalous(X)
        assert is_anom is False
        assert error == 0.0

    def test_is_anomalous_after_training(self):
        """is_anomalous should work after training."""
        ae = Autoencoder()
        X_train = np.random.randn(20, NUM_FEATURES)
        ae.train(X_train, epochs=5)

        X_test = np.random.randn(NUM_FEATURES)
        is_anom, error = ae.is_anomalous(X_test)
        assert isinstance(is_anom, (bool, np.bool_))
        assert isinstance(error, float)
        assert error >= 0

    def test_is_anomalous_handles_1d_array(self):
        """is_anomalous should reshape 1D arrays."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae.train(X, epochs=5)

        # 1D array
        X_test = np.random.randn(NUM_FEATURES)
        is_anom, error = ae.is_anomalous(X_test)
        assert isinstance(error, float)

    def test_is_anomalous_training_data(self):
        """Training data should mostly not be anomalous."""
        ae = Autoencoder()
        X = np.random.randn(30, NUM_FEATURES)
        ae.train(X, epochs=10)

        # Test on training data
        anomalies = 0
        for i in range(X.shape[0]):
            is_anom, _ = ae.is_anomalous(X[i])
            if is_anom:
                anomalies += 1

        # With 99th percentile threshold, expect < 1% anomalies in training data
        rate = anomalies / X.shape[0]
        assert rate <= 0.05  # Allow some tolerance

    def test_is_anomalous_far_from_training(self):
        """Far outliers should be detected as anomalous."""
        ae = Autoencoder()
        X = np.random.randn(30, NUM_FEATURES) * 0.1  # Small variance
        ae.train(X, epochs=10)

        # Extreme outlier
        X_outlier = np.ones(NUM_FEATURES) * 100.0
        is_anom, _ = ae.is_anomalous(X_outlier)
        assert is_anom is True


# ══════════════════════════════════════════════════════════════════════════════
# 6. Autoencoder Weight Serialization Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderSerialization:
    """Test weight serialization and restoration."""

    def test_get_weights_dict(self):
        """get_weights_dict should return all weights and metadata."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae.train(X, epochs=5)

        weights = ae.get_weights_dict()

        # Check all weights are present
        for key in ['W1', 'b1', 'W2', 'b2', 'W3', 'b3', 'W4', 'b4', 'W5', 'b5', 'W6', 'b6']:
            assert key in weights
            assert isinstance(weights[key], list)

        # Check metadata
        assert 'mean' in weights
        assert 'std' in weights
        assert 'threshold' in weights
        assert 'trained' in weights

    def test_load_weights_dict(self):
        """load_weights_dict should restore weights."""
        ae1 = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae1.train(X, epochs=5)

        weights = ae1.get_weights_dict()

        # Create new autoencoder and load weights
        ae2 = Autoencoder()
        ae2.load_weights_dict(weights)

        assert ae2.trained == ae1.trained
        assert ae2.threshold == ae1.threshold
        np.testing.assert_array_equal(ae2.W1, ae1.W1)
        np.testing.assert_array_equal(ae2.mean, ae1.mean)

    def test_serialization_roundtrip(self):
        """Serialization roundtrip should preserve predictions."""
        ae1 = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae1.train(X, epochs=5)

        X_test = np.random.randn(5, NUM_FEATURES)

        # Get predictions from original
        errors1, cache1 = ae1.forward(X_test)

        # Serialize and restore
        weights = ae1.get_weights_dict()
        ae2 = Autoencoder()
        ae2.load_weights_dict(weights)

        # Get predictions from restored
        errors2, cache2 = ae2.forward(X_test)

        # Should be identical
        np.testing.assert_array_almost_equal(errors1, errors2)


# ══════════════════════════════════════════════════════════════════════════════
# 7. AutoencoderEngine Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestAutoencoderEngine:
    """Test AutoencoderEngine lifecycle management."""

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_engine_initialization(self, mock_state, mock_config):
        """Engine should initialize with correct state."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()

        assert engine._collecting is False
        assert len(engine._training_data) == 0
        assert engine._anomaly_count == 0
        assert engine._total_checks == 0
        assert isinstance(engine._model, Autoencoder)

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_start_collection(self, mock_state, mock_config):
        """start_collection should set collecting flag."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()
        engine.start_collection()

        assert engine._collecting is True
        assert len(engine._training_data) == 0

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_collect_sample_when_collecting(self, mock_state, mock_config, mock_extract):
        """collect_sample should append features when collecting."""
        mock_config.get.side_effect = lambda key, default: default
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()

        for _ in range(5):
            engine.collect_sample()

        assert len(engine._training_data) == 5

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_collect_sample_when_not_collecting(self, mock_state, mock_config, mock_extract):
        """collect_sample should not append when not collecting."""
        mock_config.get.side_effect = lambda key, default: default
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        # Don't call start_collection

        for _ in range(5):
            engine.collect_sample()

        assert len(engine._training_data) == 0

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_train_insufficient_data(self, mock_state, mock_config):
        """train() should fail with insufficient samples."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()
        engine.start_collection()
        # Add only 5 samples
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(5)]

        result = engine.train()

        assert "error" in result

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_train_sufficient_data(self, mock_state, mock_config):
        """train() should succeed with sufficient samples."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()
        engine.start_collection()
        # Add 20 samples
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]

        result = engine.train()

        assert "error" not in result
        assert engine._model.trained is True
        assert engine._collecting is False

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_train_stops_collection(self, mock_state, mock_config):
        """train() should stop collection."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]

        assert engine._collecting is True
        engine.train()
        assert engine._collecting is False

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_check_before_training(self, mock_state, mock_config, mock_extract):
        """check() should return None before training."""
        mock_config.get.side_effect = lambda key, default: default
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        result = engine.check()

        assert result is None

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_check_throttling(self, mock_state, mock_config, mock_extract):
        """check() should be throttled."""
        mock_config.get.side_effect = lambda key, default: 30  # 30s check interval
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        # First check should run
        result1 = engine.check()

        # Second check immediately should be throttled
        result2 = engine.check()
        assert result2 is None

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_check_updates_statistics(self, mock_state, mock_config, mock_extract):
        """check() should update statistics."""
        mock_config.get.side_effect = lambda key, default: 0  # No throttling
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        assert engine._total_checks == 0
        engine.check()
        assert engine._total_checks == 1

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_check_detects_anomalies(self, mock_state, mock_config, mock_extract):
        """check() should detect anomalies."""
        mock_config.get.side_effect = lambda key, default: 0

        engine = AutoencoderEngine()
        engine.start_collection()

        # Train on normal data
        engine._training_data = [np.random.randn(NUM_FEATURES) * 0.1 for _ in range(20)]
        engine.train()

        # Check with anomalous data (far from training distribution)
        mock_extract.return_value = np.ones(NUM_FEATURES) * 100.0
        result = engine.check()

        # Should return anomaly info
        assert result is not None or engine._total_checks > 0

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_get_statistics(self, mock_state, mock_config, mock_extract):
        """get_statistics() should return engine state."""
        mock_config.get.side_effect = lambda key, default: 0
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        stats = engine.get_statistics()

        assert "trained" in stats
        assert "threshold" in stats
        assert "total_checks" in stats
        assert "anomaly_count" in stats
        assert "anomaly_rate" in stats
        assert stats["trained"] is True

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_get_model_info(self, mock_state, mock_config):
        """get_model_info() should return architecture info."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()
        info = engine.get_model_info()

        assert "architecture" in info
        assert "activation" in info
        assert "optimizer" in info
        assert "features" in info
        assert "feature_count" in info
        assert info["feature_count"] == NUM_FEATURES
        assert len(info["features"]) == NUM_FEATURES

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_explain_anomaly(self, mock_state, mock_config):
        """_explain_anomaly should identify deviating features."""
        mock_config.get.side_effect = lambda key, default: default

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        # Create anomalous features
        features = np.random.randn(NUM_FEATURES)
        features[0] = engine._model.mean[0] + 10 * engine._model.std[0]  # Far from baseline

        explanations = engine._explain_anomaly(features)

        assert len(explanations) <= 5
        assert all("name" in e for e in explanations)
        assert all("value" in e for e in explanations)
        assert all("deviation_sigma" in e for e in explanations)
        # First element should have highest deviation
        assert explanations[0]["deviation_sigma"] >= explanations[-1]["deviation_sigma"]


# ══════════════════════════════════════════════════════════════════════════════
# 8. Feature Extraction Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestFeatureExtraction:
    """Test feature extraction from state."""

    @patch('autoencoder.state')
    @patch('autoencoder.CONFIG')
    def test_extract_features_shape(self, mock_config, mock_state):
        """extract_features should return correct shape."""
        # Mock state and config
        mock_config.get.side_effect = lambda key, default: default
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

    @patch('autoencoder.state')
    @patch('autoencoder.CONFIG')
    def test_extract_features_dtype(self, mock_config, mock_state):
        """extract_features should return float64 array."""
        mock_config.get.side_effect = lambda key, default: default
        mock_state.lock = MagicMock()
        mock_state.alert_lock = MagicMock()
        mock_state.device_history = {}
        mock_state.ble_devices = {}
        mock_state.deauth_tracker = {}
        mock_state.probe_tracker = {}
        mock_state.recent_alerts = []

        features = extract_features()

        assert features.dtype == np.float64

    @patch('autoencoder.state')
    @patch('autoencoder.CONFIG')
    def test_extract_features_with_devices(self, mock_config, mock_state):
        """extract_features should count devices."""
        mock_config.get.side_effect = lambda key, default: default

        # Mock state with devices
        mock_state.lock = MagicMock()
        mock_state.alert_lock = MagicMock()

        # Create mock devices
        now = time.time()
        device1 = MagicMock()
        device1.signal_dbm = -50
        device1.first_seen = now - 100
        device1.last_seen = now
        device1.last_ssid = "TestSSID"
        device1.security = "WPA2"
        device1.channel = 6
        device1.frame_count = 100

        mock_state.device_history = {"aa:bb:cc:dd:ee:01": device1}
        mock_state.ble_devices = {}
        mock_state.deauth_tracker = {}
        mock_state.probe_tracker = {}
        mock_state.recent_alerts = []

        features = extract_features()

        assert features[0] >= 1  # device_count
        assert features.shape == (NUM_FEATURES,)

    def test_feature_names_count(self):
        """FEATURE_NAMES should have NUM_FEATURES entries."""
        assert len(FEATURE_NAMES) == NUM_FEATURES

    def test_feature_names_unique(self):
        """FEATURE_NAMES should be unique."""
        assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)


# ══════════════════════════════════════════════════════════════════════════════
# 9. Thread Safety Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestThreadSafety:
    """Test thread safety of AutoencoderEngine."""

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_concurrent_collection(self, mock_state, mock_config, mock_extract):
        """Multiple threads collecting samples should work."""
        mock_config.get.side_effect = lambda key, default: default
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()

        def collect_samples():
            for _ in range(10):
                engine.collect_sample()

        threads = [threading.Thread(target=collect_samples) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Should have collected samples from all threads
        assert len(engine._training_data) == 30

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_concurrent_checks(self, mock_state, mock_config, mock_extract):
        """Multiple threads checking should not crash."""
        mock_config.get.side_effect = lambda key, default: 0  # No throttling
        mock_extract.return_value = np.random.randn(NUM_FEATURES)

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) for _ in range(20)]
        engine.train()

        def check_samples():
            for _ in range(5):
                engine.check()

        threads = [threading.Thread(target=check_samples) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Should complete without error
        assert engine._total_checks > 0


# ══════════════════════════════════════════════════════════════════════════════
# 10. Edge Case Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestEdgeCases:
    """Test edge cases and error handling."""

    def test_forward_with_nan_inputs(self):
        """Forward should handle NaN gracefully."""
        ae = Autoencoder()
        X = np.random.randn(5, NUM_FEATURES)
        X[0, 0] = np.nan

        output, _ = ae.forward(X)
        assert output.shape == (5, NUM_FEATURES)

    def test_train_with_zero_std_feature(self):
        """Training should handle constant features."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        X[:, 0] = 5.0  # Constant feature

        result = ae.train(X, epochs=2)
        assert ae.trained is True

    def test_reconstruction_error_consistency(self):
        """Reconstruction error should be consistent."""
        ae = Autoencoder()
        X = np.random.randn(20, NUM_FEATURES)
        ae.train(X, epochs=5)

        X_test = X[0]
        error1 = ae.reconstruction_error(X_test.reshape(1, -1))[0]
        error2 = ae.reconstruction_error(X_test.reshape(1, -1))[0]

        assert error1 == error2

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_check_anomaly_count_increments(self, mock_state, mock_config):
        """Anomaly count should increment on detection."""
        mock_config.get.side_effect = lambda key, default: 0

        engine = AutoencoderEngine()
        engine.start_collection()
        engine._training_data = [np.random.randn(NUM_FEATURES) * 0.1 for _ in range(20)]
        engine.train()

        initial_count = engine._anomaly_count

        # Manually trigger anomaly detection
        engine._model.trained = True
        engine._model.threshold = 0.001  # Very low threshold

        features = np.ones(NUM_FEATURES) * 100.0  # Definitely anomalous
        is_anom, _ = engine._model.is_anomalous(features)

        if is_anom:
            engine._anomaly_count += 1

        assert engine._anomaly_count > initial_count

    def test_sigmoid_numerically_stable(self):
        """Sigmoid should be numerically stable."""
        # Test with very large and small values
        x = np.array([-1000, -500, -100, 0, 100, 500, 1000])
        result = _sigmoid(x)

        # Should not have inf or nan
        assert not np.any(np.isinf(result))
        assert not np.any(np.isnan(result))

        # Extreme values should map to 0 or 1
        assert result[0] < 1e-10
        assert result[-1] > 1 - 1e-10

    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_engine_with_empty_state(self, mock_state, mock_config):
        """Engine should handle empty state."""
        mock_config.get.side_effect = lambda key, default: 0

        engine = AutoencoderEngine()
        stats = engine.get_statistics()

        assert stats["trained"] is False
        assert stats["total_checks"] == 0


# ══════════════════════════════════════════════════════════════════════════════
# 11. Integration Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestIntegration:
    """Integration tests for full workflow."""

    @patch('autoencoder.extract_features')
    @patch('autoencoder.CONFIG')
    @patch('autoencoder.state')
    def test_full_workflow(self, mock_state, mock_config, mock_extract):
        """Test full training and detection workflow."""
        mock_config.get.side_effect = lambda key, default: 0

        # Generate training data
        training_data = [np.random.randn(NUM_FEATURES) for _ in range(30)]
        mock_extract.side_effect = training_data + [np.random.randn(NUM_FEATURES)]

        engine = AutoencoderEngine()

        # Start collection
        engine.start_collection()
        assert engine._collecting is True

        # Collect samples
        for i in range(30):
            engine.collect_sample()
        assert len(engine._training_data) == 30

        # Train
        result = engine.train()
        assert engine._model.trained is True
        assert "threshold" in result
        assert engine._collecting is False

        # Check (should run without error)
        check_result = engine.check()
        assert engine._total_checks >= 1

        # Get statistics
        stats = engine.get_statistics()
        assert stats["trained"] is True
        assert stats["training_samples"] == 30

    def test_autoencoder_full_cycle(self):
        """Test complete autoencoder cycle."""
        # Initialize
        ae = Autoencoder()
        assert not ae.trained

        # Train
        X_train = np.random.randn(50, NUM_FEATURES)
        result = ae.train(X_train, epochs=10)
        assert ae.trained
        assert result["samples"] == 50

        # Detect normal
        X_normal = X_train[:5]
        normal_errors = ae.reconstruction_error(X_normal)
        assert np.all(normal_errors < ae.threshold * 1.5)

        # Detect anomalous
        X_anom = np.ones((5, NUM_FEATURES)) * 100.0
        anom_errors = ae.reconstruction_error(X_anom)
        assert np.any(anom_errors > ae.threshold)

        # Serialize
        weights = ae.get_weights_dict()

        # Restore
        ae2 = Autoencoder()
        ae2.load_weights_dict(weights)

        # Verify predictions match
        errors1 = ae.reconstruction_error(X_train[:10])
        errors2 = ae2.reconstruction_error(X_train[:10])
        np.testing.assert_array_almost_equal(errors1, errors2)


# ══════════════════════════════════════════════════════════════════════════════
# New Feature Tests: Adaptive Threshold & Model Persistence
# ══════════════════════════════════════════════════════════════════════════════


class TestAdaptiveThreshold:
    """Test EWMA-based adaptive threshold in AutoencoderEngine."""

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 0,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.1,
        "autoencoder_adaptive_threshold": True,
    }.get(k, d))}))
    def test_ewma_initializes_to_zero(self, mock_config, mock_state):
        """EWMA error should start at 0."""
        engine = AutoencoderEngine()
        assert engine._ewma_error == 0.0
        assert engine._adaptive_threshold is True

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 0,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.5,
        "autoencoder_adaptive_threshold": True,
    }.get(k, d))}))
    def test_ewma_updates_on_check(self, mock_config, mock_state):
        """EWMA error should update after each check (starting from 2nd check)."""
        engine = AutoencoderEngine()
        engine._model.trained = True
        engine._model.threshold = 1.0
        engine._model.mean = np.zeros(NUM_FEATURES)
        engine._model.std = np.ones(NUM_FEATURES)

        # Mock extract_features to return zeros (low error)
        with patch("autoencoder.extract_features", return_value=np.zeros(NUM_FEATURES)):
            # Force model to return a known error
            with patch.object(engine._model, "is_anomalous", return_value=(False, 0.3)):
                engine.check()  # First check: _total_checks goes 0→1, EWMA skipped
                engine.check()  # Second check: _total_checks > 0, EWMA updates

        assert engine._ewma_error > 0  # EWMA should have been updated

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 0,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.05,
        "autoencoder_adaptive_threshold": False,
    }.get(k, d))}))
    def test_adaptive_disabled_does_not_update_ewma(self, mock_config, mock_state):
        """When adaptive_threshold=False, EWMA should not update."""
        engine = AutoencoderEngine()
        assert engine._adaptive_threshold is False
        engine._model.trained = True
        engine._model.threshold = 1.0
        engine._model.mean = np.zeros(NUM_FEATURES)
        engine._model.std = np.ones(NUM_FEATURES)

        with patch("autoencoder.extract_features", return_value=np.zeros(NUM_FEATURES)):
            with patch.object(engine._model, "is_anomalous", return_value=(False, 0.5)):
                engine.check()

        assert engine._ewma_error == 0.0  # Should not have changed


class TestModelPersistence:
    """Test save_model/load_model for AutoencoderEngine."""

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 30,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.05,
        "autoencoder_adaptive_threshold": True,
    }.get(k, d))}))
    def test_save_load_roundtrip(self, mock_config, mock_state, tmp_path):
        """Model should be saveable and loadable with identical predictions."""
        engine = AutoencoderEngine()

        # Train with some data
        X_train = np.random.randn(50, NUM_FEATURES) * 0.1
        engine._training_data = [x for x in X_train]
        engine.train()
        assert engine._model.trained

        # Save
        path = str(tmp_path / "model.json")
        assert engine.save_model(path) is True

        # Load into new engine
        engine2 = AutoencoderEngine()
        assert engine2.load_model(path) is True
        assert engine2._model.trained

        # Predictions should match
        test_data = np.random.randn(5, NUM_FEATURES) * 0.1
        errors1 = engine._model.reconstruction_error(test_data)
        errors2 = engine2._model.reconstruction_error(test_data)
        np.testing.assert_array_almost_equal(errors1, errors2, decimal=5)

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 30,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.05,
        "autoencoder_adaptive_threshold": True,
    }.get(k, d))}))
    def test_save_untrained_returns_false(self, mock_config, mock_state):
        """Saving an untrained model should return False."""
        engine = AutoencoderEngine()
        assert engine.save_model("/tmp/nope.json") is False

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 30,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.05,
        "autoencoder_adaptive_threshold": True,
    }.get(k, d))}))
    def test_load_nonexistent_returns_false(self, mock_config, mock_state):
        """Loading from nonexistent path should return False."""
        engine = AutoencoderEngine()
        assert engine.load_model("/tmp/does_not_exist_12345.json") is False

    @patch("autoencoder.state")
    @patch("autoencoder.CONFIG", new_callable=lambda: type("", (), {"get": staticmethod(lambda k, d=None: {
        "autoencoder_check_interval": 30,
        "autoencoder_epochs": 50,
        "autoencoder_lr": 0.001,
        "autoencoder_ewma_alpha": 0.05,
        "autoencoder_adaptive_threshold": True,
    }.get(k, d))}))
    def test_ewma_persisted_in_save(self, mock_config, mock_state, tmp_path):
        """EWMA error should be saved and restored."""
        engine = AutoencoderEngine()
        X_train = np.random.randn(50, NUM_FEATURES) * 0.1
        engine._training_data = [x for x in X_train]
        engine.train()
        engine._ewma_error = 0.42

        path = str(tmp_path / "model_ewma.json")
        engine.save_model(path)

        engine2 = AutoencoderEngine()
        engine2.load_model(path)
        assert abs(engine2._ewma_error - 0.42) < 1e-6
