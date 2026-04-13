"""Tests for analysis/entropy.py — byte-level entropy calculation."""

import math
import pytest

from analysis.entropy import calculate_entropy


class TestCalculateEntropy:
    def test_empty_data(self):
        assert calculate_entropy(b"") == 0.0

    def test_single_byte(self):
        assert calculate_entropy(b"\x00") == 0.0

    def test_uniform_bytes(self):
        # All same byte = zero entropy
        assert calculate_entropy(b"\xff" * 100) == 0.0

    def test_two_equally_likely_bytes(self):
        data = b"\x00\x01" * 50
        entropy = calculate_entropy(data)
        assert abs(entropy - 1.0) < 0.01  # log2(2) = 1.0

    def test_max_entropy(self):
        # All 256 byte values equally likely
        data = bytes(range(256)) * 4
        entropy = calculate_entropy(data)
        assert abs(entropy - 8.0) < 0.01  # log2(256) = 8.0

    def test_returns_float(self):
        assert isinstance(calculate_entropy(b"hello"), float)

    def test_low_entropy_text(self):
        # ASCII text has limited byte range, lower entropy than random
        data = b"aaaaaabbbbccccdddd"
        entropy = calculate_entropy(data)
        assert entropy < 3.0  # well below max of 8.0

    def test_high_entropy_random(self):
        import os
        data = os.urandom(1024)
        entropy = calculate_entropy(data)
        assert entropy > 7.0  # random data should have high entropy
