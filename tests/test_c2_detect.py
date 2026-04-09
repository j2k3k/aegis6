"""Tests for detection/c2_detect.py — C2 channel detection state machine."""

import time
import pytest
from unittest.mock import patch, MagicMock

from detection.c2_detect import C2ChannelDetector


class TestC2ChannelDetector:
    def setup_method(self):
        self.detector = C2ChannelDetector()

    def test_record_frame(self):
        self.detector.record_frame("aa:bb:cc:dd:ee:ff", "data", 100, 1000.0)
        stats = self.detector.get_statistics()
        assert stats["tracked_devices"] == 1
        assert stats["total_frames"] == 1

    def test_record_beacon(self):
        self.detector.record_frame("aa:bb:cc:dd:ee:ff", "beacon", 0, 1000.0)
        stats = self.detector.get_statistics()
        assert stats["total_beacons"] == 1

    def test_record_data_with_size(self):
        self.detector.record_frame("aa:bb:cc:dd:ee:ff", "data", 256, 1000.0)
        assert len(self.detector._device_sizes["aa:bb:cc:dd:ee:ff"]) == 1

    def test_analyze_insufficient_frames(self):
        # Less than 10 frames should return None
        for i in range(5):
            self.detector.record_frame("aa:bb:cc:dd:ee:ff", "data", 100, time.time())
        result = self.detector.analyze_device("aa:bb:cc:dd:ee:ff")
        assert result is None

    def test_get_detections_empty(self):
        assert self.detector.get_detections() == []

    def test_get_statistics(self):
        stats = self.detector.get_statistics()
        assert stats["tracked_devices"] == 0
        assert stats["total_frames"] == 0
        assert stats["detections"] == 0

    def test_multiple_devices_tracked(self):
        self.detector.record_frame("aa:bb:cc:dd:ee:ff", "data", 100, 1000.0)
        self.detector.record_frame("11:22:33:44:55:66", "beacon", 0, 1000.0)
        stats = self.detector.get_statistics()
        assert stats["tracked_devices"] == 2


class TestC2AnalysisMethods:
    def setup_method(self):
        self.detector = C2ChannelDetector()

    def test_beacon_periodicity_insufficient_beacons(self):
        period, strength = self.detector._analyze_beacon_periodicity([1.0, 2.0])
        assert period == 0.0
        assert strength == 0.0

    def test_beacon_periodicity_regular_intervals(self):
        # 60-second intervals (C2-like)
        beacons = [i * 60.0 for i in range(20)]
        period, strength = self.detector._analyze_beacon_periodicity(beacons)
        assert period > 0

    def test_size_pattern_empty(self):
        entropy, consistency = self.detector._analyze_size_pattern([])
        assert entropy == 0.0
        assert consistency == 0.0

    def test_size_pattern_uniform(self):
        # All same size = high consistency
        sizes = [256] * 20
        entropy, consistency = self.detector._analyze_size_pattern(sizes)
        assert entropy == 0.0  # zero entropy for single unique value
        assert consistency == 1.0  # perfect consistency (cv=0)

    def test_size_pattern_varied(self):
        sizes = list(range(1, 100))
        entropy, consistency = self.detector._analyze_size_pattern(sizes)
        assert entropy > 0
        assert consistency < 1.0

    def test_timing_regularity_insufficient(self):
        assert self.detector._analyze_timing_regularity([1.0]) == 0.0

    def test_timing_regularity_perfect(self):
        # Perfectly regular 10-second intervals
        times = [i * 10.0 for i in range(20)]
        regularity = self.detector._analyze_timing_regularity(times)
        assert regularity > 0.9

    def test_timing_regularity_random(self):
        import random
        random.seed(42)
        times = sorted([random.uniform(0, 1000) for _ in range(20)])
        regularity = self.detector._analyze_timing_regularity(times)
        assert regularity < 0.8


class TestC2AnalyzeThrottling:
    def test_analyze_throttled(self):
        detector = C2ChannelDetector()
        detector._analysis_interval = 9999  # very long interval
        detector._last_analysis = time.time()
        # Should return empty due to throttling
        assert detector.analyze() == []
