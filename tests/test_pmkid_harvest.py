"""Tests for detection/pmkid_harvest.py — PMKID harvest state machine."""

import time
import pytest
from unittest.mock import patch

from detection.pmkid_harvest import PMKIDHarvestDetector, PMKIDHarvestState


class TestPMKIDHarvestDetector:
    def setup_method(self):
        self.detector = PMKIDHarvestDetector()

    def test_observe_auth_starts_tracking(self):
        self.detector.observe_auth("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", time.time())
        sources = self.detector.get_active_sources()
        assert "AA:BB:CC:DD:EE:FF" in sources
        assert sources["AA:BB:CC:DD:EE:FF"]["auth_count"] == 1

    def test_observe_assoc_starts_tracking(self):
        self.detector.observe_assoc("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", time.time())
        sources = self.detector.get_active_sources()
        assert "AA:BB:CC:DD:EE:FF" in sources
        assert sources["AA:BB:CC:DD:EE:FF"]["assoc_count"] == 1

    def test_observe_auth_increments(self):
        now = time.time()
        self.detector.observe_auth("AA:BB:CC:DD:EE:FF", "AP1", now)
        self.detector.observe_auth("AA:BB:CC:DD:EE:FF", "AP2", now + 1)
        sources = self.detector.get_active_sources()
        assert sources["AA:BB:CC:DD:EE:FF"]["auth_count"] == 2

    def test_observe_assoc_increments_per_ap(self):
        now = time.time()
        self.detector.observe_assoc("SRC", "AP1", now)
        self.detector.observe_assoc("SRC", "AP1", now + 1)
        # Internal: AP1 should have count 2
        tracker = self.detector._sources["SRC"]
        assert tracker.aps_touched["AP1"] == 2

    def test_empty_mac_ignored(self):
        self.detector.observe_auth("", "AP1", time.time())
        self.detector.observe_assoc("", "AP1", time.time())
        assert self.detector.get_active_sources() == {}

    def test_check_unknown_source(self):
        assert self.detector.check("UNKNOWN") is None

    def test_check_empty_mac(self):
        assert self.detector.check("") is None

    def test_check_below_probing_threshold(self):
        now = time.time()
        self.detector.observe_assoc("SRC", "AP1", now)
        self.detector.observe_assoc("SRC", "AP2", now)
        result = self.detector.check("SRC")
        assert result is not None
        assert result[0] is False

    def test_check_harvesting_detected(self):
        now = time.time()
        # Touch 6 APs with 1 assoc each (classic harvest pattern)
        for i in range(6):
            self.detector.observe_assoc("HARVESTER", f"AP{i}", now + i)
        result = self.detector.check("HARVESTER")
        assert result is not None
        is_harvesting, reason = result
        assert is_harvesting is True
        assert "PMKID harvesting" in reason

    def test_check_not_harvesting_too_many_assocs(self):
        now = time.time()
        # Touch 5 APs but with 5 assocs each (not harvest pattern)
        for i in range(5):
            for j in range(5):
                self.detector.observe_assoc("HEAVY", f"AP{i}", now + i + j * 0.1)
        result = self.detector.check("HEAVY")
        assert result is not None
        assert result[0] is False

    def test_prune_old_sources(self):
        old_time = time.time() - 1000
        self.detector.observe_auth("OLD_SRC", "AP1", old_time)
        self.detector._sources["OLD_SRC"] = self.detector._sources["OLD_SRC"]._replace(last_seen=old_time)
        self.detector.prune_old_sources(max_age_sec=100)
        assert "OLD_SRC" not in self.detector._sources

    def test_get_suspect_sources(self):
        now = time.time()
        # Create a source near threshold
        for i in range(4):  # harvest_ap_threshold - 1
            self.detector.observe_assoc("SUSPECT", f"AP{i}", now + i)
        suspects = self.detector.get_suspect_sources()
        assert "SUSPECT" in suspects

    def test_mac_uppercased(self):
        self.detector.observe_auth("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", time.time())
        assert "AA:BB:CC:DD:EE:FF" in self.detector._sources


class TestPMKIDHarvestState:
    def test_states_exist(self):
        assert PMKIDHarvestState.IDLE.value == 0
        assert PMKIDHarvestState.PROBING.value == 1
        assert PMKIDHarvestState.HARVESTING.value == 2
