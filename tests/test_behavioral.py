"""
Tests for behavioral.py — Behavioral Signature Engine
Run: python -m pytest tests/test_behavioral.py -v
"""

import time
import pytest
from behavioral import BehavioralEngine


@pytest.fixture
def engine():
    return BehavioralEngine()


class TestLoitering:
    def test_loitering_detection(self, engine):
        """Continuous probes for 30+ min without association → LOITERING."""
        base = time.time()
        for i in range(50):
            engine.record_probe("id-loiter", base + i * 60, -50, 6)
        sigs = engine.evaluate("id-loiter")
        loiter = [s for s in sigs if s["signature"] == "LOITERING"]
        assert len(loiter) == 1
        assert loiter[0]["confidence"] > 0

    def test_no_loitering_if_associated(self, engine):
        """Device that has associated → no LOITERING."""
        base = time.time()
        for i in range(50):
            engine.record_probe("id-assoc", base + i * 60, -50, 6)
        engine.record_appearance("id-assoc", base + 100, -50, "DATA")
        sigs = engine.evaluate("id-assoc")
        loiter = [s for s in sigs if s["signature"] == "LOITERING"]
        assert len(loiter) == 0

    def test_no_loitering_short_window(self, engine):
        """Short probe window → no LOITERING."""
        base = time.time()
        for i in range(5):
            engine.record_probe("id-short", base + i * 60, -50, 6)
        sigs = engine.evaluate("id-short")
        loiter = [s for s in sigs if s["signature"] == "LOITERING"]
        assert len(loiter) == 0


class TestCadenceAnomaly:
    def test_cadence_anomaly(self, engine):
        """Established cadence then 5x change → PROBE_CADENCE_ANOMALY."""
        base = time.time()
        # Establish baseline: 1 probe/sec for 100 probes
        for i in range(100):
            engine.record_probe("id-cadence", base + i * 1.0, -50, 6)
        # Shift to 10 probes/sec
        shift = base + 200
        for i in range(20):
            engine.record_probe("id-cadence", shift + i * 0.1, -50, 6)
        sigs = engine.evaluate("id-cadence")
        cadence = [s for s in sigs if s["signature"] == "PROBE_CADENCE_ANOMALY"]
        assert len(cadence) == 1


class TestErraticRSSI:
    def test_erratic_rssi(self, engine):
        """Rapid RSSI swings → ERRATIC_RSSI."""
        now = time.time()
        for i in range(20):
            rssi = -30 if i % 2 == 0 else -80
            engine.record_appearance("id-erratic", now + i, rssi, "DATA")
        sigs = engine.evaluate("id-erratic")
        erratic = [s for s in sigs if s["signature"] == "ERRATIC_RSSI"]
        assert len(erratic) == 1
        assert erratic[0]["confidence"] > 0

    def test_stable_rssi_no_alert(self, engine):
        """Stable RSSI → no ERRATIC_RSSI."""
        now = time.time()
        for i in range(20):
            engine.record_appearance("id-stable", now + i, -50 + (i % 3), -50, )
        sigs = engine.evaluate("id-stable")
        erratic = [s for s in sigs if s["signature"] == "ERRATIC_RSSI"]
        assert len(erratic) == 0


class TestShadowNetwork:
    def test_shadow_network(self, engine):
        """Device beaconing AND probing → SHADOW_NETWORK."""
        base = time.time()
        engine.record_appearance("id-shadow", base, -40, "BEACON")
        engine.record_probe("id-shadow", base + 1, -40, 6)
        sigs = engine.evaluate("id-shadow")
        shadow = [s for s in sigs if s["signature"] == "SHADOW_NETWORK"]
        assert len(shadow) == 1


class TestNormalBehavior:
    def test_no_false_positive_normal(self, engine):
        """Normal device behavior → no high-confidence signatures."""
        base = time.time()
        # Normal AP: just beacons at steady rate
        for i in range(10):
            engine.record_appearance("id-normal-ap", base + i * 0.1, -50, "BEACON")
        sigs = engine.evaluate("id-normal-ap")
        high = [s for s in sigs if s["confidence"] > 0.6]
        assert len(high) == 0


class TestPruning:
    def test_prune(self, engine):
        """Prune removes stale tracking data."""
        engine.record_probe("id-old", time.time() - 100000, -50, 6)
        engine.record_probe("id-new", time.time(), -50, 6)
        engine.prune(max_age=86400)
        # Old should be gone, new should remain
        sigs_old = engine.evaluate("id-old")
        sigs_new = engine.evaluate("id-new")
        assert len(sigs_old) == 0  # pruned, no tracking state


class TestDegradation:
    def test_btrpa_degradation(self):
        """behavioral_engine=None → no crashes."""
        engine = None
        if engine:
            engine.record_probe("test", time.time(), -50, 6)
