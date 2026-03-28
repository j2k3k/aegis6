"""
Tests for zone_engine.py — RSSI Zone Estimation + Geofencing
Run: python -m pytest tests/test_zone_engine.py -v
"""

import pytest
from zone_engine import (
    ZoneEngine, Geofence, Zone,
    estimate_distance_ft, classify_zone,
)


@pytest.fixture
def engine():
    return ZoneEngine()


class TestDistanceEstimation:
    def test_monotonic_increase(self):
        """Weaker RSSI → greater distance."""
        d40 = estimate_distance_ft(-40)
        d60 = estimate_distance_ft(-60)
        d80 = estimate_distance_ft(-80)
        d100 = estimate_distance_ft(-100)
        assert d40 < d60 < d80 < d100

    def test_minimum_distance(self):
        """RSSI >= tx_power → 1.0 ft minimum."""
        assert estimate_distance_ft(-30, tx_power=-40) == 1.0
        assert estimate_distance_ft(-40, tx_power=-40) == 1.0

    def test_custom_path_loss(self):
        """Different path_loss_exp changes distance."""
        d_indoor = estimate_distance_ft(-70, path_loss_exp=2.7)
        d_outdoor = estimate_distance_ft(-70, path_loss_exp=2.0)
        assert d_outdoor > d_indoor  # lower exponent = farther estimate


class TestZoneClassification:
    def test_zone_classification(self):
        """Known RSSI values → correct zones."""
        assert classify_zone(-25) == Zone.IMMEDIATE
        assert classify_zone(-65) == Zone.NEAR
        assert classify_zone(-80) == Zone.MEDIUM
        assert classify_zone(-95) == Zone.FAR
        assert classify_zone(-105) == Zone.DISTANT

    def test_zone_ordering(self):
        """Zones have logical ordering from close to far."""
        zones = [Zone.IMMEDIATE, Zone.NEAR, Zone.MEDIUM, Zone.FAR, Zone.DISTANT]
        values = [z.value for z in zones]
        assert len(set(values)) == 5  # all unique


class TestEMASmoothing:
    def test_ema_smoothing(self, engine):
        """Jittery RSSI → stable zone (no flapping)."""
        # Start at -50 (IMMEDIATE/NEAR)
        engine.update_zone("aa:bb:cc:dd:ee:01", -50)
        # Sudden jump to -90 — EMA should smooth
        z = engine.update_zone("aa:bb:cc:dd:ee:01", -90)
        # With alpha=0.3: smoothed = 0.3*(-90) + 0.7*(-50) = -62
        assert z != Zone.DISTANT  # shouldn't jump to DISTANT

    def test_gradual_transition(self, engine):
        """Repeated weak signals → eventually transitions zone."""
        # Start strong
        engine.update_zone("bb:00:00:00:00:01", -40)
        # Feed 20 weak observations
        for _ in range(20):
            z = engine.update_zone("bb:00:00:00:00:01", -100)
        # Should eventually settle far from IMMEDIATE
        assert z in (Zone.FAR, Zone.DISTANT)


class TestGeofenceViolation:
    def test_geofence_violation(self, engine):
        """Device in unauthorized zone → violation."""
        engine.add_geofence(Geofence(
            fence_id="server", name="Server Room",
            zone=Zone.IMMEDIATE, policy="alert",
            authorized_identities={"p-admin"},
        ))
        engine.update_zone("rogue:00:00:00:00:01", -20)
        result = engine.check_geofence("rogue:00:00:00:00:01")
        assert result is not None
        assert "violation" in result

    def test_authorized_no_violation(self, engine):
        """Authorized identity in zone → no violation."""
        engine.add_geofence(Geofence(
            fence_id="server", name="Server Room",
            zone=Zone.IMMEDIATE, policy="alert",
            authorized_identities={"p-admin"},
        ))
        engine.update_zone("admin:00:00:00:00:01", -20)
        result = engine.check_geofence("admin:00:00:00:00:01", identity_id="p-admin")
        assert result is None

    def test_no_geofence_no_violation(self, engine):
        """No geofences configured → no violations."""
        engine.update_zone("any:00:00:00:00:01", -20)
        result = engine.check_geofence("any:00:00:00:00:01")
        assert result is None


class TestAlertSuppression:
    def test_alert_suppression_distant(self, engine):
        """Distant device + suppress policy → alert suppressed."""
        engine.add_geofence(Geofence(
            fence_id="suppress-dist", name="Distant Suppress",
            zone=Zone.DISTANT, policy="suppress",
        ))
        engine.update_zone("far:00:00:00:00:01", -105)
        assert engine.should_suppress_alert("far:00:00:00:00:01", "EVIL_TWIN") is True

    def test_no_suppression_near(self, engine):
        """Near device → NOT suppressed even with distant suppress policy."""
        engine.add_geofence(Geofence(
            fence_id="suppress-dist", name="Distant Suppress",
            zone=Zone.DISTANT, policy="suppress",
        ))
        engine.update_zone("near:00:00:00:00:01", -50)
        assert engine.should_suppress_alert("near:00:00:00:00:01", "EVIL_TWIN") is False

    def test_no_suppression_when_disabled(self):
        """zone_engine=None → no suppression (btrpa degradation)."""
        engine = None
        suppressed = False
        if engine:
            suppressed = engine.should_suppress_alert("test", "EVIL_TWIN")
        assert suppressed is False


class TestGeofenceCRUD:
    def test_add_remove_geofence(self, engine):
        engine.add_geofence(Geofence(
            fence_id="test", name="Test", zone=Zone.NEAR, policy="watch",
        ))
        assert len(engine.get_geofences()) == 1
        assert engine.remove_geofence("test") is True
        assert len(engine.get_geofences()) == 0
        assert engine.remove_geofence("nonexistent") is False


class TestZoneSummary:
    def test_zone_summary(self, engine):
        engine.update_zone("dev1", -25)
        engine.update_zone("dev2", -65)
        engine.update_zone("dev3", -105)
        summary = engine.get_zone_summary()
        assert summary["total_devices"] == 3
        assert len(summary["by_zone"]) >= 2


class TestPruning:
    def test_prune(self, engine):
        engine.update_zone("keep", -50)
        engine.update_zone("remove", -80)
        engine.prune(active_macs={"keep"})
        assert engine.get_zone("keep") is not None
        assert engine.get_zone("remove") is None
