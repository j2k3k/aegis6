"""
Tests for alert_lifecycle.py — Stateful Alert Lifecycle
Run: python -m pytest tests/test_alert_lifecycle.py -v
"""

import time
import pytest
from alert_lifecycle import AlertLifecycleManager, AlertState, LiveAlert


@pytest.fixture
def lm():
    return AlertLifecycleManager()


class TestCreateAlert:
    def test_create_alert(self, lm):
        """New alert → CREATED state."""
        a = lm.create_alert("EVIL_TWIN", "aa:bb:cc:dd:ee:01", "HIGH", "Test details")
        assert a.state == AlertState.CREATED
        assert a.anomaly_type == "EVIL_TWIN"
        assert a.bssid == "aa:bb:cc:dd:ee:01"
        assert a.severity == "HIGH"
        assert len(a.evidence) == 1

    def test_initial_confidence_by_severity(self, lm):
        """Initial confidence scales with severity."""
        low = lm.create_alert("TEST_LOW", "aa:00:00:00:00:01", "LOW", "")
        high = lm.create_alert("TEST_HIGH", "aa:00:00:00:00:02", "HIGH", "")
        crit = lm.create_alert("TEST_CRIT", "aa:00:00:00:00:03", "CRITICAL", "")
        assert low.confidence < high.confidence < crit.confidence


class TestCorroboration:
    def test_corroborate(self, lm):
        """Add evidence → confidence increases."""
        a = lm.create_alert("EVIL_TWIN", "bb:00:00:00:00:01", "MEDIUM", "Initial")
        initial_conf = a.confidence
        lm.corroborate(a.alert_id, "signal_analysis", "Confirmed", 0.2)
        assert a.confidence > initial_conf
        assert a.corroboration_count == 1
        assert len(a.evidence) == 2

    def test_auto_enrich(self, lm):
        """Confidence crosses 0.8 → ENRICHED."""
        a = lm.create_alert("EVIL_TWIN", "bb:00:00:00:00:02", "HIGH", "Initial")
        # HIGH starts at 0.6, boost to cross 0.8
        for i in range(3):
            lm.corroborate(a.alert_id, "evidence", f"Item {i}", 0.3)
        assert a.confidence > 0.8
        assert a.state in (AlertState.ENRICHED, AlertState.ESCALATED)

    def test_auto_escalate(self, lm):
        """5+ corroborations → ESCALATED + severity upgrade."""
        a = lm.create_alert("DEAUTH_FLOOD", "bb:00:00:00:00:03", "MEDIUM", "Initial")
        for i in range(6):
            lm.corroborate(a.alert_id, "repeat", f"Observation {i}", 0.1)
        assert a.state == AlertState.ESCALATED
        # Severity upgrades on each corroboration past 5: MEDIUM→HIGH→CRITICAL
        assert a.severity in ("HIGH", "CRITICAL")


class TestDedup:
    def test_dedup_same_type_bssid(self, lm):
        """Same anomaly_type + bssid → corroborates existing, doesn't create new."""
        a1 = lm.create_alert("EVIL_TWIN", "cc:00:00:00:00:01", "HIGH", "First")
        a2 = lm.create_alert("EVIL_TWIN", "cc:00:00:00:00:01", "HIGH", "Second")
        assert a1.alert_id == a2.alert_id
        assert a1.corroboration_count == 1

    def test_different_type_creates_new(self, lm):
        """Different anomaly_type → creates new alert."""
        a1 = lm.create_alert("EVIL_TWIN", "cc:00:00:00:00:02", "HIGH", "")
        a2 = lm.create_alert("DEAUTH_FLOOD", "cc:00:00:00:00:02", "CRITICAL", "")
        assert a1.alert_id != a2.alert_id


class TestResolve:
    def test_operator_resolve(self, lm):
        """Manual resolve → RESOLVED state."""
        a = lm.create_alert("EVIL_TWIN", "dd:00:00:00:00:01", "HIGH", "")
        lm.resolve(a.alert_id, "operator_resolved")
        assert a.state == AlertState.RESOLVED
        assert a.resolution == "operator_resolved"
        assert a.resolved_at is not None

    def test_resolved_not_in_active(self, lm):
        """Resolved alerts excluded from get_active_alerts."""
        a = lm.create_alert("EVIL_TWIN", "dd:00:00:00:00:02", "HIGH", "")
        lm.resolve(a.alert_id)
        active = lm.get_active_alerts()
        assert len(active) == 0

    def test_auto_resolve_transient(self, lm):
        """Transient alert → auto-resolves after timeout."""
        a = lm.create_alert("DEAUTH_FLOOD", "dd:00:00:00:00:03", "CRITICAL", "")
        # Force the alert to look stale
        a.updated_at = time.time() - a.auto_resolve_after - 10
        lm.check_timeouts()
        assert a.state == AlertState.RESOLVED
        assert a.resolution == "auto_timeout"


class TestIdentityLink:
    def test_identity_link(self, lm):
        """Alert linked to identity_id."""
        a = lm.create_alert("EVIL_TWIN", "ee:00:00:00:00:01", "HIGH", "",
                            identity_id="p-test1234")
        assert a.identity_id == "p-test1234"
        alerts = lm.get_alerts_for_identity("p-test1234")
        assert len(alerts) == 1
        assert alerts[0]["alert_id"] == a.alert_id


class TestQueries:
    def test_get_active_alerts(self, lm):
        """Active alerts returned correctly."""
        lm.create_alert("A", "f1:00:00:00:00:01", "HIGH", "")
        lm.create_alert("B", "f2:00:00:00:00:02", "MEDIUM", "")
        active = lm.get_active_alerts()
        assert len(active) == 2

    def test_get_alert(self, lm):
        """Single alert lookup."""
        a = lm.create_alert("EVIL_TWIN", "f3:00:00:00:00:01", "HIGH", "Details")
        result = lm.get_alert(a.alert_id)
        assert result is not None
        assert result["details"] == "Details"

    def test_get_stats(self, lm):
        """Stats reflect current state."""
        lm.create_alert("A", "f4:00:00:00:00:01", "HIGH", "")
        lm.create_alert("B", "f5:00:00:00:00:02", "MEDIUM", "")
        stats = lm.get_stats()
        assert stats["total"] == 2
        assert stats["by_state"]["CREATED"] == 2


class TestSerialization:
    def test_to_dict(self, lm):
        """LiveAlert.to_dict() produces valid dict."""
        a = lm.create_alert("EVIL_TWIN", "f6:00:00:00:00:01", "HIGH", "Test")
        d = a.to_dict()
        assert isinstance(d, dict)
        assert d["state"] == "CREATED"
        assert isinstance(d["evidence"], list)
