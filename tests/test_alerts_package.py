"""Aegis-6 Alerts Package Tests"""

import time
import pytest
from unittest.mock import patch, MagicMock


@pytest.fixture
def now():
    return time.time()


@pytest.fixture
def dedup():
    from alerts.dedup import AlertDeduplicator
    return AlertDeduplicator()


@pytest.fixture
def lifecycle():
    from alerts.lifecycle import AlertLifecycleManager
    return AlertLifecycleManager()


@pytest.fixture
def escalator():
    from alerts.escalation import AlertEscalator
    return AlertEscalator()


# AlertGroup Tests
class TestAlertGroup:
    def test_init(self, now):
        from alerts.dedup import AlertGroup
        g = AlertGroup("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Rogue", now)
        assert g.anomaly_type == "EVIL_TWIN"
        assert g.count == 1
        assert g.first_seen == now

    def test_add_and_duration(self, now):
        from alerts.dedup import AlertGroup
        g = AlertGroup("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now)
        g.add("HIGH", "", now + 60)
        assert g.count == 2
        assert g.duration_sec == 60.0

    @pytest.mark.parametrize("init_sev,add_sev,expected", [
        ("LOW", "MEDIUM", "MEDIUM"),
        ("MEDIUM", "HIGH", "HIGH"),
        ("HIGH", "CRITICAL", "CRITICAL"),
    ])
    def test_severity_upgrade(self, now, init_sev, add_sev, expected):
        from alerts.dedup import AlertGroup
        g = AlertGroup("TEST", "AA:BB:CC:DD:EE:FF", init_sev, "", now)
        g.add(add_sev, "", now + 10)
        assert g.max_severity == expected

    def test_to_dict(self, now):
        from alerts.dedup import AlertGroup
        g = AlertGroup("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Rogue", now)
        g.add("CRITICAL", "Still", now + 30)
        d = g.to_dict()
        assert d["count"] == 2
        assert d["severity"] == "CRITICAL"
        assert "EVIL_TWIN" in d["summary"]

    def test_details_samples_limited(self, now):
        from alerts.dedup import AlertGroup
        g = AlertGroup("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "D1", now)
        for i in range(2, 8):
            g.add("HIGH", f"D{i}", now + i)
        assert len(g.details_samples) <= 5


# AlertDeduplicator Tests
class TestAlertDeduplicator:
    def test_init(self, dedup):
        assert len(dedup._groups) == 0
        assert dedup._total_recorded == 0

    def test_record_and_dedup(self, dedup, now):
        r1 = dedup.record("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "", now)
        r2 = dedup.record("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "CRITICAL", "", now + 30)
        assert r1 is True
        assert r2 is False
        assert dedup._total_grouped == 1

    def test_stale_group_restart(self, dedup, now):
        dedup.record("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now)
        r = dedup.record("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now + 400)
        assert r is True

    def test_flush_logic(self, dedup, now):
        for i in range(3):
            dedup.record("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "", now + i)
        result = dedup.flush(min_count=3)
        assert len(result) == 1
        assert result[0]["count"] == 3
        assert len(dedup._groups) == 0

    def test_flush_keeps_below_threshold(self, dedup, now):
        dedup.record("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now)
        dedup.record("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now + 10)
        result = dedup.flush(min_count=3)
        assert len(result) == 0
        assert len(dedup._groups) == 1

    def test_stats(self, dedup, now):
        dedup.record("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now)
        dedup.record("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "", now + 10)
        stats = dedup.get_stats()
        assert stats["total_recorded"] == 2
        assert stats["total_grouped"] == 1
        assert stats["dedup_ratio"] == 0.5


# LiveAlert & Lifecycle Tests
class TestLifecycle:
    def test_create_alert(self, lifecycle):
        from alerts.lifecycle import AlertState
        a = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Rogue", "dev-1")
        assert a.anomaly_type == "EVIL_TWIN"
        assert a.state == AlertState.CREATED

    def test_duplicate_alert_corroborates(self, lifecycle):
        a1 = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "First")
        a2 = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Second")
        assert a1.alert_id == a2.alert_id
        assert a2.corroboration_count == 1

    def test_corroborate_evidence(self, lifecycle):
        a = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Init")
        initial_len = len(a.evidence)
        lifecycle.corroborate(a.alert_id, "signal_match", "RSSI", 0.15)
        u = lifecycle.live_alerts[a.alert_id]
        assert len(u.evidence) == initial_len + 1
        assert u.corroboration_count == 1

    @pytest.mark.parametrize("boost", [0.1, 0.2, 0.3])
    def test_confidence_bayesian_update(self, lifecycle, boost):
        a = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "MEDIUM", "Init")
        initial = a.confidence
        lifecycle.corroborate(a.alert_id, "test", "test", boost)
        u = lifecycle.live_alerts[a.alert_id]
        expected = 1.0 - (1.0 - initial) * (1.0 - boost)
        assert u.confidence == pytest.approx(expected)

    def test_state_enriched_on_high_confidence(self, lifecycle):
        from alerts.lifecycle import AlertState
        a = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "CRITICAL", "Init")
        lifecycle.corroborate(a.alert_id, "test", "test", 0.1)
        u = lifecycle.live_alerts[a.alert_id]
        assert u.state == AlertState.ENRICHED

    def test_escalation_at_5_corroborations(self, lifecycle):
        from alerts.lifecycle import AlertState
        a = lifecycle.create_alert("TEST", "AA:BB:CC:DD:EE:FF", "MEDIUM", "Init")
        for i in range(5):
            lifecycle.corroborate(a.alert_id, f"ev{i}", f"D{i}", 0.1)
        u = lifecycle.live_alerts[a.alert_id]
        assert u.state == AlertState.ESCALATED

    @pytest.mark.parametrize("sev,upgraded", [("LOW", "MEDIUM"), ("MEDIUM", "HIGH"), ("HIGH", "CRITICAL")])
    def test_severity_upgrades_on_escalation(self, lifecycle, sev, upgraded):
        a = lifecycle.create_alert("TEST", "AA:BB:CC:DD:EE:FF", sev, "Init")
        for i in range(5):
            lifecycle.corroborate(a.alert_id, f"ev{i}", f"D{i}", 0.1)
        u = lifecycle.live_alerts[a.alert_id]
        assert u.severity == upgraded

    def test_resolve_and_suppress(self, lifecycle):
        from alerts.lifecycle import AlertState
        a = lifecycle.create_alert("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "Init")
        lifecycle.resolve(a.alert_id, resolution="manual")
        r = lifecycle.live_alerts[a.alert_id]
        assert r.state == AlertState.RESOLVED

        a2 = lifecycle.create_alert("TEST2", "11:22:33:44:55:66", "HIGH", "Init2")
        lifecycle.suppress(a2.alert_id)
        s = lifecycle.live_alerts[a2.alert_id]
        assert s.state == AlertState.SUPPRESSED

    def test_timeout_auto_resolve(self, lifecycle):
        from alerts.lifecycle import AlertState
        a = lifecycle.create_alert("DEAUTH_FLOOD", "AA:BB:CC:DD:EE:FF", "HIGH", "Init")
        aid = a.alert_id
        lifecycle.live_alerts[aid].updated_at = time.time() - 301
        lifecycle.check_timeouts()
        assert lifecycle.live_alerts[aid].state == AlertState.RESOLVED
        assert lifecycle.live_alerts[aid].resolution == "auto_timeout"

    def test_timeout_prune_old_resolved(self, lifecycle):
        a = lifecycle.create_alert("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "Init")
        aid = a.alert_id
        lifecycle.resolve(aid)
        lifecycle.live_alerts[aid].resolved_at = time.time() - 7200
        lifecycle.check_timeouts()
        assert aid not in lifecycle.live_alerts

    def test_query_by_identity(self, lifecycle):
        lifecycle.create_alert("T1", "AA:BB:CC:DD:EE:FF", "HIGH", "A", "dev-1")
        lifecycle.create_alert("T2", "11:22:33:44:55:66", "MEDIUM", "B", "dev-1")
        alerts = lifecycle.get_alerts_for_identity("dev-1")
        assert len(alerts) == 2

    def test_active_alerts_excludes_resolved(self, lifecycle):
        a1 = lifecycle.create_alert("T1", "AA:BB:CC:DD:EE:FF", "HIGH", "A")
        a2 = lifecycle.create_alert("T2", "11:22:33:44:55:66", "MEDIUM", "B")
        lifecycle.resolve(a2.alert_id)
        active = lifecycle.get_active_alerts()
        assert len(active) == 1
        assert active[0]["anomaly_type"] == "T1"

    def test_stats(self, lifecycle):
        lifecycle.create_alert("T1", "AA:BB:CC:DD:EE:FF", "HIGH", "A")
        a2 = lifecycle.create_alert("T2", "11:22:33:44:55:66", "MEDIUM", "B")
        lifecycle.resolve(a2.alert_id)
        stats = lifecycle.get_stats()
        assert stats["total"] == 2
        assert stats["by_state"]["CREATED"] == 1
        assert stats["by_state"]["RESOLVED"] == 1


# AlertEscalator Tests
class TestAlertEscalator:
    def test_init(self, escalator):
        assert len(escalator._history) == 0
        assert escalator._total_escalations == 0

    def test_filters_low_severity_and_broadcast(self, escalator):
        escalator.on_alert("SIG", "AA:BB:CC:DD:EE:FF", "LOW", "Minor")
        escalator.on_alert("TEST", "ff:ff:ff:ff:ff:ff", "HIGH", "Broadcast")
        assert len(escalator._history) == 0

    def test_records_high_severity(self, escalator):
        escalator.on_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Rogue")
        assert "AA:BB:CC:DD:EE:FF" in escalator._history
        assert len(escalator._history["AA:BB:CC:DD:EE:FF"]) == 1

    def test_escalation_trigger(self, escalator):
        mock_state = MagicMock()
        mock_config = {"escalation_threshold": 5, "escalation_window": 60, "escalation_cooldown": 300}
        with patch('alerts.escalation.state', mock_state), patch('alerts.escalation.CONFIG', mock_config):
            for i in range(5):
                escalator.on_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", f"D{i}")
            assert escalator._total_escalations == 1
            assert mock_state.emit_alert.called

    def test_escalation_cooldown_prevents_repeat(self, escalator):
        mock_state = MagicMock()
        mock_config = {"escalation_threshold": 5, "escalation_window": 60, "escalation_cooldown": 300}
        with patch('alerts.escalation.state', mock_state), patch('alerts.escalation.CONFIG', mock_config):
            for i in range(5):
                escalator.on_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", f"D{i}")
            first_count = escalator._total_escalations
            for i in range(5):
                escalator.on_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", f"E{i}")
            assert escalator._total_escalations == first_count

    def test_prune_removes_stale(self, escalator):
        old_time = time.time() - 2000
        escalator._history["AA:BB:CC:DD:EE:FF"].append((old_time, "EVIL_TWIN", "HIGH"))
        escalator.prune(max_age=300)
        assert len(escalator._history["AA:BB:CC:DD:EE:FF"]) == 0

    def test_hot_devices(self, escalator):
        for i in range(4):
            escalator.on_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", f"D{i}")
        hot = escalator.get_hot_devices(min_alerts=3)
        assert len(hot) == 1
        assert hot[0]["alert_count"] == 4

    def test_stats_and_clear(self, escalator):
        escalator.on_alert("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "T")
        stats = escalator.get_stats()
        assert stats["tracked_devices"] == 1
        escalator.clear()
        assert len(escalator._history) == 0


# AlertRecords Tests
class TestAlertRecords:
    @pytest.mark.parametrize("atype", [
        "EVIL_TWIN", "DEAUTH_FLOOD", "KARMA_ATTACK", "PMKID_HARVEST", "VOLUME_EXFIL", "MAC_SPOOFING", "GTK_ABUSE"
    ])
    def test_known_alert_types(self, atype):
        from alerts.records import get_alert_info
        info = get_alert_info(atype)
        assert info is not None
        assert "title" in info and "summary" in info

    def test_unknown_alert_returns_default(self):
        from alerts.records import get_alert_info
        info = get_alert_info("MYSTERY_XYZ")
        assert info["title"] == "Unknown Alert"

    def test_format_alert_plain(self):
        from alerts.records import format_alert_plain
        m = MagicMock(timestamp=time.time(), bssid="AA:BB:CC:DD:EE:FF",
                      anomaly_type="EVIL_TWIN", severity="CRITICAL", details="Rogue")
        r = format_alert_plain(m)
        assert r["code"] == "EVIL_TWIN"
        assert r["severity"] == "CRITICAL"
        assert "title" in r

    def test_format_unknown_alert(self):
        from alerts.records import format_alert_plain
        m = MagicMock(timestamp=time.time(), bssid="AA:BB:CC:DD:EE:FF",
                      anomaly_type="MYSTERY", severity="MEDIUM", details="Unknown")
        r = format_alert_plain(m)
        assert r["title"] == "Unknown Alert"

    def test_alert_info_completeness(self):
        from alerts.records import ALERT_INFO
        for alert_type, info in ALERT_INFO.items():
            assert "title" in info and "icon" in info and "summary" in info
            assert len(info["title"]) > 0 and len(info["summary"]) > 0


# Integration Tests
class TestAlertsIntegration:
    def test_lifecycle_and_dedup_interaction(self, lifecycle):
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "Detected")
        r1 = dedup.record("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "", now)
        r2 = dedup.record("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "CRITICAL", "", now + 10)
        assert r1 is True and r2 is False
        assert len(lifecycle.live_alerts) == 1

    def test_escalation_with_lifecycle(self, lifecycle, escalator):
        mock_state = MagicMock()
        mock_config = {"escalation_threshold": 5, "escalation_window": 60, "escalation_cooldown": 300}
        with patch('alerts.escalation.state', mock_state), patch('alerts.escalation.CONFIG', mock_config):
            for i in range(5):
                lifecycle.create_alert(f"ANOMALY_{i}", "AA:BB:CC:DD:EE:FF", "HIGH", f"A{i}")
                escalator.on_alert(f"ANOMALY_{i}", "AA:BB:CC:DD:EE:FF", "HIGH", f"A{i}")
            assert escalator._total_escalations == 1

    def test_full_workflow(self, lifecycle):
        a = lifecycle.create_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "MEDIUM", "Suspected", "dev-1")
        aid = a.alert_id
        for i in range(3):
            lifecycle.corroborate(aid, f"corr_{i}", f"Ev{i}", 0.15)
        ad = lifecycle.get_alert(aid)
        assert ad["corroboration_count"] == 3
        lifecycle.resolve(aid, resolution="manual")
        resolved = lifecycle.get_alert(aid)
        assert resolved["state"] == "RESOLVED"


# Import Tests
def test_all_modules_import():
    try:
        from alerts import dedup, lifecycle, escalation, records
    except ImportError as e:
        pytest.fail(f"Failed to import: {e}")


def test_config_available():
    try:
        from config import CONFIG
        assert CONFIG is not None
    except ImportError:
        pytest.skip("config not available")
