"""
Aegis-6 Alerts Package Unit Tests

Tests cover:
  1. Alert deduplication logic (dedup.py)
  2. Alert lifecycle (create, update, resolve) (lifecycle.py)
  3. Alert escalation logic (escalation.py)
  4. Alert record formatting (records.py)

Run: python -m pytest tests/test_alerts_package.py -v
"""

import time
import pytest
from unittest.mock import patch, MagicMock
from collections import deque, defaultdict


# ═══════════════════════════════════════════════════════════════════
#  Tests for alerts/dedup.py (AlertDeduplicator)
# ═══════════════════════════════════════════════════════════════════

class TestAlertGroup:
    """Test cases for AlertGroup class."""

    def test_alert_group_init(self):
        """Test AlertGroup initialization."""
        from alerts.dedup import AlertGroup
        now = time.time()
        group = AlertGroup(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Rogue AP detected",
            timestamp=now
        )
        assert group.anomaly_type == "EVIL_TWIN"
        assert group.bssid == "AA:BB:CC:DD:EE:FF"
        assert group.severity == "HIGH"
        assert group.count == 1
        assert group.first_seen == now
        assert group.last_seen == now
        assert len(group.details_samples) == 1

    def test_alert_group_add(self):
        """Test adding occurrences to an AlertGroup."""
        from alerts.dedup import AlertGroup
        now = time.time()
        group = AlertGroup(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="First detection",
            timestamp=now
        )
        assert group.count == 1

        # Add more occurrences
        group.add(severity="HIGH", details="Second detection", timestamp=now + 10)
        assert group.count == 2
        assert group.last_seen == now + 10

    def test_alert_group_severity_upgrade(self):
        """Test severity upgrade when adding higher severity."""
        from alerts.dedup import AlertGroup
        now = time.time()
        group = AlertGroup(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="MEDIUM",
            details="Medium severity",
            timestamp=now
        )
        assert group.max_severity == "MEDIUM"

        # Add a CRITICAL severity
        group.add(severity="CRITICAL", details="Critical detection", timestamp=now + 10)
        assert group.max_severity == "CRITICAL"
        assert group.count == 2

    def test_alert_group_duration_sec(self):
        """Test duration calculation."""
        from alerts.dedup import AlertGroup
        now = time.time()
        group = AlertGroup(
            anomaly_type="DEAUTH_FLOOD",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        group.add(severity="HIGH", details="", timestamp=now + 60)
        assert group.duration_sec == 60.0

    def test_alert_group_to_dict(self):
        """Test AlertGroup.to_dict() output."""
        from alerts.dedup import AlertGroup
        now = time.time()
        group = AlertGroup(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Rogue AP",
            timestamp=now
        )
        group.add(severity="CRITICAL", details="Still rogue", timestamp=now + 30)

        result = group.to_dict()
        assert result["anomaly_type"] == "EVIL_TWIN"
        assert result["bssid"] == "AA:BB:CC:DD:EE:FF"
        assert result["severity"] == "CRITICAL"
        assert result["count"] == 2
        assert result["duration_sec"] == 30.0
        assert "summary" in result
        assert "EVIL_TWIN on AA:BB:CC:DD:EE:FF" in result["summary"]

    def test_alert_group_details_samples_maxlen(self):
        """Test that details_samples respects maxlen of 5."""
        from alerts.dedup import AlertGroup
        now = time.time()
        group = AlertGroup(
            anomaly_type="DEAUTH_FLOOD",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Detail 1",
            timestamp=now
        )
        for i in range(2, 8):
            group.add(severity="HIGH", details=f"Detail {i}", timestamp=now + i)

        assert len(group.details_samples) <= 5


class TestAlertDeduplicator:
    """Test cases for AlertDeduplicator class."""

    def test_deduplicator_init(self):
        """Test AlertDeduplicator initialization."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        assert len(dedup._groups) == 0
        assert dedup._total_recorded == 0
        assert dedup._total_grouped == 0
        assert dedup._total_flushed == 0

    def test_record_new_alert(self):
        """Test recording a new alert."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        result = dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Rogue AP",
            timestamp=now
        )
        assert result is True  # New alert returns True
        assert dedup._total_recorded == 1
        assert len(dedup._groups) == 1

    def test_record_duplicate_within_window(self):
        """Test recording a duplicate alert within the time window."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        # Record first
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        # Record second within window
        result = dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="CRITICAL",
            details="",
            timestamp=now + 30
        )
        assert result is False  # Duplicate returns False
        assert dedup._total_grouped == 1
        assert len(dedup._groups) == 1

    def test_record_stale_group_restart(self):
        """Test that stale groups are replaced with new ones."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        # Record first
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        # Record after window (using default 300s)
        result = dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now + 400  # After default window of 300s
        )
        assert result is True  # Should start fresh
        assert len(dedup._groups) == 1

    def test_flush_with_min_count(self):
        """Test flush returns groups with count >= min_count."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        # Add 3 alerts of same type/bssid
        for i in range(3):
            dedup.record(
                anomaly_type="DEAUTH_FLOOD",
                bssid="AA:BB:CC:DD:EE:FF",
                severity="HIGH",
                details="",
                timestamp=now + i
            )

        # Flush with min_count=3
        result = dedup.flush(min_count=3)
        assert len(result) == 1
        assert result[0]["count"] == 3
        assert len(dedup._groups) == 0  # Group should be cleared

    def test_flush_keeps_small_groups(self):
        """Test flush keeps groups below min_count threshold for later accumulation."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        # Add only 2 alerts
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now + 10
        )

        # Flush with min_count=3
        # Group with count=2 is below min_count and not stale, so it's kept
        result = dedup.flush(min_count=3)
        assert len(result) == 0  # Not returned (count < min_count)
        assert len(dedup._groups) == 1  # Group is kept for further accumulation

    def test_flush_ignores_single_alert(self):
        """Test flush ignores single alerts."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )

        result = dedup.flush(min_count=1)
        # Single alert is deleted regardless (it doesn't meet count >= 2 rule for reporting)
        assert len(result) == 0  # Not returned (count < 2 minimum for reporting)
        assert len(dedup._groups) == 0  # Group deleted when flushed

    def test_get_active_groups(self):
        """Test getting active groups without flushing."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        # Add two alerts of same type
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now + 10
        )

        active = dedup.get_active_groups()
        assert len(active) == 1
        assert active[0]["count"] == 2
        assert len(dedup._groups) == 1  # Not flushed

    def test_get_stats(self):
        """Test stats computation."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now + 10
        )

        stats = dedup.get_stats()
        assert stats["total_recorded"] == 2
        assert stats["total_grouped"] == 1
        assert stats["active_groups"] == 1
        assert stats["dedup_ratio"] == 0.5

    def test_clear(self):
        """Test clearing all groups."""
        from alerts.dedup import AlertDeduplicator
        dedup = AlertDeduplicator()
        now = time.time()

        dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )
        assert len(dedup._groups) == 1

        dedup.clear()
        assert len(dedup._groups) == 0


# ═══════════════════════════════════════════════════════════════════
#  Tests for alerts/lifecycle.py (AlertLifecycleManager)
# ═══════════════════════════════════════════════════════════════════

class TestLiveAlert:
    """Test cases for LiveAlert dataclass."""

    def test_live_alert_creation(self):
        """Test LiveAlert instantiation."""
        from alerts.lifecycle import LiveAlert, AlertState
        now = time.time()

        alert = LiveAlert(
            alert_id="a-test0001",
            anomaly_type="EVIL_TWIN",
            identity_id="device-123",
            bssid="AA:BB:CC:DD:EE:FF",
            state=AlertState.CREATED,
            confidence=0.5,
            severity="HIGH",
            created_at=now,
            updated_at=now,
            details="Rogue AP detected"
        )
        assert alert.alert_id == "a-test0001"
        assert alert.state == AlertState.CREATED
        assert alert.confidence == 0.5

    def test_live_alert_to_dict(self):
        """Test LiveAlert.to_dict() serialization."""
        from alerts.lifecycle import LiveAlert, AlertState
        now = time.time()

        alert = LiveAlert(
            alert_id="a-test0001",
            anomaly_type="EVIL_TWIN",
            identity_id="device-123",
            bssid="AA:BB:CC:DD:EE:FF",
            state=AlertState.ENRICHED,
            confidence=0.7,
            severity="HIGH",
            created_at=now,
            updated_at=now,
            evidence=[{"timestamp": now, "type": "initial_detection", "details": "AP found"}],
            details="Rogue AP"
        )

        result = alert.to_dict()
        assert result["alert_id"] == "a-test0001"
        assert result["state"] == "ENRICHED"
        assert result["severity"] == "HIGH"
        assert result["confidence"] == pytest.approx(0.7, rel=1e-3)
        assert len(result["evidence"]) == 1


class TestAlertLifecycleManager:
    """Test cases for AlertLifecycleManager."""

    def test_create_alert(self):
        """Test creating a new alert."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Rogue AP detected",
            identity_id="device-123"
        )

        assert alert.anomaly_type == "EVIL_TWIN"
        assert alert.state == AlertState.CREATED
        assert alert.bssid == "AA:BB:CC:DD:EE:FF"
        assert alert.identity_id == "device-123"
        assert len(alert.evidence) == 1

    def test_create_alert_corroboration(self):
        """Test that duplicate alerts corroborate existing ones."""
        from alerts.lifecycle import AlertLifecycleManager
        manager = AlertLifecycleManager()

        # Create first
        alert1 = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="First detection"
        )
        alert_id_1 = alert1.alert_id

        # Create second (should corroborate)
        alert2 = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Second detection"
        )
        alert_id_2 = alert2.alert_id

        # Should be the same alert
        assert alert_id_1 == alert_id_2
        assert alert2.corroboration_count == 1

    def test_corroborate_evidence(self):
        """Test adding corroborating evidence to an alert."""
        from alerts.lifecycle import AlertLifecycleManager
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Initial detection"
        )
        alert_id = alert.alert_id
        initial_count = len(alert.evidence)

        manager.corroborate(
            alert_id=alert_id,
            evidence_type="signal_strength_match",
            details="RSSI patterns match",
            confidence_boost=0.15
        )

        updated_alert = manager.live_alerts[alert_id]
        assert len(updated_alert.evidence) == initial_count + 1
        assert updated_alert.corroboration_count == 1

    def test_confidence_update(self):
        """Test Bayesian confidence update."""
        from alerts.lifecycle import AlertLifecycleManager
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="MEDIUM",
            details="Initial"
        )
        initial_conf = alert.confidence

        manager.corroborate(
            alert_id=alert.alert_id,
            evidence_type="test",
            details="test",
            confidence_boost=0.2
        )

        updated = manager.live_alerts[alert.alert_id]
        # Bayesian: new_conf = 1 - (1 - old_conf) * (1 - boost)
        expected = 1.0 - (1.0 - initial_conf) * (1.0 - 0.2)
        assert updated.confidence == pytest.approx(expected, rel=1e-3)

    def test_state_transition_enriched(self):
        """Test CREATED -> ENRICHED transition at confidence > 0.8."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="CRITICAL",  # Initial confidence 0.8
            details="Initial"
        )

        # Add evidence to push confidence over 0.8
        manager.corroborate(
            alert_id=alert.alert_id,
            evidence_type="test",
            details="test",
            confidence_boost=0.1
        )

        updated = manager.live_alerts[alert.alert_id]
        assert updated.state == AlertState.ENRICHED

    def test_state_transition_escalated(self):
        """Test escalation when corroboration_count >= 5."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="MEDIUM",
            details="Initial"
        )

        # Add 5 corroborations
        for i in range(5):
            manager.corroborate(
                alert_id=alert.alert_id,
                evidence_type=f"evidence_{i}",
                details=f"Detail {i}",
                confidence_boost=0.1
            )

        updated = manager.live_alerts[alert.alert_id]
        assert updated.state == AlertState.ESCALATED
        assert updated.severity == "HIGH"  # Upgraded from MEDIUM

    def test_severity_upgrade(self):
        """Test severity upgrade on escalation."""
        from alerts.lifecycle import AlertLifecycleManager
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="DEAUTH_FLOOD",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="LOW",
            details="Initial"
        )

        # Add 5 corroborations to trigger escalation
        for i in range(5):
            manager.corroborate(
                alert_id=alert.alert_id,
                evidence_type=f"evidence_{i}",
                details=f"Detail {i}",
                confidence_boost=0.1
            )

        updated = manager.live_alerts[alert.alert_id]
        assert updated.severity == "MEDIUM"  # Upgraded from LOW

    def test_resolve_alert(self):
        """Test resolving an alert."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Initial"
        )
        alert_id = alert.alert_id

        manager.resolve(alert_id, resolution="operator_resolved")

        resolved = manager.live_alerts[alert_id]
        assert resolved.state == AlertState.RESOLVED
        assert resolved.resolution == "operator_resolved"
        assert resolved.resolved_at is not None

    def test_suppress_alert(self):
        """Test suppressing an alert."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Initial"
        )

        manager.suppress(alert.alert_id)

        suppressed = manager.live_alerts[alert.alert_id]
        assert suppressed.state == AlertState.SUPPRESSED

    def test_check_timeouts_auto_resolve(self):
        """Test auto-resolve when idle timeout exceeded."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        # Create alert with auto-resolve window of 300s (DEAUTH_FLOOD)
        alert = manager.create_alert(
            anomaly_type="DEAUTH_FLOOD",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Initial"
        )
        alert_id = alert.alert_id
        alert_obj = manager.live_alerts[alert_id]
        # Simulate old update - must exceed auto_resolve_after (300s)
        alert_obj.updated_at = time.time() - 400  # 400s ago, exceeds 300s window

        manager.check_timeouts()

        timeout_alert = manager.live_alerts[alert_id]
        assert timeout_alert.state == AlertState.RESOLVED
        assert timeout_alert.resolution == "auto_timeout"

    def test_check_timeouts_prune_old_resolved(self):
        """Test that old resolved alerts are pruned."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert = manager.create_alert(
            anomaly_type="DEAUTH_FLOOD",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Initial"
        )
        alert_id = alert.alert_id

        # Resolve it
        manager.resolve(alert_id)
        alert_obj = manager.live_alerts[alert_id]
        # Simulate old resolution (>1 hour)
        alert_obj.resolved_at = time.time() - 7200

        manager.check_timeouts()

        assert alert_id not in manager.live_alerts

    def test_get_alerts_for_identity(self):
        """Test querying alerts by identity."""
        from alerts.lifecycle import AlertLifecycleManager
        manager = AlertLifecycleManager()

        alert1 = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="First",
            identity_id="device-123"
        )

        alert2 = manager.create_alert(
            anomaly_type="DEAUTH_FLOOD",
            bssid="11:22:33:44:55:66",
            severity="MEDIUM",
            details="Second",
            identity_id="device-123"
        )

        alerts = manager.get_alerts_for_identity("device-123")
        assert len(alerts) == 2

    def test_get_active_alerts(self):
        """Test getting all active alerts."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert1 = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Active"
        )

        alert2 = manager.create_alert(
            anomaly_type="DEAUTH_FLOOD",
            bssid="11:22:33:44:55:66",
            severity="MEDIUM",
            details="Active"
        )

        manager.resolve(alert2.alert_id)

        active = manager.get_active_alerts()
        assert len(active) == 1
        assert active[0]["anomaly_type"] == "EVIL_TWIN"

    def test_get_stats(self):
        """Test statistics computation."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        manager = AlertLifecycleManager()

        alert1 = manager.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Active"
        )

        alert2 = manager.create_alert(
            anomaly_type="DEAUTH_FLOOD",
            bssid="11:22:33:44:55:66",
            severity="MEDIUM",
            details="Active"
        )

        manager.resolve(alert2.alert_id)

        stats = manager.get_stats()
        assert stats["total"] == 2
        assert stats["by_state"]["CREATED"] == 1
        assert stats["by_state"]["RESOLVED"] == 1


# ═══════════════════════════════════════════════════════════════════
#  Tests for alerts/escalation.py (AlertEscalator)
# ═══════════════════════════════════════════════════════════════════

class TestAlertEscalator:
    """Test cases for AlertEscalator class."""

    def test_escalator_init(self):
        """Test AlertEscalator initialization."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()
        assert len(escalator._history) == 0
        assert len(escalator._last_escalation) == 0
        assert escalator._total_escalations == 0

    def test_on_alert_ignores_low_severity(self):
        """Test that LOW severity alerts are not tracked."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        escalator.on_alert(
            anomaly_type="SIGNAL_ANOMALY",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="LOW",
            details="Minor signal change"
        )

        assert len(escalator._history) == 0

    def test_on_alert_ignores_broadcast_bssid(self):
        """Test that broadcast BSSID is ignored."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        escalator.on_alert(
            anomaly_type="EVIL_TWIN",
            bssid="ff:ff:ff:ff:ff:ff",
            severity="HIGH",
            details="Broadcast"
        )

        assert len(escalator._history) == 0

    def test_on_alert_records_history(self):
        """Test that HIGH+ severity alerts are recorded."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        escalator.on_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Rogue AP"
        )

        assert "AA:BB:CC:DD:EE:FF" in escalator._history
        assert len(escalator._history["AA:BB:CC:DD:EE:FF"]) == 1

    def test_escalation_threshold_met(self):
        """Test escalation when threshold is met."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        # Mock state to capture emitted alert
        mock_state = MagicMock()
        mock_config = {
            "escalation_threshold": 5,
            "escalation_window": 60,
            "escalation_cooldown": 300
        }
        with patch('alerts.escalation.state', mock_state), \
             patch('alerts.escalation.CONFIG', mock_config):
            now = time.time()
            # Record 5 HIGH+ alerts within window
            for i in range(5):
                escalator.on_alert(
                    anomaly_type="DEAUTH_FLOOD",
                    bssid="AA:BB:CC:DD:EE:FF",
                    severity="HIGH",
                    details=f"Deauth {i}",
                )

            # Should trigger escalation
            assert escalator._total_escalations == 1
            assert mock_state.emit_alert.called

    def test_escalation_cooldown(self):
        """Test that escalation respects cooldown period."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        mock_state = MagicMock()
        mock_config = {
            "escalation_threshold": 5,
            "escalation_window": 60,
            "escalation_cooldown": 300
        }
        with patch('alerts.escalation.state', mock_state), \
             patch('alerts.escalation.CONFIG', mock_config):
            # Trigger first escalation
            for i in range(5):
                escalator.on_alert(
                    anomaly_type="DEAUTH_FLOOD",
                    bssid="AA:BB:CC:DD:EE:FF",
                    severity="HIGH",
                    details=f"Deauth {i}"
                )
            first_escalations = escalator._total_escalations

            # Try to trigger again immediately
            for i in range(5):
                escalator.on_alert(
                    anomaly_type="EVIL_TWIN",
                    bssid="AA:BB:CC:DD:EE:FF",
                    severity="HIGH",
                    details=f"Evil {i}"
                )

            # Should not escalate again (within cooldown)
            assert escalator._total_escalations == first_escalations

    def test_prune_removes_stale_entries(self):
        """Test pruning removes old history entries."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        # Add old entry
        old_time = time.time() - 2000  # 2000s ago
        escalator._history["AA:BB:CC:DD:EE:FF"].append((old_time, "EVIL_TWIN", "HIGH"))

        escalator.prune(max_age=300)

        assert len(escalator._history["AA:BB:CC:DD:EE:FF"]) == 0

    def test_get_hot_devices(self):
        """Test getting high-alert devices."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        # Add alerts for one device
        now = time.time()
        for i in range(4):
            escalator.on_alert(
                anomaly_type="DEAUTH_FLOOD",
                bssid="AA:BB:CC:DD:EE:FF",
                severity="HIGH",
                details=f"Deauth {i}"
            )

        hot = escalator.get_hot_devices(min_alerts=3)
        assert len(hot) == 1
        assert hot[0]["bssid"] == "AA:BB:CC:DD:EE:FF"
        assert hot[0]["alert_count"] == 4

    def test_get_stats(self):
        """Test escalator statistics."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        escalator.on_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Test"
        )

        stats = escalator.get_stats()
        assert stats["tracked_devices"] == 1
        assert stats["total_escalations"] == 0
        assert "active_cooldowns" in stats

    def test_clear(self):
        """Test clearing escalator state."""
        from alerts.escalation import AlertEscalator
        escalator = AlertEscalator()

        escalator.on_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Test"
        )
        assert len(escalator._history) > 0

        escalator.clear()
        assert len(escalator._history) == 0
        assert len(escalator._last_escalation) == 0


# ═══════════════════════════════════════════════════════════════════
#  Tests for alerts/records.py (Alert Info & Formatting)
# ═══════════════════════════════════════════════════════════════════

class TestAlertRecords:
    """Test cases for alerts/records.py functions."""

    def test_get_alert_info_known_type(self):
        """Test retrieving info for a known alert type."""
        from alerts.records import get_alert_info
        info = get_alert_info("EVIL_TWIN")
        assert info is not None
        assert "title" in info
        assert "summary" in info
        assert "what_it_means" in info
        assert "action" in info
        assert "EVIL_TWIN" in info["title"].upper() or "evil" in info["title"].lower()

    def test_get_alert_info_unknown_type(self):
        """Test retrieving info for unknown alert type returns default."""
        from alerts.records import get_alert_info
        info = get_alert_info("UNKNOWN_ANOMALY_XYZ")
        assert info is not None
        assert "title" in info
        assert info["title"] == "Unknown Alert"

    def test_get_alert_info_multiple_types(self):
        """Test retrieving info for various alert types."""
        from alerts.records import get_alert_info
        alert_types = [
            "EVIL_TWIN",
            "DEAUTH_FLOOD",
            "KARMA_ATTACK",
            "PMKID_HARVEST",
            "VOLUME_EXFIL",
            "MAC_SPOOFING",
            "GTK_ABUSE",
        ]
        for alert_type in alert_types:
            info = get_alert_info(alert_type)
            assert info is not None
            assert "title" in info
            assert "summary" in info

    def test_format_alert_plain(self):
        """Test formatting an alert to plain text."""
        from alerts.records import format_alert_plain
        from unittest.mock import MagicMock

        # Create a mock alert object
        mock_alert = MagicMock()
        mock_alert.timestamp = time.time()
        mock_alert.bssid = "AA:BB:CC:DD:EE:FF"
        mock_alert.anomaly_type = "EVIL_TWIN"
        mock_alert.severity = "CRITICAL"
        mock_alert.details = "Rogue AP detected at location X"

        result = format_alert_plain(mock_alert)

        assert result["bssid"] == "AA:BB:CC:DD:EE:FF"
        assert result["code"] == "EVIL_TWIN"
        assert result["severity"] == "CRITICAL"
        assert "title" in result
        assert "summary" in result
        assert "what_it_means" in result
        assert "action" in result
        assert "icon" in result

    def test_format_alert_plain_unknown_type(self):
        """Test formatting with unknown alert type."""
        from alerts.records import format_alert_plain
        from unittest.mock import MagicMock

        mock_alert = MagicMock()
        mock_alert.timestamp = time.time()
        mock_alert.bssid = "AA:BB:CC:DD:EE:FF"
        mock_alert.anomaly_type = "MYSTERY_ALERT"
        mock_alert.severity = "MEDIUM"
        mock_alert.details = "Unknown alert"

        result = format_alert_plain(mock_alert)

        assert result["code"] == "MYSTERY_ALERT"
        assert result["title"] == "Unknown Alert"

    def test_alert_info_completeness(self):
        """Test that all built-in alert types have complete info."""
        from alerts.records import ALERT_INFO
        for alert_type, info in ALERT_INFO.items():
            assert "title" in info, f"Missing title for {alert_type}"
            assert "icon" in info, f"Missing icon for {alert_type}"
            assert "summary" in info, f"Missing summary for {alert_type}"
            assert isinstance(info["title"], str) and len(info["title"]) > 0
            assert isinstance(info["summary"], str) and len(info["summary"]) > 0


# ═══════════════════════════════════════════════════════════════════
#  Integration Tests
# ═══════════════════════════════════════════════════════════════════

class TestAlertsIntegration:
    """Integration tests combining multiple alert modules."""

    def test_lifecycle_and_dedup_interaction(self):
        """Test interaction between lifecycle and dedup."""
        from alerts.lifecycle import AlertLifecycleManager
        from alerts.dedup import AlertDeduplicator

        lifecycle = AlertLifecycleManager()
        dedup = AlertDeduplicator()
        now = time.time()

        # Create alert via lifecycle
        alert = lifecycle.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="Detected"
        )

        # Record same alert via dedup
        result = dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="HIGH",
            details="",
            timestamp=now
        )

        # Second record should be grouped
        result2 = dedup.record(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="CRITICAL",
            details="",
            timestamp=now + 10
        )

        assert result is True
        assert result2 is False
        assert len(lifecycle.live_alerts) == 1

    def test_escalation_with_lifecycle(self):
        """Test escalation in context of lifecycle alerts."""
        from alerts.escalation import AlertEscalator
        from alerts.lifecycle import AlertLifecycleManager

        escalator = AlertEscalator()
        lifecycle = AlertLifecycleManager()
        mock_state = MagicMock()
        mock_config = {
            "escalation_threshold": 5,
            "escalation_window": 60,
            "escalation_cooldown": 300
        }

        with patch('alerts.escalation.state', mock_state), \
             patch('alerts.escalation.CONFIG', mock_config):
            # Create multiple HIGH alerts for same BSSID
            bssid = "AA:BB:CC:DD:EE:FF"
            for i in range(5):
                alert = lifecycle.create_alert(
                    anomaly_type=f"ANOMALY_{i}",
                    bssid=bssid,
                    severity="HIGH",
                    details=f"Alert {i}"
                )

                # Also escalate via escalator
                escalator.on_alert(
                    anomaly_type=f"ANOMALY_{i}",
                    bssid=bssid,
                    severity="HIGH",
                    details=f"Alert {i}"
                )

            # Should have triggered escalation
            assert escalator._total_escalations == 1

    def test_full_alert_workflow(self):
        """Test complete alert workflow from creation to resolution."""
        from alerts.lifecycle import AlertLifecycleManager, AlertState
        from alerts.records import format_alert_plain
        from unittest.mock import MagicMock

        lifecycle = AlertLifecycleManager()

        # 1. Create alert
        alert = lifecycle.create_alert(
            anomaly_type="EVIL_TWIN",
            bssid="AA:BB:CC:DD:EE:FF",
            severity="MEDIUM",
            details="Suspected rogue AP",
            identity_id="device-123"
        )
        alert_id = alert.alert_id

        # 2. Corroborate with evidence
        for i in range(3):
            lifecycle.corroborate(
                alert_id=alert_id,
                evidence_type=f"corroboration_{i}",
                details=f"Evidence {i}",
                confidence_boost=0.15
            )

        # 3. Format for output
        alert_dict = lifecycle.get_alert(alert_id)
        assert alert_dict is not None
        assert alert_dict["corroboration_count"] == 3

        # 4. Resolve
        lifecycle.resolve(alert_id, resolution="operator_resolved")
        resolved = lifecycle.get_alert(alert_id)
        assert resolved["state"] == "RESOLVED"


# ═══════════════════════════════════════════════════════════════════
#  Compilation & Import Verification
# ═══════════════════════════════════════════════════════════════════

def test_all_modules_import():
    """Verify all alert modules can be imported."""
    try:
        from alerts import dedup
        from alerts import lifecycle
        from alerts import escalation
        from alerts import records
    except ImportError as e:
        pytest.fail(f"Failed to import alerts module: {e}")


def test_config_module_available():
    """Verify CONFIG is available for alerts modules."""
    try:
        from config import CONFIG
        assert CONFIG is not None
    except ImportError:
        pytest.skip("config module not available")
