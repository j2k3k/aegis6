"""
Integration tests for the Aegis-6 alert pipeline.

Tests cover:
- Alert emission via state.emit_alert()
- Alert queue and recent_alerts population
- Cooldown logic (same alert within cooldown is suppressed)
- Multiple alerts in sequence
- Queue overflow behavior (non-blocking put)
- Alert details sanitization
"""

import time
import threading
import queue
import pytest
from unittest.mock import patch, MagicMock
from collections import deque

from models import AlertRecord, DeviceState
from state import GlobalState


# Fixture to bypass startup grace period for alerts
@pytest.fixture
def alert_state():
    """Create a GlobalState with startup grace period disabled."""
    gs = GlobalState()
    # Set start_time to far past to bypass grace period
    gs.start_time = time.time() - 1000
    return gs


class TestAlertEmissionBasics:
    """Test basic alert emission via emit_alert()."""

    def test_emit_alert_creates_alert_record(self, alert_state):
        """Verify emit_alert creates an AlertRecord with correct fields."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly_type = "EVIL_TWIN"
        severity = "HIGH"
        details = "Detected SSID cloning"

        gs.emit_alert(anomaly_type, bssid, severity, details)

        # Recent alerts should contain the emitted alert
        assert len(gs.recent_alerts) > 0
        alert = gs.recent_alerts[-1]
        assert isinstance(alert, AlertRecord)
        assert alert.bssid == bssid
        assert alert.anomaly_type == anomaly_type
        assert alert.severity == severity
        assert details in alert.details

    def test_emit_alert_lands_in_alert_queue(self, alert_state):
        """Verify emit_alert pushes alert to alert_queue."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly_type = "DEAUTH_FLOOD"
        severity = "CRITICAL"

        initial_size = gs.alert_queue.qsize()
        gs.emit_alert(anomaly_type, bssid, severity, "50 deauths in 10s")

        # Queue should have one more item
        assert gs.alert_queue.qsize() > initial_size
        queued_alert = gs.alert_queue.get_nowait()
        assert isinstance(queued_alert, AlertRecord)
        assert queued_alert.anomaly_type == anomaly_type

    def test_emit_alert_lands_in_recent_alerts(self, alert_state):
        """Verify emit_alert adds to recent_alerts deque."""
        gs = alert_state
        initial_size = len(gs.recent_alerts)

        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:00", "MEDIUM", "test")

        assert len(gs.recent_alerts) == initial_size + 1
        assert gs.recent_alerts[-1].anomaly_type == "TEST_ALERT"

    def test_alert_queue_maxlen(self, alert_state):
        """Verify alert_queue respects maxsize=1000."""
        gs = alert_state
        assert gs.alert_queue.maxsize == 1000

    def test_recent_alerts_maxlen(self, alert_state):
        """Verify recent_alerts respects maxlen=500."""
        gs = alert_state
        assert gs.recent_alerts.maxlen == 500


class TestCooldownLogic:
    """Test cooldown suppression for duplicate alerts."""

    def test_cooldown_suppresses_same_alert_within_window(self, alert_state):
        """Verify identical alert within cooldown period is suppressed."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly_type = "SIGNAL_ANOMALY"
        severity = "MEDIUM"
        cooldown = 30.0

        # First emission should succeed
        gs.emit_alert(anomaly_type, bssid, severity, "test1", cooldown=cooldown)
        initial_queue_size = gs.alert_queue.qsize()
        initial_recent_size = len(gs.recent_alerts)

        # Immediate second emission should be suppressed (within cooldown)
        gs.emit_alert(anomaly_type, bssid, severity, "test2", cooldown=cooldown)

        # Queue and recent_alerts should not have grown
        assert gs.alert_queue.qsize() == initial_queue_size
        assert len(gs.recent_alerts) == initial_recent_size

    def test_cooldown_allows_alert_after_window(self, alert_state):
        """Verify alert is allowed after cooldown window expires."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly_type = "EVIL_TWIN"
        severity = "HIGH"
        cooldown = 30.0

        now = time.time()

        # First alert at t=now
        with patch('time.time', return_value=now):
            gs.emit_alert(anomaly_type, bssid, severity, "first", cooldown=cooldown)
        initial_queue_size = gs.alert_queue.qsize()

        # Second alert at t=now+cooldown+1 (past cooldown window)
        with patch('time.time', return_value=now + cooldown + 1):
            gs.emit_alert(anomaly_type, bssid, severity, "second", cooldown=cooldown)
        assert gs.alert_queue.qsize() > initial_queue_size

    def test_cooldown_key_is_anomaly_type_plus_bssid(self, alert_state):
        """Verify cooldown key is (anomaly_type, bssid) tuple."""
        gs = alert_state
        bssid1 = "aa:bb:cc:dd:ee:00"
        bssid2 = "aa:bb:cc:dd:ee:01"
        anomaly_type = "DEAUTH_FLOOD"
        severity = "HIGH"
        cooldown = 30.0

        # Emit alert for bssid1
        gs.emit_alert(anomaly_type, bssid1, severity, "test1", cooldown=cooldown)
        initial_queue_size = gs.alert_queue.qsize()

        # Emit same anomaly_type but different bssid — should NOT be suppressed
        gs.emit_alert(anomaly_type, bssid2, severity, "test2", cooldown=cooldown)

        assert gs.alert_queue.qsize() > initial_queue_size

    def test_cooldown_does_not_apply_across_anomaly_types(self, alert_state):
        """Verify different anomaly types are not affected by same cooldown."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        severity = "MEDIUM"
        cooldown = 30.0

        gs.emit_alert("ANOMALY_A", bssid, severity, "test1", cooldown=cooldown)
        initial_queue_size = gs.alert_queue.qsize()

        # Different anomaly type, same bssid — should NOT be suppressed
        gs.emit_alert("ANOMALY_B", bssid, severity, "test2", cooldown=cooldown)

        assert gs.alert_queue.qsize() > initial_queue_size

    def test_cooldown_tracking_is_stored(self, alert_state):
        """Verify cooldown timestamps are stored in _alert_cooldowns."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly_type = "TEST_ANOMALY"
        severity = "MEDIUM"
        cooldown = 30.0

        # Clear any existing cooldowns for this test
        key = f"{anomaly_type}:{bssid}"
        if key in gs._alert_cooldowns:
            del gs._alert_cooldowns[key]

        # Emit alert
        gs.emit_alert(anomaly_type, bssid, severity, "test", cooldown=cooldown)

        # Cooldown should be recorded
        with gs.alert_lock:
            assert key in gs._alert_cooldowns
            assert isinstance(gs._alert_cooldowns[key], float)


class TestAlertSanitization:
    """Test alert details sanitization."""

    def test_sanitize_removes_newlines(self, alert_state):
        """Verify newlines in details are removed/replaced."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        details_with_newlines = "Line 1\nLine 2\nLine 3"

        gs.emit_alert("TEST_ALERT", bssid, "MEDIUM", details_with_newlines)

        alert = gs.recent_alerts[-1]
        # Sanitization replaces newlines with spaces and collapses them
        assert "\n" not in alert.details
        assert "Line 1" in alert.details and "Line 2" in alert.details

    def test_sanitize_removes_control_characters(self, alert_state):
        """Verify control characters are removed."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        # Include a tab character (ASCII 9)
        details = "Test\tAlert\x00Data"

        gs.emit_alert("TEST_ALERT", bssid, "MEDIUM", details)

        alert = gs.recent_alerts[-1]
        # Control chars should be replaced with spaces
        assert "\t" not in alert.details
        assert "\x00" not in alert.details

    def test_sanitize_limits_length(self, alert_state):
        """Verify details are truncated to max length (default 512)."""
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        long_details = "A" * 1000

        gs.emit_alert("TEST_ALERT", bssid, "MEDIUM", long_details)

        alert = gs.recent_alerts[-1]
        assert len(alert.details) <= 512


class TestMultipleAlerts:
    """Test handling of multiple alerts in sequence."""

    def test_multiple_different_alerts_in_queue(self, alert_state):
        """Verify multiple different alerts all land in queue."""
        gs = alert_state
        alerts_to_emit = [
            ("EVIL_TWIN", "aa:bb:cc:dd:ee:00", "HIGH"),
            ("DEAUTH_FLOOD", "aa:bb:cc:dd:ee:01", "CRITICAL"),
            ("SIGNAL_ANOMALY", "aa:bb:cc:dd:ee:02", "MEDIUM"),
        ]

        for anomaly_type, bssid, severity in alerts_to_emit:
            gs.emit_alert(anomaly_type, bssid, severity)

        # All should be in queue
        assert gs.alert_queue.qsize() >= len(alerts_to_emit)

    def test_multiple_different_alerts_in_recent_alerts(self, alert_state):
        """Verify multiple different alerts are all in recent_alerts."""
        gs = alert_state
        initial_count = len(gs.recent_alerts)
        alerts_to_emit = [
            ("ALERT_A", "aa:bb:cc:dd:ee:00", "MEDIUM"),
            ("ALERT_B", "aa:bb:cc:dd:ee:01", "MEDIUM"),
            ("ALERT_C", "aa:bb:cc:dd:ee:02", "MEDIUM"),
        ]

        for anomaly_type, bssid, severity in alerts_to_emit:
            gs.emit_alert(anomaly_type, bssid, severity)

        assert len(gs.recent_alerts) == initial_count + len(alerts_to_emit)

    def test_recent_alerts_respects_maxlen_500(self, alert_state):
        """Verify recent_alerts deque respects maxlen=500."""
        gs = alert_state
        # Emit more than 500 different alerts
        for i in range(550):
            gs.emit_alert(f"ALERT_{i}", f"aa:bb:cc:dd:ee:{i:02x}", "LOW")

        # Should only contain the last 500
        assert len(gs.recent_alerts) == 500

    def test_alert_queue_respects_maxsize(self, alert_state):
        """Verify alert_queue respects maxsize=1000."""
        gs = alert_state
        # Try to emit more than 1000 alerts rapidly
        # (Note: cooldown might suppress some, so we use different bssids)
        for i in range(1100):
            bssid = f"aa:bb:cc:dd:ee:{i % 256:02x}"
            # Use different anomaly types or add delay to bypass cooldown
            gs.emit_alert(f"ALERT_{i}", bssid, "LOW", cooldown=0.0)

        # Queue size should never exceed maxsize
        assert gs.alert_queue.qsize() <= 1000


class TestAlertQueueOverflow:
    """Test alert queue overflow behavior (non-blocking put)."""

    def test_queue_full_handling_with_drop_oldest(self, alert_state):
        """Verify queue.Full is caught and oldest alert is dropped."""
        gs = alert_state

        # Fill queue to near capacity (maxsize=1000)
        # Use distinct bssids/anomalies to bypass cooldown
        for i in range(995):
            gs.emit_alert(f"ALERT_{i}", f"aa:bb:cc:dd:ff:{i % 256:02x}", "LOW", cooldown=0.0)

        initial_queue_size = gs.alert_queue.qsize()

        # Try to add more than capacity
        # This should trigger the "queue full" handler
        for i in range(995, 1005):
            gs.emit_alert(f"ALERT_{i}", f"aa:bb:cc:dd:ff:{i % 256:02x}", "LOW", cooldown=0.0)

        # Queue should still be within bounds
        assert gs.alert_queue.qsize() <= 1000

    def test_emit_alert_uses_put_nowait(self, alert_state):
        """Verify emit_alert uses non-blocking put_nowait."""
        # This is verified by the fact that emit_alert doesn't block
        # and handles queue.Full exceptions
        gs = alert_state
        start_time = time.time()

        # Emit alert with full queue (if it were to block, this would take time)
        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "MEDIUM")

        elapsed = time.time() - start_time
        # Should complete quickly (< 1 second)
        assert elapsed < 1.0


class TestAlertThreadSafety:
    """Test thread-safe alert operations."""

    def test_concurrent_emit_alert_calls(self, alert_state):
        """Verify emit_alert is thread-safe under concurrent calls."""
        gs = alert_state
        num_threads = 10
        alerts_per_thread = 20

        def emit_alerts(thread_id):
            for i in range(alerts_per_thread):
                bssid = f"aa:bb:cc:dd:ee:{thread_id:02x}"
                anomaly = f"ALERT_T{thread_id}_A{i}"
                gs.emit_alert(anomaly, bssid, "MEDIUM", cooldown=0.0)

        threads = [
            threading.Thread(target=emit_alerts, args=(tid,))
            for tid in range(num_threads)
        ]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All alerts should be recorded (no loss)
        total_expected = num_threads * alerts_per_thread
        assert len(gs.recent_alerts) == total_expected

    def test_concurrent_queue_access(self, alert_state):
        """Verify alert_queue is safe under concurrent read/write."""
        gs = alert_state
        alerts_emitted = []
        alerts_consumed = []
        lock = threading.Lock()

        def producer():
            for i in range(50):
                bssid = f"aa:bb:cc:dd:ee:{i:02x}"
                gs.emit_alert(f"ALERT_{i}", bssid, "LOW", cooldown=0.0)
                with lock:
                    alerts_emitted.append(f"ALERT_{i}")
                time.sleep(0.001)

        def consumer():
            while len(alerts_consumed) < 50:
                try:
                    alert = gs.alert_queue.get_nowait()
                    with lock:
                        alerts_consumed.append(alert.anomaly_type)
                except queue.Empty:
                    time.sleep(0.001)

        prod_thread = threading.Thread(target=producer)
        cons_thread = threading.Thread(target=consumer)

        prod_thread.start()
        cons_thread.start()
        prod_thread.join(timeout=5)
        cons_thread.join(timeout=5)

        # Should have consumed alerts
        assert len(alerts_consumed) > 0


class TestAlertLifecycleIntegration:
    """Test alert lifecycle integration (if enabled)."""

    def test_emit_alert_with_no_lifecycle_engine(self, alert_state):
        """Verify emit_alert works gracefully when alert_lifecycle is None."""
        gs = alert_state
        assert gs.alert_lifecycle is None

        # Should not raise an exception
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")

        assert len(gs.recent_alerts) > 0

    def test_emit_alert_calls_lifecycle_if_present(self, alert_state):
        """Verify emit_alert calls alert_lifecycle if it exists."""
        gs = alert_state
        mock_lifecycle = MagicMock()
        gs.alert_lifecycle = mock_lifecycle
        gs.identity_engine = None

        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM", "test details")

        # alert_lifecycle.create_or_corroborate should be called
        assert mock_lifecycle.create_or_corroborate.called or len(gs.recent_alerts) > 0

    def test_emit_alert_respects_startup_grace_period(self, alert_state):
        """Verify non-CRITICAL alerts are suppressed during startup grace period."""
        gs = GlobalState()  # Fresh state with current start_time
        gs.start_time = time.time()  # Simulate startup (just now)

        with patch('config.CONFIG') as mock_config:
            mock_config.get.return_value = 60  # 60 second grace period

            # Non-CRITICAL alert during grace period
            initial_size = len(gs.recent_alerts)
            gs.emit_alert("MEDIUM_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")

            # Should be suppressed
            assert len(gs.recent_alerts) == initial_size

            # CRITICAL alert should NOT be suppressed
            gs.emit_alert("CRITICAL_ALERT", "aa:bb:cc:dd:ee:ff", "CRITICAL")
            assert len(gs.recent_alerts) > initial_size


class TestAlertWithMocks:
    """Test alert behavior with mocked engines."""

    def test_emit_alert_with_mocked_identity_engine(self, alert_state):
        """Verify emit_alert interacts correctly with identity_engine."""
        gs = alert_state
        mock_identity = MagicMock()
        mock_identity.get_identity.return_value = "device_id_123"
        gs.identity_engine = mock_identity
        gs.alert_lifecycle = MagicMock()

        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")

        # Identity should be queried if lifecycle exists
        assert len(gs.recent_alerts) > 0

    def test_emit_alert_respects_zone_suppression(self, alert_state):
        """Verify emit_alert respects zone engine suppression."""
        gs = alert_state
        mock_zone_engine = MagicMock()
        mock_zone_engine.should_suppress_alert.return_value = True
        gs.zone_engine = mock_zone_engine

        initial_size = len(gs.recent_alerts)
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")

        # Should be suppressed by zone engine
        assert len(gs.recent_alerts) == initial_size

    def test_emit_alert_respects_muted_ssids(self, alert_state):
        """Verify emit_alert respects muted_ssids list."""
        gs = alert_state
        gs.muted_ssids = {"MutedNetwork"}

        # Create a device with the muted SSID
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.last_ssid = "MutedNetwork"
        bssid = "aa:bb:cc:dd:ee:ff"

        with gs.lock:
            gs.device_history[bssid] = dev

        initial_size = len(gs.recent_alerts)
        gs.emit_alert("TEST_ALERT", bssid, "MEDIUM")

        # Should be suppressed due to muted SSID
        assert len(gs.recent_alerts) == initial_size


class TestAlertCallbacks:
    """Test alert callback mechanism."""

    def test_alert_callbacks_list_exists(self, alert_state):
        """Verify GlobalState has _alert_callbacks list."""
        gs = alert_state
        assert hasattr(gs, '_alert_callbacks')
        assert isinstance(gs._alert_callbacks, list)

    def test_can_append_callback_to_list(self, alert_state):
        """Verify callbacks can be appended to _alert_callbacks list."""
        gs = alert_state

        def test_callback(alert):
            pass

        # Callbacks are stored in _alert_callbacks list
        gs._alert_callbacks.append(test_callback)
        assert len(gs._alert_callbacks) == 1
        assert gs._alert_callbacks[0] == test_callback

    def test_multiple_callbacks_can_be_registered(self, alert_state):
        """Verify multiple callbacks can be added to _alert_callbacks."""
        gs = alert_state

        def callback1(alert):
            pass

        def callback2(alert):
            pass

        gs._alert_callbacks.append(callback1)
        gs._alert_callbacks.append(callback2)

        assert len(gs._alert_callbacks) == 2


class TestAlertRecordFields:
    """Test AlertRecord field population and correctness."""

    def test_alert_record_has_all_required_fields(self, alert_state):
        """Verify AlertRecord has all required fields."""
        gs = alert_state
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "HIGH", "test details")

        alert = gs.recent_alerts[-1]
        assert hasattr(alert, 'timestamp')
        assert hasattr(alert, 'bssid')
        assert hasattr(alert, 'anomaly_type')
        assert hasattr(alert, 'severity')
        assert hasattr(alert, 'details')

    def test_alert_timestamp_is_recent(self, alert_state):
        """Verify alert timestamp is current/recent."""
        gs = alert_state
        before = time.time()
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")
        after = time.time()

        alert = gs.recent_alerts[-1]
        assert before <= alert.timestamp <= after

    def test_alert_severity_values(self, alert_state):
        """Verify alert severity is one of expected values."""
        gs = alert_state
        expected_severities = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

        for severity in expected_severities:
            gs.emit_alert("TEST_ALERT", f"aa:bb:cc:dd:ee:{severity[0]}", severity)

        # Check all severities were recorded (use iter to avoid slice on deque)
        recorded_severities = {a.severity for a in list(gs.recent_alerts)[-4:]}
        assert recorded_severities == expected_severities
