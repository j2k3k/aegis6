"""Alert pipeline integration tests."""

import time, threading, queue, pytest
from unittest.mock import patch, MagicMock
from models import AlertRecord, DeviceState
from state import GlobalState


@pytest.fixture
def alert_state():
    """Create GlobalState with startup grace period disabled."""
    gs = GlobalState()
    gs.start_time = time.time() - 1000
    return gs


class TestAlertEmissionBasics:
    """Test basic alert emission via emit_alert()."""

    @pytest.mark.parametrize("anomaly_type,severity", [
        ("EVIL_TWIN", "HIGH"),
        ("DEAUTH_FLOOD", "CRITICAL"),
        ("TEST_ALERT", "MEDIUM"),
    ])
    def test_emit_alert_creates_record(self, alert_state, anomaly_type, severity):
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        gs.emit_alert(anomaly_type, bssid, severity, "test details")

        assert len(gs.recent_alerts) > 0
        alert = gs.recent_alerts[-1]
        assert isinstance(alert, AlertRecord)
        assert alert.bssid == bssid
        assert alert.anomaly_type == anomaly_type
        assert alert.severity == severity

    def test_emit_alert_queued(self, alert_state):
        gs = alert_state
        initial = gs.alert_queue.qsize()
        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "MEDIUM", "test")
        assert gs.alert_queue.qsize() > initial
        alert = gs.alert_queue.get_nowait()
        assert isinstance(alert, AlertRecord)

    def test_queue_recent_alerts_maxlen(self, alert_state):
        gs = alert_state
        assert gs.alert_queue.maxsize == 50000
        assert gs.recent_alerts.maxlen == 500


class TestCooldownLogic:
    """Test cooldown suppression for duplicate alerts."""

    def test_cooldown_suppresses_same_alert(self, alert_state):
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly = "SIGNAL_ANOMALY"

        gs.emit_alert(anomaly, bssid, "MEDIUM", "first", cooldown=30.0)
        initial_size = gs.alert_queue.qsize()

        gs.emit_alert(anomaly, bssid, "MEDIUM", "second", cooldown=30.0)
        assert gs.alert_queue.qsize() == initial_size

    def test_cooldown_allows_after_window(self, alert_state):
        gs = alert_state
        now = time.time()

        with patch('time.time', return_value=now):
            gs.emit_alert("EVIL_TWIN", "aa:bb:cc:dd:ee:ff", "HIGH", "first", cooldown=30.0)
        initial_size = gs.alert_queue.qsize()

        with patch('time.time', return_value=now + 31):
            gs.emit_alert("EVIL_TWIN", "aa:bb:cc:dd:ee:ff", "HIGH", "second", cooldown=30.0)
        assert gs.alert_queue.qsize() > initial_size

    @pytest.mark.parametrize("bssid1,bssid2", [
        ("aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01"),
    ])
    def test_cooldown_per_bssid(self, alert_state, bssid1, bssid2):
        gs = alert_state
        gs.emit_alert("DEAUTH_FLOOD", bssid1, "HIGH", "test1", cooldown=30.0)
        initial_size = gs.alert_queue.qsize()

        gs.emit_alert("DEAUTH_FLOOD", bssid2, "HIGH", "test2", cooldown=30.0)
        assert gs.alert_queue.qsize() > initial_size

    def test_cooldown_per_anomaly(self, alert_state):
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"

        gs.emit_alert("ANOMALY_A", bssid, "MEDIUM", "test1", cooldown=30.0)
        initial_size = gs.alert_queue.qsize()

        gs.emit_alert("ANOMALY_B", bssid, "MEDIUM", "test2", cooldown=30.0)
        assert gs.alert_queue.qsize() > initial_size

    def test_cooldown_tracking_stored(self, alert_state):
        gs = alert_state
        bssid = "aa:bb:cc:dd:ee:ff"
        anomaly = "TEST_ANOMALY"
        key = f"{anomaly}:{bssid}"

        if key in gs._alert_cooldowns:
            del gs._alert_cooldowns[key]

        gs.emit_alert(anomaly, bssid, "MEDIUM", "test", cooldown=30.0)

        with gs.alert_lock:
            assert key in gs._alert_cooldowns
            assert isinstance(gs._alert_cooldowns[key], float)


class TestAlertSanitization:
    """Test alert details sanitization."""

    @pytest.mark.parametrize("details,should_contain", [
        ("Line 1\nLine 2\nLine 3", "Line 1"),
        ("Test\tAlert\x00Data", "Test"),
    ])
    def test_sanitize_removes_control_chars(self, alert_state, details, should_contain):
        gs = alert_state
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM", details)

        alert = gs.recent_alerts[-1]
        assert "\n" not in alert.details
        assert "\t" not in alert.details
        assert "\x00" not in alert.details
        assert should_contain in alert.details

    def test_sanitize_truncates_long_details(self, alert_state):
        gs = alert_state
        long_details = "A" * 1000
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM", long_details)

        alert = gs.recent_alerts[-1]
        assert len(alert.details) <= 512


class TestMultipleAlerts:
    """Test handling of multiple alerts in sequence."""

    def test_multiple_alerts_queued(self, alert_state):
        gs = alert_state
        alerts = [
            ("EVIL_TWIN", "aa:bb:cc:dd:ee:00", "HIGH"),
            ("DEAUTH_FLOOD", "aa:bb:cc:dd:ee:01", "CRITICAL"),
            ("SIGNAL_ANOMALY", "aa:bb:cc:dd:ee:02", "MEDIUM"),
        ]

        for anomaly, bssid, severity in alerts:
            gs.emit_alert(anomaly, bssid, severity)

        assert gs.alert_queue.qsize() >= len(alerts)

    def test_multiple_alerts_recent(self, alert_state):
        gs = alert_state
        initial = len(gs.recent_alerts)

        for i in range(3):
            gs.emit_alert(f"ALERT_{i}", f"aa:bb:cc:dd:ee:{i:02x}", "MEDIUM")

        assert len(gs.recent_alerts) == initial + 3

    def test_recent_alerts_respects_maxlen(self, alert_state):
        gs = alert_state
        for i in range(550):
            gs.emit_alert(f"ALERT_{i}", f"aa:bb:cc:dd:ee:{i%256:02x}", "LOW")

        assert len(gs.recent_alerts) == 500

    def test_queue_respects_maxsize(self, alert_state):
        gs = alert_state
        for i in range(1100):
            bssid = f"aa:bb:cc:dd:ee:{i%256:02x}"
            gs.emit_alert(f"ALERT_{i}", bssid, "LOW", cooldown=0.0)

        assert gs.alert_queue.qsize() <= 5000


class TestAlertThreadSafety:
    """Test thread-safe alert operations."""

    def test_concurrent_emit_alert(self, alert_state):
        gs = alert_state
        num_threads, alerts_per = 10, 20

        def emit_alerts(tid):
            for i in range(alerts_per):
                bssid = f"aa:bb:cc:dd:ee:{tid:02x}"
                gs.emit_alert(f"ALERT_T{tid}_A{i}", bssid, "MEDIUM", cooldown=0.0)

        threads = [threading.Thread(target=emit_alerts, args=(tid,)) for tid in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(gs.recent_alerts) == num_threads * alerts_per

    def test_concurrent_queue_access(self, alert_state):
        gs = alert_state
        alerts_consumed = []
        lock = threading.Lock()

        def producer():
            for i in range(50):
                gs.emit_alert(f"ALERT_{i}", f"aa:bb:cc:dd:ee:{i:02x}", "LOW", cooldown=0.0)
                time.sleep(0.001)

        def consumer():
            while len(alerts_consumed) < 50:
                try:
                    alert = gs.alert_queue.get_nowait()
                    with lock:
                        alerts_consumed.append(alert.anomaly_type)
                except queue.Empty:
                    time.sleep(0.001)

        threads = [threading.Thread(target=producer), threading.Thread(target=consumer)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        assert len(alerts_consumed) > 0


class TestAlertEngineIntegration:
    """Test alert lifecycle integration."""

    def test_emit_alert_without_lifecycle(self, alert_state):
        gs = alert_state
        assert gs.alert_lifecycle is None

        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")
        assert len(gs.recent_alerts) > 0

    def test_emit_alert_with_lifecycle(self, alert_state):
        gs = alert_state
        mock_lifecycle = MagicMock()
        gs.alert_lifecycle = mock_lifecycle

        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM", "details")
        assert len(gs.recent_alerts) > 0

    def test_startup_grace_period(self):
        gs = GlobalState()
        gs.start_time = time.time()

        initial = len(gs.recent_alerts)
        gs.emit_alert("MEDIUM_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")
        assert len(gs.recent_alerts) == initial

        gs.emit_alert("CRITICAL_ALERT", "aa:bb:cc:dd:ee:ff", "CRITICAL")
        assert len(gs.recent_alerts) > initial


class TestAlertWithMocks:
    """Test alert behavior with mocked engines."""

    def test_identity_engine_interaction(self, alert_state):
        gs = alert_state
        mock_identity = MagicMock()
        mock_identity.get_identity.return_value = "device_id_123"
        gs.identity_engine = mock_identity
        gs.alert_lifecycle = MagicMock()

        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")
        assert len(gs.recent_alerts) > 0

    def test_zone_suppression(self, alert_state):
        gs = alert_state
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.return_value = True
        gs.zone_engine = mock_zone

        initial = len(gs.recent_alerts)
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")
        assert len(gs.recent_alerts) == initial

    def test_muted_ssids_suppression(self, alert_state):
        gs = alert_state
        gs.muted_ssids = {"MutedNetwork"}

        dev = DeviceState(first_seen=0, last_seen=0)
        dev.last_ssid = "MutedNetwork"
        bssid = "aa:bb:cc:dd:ee:ff"

        with gs.lock:
            gs.device_history[bssid] = dev

        initial = len(gs.recent_alerts)
        gs.emit_alert("TEST_ALERT", bssid, "MEDIUM")
        assert len(gs.recent_alerts) == initial


class TestAlertCallbacks:
    """Test alert callback mechanism."""

    def test_callbacks_list_exists(self, alert_state):
        gs = alert_state
        assert hasattr(gs, '_alert_callbacks')
        assert isinstance(gs._alert_callbacks, list)

    def test_append_callback(self, alert_state):
        gs = alert_state

        def test_callback(alert):
            pass

        gs._alert_callbacks.append(test_callback)
        assert len(gs._alert_callbacks) == 1
        assert gs._alert_callbacks[0] == test_callback

    def test_multiple_callbacks(self, alert_state):
        gs = alert_state

        def callback1(alert):
            pass

        def callback2(alert):
            pass

        gs._alert_callbacks.append(callback1)
        gs._alert_callbacks.append(callback2)

        assert len(gs._alert_callbacks) == 2


class TestAlertRecordFields:
    """Test AlertRecord field population."""

    def test_alert_record_fields(self, alert_state):
        gs = alert_state
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "HIGH", "details")

        alert = gs.recent_alerts[-1]
        for field in ['timestamp', 'bssid', 'anomaly_type', 'severity', 'details']:
            assert hasattr(alert, field)

    def test_alert_timestamp_is_current(self, alert_state):
        gs = alert_state
        before = time.time()
        gs.emit_alert("TEST_ALERT", "aa:bb:cc:dd:ee:ff", "MEDIUM")
        after = time.time()

        alert = gs.recent_alerts[-1]
        assert before <= alert.timestamp <= after

    @pytest.mark.parametrize("severity", ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    def test_alert_severity_values(self, alert_state, severity):
        gs = alert_state
        gs.emit_alert("TEST_ALERT", f"aa:bb:cc:dd:ee:{severity[0].lower()}0", severity)

        alert = gs.recent_alerts[-1]
        assert alert.severity == severity


if __name__ == "__main__":
    pytest.main([__file__, '-v'])
