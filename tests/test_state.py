"""
Comprehensive tests for state.py module.

Tests cover:
- GlobalState initialization and attributes
- Thread-safe service status operations
- Alert emission with grace period, SSID muting, zone suppression, cooldown
- Alert lifecycle integration and callbacks
- Thread safety for concurrent alert operations
- __repr__ format and content
"""

import time
import threading
import pytest
from unittest.mock import patch, MagicMock, call
from queue import Queue
from collections import deque

# Import locally since state.py creates singleton at module level
from models import AlertRecord, DeviceState, BLEDevice


class TestGlobalStateInitialization:
    """Test GlobalState.__init__ and attribute setup."""

    def test_init_creates_all_synchronization_locks(self):
        """Verify all required locks are initialized."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'lock')
        assert hasattr(gs, 'alert_lock')
        assert hasattr(gs, 'service_lock')
        assert hasattr(gs, 'shutdown')
        assert hasattr(gs, 'start_time')
        assert gs.lock is not None
        assert gs.alert_lock is not None
        assert gs.service_lock is not None
        assert isinstance(gs.shutdown, threading.Event)
        assert isinstance(gs.start_time, float)

    def test_init_creates_device_tracking_structures(self):
        """Verify device tracking dictionaries are initialized."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'device_history')
        assert isinstance(gs.device_history, dict)
        assert len(gs.device_history) == 0
        assert hasattr(gs, 'ble_devices')
        assert isinstance(gs.ble_devices, dict)
        assert hasattr(gs, 'authorized_devices')
        assert isinstance(gs.authorized_devices, set)

    def test_init_creates_queues(self):
        """Verify queues are initialized."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'write_queue')
        assert isinstance(gs.write_queue, Queue)
        assert hasattr(gs, 'signal_queue')
        assert isinstance(gs.signal_queue, Queue)
        assert hasattr(gs, 'alert_queue')
        assert isinstance(gs.alert_queue, Queue)

    def test_init_creates_alert_system(self):
        """Verify alert system structures are initialized."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'recent_alerts')
        assert isinstance(gs.recent_alerts, deque)
        assert gs.recent_alerts.maxlen == 500
        assert hasattr(gs, '_alert_cooldowns')
        assert isinstance(gs._alert_cooldowns, dict)
        assert hasattr(gs, '_alert_callbacks')
        assert isinstance(gs._alert_callbacks, list)

    def test_init_creates_engine_references(self):
        """Verify engine references are initialized to None."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'rules_engine')
        assert gs.rules_engine is None
        assert hasattr(gs, 'identity_engine')
        assert gs.identity_engine is None
        assert hasattr(gs, 'alert_lifecycle')
        assert gs.alert_lifecycle is None
        assert hasattr(gs, 'zone_engine')
        assert gs.zone_engine is None

    def test_init_creates_sensor_state(self):
        """Verify sensor state is initialized."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'current_channel')
        assert isinstance(gs.current_channel, int)
        assert hasattr(gs, 'monitor_mode_active')
        assert gs.monitor_mode_active is False
        assert hasattr(gs, 'ble_active')
        assert gs.ble_active is False

    def test_init_creates_muted_ssids_and_ouis(self):
        """Verify user preference structures are initialized."""
        from state import GlobalState
        gs = GlobalState()

        assert hasattr(gs, 'muted_ssids')
        assert isinstance(gs.muted_ssids, set)
        assert hasattr(gs, 'muted_ouis')
        assert isinstance(gs.muted_ouis, set)
        assert hasattr(gs, 'custom_device_names')
        assert isinstance(gs.custom_device_names, dict)

    def test_multiple_instances_are_independent(self):
        """Verify independent GlobalState instances don't share mutable state."""
        from state import GlobalState
        gs1 = GlobalState()
        gs2 = GlobalState()

        gs1.muted_ssids.add("TestSSID1")
        assert "TestSSID1" in gs1.muted_ssids
        assert "TestSSID1" not in gs2.muted_ssids


class TestServiceStatus:
    """Test set_service_status and get_service_status_snapshot."""

    def test_set_service_status_updates_status(self):
        """Verify set_service_status updates service_status dict."""
        from state import GlobalState
        gs = GlobalState()

        status = {"running": True, "uptime": 3600}
        gs.set_service_status("monitor", status)

        assert "monitor" in gs.service_status
        assert gs.service_status["monitor"] == status

    def test_set_service_status_overwrites_previous(self):
        """Verify set_service_status overwrites previous value."""
        from state import GlobalState
        gs = GlobalState()

        gs.set_service_status("service1", {"status": "active"})
        gs.set_service_status("service1", {"status": "inactive"})

        assert gs.service_status["service1"]["status"] == "inactive"

    def test_set_service_status_thread_safe(self):
        """Verify set_service_status uses service_lock."""
        from state import GlobalState
        gs = GlobalState()

        # Mock the lock to verify it's used
        original_lock = gs.service_lock
        lock_acquired = []

        class MockLock:
            def __enter__(self):
                lock_acquired.append(True)
                return original_lock.__enter__()

            def __exit__(self, *args):
                return original_lock.__exit__(*args)

        gs.service_lock = MockLock()
        gs.set_service_status("test", {"data": "value"})

        assert len(lock_acquired) > 0

    def test_get_service_status_snapshot_returns_dict(self):
        """Verify get_service_status_snapshot returns dict copy."""
        from state import GlobalState
        gs = GlobalState()

        gs.set_service_status("service1", {"status": "running"})
        gs.set_service_status("service2", {"status": "stopped"})

        snapshot = gs.get_service_status_snapshot()

        assert isinstance(snapshot, dict)
        assert "service1" in snapshot
        assert "service2" in snapshot

    def test_get_service_status_snapshot_is_copy(self):
        """Verify snapshot is independent copy (dict level), not reference."""
        from state import GlobalState
        gs = GlobalState()

        gs.set_service_status("service1", {"status": "running"})
        snapshot = gs.get_service_status_snapshot()

        # Modify snapshot dict to add new key
        snapshot["service2"] = {"status": "new"}

        # Original should not have service2
        assert "service2" not in gs.service_status

    def test_get_service_status_snapshot_thread_safe(self):
        """Verify get_service_status_snapshot uses service_lock."""
        from state import GlobalState
        gs = GlobalState()

        original_lock = gs.service_lock
        lock_acquired = []

        class MockLock:
            def __enter__(self):
                lock_acquired.append(True)
                return original_lock.__enter__()

            def __exit__(self, *args):
                return original_lock.__exit__(*args)

        gs.service_lock = MockLock()
        gs.get_service_status_snapshot()

        assert len(lock_acquired) > 0

    def test_multiple_concurrent_status_updates(self):
        """Verify thread-safe concurrent status updates."""
        from state import GlobalState
        gs = GlobalState()

        def update_status(service_name, count):
            for i in range(count):
                gs.set_service_status(f"{service_name}_{i}", {"value": i})

        threads = [
            threading.Thread(target=update_status, args=(f"svc{i}", 10))
            for i in range(5)
        ]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        snapshot = gs.get_service_status_snapshot()
        assert len(snapshot) >= 50  # At least 50 services added


class TestEmitAlert:
    """Test emit_alert method with all suppression mechanisms."""

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_during_grace_period_suppresses_non_critical(self):
        """Verify non-CRITICAL alerts suppressed during startup grace period."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 2  # 2 seconds ago (within 5s grace)

        # Mock alert_queue to verify no put occurs
        gs.alert_queue = MagicMock()

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test detail")

        # Should not add to queue
        gs.alert_queue.put.assert_not_called()

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_grace_period_allows_critical(self):
        """Verify CRITICAL alerts always emit, even during grace period."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 2  # Within grace period

        gs.emit_alert("CRITICAL_ANOMALY", "aa:bb:cc:dd:ee:ff", "CRITICAL", "critical detail")

        # Alert should be in queue and recent_alerts
        assert len(gs.recent_alerts) == 1
        assert gs.recent_alerts[0].severity == "CRITICAL"

    @patch('config.CONFIG', {'startup_grace_period': 0})
    def test_emit_alert_no_grace_period_when_zero(self):
        """Verify grace period suppression disabled when configured to 0."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 0.1  # Just started

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Should emit despite early startup
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 60})
    def test_emit_alert_after_grace_period_emits(self):
        """Verify alerts emit after grace period expires."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 70  # 70 seconds ago (past 60s grace)

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Should be emitted
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_ssid_muting_suppresses(self):
        """Verify SSID-based muting suppresses alerts."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100  # Past grace period

        # Add muted SSID
        gs.muted_ssids.add("MutedNet")

        # Create device with muted SSID
        dev = MagicMock()
        dev.last_ssid = "MutedNet"
        gs.device_history["aa:bb:cc:dd:ee:ff"] = dev

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Should not emit
        assert len(gs.recent_alerts) == 0

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_ssid_muting_does_not_suppress_non_muted(self):
        """Verify non-muted SSIDs pass through SSID filter."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Add muted SSID
        gs.muted_ssids.add("MutedNet")

        # Device with different SSID
        dev = MagicMock()
        dev.last_ssid = "AllowedNet"
        gs.device_history["aa:bb:cc:dd:ee:ff"] = dev

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Should emit
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_ssid_muting_device_without_ssid(self):
        """Verify device without SSID is not muted."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.muted_ssids.add("MutedNet")

        # Device without last_ssid attribute
        dev = MagicMock()
        dev.last_ssid = ""
        gs.device_history["aa:bb:cc:dd:ee:ff"] = dev

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Should emit (no SSID to mute)
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_zone_suppression_delegate(self):
        """Verify zone_engine.should_suppress_alert delegation."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Mock zone_engine
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.return_value = True
        gs.zone_engine = mock_zone

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Verify zone_engine was called
        mock_zone.should_suppress_alert.assert_called_once_with(
            "aa:bb:cc:dd:ee:ff", "TEST_ANOMALY"
        )

        # Alert should be suppressed
        assert len(gs.recent_alerts) == 0

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_zone_suppression_does_not_suppress_on_false(self):
        """Verify zone_engine returning False allows alert."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Mock zone_engine that doesn't suppress
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.return_value = False
        gs.zone_engine = mock_zone

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Alert should be emitted
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_zone_suppression_exception_handling(self):
        """Verify zone_engine exceptions are caught and logged."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Mock zone_engine that raises exception
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.side_effect = Exception("Test error")
        gs.zone_engine = mock_zone

        # Should not raise, should emit alert
        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_cooldown_suppression_first_alert(self):
        """Verify first alert for anomaly+bssid is not suppressed by cooldown."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "first")

        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_cooldown_suppression_within_cooldown(self):
        """Verify duplicate alerts within cooldown are suppressed."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "first", cooldown=30)
        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "second", cooldown=30)

        # Second should be suppressed by cooldown
        assert len(gs.recent_alerts) == 1
        assert gs.recent_alerts[0].details == "first"

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_cooldown_after_expiry(self):
        """Verify alerts emit after cooldown expires."""
        from state import GlobalState
        gs = GlobalState()
        now = time.time()
        gs.start_time = now - 100

        cooldown = 30.0
        with patch('time.time', return_value=now):
            gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "first", cooldown=cooldown)
        with patch('time.time', return_value=now + cooldown + 1):
            gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "second", cooldown=cooldown)

        # Second should be emitted after cooldown
        assert len(gs.recent_alerts) == 2

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_different_anomaly_types_not_cooled_together(self):
        """Verify cooldown is per anomaly_type+bssid, not global."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.emit_alert("ANOMALY_1", "aa:bb:cc:dd:ee:ff", "HIGH", "first", cooldown=30)
        gs.emit_alert("ANOMALY_2", "aa:bb:cc:dd:ee:ff", "HIGH", "second", cooldown=30)

        # Different anomaly types should both emit
        assert len(gs.recent_alerts) == 2

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_different_bssids_not_cooled_together(self):
        """Verify cooldown is per bssid, not shared across devices."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "first", cooldown=30)
        gs.emit_alert("TEST_ANOMALY", "11:22:33:44:55:66", "HIGH", "second", cooldown=30)

        # Different BSSIDs should both emit
        assert len(gs.recent_alerts) == 2

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_adds_to_queue_and_deque(self):
        """Verify alert is added to both alert_queue and recent_alerts."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test detail")

        # Check queue
        assert not gs.alert_queue.empty()
        alert = gs.alert_queue.get(timeout=1)
        assert isinstance(alert, AlertRecord)
        assert alert.bssid == "aa:bb:cc:dd:ee:ff"
        assert alert.anomaly_type == "TEST_ANOMALY"
        assert alert.severity == "HIGH"
        assert alert.details == "test detail"

        # Check recent_alerts
        assert len(gs.recent_alerts) == 1
        assert gs.recent_alerts[0].bssid == "aa:bb:cc:dd:ee:ff"

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_fires_lifecycle(self):
        """Verify alert_lifecycle.create_alert is called."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Mock alert_lifecycle and identity_engine
        mock_lifecycle = MagicMock()
        mock_identity = MagicMock()
        mock_profile = MagicMock()
        mock_profile.identity_id = "id_123"

        gs.alert_lifecycle = mock_lifecycle
        gs.identity_engine = mock_identity
        mock_identity.get_identity.return_value = mock_profile

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Verify lifecycle.create_alert was called with correct args
        mock_lifecycle.create_alert.assert_called_once_with(
            "TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test", "id_123"
        )

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_lifecycle_without_identity_engine(self):
        """Verify alert_lifecycle works without identity_engine."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Mock alert_lifecycle, no identity_engine
        mock_lifecycle = MagicMock()
        gs.alert_lifecycle = mock_lifecycle
        gs.identity_engine = None

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Verify lifecycle.create_alert was called with None identity_id
        mock_lifecycle.create_alert.assert_called_once_with(
            "TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test", None
        )

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_lifecycle_exception_handling(self):
        """Verify alert_lifecycle exceptions don't prevent alert emission."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Mock alert_lifecycle that raises
        mock_lifecycle = MagicMock()
        mock_lifecycle.create_alert.side_effect = Exception("Lifecycle error")
        gs.alert_lifecycle = mock_lifecycle

        # Should not raise
        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Alert should still be in recent_alerts
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_fires_callbacks(self):
        """Verify registered callbacks are called."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Register callback
        callback = MagicMock()
        gs._alert_callbacks.append(callback)

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test detail")

        # Verify callback was called with correct args
        callback.assert_called_once_with("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test detail")

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_fires_multiple_callbacks(self):
        """Verify multiple callbacks all receive notification."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Register multiple callbacks
        cb1 = MagicMock()
        cb2 = MagicMock()
        cb3 = MagicMock()
        gs._alert_callbacks = [cb1, cb2, cb3]

        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # All callbacks should be called
        cb1.assert_called_once()
        cb2.assert_called_once()
        cb3.assert_called_once()

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_callback_exception_does_not_prevent_others(self):
        """Verify one callback exception doesn't prevent other callbacks."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Register callbacks, first one fails
        cb_fail = MagicMock()
        cb_fail.side_effect = Exception("Callback error")
        cb_ok = MagicMock()

        gs._alert_callbacks = [cb_fail, cb_ok]

        # Should not raise
        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test")

        # Both should be called despite first failing
        cb_fail.assert_called_once()
        cb_ok.assert_called_once()

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_alert_record_fields(self):
        """Verify AlertRecord contains all expected fields."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        before_time = time.time()
        gs.emit_alert("TEST_ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH", "test detail")
        after_time = time.time()

        alert = gs.recent_alerts[0]
        assert alert.bssid == "aa:bb:cc:dd:ee:ff"
        assert alert.anomaly_type == "TEST_ANOMALY"
        assert alert.severity == "HIGH"
        assert alert.details == "test detail"
        assert before_time <= alert.timestamp <= after_time


class TestEmitAlertThreadSafety:
    """Test thread safety of emit_alert with concurrent calls."""

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_concurrent_different_bssids(self):
        """Verify concurrent emits from different threads are thread-safe."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        def emit_alerts(bssid_prefix, count):
            for i in range(count):
                gs.emit_alert(
                    f"ANOMALY_{i}",
                    f"{bssid_prefix}:{i:02x}:ff:ff:ff:ff",
                    "HIGH",
                    f"detail_{i}"
                )

        threads = [
            threading.Thread(target=emit_alerts, args=(f"aa:bb:cc:{j:02x}", 10))
            for j in range(5)
        ]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Verify all alerts were recorded
        assert len(gs.recent_alerts) == 50

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_concurrent_same_bssid_different_types(self):
        """Verify cooldown is correctly applied with concurrent emits."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        def emit_rapid_alerts(count):
            for i in range(count):
                gs.emit_alert(
                    f"ANOMALY_{i}",
                    "aa:bb:cc:dd:ee:ff",
                    "HIGH",
                    f"detail_{i}",
                    cooldown=0.1
                )

        threads = [threading.Thread(target=emit_rapid_alerts, args=(10,)) for _ in range(3)]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Should have multiple alerts (different anomaly types)
        assert len(gs.recent_alerts) >= 10

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_emit_alert_concurrent_callbacks(self):
        """Verify callbacks are thread-safe with concurrent emits."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        calls = []
        calls_lock = threading.Lock()

        def callback(anomaly_type, bssid, severity, details):
            with calls_lock:
                calls.append((anomaly_type, bssid, severity))

        gs._alert_callbacks.append(callback)

        def emit_alerts(thread_id):
            for i in range(10):
                # Use unique anomaly+bssid to avoid cooldown
                gs.emit_alert(
                    f"ANOMALY_{thread_id}_{i}",
                    f"aa:bb:cc:{thread_id:02x}:{i:02x}:ff",
                    "HIGH"
                )

        threads = [threading.Thread(target=emit_alerts, args=(tid,)) for tid in range(3)]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All alerts should have triggered callback
        assert len(calls) == 30


class TestRepr:
    """Test __repr__ format and content."""

    def test_repr_contains_device_count(self):
        """Verify __repr__ includes device count."""
        from state import GlobalState
        gs = GlobalState()

        # Add some devices
        gs.device_history["aa:bb:cc:dd:ee:ff"] = MagicMock()
        gs.device_history["11:22:33:44:55:66"] = MagicMock()

        repr_str = repr(gs)

        assert "devices=" in repr_str
        assert "2" in repr_str

    def test_repr_contains_ble_count(self):
        """Verify __repr__ includes BLE device count."""
        from state import GlobalState
        gs = GlobalState()

        # Add BLE devices
        gs.ble_devices["aa:bb:cc:dd:ee:ff"] = MagicMock()

        repr_str = repr(gs)

        assert "ble=" in repr_str
        assert "1" in repr_str

    def test_repr_contains_alert_count(self):
        """Verify __repr__ includes recent alert count."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 300

        # Add alerts
        gs.emit_alert("ANOMALY", "aa:bb:cc:dd:ee:ff", "HIGH")
        gs.emit_alert("ANOMALY2", "11:22:33:44:55:66", "HIGH")

        repr_str = repr(gs)

        assert "alerts=" in repr_str
        assert "2" in repr_str

    def test_repr_contains_uptime(self):
        """Verify __repr__ includes uptime."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 3600  # 1 hour ago

        repr_str = repr(gs)

        assert "uptime=" in repr_str
        assert "s" in repr_str

    def test_repr_contains_monitor_status(self):
        """Verify __repr__ includes monitor mode status."""
        from state import GlobalState
        gs = GlobalState()

        gs.monitor_mode_active = False
        repr_str = repr(gs)
        assert "monitor=OFF" in repr_str

        gs.monitor_mode_active = True
        repr_str = repr(gs)
        assert "monitor=ON" in repr_str

    def test_repr_format_is_valid(self):
        """Verify __repr__ returns valid string representation."""
        from state import GlobalState
        gs = GlobalState()

        repr_str = repr(gs)

        assert isinstance(repr_str, str)
        assert repr_str.startswith("<GlobalState")
        assert repr_str.endswith(">")

    def test_repr_contains_all_elements(self):
        """Verify __repr__ contains all expected elements."""
        from state import GlobalState
        gs = GlobalState()

        gs.device_history["aa:bb:cc:dd:ee:ff"] = MagicMock()
        gs.ble_devices["11:22:33:44:55:66"] = MagicMock()
        gs.monitor_mode_active = True

        repr_str = repr(gs)

        assert "devices=" in repr_str
        assert "ble=" in repr_str
        assert "alerts=" in repr_str
        assert "uptime=" in repr_str
        assert "monitor=ON" in repr_str


class TestAlertQueueMaxlen:
    """Test alert queue and deque behavior with maxlen."""

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_recent_alerts_respects_maxlen(self):
        """Verify recent_alerts deque enforces maxlen=500."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        # Add 550 alerts (exceeds maxlen of 500)
        for i in range(550):
            gs.emit_alert(
                f"ANOMALY_{i % 100}",
                f"aa:bb:cc:{(i // 100) % 256:02x}:ff:ff",
                "HIGH"
            )

        # Should only keep 500
        assert len(gs.recent_alerts) == 500

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_alert_queue_independent_of_deque(self):
        """Verify alert_queue and recent_alerts maintain separate storage."""
        from state import GlobalState
        gs = GlobalState()
        gs.start_time = time.time() - 100

        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH")

        # Check queue
        queue_item = gs.alert_queue.get(timeout=1)
        assert queue_item.bssid == "aa:bb:cc:dd:ee:ff"

        # Queue should be empty now
        assert gs.alert_queue.empty()

        # Recent_alerts should still have the item
        assert len(gs.recent_alerts) == 1


class TestModuleSingleton:
    """Test the module-level state singleton."""

    def test_state_singleton_exists(self):
        """Verify module-level state singleton is created."""
        # Import the module-level state
        from state import state

        assert state is not None
        assert hasattr(state, 'emit_alert')
        assert hasattr(state, 'device_history')
