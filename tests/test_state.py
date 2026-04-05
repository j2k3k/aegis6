import time
import threading
from unittest.mock import patch, MagicMock
from collections import deque
import pytest

from models import AlertRecord


@pytest.fixture
def gs():
    from state import GlobalState
    return GlobalState()


@pytest.fixture
def gs_past_grace():
    from state import GlobalState
    gs = GlobalState()
    gs.start_time = time.time() - 100
    return gs


class TestGlobalStateInitialization:

    def test_init_all_attributes(self, gs):
        assert all(hasattr(gs, attr) for attr in
            ['lock', 'alert_lock', 'service_lock', 'shutdown', 'device_history',
             'ble_devices', 'authorized_devices', 'write_queue', 'signal_queue',
             'alert_queue', 'recent_alerts', '_alert_cooldowns', '_alert_callbacks',
             'rules_engine', 'identity_engine', 'alert_lifecycle', 'zone_engine',
             'current_channel', 'monitor_mode_active', 'ble_active', 'muted_ssids',
             'muted_ouis', 'custom_device_names'])
        assert isinstance(gs.shutdown, threading.Event)
        assert isinstance(gs.recent_alerts, deque) and gs.recent_alerts.maxlen == 500
        assert gs.rules_engine is None

    def test_multiple_instances_independent(self):
        from state import GlobalState
        gs1, gs2 = GlobalState(), GlobalState()
        gs1.muted_ssids.add("TestSSID")
        assert "TestSSID" not in gs2.muted_ssids


class TestServiceStatus:

    @pytest.mark.parametrize("service_name,status", [
        ("monitor", {"running": True}),
        ("service1", {"status": "active"}),
        ("test_svc", {"data": 42}),
    ])
    def test_set_service_status(self, gs, service_name, status):
        gs.set_service_status(service_name, status)
        assert gs.service_status[service_name] == status

    def test_set_service_status_overwrites(self, gs):
        gs.set_service_status("svc", {"v": 1})
        gs.set_service_status("svc", {"v": 2})
        assert gs.service_status["svc"]["v"] == 2

    def test_service_status_thread_safe(self, gs):
        original_lock = gs.service_lock
        called = []
        class MockLock:
            def __enter__(self):
                called.append(True)
                return original_lock.__enter__()
            def __exit__(self, *args):
                return original_lock.__exit__(*args)
        gs.service_lock = MockLock()
        gs.set_service_status("test", {})
        assert called
        gs.service_lock = original_lock
        gs.get_service_status_snapshot()

    def test_service_status_snapshot_is_copy(self, gs):
        gs.set_service_status("s1", {})
        snapshot = gs.get_service_status_snapshot()
        snapshot["s2"] = {}
        assert "s2" not in gs.service_status

    def test_concurrent_status_updates(self, gs):
        def update_status(svc_name, count):
            for i in range(count):
                gs.set_service_status(f"{svc_name}_{i}", {"v": i})
        threads = [threading.Thread(target=update_status, args=(f"svc{i}", 10)) for i in range(5)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert len(gs.get_service_status_snapshot()) >= 50


class TestEmitAlert:

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_grace_period_suppresses_non_critical(self, gs):
        gs.start_time = time.time() - 2
        gs.alert_queue = MagicMock()
        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        gs.alert_queue.put.assert_not_called()

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_grace_period_allows_critical(self, gs):
        gs.start_time = time.time() - 2
        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "CRITICAL", "test")
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 0})
    def test_no_grace_period_when_zero(self, gs):
        gs.start_time = time.time() - 0.1
        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 60})
    def test_after_grace_period_emits(self, gs):
        gs.start_time = time.time() - 70
        gs.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        assert len(gs.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    @pytest.mark.parametrize("last_ssid,should_emit", [
        ("AllowedNet", True),
        ("", True),
        ("MutedNet", False),
    ])
    def test_ssid_muting_variants(self, gs_past_grace, last_ssid, should_emit):
        gs_past_grace.muted_ssids.add("MutedNet")
        dev = MagicMock()
        dev.last_ssid = last_ssid
        gs_past_grace.device_history["aa:bb:cc:dd:ee:ff"] = dev
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        assert (len(gs_past_grace.recent_alerts) == 1) == should_emit

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_zone_suppression(self, gs_past_grace):
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.return_value = True
        gs_past_grace.zone_engine = mock_zone
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        mock_zone.should_suppress_alert.assert_called_once()
        assert len(gs_past_grace.recent_alerts) == 0

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_zone_suppression_false_allows(self, gs_past_grace):
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.return_value = False
        gs_past_grace.zone_engine = mock_zone
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        assert len(gs_past_grace.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_zone_exception_handled(self, gs_past_grace):
        mock_zone = MagicMock()
        mock_zone.should_suppress_alert.side_effect = Exception("Test error")
        gs_past_grace.zone_engine = mock_zone
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        assert len(gs_past_grace.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    @pytest.mark.parametrize("state,expect_count", [
        ("first_emit", 1),
        ("second_within_cooldown", 1),
        ("second_after_cooldown", 2),
    ])
    def test_cooldown_variants(self, gs_past_grace, state, expect_count):
        cooldown = 30.0
        now = time.time()
        with patch('time.time', return_value=now):
            gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "first", cooldown=cooldown)
        if state == "second_within_cooldown":
            with patch('time.time', return_value=now + 10):
                gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "second", cooldown=cooldown)
        elif state == "second_after_cooldown":
            with patch('time.time', return_value=now + cooldown + 1):
                gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "second", cooldown=cooldown)
        assert len(gs_past_grace.recent_alerts) == expect_count

    @patch('config.CONFIG', {'startup_grace_period': 5})
    @pytest.mark.parametrize("type1,type2,bssid1,bssid2", [
        ("A1", "A2", "aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
        ("A1", "A1", "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"),
    ])
    def test_cooldown_isolation(self, gs_past_grace, type1, type2, bssid1, bssid2):
        gs_past_grace.emit_alert(type1, bssid1, "HIGH", "first", cooldown=30)
        gs_past_grace.emit_alert(type2, bssid2, "HIGH", "second", cooldown=30)
        assert len(gs_past_grace.recent_alerts) == 2

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_alert_record_fields(self, gs_past_grace):
        before_time = time.time()
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "detail")
        after_time = time.time()
        alert = gs_past_grace.alert_queue.get(timeout=1)
        assert isinstance(alert, AlertRecord)
        assert alert.bssid == "aa:bb:cc:dd:ee:ff"
        assert alert.anomaly_type == "TEST"
        assert alert.severity == "HIGH"
        assert alert.details == "detail"
        assert before_time <= alert.timestamp <= after_time
        assert len(gs_past_grace.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_lifecycle_create_alert(self, gs_past_grace):
        mock_lifecycle = MagicMock()
        mock_identity = MagicMock()
        mock_profile = MagicMock()
        mock_profile.identity_id = "id_123"
        gs_past_grace.alert_lifecycle = mock_lifecycle
        gs_past_grace.identity_engine = mock_identity
        mock_identity.get_identity.return_value = mock_profile
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        mock_lifecycle.create_alert.assert_called_once_with("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test", "id_123")

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_lifecycle_without_identity_engine(self, gs_past_grace):
        mock_lifecycle = MagicMock()
        gs_past_grace.alert_lifecycle = mock_lifecycle
        gs_past_grace.identity_engine = None
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        mock_lifecycle.create_alert.assert_called_once_with("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test", None)

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_lifecycle_exception_handled(self, gs_past_grace):
        mock_lifecycle = MagicMock()
        mock_lifecycle.create_alert.side_effect = Exception("Lifecycle error")
        gs_past_grace.alert_lifecycle = mock_lifecycle
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        assert len(gs_past_grace.recent_alerts) == 1

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_callbacks_fired(self, gs_past_grace):
        cb1, cb2 = MagicMock(), MagicMock()
        gs_past_grace._alert_callbacks = [cb1, cb2]
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "detail")
        cb1.assert_called_once_with("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "detail")
        cb2.assert_called_once()

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_callback_exception_isolated(self, gs_past_grace):
        cb_fail = MagicMock()
        cb_fail.side_effect = Exception("Callback error")
        cb_ok = MagicMock()
        gs_past_grace._alert_callbacks = [cb_fail, cb_ok]
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH", "test")
        cb_fail.assert_called_once()
        cb_ok.assert_called_once()


class TestEmitAlertThreadSafety:

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_concurrent_different_bssids(self, gs_past_grace):
        def emit_alerts(bssid_prefix, count):
            for i in range(count):
                gs_past_grace.emit_alert(f"A_{i}", f"{bssid_prefix}:{i:02x}:ff:ff:ff:ff", "HIGH", f"d_{i}")
        threads = [threading.Thread(target=emit_alerts, args=(f"aa:bb:cc:{j:02x}", 10)) for j in range(5)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert len(gs_past_grace.recent_alerts) == 50

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_concurrent_same_bssid_different_types(self, gs_past_grace):
        def emit_rapid_alerts(count):
            for i in range(count):
                gs_past_grace.emit_alert(f"A_{i}", "aa:bb:cc:dd:ee:ff", "HIGH", f"d_{i}", cooldown=0.1)
        threads = [threading.Thread(target=emit_rapid_alerts, args=(10,)) for _ in range(3)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert len(gs_past_grace.recent_alerts) >= 10

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_concurrent_callbacks(self, gs_past_grace):
        calls = []
        calls_lock = threading.Lock()
        def callback(anomaly_type, bssid, severity, details):
            with calls_lock:
                calls.append((anomaly_type, bssid, severity))
        gs_past_grace._alert_callbacks.append(callback)
        def emit_alerts(thread_id):
            for i in range(10):
                gs_past_grace.emit_alert(f"A_{thread_id}_{i}", f"aa:bb:cc:{thread_id:02x}:{i:02x}:ff", "HIGH")
        threads = [threading.Thread(target=emit_alerts, args=(tid,)) for tid in range(3)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert len(calls) == 30


class TestRepr:

    @pytest.mark.parametrize("setup,key,expected", [
        (lambda gs: gs.device_history.update({"aa:bb:cc:dd:ee:ff": MagicMock(), "11:22:33:44:55:66": MagicMock()}), "devices=", "2"),
        (lambda gs: gs.ble_devices.update({"aa:bb:cc:dd:ee:ff": MagicMock()}), "ble=", "1"),
        (lambda gs: None, "uptime=", None),
        (lambda gs: setattr(gs, "monitor_mode_active", False), "monitor=OFF", "OFF"),
    ])
    def test_repr_contains_info(self, gs, setup, key, expected):
        setup(gs)
        repr_str = repr(gs)
        assert key in repr_str
        if expected:
            assert expected in repr_str

    def test_repr_format_valid(self, gs):
        repr_str = repr(gs)
        assert repr_str.startswith("<GlobalState") and repr_str.endswith(">")

    def test_repr_monitor_status_on(self, gs):
        gs.monitor_mode_active = True
        assert "monitor=ON" in repr(gs)

    def test_repr_all_elements(self, gs):
        gs.device_history["aa:bb:cc:dd:ee:ff"] = MagicMock()
        gs.ble_devices["11:22:33:44:55:66"] = MagicMock()
        gs.monitor_mode_active = True
        repr_str = repr(gs)
        assert all(x in repr_str for x in ["devices=", "ble=", "alerts=", "uptime=", "monitor=ON"])


class TestAlertQueueMaxlen:

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_recent_alerts_respects_maxlen(self, gs_past_grace):
        for i in range(550):
            gs_past_grace.emit_alert(f"A_{i % 100}", f"aa:bb:cc:{(i // 100) % 256:02x}:ff:ff", "HIGH")
        assert len(gs_past_grace.recent_alerts) == 500

    @patch('config.CONFIG', {'startup_grace_period': 5})
    def test_alert_queue_independent_of_deque(self, gs_past_grace):
        gs_past_grace.emit_alert("TEST", "aa:bb:cc:dd:ee:ff", "HIGH")
        queue_item = gs_past_grace.alert_queue.get(timeout=1)
        assert queue_item.bssid == "aa:bb:cc:dd:ee:ff"
        assert gs_past_grace.alert_queue.empty()
        assert len(gs_past_grace.recent_alerts) == 1


class TestModuleSingleton:

    def test_state_singleton_exists(self):
        from state import state
        assert state is not None
        assert hasattr(state, 'emit_alert')
        assert hasattr(state, 'device_history')
