import time
import pytest
from collections import deque
from unittest.mock import patch, MagicMock


from models import DeviceState, BLEDevice
from state import state


@pytest.fixture(autouse=True)
def reset_ble_module_state():
    """Reset BLE module-level state before each test."""
    import rules.eval_ble as eb
    if hasattr(eb, '_ble_adv_flood_window'):
        eb._ble_adv_flood_window.clear()
    if hasattr(eb, '_ble_adv_flood_last_alert'):
        eb._ble_adv_flood_last_alert = 0.0
    yield
    if hasattr(eb, '_ble_adv_flood_window'):
        eb._ble_adv_flood_window.clear()
    if hasattr(eb, '_ble_adv_flood_last_alert'):
        eb._ble_adv_flood_last_alert = 0.0


@pytest.fixture
def dev():
    """Create a mock DeviceState."""
    now = time.time()
    return DeviceState(first_seen=now - 60, last_seen=now)


@pytest.fixture
def ble_dev():
    """Create a BLEDevice with defaults."""
    now = time.time()
    return BLEDevice(
        mac="AA:BB:CC:DD:EE:FF",
        name="TestDevice",
        rssi=-50,
        vendor="Unknown",
        first_seen=now - 60,
        last_seen=now,
        adv_type=0,
        scan_count=1,
        is_rpa=False,
        resolved_identity="",
        identity_address="",
        rpa_resolve_count=0,
        services=[],
        mfr_data={},
        distance_m=0.0,
        btrpa_managed=False,
        findmy_detected=False,
    )


class TestEvalBLERPAResolved:

    @pytest.mark.parametrize("device_type,identity,expect_trigger", [
        ("WIFI", "", False),
        ("WIFI", "John's AirPods", False),
        ("BLE", "", False),
        ("BLE", "John's AirPods", True),
    ])
    def test_rpa_resolved(self, dev, device_type, identity, expect_trigger):
        from rules.eval_ble import _eval_ble_rpa_resolved
        ctx = {"device_type": device_type, "resolved_identity": identity}
        triggered, details = _eval_ble_rpa_resolved("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert triggered == expect_trigger
        if expect_trigger:
            assert "RPA resolved" in details
            assert identity in details


class TestEvalBLERSSIAnomaly:

    @pytest.mark.parametrize("signal_hist,expect_trigger", [
        ([-60, -61, -62], False),  # Too few samples
        ([-50, -51, -50, -52, -51, -50, -51, -52], False),  # Stable
        ([-50, -60, -55, -70, -52, -68, -58, -65], False),  # Moderate variance
        ([-30, -90, -25, -95, -35, -85, -40, -90], True),  # High variance
    ])
    def test_rssi_anomaly(self, dev, signal_hist, expect_trigger):
        from rules.eval_ble import _eval_ble_rssi_anomaly
        dev.signal_history = deque(signal_hist, maxlen=200)
        ctx = {"device_type": "BLE"}
        triggered, details = _eval_ble_rssi_anomaly("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert triggered == expect_trigger
        if expect_trigger:
            assert "RSSI variance" in details

    def test_rssi_non_ble_no_trigger(self, dev):
        from rules.eval_ble import _eval_ble_rssi_anomaly
        dev.signal_history = deque([-30, -90, -25, -95, -35, -85, -40, -90], maxlen=200)
        ctx = {"device_type": "WIFI"}
        triggered, _ = _eval_ble_rssi_anomaly("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert not triggered

    def test_rssi_none_device_no_trigger(self):
        from rules.eval_ble import _eval_ble_rssi_anomaly
        triggered, _ = _eval_ble_rssi_anomaly("AA:BB:CC:DD:EE:FF", None, {"device_type": "BLE"})
        assert not triggered


class TestEvalBLEProximityAlert:

    @pytest.mark.parametrize("device_type,has_device,identity,distance,expect_trigger", [
        ("WIFI", False, "", 0.0, False),
        ("BLE", False, "", 0.0, False),
        ("BLE", True, "", 2.0, False),
        ("BLE", True, "Alice's Phone", 10.0, False),
        ("BLE", True, "Alice's Phone", 2.0, True),
        ("BLE", True, "Bob's Watch", 0.0, False),
    ])
    def test_proximity_alert(self, dev, device_type, has_device, identity, distance, expect_trigger):
        from rules.eval_ble import _eval_ble_proximity_alert
        bssid = "AA:BB:CC:DD:EE:FF"
        if has_device:
            ble_dev = BLEDevice(
                mac=bssid, name="Test", rssi=-50, vendor="Unknown",
                first_seen=time.time() - 60, last_seen=time.time(),
                adv_type=0, scan_count=1, is_rpa=False,
                resolved_identity=identity, identity_address="",
                rpa_resolve_count=0, services=[], mfr_data={},
                distance_m=distance, btrpa_managed=False, findmy_detected=False,
            )
            with state.lock:
                state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": device_type}
        triggered, details = _eval_ble_proximity_alert(bssid, dev, ctx)
        assert triggered == expect_trigger
        if expect_trigger:
            assert identity in details

    def test_proximity_custom_threshold(self, dev):
        from rules.eval_ble import _eval_ble_proximity_alert
        bssid = "AA:BB:CC:DD:EE:FF"
        ble_dev = BLEDevice(
            mac=bssid, name="Test", rssi=-50, vendor="Unknown",
            first_seen=time.time() - 60, last_seen=time.time(),
            adv_type=0, scan_count=1, is_rpa=False,
            resolved_identity="Eve's Watch", identity_address="",
            rpa_resolve_count=0, services=[], mfr_data={},
            distance_m=8.0, btrpa_managed=False, findmy_detected=False,
        )
        with state.lock:
            state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": "BLE"}
        with patch("rules.eval_ble.CONFIG") as mock_config:
            mock_config.get.side_effect = lambda key, default: 10.0 if key == "btrpa_alert_within" else default
            triggered, details = _eval_ble_proximity_alert(bssid, dev, ctx)
            assert triggered
            assert "10" in details


class TestEvalBLEWiFiCorrelation:

    @pytest.mark.parametrize("device_type,has_device,identity,expect_trigger", [
        ("WIFI", False, "", False),
        ("BLE", False, "", False),
        ("BLE", True, "", False),
        ("BLE", True, "Diana's Phone", True),
    ])
    def test_wifi_correlation(self, dev, device_type, has_device, identity, expect_trigger):
        from rules.eval_ble import _eval_ble_wifi_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        if has_device:
            ble_dev = BLEDevice(
                mac=bssid, name="Test", rssi=-50, vendor="Unknown",
                first_seen=time.time() - 60, last_seen=time.time(),
                adv_type=0, scan_count=1, is_rpa=False,
                resolved_identity=identity, identity_address="",
                rpa_resolve_count=0, services=[], mfr_data={},
                distance_m=3.0, btrpa_managed=False, findmy_detected=False,
            )
            with state.lock:
                state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": device_type}
        with patch("database.db_read") as mock_db:
            mock_db.return_value = [
                ("11:22:33:44:55:66", "EVIL_TWIN", "HIGH", "fake_ssid"),
            ] if expect_trigger else []
            triggered, details = _eval_ble_wifi_correlation(bssid, dev, ctx)
            assert triggered == expect_trigger
            if expect_trigger:
                assert identity in details

    def test_wifi_correlation_db_exception(self, dev):
        from rules.eval_ble import _eval_ble_wifi_correlation
        bssid = "AA:BB:CC:DD:EE:FF"
        ble_dev = BLEDevice(
            mac=bssid, name="Test", rssi=-50, vendor="Unknown",
            first_seen=time.time() - 60, last_seen=time.time(),
            adv_type=0, scan_count=1, is_rpa=False,
            resolved_identity="Frank's Phone", identity_address="",
            rpa_resolve_count=0, services=[], mfr_data={},
            distance_m=0.0, btrpa_managed=False, findmy_detected=False,
        )
        with state.lock:
            state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": "BLE"}
        with patch("database.db_read") as mock_db:
            mock_db.side_effect = RuntimeError("DB error")
            triggered, _ = _eval_ble_wifi_correlation(bssid, dev, ctx)
            assert not triggered


class TestEvalFindMyTracker:

    @pytest.mark.parametrize("device_type,has_device,findmy,name,expect_trigger", [
        ("WIFI", False, False, "", False),
        ("BLE", False, False, "", False),
        ("BLE", True, False, "", False),
        ("BLE", True, True, "AirTag", True),
    ])
    def test_findmy_basic(self, dev, device_type, has_device, findmy, name, expect_trigger):
        from rules.eval_ble import _eval_findmy_tracker
        bssid = "AA:BB:CC:DD:EE:FF"
        if has_device:
            ble_dev = BLEDevice(
                mac=bssid, name=name, rssi=-50, vendor="Apple",
                first_seen=time.time() - 60, last_seen=time.time(),
                adv_type=0, scan_count=10, is_rpa=False,
                resolved_identity="", identity_address="",
                rpa_resolve_count=0, services=[], mfr_data={},
                distance_m=0.0, btrpa_managed=False, findmy_detected=findmy,
            )
            with state.lock:
                state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": device_type}
        triggered, details = _eval_findmy_tracker(bssid, dev, ctx)
        assert triggered == expect_trigger
        if expect_trigger:
            assert "Apple Find My" in details or "OpenHaystack" in details

    @pytest.mark.parametrize("vendor,is_rpa,scan_count,name,expect_clone", [
        ("Apple", False, 10, "AirTag", False),
        ("Espressif", True, 1, "", True),
        ("Nordic Semiconductor", True, 2, "Unknown", True),
    ])
    def test_findmy_clone_detection(self, dev, vendor, is_rpa, scan_count, name, expect_clone):
        from rules.eval_ble import _eval_findmy_tracker
        bssid = "CC:BB:CC:DD:EE:FF" if not expect_clone else "CC:BB:CC:DD:EE:FF"
        ble_dev = BLEDevice(
            mac=bssid, name=name, rssi=-50, vendor=vendor,
            first_seen=time.time() - 60, last_seen=time.time(),
            adv_type=0, scan_count=scan_count, is_rpa=is_rpa,
            resolved_identity="", identity_address="",
            rpa_resolve_count=0, services=[], mfr_data={},
            distance_m=0.0, btrpa_managed=False, findmy_detected=True,
        )
        with state.lock:
            state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": "BLE"}
        triggered, details = _eval_findmy_tracker(bssid, dev, ctx)
        assert triggered
        if expect_clone:
            assert "OpenHaystack/DIY" in details

    @pytest.mark.parametrize("distance,expect_in_details", [
        (5.2, True),
        (0.0, False),
    ])
    def test_findmy_distance(self, dev, distance, expect_in_details):
        from rules.eval_ble import _eval_findmy_tracker
        bssid = "AA:BB:CC:DD:EE:FF"
        ble_dev = BLEDevice(
            mac=bssid, name="AirTag", rssi=-50, vendor="Apple",
            first_seen=time.time() - 60, last_seen=time.time(),
            adv_type=0, scan_count=10, is_rpa=False,
            resolved_identity="", identity_address="",
            rpa_resolve_count=0, services=[], mfr_data={},
            distance_m=distance, btrpa_managed=False, findmy_detected=True,
        )
        with state.lock:
            state.ble_devices[bssid] = ble_dev
        ctx = {"device_type": "BLE"}
        triggered, details = _eval_findmy_tracker(bssid, dev, ctx)
        assert triggered
        if expect_in_details:
            assert "m away" in details or str(distance) in details
        else:
            assert "m away" not in details


class TestEvalBehavioral:

    def test_no_engines_no_trigger(self, dev):
        from rules.eval_ble import _eval_behavioral
        ctx = {}
        triggered, _ = _eval_behavioral("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert not triggered

    def test_no_identity_engine_no_trigger(self, dev):
        from rules.eval_ble import _eval_behavioral
        with state.lock:
            state.behavioral_engine = MagicMock()
            state.identity_engine = None
        ctx = {}
        triggered, _ = _eval_behavioral("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert not triggered

    def test_identity_not_found_no_trigger(self, dev):
        from rules.eval_ble import _eval_behavioral
        mock_identity_engine = MagicMock()
        mock_identity_engine.get_identity.return_value = None
        with state.lock:
            state.behavioral_engine = MagicMock()
            state.identity_engine = mock_identity_engine
        ctx = {}
        triggered, _ = _eval_behavioral("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert not triggered

    @pytest.mark.parametrize("confidence,expect_trigger", [
        (0.3, False),
        (0.6, False),
        (0.61, True),
        (0.85, True),
    ])
    def test_behavioral_confidence(self, dev, confidence, expect_trigger):
        from rules.eval_ble import _eval_behavioral
        mock_identity = MagicMock()
        mock_identity.identity_id = "test_id"
        mock_identity_engine = MagicMock()
        mock_identity_engine.get_identity.return_value = mock_identity
        mock_behavioral_engine = MagicMock()
        mock_behavioral_engine.evaluate.return_value = [
            {"signature": "sig1", "confidence": confidence, "details": "test"}
        ]
        with state.lock:
            state.behavioral_engine = mock_behavioral_engine
            state.identity_engine = mock_identity_engine
        ctx = {}
        triggered, details = _eval_behavioral("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert triggered == expect_trigger
        if expect_trigger:
            assert "sig1" in details

    def test_behavioral_multiple_signatures(self, dev):
        from rules.eval_ble import _eval_behavioral
        mock_identity = MagicMock()
        mock_identity.identity_id = "test_id"
        mock_identity_engine = MagicMock()
        mock_identity_engine.get_identity.return_value = mock_identity
        mock_behavioral_engine = MagicMock()
        mock_behavioral_engine.evaluate.return_value = [
            {"signature": "sig_a", "confidence": 0.7, "details": "detail_a"},
            {"signature": "sig_b", "confidence": 0.9, "details": "detail_b"},
            {"signature": "sig_c", "confidence": 0.5, "details": "detail_c"},
        ]
        with state.lock:
            state.behavioral_engine = mock_behavioral_engine
            state.identity_engine = mock_identity_engine
        ctx = {}
        triggered, details = _eval_behavioral("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert triggered
        assert "sig_a" in details
        assert "sig_b" in details
        assert "sig_c" not in details

    def test_behavioral_exception_handling(self, dev):
        from rules.eval_ble import _eval_behavioral
        mock_identity_engine = MagicMock()
        mock_identity_engine.get_identity.side_effect = KeyError("Error")
        with state.lock:
            state.behavioral_engine = MagicMock()
            state.identity_engine = mock_identity_engine
        ctx = {}
        triggered, _ = _eval_behavioral("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert not triggered


class TestEvalBLEAdvFlood:

    def test_non_ble_device_no_trigger(self, dev):
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "WIFI"}
        triggered, _ = _eval_ble_adv_flood("AA:BB:CC:DD:EE:FF", dev, ctx)
        assert not triggered

    def test_below_threshold_no_trigger(self, dev):
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}
        for i in range(20):
            mac = f"AA:BB:CC:DD:EE:{i:02X}"
            triggered, _ = _eval_ble_adv_flood(mac, dev, ctx)
        assert not triggered

    def test_above_threshold_triggers(self, dev):
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}
        triggered = False
        for i in range(60):
            mac = f"AA:BB:CC:DD:EE:{i % 256:02X}"
            triggered, details = _eval_ble_adv_flood(mac, dev, ctx)
            if triggered:
                break
        assert triggered
        assert "flood" in details.lower()

    def test_window_pruning(self, dev):
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}
        now = time.time()

        for i in range(40):
            mac = f"AA:BB:CC:DD:EE:{i:02X}"
            _eval_ble_adv_flood(mac, dev, ctx)

        with patch("rules.eval_ble.time.time") as mock_time:
            mock_time.return_value = now + 15
            triggered = False
            for i in range(40, 60):
                mac = f"AA:BB:CC:DD:EE:{i:02X}"
                triggered, _ = _eval_ble_adv_flood(mac, dev, ctx)
        assert not triggered

    def test_rate_limiting(self, dev):
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}

        triggered1 = False
        for i in range(60):
            mac = f"AA:BB:CC:DD:EE:{i % 256:02X}"
            triggered1, _ = _eval_ble_adv_flood(mac, dev, ctx)
            if triggered1:
                break
        assert triggered1

        triggered2, _ = _eval_ble_adv_flood("AA:BB:CC:DD:EE:80", dev, ctx)
        assert not triggered2

    @patch("rules.eval_ble._eval_adaptive_ble_adv_flood", return_value=(False, ""))
    def test_duplicate_macs_counted_once(self, _mock_adaptive, dev):
        """Duplicate MACs shouldn't inflate the global unique-MAC counter.

        With adaptive detection disabled, sending 15 unique MACs (below
        threshold of 30) twice should NOT trigger the global flood path
        because the window de-duplicates by MAC.
        """
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}

        # Send 15 unique MACs — below global threshold of 30
        for i in range(15):
            mac = f"AA:BB:CC:DD:EE:{i:02X}"
            _eval_ble_adv_flood(mac, dev, ctx)

        # Re-send the same 15 — should NOT push unique count to 30
        triggered = False
        for i in range(15):
            mac = f"AA:BB:CC:DD:EE:{i:02X}"
            triggered, _ = _eval_ble_adv_flood(mac, dev, ctx)

        assert not triggered

    def test_generic_ble_flood_detection(self, dev):
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}

        triggered = False
        for i in range(60):
            mac = f"AA:BB:CC:DD:EE:{i % 256:02X}"
            ble_dev = BLEDevice(
                mac=mac, name="Test", rssi=-50, vendor="Unknown",
                first_seen=time.time() - 60, last_seen=time.time(),
                adv_type=0, scan_count=1, is_rpa=False,
                resolved_identity="", identity_address="",
                rpa_resolve_count=0, services=[], mfr_data={},
                distance_m=0.0, btrpa_managed=False, findmy_detected=False,
            )
            with state.lock:
                state.ble_devices[mac] = ble_dev
            triggered, details = _eval_ble_adv_flood(mac, dev, ctx)
            if triggered:
                break

        assert triggered
        assert "flood" in details.lower(), f"Expected 'flood' in details: {details}"

    @patch("rules.eval_ble._eval_adaptive_ble_adv_flood", return_value=(False, ""))
    def test_custom_threshold(self, _mock_adaptive, dev):
        """Global flood detection respects custom threshold from CONFIG.

        With adaptive disabled and threshold set to 25, the global path
        should fire once we exceed 25 unique MACs.
        """
        from rules.eval_ble import _eval_ble_adv_flood
        ctx = {"device_type": "BLE"}

        with patch("rules.eval_ble.CONFIG") as mock_config:
            mock_config.get.side_effect = lambda key, default: (
                25 if key == "ble_adv_flood_threshold"
                else (10 if key == "ble_adv_flood_window" else default)
            )

            triggered = False
            for i in range(30):
                mac = f"AA:BB:CC:DD:EE:{i:02X}"
                triggered, details = _eval_ble_adv_flood(mac, dev, ctx)
                if triggered:
                    break

            assert triggered
            assert "threshold 25" in details
