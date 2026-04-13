"""Additional BLE handler tests — covers bleak path, btrpa primary, RPA resolution, scanner loop."""

import time
import pytest
from unittest.mock import patch, MagicMock, AsyncMock

from state import state
from models import BLEDevice


@pytest.fixture(autouse=True)
def clean_state():
    with state.lock:
        state.ble_devices.clear()
        state.rpa_resolve_log.clear()
        state.btrpa_bridge = None
        state.hunt_mode = None
        state.cross_protocol_engine = None
        state.ble_cluster_engine = None
        state.ble_active = False
        state.shutdown.clear()
    yield
    with state.lock:
        state.ble_devices.clear()
        state.btrpa_bridge = None
        state.hunt_mode = None
        state.ble_active = False
        state.shutdown.clear()


# ──────────────────────────────────────────────────────────────────
#  _try_resolve_rpa — RPA bridge integration
# ──────────────────────────────────────────────────────────────────

class TestTryResolveRpa:
    def test_no_bridge_returns_all_empty(self):
        from ble_handler import _try_resolve_rpa
        state.btrpa_bridge = None
        ok, label, addr = _try_resolve_rpa("AA:BB:CC:DD:EE:01")
        assert ok is False
        assert label == ""
        assert addr == ""

    def test_bridge_present_no_rpa(self):
        from ble_handler import _try_resolve_rpa
        state.btrpa_bridge = MagicMock()
        with patch("engines.btrpa_bridge.is_rpa", return_value=False):
            ok, label, addr = _try_resolve_rpa("AA:BB:CC:DD:EE:01")
            assert ok is False

    def test_rpa_detected_no_resolve(self):
        from ble_handler import _try_resolve_rpa
        bridge = MagicMock()
        bridge.available = True
        state.btrpa_bridge = bridge
        with patch("engines.btrpa_bridge.is_rpa", return_value=True):
            with patch("ble_handler.CONFIG", {"irk_resolve_on_scan": False}):
                ok, label, addr = _try_resolve_rpa("AA:BB:CC:DD:EE:01")
                assert ok is True
                assert label == ""
                assert addr == ""

    def test_rpa_resolved_to_identity(self):
        from ble_handler import _try_resolve_rpa
        bridge = MagicMock()
        bridge.available = True
        result = MagicMock()
        result.resolved = True
        result.irk_label = "alice-phone"
        result.identity_address = "11:22:33:44:55:66"
        bridge.resolve = MagicMock(return_value=result)
        state.btrpa_bridge = bridge

        with patch("engines.btrpa_bridge.is_rpa", return_value=True):
            with patch("ble_handler.CONFIG", {"irk_resolve_on_scan": True}):
                ok, label, addr = _try_resolve_rpa("AA:BB:CC:DD:EE:01")

        assert ok is True
        assert label == "alice-phone"
        assert addr == "11:22:33:44:55:66"
        # Resolve log should have an entry
        assert len(state.rpa_resolve_log) >= 1

    def test_resolve_fails_returns_empty_label(self):
        from ble_handler import _try_resolve_rpa
        bridge = MagicMock()
        bridge.available = True
        bridge.resolve = MagicMock(return_value=None)
        state.btrpa_bridge = bridge

        with patch("engines.btrpa_bridge.is_rpa", return_value=True):
            with patch("ble_handler.CONFIG", {"irk_resolve_on_scan": True}):
                ok, label, addr = _try_resolve_rpa("AA:BB:CC:DD:EE:01")

        assert ok is True
        assert label == ""
        assert addr == ""


# ──────────────────────────────────────────────────────────────────
#  _feed_hunt_mode
# ──────────────────────────────────────────────────────────────────

class TestFeedHuntMode:
    def test_no_hunt_mode(self):
        from ble_handler import _feed_hunt_mode
        state.hunt_mode = None
        _feed_hunt_mode("AA:BB:CC:DD:EE:01", -55, 1000.0)  # no crash

    def test_hunt_inactive(self):
        from ble_handler import _feed_hunt_mode
        hm = MagicMock(active=False, target_device_type="BLE", target_mac="aa:bb:cc:dd:ee:01")
        state.hunt_mode = hm
        _feed_hunt_mode("AA:BB:CC:DD:EE:01", -55, 1000.0)
        hm.feed_rssi.assert_not_called()

    def test_non_target_mac_ignored(self):
        from ble_handler import _feed_hunt_mode
        hm = MagicMock(active=True, target_device_type="BLE", target_mac="ff:ff:ff:ff:ff:ff")
        state.hunt_mode = hm
        _feed_hunt_mode("AA:BB:CC:DD:EE:01", -55, 1000.0)
        hm.feed_rssi.assert_not_called()

    def test_target_mac_case_insensitive(self):
        from ble_handler import _feed_hunt_mode
        hm = MagicMock(active=True, target_device_type="BLE", target_mac="aa:bb:cc:dd:ee:01")
        state.hunt_mode = hm
        _feed_hunt_mode("AA:BB:CC:DD:EE:01", -55, 1000.0)
        hm.feed_rssi.assert_called_once()

    def test_feed_rssi_exception_caught(self):
        from ble_handler import _feed_hunt_mode
        hm = MagicMock(active=True, target_device_type="BLE", target_mac="aa:bb:cc:dd:ee:01")
        hm.feed_rssi = MagicMock(side_effect=RuntimeError("boom"))
        state.hunt_mode = hm
        _feed_hunt_mode("AA:BB:CC:DD:EE:01", -55, 1000.0)  # no crash


# ──────────────────────────────────────────────────────────────────
#  _try_btrpa_primary
# ──────────────────────────────────────────────────────────────────

class TestTryBtrpaPrimary:
    def test_no_bridge_returns_false(self):
        from ble_handler import _try_btrpa_primary
        state.btrpa_bridge = None
        assert _try_btrpa_primary() is False

    def test_not_primary_returns_false(self):
        from ble_handler import _try_btrpa_primary
        bridge = MagicMock()
        bridge.is_primary = False
        state.btrpa_bridge = bridge
        assert _try_btrpa_primary() is False

    def test_start_fails_returns_false(self):
        from ble_handler import _try_btrpa_primary
        bridge = MagicMock()
        bridge.is_primary = True
        bridge.live_scanner.gui_url = "http://localhost:8089"
        bridge.start_live_scanner = MagicMock(return_value=False)
        state.btrpa_bridge = bridge
        with patch("ble_handler.CONFIG", {"btrpa_gui_port": 8089}):
            result = _try_btrpa_primary()
        assert result is False

    def test_successful_primary_exits_on_shutdown(self):
        from ble_handler import _try_btrpa_primary
        bridge = MagicMock()
        bridge.is_primary = True
        bridge.live_scanner.gui_url = "http://localhost:8089"
        bridge.live_scanner.running = True
        bridge.start_live_scanner = MagicMock(return_value=True)
        state.btrpa_bridge = bridge

        # Patch the loop's sleep to also set shutdown — eliminates the
        # background thread + race window. First sleep call → shutdown.
        def _sleep_and_signal(*_args, **_kwargs):
            state.shutdown.set()

        with patch("ble_handler.CONFIG", {"btrpa_gui_port": 8089}):
            with patch("ble_handler.time.sleep", side_effect=_sleep_and_signal):
                result = _try_btrpa_primary()

        assert result is True
        bridge.stop_live_scanner.assert_called_once()


# ──────────────────────────────────────────────────────────────────
#  ble_scanner (top-level)
# ──────────────────────────────────────────────────────────────────

class TestBleScanner:
    def test_ble_disabled_returns_immediately(self):
        from ble_handler import ble_scanner
        with patch("ble_handler.CONFIG", {"ble_enabled": False}):
            ble_scanner()  # no-op

    def test_scanner_waits_while_inactive_then_exits(self):
        from ble_handler import ble_scanner
        state.ble_active = False
        # Set shutdown before invoking — scanner exits immediately on first
        # loop iteration. No background timing race needed.
        state.shutdown.set()
        try:
            with patch("ble_handler.CONFIG", {"ble_enabled": True, "ble_interface": "hci0"}):
                with patch("ble_handler.time.sleep"):  # skip real sleep
                    ble_scanner()
        finally:
            state.shutdown.clear()


# ──────────────────────────────────────────────────────────────────
#  _try_bleak_scanner — bleak integration
# ──────────────────────────────────────────────────────────────────

class TestTryBleakScanner:
    def test_returns_false_when_bleak_missing(self):
        from ble_handler import _try_bleak_scanner
        # Patch bleak import to fail
        import sys
        with patch.dict(sys.modules, {"bleak": None}):
            # The function imports inside — this is only effective if bleak is
            # genuinely absent. Skip if bleak is installed.
            try:
                import bleak  # noqa: F401
                pytest.skip("bleak is installed; cannot test ImportError path")
            except ImportError:
                assert _try_bleak_scanner() is False

    def test_bleak_scanner_one_cycle_then_shutdown(self):
        """Inject a fake BleakScanner that returns one device then triggers shutdown."""
        import sys

        # Create a fake bleak module
        fake_bleak = MagicMock()

        # Build a fake scanner result: { addr: (dev, adv) }
        fake_dev = MagicMock()
        fake_dev.name = "TestPhone"
        fake_adv = MagicMock()
        fake_adv.local_name = None
        fake_adv.rssi = -50
        fake_adv.service_uuids = []
        fake_adv.manufacturer_data = None
        fake_adv.tx_power = None

        async def _fake_discover(*args, **kwargs):
            # After first call, set shutdown so the loop exits
            state.shutdown.set()
            return {"AA:BB:CC:DD:EE:01": (fake_dev, fake_adv)}

        fake_bleak.BleakScanner.discover = _fake_discover

        with patch.dict(sys.modules, {"bleak": fake_bleak}):
            with patch("ble_handler.CONFIG", {
                "ble_scan_duration": 1, "ble_enabled": True,
                "irk_resolve_on_scan": False,
            }):
                with patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0}):
                    with patch("ble_handler.get_vendor", return_value="TestVendor"):
                        with patch("ble_handler.is_randomized_mac", return_value=False):
                            with patch("ble_handler.queue_ble"):
                                from ble_handler import _try_bleak_scanner
                                state.ble_active = True
                                result = _try_bleak_scanner()

        assert result is True
        # State should now have the device
        assert "AA:BB:CC:DD:EE:01" in state.ble_devices

    def test_bleak_updates_existing_device(self):
        """Re-observing a MAC updates existing device, increments scan_count."""
        import sys
        with state.lock:
            state.ble_devices["AA:BB:CC:DD:EE:02"] = BLEDevice(
                mac="AA:BB:CC:DD:EE:02", name="old", rssi=-70,
                vendor="old_vendor", first_seen=1000.0, last_seen=1000.0,
                scan_count=1,
            )

        fake_dev = MagicMock()
        fake_dev.name = "updated_name"
        fake_adv = MagicMock()
        fake_adv.local_name = None
        fake_adv.rssi = -55
        fake_adv.service_uuids = []
        fake_adv.manufacturer_data = {0x004C: b"\x12\x19\x00\x00"}  # Apple FindMy signature
        fake_adv.tx_power = None

        async def _fake_discover(*args, **kwargs):
            state.shutdown.set()
            return {"AA:BB:CC:DD:EE:02": (fake_dev, fake_adv)}

        fake_bleak = MagicMock()
        fake_bleak.BleakScanner.discover = _fake_discover

        with patch.dict(sys.modules, {"bleak": fake_bleak}):
            with patch("ble_handler.CONFIG", {"ble_scan_duration": 1}):
                with patch("ble_handler.get_gps", return_value={"lat": 0.0, "lon": 0.0}):
                    with patch("ble_handler.get_vendor", return_value="TestVendor"):
                        with patch("ble_handler.is_randomized_mac", return_value=False):
                            with patch("ble_handler.queue_ble"):
                                from ble_handler import _try_bleak_scanner
                                state.ble_active = True
                                _try_bleak_scanner()

        with state.lock:
            dev = state.ble_devices["AA:BB:CC:DD:EE:02"]
        assert dev.scan_count == 2  # 1 pre-existing + 1 new observation
        assert dev.rssi == -55
        assert dev.findmy_detected is True  # Apple signature parsed
