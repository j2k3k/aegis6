"""
Tests for btrpa-scan integration improvements:
  - IRK import (wireshark, hci, json, plain, auto-detect)
  - BLE proximity alert rule
  - BLE/WiFi cross-correlation rule
  - SSE emitter registration
"""
import json
import time
import unittest
from unittest.mock import patch, MagicMock

from btrpa_bridge import BtrpaBridge, IRKEntry


# ── IRK Import Tests ─────────────────────────────────────────────

class TestIRKImport(unittest.TestCase):
    """Test BtrpaBridge.import_irks() across all formats."""

    def setUp(self):
        with patch.object(BtrpaBridge, '_load'):
            self.bridge = BtrpaBridge.__new__(BtrpaBridge)
            self.bridge.irks = {}
            self.bridge._irk_file = "/tmp/test_irks.json"
            self.bridge._lock = __import__('threading').Lock()
            self.bridge.available = False
            self.bridge.live_scanner = MagicMock()

    def _mock_save(self):
        """Prevent disk writes."""
        self.bridge._save = MagicMock()

    def test_import_json_single(self):
        self._mock_save()
        data = json.dumps([{"irk": "a" * 32, "label": "TestDevice"}])
        results = self.bridge.import_irks(data, "json")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "added")

    def test_import_json_multiple(self):
        self._mock_save()
        entries = [
            {"irk": "a" * 32, "label": "Dev1"},
            {"irk": "b" * 32, "label": "Dev2"},
            {"irk": "invalid", "label": "Bad"},
        ]
        results = self.bridge.import_irks(json.dumps(entries), "json")
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["status"], "added")
        self.assertEqual(results[1]["status"], "added")
        self.assertEqual(results[2]["status"], "invalid")

    def test_import_json_duplicate(self):
        self._mock_save()
        self.bridge.irks["a" * 32] = IRKEntry(irk_hex="a" * 32, label="Existing")
        data = json.dumps([{"irk": "a" * 32, "label": "Dup"}])
        results = self.bridge.import_irks(data, "json")
        self.assertEqual(results[0]["status"], "exists")

    def test_import_wireshark(self):
        self._mock_save()
        data = (
            '"address","irk"\n'
            '"AA:BB:CC:DD:EE:FF","' + "c" * 32 + '"\n'
            '"11:22:33:44:55:66","' + "d" * 32 + '"\n'
        )
        results = self.bridge.import_irks(data, "wireshark")
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["status"] == "added" for r in results))

    def test_import_hci(self):
        self._mock_save()
        data = (
            "Device: AA:BB:CC:DD:EE:FF\n"
            f"  IRK: {'e' * 32}\n"
            "Device: 11:22:33:44:55:66\n"
            f"  IRK: {'f' * 32}\n"
        )
        results = self.bridge.import_irks(data, "hci")
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["status"] == "added" for r in results))

    def test_import_plain(self):
        self._mock_save()
        data = f"{'a' * 32}\n{'b' * 32}\n# comment\nbad\n"
        results = self.bridge.import_irks(data, "plain")
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["status"], "added")
        self.assertEqual(results[1]["status"], "added")
        self.assertEqual(results[2]["status"], "invalid")

    def test_import_invalid_json(self):
        self._mock_save()
        results = self.bridge.import_irks("not json {", "json")
        self.assertEqual(results[0]["status"], "invalid")

    def test_auto_detect_json(self):
        fmt = BtrpaBridge._detect_irk_format('[{"irk": "abc"}]')
        self.assertEqual(fmt, "json")

    def test_auto_detect_hci(self):
        fmt = BtrpaBridge._detect_irk_format("Device info\n  IRK: abc123\n")
        self.assertEqual(fmt, "hci")

    def test_auto_detect_wireshark(self):
        fmt = BtrpaBridge._detect_irk_format('"address","irk"\n"AA:BB",""')
        self.assertEqual(fmt, "wireshark")

    def test_auto_detect_plain(self):
        fmt = BtrpaBridge._detect_irk_format("aabbccdd" * 4)
        self.assertEqual(fmt, "plain")


# ── BLE Rule Tests ───────────────────────────────────────────────

class TestBLEProximityAlert(unittest.TestCase):
    """Test _eval_ble_proximity_alert rule."""

    @patch('rules.eval_ble.state')
    @patch('rules.eval_ble.CONFIG', {"btrpa_alert_within": 5.0})
    def test_fires_when_close(self, mock_state):
        from rules.eval_ble import _eval_ble_proximity_alert

        ble_dev = MagicMock()
        ble_dev.resolved_identity = "Alice-iPhone"
        ble_dev.distance_m = 2.5

        mock_state.lock = MagicMock()
        mock_state.ble_devices = {"AA:BB:CC:DD:EE:FF": ble_dev}

        fired, details = _eval_ble_proximity_alert(
            "AA:BB:CC:DD:EE:FF", None,
            {"device_type": "BLE"}
        )
        self.assertTrue(fired)
        self.assertIn("Alice-iPhone", details)
        self.assertIn("2.5m", details)

    @patch('rules.eval_ble.state')
    @patch('rules.eval_ble.CONFIG', {"btrpa_alert_within": 5.0})
    def test_no_fire_when_far(self, mock_state):
        from rules.eval_ble import _eval_ble_proximity_alert

        ble_dev = MagicMock()
        ble_dev.resolved_identity = "Bob-Phone"
        ble_dev.distance_m = 15.0

        mock_state.lock = MagicMock()
        mock_state.ble_devices = {"AA:BB:CC:DD:EE:FF": ble_dev}

        fired, _ = _eval_ble_proximity_alert(
            "AA:BB:CC:DD:EE:FF", None,
            {"device_type": "BLE"}
        )
        self.assertFalse(fired)

    @patch('rules.eval_ble.state')
    @patch('rules.eval_ble.CONFIG', {"btrpa_alert_within": 5.0})
    def test_no_fire_wifi(self, mock_state):
        from rules.eval_ble import _eval_ble_proximity_alert
        fired, _ = _eval_ble_proximity_alert("AA:BB:CC:DD:EE:FF", None, {"device_type": "WIFI"})
        self.assertFalse(fired)

    @patch('rules.eval_ble.state')
    @patch('rules.eval_ble.CONFIG', {"btrpa_alert_within": 5.0})
    def test_no_fire_unresolved(self, mock_state):
        from rules.eval_ble import _eval_ble_proximity_alert

        ble_dev = MagicMock()
        ble_dev.resolved_identity = ""
        ble_dev.distance_m = 1.0

        mock_state.lock = MagicMock()
        mock_state.ble_devices = {"AA:BB:CC:DD:EE:FF": ble_dev}

        fired, _ = _eval_ble_proximity_alert(
            "AA:BB:CC:DD:EE:FF", None, {"device_type": "BLE"})
        self.assertFalse(fired)


class TestBLEWiFiCorrelation(unittest.TestCase):
    """Test _eval_ble_wifi_correlation rule."""

    @patch('rules.eval_ble.state')
    def test_fires_with_active_threat(self, mock_state):
        from rules.eval_ble import _eval_ble_wifi_correlation

        ble_dev = MagicMock()
        ble_dev.resolved_identity = "Alice-iPhone"
        ble_dev.distance_m = 3.0

        mock_state.lock = MagicMock()
        mock_state.ble_devices = {"AA:BB:CC:DD:EE:FF": ble_dev}

        now = time.time()
        mock_rows = [(
            "11:22:33:44:55:66", "EVIL_TWIN", "CRITICAL",
            "Same SSID from different BSSID"
        )]

        with patch('database.db_read', return_value=mock_rows):
            fired, details = _eval_ble_wifi_correlation(
                "AA:BB:CC:DD:EE:FF", None, {"device_type": "BLE"})
            self.assertTrue(fired)
            self.assertIn("Alice-iPhone", details)
            self.assertIn("EVIL_TWIN", details)

    @patch('rules.eval_ble.state')
    def test_no_fire_no_threats(self, mock_state):
        from rules.eval_ble import _eval_ble_wifi_correlation

        ble_dev = MagicMock()
        ble_dev.resolved_identity = "Alice-iPhone"
        ble_dev.distance_m = 3.0

        mock_state.lock = MagicMock()
        mock_state.ble_devices = {"AA:BB:CC:DD:EE:FF": ble_dev}

        with patch('database.db_read', return_value=[]):
            fired, _ = _eval_ble_wifi_correlation(
                "AA:BB:CC:DD:EE:FF", None, {"device_type": "BLE"})
            self.assertFalse(fired)


# ── SSE Event Registration Tests ─────────────────────────────────

class TestSSEEmitters(unittest.TestCase):
    """Verify new SSE emitters are properly registered."""

    def test_btrpa_live_interval_registered(self):
        from web.events import INTERVALS
        self.assertIn("btrpa_live", INTERVALS)
        self.assertEqual(INTERVALS["btrpa_live"], 3.0)

    def test_rpa_resolutions_interval_registered(self):
        from web.events import INTERVALS
        self.assertIn("rpa_resolutions", INTERVALS)
        self.assertEqual(INTERVALS["rpa_resolutions"], 10.0)


if __name__ == "__main__":
    unittest.main()
