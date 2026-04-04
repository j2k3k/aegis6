"""
Tests for unified search — routes_core.api_unified_search and CommandPalette query detection.
"""

import re
import time
import unittest
from unittest.mock import patch, MagicMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ═══════════════════════════════════════════════════════════════════
#  Query type auto-detection (regex tests)
# ═══════════════════════════════════════════════════════════════════

# Replicate the regexes from routes_core.py
_MAC_PARTIAL_RE = re.compile(r'^([0-9a-f]{2}[:\-]){1,5}[0-9a-f]{0,2}$', re.IGNORECASE)
_ALERT_CODE_RE = re.compile(r'^[A-Z][A-Z_]{2,}$')


class TestMacRegex(unittest.TestCase):

    def test_full_mac(self):
        self.assertTrue(_MAC_PARTIAL_RE.match("AA:BB:CC:DD:EE:FF"))

    def test_partial_mac_3_octets(self):
        self.assertTrue(_MAC_PARTIAL_RE.match("AA:BB:CC"))

    def test_partial_mac_2_octets(self):
        self.assertTrue(_MAC_PARTIAL_RE.match("AA:BB"))

    def test_partial_mac_dash_separator(self):
        self.assertTrue(_MAC_PARTIAL_RE.match("AA-BB-CC-DD"))

    def test_lowercase_mac(self):
        self.assertTrue(_MAC_PARTIAL_RE.match("aa:bb:cc:dd:ee:ff"))

    def test_not_mac_plain_text(self):
        self.assertIsNone(_MAC_PARTIAL_RE.match("hello"))

    def test_not_mac_single_octet(self):
        self.assertIsNone(_MAC_PARTIAL_RE.match("AA"))

    def test_not_mac_ssid(self):
        self.assertIsNone(_MAC_PARTIAL_RE.match("MyNetwork"))


class TestAlertCodeRegex(unittest.TestCase):

    def test_valid_codes(self):
        for code in ["EVIL_TWIN", "DEAUTH_FLOOD", "CREDENTIAL_LEAKED", "KARMA_ATTACK"]:
            self.assertTrue(_ALERT_CODE_RE.match(code), f"Failed for: {code}")

    def test_too_short(self):
        self.assertIsNone(_ALERT_CODE_RE.match("AB"))

    def test_lowercase_not_alert(self):
        self.assertIsNone(_ALERT_CODE_RE.match("evil_twin"))

    def test_mixed_case_not_alert(self):
        self.assertIsNone(_ALERT_CODE_RE.match("Evil_Twin"))

    def test_starts_with_underscore(self):
        self.assertIsNone(_ALERT_CODE_RE.match("_EVIL"))

    def test_plain_text_not_alert(self):
        self.assertIsNone(_ALERT_CODE_RE.match("hello world"))


# ═══════════════════════════════════════════════════════════════════
#  Server-side search endpoint (Flask route)
# ═══════════════════════════════════════════════════════════════════

class TestUnifiedSearchEndpoint(unittest.TestCase):
    """Integration-style tests for api_unified_search using Flask test client."""

    @classmethod
    def setUpClass(cls):
        """Create a minimal Flask app with the search route."""
        from flask import Flask
        app = Flask(__name__)
        app.config["TESTING"] = True

        # Register only the search route
        from web.routes_core import api_unified_search
        app.add_url_rule('/api/search', 'api_unified_search', api_unified_search)

        cls.app = app

    def _make_device(self, bssid="AA:BB:CC:DD:EE:FF", ssid="TestNet",
                     vendor="TestVendor", **kwargs):
        dev = MagicMock()
        dev.first_seen = time.time() - 3600
        dev.last_seen = time.time()
        dev.signal_history = deque([-60] * 20, maxlen=200)
        dev.signals = dev.signal_history
        dev.ssids_probed = set()
        dev.ssids = {ssid} if ssid else set()
        dev.channels_seen = deque([6], maxlen=50)
        dev.vendor = vendor
        dev.security = "WPA2"
        dev.he_capable = False
        dev.mfp_capable = True
        dev.last_anomaly = ""
        dev.last_ssid = ssid
        dev.beacon_seen = True
        dev.data_frames = 0
        dev.hidden = False
        dev.channel = 6
        dev.rssi = -60
        dev.frame_count = 100
        dev.last_channel = 6
        dev.name = ""
        for k, v in kwargs.items():
            setattr(dev, k, v)
        return dev

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_too_short_returns_empty(self, mock_state, mock_db):
        with self.app.test_client() as c:
            resp = c.get("/api/search?q=A")
            self.assertEqual(resp.json, [])

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_finds_device_by_ssid(self, mock_state, mock_db):
        mock_db.return_value = []
        dev = self._make_device(ssid="CoffeeShopWifi")
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.ble_devices = {}
        mock_state.credential_leak_engine = None

        with self.app.test_client() as c:
            resp = c.get("/api/search?q=coffee")
            data = resp.json
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["type"], "device")
            self.assertIn("CoffeeShopWifi", data[0]["label"])

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_finds_device_by_mac(self, mock_state, mock_db):
        mock_db.return_value = []
        dev = self._make_device()
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.ble_devices = {}
        mock_state.credential_leak_engine = None

        with self.app.test_client() as c:
            resp = c.get("/api/search?q=AA:BB:CC")
            data = resp.json
            self.assertTrue(len(data) >= 1)
            self.assertEqual(data[0]["type"], "device")

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_finds_ble_by_name(self, mock_state, mock_db):
        mock_db.return_value = []
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {}

        ble = MagicMock()
        ble.name = "AirPods Pro"
        ble.vendor = "Apple"
        ble.resolved_identity = ""
        mock_state.ble_devices = {"11:22:33:44:55:66": ble}
        mock_state.credential_leak_engine = None

        with self.app.test_client() as c:
            resp = c.get("/api/search?q=airpods")
            data = resp.json
            self.assertTrue(len(data) >= 1)
            self.assertEqual(data[0]["type"], "ble")

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_finds_alerts_by_code(self, mock_state, mock_db):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {}
        mock_state.ble_devices = {}
        mock_state.credential_leak_engine = None

        mock_db.return_value = [
            (time.time(), "AA:BB:CC:DD:EE:FF", "EVIL_TWIN", "CRITICAL", "Evil twin detected"),
        ]

        with self.app.test_client() as c:
            resp = c.get("/api/search?q=EVIL_TWIN")
            data = resp.json
            self.assertTrue(len(data) >= 1)
            self.assertEqual(data[0]["type"], "alert")
            self.assertEqual(data[0]["label"], "EVIL_TWIN")

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_respects_limit(self, mock_state, mock_db):
        mock_db.return_value = []
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.credential_leak_engine = None

        # Create 20 matching devices
        devices = {}
        for i in range(20):
            bssid = f"AA:BB:CC:DD:{i:02X}:FF"
            devices[bssid] = self._make_device(bssid=bssid, ssid=f"TestNet{i}", vendor="TestVendor")
        mock_state.device_history = devices
        mock_state.ble_devices = {}

        with self.app.test_client() as c:
            resp = c.get("/api/search?q=TestNet&limit=5")
            data = resp.json
            self.assertLessEqual(len(data), 5)

    @patch("web.routes_core.db_read")
    @patch("web.routes_core.state")
    def test_search_empty_query(self, mock_state, mock_db):
        with self.app.test_client() as c:
            resp = c.get("/api/search?q=")
            self.assertEqual(resp.json, [])


if __name__ == "__main__":
    unittest.main()
