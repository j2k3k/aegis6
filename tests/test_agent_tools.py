"""
Unit tests for agent_tools.py — tool registry, executor functions, and dispatcher.
"""

import sys
import os
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Provide mocks for heavyweight imports before loading module
sys.modules.setdefault("openai", MagicMock())

from agent_tools import (
    TOOL_SCHEMAS, TOOL_EXECUTORS, execute_tool,
)


# ═══════════════════════════════════════════════════════════════════
#  Schema Validation
# ═══════════════════════════════════════════════════════════════════

class TestToolSchemas(unittest.TestCase):

    def test_all_schemas_have_required_keys(self):
        for schema in TOOL_SCHEMAS:
            self.assertIn("name", schema)
            self.assertIn("description", schema)
            self.assertIn("parameters", schema)
            self.assertIsInstance(schema["name"], str)
            self.assertIsInstance(schema["description"], str)

    def test_schema_count_matches_executors(self):
        schema_names = {s["name"] for s in TOOL_SCHEMAS}
        executor_names = set(TOOL_EXECUTORS.keys())
        self.assertEqual(schema_names, executor_names)

    def test_required_tools_present(self):
        names = {s["name"] for s in TOOL_SCHEMAS}
        for expected in ("query_devices", "query_alerts", "suggest_whitelist",
                         "authorize_device", "query_environment_summary",
                         "submit_finding"):
            self.assertIn(expected, names)


# ═══════════════════════════════════════════════════════════════════
#  execute_tool() Dispatcher
# ═══════════════════════════════════════════════════════════════════

class TestExecuteTool(unittest.TestCase):

    def test_unknown_tool_returns_error(self):
        result = execute_tool("nonexistent_tool", {})
        self.assertIn("error", result)
        self.assertIn("Unknown tool", result["error"])

    @patch("agent_tools.state")
    def test_executor_exception_returns_error(self, mock_state):
        """Executor failures return error dict, never raise."""
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(side_effect=RuntimeError("boom"))
        # query_devices uses rw_lock.read() context manager
        mock_read_ctx = MagicMock()
        mock_read_ctx.__enter__ = MagicMock(side_effect=RuntimeError("boom"))
        mock_read_ctx.__exit__ = MagicMock(return_value=False)
        mock_state.rw_lock.read.return_value = mock_read_ctx

        result = execute_tool("query_devices", {})
        self.assertIn("error", result)


# ═══════════════════════════════════════════════════════════════════
#  query_devices
# ═══════════════════════════════════════════════════════════════════

class TestQueryDevices(unittest.TestCase):

    def _make_device(self, ssid="TestAP", vendor="Cisco", signal=-45,
                     channel=6, security="WPA2", he=True, mfp=True,
                     first_seen=None, last_seen=None):
        dev = MagicMock()
        dev.last_ssid = ssid
        dev.ssids_probed = set()
        dev.vendor = vendor
        dev.signal_history = [signal]
        dev.channel = channel
        dev.security = security
        dev.he_capable = he
        dev.mfp_capable = mfp
        dev.first_seen = first_seen or time.time() - 600
        dev.last_seen = last_seen or time.time()
        return dev

    @patch("agent_tools.state")
    def test_basic_query(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:FF": self._make_device(),
        }

        result = execute_tool("query_devices", {})
        self.assertIn("devices", result)
        self.assertEqual(len(result["devices"]), 1)
        self.assertEqual(result["devices"][0]["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result["devices"][0]["ssid"], "TestAP")

    @patch("agent_tools.state")
    def test_ssid_filter(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:01": self._make_device(ssid="CorpWiFi"),
            "AA:BB:CC:DD:EE:02": self._make_device(ssid="GuestNet"),
        }

        result = execute_tool("query_devices", {"ssid": "Corp"})
        self.assertEqual(len(result["devices"]), 1)
        self.assertEqual(result["devices"][0]["ssid"], "CorpWiFi")

    @patch("agent_tools.state")
    def test_authorized_filter(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = {"AA:BB:CC:DD:EE:01"}
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:01": self._make_device(),
            "AA:BB:CC:DD:EE:02": self._make_device(),
        }

        result = execute_tool("query_devices", {"authorized": False})
        self.assertEqual(len(result["devices"]), 1)
        self.assertEqual(result["devices"][0]["bssid"], "AA:BB:CC:DD:EE:02")

    @patch("agent_tools.state")
    def test_skips_deauth_entries(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:FF": self._make_device(),
            "deauth_counter": MagicMock(),
        }

        result = execute_tool("query_devices", {})
        self.assertEqual(len(result["devices"]), 1)

    @patch("agent_tools.state")
    def test_limit(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        devs = {}
        for i in range(20):
            devs[f"AA:BB:CC:DD:{i:02X}:00"] = self._make_device()
        mock_state.device_history = devs

        result = execute_tool("query_devices", {"limit": 5})
        self.assertEqual(len(result["devices"]), 5)


# ═══════════════════════════════════════════════════════════════════
#  query_alerts
# ═══════════════════════════════════════════════════════════════════

class TestQueryAlerts(unittest.TestCase):

    @patch("agent_tools.db_read")
    def test_basic_alert_query(self, mock_db):
        now = time.time()
        mock_db.return_value = [
            (now, "AA:BB:CC:DD:EE:FF", "EVIL_TWIN", "CRITICAL", "Matching SSID"),
        ]

        result = execute_tool("query_alerts", {})
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["type"], "EVIL_TWIN")
        mock_db.assert_called_once()

    @patch("agent_tools.db_read")
    def test_filtered_alert_query(self, mock_db):
        mock_db.return_value = []
        execute_tool("query_alerts", {
            "bssid": "AA:BB:CC:DD:EE:FF",
            "alert_type": "DEAUTH_FLOOD",
            "severity": "HIGH",
            "last_minutes": 30,
        })
        sql = mock_db.call_args[0][0]
        self.assertIn("bssid = ?", sql)
        self.assertIn("anomaly_type = ?", sql)
        self.assertIn("severity = ?", sql)


# ═══════════════════════════════════════════════════════════════════
#  query_device_detail
# ═══════════════════════════════════════════════════════════════════

class TestQueryDeviceDetail(unittest.TestCase):

    @patch("agent_tools.db_read", return_value=[])
    @patch("agent_tools.state")
    def test_device_not_found(self, mock_state, mock_db):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        result = execute_tool("query_device_detail", {"bssid": "FF:FF:FF:FF:FF:FF"})
        self.assertIn("error", result)
        self.assertIn("not found", result["error"])

    def test_missing_bssid(self):
        result = execute_tool("query_device_detail", {})
        self.assertIn("error", result)
        self.assertIn("required", result["error"])

    @patch("agent_tools.db_read", return_value=[])
    @patch("agent_tools.state")
    def test_device_found(self, mock_state, mock_db):
        dev = MagicMock()
        dev.last_ssid = "TestAP"
        dev.ssids_probed = {"probe1"}
        dev.vendor = "Cisco"
        dev.signal_history = [-40, -42, -41, -43, -40]
        dev.channel = 6
        dev.channels_seen = {6, 36}
        dev.security = "WPA2"
        dev.he_capable = True
        dev.mfp_capable = True
        dev.first_seen = time.time() - 3600
        dev.beacon_timestamps = []

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.authorized_devices = set()
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}

        result = execute_tool("query_device_detail", {"bssid": "AA:BB:CC:DD:EE:FF"})
        self.assertEqual(result["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result["ssid"], "TestAP")
        self.assertIn("airsnitch", result)
        self.assertIn("signal_std", result)

    @patch("agent_tools.db_read", return_value=[])
    @patch("agent_tools.state")
    def test_bandit_detection_pwnagotchi(self, mock_state, mock_db):
        dev = MagicMock()
        dev.last_ssid = "pwned"
        dev.ssids_probed = set()
        dev.vendor = "Unknown"
        dev.signal_history = [-50]
        dev.channel = 1
        dev.channels_seen = {1}
        dev.security = "OPEN"
        dev.he_capable = False
        dev.mfp_capable = False
        dev.first_seen = time.time() - 120
        dev.beacon_timestamps = []

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {"DE:AD:BE:AA:BB:CC": dev}
        mock_state.authorized_devices = set()
        mock_state.mac_seq_tracker = {}
        mock_state.mac_bssid_map = {}

        result = execute_tool("query_device_detail", {"bssid": "DE:AD:BE:AA:BB:CC"})
        self.assertIn("bandit", result)
        self.assertEqual(result["bandit"]["type"], "pwnagotchi")


# ═══════════════════════════════════════════════════════════════════
#  authorize_device
# ═══════════════════════════════════════════════════════════════════

class TestAuthorizeDevice(unittest.TestCase):

    def test_missing_bssid(self):
        result = execute_tool("authorize_device", {})
        self.assertIn("error", result)

    @patch("agent_tools.state")
    def test_authorize_new_device(self, mock_state):
        dev = MagicMock()
        dev.last_ssid = "TestAP"

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.write_queue = MagicMock()

        result = execute_tool("authorize_device", {
            "bssid": "AA:BB:CC:DD:EE:FF",
            "reason": "Known infrastructure"
        })
        self.assertEqual(result["status"], "authorized")
        self.assertIn("AA:BB:CC:DD:EE:FF", mock_state.authorized_devices)
        mock_state.write_queue.put.assert_called_once()

    @patch("agent_tools.state")
    def test_already_authorized(self, mock_state):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = {"AA:BB:CC:DD:EE:FF"}
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": MagicMock()}

        result = execute_tool("authorize_device", {"bssid": "AA:BB:CC:DD:EE:FF"})
        self.assertEqual(result["status"], "already_authorized")


# ═══════════════════════════════════════════════════════════════════
#  submit_finding
# ═══════════════════════════════════════════════════════════════════

class TestSubmitFinding(unittest.TestCase):

    @patch("agent_tools.state")
    def test_submit_finding_success(self, mock_state):
        mock_state.emit_alert = MagicMock()
        result = execute_tool("submit_finding", {
            "summary": "Rogue AP detected",
            "severity": "HIGH",
            "devices": ["AA:BB:CC:DD:EE:FF"],
            "evidence": "Signal pattern anomaly",
            "recommendation": "Investigate physically",
        })
        self.assertEqual(result["status"], "submitted")
        mock_state.emit_alert.assert_called_once()

    def test_submit_finding_missing_required(self):
        result = execute_tool("submit_finding", {"summary": "Test"})
        self.assertIn("error", result)

    @patch("agent_tools.state")
    def test_submit_finding_invalid_severity_defaults(self, mock_state):
        mock_state.emit_alert = MagicMock()
        result = execute_tool("submit_finding", {
            "summary": "Test",
            "severity": "INVALID",
            "evidence": "test",
        })
        self.assertEqual(result["severity"], "MEDIUM")


# ═══════════════════════════════════════════════════════════════════
#  query_environment_summary
# ═══════════════════════════════════════════════════════════════════

class TestQueryEnvironmentSummary(unittest.TestCase):

    @patch("agent_tools.db_read", return_value=[(0,)])
    @patch("agent_tools.state")
    def test_summary(self, mock_state, mock_db):
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:01": MagicMock(),
            "AA:BB:CC:DD:EE:02": MagicMock(),
            "deauth_counter": MagicMock(),
        }
        mock_state.authorized_devices = {"AA:BB:CC:DD:EE:01"}

        ble_dev = MagicMock()
        ble_dev.resolved_identity = "Phone-123"
        mock_state.ble_devices = {"BLE:01": ble_dev}
        mock_state.active_mission = None
        mock_state.btrpa_bridge = None

        result = execute_tool("query_environment_summary", {})
        self.assertEqual(result["wifi_devices"], 2)
        self.assertEqual(result["wifi_authorized"], 1)
        self.assertEqual(result["wifi_unauthorized"], 1)
        self.assertEqual(result["ble_devices"], 1)
        self.assertEqual(result["ble_resolved_identities"], 1)
        self.assertFalse(result["btrpa_available"])


# ═══════════════════════════════════════════════════════════════════
#  suggest_whitelist
# ═══════════════════════════════════════════════════════════════════

class TestSuggestWhitelist(unittest.TestCase):

    @patch("agent_tools.db_read", return_value=[(0,)])
    @patch("agent_tools.is_randomized_mac", return_value=False)
    @patch("agent_tools.get_vendor", return_value="Cisco")
    @patch("agent_tools.state")
    def test_good_candidate(self, mock_state, mock_get_vendor, mock_rand, mock_db):
        dev = MagicMock()
        dev.last_ssid = "CorpWiFi"
        dev.ssids_probed = set()
        dev.vendor = "Cisco"
        dev.signal_history = [-40, -41, -40, -42, -41, -40]
        dev.security = "WPA2"
        dev.he_capable = True
        dev.mfp_capable = True
        dev.first_seen = time.time() - 7200  # 2 hours

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.mac_seq_tracker = {}

        result = execute_tool("suggest_whitelist", {"min_age_minutes": 5})
        self.assertGreater(len(result["safe_to_whitelist"]), 0)
        candidate = result["safe_to_whitelist"][0]
        self.assertGreater(candidate["score"], 0)

    @patch("agent_tools.db_read", return_value=[(0,)])
    @patch("agent_tools.is_randomized_mac", return_value=True)
    @patch("agent_tools.get_vendor", return_value="Unknown")
    @patch("agent_tools.state")
    def test_bad_candidate(self, mock_state, mock_get_vendor, mock_rand, mock_db):
        dev = MagicMock()
        dev.last_ssid = ""
        dev.ssids_probed = set()
        dev.vendor = None
        dev.signal_history = [-80]
        dev.security = "OPEN"
        dev.he_capable = False
        dev.mfp_capable = False
        dev.first_seen = time.time() - 700  # just over 10min

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}
        mock_state.mac_seq_tracker = {}

        result = execute_tool("suggest_whitelist", {})
        # Randomized + open + unknown vendor = negative score
        all_candidates = result["safe_to_whitelist"] + result["not_recommended"]
        self.assertGreater(len(all_candidates), 0)
        self.assertLessEqual(all_candidates[0]["score"], 0)


if __name__ == "__main__":
    unittest.main()
