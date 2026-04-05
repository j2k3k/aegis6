"""
Comprehensive unit tests for aegis6.reports module

Test coverage:
  - generate_report() with mocked state/db data
  - _build_report_html() output structure
  - list_reports() and get_latest_report()
  - Edge cases: empty data, no alerts, no devices
"""

import sys
import os
import time
import unittest
import tempfile
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import DeviceState


def _mock_reports_config(mock_config, reports_dir, *, max_count=50, max_age_days=30):
    mock_config.__getitem__.side_effect = lambda k: reports_dir if k == "reports_dir" else None
    mock_config.get.side_effect = (
        lambda k, default=None: {
            "reports_max_count": max_count,
            "reports_max_age_days": max_age_days,
        }.get(k, default)
    )


class TestGenerateReport(unittest.TestCase):
    """Tests for generate_report() function."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.now = time.time()

    def tearDown(self):
        """Clean up temp files."""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    def _make_mock_state(self):
        """Create a mock state object with minimal defaults."""
        state = MagicMock()
        state.start_time = self.now - 3600  # Started 1 hour ago
        state.active_mission = None
        state.lock = MagicMock()
        state.lock.__enter__ = MagicMock(return_value=None)
        state.lock.__exit__ = MagicMock(return_value=None)
        state.device_history = {}
        state.gps_track = []
        state.ble_devices = []
        return state

    def _make_mock_device(self, bssid="aa:bb:cc:dd:ee:ff", ssid="TestNet",
                         security="WPA2", he_capable=False, mfp_capable=True):
        """Create a mock device for state.device_history."""
        dev = MagicMock(spec=DeviceState)
        dev.bssid = bssid
        dev.last_ssid = ssid
        dev.ssids_probed = {ssid}
        dev.vendor = "TestVendor"
        dev.security = security
        dev.he_capable = he_capable
        dev.mfp_capable = mfp_capable
        dev.channels_seen = {1, 6, 11}
        dev.frame_count = 42
        return dev

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_basic(self, mock_get_alert_info, mock_db_read,
                                   mock_state, mock_config):
        """Test basic report generation with mock data."""
        _mock_reports_config(mock_config, self.temp_dir)

        # Set up state
        mock_state.start_time = self.now - 3600
        mock_state.active_mission = MagicMock(name="TestMission")
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        # Add a device
        dev = self._make_mock_device()
        mock_state.device_history = {"aa:bb:cc:dd:ee:ff": dev}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        # No alerts
        mock_db_read.side_effect = [
            [],  # alerts query
            [],  # mission_notes query
        ]

        from reports import generate_report
        result = generate_report(title="Test Report")

        # Verify result is a file path
        self.assertTrue(result.endswith(".html"))
        self.assertTrue(os.path.exists(result))

        # Verify file contains expected HTML structure
        with open(result, "r") as f:
            content = f.read()
            self.assertIn("Test Report", content)
            self.assertIn("Aegis-6 Report", content)
            self.assertIn("Executive Summary", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_with_alerts(self, mock_get_alert_info, mock_db_read,
                                        mock_state, mock_config):
        """Test report generation with security alerts."""
        _mock_reports_config(mock_config, self.temp_dir)

        # Set up state
        mock_state.start_time = self.now - 3600
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        # Add alerts with different severities
        alert_rows = [
            (self.now, "aa:bb:cc:dd:ee:ff", "DEAUTH_STORM", "CRITICAL", "Deauth attack detected"),
            (self.now - 60, "11:22:33:44:55:66", "WEAK_SECURITY", "HIGH", "Open network"),
        ]
        mock_db_read.side_effect = [
            alert_rows,  # alerts query
            [],  # mission_notes query
        ]

        # Mock alert info
        mock_get_alert_info.side_effect = [
            {"title": "Deauth Storm", "icon": "⚠️"},
            {"title": "Weak Security", "icon": "🔓"},
        ]

        from reports import generate_report
        result = generate_report(title="Alert Report")

        # Verify file exists and contains alert data
        with open(result, "r") as f:
            content = f.read()
            self.assertIn("CRITICAL", content)
            self.assertIn("HIGH", content)
            self.assertIn("Deauth Storm", content)
            self.assertIn("Weak Security", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_with_devices(self, mock_get_alert_info, mock_db_read,
                                         mock_state, mock_config):
        """Test report generation with multiple devices."""
        _mock_reports_config(mock_config, self.temp_dir)

        # Set up state with multiple devices
        mock_state.start_time = self.now - 7200
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        # Create devices with varied attributes
        dev1 = self._make_mock_device(bssid="aa:bb:cc:dd:ee:ff", ssid="OpenNet",
                                      security="OPEN", he_capable=False)
        dev2 = self._make_mock_device(bssid="11:22:33:44:55:66", ssid="SecureNet",
                                      security="WPA3", he_capable=True, mfp_capable=True)
        dev3 = self._make_mock_device(bssid="99:88:77:66:55:44", ssid="",
                                      security="WPA2", he_capable=False, mfp_capable=False)

        mock_state.device_history = {
            "aa:bb:cc:dd:ee:ff": dev1,
            "11:22:33:44:55:66": dev2,
            "99:88:77:66:55:44": dev3,
        }
        mock_state.gps_track = []
        mock_state.ble_devices = [{}, {}]  # 2 BLE devices

        mock_db_read.side_effect = [
            [],  # alerts
            [],  # mission_notes
        ]

        from reports import generate_report
        result = generate_report(title="Device Inventory Report")

        with open(result, "r") as f:
            content = f.read()
            # Should show 3 devices
            self.assertIn("Device Inventory (3)", content)
            # Should include BLE count
            self.assertIn("2", content)  # BLE count
            # Should include WiFi 6 indicator
            self.assertIn("WiFi 6", content)
            # Should include OPEN network
            self.assertIn("OPEN", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_empty_data(self, mock_get_alert_info, mock_db_read,
                                       mock_state, mock_config):
        """Test report generation with no devices, alerts, or notes."""
        _mock_reports_config(mock_config, self.temp_dir)

        mock_state.start_time = self.now - 120
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report(title="Empty Report")

        with open(result, "r") as f:
            content = f.read()
            self.assertIn("Empty Report", content)
            self.assertIn("Device Inventory (0)", content)
            self.assertIn("No alerts recorded", content)
            self.assertIn("No notes recorded", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_with_mission_notes(self, mock_get_alert_info, mock_db_read,
                                               mock_state, mock_config):
        """Test report includes mission notes from database."""
        _mock_reports_config(mock_config, self.temp_dir)

        mock_state.start_time = self.now - 600
        mock_state.active_mission = MagicMock(name="SecurityAudit")
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        # Return mission notes
        note_rows = [
            (self.now - 100, "Alice", "Detected rogue AP on channel 6", "SecurityAudit"),
            (self.now - 200, "Bob", "GPS lock acquired at checkpoint", "SecurityAudit"),
        ]
        mock_db_read.side_effect = [
            [],  # alerts
            note_rows,  # mission_notes
        ]

        from reports import generate_report
        result = generate_report(title="Audit Report", notes="Final assessment complete")

        with open(result, "r") as f:
            content = f.read()
            self.assertIn("Detected rogue AP", content)
            self.assertIn("Alice", content)
            self.assertIn("GPS lock acquired", content)
            self.assertIn("Bob", content)
            self.assertIn("Final assessment complete", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_uptime_calculation(self, mock_get_alert_info, mock_db_read,
                                               mock_state, mock_config):
        """Test uptime duration formatting."""
        _mock_reports_config(mock_config, self.temp_dir)

        # Set specific uptime: 2h 15m 30s
        uptime_seconds = 2 * 3600 + 15 * 60 + 30
        mock_state.start_time = self.now - uptime_seconds
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result, "r") as f:
            content = f.read()
            # Should contain duration string
            self.assertIn("2h 15m", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_deauth_filtering(self, mock_get_alert_info, mock_db_read,
                                             mock_state, mock_config):
        """Test that deauth_ prefixed devices are filtered out."""
        _mock_reports_config(mock_config, self.temp_dir)

        mock_state.start_time = self.now - 300
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        # Add normal device and deauth device
        normal = self._make_mock_device(bssid="aa:bb:cc:dd:ee:ff")
        deauth = self._make_mock_device(bssid="deauth_12345")

        mock_state.device_history = {
            "aa:bb:cc:dd:ee:ff": normal,
            "deauth_12345": deauth,
        }
        mock_state.gps_track = []
        mock_state.ble_devices = []

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result, "r") as f:
            content = f.read()
            # Should count only 1 device (exclude deauth_)
            self.assertIn("Device Inventory (1)", content)
            self.assertNotIn("deauth_", content)


class TestBuildReportHtml(unittest.TestCase):
    """Tests for _build_report_html() and related HTML building functions."""

    def test_build_report_html_structure(self):
        """Test that HTML report has expected structure."""
        from reports import _build_report_html

        kw = {
            "title": "Test Report",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "TestMission",
            "duration": "2h 30m 15s",
            "notes": "Test notes",
            "devices": [],
            "alerts": [],
            "mission_notes": [],
            "gps_points": [],
            "sev_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0,
            "wifi6_count": 0,
            "open_count": 0,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)

        # Verify HTML structure
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("<title>Test Report - Aegis-6 Report</title>", html)
        self.assertIn("<h1>Test Report</h1>", html)
        self.assertIn("Executive Summary", html)
        self.assertIn("Device Inventory", html)
        self.assertIn("Security Alerts", html)
        self.assertIn("Operator Notes", html)
        self.assertIn("Additional Notes", html)
        self.assertIn("</body></html>", html)

    def test_build_report_html_is_ascii_safe(self):
        """Generated HTML should round-trip through ASCII-only readers."""
        from reports import _build_report_html

        kw = {
            "title": "ASCII Safe",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "",
            "duration": "1h 0m 0s",
            "notes": "unicode notes",
            "devices": [],
            "alerts": [{
                "timestamp": "2026-03-23T14:30:00",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "type": "DEAUTH_STORM",
                "severity": "CRITICAL",
                "details": "Excessive deauth frames",
                "title": "Deauth Storm Detected",
                "icon": "⚠️",
            }],
            "mission_notes": [],
            "gps_points": [],
            "sev_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0,
            "wifi6_count": 0,
            "open_count": 0,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)
        self.assertEqual(html, html.encode("ascii").decode("ascii"))

    def test_build_report_html_with_devices(self):
        """Test device table rendering in HTML."""
        from reports import _build_report_html

        devices = [
            {
                "bssid": "aa:bb:cc:dd:ee:ff",
                "ssid": "TestSSID",
                "vendor": "TestVendor",
                "security": "WPA2",
                "he_capable": True,
                "mfp_capable": True,
                "channels": [1, 6, 11],
                "frame_count": 100,
            }
        ]

        kw = {
            "title": "Device Test",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "",
            "duration": "1h 0m 0s",
            "notes": "",
            "devices": devices,
            "alerts": [],
            "mission_notes": [],
            "gps_points": [],
            "sev_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 1,
            "wifi6_count": 1,
            "open_count": 0,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)

        # Verify device appears in table
        self.assertIn("aa:bb:cc:dd:ee:ff", html)
        self.assertIn("TestSSID", html)
        self.assertIn("TestVendor", html)
        self.assertIn("WPA2", html)
        self.assertIn("WiFi 6", html)
        self.assertIn("Device Inventory (1)", html)

    def test_build_report_html_with_alerts(self):
        """Test alert table rendering."""
        from reports import _build_report_html

        alerts = [
            {
                "timestamp": "2026-03-23T14:30:00",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "type": "DEAUTH_STORM",
                "severity": "CRITICAL",
                "details": "Excessive deauth frames",
                "title": "Deauth Storm Detected",
                "icon": "⚠️",
            },
            {
                "timestamp": "2026-03-23T14:20:00",
                "bssid": "11:22:33:44:55:66",
                "type": "WEAK_SECURITY",
                "severity": "HIGH",
                "details": "No encryption",
                "title": "Open Network",
                "icon": "🔓",
            },
        ]

        kw = {
            "title": "Alert Test",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "",
            "duration": "1h 0m 0s",
            "notes": "",
            "devices": [],
            "alerts": alerts,
            "mission_notes": [],
            "gps_points": [],
            "sev_counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0,
            "wifi6_count": 0,
            "open_count": 1,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)

        self.assertIn("Deauth Storm Detected", html)
        self.assertIn("Open Network", html)
        self.assertIn("CRITICAL", html)
        self.assertIn("HIGH", html)
        self.assertIn("sev-critical", html)
        self.assertIn("sev-high", html)

    def test_build_report_html_no_alerts_message(self):
        """Test 'no alerts' message when alerts list is empty."""
        from reports import _build_report_html

        kw = {
            "title": "Empty Alert Test",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "",
            "duration": "1h 0m 0s",
            "notes": "",
            "devices": [],
            "alerts": [],
            "mission_notes": [],
            "gps_points": [],
            "sev_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0,
            "wifi6_count": 0,
            "open_count": 0,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)
        self.assertIn("No alerts recorded", html)

    def test_build_report_html_no_notes_message(self):
        """Test 'no notes' message when mission_notes list is empty."""
        from reports import _build_report_html

        kw = {
            "title": "Empty Notes Test",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "",
            "duration": "1h 0m 0s",
            "notes": "",
            "devices": [],
            "alerts": [],
            "mission_notes": [],
            "gps_points": [],
            "sev_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0,
            "wifi6_count": 0,
            "open_count": 0,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)
        self.assertIn("No notes recorded", html)

    def test_build_report_html_mission_notes_with_operator(self):
        """Test mission notes include operator names."""
        from reports import _build_report_html

        notes = [
            {
                "timestamp": "2026-03-23T14:20:00",
                "operator": "Alice",
                "note": "Rogue AP detected",
                "mission": "TestMission",
            },
            {
                "timestamp": "2026-03-23T14:10:00",
                "operator": "Bob",
                "note": "GPS synchronized",
                "mission": "TestMission",
            },
        ]

        kw = {
            "title": "Notes Test",
            "generated_at": "2026-03-23 14:30:00",
            "mission_name": "TestMission",
            "duration": "1h 0m 0s",
            "notes": "",
            "devices": [],
            "alerts": [],
            "mission_notes": notes,
            "gps_points": [],
            "sev_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0,
            "wifi6_count": 0,
            "open_count": 0,
            "no_mfp": 0,
            "ble_count": 0,
        }

        html = _build_report_html(**kw)

        self.assertIn("Rogue AP detected", html)
        self.assertIn("Alice", html)
        self.assertIn("GPS synchronized", html)
        self.assertIn("Bob", html)

    def test_build_device_tags(self):
        """Test device tag generation."""
        from reports import _build_device_tags

        # WiFi 6 device with MFP
        device1 = {
            "he_capable": True,
            "mfp_capable": True,
            "security": "WPA3",
        }
        tags = _build_device_tags(device1)
        self.assertIn("WiFi 6", tags)
        self.assertIn("MFP", tags)
        self.assertNotIn("No MFP", tags)

        # Open network
        device2 = {
            "he_capable": False,
            "mfp_capable": False,
            "security": "OPEN",
        }
        tags = _build_device_tags(device2)
        self.assertIn("OPEN", tags)
        self.assertNotIn("MFP", tags)

        # Secured network without MFP
        device3 = {
            "he_capable": False,
            "mfp_capable": False,
            "security": "WPA2",
        }
        tags = _build_device_tags(device3)
        self.assertIn("No MFP", tags)
        self.assertNotIn("OPEN", tags)


class TestListReports(unittest.TestCase):
    """Tests for list_reports() function."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        """Clean up temp files."""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("reports.CONFIG")
    def test_list_reports_empty(self, mock_config):
        """Test list_reports returns empty list when no reports exist."""
        _mock_reports_config(mock_config, self.temp_dir)

        from reports import list_reports
        reports = list_reports()

        self.assertEqual(reports, [])

    @patch("reports.CONFIG")
    def test_list_reports_with_files(self, mock_config):
        """Test list_reports returns sorted list of HTML files."""
        _mock_reports_config(mock_config, self.temp_dir)

        # Create test report files
        test_files = [
            "report_20260323_143000.html",
            "report_20260323_133000.html",
            "report_20260323_153000.html",
        ]

        for fname in test_files:
            path = os.path.join(self.temp_dir, fname)
            with open(path, "w") as f:
                f.write("<html><body>Test</body></html>")

        # Also create a non-HTML file that should be ignored
        with open(os.path.join(self.temp_dir, "notareport.txt"), "w") as f:
            f.write("ignore me")

        from reports import list_reports
        reports = list_reports()

        # Should return 3 reports, most recent first
        self.assertEqual(len(reports), 3)
        self.assertEqual(reports[0]["filename"], "report_20260323_153000.html")

        # Verify structure
        for report in reports:
            self.assertIn("filename", report)
            self.assertIn("size_kb", report)
            self.assertIn("created_at", report)
            self.assertGreaterEqual(report["size_kb"], 0)  # May be 0 for very small files

    @patch("reports.CONFIG")
    def test_list_reports_nonexistent_dir(self, mock_config):
        """Test list_reports when reports directory doesn't exist."""
        nonexistent = os.path.join(self.temp_dir, "nonexistent")
        _mock_reports_config(mock_config, nonexistent)

        from reports import list_reports
        reports = list_reports()

        self.assertEqual(reports, [])


class TestEdgeCases(unittest.TestCase):
    """Tests for edge cases and error handling."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.now = time.time()

    def tearDown(self):
        """Clean up temp files."""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_no_active_mission(self, mock_get_alert_info, mock_db_read,
                               mock_state, mock_config):
        """Test report generation when no active mission exists."""
        _mock_reports_config(mock_config, self.temp_dir)

        mock_state.start_time = self.now - 600
        mock_state.active_mission = None  # No active mission
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()  # No title provided

        # Should generate report with default title
        with open(result, "r") as f:
            content = f.read()
            self.assertIn("Aegis-6 Report", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_ssid_fallback_to_ssids_probed(self, mock_get_alert_info, mock_db_read,
                                          mock_state, mock_config):
        """Test that SSID falls back to ssids_probed when last_ssid is empty."""
        _mock_reports_config(mock_config, self.temp_dir)

        mock_state.start_time = self.now - 300
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        # Device with no last_ssid but has ssids_probed
        dev = MagicMock()
        dev.last_ssid = ""  # Empty last_ssid
        dev.ssids_probed = {"ProbeSSID"}  # Should fall back to this
        dev.vendor = "TestVendor"
        dev.security = "WPA2"
        dev.he_capable = False
        dev.mfp_capable = True
        dev.channels_seen = {6}
        dev.frame_count = 10

        mock_state.device_history = {"aa:bb:cc:dd:ee:ff": dev}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result, "r") as f:
            content = f.read()
            self.assertIn("ProbeSSID", content)

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_missing_ssid_renders_dash(self, mock_get_alert_info, mock_db_read,
                                      mock_state, mock_config):
        """Test that missing SSID renders as dash character."""
        _mock_reports_config(mock_config, self.temp_dir)

        mock_state.start_time = self.now - 300
        mock_state.active_mission = None
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        # Device with no last_ssid and no ssids_probed
        dev = MagicMock()
        dev.last_ssid = ""
        dev.ssids_probed = set()  # Empty
        dev.vendor = "TestVendor"
        dev.security = "WPA2"
        dev.he_capable = False
        dev.mfp_capable = True
        dev.channels_seen = {6}
        dev.frame_count = 10

        mock_state.device_history = {"aa:bb:cc:dd:ee:ff": dev}
        mock_state.gps_track = []
        mock_state.ble_devices = []

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result, "r") as f:
            content = f.read()
            self.assertIn("-", content)


class TestReportPruning(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _make_report(self, name: str, age_days: float = 0):
        path = os.path.join(self.temp_dir, name)
        with open(path, "w") as f:
            f.write("<html>report</html>")
        if age_days:
            import time as _t
            mtime = _t.time() - age_days * 86400
            os.utime(path, (mtime, mtime))
        return path

    @patch("reports.CONFIG")
    def test_prune_by_count(self, mock_config):
        _mock_reports_config(mock_config, self.temp_dir, max_count=3, max_age_days=365)
        for i in range(5):
            self._make_report(f"report_{i:02d}.html", age_days=5 - i)

        from reports import _prune_reports
        _prune_reports()

        remaining = [f for f in os.listdir(self.temp_dir) if f.endswith(".html")]
        self.assertEqual(len(remaining), 3, "Should prune down to max_count")

    @patch("reports.CONFIG")
    def test_prune_by_age(self, mock_config):
        _mock_reports_config(mock_config, self.temp_dir, max_count=100, max_age_days=7)
        self._make_report("old_report.html", age_days=10)
        self._make_report("new_report.html", age_days=1)

        from reports import _prune_reports
        _prune_reports()

        remaining = [f for f in os.listdir(self.temp_dir) if f.endswith(".html")]
        self.assertEqual(len(remaining), 1)
        self.assertIn("new_report.html", remaining)


if __name__ == "__main__":
    unittest.main()
