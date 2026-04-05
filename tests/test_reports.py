import os
import time
import tempfile
import shutil
import pytest
from unittest.mock import patch, MagicMock

from models import DeviceState



def _mock_reports_config(mock_config, reports_dir, *, max_count=50, max_age_days=30):
    mock_config.__getitem__.side_effect = lambda k: reports_dir if k == "reports_dir" else None
    mock_config.get.side_effect = (
        lambda k, default=None: {
            "reports_max_count": max_count,
            "reports_max_age_days": max_age_days,
        }.get(k, default)
    )


@pytest.fixture
def temp_dir():
    d = tempfile.mkdtemp()
    yield d
    if os.path.exists(d):
        shutil.rmtree(d)


@pytest.fixture
def now():
    return time.time()


def make_mock_device(bssid="aa:bb:cc:dd:ee:ff", ssid="TestNet",
                     security="WPA2", he_capable=False, mfp_capable=True):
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


def make_mock_state(start_time, devices=None, gps_track=None, ble_devices=None,
                    active_mission=None):
    state = MagicMock()
    state.start_time = start_time
    state.active_mission = active_mission
    state.lock = MagicMock()
    state.lock.__enter__ = MagicMock(return_value=None)
    state.lock.__exit__ = MagicMock(return_value=None)
    state.device_history = devices or {}
    state.gps_track = gps_track or []
    state.ble_devices = ble_devices or []
    return state


class TestGenerateReport:

    @pytest.mark.parametrize("title,mission,devices,alerts,has_notes", [
        ("Test Report", MagicMock(name="TestMission"),
         {"aa:bb:cc:dd:ee:ff": make_mock_device()}, [], False),
        ("Empty Report", None, {}, [], False),
        ("Device Inventory Report", None, {
            "aa:bb:cc:dd:ee:ff": make_mock_device(ssid="OpenNet", security="OPEN", he_capable=False),
            "11:22:33:44:55:66": make_mock_device(bssid="11:22:33:44:55:66", security="WPA3", he_capable=True),
        }, [], False),
        ("Alert Report", None, {}, [(time.time(), "aa:bb:cc:dd:ee:ff", "DEAUTH_STORM", "CRITICAL", "Deauth")], False),
    ])
    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report(self, mock_get_alert_info, mock_db_read, mock_state,
                            mock_config, temp_dir, now, title, mission, devices,
                            alerts, has_notes):
        _mock_reports_config(mock_config, temp_dir)
        mock_state.copy_mock = make_mock_state(now - 3600, devices, active_mission=mission)
        for attr in ["start_time", "active_mission", "lock", "device_history", "gps_track", "ble_devices"]:
            setattr(mock_state, attr, getattr(mock_state.copy_mock, attr))

        mock_db_read.side_effect = [alerts if alerts else [], []]
        if alerts:
            mock_get_alert_info.side_effect = [
                {"title": "Alert Title", "icon": "⚠️"} for _ in alerts
            ]

        from reports import generate_report
        result = generate_report(title=title)

        assert result.endswith(".html")
        assert os.path.exists(result)
        with open(result) as f:
            content = f.read()
            assert title in content
            assert "Aegis-6 Report" in content
            assert "Executive Summary" in content

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_with_mission_notes(self, mock_get_alert_info, mock_db_read,
                                               mock_state, mock_config, temp_dir, now):
        _mock_reports_config(mock_config, temp_dir)
        mock_state.copy_mock = make_mock_state(now - 600, active_mission=MagicMock(name="SecurityAudit"))
        for attr in ["start_time", "active_mission", "lock", "device_history", "gps_track", "ble_devices"]:
            setattr(mock_state, attr, getattr(mock_state.copy_mock, attr))

        note_rows = [
            (now - 100, "Alice", "Detected rogue AP on channel 6", "SecurityAudit"),
            (now - 200, "Bob", "GPS lock acquired at checkpoint", "SecurityAudit"),
        ]
        mock_db_read.side_effect = [[], note_rows]

        from reports import generate_report
        result = generate_report(title="Audit Report", notes="Final assessment complete")

        with open(result) as f:
            content = f.read()
            assert "Detected rogue AP" in content
            assert "Alice" in content
            assert "GPS lock acquired" in content
            assert "Bob" in content
            assert "Final assessment complete" in content

    @pytest.mark.parametrize("uptime_seconds,expected_str", [
        (3600, "1h"),
        (2*3600 + 15*60 + 30, "2h 15m"),
        (120, "2m"),
    ])
    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_uptime(self, mock_get_alert_info, mock_db_read, mock_state,
                                   mock_config, temp_dir, now, uptime_seconds, expected_str):
        _mock_reports_config(mock_config, temp_dir)
        mock_state.copy_mock = make_mock_state(now - uptime_seconds)
        for attr in ["start_time", "active_mission", "lock", "device_history", "gps_track", "ble_devices"]:
            setattr(mock_state, attr, getattr(mock_state.copy_mock, attr))

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result) as f:
            assert expected_str in f.read()

    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_deauth_filtering(self, mock_get_alert_info, mock_db_read,
                                             mock_state, mock_config, temp_dir, now):
        _mock_reports_config(mock_config, temp_dir)
        normal = make_mock_device(bssid="aa:bb:cc:dd:ee:ff")
        deauth = make_mock_device(bssid="deauth_12345")

        mock_state.copy_mock = make_mock_state(now - 300, {
            "aa:bb:cc:dd:ee:ff": normal,
            "deauth_12345": deauth,
        })
        for attr in ["start_time", "active_mission", "lock", "device_history", "gps_track", "ble_devices"]:
            setattr(mock_state, attr, getattr(mock_state.copy_mock, attr))

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result) as f:
            content = f.read()
            assert "Device Inventory (1)" in content
            assert "deauth_" not in content

    @pytest.mark.parametrize("ssid_fallback,expected", [
        ("ProbeSSID", True),
        ("-", False),
    ])
    @patch("reports.CONFIG")
    @patch("reports.state")
    @patch("reports.db_read")
    @patch("reports.get_alert_info")
    def test_generate_report_ssid_handling(self, mock_get_alert_info, mock_db_read,
                                         mock_state, mock_config, temp_dir, now,
                                         ssid_fallback, expected):
        _mock_reports_config(mock_config, temp_dir)
        dev = MagicMock()
        dev.last_ssid = ""
        dev.ssids_probed = {ssid_fallback} if ssid_fallback != "-" else set()
        dev.vendor = "TestVendor"
        dev.security = "WPA2"
        dev.he_capable = False
        dev.mfp_capable = True
        dev.channels_seen = {6}
        dev.frame_count = 10

        mock_state.copy_mock = make_mock_state(now - 300, {"aa:bb:cc:dd:ee:ff": dev})
        for attr in ["start_time", "active_mission", "lock", "device_history", "gps_track", "ble_devices"]:
            setattr(mock_state, attr, getattr(mock_state.copy_mock, attr))

        mock_db_read.side_effect = [[], []]

        from reports import generate_report
        result = generate_report()

        with open(result) as f:
            content = f.read()
            if expected and ssid_fallback != "-":
                assert ssid_fallback in content
            else:
                assert "-" in content


class TestBuildReportHtml:

    @staticmethod
    def base_kwargs():
        return {
            "title": "Test", "generated_at": "2026-03-23 14:30:00", "mission_name": "",
            "duration": "1h 0m 0s", "notes": "", "devices": [], "alerts": [], "mission_notes": [],
            "gps_points": [], "sev_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_devices": 0, "wifi6_count": 0, "open_count": 0, "no_mfp": 0, "ble_count": 0,
        }

    def test_build_report_html_structure(self):
        from reports import _build_report_html
        kw = self.base_kwargs()
        kw["title"] = "Test Report"
        html = _build_report_html(**kw)

        for s in ["<!DOCTYPE html>", "<title>Test Report - Aegis-6 Report</title>",
                  "Executive Summary", "Device Inventory", "Security Alerts", "</body></html>"]:
            assert s in html

    def test_build_report_html_ascii_safe(self):
        from reports import _build_report_html
        kw = self.base_kwargs()
        kw["title"] = "ASCII Safe"
        kw["alerts"] = [{
            "timestamp": "2026-03-23T14:30:00",
            "bssid": "aa:bb:cc:dd:ee:ff",
            "type": "DEAUTH_STORM",
            "severity": "CRITICAL",
            "details": "Excessive deauth frames",
            "title": "Deauth Storm",
            "icon": "⚠️",
        }]
        kw["sev_counts"]["CRITICAL"] = 1

        html = _build_report_html(**kw)
        assert html == html.encode("ascii").decode("ascii")

    @pytest.mark.parametrize("num_devices,wifi6", [(1, 1), (3, 1)])
    def test_build_report_html_device_counts(self, num_devices, wifi6):
        from reports import _build_report_html
        kw = self.base_kwargs()
        devices = [{"bssid": f"aa:bb:cc:dd:ee:{i:02x}", "ssid": f"Net{i}", "vendor": "V",
                   "security": "WPA2", "he_capable": i == 0 and wifi6, "mfp_capable": True,
                   "channels": [6], "frame_count": 100} for i in range(num_devices)]
        kw.update({"devices": devices, "total_devices": num_devices, "wifi6_count": wifi6})
        html = _build_report_html(**kw)
        assert f"Device Inventory ({num_devices})" in html
        if wifi6:
            assert "WiFi 6" in html

    @pytest.mark.parametrize("severities", [{}, {"CRITICAL": 1, "HIGH": 1}])
    def test_build_report_html_alerts(self, severities):
        from reports import _build_report_html
        kw = self.base_kwargs()
        alerts, sev_counts = [], {s: 0 for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
        for i, (sev, cnt) in enumerate(severities.items()):
            sev_counts[sev] = cnt
            for j in range(cnt):
                alerts.append({"timestamp": f"2026-03-23T14:{30-i*10:02d}:00",
                             "bssid": f"aa:bb:cc:dd:ee:{i:02x}", "type": f"ALERT_{i}",
                             "severity": sev, "details": f"Alert {i}", "title": f"Alert {i}", "icon": "⚠️"})
        kw.update({"alerts": alerts, "sev_counts": sev_counts})
        html = _build_report_html(**kw)
        if not severities:
            assert "No alerts recorded" in html
        else:
            for sev in severities:
                assert sev in html

    def test_build_device_tags(self):
        from reports import _build_device_tags

        test_cases = [
            ({"he_capable": True, "mfp_capable": True, "security": "WPA3"},
             ["WiFi 6", "MFP"]),
            ({"he_capable": False, "mfp_capable": False, "security": "OPEN"},
             ["OPEN"]),
            ({"he_capable": False, "mfp_capable": False, "security": "WPA2"},
             ["No MFP"]),
        ]

        for device, expected_tags in test_cases:
            tags = _build_device_tags(device)
            for tag in expected_tags:
                assert tag in tags


class TestListReports:

    @patch("reports.CONFIG")
    def test_list_reports_empty(self, mock_config, temp_dir):
        _mock_reports_config(mock_config, temp_dir)
        from reports import list_reports
        assert list_reports() == []

    @patch("reports.CONFIG")
    def test_list_reports_with_files(self, mock_config, temp_dir):
        _mock_reports_config(mock_config, temp_dir)

        test_files = [
            "report_20260323_143000.html",
            "report_20260323_133000.html",
            "report_20260323_153000.html",
        ]

        for fname in test_files:
            with open(os.path.join(temp_dir, fname), "w") as f:
                f.write("<html><body>Test</body></html>")

        with open(os.path.join(temp_dir, "notareport.txt"), "w") as f:
            f.write("ignore")

        from reports import list_reports
        reports = list_reports()

        assert len(reports) == 3
        assert reports[0]["filename"] == "report_20260323_153000.html"
        assert all("filename" in r and "size_kb" in r and "created_at" in r for r in reports)

    @patch("reports.CONFIG")
    def test_list_reports_nonexistent_dir(self, mock_config, temp_dir):
        nonexistent = os.path.join(temp_dir, "nonexistent")
        _mock_reports_config(mock_config, nonexistent)
        from reports import list_reports
        assert list_reports() == []


class TestReportPruning:

    def _make_report(self, temp_dir, name, age_days=0):
        path = os.path.join(temp_dir, name)
        with open(path, "w") as f:
            f.write("<html>report</html>")
        if age_days:
            mtime = time.time() - age_days * 86400
            os.utime(path, (mtime, mtime))
        return path

    @pytest.mark.parametrize("max_count,max_age,num_reports,report_ages,expected_count", [
        (3, 365, 5, [5, 4, 3, 2, 1], 3),
        (100, 7, 2, [10, 1], 1),
    ])
    @patch("reports.CONFIG")
    def test_prune_reports(self, mock_config, temp_dir, max_count, max_age,
                          num_reports, report_ages, expected_count):
        _mock_reports_config(mock_config, temp_dir, max_count=max_count, max_age_days=max_age)

        for i, age in enumerate(report_ages):
            self._make_report(temp_dir, f"report_{i:02d}.html", age_days=age)

        from reports import _prune_reports
        _prune_reports()

        remaining = [f for f in os.listdir(temp_dir) if f.endswith(".html")]
        assert len(remaining) == expected_count
