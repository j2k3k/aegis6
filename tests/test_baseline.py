"""
Tests for aegis6.baseline — Baseline snapshot & diff.
"""

import json
import os
import time
import shutil
import tempfile
import unittest
from unittest.mock import patch
from collections import deque

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState
from baseline import (
    capture_baseline, load_baseline, list_baselines, delete_baseline,
    activate_baseline, deactivate_baseline, compare_to_baseline,
    _snapshot_device, _get_device_ssid, _get_device_avg_signal,
    _baseline_path,
)


class BaselineTestBase(unittest.TestCase):
    """Use a temp dir for all baseline files."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self._orig_config = {}
        # Patch CONFIG to use temp dir
        import config
        self._orig_baseline_dir = config.CONFIG.get("baseline_dir")
        config.CONFIG["baseline_dir"] = self.tmpdir

        # Clear state
        with state.lock:
            state.device_history.clear()
            state.gps_cache = {"lat": 0.0, "lon": 0.0, "alt": 0.0,
                               "speed": 0.0, "heading": 0.0, "mode": 0, "timestamp": 0}
            state._operator.active_baseline = None
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        import config
        if self._orig_baseline_dir is not None:
            config.CONFIG["baseline_dir"] = self._orig_baseline_dir

    def _add_device(self, bssid, ssid="TestNet", vendor="Cisco", security="WPA3",
                    he_capable=True, mfp_capable=True, channels=None, signal=-65):
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.last_ssid = ssid
        dev.vendor = vendor
        dev.security = security
        dev.he_capable = he_capable
        dev.mfp_capable = mfp_capable
        if channels:
            dev.channels_seen = set(channels)
        else:
            dev.channels_seen = {6}
        dev.signal_history = deque([signal] * 10)
        dev.ssids_probed = {ssid} if ssid else set()
        with state.lock:
            state.device_history[bssid] = dev
        return dev


class TestSnapshotDevice(BaselineTestBase):
    def test_basic_snapshot(self):
        dev = self._add_device("AA:BB:CC:DD:EE:01", ssid="MyNet", vendor="Intel",
                               security="WPA2", channels=[1, 6, 11])
        snap = _snapshot_device("AA:BB:CC:DD:EE:01", dev)
        self.assertEqual(snap["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertEqual(snap["ssid"], "MyNet")
        self.assertEqual(snap["vendor"], "Intel")
        self.assertEqual(snap["security"], "WPA2")
        self.assertEqual(snap["channels"], [1, 6, 11])

    def test_avg_signal(self):
        dev = self._add_device("AA:BB:CC:DD:EE:02", signal=-50)
        snap = _snapshot_device("AA:BB:CC:DD:EE:02", dev)
        self.assertAlmostEqual(snap["avg_signal"], -50.0, places=1)


class TestGetDeviceSSID(BaselineTestBase):
    def test_from_last_ssid(self):
        dev = self._add_device("AA:BB:CC:DD:EE:01", ssid="Primary")
        self.assertEqual(_get_device_ssid(dev), "Primary")

    def test_from_probed(self):
        dev = self._add_device("AA:BB:CC:DD:EE:01", ssid="Probed")
        dev.last_ssid = ""
        self.assertEqual(_get_device_ssid(dev), "Probed")

    def test_empty_when_none(self):
        dev = self._add_device("AA:BB:CC:DD:EE:01", ssid="")
        dev.last_ssid = ""
        dev.ssids_probed = set()
        self.assertEqual(_get_device_ssid(dev), "")


class TestGetDeviceAvgSignal(BaselineTestBase):
    def test_with_data(self):
        dev = self._add_device("AA:BB:CC:DD:EE:01", signal=-70)
        result = _get_device_avg_signal(dev)
        self.assertAlmostEqual(result, -70.0, places=1)

    def test_empty_history(self):
        dev = self._add_device("AA:BB:CC:DD:EE:01")
        dev.signal_history = deque()
        self.assertEqual(_get_device_avg_signal(dev), -100.0)


class TestCaptureBaseline(BaselineTestBase):
    def test_capture_saves_file(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        self._add_device("AA:BB:CC:DD:EE:02")
        result = capture_baseline("test_scan")
        self.assertTrue(result)

        # Verify file exists and is valid JSON
        files = os.listdir(self.tmpdir)
        self.assertEqual(len(files), 1)
        with open(os.path.join(self.tmpdir, files[0])) as f:
            data = json.load(f)
        self.assertEqual(data["name"], "test_scan")
        self.assertEqual(len(data["devices"]), 2)

    def test_capture_empty_state(self):
        result = capture_baseline("empty")
        self.assertFalse(result)

    def test_capture_skips_deauth_entries(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        with state.lock:
            state.device_history["deauth_tracker"] = DeviceState(
                first_seen=time.time(), last_seen=time.time())
        result = capture_baseline("no_deauth")
        self.assertTrue(result)
        data = load_baseline("no_deauth")
        self.assertEqual(len(data["devices"]), 1)

    def test_capture_includes_gps(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        with state.lock:
            state.gps_cache = {"lat": 37.7749, "lon": -122.4194}
        capture_baseline("gps_test")
        data = load_baseline("gps_test")
        self.assertEqual(data["gps"]["lat"], 37.7749)


class TestLoadBaseline(BaselineTestBase):
    def test_load_existing(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        capture_baseline("loadme")
        data = load_baseline("loadme")
        self.assertIsNotNone(data)
        self.assertEqual(data["name"], "loadme")

    def test_load_nonexistent(self):
        self.assertIsNone(load_baseline("doesnt_exist"))


class TestListBaselines(BaselineTestBase):
    def test_list_empty(self):
        result = list_baselines()
        self.assertEqual(result, [])

    def test_list_multiple(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        capture_baseline("scan_a")
        capture_baseline("scan_b")
        result = list_baselines()
        self.assertEqual(len(result), 2)
        names = {b["name"] for b in result}
        self.assertIn("scan_a", names)
        self.assertIn("scan_b", names)

    def test_list_includes_device_count(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        self._add_device("AA:BB:CC:DD:EE:02")
        capture_baseline("counted")
        result = list_baselines()
        self.assertEqual(result[0]["device_count"], 2)


class TestActivateDeactivateBaseline(BaselineTestBase):
    def test_activate(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        capture_baseline("active_test")
        result = activate_baseline("active_test")
        self.assertTrue(result)
        self.assertIsNotNone(state.active_baseline)

    def test_activate_nonexistent(self):
        result = activate_baseline("nope")
        self.assertFalse(result)

    def test_deactivate(self):
        state._operator.active_baseline = {"name": "test"}
        deactivate_baseline()
        self.assertIsNone(state.active_baseline)


class TestDeleteBaseline(BaselineTestBase):
    def test_delete_existing(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        capture_baseline("deleteme")
        result = delete_baseline("deleteme")
        self.assertTrue(result)
        self.assertIsNone(load_baseline("deleteme"))

    def test_delete_nonexistent(self):
        result = delete_baseline("ghost")
        self.assertFalse(result)


class TestCompareToBaseline(BaselineTestBase):
    def test_no_active_baseline(self):
        result = compare_to_baseline()
        self.assertEqual(result, {"active": False})

    def test_new_device_detected(self):
        self._add_device("AA:BB:CC:DD:EE:01", ssid="Original")
        capture_baseline("base")
        activate_baseline("base")

        # Add a new device
        self._add_device("AA:BB:CC:DD:EE:02", ssid="NewDevice")
        result = compare_to_baseline()

        self.assertTrue(result["active"])
        self.assertEqual(len(result["new_devices"]), 1)
        self.assertEqual(result["new_devices"][0]["ssid"], "NewDevice")

    def test_missing_device_detected(self):
        self._add_device("AA:BB:CC:DD:EE:01", ssid="Net1")
        self._add_device("AA:BB:CC:DD:EE:02", ssid="Net2")
        capture_baseline("base")
        activate_baseline("base")

        # Remove one device
        with state.lock:
            del state.device_history["AA:BB:CC:DD:EE:02"]

        result = compare_to_baseline()
        self.assertEqual(len(result["missing_devices"]), 1)

    def test_security_change_detected(self):
        self._add_device("AA:BB:CC:DD:EE:01", ssid="Net1", security="WPA3")
        capture_baseline("base")
        activate_baseline("base")

        # Change security
        self._add_device("AA:BB:CC:DD:EE:01", ssid="Net1", security="WPA2")
        result = compare_to_baseline()

        self.assertEqual(len(result["changed_devices"]), 1)
        changes = result["changed_devices"][0]["changes"]
        self.assertTrue(any("Security" in c for c in changes))

    def test_ssid_change_detected(self):
        self._add_device("AA:BB:CC:DD:EE:01", ssid="OriginalName")
        capture_baseline("base")
        activate_baseline("base")

        self._add_device("AA:BB:CC:DD:EE:01", ssid="NewName")
        result = compare_to_baseline()

        self.assertEqual(len(result["changed_devices"]), 1)
        changes = result["changed_devices"][0]["changes"]
        self.assertTrue(any("SSID" in c for c in changes))

    def test_signal_change_detected(self):
        self._add_device("AA:BB:CC:DD:EE:01", signal=-40)
        capture_baseline("base")
        activate_baseline("base")

        # Significant signal change (> 15 dBm)
        self._add_device("AA:BB:CC:DD:EE:01", signal=-70)
        result = compare_to_baseline()

        self.assertEqual(len(result["changed_devices"]), 1)
        changes = result["changed_devices"][0]["changes"]
        self.assertTrue(any("Signal" in c for c in changes))

    def test_minor_signal_change_ignored(self):
        self._add_device("AA:BB:CC:DD:EE:01", signal=-65)
        capture_baseline("base")
        activate_baseline("base")

        # Small signal change (< 15 dBm)
        self._add_device("AA:BB:CC:DD:EE:01", signal=-70)
        result = compare_to_baseline()

        self.assertEqual(len(result["changed_devices"]), 0)

    def test_no_changes(self):
        self._add_device("AA:BB:CC:DD:EE:01", ssid="Stable")
        capture_baseline("base")
        activate_baseline("base")

        result = compare_to_baseline()
        self.assertEqual(len(result["new_devices"]), 0)
        self.assertEqual(len(result["missing_devices"]), 0)
        self.assertEqual(len(result["changed_devices"]), 0)

    def test_result_structure(self):
        self._add_device("AA:BB:CC:DD:EE:01")
        capture_baseline("base")
        activate_baseline("base")

        result = compare_to_baseline()
        self.assertIn("active", result)
        self.assertIn("baseline_name", result)
        self.assertIn("baseline_date", result)
        self.assertIn("baseline_device_count", result)
        self.assertIn("current_device_count", result)
        self.assertIn("new_devices", result)
        self.assertIn("missing_devices", result)
        self.assertIn("changed_devices", result)


class TestBaselinePath(BaselineTestBase):
    def test_sanitizes_name(self):
        path = _baseline_path("my scan/test!@#")
        basename = os.path.basename(path)
        self.assertTrue(basename.endswith(".json"))
        self.assertNotIn("/", basename[:-5])
        self.assertNotIn("@", basename[:-5])


if __name__ == "__main__":
    unittest.main()
