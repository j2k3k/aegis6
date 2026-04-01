"""
Tests for rules/eval_tools.py — Attack tool signature detection.

Covers: _eval_pineapple, _eval_flipper, _eval_evil_twin_tool,
        _eval_rogue_adapter, _eval_deauth_tool
"""

import sys
import os
import time
import unittest
from unittest.mock import patch, MagicMock
from collections import deque, defaultdict
from dataclasses import dataclass, field

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rules.eval_tools import (
    _eval_pineapple, _eval_flipper, _eval_evil_twin_tool,
    _eval_rogue_adapter, _eval_deauth_tool,
    HAK5_OUIS, ESP32_OUIS, ESP8266_OUIS, ESPRESSIF_ALL, REALTEK_OUIS,
    _get_oui,
)
from models import DeviceState
from state import state


class EvalToolsTestBase(unittest.TestCase):
    """Common setup/teardown — reset state fields used by eval_tools."""

    def setUp(self):
        with state.lock:
            state.probe_response_tracker.clear()
            state.deauth_source_tracker.clear()
            state.probe_tracker.clear()
            state.ssid_bssid_map.clear()
            state.device_history.clear()


# ═══════════════════════════════════════════════════════════════════
#  OUI Helper
# ═══════════════════════════════════════════════════════════════════

class TestGetOUI(unittest.TestCase):
    def test_normal_mac(self):
        self.assertEqual(_get_oui("00:C0:CA:11:22:33"), "00:c0:ca")

    def test_uppercase_mac(self):
        self.assertEqual(_get_oui("00:C0:CA:11:22:33"), "00:c0:ca")

    def test_empty_mac(self):
        self.assertEqual(_get_oui(""), "")

    def test_none_mac(self):
        self.assertEqual(_get_oui(None), "")

    def test_short_mac(self):
        self.assertEqual(_get_oui("00:C0"), "")


# ═══════════════════════════════════════════════════════════════════
#  _eval_pineapple — WiFi Pineapple / KARMA platform detection
# ═══════════════════════════════════════════════════════════════════

class TestEvalPineapple(EvalToolsTestBase):

    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(first_seen=now - 60, last_seen=now)
        dev.frame_count = kwargs.get("frame_count", 10)
        for ssid in kwargs.get("ssids", []):
            dev.ssids_probed.add(ssid)
        return dev

    def test_none_dev_returns_false(self):
        triggered, _ = _eval_pineapple("00:0C:43:11:22:33", None, {})
        self.assertFalse(triggered)

    def test_hak5_oui_with_ssids_triggers(self):
        """Pineapple OUI (Ralink 00:0c:43) + SSID pool activity = flag."""
        dev = self._make_dev(frame_count=5)
        # Hak5 OUI lowers behavioral threshold to 5 SSIDs
        dev.ssids_probed = {"Net1", "Net2", "Net3", "Net4", "Net5", "Net6"}
        triggered, details = _eval_pineapple("00:0C:43:11:22:33", dev, {})
        self.assertTrue(triggered)
        self.assertIn("SSID pool", details)

    def test_hak5_oui_zero_frames_no_trigger(self):
        """Pineapple OUI but frame_count=0 should not trigger."""
        dev = self._make_dev(frame_count=0)
        triggered, _ = _eval_pineapple("00:0C:43:11:22:33", dev, {})
        self.assertFalse(triggered)

    def test_non_hak5_many_ssids_triggers(self):
        """Non-Hak5 OUI with >10 beaconed SSIDs = SSID pool attack."""
        ssids = [f"Network_{i}" for i in range(12)]
        dev = self._make_dev(ssids=ssids)
        triggered, details = _eval_pineapple("AA:BB:CC:DD:EE:FF", dev, {"vendor": "Generic"})
        self.assertTrue(triggered)
        self.assertIn("SSID pool", details)
        self.assertIn("12 SSIDs", details)

    def test_non_hak5_few_ssids_no_trigger(self):
        """Non-Hak5 with <10 SSIDs should not trigger."""
        ssids = [f"Network_{i}" for i in range(5)]
        dev = self._make_dev(ssids=ssids)
        triggered, _ = _eval_pineapple("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_karma_probe_response_triggers(self):
        """>10 SSIDs in probe_response_tracker = karma attack."""
        dev = self._make_dev()
        bssid = "AA:BB:CC:DD:EE:FF"
        with state.lock:
            for i in range(12):
                state.probe_response_tracker[bssid].add(f"SSID_{i}")
        triggered, details = _eval_pineapple(bssid, dev, {"vendor": "Unknown"})
        self.assertTrue(triggered)
        self.assertIn("Karma attack", details)
        self.assertIn("12", details)

    def test_hak5_oui_prefix_recognized(self):
        """Verify Pineapple OUI prefixes are in HAK5_OUIS.
        NOTE: 00:C0:CA is ALFA Inc (not Hak5). Pineapple uses MediaTek/Ralink."""
        self.assertIn("00:0c:43", HAK5_OUIS)  # Ralink
        self.assertIn("00:17:7c", HAK5_OUIS)  # MediaTek

    def test_normal_device_no_trigger(self):
        """Normal device (few SSIDs, no Hak5 OUI, no karma) returns false."""
        dev = self._make_dev(ssids=["HomeNet"], frame_count=100)
        triggered, _ = _eval_pineapple("D4:6E:0E:11:22:33", dev, {})
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_flipper — Flipper Zero WiFi board (ESP32-based)
# ═══════════════════════════════════════════════════════════════════

class TestEvalFlipper(EvalToolsTestBase):

    def _make_dev(self, **kwargs):
        now = time.time()
        first_seen = kwargs.get("first_seen", now - 300)
        dev = DeviceState(first_seen=first_seen, last_seen=now)
        dev.frame_count = kwargs.get("frame_count", 10)
        for ssid in kwargs.get("ssids", []):
            dev.ssids_probed.add(ssid)
        return dev

    def test_none_dev_returns_false(self):
        triggered, _ = _eval_flipper("24:0A:C4:11:22:33", None, {})
        self.assertFalse(triggered)

    def test_non_esp32_oui_returns_false(self):
        """Non-ESP32 OUI should immediately return false."""
        dev = self._make_dev(frame_count=100, ssids=[f"N{i}" for i in range(10)])
        triggered, _ = _eval_flipper("D4:6E:0E:11:22:33", dev, {})
        self.assertFalse(triggered)

    def test_esp32_deauth_burst_triggers(self):
        """ESP32 OUI + >5 deauths/min = Flipper Zero deauth mode."""
        now = time.time()
        bssid = "24:0A:C4:11:22:33"
        dev = self._make_dev(frame_count=20)

        # Seed deauth source tracker with 10 recent deauths
        with state.lock:
            for i in range(10):
                state.deauth_source_tracker[bssid].append(
                    (now - i * 2, "FF:FF:FF:FF:FF:FF")
                )

        triggered, details = _eval_flipper(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("ESP32", details)
        self.assertIn("deauths/min", details)

    def test_esp32_ssid_flooding_triggers(self):
        """ESP32 OUI + >5 SSIDs = beacon spam mode."""
        now = time.time()
        bssid = "24:6F:28:11:22:33"
        ssids = [f"FakeNet_{i}" for i in range(8)]
        dev = self._make_dev(ssids=ssids, first_seen=now - 10, frame_count=60)

        # Also need deauth or frame burst to reach score>=40
        with state.lock:
            for i in range(6):
                state.deauth_source_tracker[bssid].append(
                    (now - i, "FF:FF:FF:FF:FF:FF")
                )

        triggered, details = _eval_flipper(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("SSIDs", details)

    def test_esp32_rapid_blast_triggers(self):
        """ESP32 OUI + new device blasting frames = Flipper just activated."""
        now = time.time()
        bssid = "24:0A:C4:99:88:77"
        dev = self._make_dev(first_seen=now - 30, frame_count=80)

        # Need another indicator (deauths) to reach score>=40
        with state.lock:
            for i in range(8):
                state.deauth_source_tracker[bssid].append(
                    (now - i, "AA:BB:CC:DD:EE:FF")
                )

        triggered, details = _eval_flipper(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("frames in", details)

    def test_esp32_idle_no_trigger(self):
        """ESP32 OUI but idle device (few frames, no deauths) should not trigger."""
        bssid = "24:0A:C4:11:22:33"
        dev = self._make_dev(frame_count=5)
        triggered, _ = _eval_flipper(bssid, dev, {})
        self.assertFalse(triggered)

    def test_all_esp32_ouis_recognized(self):
        """Verify known ESP32 OUI prefixes are in the set."""
        for oui in ["24:0a:c4", "24:6f:28", "30:ae:a4", "a4:cf:12"]:
            self.assertIn(oui, ESP32_OUIS, f"Missing ESP32 OUI: {oui}")


# ═══════════════════════════════════════════════════════════════════
#  _eval_evil_twin_tool — hostapd-mana / wifiphisher detection
# ═══════════════════════════════════════════════════════════════════

class TestEvalEvilTwinTool(EvalToolsTestBase):

    def _make_dev(self, **kwargs):
        now = time.time()
        first_seen = kwargs.get("first_seen", now - 30)
        dev = DeviceState(first_seen=first_seen, last_seen=now)
        dev.frame_count = kwargs.get("frame_count", 10)
        return dev

    def test_none_dev_returns_false(self):
        triggered, _ = _eval_evil_twin_tool("AA:BB:CC:DD:EE:FF", None, {})
        self.assertFalse(triggered)

    def test_mana_karma_triggers(self):
        """Device responding to >5 different probe SSIDs = MANA-style karma."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            for i in range(8):
                state.probe_response_tracker[bssid].add(f"Victim_SSID_{i}")

        triggered, details = _eval_evil_twin_tool(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("MANA", details)
        self.assertIn("8", details)

    def test_few_responses_no_trigger(self):
        """Device responding to <5 SSIDs should not trigger."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = self._make_dev()
        with state.lock:
            for i in range(3):
                state.probe_response_tracker[bssid].add(f"SSID_{i}")

        triggered, _ = _eval_evil_twin_tool(bssid, dev, {})
        self.assertFalse(triggered)

    def test_wifiphisher_pattern_triggers(self):
        """Deauth on legit AP + new clone AP with same SSID = wifiphisher."""
        now = time.time()
        legit_bssid = "11:22:33:44:55:66"
        rogue_bssid = "AA:BB:CC:DD:EE:FF"
        ssid = "CorpWiFi"

        dev = self._make_dev(first_seen=now - 20, frame_count=5)

        with state.lock:
            # Legit AP has this SSID
            state.ssid_bssid_map[ssid] = {(legit_bssid, now - 60)}
            # Legit AP is getting deauth-flooded
            for i in range(15):
                state.deauth_source_tracker[legit_bssid].append(
                    (now - i, "FF:FF:FF:FF:FF:FF")
                )

        triggered, details = _eval_evil_twin_tool(
            rogue_bssid, dev, {"ssid": ssid}
        )
        self.assertTrue(triggered)
        self.assertIn("Wifiphisher", details)
        self.assertIn(legit_bssid, details)

    def test_wifiphisher_old_clone_no_trigger(self):
        """Clone AP that's been around >60s should not trigger wifiphisher."""
        now = time.time()
        legit_bssid = "11:22:33:44:55:66"
        rogue_bssid = "AA:BB:CC:DD:EE:FF"
        ssid = "CorpWiFi"

        dev = self._make_dev(first_seen=now - 120)  # > 60s old

        with state.lock:
            state.ssid_bssid_map[ssid] = {(legit_bssid, now - 60)}
            for i in range(15):
                state.deauth_source_tracker[legit_bssid].append(
                    (now - i, "FF:FF:FF:FF:FF:FF")
                )

        triggered, _ = _eval_evil_twin_tool(rogue_bssid, dev, {"ssid": ssid})
        self.assertFalse(triggered)

    def test_hidden_ssid_no_wifiphisher(self):
        """Hidden SSID should not trigger wifiphisher check."""
        dev = self._make_dev()
        triggered, _ = _eval_evil_twin_tool(
            "AA:BB:CC:DD:EE:FF", dev, {"ssid": "<HIDDEN>"}
        )
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_rogue_adapter — USB implant / O.MG cable detection
# ═══════════════════════════════════════════════════════════════════

class TestEvalRogueAdapter(EvalToolsTestBase):

    def _make_dev(self, **kwargs):
        now = time.time()
        dev = DeviceState(first_seen=now - 60, last_seen=now)
        dev.frame_count = kwargs.get("frame_count", 25)
        return dev

    def test_none_dev_returns_false(self):
        triggered, _ = _eval_rogue_adapter("24:0A:C4:11:22:33", None, {})
        self.assertFalse(triggered)

    def test_non_espressif_realtek_oui_returns_false(self):
        """Non-Espressif/Realtek OUI should return false immediately."""
        dev = self._make_dev(frame_count=50)
        triggered, _ = _eval_rogue_adapter(
            "D4:6E:0E:11:22:33", dev, {"signal_dbm": -20}
        )
        self.assertFalse(triggered)

    def test_esp32_close_range_no_probes_triggers(self):
        """ESP32 OUI + very close (-20 dBm) + data only = USB implant."""
        bssid = "24:0A:C4:11:22:33"
        dev = self._make_dev(frame_count=30)

        triggered, details = _eval_rogue_adapter(
            bssid, dev, {"signal_dbm": -20, "frame_type": "DATA"}
        )
        self.assertTrue(triggered)
        self.assertIn("USB implant", details)
        self.assertIn("-20", details)

    def test_realtek_close_range_triggers(self):
        """Realtek OUI + close range + no probes = rogue adapter."""
        bssid = "00:E0:4C:11:22:33"
        dev = self._make_dev(frame_count=25)

        triggered, details = _eval_rogue_adapter(
            bssid, dev, {"signal_dbm": -15}
        )
        self.assertTrue(triggered)
        self.assertIn("USB implant", details)

    def test_far_range_no_trigger(self):
        """Espressif device at normal range (-60 dBm) should not trigger."""
        bssid = "24:0A:C4:11:22:33"
        dev = self._make_dev(frame_count=30)

        triggered, _ = _eval_rogue_adapter(
            bssid, dev, {"signal_dbm": -60}
        )
        self.assertFalse(triggered)

    def test_device_with_probes_no_trigger(self):
        """Device that sends probes is a normal client, not an implant."""
        bssid = "24:0A:C4:11:22:33"
        dev = self._make_dev(frame_count=30)
        with state.lock:
            state.probe_tracker[bssid] = {"HomeWiFi"}

        triggered, _ = _eval_rogue_adapter(
            bssid, dev, {"signal_dbm": -20}
        )
        self.assertFalse(triggered)

    def test_low_frame_count_no_trigger(self):
        """<10 frames is not enough evidence."""
        bssid = "24:0A:C4:11:22:33"
        dev = self._make_dev(frame_count=5)

        triggered, _ = _eval_rogue_adapter(
            bssid, dev, {"signal_dbm": -20}
        )
        self.assertFalse(triggered)


# ═══════════════════════════════════════════════════════════════════
#  _eval_deauth_tool — Dedicated deauth tool detection
# ═══════════════════════════════════════════════════════════════════

class TestEvalDeauthTool(EvalToolsTestBase):

    def test_no_deauth_activity_returns_false(self):
        dev = DeviceState(first_seen=time.time() - 60, last_seen=time.time())
        triggered, _ = _eval_deauth_tool("AA:BB:CC:DD:EE:FF", dev, {})
        self.assertFalse(triggered)

    def test_broadcast_deauth_flood_triggers(self):
        """>50 broadcast deauths/min = deauth tool."""
        now = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=now - 60, last_seen=now)

        with state.lock:
            for i in range(60):
                state.deauth_source_tracker[bssid].append(
                    (now - i * 0.5, "ff:ff:ff:ff:ff:ff")
                )

        triggered, details = _eval_deauth_tool(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("broadcast deauths", details)

    def test_many_unique_targets_triggers(self):
        """>5 unique targets in 60s = targeted deauth tool."""
        now = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=now - 60, last_seen=now)

        with state.lock:
            for i in range(8):
                target = f"VV:VV:VV:VV:VV:{i:02X}"
                state.deauth_source_tracker[bssid].append((now - i, target))

        triggered, details = _eval_deauth_tool(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("unique victims", details)

    def test_massive_deauth_volume_triggers(self):
        """>100 total deauths/min = deauth tool."""
        now = time.time()
        bssid = "18:FE:34:11:22:33"  # ESP8266 OUI
        dev = DeviceState(first_seen=now - 60, last_seen=now)

        with state.lock:
            for i in range(120):
                target = f"VV:VV:VV:VV:{i % 3:02X}:00"
                state.deauth_source_tracker[bssid].append(
                    (now - i * 0.4, target)
                )

        triggered, details = _eval_deauth_tool(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("total deauths", details)
        self.assertIn("ESP8266 deauther", details)

    def test_esp32_deauther_identified(self):
        """ESP32 OUI in details when detected as deauth tool."""
        now = time.time()
        bssid = "24:0A:C4:11:22:33"  # ESP32 OUI
        dev = DeviceState(first_seen=now - 60, last_seen=now)

        with state.lock:
            for i in range(55):
                state.deauth_source_tracker[bssid].append(
                    (now - i * 0.5, "ff:ff:ff:ff:ff:ff")
                )

        triggered, details = _eval_deauth_tool(bssid, dev, {})
        self.assertTrue(triggered)
        self.assertIn("ESP32 deauther", details)

    def test_few_deauths_no_trigger(self):
        """Normal deauth count (<50 broadcast, <5 targets) should not trigger."""
        now = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=now - 60, last_seen=now)

        with state.lock:
            for i in range(3):
                state.deauth_source_tracker[bssid].append(
                    (now - i, "ff:ff:ff:ff:ff:ff")
                )

        triggered, _ = _eval_deauth_tool(bssid, dev, {})
        self.assertFalse(triggered)

    def test_old_deauths_outside_window_no_trigger(self):
        """Deauths older than 60s should not count."""
        now = time.time()
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=now - 300, last_seen=now)

        with state.lock:
            for i in range(60):
                state.deauth_source_tracker[bssid].append(
                    (now - 120 - i, "ff:ff:ff:ff:ff:ff")  # All >60s old
                )

        triggered, _ = _eval_deauth_tool(bssid, dev, {})
        self.assertFalse(triggered)


if __name__ == "__main__":
    unittest.main()
