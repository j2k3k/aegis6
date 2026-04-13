import time
import pytest
import unittest


from rules.eval_tools import (
    _eval_pineapple, _eval_flipper, _eval_evil_twin_tool,
    _eval_rogue_adapter, _eval_deauth_tool,
    HAK5_OUIS, ESP32_OUIS, _get_oui,
)
from models import DeviceState
from state import state


class EvalToolsTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.probe_response_tracker.clear()
            state.deauth_source_tracker.clear()
            state.probe_tracker.clear()
            state.ssid_bssid_map.clear()
            state.device_history.clear()


@pytest.mark.parametrize("mac,expected", [
    ("00:C0:CA:11:22:33", "00:c0:ca"),
    ("", ""),
    (None, ""),
    ("00:C0", ""),
])
def test_get_oui(mac, expected):
    assert _get_oui(mac) == expected


@pytest.mark.parametrize("oui,ssid_count,should_trigger", [
    ("00:0C:43:11:22:33", 6, True),
    ("AA:BB:CC:DD:EE:FF", 12, True),
    ("AA:BB:CC:DD:EE:FF", 5, False),
])
def test_pineapple_detection(oui, ssid_count, should_trigger):
    now = time.time()
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    dev.frame_count = 10
    for i in range(ssid_count):
        dev.ssids_probed.add(f"Net_{i}")
    triggered, details = _eval_pineapple(oui, dev, {})
    if should_trigger:
        assert triggered
        assert "SSID pool" in details
    else:
        assert not triggered


def test_pineapple_none_dev():
    triggered, _ = _eval_pineapple("00:0C:43:11:22:33", None, {})
    assert not triggered


def test_pineapple_hak5_oui_zero_frames():
    now = time.time()
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    dev.frame_count = 0
    triggered, _ = _eval_pineapple("00:0C:43:11:22:33", dev, {})
    assert not triggered


def test_pineapple_karma_probe_response():
    now = time.time()
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    dev.frame_count = 10
    bssid = "AA:BB:CC:DD:EE:FF"
    with state.lock:
        for i in range(12):
            state.probe_response_tracker[bssid].add(f"SSID_{i}")
    triggered, details = _eval_pineapple(bssid, dev, {})
    assert triggered
    assert "Karma" in details


def test_hak5_ouis_recognized():
    assert "00:0c:43" in HAK5_OUIS
    assert "00:17:7c" in HAK5_OUIS


@pytest.mark.parametrize("oui,frame_count,deauth_count,should_trigger", [
    ("0C:FA:22:11:22:33", 20, 10, True),   # Flipper OUI — high confidence
    ("D4:6E:0E:11:22:33", 20, 10, False),  # Non-Espressif OUI
    ("24:0A:C4:11:22:33", 5, 0, False),    # Generic ESP32 OUI, no behavioral indicators
])
def test_flipper_detection(oui, frame_count, deauth_count, should_trigger):
    now = time.time()
    dev = DeviceState(first_seen=now - 300, last_seen=now)
    dev.frame_count = frame_count
    if deauth_count > 0:
        with state.lock:
            for i in range(deauth_count):
                state.deauth_source_tracker[oui].append(
                    (now - i * 2, "FF:FF:FF:FF:FF:FF")
                )
    triggered, _ = _eval_flipper(oui, dev, {})
    if should_trigger:
        assert triggered
    else:
        assert not triggered


def test_flipper_none_dev():
    triggered, _ = _eval_flipper("24:0A:C4:11:22:33", None, {})
    assert not triggered


def test_esp32_ouis_recognized():
    for oui in ["24:0a:c4", "24:6f:28", "30:ae:a4", "08:3a:f2"]:
        assert oui in ESP32_OUIS, f"Missing ESP32 OUI: {oui}"


@pytest.mark.parametrize("ssid_count,should_trigger", [
    (8, True),
    (3, False),
])
def test_evil_twin_mana_karma(ssid_count, should_trigger):
    now = time.time()
    bssid = "AA:BB:CC:DD:EE:FF"
    dev = DeviceState(first_seen=now - 30, last_seen=now)
    dev.frame_count = 10
    with state.lock:
        for i in range(ssid_count):
            state.probe_response_tracker[bssid].add(f"SSID_{i}")
    triggered, details = _eval_evil_twin_tool(bssid, dev, {})
    if should_trigger:
        assert triggered
        assert "MANA" in details
    else:
        assert not triggered


def test_evil_twin_wifiphisher_pattern():
    now = time.time()
    legit_bssid = "11:22:33:44:55:66"
    rogue_bssid = "AA:BB:CC:DD:EE:FF"
    ssid = "CorpWiFi"
    dev = DeviceState(first_seen=now - 20, last_seen=now)
    dev.frame_count = 5
    with state.lock:
        state.ssid_bssid_map[ssid] = {(legit_bssid, now - 60)}
        for i in range(15):
            state.deauth_source_tracker[legit_bssid].append(
                (now - i, "FF:FF:FF:FF:FF:FF")
            )
    triggered, details = _eval_evil_twin_tool(
        rogue_bssid, dev, {"ssid": ssid}
    )
    assert triggered
    assert "Wifiphisher" in details


def test_evil_twin_wifiphisher_old_clone_no_trigger():
    now = time.time()
    legit_bssid = "11:22:33:44:55:66"
    rogue_bssid = "AA:BB:CC:DD:EE:FF"
    ssid = "CorpWiFi"
    dev = DeviceState(first_seen=now - 120, last_seen=now)
    dev.frame_count = 5
    with state.lock:
        state.ssid_bssid_map[ssid] = {(legit_bssid, now - 60)}
        for i in range(15):
            state.deauth_source_tracker[legit_bssid].append(
                (now - i, "FF:FF:FF:FF:FF:FF")
            )
    triggered, _ = _eval_evil_twin_tool(rogue_bssid, dev, {"ssid": ssid})
    assert not triggered


def test_evil_twin_hidden_ssid_no_wifiphisher():
    now = time.time()
    dev = DeviceState(first_seen=now - 30, last_seen=now)
    dev.frame_count = 10
    triggered, _ = _eval_evil_twin_tool(
        "AA:BB:CC:DD:EE:FF", dev, {"ssid": "<HIDDEN>"}
    )
    assert not triggered


def test_evil_twin_none_dev():
    triggered, _ = _eval_evil_twin_tool("AA:BB:CC:DD:EE:FF", None, {})
    assert not triggered


@pytest.mark.parametrize("oui,signal,should_trigger", [
    ("24:0A:C4:11:22:33", -20, True),
    ("00:E0:4C:11:22:33", -15, True),
    ("24:0A:C4:11:22:33", -60, False),
    ("D4:6E:0E:11:22:33", -20, False),
])
def test_rogue_adapter_detection(oui, signal, should_trigger):
    now = time.time()
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    dev.frame_count = 25
    triggered, _ = _eval_rogue_adapter(oui, dev, {"signal_dbm": signal})
    if should_trigger:
        assert triggered
    else:
        assert not triggered


def test_rogue_adapter_none_dev():
    triggered, _ = _eval_rogue_adapter("24:0A:C4:11:22:33", None, {})
    assert not triggered


def test_rogue_adapter_with_probes_no_trigger():
    now = time.time()
    bssid = "24:0A:C4:11:22:33"
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    dev.frame_count = 25
    with state.lock:
        state.probe_tracker[bssid] = {"HomeWiFi"}
    triggered, _ = _eval_rogue_adapter(
        bssid, dev, {"signal_dbm": -20}
    )
    assert not triggered


def test_rogue_adapter_low_frame_count_no_trigger():
    now = time.time()
    bssid = "24:0A:C4:11:22:33"
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    dev.frame_count = 5
    triggered, _ = _eval_rogue_adapter(
        bssid, dev, {"signal_dbm": -20}
    )
    assert not triggered


@pytest.mark.parametrize("broadcast_count,target_count,should_trigger", [
    (55, 0, True),    # >50 broadcast = 40pts (score >= 40)
    (55, 8, True),    # >50 broadcast=40 + >5 targets=35 = 75pts
    (120, 0, True),   # >50 broadcast=40 + >100 total=30 = 70pts
    (3, 2, False),    # Below all thresholds
])
def test_deauth_tool_detection(broadcast_count, target_count, should_trigger):
    now = time.time()
    # Must use Espressif OUI for deauth tool detection
    bssid = "18:FE:34:AA:BB:CC"  # ESP8266 OUI
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    with state.lock:
        for i in range(broadcast_count):
            state.deauth_source_tracker[bssid].append(
                (now - i * 0.5, "ff:ff:ff:ff:ff:ff")
            )
        for i in range(target_count):
            target = f"VV:VV:VV:VV:VV:{i:02X}"
            state.deauth_source_tracker[bssid].append((now - i, target))
    triggered, _ = _eval_deauth_tool(bssid, dev, {})
    if should_trigger:
        assert triggered
    else:
        assert not triggered


def test_deauth_tool_esp8266_identified():
    now = time.time()
    bssid = "18:FE:34:11:22:33"
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    with state.lock:
        # 60 broadcast deauths (>50 = 40pts) + 60 targeted (total 120 >100 = 30pts)
        for i in range(60):
            state.deauth_source_tracker[bssid].append(
                (now - i * 0.4, "ff:ff:ff:ff:ff:ff")
            )
        for i in range(60):
            target = f"VV:VV:VV:VV:{i % 8:02X}:00"
            state.deauth_source_tracker[bssid].append(
                (now - i * 0.4, target)
            )
    triggered, details = _eval_deauth_tool(bssid, dev, {})
    assert triggered
    assert "ESP8266 deauther" in details


def test_deauth_tool_esp32_identified():
    now = time.time()
    bssid = "24:0A:C4:11:22:33"
    dev = DeviceState(first_seen=now - 60, last_seen=now)
    with state.lock:
        for i in range(55):
            state.deauth_source_tracker[bssid].append(
                (now - i * 0.5, "ff:ff:ff:ff:ff:ff")
            )
    triggered, details = _eval_deauth_tool(bssid, dev, {})
    assert triggered
    assert "ESP32/Marauder" in details


def test_deauth_tool_old_deauths_ignored():
    now = time.time()
    bssid = "AA:BB:CC:DD:EE:FF"
    dev = DeviceState(first_seen=now - 300, last_seen=now)
    with state.lock:
        for i in range(60):
            state.deauth_source_tracker[bssid].append(
                (now - 120 - i, "ff:ff:ff:ff:ff:ff")
            )
    triggered, _ = _eval_deauth_tool(bssid, dev, {})
    assert not triggered
