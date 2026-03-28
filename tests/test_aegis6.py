"""
Aegis-6 Unit Tests
Run: python -m pytest tests/test_aegis6.py -v
"""

import time
import math
import pytest
import numpy as np
from collections import deque
from queue import Empty


# ══════════════════════════════════════════════════════════════════
#  1. Models
# ══════════════════════════════════════════════════════════════════

class TestDeviceState:
    def test_canonical_fields_exist(self):
        from models import DeviceState
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        assert hasattr(dev, "signal_history")
        assert hasattr(dev, "ssids_probed")
        assert hasattr(dev, "channels_seen")
        assert isinstance(dev.signal_history, deque)
        assert isinstance(dev.ssids_probed, set)
        assert isinstance(dev.channels_seen, set)

    def test_backward_compat_aliases(self):
        from models import DeviceState
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.signal_history.append(-50)
        dev.ssids_probed.add("TestSSID")
        dev.channels_seen.add(6)

        # Aliases should point to same data
        assert dev.signals is dev.signal_history
        assert dev.ssids is dev.ssids_probed
        assert dev.channels is dev.channels_seen
        assert -50 in dev.signals
        assert "TestSSID" in dev.ssids
        assert 6 in dev.channels

    def test_default_values(self):
        from models import DeviceState
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        assert dev.vendor == "Unknown"
        assert dev.security == "OPEN"
        assert dev.he_capable is False
        assert dev.mfp_capable is False
        assert dev.device_type == "WIFI"
        assert dev.frame_count == 0
        assert dev.last_anomaly == ""
        assert dev.last_ssid == ""

    def test_deque_maxlen(self):
        from models import DeviceState
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        for i in range(300):
            dev.signal_history.append(-50 + i)
        assert len(dev.signal_history) == 200  # maxlen=200

    def test_independent_instances(self):
        """Ensure dataclass field defaults aren't shared across instances."""
        from models import DeviceState
        now = time.time()
        dev1 = DeviceState(first_seen=now, last_seen=now)
        dev2 = DeviceState(first_seen=now, last_seen=now)
        dev1.ssids_probed.add("Net1")
        assert "Net1" not in dev2.ssids_probed


class TestMACFingerprint:
    def test_identical_fingerprints(self):
        from models import MACFingerprint
        fp1 = MACFingerprint(
            supported_rates=(1, 2, 5, 11),
            ht_capabilities=b"\x00" * 26,
        )
        fp2 = MACFingerprint(
            supported_rates=(1, 2, 5, 11),
            ht_capabilities=b"\x00" * 26,
        )
        assert fp1.similarity(fp2) == 1.0

    def test_different_fingerprints(self):
        from models import MACFingerprint
        fp1 = MACFingerprint(supported_rates=(1, 2, 5, 11))
        fp2 = MACFingerprint(supported_rates=(6, 12, 24, 48))
        assert fp1.similarity(fp2) == 0.0

    def test_partial_match(self):
        from models import MACFingerprint
        fp1 = MACFingerprint(
            supported_rates=(1, 2, 5, 11),
            ht_capabilities=b"\x00" * 26,
        )
        fp2 = MACFingerprint(
            supported_rates=(1, 2, 5, 11),
            ht_capabilities=b"\xFF" * 26,
        )
        assert fp1.similarity(fp2) == 0.5  # rates match, HT doesn't

    def test_empty_fingerprints(self):
        from models import MACFingerprint
        fp1 = MACFingerprint()
        fp2 = MACFingerprint()
        assert fp1.similarity(fp2) == 0.0  # no checks → 0/0 → 0


class TestTransmitEvent:
    def test_default_signal(self):
        from models import TransmitEvent
        evt = TransmitEvent(timestamp=1.0, bssid="AA:BB:CC:DD:EE:FF",
                            frame_size=100, channel=6)
        assert evt.signal_dbm == -100


class TestAlertRecord:
    def test_creation(self):
        from models import AlertRecord
        a = AlertRecord(timestamp=1.0, bssid="AA:BB:CC:DD:EE:FF",
                        anomaly_type="EVIL_TWIN", severity="HIGH",
                        details="test")
        assert a.severity == "HIGH"
        assert a.details == "test"


# ══════════════════════════════════════════════════════════════════
#  2. OUI / MAC Utilities
# ══════════════════════════════════════════════════════════════════

class TestOUI:
    def test_is_randomized_mac_true(self):
        from oui import is_randomized_mac
        # Bit 1 of first octet set = locally administered
        assert is_randomized_mac("02:00:00:00:00:00") is True
        assert is_randomized_mac("06:11:22:33:44:55") is True
        assert is_randomized_mac("FA:11:22:33:44:55") is True

    def test_is_randomized_mac_false(self):
        from oui import is_randomized_mac
        assert is_randomized_mac("00:11:22:33:44:55") is False
        assert is_randomized_mac("AC:DE:48:00:11:22") is False

    def test_is_randomized_mac_edge_cases(self):
        from oui import is_randomized_mac
        assert is_randomized_mac("") is False
        assert is_randomized_mac("ZZ") is False
        assert is_randomized_mac(None) is False

    def test_get_vendor_unknown(self):
        from oui import get_vendor
        assert get_vendor("AA:BB:CC:DD:EE:FF") == "Unknown"
        assert get_vendor("") == "Unknown"

    def test_get_vendor_with_data(self):
        from oui import get_vendor
        from state import state
        state.oui_db["00:11:22"] = "TestVendor"
        assert get_vendor("00:11:22:33:44:55") == "TestVendor"
        del state.oui_db["00:11:22"]


# ══════════════════════════════════════════════════════════════════
#  3. Analysis — Pure Functions
# ══════════════════════════════════════════════════════════════════

class TestFrequency:
    def test_2g_channels(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(1) == 2412
        assert get_frequency_from_channel(6) == 2437
        assert get_frequency_from_channel(11) == 2462
        assert get_frequency_from_channel(14) == 2484

    def test_5g_channels(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(36) == 5180
        assert get_frequency_from_channel(149) == 5745
        assert get_frequency_from_channel(165) == 5825

    def test_6g_channels(self):
        from analysis import get_frequency_from_channel
        # 6 GHz: 5950 + ch*5
        assert get_frequency_from_channel(1) == 2412  # ambiguous — 2.4 GHz ch1
        assert get_frequency_from_channel(197) == 5950 + 197 * 5


class TestDistance:
    def test_basic_distance(self):
        from analysis import calculate_distance
        d = calculate_distance(-50, 2412)
        assert d > 0
        assert isinstance(d, float)

    def test_weaker_signal_farther(self):
        from analysis import calculate_distance
        d_near = calculate_distance(-40, 2412)
        d_far = calculate_distance(-70, 2412)
        assert d_far > d_near

    def test_invalid_signal(self):
        from analysis import calculate_distance
        assert calculate_distance(0, 2412) == 0.0
        assert calculate_distance(10, 2412) == 0.0

    def test_invalid_frequency(self):
        from analysis import calculate_distance
        assert calculate_distance(-50, 0) == 0.0


class TestEntropy:
    def test_empty(self):
        from analysis import calculate_entropy
        assert calculate_entropy(b"") == 0.0

    def test_uniform_bytes(self):
        from analysis import calculate_entropy
        data = bytes(range(256)) * 4
        e = calculate_entropy(data)
        assert e > 7.9  # Near-max entropy for 256 symbols

    def test_single_byte(self):
        from analysis import calculate_entropy
        e = calculate_entropy(b"\x00" * 100)
        assert e == 0.0  # All same → zero entropy

    def test_two_symbols(self):
        from analysis import calculate_entropy
        data = b"\x00" * 50 + b"\xFF" * 50
        e = calculate_entropy(data)
        assert 0.9 < e < 1.1  # ~1.0 bit for two equally likely symbols


class TestDiscoveryChannels:
    def test_all_channels(self):
        from analysis import get_discovery_channels
        all_ch = get_discovery_channels("all")
        assert len(all_ch) > 50  # 2G + 5G + 6G

    def test_band_filter(self):
        from analysis import get_discovery_channels
        ch_2g = get_discovery_channels("2ghz")
        ch_5g = get_discovery_channels("5ghz")
        ch_6g = get_discovery_channels("6ghz")
        assert all(c <= 14 for c in ch_2g)
        assert all(c >= 36 for c in ch_5g)
        assert len(ch_6g) > 20


# ══════════════════════════════════════════════════════════════════
#  4. State — emit_alert and Cooldowns
# ══════════════════════════════════════════════════════════════════

class TestEmitAlert:
    def setup_method(self):
        from state import state
        state._alert_cooldowns.clear()
        # Drain queues
        while not state.alert_queue.empty():
            try:
                state.alert_queue.get_nowait()
            except Empty:
                break
        state.recent_alerts.clear()
        state._alert_callbacks.clear()
        # Move start_time to the past so startup grace period is expired
        state.start_time = time.time() - 200

    def test_alert_emitted(self):
        from state import state
        state.emit_alert("TEST_ALERT", "AA:BB:CC:DD:EE:FF", "HIGH", "test details")
        assert not state.alert_queue.empty()
        alert = state.alert_queue.get_nowait()
        assert alert.anomaly_type == "TEST_ALERT"
        assert alert.severity == "HIGH"

    def test_cooldown_blocks_duplicate(self):
        from state import state
        state.emit_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "first", cooldown=60.0)
        state.emit_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "second", cooldown=60.0)
        # Only one should be in queue
        alert1 = state.alert_queue.get_nowait()
        with pytest.raises(Empty):
            state.alert_queue.get_nowait()

    def test_different_bssid_not_cooled(self):
        from state import state
        state.emit_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "first", cooldown=60.0)
        state.emit_alert("DEAUTH", "11:22:33:44:55:66", "HIGH", "second", cooldown=60.0)
        a1 = state.alert_queue.get_nowait()
        a2 = state.alert_queue.get_nowait()
        assert a1.bssid != a2.bssid

    def test_different_type_not_cooled(self):
        from state import state
        state.emit_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "first", cooldown=60.0)
        state.emit_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:FF", "HIGH", "second", cooldown=60.0)
        a1 = state.alert_queue.get_nowait()
        a2 = state.alert_queue.get_nowait()
        assert a1.anomaly_type != a2.anomaly_type

    def test_recent_alerts_populated(self):
        from state import state
        state.emit_alert("TEST", "AA:BB:CC:DD:EE:FF", "LOW", "test")
        assert len(state.recent_alerts) == 1

    def test_callbacks_called(self):
        from state import state
        called = []
        state._alert_callbacks.append(
            lambda atype, bssid, sev, det: called.append((atype, sev))
        )
        state.emit_alert("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "x")
        assert len(called) == 1
        assert called[0] == ("TEST", "HIGH")

    def test_callback_error_doesnt_crash(self):
        from state import state
        state._alert_callbacks.append(lambda *a: 1/0)  # will raise
        state.emit_alert("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "x")
        # Should not raise — error is logged and swallowed
        assert len(state.recent_alerts) == 1


class TestGlobalState:
    def test_repr(self):
        from state import state
        r = repr(state)
        assert "GlobalState" in r
        assert "devices=" in r

    def test_fresh_state(self):
        from state import GlobalState
        s = GlobalState()
        assert len(s.device_history) == 0
        assert len(s.ble_devices) == 0
        assert s.monitor_mode_active is False
        assert s.pcap_active is False


# ══════════════════════════════════════════════════════════════════
#  5. Config
# ══════════════════════════════════════════════════════════════════

class TestConfig:
    def test_defaults_loaded(self):
        from config import CONFIG
        assert "wifi_interface" in CONFIG
        assert "pcap_max_size_mb" in CONFIG
        assert "pcap_max_duration_sec" in CONFIG
        assert CONFIG["web_port"] == 5000

    def test_pcap_rotation_defaults(self):
        from config import CONFIG
        assert CONFIG["pcap_max_size_mb"] == 100
        assert CONFIG["pcap_max_duration_sec"] == 3600

    def test_detection_thresholds(self):
        from config import CONFIG
        assert CONFIG["deauth_threshold"] > 0
        assert CONFIG["burst_threshold"] > 0
        assert CONFIG["correlation_threshold"] > 0
        assert CONFIG["correlation_threshold"] <= 1.0


# ══════════════════════════════════════════════════════════════════
#  6. Alerts Human
# ══════════════════════════════════════════════════════════════════

class TestAlertsHuman:
    def test_known_alert(self):
        from alerts_human import get_alert_info
        info = get_alert_info("EVIL_TWIN")
        assert "title" in info
        assert "icon" in info
        assert "summary" in info
        assert "action" in info
        assert "Evil" in info["title"] or "Twin" in info["title"]

    def test_unknown_alert_fallback(self):
        from alerts_human import get_alert_info
        info = get_alert_info("TOTALLY_FAKE_ALERT_TYPE")
        assert info["title"] == "Unknown Alert"

    def test_all_severity_types_have_info(self):
        from alerts_human import get_alert_info
        known_types = [
            "EVIL_TWIN", "DEAUTH_FLOOD", "KARMA_ATTACK",
            "BURST_EXFIL", "CHAIN_EXFIL_MULTI_HOP",
        ]
        for t in known_types:
            info = get_alert_info(t)
            assert info["title"] != "Unknown Alert", f"Missing info for {t}"


# ══════════════════════════════════════════════════════════════════
#  7. Rules Engine — Cooldowns & Mechanics
# ══════════════════════════════════════════════════════════════════

class TestRuleCooldown:
    def test_can_fire_initially(self):
        from rules_engine import Rule, Severity, RuleCategory
        r = Rule(id="TEST", name="Test", description="",
                 category=RuleCategory.ANOMALY, severity=Severity.HIGH,
                 cooldown_sec=60.0)
        assert r.can_fire("AA:BB:CC:DD:EE:FF") is True

    def test_cooldown_blocks(self):
        from rules_engine import Rule, Severity, RuleCategory
        r = Rule(id="TEST", name="Test", description="",
                 category=RuleCategory.ANOMALY, severity=Severity.HIGH,
                 cooldown_sec=60.0)
        r.mark_fired("AA:BB:CC:DD:EE:FF")
        assert r.can_fire("AA:BB:CC:DD:EE:FF") is False

    def test_cooldown_per_bssid(self):
        from rules_engine import Rule, Severity, RuleCategory
        r = Rule(id="TEST", name="Test", description="",
                 category=RuleCategory.ANOMALY, severity=Severity.HIGH,
                 cooldown_sec=60.0)
        r.mark_fired("AA:BB:CC:DD:EE:FF")
        assert r.can_fire("11:22:33:44:55:66") is True

    def test_reset_cooldowns(self):
        from rules_engine import Rule, Severity, RuleCategory
        r = Rule(id="TEST", name="Test", description="",
                 category=RuleCategory.ANOMALY, severity=Severity.HIGH,
                 cooldown_sec=60.0)
        r.mark_fired("AA:BB:CC:DD:EE:FF")
        r.reset_cooldown()
        assert r.can_fire("AA:BB:CC:DD:EE:FF") is True


class TestRulesEngine:
    def test_initialization(self):
        from rules_engine import RulesEngine
        engine = RulesEngine()
        assert len(engine.rules) > 0

    def test_get_stats(self):
        from rules_engine import RulesEngine
        engine = RulesEngine()
        stats = engine.get_stats()
        assert "total_rules" in stats
        assert "enabled_rules" in stats
        assert "rules" in stats
        assert stats["total_rules"] > 0

    def test_toggle_rule(self):
        from rules_engine import RulesEngine
        engine = RulesEngine()
        rule_id = list(engine.rules.keys())[0]
        original = engine.rules[rule_id].enabled
        result = engine.toggle_rule(rule_id)
        assert result["enabled"] != original

    def test_toggle_nonexistent(self):
        from rules_engine import RulesEngine
        engine = RulesEngine()
        result = engine.toggle_rule("FAKE_RULE_999")
        assert "error" in result


# ══════════════════════════════════════════════════════════════════
#  8. Correlation Engine
# ══════════════════════════════════════════════════════════════════

class TestCorrelationEngine:
    def test_init(self):
        from correlation import CorrelationEngine
        ce = CorrelationEngine()
        assert ce.analysis_interval > 0
        assert len(ce.tx_events) == 0

    def test_add_event(self):
        from correlation import CorrelationEngine
        from models import TransmitEvent
        ce = CorrelationEngine()
        evt = TransmitEvent(timestamp=time.time(), bssid="AA:BB:CC:DD:EE:FF",
                            frame_size=100, channel=6)
        ce.add_event(evt)
        assert len(ce.tx_events["AA:BB:CC:DD:EE:FF"]) == 1

    def test_prune_old_events(self):
        from correlation import CorrelationEngine
        from models import TransmitEvent
        ce = CorrelationEngine()
        old_time = time.time() - 300  # 5 min ago (beyond default window)
        for i in range(10):
            ce.add_event(TransmitEvent(
                timestamp=old_time + i, bssid="AA:BB:CC:DD:EE:FF",
                frame_size=100, channel=6,
            ))
        ce._prune_events(time.time())
        assert len(ce.tx_events.get("AA:BB:CC:DD:EE:FF", [])) == 0


class TestDistributedBurstDetector:
    def test_init(self):
        from correlation import DistributedBurstDetector
        dbd = DistributedBurstDetector()
        assert dbd._total_bytes == 0

    def test_add_frame(self):
        from correlation import DistributedBurstDetector
        dbd = DistributedBurstDetector()
        dbd.add_frame("AA:BB:CC:DD:EE:FF", time.time(), 1000)
        assert dbd._total_bytes == 1000
        assert dbd._device_bytes["AA:BB:CC:DD:EE:FF"] == 1000

    def test_check_device_no_burst(self):
        from correlation import DistributedBurstDetector
        dbd = DistributedBurstDetector()
        dbd.add_frame("AA:BB:CC:DD:EE:FF", time.time(), 100)
        result = dbd.check_device("AA:BB:CC:DD:EE:FF")
        assert result is not None
        assert result["triggered"] is False

    def test_check_unknown_device(self):
        from correlation import DistributedBurstDetector
        dbd = DistributedBurstDetector()
        result = dbd.check_device("UNKNOWN")
        assert result is None


# ══════════════════════════════════════════════════════════════════
#  9. BLE RPA Detection (btrpa_bridge)
# ══════════════════════════════════════════════════════════════════

class TestRPADetection:
    def test_is_rpa_true(self):
        from btrpa_bridge import is_rpa
        # First octet bits 7-6 = 01 → RPA
        assert is_rpa("4A:11:22:33:44:55") is True
        assert is_rpa("7F:11:22:33:44:55") is True

    def test_is_rpa_false(self):
        from btrpa_bridge import is_rpa
        assert is_rpa("00:11:22:33:44:55") is False
        assert is_rpa("FF:11:22:33:44:55") is False
        assert is_rpa("80:11:22:33:44:55") is False

    def test_is_rpa_invalid(self):
        from btrpa_bridge import is_rpa
        assert is_rpa("") is False
        assert is_rpa("not-a-mac") is False


# ══════════════════════════════════════════════════════════════════
#  10. PCAP Rotation Logic
# ══════════════════════════════════════════════════════════════════

class TestPCAPRotation:
    def test_no_rotation_when_inactive(self):
        from system_control import check_pcap_rotation
        from state import state
        state.pcap_active = False
        assert check_pcap_rotation() is False

    def test_no_rotation_when_no_file(self):
        from system_control import check_pcap_rotation
        from state import state
        state.pcap_active = True
        state.pcap_file = None
        assert check_pcap_rotation() is False
        state.pcap_active = False  # cleanup