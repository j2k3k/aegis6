"""Aegis-6 Unit Tests"""
import time, pytest
from collections import deque
from queue import Empty
class TestDeviceState:
    def test_fields_and_types(self):
        from models import DeviceState
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        assert isinstance(dev.signal_history, deque) and dev.signal_history.maxlen == 200
        assert isinstance(dev.ssids_probed, set) and isinstance(dev.channels_seen, set)
    def test_backward_compat_aliases(self):
        from models import DeviceState
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.signal_history.append(-50)
        dev.ssids_probed.add("TestSSID")
        dev.channels_seen.add(6)
        assert dev.signals is dev.signal_history and dev.ssids is dev.ssids_probed
    @pytest.mark.parametrize("field,expected", [
        ("vendor", "Unknown"), ("security", "OPEN"), ("he_capable", False),
        ("mfp_capable", False), ("device_type", "WIFI"), ("frame_count", 0),
        ("last_anomaly", ""), ("last_ssid", ""),
    ])
    def test_defaults(self, field, expected):
        from models import DeviceState
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        assert getattr(dev, field) == expected
    def test_independent_instances(self):
        from models import DeviceState
        now = time.time()
        dev1, dev2 = DeviceState(first_seen=now, last_seen=now), DeviceState(first_seen=now, last_seen=now)
        dev1.ssids_probed.add("Net1")
        assert "Net1" not in dev2.ssids_probed

class TestMACFingerprint:
    @pytest.mark.parametrize("rates1,ht1,rates2,ht2,expected", [
        ((1, 2, 5, 11), b"\x00" * 26, (1, 2, 5, 11), b"\x00" * 26, 1.0),
        ((1, 2, 5, 11), None, (6, 12, 24, 48), None, 0.0),
        ((1, 2, 5, 11), b"\x00" * 26, (1, 2, 5, 11), b"\xFF" * 26, 0.5),
    ])
    def test_similarity(self, rates1, ht1, rates2, ht2, expected):
        from models import MACFingerprint
        fp1 = MACFingerprint(supported_rates=rates1, ht_capabilities=ht1)
        fp2 = MACFingerprint(supported_rates=rates2, ht_capabilities=ht2)
        assert fp1.similarity(fp2) == expected
    def test_empty_fingerprints(self):
        from models import MACFingerprint
        assert MACFingerprint().similarity(MACFingerprint()) == 0.0

class TestModels:
    def test_transmit_event_signal(self):
        from models import TransmitEvent
        evt = TransmitEvent(timestamp=1.0, bssid="AA:BB:CC:DD:EE:FF", frame_size=100, channel=6)
        assert evt.signal_dbm == -100
    def test_alert_record(self):
        from models import AlertRecord
        a = AlertRecord(timestamp=1.0, bssid="AA:BB:CC:DD:EE:FF", anomaly_type="EVIL_TWIN", severity="HIGH", details="test")
        assert a.severity == "HIGH" and a.details == "test"

class TestOUI:
    @pytest.mark.parametrize("mac,expected", [
        ("02:00:00:00:00:00", True), ("06:11:22:33:44:55", True), ("FA:11:22:33:44:55", True),
        ("00:11:22:33:44:55", False), ("AC:DE:48:00:11:22", False), ("", False), ("ZZ", False),
    ])
    def test_is_randomized_mac(self, mac, expected):
        from oui import is_randomized_mac
        assert is_randomized_mac(mac) is expected
    def test_get_vendor(self):
        from oui import get_vendor
        from state import state
        assert get_vendor("AA:BB:CC:DD:EE:FF") == "Unknown"
        state.oui_db["00:11:22"] = "TestVendor"
        assert get_vendor("00:11:22:33:44:55") == "TestVendor"
        del state.oui_db["00:11:22"]

class TestFrequency:
    @pytest.mark.parametrize("channel,freq", [
        (1, 2412), (6, 2437), (11, 2462), (14, 2484),
        (36, 5180), (149, 5745), (165, 5825),
    ])
    def test_get_frequency_from_channel(self, channel, freq):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(channel) == freq

class TestDistance:
    @pytest.mark.parametrize("signal,expected_gt_zero", [
        (-40, True), (-50, True), (-70, True), (0, False), (10, False),
    ])
    def test_calculate_distance(self, signal, expected_gt_zero):
        from analysis import calculate_distance
        d = calculate_distance(signal, 2412)
        assert (d > 0) if expected_gt_zero else (d == 0.0)
    def test_weaker_signal_farther(self):
        from analysis import calculate_distance
        assert calculate_distance(-70, 2412) > calculate_distance(-40, 2412)
    def test_invalid_frequency(self):
        from analysis import calculate_distance
        assert calculate_distance(-50, 0) == 0.0

class TestEntropy:
    @pytest.mark.parametrize("data,expected_min,expected_max", [
        (b"", 0.0, 0.0), (b"\x00" * 100, 0.0, 0.0), (b"\x00" * 50 + b"\xFF" * 50, 0.9, 1.1),
    ])
    def test_calculate_entropy(self, data, expected_min, expected_max):
        from analysis import calculate_entropy
        e = calculate_entropy(data)
        assert expected_min <= e <= expected_max
    def test_uniform_entropy_near_max(self):
        from analysis import calculate_entropy
        assert calculate_entropy(bytes(range(256)) * 4) > 7.9

class TestDiscoveryChannels:
    @pytest.mark.parametrize("band,check", [
        ("2ghz", lambda ch: all(c <= 14 for c in ch)),
        ("5ghz", lambda ch: all(c >= 36 for c in ch)),
        ("6ghz", lambda ch: len(ch) > 20),
        ("all", lambda ch: len(ch) > 50),
    ])
    def test_get_discovery_channels(self, band, check):
        from analysis import get_discovery_channels
        assert check(get_discovery_channels(band))

@pytest.fixture
def clean_state():
    from state import state
    state._alert_cooldowns.clear()
    while not state.alert_queue.empty():
        try:
            state.alert_queue.get_nowait()
        except Empty:
            pass
    state.recent_alerts.clear()
    state._alert_callbacks.clear()
    state.start_time = time.time() - 200
    yield state

class TestEmitAlert:
    def test_alert_emitted(self, clean_state):
        clean_state.emit_alert("TEST_ALERT", "AA:BB:CC:DD:EE:FF", "HIGH", "test")
        assert not clean_state.alert_queue.empty()
        alert = clean_state.alert_queue.get_nowait()
        assert alert.anomaly_type == "TEST_ALERT" and alert.severity == "HIGH"
    def test_cooldown_blocks_duplicate(self, clean_state):
        clean_state.emit_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "first", cooldown=60.0)
        clean_state.emit_alert("DEAUTH", "AA:BB:CC:DD:EE:FF", "HIGH", "second", cooldown=60.0)
        clean_state.alert_queue.get_nowait()
        with pytest.raises(Empty):
            clean_state.alert_queue.get_nowait()
    @pytest.mark.parametrize("key1,key2", [
        (("DEAUTH", "AA:BB:CC:DD:EE:FF"), ("DEAUTH", "11:22:33:44:55:66")),
        (("DEAUTH", "AA:BB:CC:DD:EE:FF"), ("EVIL_TWIN", "AA:BB:CC:DD:EE:FF")),
    ])
    def test_different_key_not_cooled(self, clean_state, key1, key2):
        atype1, bssid1 = key1
        atype2, bssid2 = key2
        clean_state.emit_alert(atype1, bssid1, "HIGH", "first", cooldown=60.0)
        clean_state.emit_alert(atype2, bssid2, "HIGH", "second", cooldown=60.0)
        clean_state.alert_queue.get_nowait()
        clean_state.alert_queue.get_nowait()
    def test_recent_alerts_and_callbacks(self, clean_state):
        clean_state.emit_alert("TEST", "AA:BB:CC:DD:EE:FF", "LOW", "test")
        assert len(clean_state.recent_alerts) == 1
        called = []
        clean_state._alert_callbacks.append(lambda atype, bssid, sev, det: called.append((atype, sev)))
        clean_state.emit_alert("TEST2", "AA:BB:CC:DD:EE:FF", "HIGH", "x")
        assert called == [("TEST2", "HIGH")]
    def test_callback_error_doesnt_crash(self, clean_state):
        clean_state._alert_callbacks.append(lambda *a: 1/0)
        clean_state.emit_alert("TEST", "AA:BB:CC:DD:EE:FF", "HIGH", "x")
        assert len(clean_state.recent_alerts) == 1

class TestGlobalState:
    def test_repr_and_fresh_state(self):
        from state import state, GlobalState
        assert "GlobalState" in repr(state) and "devices=" in repr(state)
        s = GlobalState()
        assert len(s.device_history) == 0 and len(s.ble_devices) == 0 and not s.monitor_mode_active

class TestConfig:
    def test_defaults_and_thresholds(self):
        from config import CONFIG
        assert CONFIG["web_port"] == 5000
        for key, min_val, max_val in [
            ("pcap_max_size_mb", 1, 10000),
            ("pcap_max_duration_sec", 1, 86400),
            ("deauth_threshold", 0.1, 1000),
            ("burst_threshold", 1, 10000),
            ("correlation_threshold", 0, 1.0),
        ]:
            assert min_val <= CONFIG[key] <= max_val

class TestAlertsHuman:
    @pytest.mark.parametrize("alert_type", [
        "EVIL_TWIN", "DEAUTH_FLOOD", "KARMA_ATTACK", "BURST_EXFIL", "CHAIN_EXFIL_MULTI_HOP"
    ])
    def test_known_alert_has_info(self, alert_type):
        from engines.alerts_human import get_alert_info
        info = get_alert_info(alert_type)
        assert "title" in info and info["title"] != "Unknown Alert"
        assert all(k in info for k in ["icon", "summary", "action"])
    def test_unknown_alert_fallback(self):
        from engines.alerts_human import get_alert_info
        assert get_alert_info("TOTALLY_FAKE")["title"] == "Unknown Alert"

class TestRuleCooldown:
    @pytest.fixture
    def rule(self):
        from engines.rules_engine import Rule, Severity, RuleCategory
        return Rule(id="TEST", name="Test", description="", category=RuleCategory.ANOMALY,
                   severity=Severity.HIGH, cooldown_sec=60.0)
    def test_can_fire_initially(self, rule):
        assert rule.can_fire("AA:BB:CC:DD:EE:FF") is True
    def test_cooldown_blocks(self, rule):
        rule.mark_fired("AA:BB:CC:DD:EE:FF")
        assert rule.can_fire("AA:BB:CC:DD:EE:FF") is False
    def test_cooldown_per_bssid(self, rule):
        rule.mark_fired("AA:BB:CC:DD:EE:FF")
        assert rule.can_fire("11:22:33:44:55:66") is True
    def test_reset_cooldowns(self, rule):
        rule.mark_fired("AA:BB:CC:DD:EE:FF")
        rule.reset_cooldown()
        assert rule.can_fire("AA:BB:CC:DD:EE:FF") is True

class TestRulesEngine:
    def test_initialization_and_stats(self):
        from engines.rules_engine import RulesEngine
        engine = RulesEngine()
        assert len(engine.rules) > 0
        stats = engine.get_stats()
        assert stats["total_rules"] == len(engine.rules) and stats["enabled_rules"] > 0
    def test_toggle_rule(self):
        from engines.rules_engine import RulesEngine
        engine = RulesEngine()
        rule_id = list(engine.rules.keys())[0]
        original = engine.rules[rule_id].enabled
        engine.toggle_rule(rule_id)
        assert engine.rules[rule_id].enabled != original
    def test_toggle_nonexistent(self):
        from engines.rules_engine import RulesEngine
        assert "error" in RulesEngine().toggle_rule("FAKE_RULE_999")

class TestCorrelationEngine:
    def test_init(self):
        from engines.correlation import CorrelationEngine
        ce = CorrelationEngine()
        assert ce.analysis_interval > 0 and len(ce.tx_events) == 0
    def test_add_event(self):
        from engines.correlation import CorrelationEngine
        from models import TransmitEvent
        ce = CorrelationEngine()
        evt = TransmitEvent(timestamp=time.time(), bssid="AA:BB:CC:DD:EE:FF", frame_size=100, channel=6)
        ce.add_event(evt)
        assert len(ce.tx_events.get("AA:BB:CC:DD:EE:FF", [])) == 1
    def test_prune_old_events(self):
        from engines.correlation import CorrelationEngine
        from models import TransmitEvent
        ce = CorrelationEngine()
        old_time = time.time() - 300
        for i in range(10):
            ce.add_event(TransmitEvent(timestamp=old_time + i, bssid="AA:BB:CC:DD:EE:FF", frame_size=100, channel=6))
        ce._prune_events(time.time())
        assert len(ce.tx_events.get("AA:BB:CC:DD:EE:FF", [])) == 0

class TestDistributedBurstDetector:
    def test_init(self):
        from engines.correlation import DistributedBurstDetector
        dbd = DistributedBurstDetector()
        assert dbd._total_bytes == 0
    def test_add_frame_and_check(self):
        from engines.correlation import DistributedBurstDetector
        dbd = DistributedBurstDetector()
        dbd.add_frame("AA:BB:CC:DD:EE:FF", time.time(), 1000)
        assert dbd._total_bytes == 1000
        result = dbd.check_device("AA:BB:CC:DD:EE:FF")
        assert result is not None and result["triggered"] is False
    def test_check_unknown_device(self):
        from engines.correlation import DistributedBurstDetector
        assert DistributedBurstDetector().check_device("UNKNOWN") is None

class TestRPADetection:
    @pytest.mark.parametrize("mac,expected", [
        ("4A:11:22:33:44:55", True), ("7F:11:22:33:44:55", True),
        ("00:11:22:33:44:55", False), ("FF:11:22:33:44:55", False),
        ("80:11:22:33:44:55", False), ("", False), ("not-a-mac", False),
    ])
    def test_is_rpa(self, mac, expected):
        from engines.btrpa_bridge import is_rpa
        assert is_rpa(mac) is expected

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
        state.pcap_active = False
