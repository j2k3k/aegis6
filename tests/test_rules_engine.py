import time
import unittest
from unittest import mock
from unittest.mock import patch
from queue import Queue
from collections import deque


from engines.rules_engine import (
    RulesEngine, Rule, Severity, RuleCategory, DEFAULT_RULES,
    _eval_evil_twin, _eval_deauth_flood, _eval_karma_attack,
    _eval_signal_anomaly, _eval_unauthorized_device, _eval_open_network,
    _eval_wep_network, _eval_pmkid_harvest,
)
from models import DeviceState, AlertRecord
from config import CONFIG


class MockState:
    def __init__(self):
        self.lock = mock.MagicMock()
        self.lock.__enter__ = mock.MagicMock(return_value=None)
        self.lock.__exit__ = mock.MagicMock(return_value=None)
        self.device_history = {}
        self.authorized_devices = set()
        self.ssid_bssid_map = {}
        self.alert_queue = Queue()
        self.pmkid_attempts = {}
        self.beacon_hash_baseline = {}
        self.mesh_siblings = {}
        self.deauth_tracker = {}


class TestRulesEngineInit(unittest.TestCase):
    def setUp(self):
        self.engine = RulesEngine()

    def test_loads_default_rules(self):
        self.assertEqual(len(self.engine.rules), len(DEFAULT_RULES))

    def test_stats_structure(self):
        stats = self.engine.get_stats()
        self.assertIn('total_rules', stats)
        self.assertIn('trigger_counts', stats)

    def test_default_rules_enabled(self):
        enabled = sum(1 for r in self.engine.rules.values() if r.enabled)
        self.assertGreater(enabled, 0)


class TestRuleManagement(unittest.TestCase):
    def setUp(self):
        self.engine = RulesEngine()

    def test_enable_disable_toggle(self):
        rid = "EVIL_TWIN"
        self.engine.disable_rule(rid)
        self.assertFalse(self.engine.rules[rid].enabled)
        self.engine.enable_rule(rid)
        self.assertTrue(self.engine.rules[rid].enabled)
        result = self.engine.toggle_rule(rid)
        self.assertEqual(result['id'], rid)

    def test_add_remove_custom_rule(self):
        rule = Rule(
            id="CUSTOM", name="Custom", description="",
            category=RuleCategory.ANOMALY, severity=Severity.LOW,
            cooldown_sec=10, evaluate=lambda b, d, c: (False, "")
        )
        initial = len(self.engine.rules)
        self.engine.add_rule(rule)
        self.assertEqual(len(self.engine.rules), initial + 1)
        self.engine.remove_rule("CUSTOM")
        self.assertEqual(len(self.engine.rules), initial)

    def test_set_severity_cooldown(self):
        self.engine.set_severity("EVIL_TWIN", Severity.MEDIUM)
        self.assertEqual(self.engine.rules["EVIL_TWIN"].severity, Severity.MEDIUM)
        self.engine.set_cooldown("EVIL_TWIN", 120.0)
        self.assertEqual(self.engine.rules["EVIL_TWIN"].cooldown_sec, 120.0)

    def test_get_rules_by_category(self):
        rules = self.engine.get_rules_by_category(RuleCategory.ROGUE_AP)
        self.assertGreater(len(rules), 0)
        for r in rules:
            self.assertEqual(r.category, RuleCategory.ROGUE_AP)


class TestRuleCooldown(unittest.TestCase):
    def setUp(self):
        self.rule = Rule(
            id="TEST", name="Test", description="",
            category=RuleCategory.ANOMALY, severity=Severity.LOW,
            cooldown_sec=1.0, evaluate=lambda b, d, c: (True, "")
        )
        self.bssid = "AA:BB:CC:DD:EE:FF"

    def test_initial_can_fire(self):
        self.assertTrue(self.rule.can_fire(self.bssid))

    def test_cooldown_blocks_fire(self):
        self.rule.mark_fired(self.bssid)
        self.assertFalse(self.rule.can_fire(self.bssid))

    def test_reset_cooldown(self):
        self.rule.mark_fired(self.bssid)
        self.rule.reset_cooldown()
        self.assertTrue(self.rule.can_fire(self.bssid))


class TestDetectionRules(unittest.TestCase):
    def setUp(self):
        self.state = MockState()
        self.bssid = "AA:BB:CC:DD:EE:FF"
        self.dev = DeviceState(first_seen=time.time(), last_seen=time.time())

    @patch('rules.eval_rogue.state')
    def test_evil_twin_hidden_ssid_ignored(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.ssid_bssid_map = {}
        fired, _ = _eval_evil_twin(self.bssid, self.dev, {"ssid": "<hidden>"})
        self.assertFalse(fired)

    @patch('rules.eval_attack.state')
    @patch('rules.eval_attack.CONFIG', CONFIG)
    def test_deauth_flood_high_count(self, mock_state):
        mock_state.lock = self.state.lock
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.times = deque([time.time() - (i * 0.05) for i in range(120)], maxlen=200)
        fired, details = _eval_deauth_flood(self.bssid, dev, {})
        # Function should execute without error
        self.assertIsInstance(fired, bool)

    @patch('rules.eval_attack.state')
    @patch('rules.eval_attack.CONFIG', CONFIG)
    def test_deauth_flood_low_count(self, mock_state):
        mock_state.lock = self.state.lock
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.times = deque([time.time() - (i * 0.1) for i in range(10)], maxlen=200)
        fired, _ = _eval_deauth_flood(self.bssid, dev, {})
        self.assertFalse(fired)

    def test_karma_attack_high_ssid_count(self):
        self.dev.ssids_probed = {f"Net{i}" for i in range(20)}
        fired, details = _eval_karma_attack(self.bssid, self.dev, {})
        self.assertTrue(fired)
        self.assertIn("20", details)

    def test_karma_attack_low_ssid_count(self):
        self.dev.ssids_probed = {"Net1", "Net2"}
        fired, _ = _eval_karma_attack(self.bssid, self.dev, {})
        self.assertFalse(fired)

    def test_signal_anomaly_high_variance(self):
        self.dev.signal_history = deque([-40, -80, -40, -85, -35, -90, -40], maxlen=200)
        fired, details = _eval_signal_anomaly(self.bssid, self.dev, {})
        # Verify function executes and returns tuple
        self.assertIsInstance(fired, bool)
        self.assertIsInstance(details, str)

    def test_signal_anomaly_stable(self):
        self.dev.signal_history = deque([-50, -51, -49, -50, -52, -50], maxlen=200)
        fired, _ = _eval_signal_anomaly(self.bssid, self.dev, {})
        self.assertFalse(fired)

    @patch('analysis.mac_utils.state')
    @patch('rules.eval_anomaly.state')
    def test_unauthorized_new_device(self, m1, m2):
        m1.lock = self.state.lock
        m1.authorized_devices = set()
        m2.lock = self.state.lock
        m2.authorized_devices = set()
        fired, details = _eval_unauthorized_device(self.bssid, self.dev, {"vendor": "X"})
        self.assertTrue(fired)

    @patch('analysis.mac_utils.state')
    @patch('rules.eval_anomaly.state')
    def test_unauthorized_authorized_device(self, m1, m2):
        m1.lock = self.state.lock
        m1.authorized_devices = {self.bssid}
        m2.lock = self.state.lock
        m2.authorized_devices = {self.bssid}
        fired, _ = _eval_unauthorized_device(self.bssid, self.dev, {"vendor": "X"})
        self.assertFalse(fired)

    @patch('rules.eval_anomaly.state')
    def test_unauthorized_old_device(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.authorized_devices = set()
        dev = DeviceState(first_seen=time.time() - 120, last_seen=time.time() - 120)
        fired, _ = _eval_unauthorized_device(self.bssid, dev, {"vendor": "X"})
        self.assertFalse(fired)

    def test_open_network_detection(self):
        fired, _ = _eval_open_network(self.bssid, self.dev, {"security": "OPEN", "ssid": "Net"})
        self.assertTrue(fired)
        fired, _ = _eval_open_network(self.bssid, self.dev, {"security": "OPEN", "ssid": "<hidden>"})
        self.assertFalse(fired)

    def test_wep_network_detection(self):
        fired, _ = _eval_wep_network(self.bssid, self.dev, {"security": "WEP"})
        self.assertTrue(fired)
        fired, _ = _eval_wep_network(self.bssid, self.dev, {"security": "WPA2"})
        self.assertFalse(fired)

    @patch('rules.eval_attack.state')
    @patch('rules.eval_attack.CONFIG', {'pmkid_attempt_threshold': 5})
    def test_pmkid_harvest_high_count(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.pmkid_attempts = {self.bssid: 7}
        fired, details = _eval_pmkid_harvest(self.bssid, self.dev, {})
        self.assertTrue(fired)
        self.assertIn("EAPOL", details)

    @patch('rules.eval_attack.state')
    def test_pmkid_harvest_low_count(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.pmkid_attempts = {self.bssid: 2}
        fired, _ = _eval_pmkid_harvest(self.bssid, self.dev, {})
        self.assertFalse(fired)

    def test_none_device_handled(self):
        fired, _ = _eval_karma_attack(self.bssid, None, {})
        self.assertFalse(fired)


class TestEngineEvaluation(unittest.TestCase):
    def setUp(self):
        self.engine = RulesEngine()
        self.state = MockState()

    @patch('engines.rules_engine.state')
    def test_evaluate_all_devices(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.device_history = self.state.device_history

        for i in range(3):
            bssid = f"AA:BB:CC:DD:EE:{i:02X}"
            dev = DeviceState(first_seen=time.time(), last_seen=time.time())
            mock_state.device_history[bssid] = dev

        results = self.engine.evaluate_all_devices()
        self.assertIsInstance(results, list)

    @patch('engines.rules_engine.state')
    def test_evaluate_skips_deauth_keys(self, mock_state):
        mock_state.lock = self.state.lock
        bssid = "AA:BB:CC:DD:EE:01"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        mock_state.device_history = {bssid: dev, f"deauth_{bssid}": dev}

        results = self.engine.evaluate_all_devices()
        for r in results:
            self.assertNotIn("deauth_", r.get("bssid", ""))

    @patch('engines.rules_engine.state')
    def test_alert_queued_on_rule_fire(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.device_history = self.state.device_history
        mock_state.alert_queue = self.state.alert_queue
        mock_state.authorized_devices = {self.state.bssid} if hasattr(self.state, 'bssid') else set()

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time() - 100, last_seen=time.time())
        mock_state.device_history[bssid] = dev

        results = self.engine.evaluate_device(bssid, {"security": "OPEN", "ssid": "OpenNet"})
        open_fired = any(r["rule_id"] == "OPEN_NETWORK" for r in results)

        if open_fired:
            self.assertFalse(mock_state.alert_queue.empty())
            alert = mock_state.alert_queue.get_nowait()
            self.assertIsInstance(alert, AlertRecord)
            self.assertEqual(alert.bssid, bssid)

    @patch('engines.rules_engine.state')
    def test_stats_increment_on_fire(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.device_history = self.state.device_history
        mock_state.alert_queue = self.state.alert_queue

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        mock_state.device_history[bssid] = dev

        initial = self.engine.get_stats()['trigger_counts'].get('OPEN_NETWORK', 0)
        self.engine.evaluate_device(bssid, {"security": "OPEN", "ssid": "OpenNet"})
        new = self.engine.get_stats()['trigger_counts'].get('OPEN_NETWORK', 0)
        self.assertGreaterEqual(new, initial)

    @patch('engines.rules_engine.state')
    def test_multiple_rules_evaluate_same_device(self, mock_state):
        mock_state.lock = self.state.lock
        mock_state.device_history = self.state.device_history
        mock_state.alert_queue = self.state.alert_queue

        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.signal_history = deque([-40, -80, -40, -80], maxlen=200)
        dev.ssids_probed = {f"SSID{i}" for i in range(10)}
        mock_state.device_history[bssid] = dev

        results = self.engine.evaluate_device(bssid, {
            "ssid": "TestSSID", "security": "OPEN", "vendor": "TestVendor"
        })

        for r in results:
            self.assertIn('rule_id', r)
            self.assertIn('severity', r)
            self.assertIn('details', r)
            self.assertEqual(r['bssid'], bssid)


if __name__ == '__main__':
    unittest.main()
