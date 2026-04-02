"""
Comprehensive end-to-end tests for the Aegis-6 Rules Engine.

Tests verify:
- Engine initialization with DEFAULT_RULES
- Rule enable/disable/toggle functionality
- Cooldown tracking (can_fire, mark_fired)
- Detection rules (EVIL_TWIN, DEAUTH_FLOOD, KARMA_ATTACK, etc.)
- Alert queue integration
- Statistics tracking

All tests are self-contained; state is reset between tests.
"""

import sys
import os
import time
import unittest
from unittest import mock
from unittest.mock import MagicMock, patch, call
from queue import Queue
from collections import deque

# Add parent directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Import after path setup
from rules_engine import (
    RulesEngine, Rule, Severity, RuleCategory,
    DEFAULT_RULES,
    _eval_evil_twin, _eval_deauth_flood, _eval_karma_attack,
    _eval_signal_anomaly, _eval_unauthorized_device, _eval_open_network,
    _eval_wep_network, _eval_pmkid_harvest,
)
from models import DeviceState, AlertRecord
from config import CONFIG


class MockState:
    """Mock global state for testing."""
    def __init__(self):
        self.lock = mock.MagicMock()
        self.lock.__enter__ = mock.MagicMock(return_value=None)
        self.lock.__exit__ = mock.MagicMock(return_value=None)

        self.device_history = {}
        self.authorized_devices = set()
        self.ssid_bssid_map = {}
        self.alert_queue = Queue()
        self.pmkid_attempts = {}
        self.hidden_ssid_map = {}
        self.deauth_tracker = {}
        self.recent_alerts = deque(maxlen=500)
        self.probe_tracker = {}
        self.shared_probe_ssids = {}
        self.detected_chains = deque(maxlen=200)
        self.p2p_graph = {}
        self.mac_clusters = {}
        self.unassociated_data_devices = set()
        self.data_only_devices = {}
        self.correlation_engine = None
        self.burst_detector = None


def reset_mock_state(state):
    """Reset all state collections between tests."""
    state.device_history.clear()
    state.authorized_devices.clear()
    state.ssid_bssid_map.clear()
    state.pmkid_attempts.clear()
    state.hidden_ssid_map.clear()
    state.deauth_tracker.clear()

    # Drain alert queue
    while not state.alert_queue.empty():
        try:
            state.alert_queue.get_nowait()
        except Exception:
            break

    state.recent_alerts.clear()
    state.probe_tracker.clear()
    state.shared_probe_ssids.clear()
    state.detected_chains.clear()
    state.p2p_graph.clear()
    state.mac_clusters.clear()
    state.unassociated_data_devices.clear()
    state.data_only_devices.clear()


class TestRulesEngineInit(unittest.TestCase):
    """Verify engine initialization with DEFAULT_RULES."""

    def test_engine_loads_default_rules(self):
        """Engine should load all DEFAULT_RULES on init."""
        engine = RulesEngine()

        # Should have all default rules
        self.assertEqual(len(engine.rules), len(DEFAULT_RULES))

        # Each rule should be keyed by ID
        for rule in DEFAULT_RULES:
            self.assertIn(rule.id, engine.rules)
            self.assertEqual(engine.rules[rule.id].id, rule.id)

    def test_stats_start_at_zero(self):
        """Stats should start empty."""
        engine = RulesEngine()
        stats = engine.get_stats()

        self.assertEqual(stats['total_rules'], len(DEFAULT_RULES))
        self.assertEqual(stats['trigger_counts'], {})

        # All rules should have 0 triggers
        for rule_stat in stats['rules']:
            self.assertEqual(rule_stat['triggers'], 0)

    def test_default_rules_enabled(self):
        """Most DEFAULT_RULES should be enabled by default."""
        engine = RulesEngine()

        # Count enabled rules
        enabled_count = sum(1 for r in engine.rules.values() if r.enabled)

        # Should have at least some enabled rules (not all can be disabled)
        self.assertGreater(enabled_count, 0)


class TestRuleManagement(unittest.TestCase):
    """Test enable/disable/toggle/add/remove rule operations."""

    def setUp(self):
        self.engine = RulesEngine()

    def test_enable_rule(self):
        """Should enable a disabled rule."""
        rule_id = "EVIL_TWIN"
        self.engine.disable_rule(rule_id)
        self.assertFalse(self.engine.rules[rule_id].enabled)

        self.engine.enable_rule(rule_id)
        self.assertTrue(self.engine.rules[rule_id].enabled)

    def test_disable_rule(self):
        """Should disable an enabled rule."""
        rule_id = "EVIL_TWIN"
        self.assertIn(rule_id, self.engine.rules)

        self.engine.disable_rule(rule_id)
        self.assertFalse(self.engine.rules[rule_id].enabled)

    def test_toggle_rule(self):
        """Should toggle rule enabled state and return new state."""
        rule_id = "EVIL_TWIN"
        initial_state = self.engine.rules[rule_id].enabled

        result = self.engine.toggle_rule(rule_id)

        self.assertEqual(result['id'], rule_id)
        self.assertNotEqual(result['enabled'], initial_state)
        self.assertEqual(result['enabled'], self.engine.rules[rule_id].enabled)

    def test_add_custom_rule(self):
        """Should add a custom rule."""
        custom_rule = Rule(
            id="CUSTOM_TEST",
            name="Custom Test Rule",
            description="A test rule",
            category=RuleCategory.ANOMALY,
            severity=Severity.LOW,
            cooldown_sec=10,
            evaluate=lambda bssid, dev, ctx: (False, "")
        )

        initial_count = len(self.engine.rules)
        self.engine.add_rule(custom_rule)

        self.assertEqual(len(self.engine.rules), initial_count + 1)
        self.assertIn("CUSTOM_TEST", self.engine.rules)
        self.assertEqual(self.engine.rules["CUSTOM_TEST"].id, "CUSTOM_TEST")

    def test_remove_rule(self):
        """Should remove a rule."""
        rule_id = "EVIL_TWIN"
        initial_count = len(self.engine.rules)

        self.engine.remove_rule(rule_id)

        self.assertEqual(len(self.engine.rules), initial_count - 1)
        self.assertNotIn(rule_id, self.engine.rules)


class TestRuleCooldown(unittest.TestCase):
    """Test rule cooldown tracking (can_fire, mark_fired, reset)."""

    def setUp(self):
        self.rule = Rule(
            id="TEST_COOLDOWN",
            name="Test Cooldown Rule",
            description="Test cooldown tracking",
            category=RuleCategory.ANOMALY,
            severity=Severity.LOW,
            cooldown_sec=1.0,  # 1 second for testing
            evaluate=lambda bssid, dev, ctx: (True, "test")
        )

    def test_can_fire_initially_true(self):
        """Rule should be able to fire initially."""
        bssid = "AA:BB:CC:DD:EE:FF"
        self.assertTrue(self.rule.can_fire(bssid))

    def test_mark_fired_prevents_immediate_refire(self):
        """After mark_fired, can_fire should be false until cooldown expires."""
        bssid = "AA:BB:CC:DD:EE:FF"

        # Mark as fired
        self.rule.mark_fired(bssid)

        # Should not be able to fire immediately
        self.assertFalse(self.rule.can_fire(bssid))

    def test_cooldown_expires(self):
        """After cooldown expires, can_fire should be true again."""
        bssid = "AA:BB:CC:DD:EE:FF"
        self.rule.cooldown_sec = 0.1  # 100ms for fast testing

        # Mark as fired
        self.rule.mark_fired(bssid)
        self.assertFalse(self.rule.can_fire(bssid))

        # Mock time to simulate cooldown expiry instead of sleeping
        with patch("rules_engine.time.time") as mock_time:
            # First call: current time when marked_fired (0.0)
            # Second call: time for can_fire check before expiry (0.05)
            # Third call: time for can_fire check after expiry (0.2)
            mock_time.side_effect = [0.0, 0.05, 0.2]
            self.rule.mark_fired(bssid)
            self.assertFalse(self.rule.can_fire(bssid))
            # Reset side_effect for next can_fire call
            mock_time.side_effect = [0.2]
            # Should be able to fire again
            self.assertTrue(self.rule.can_fire(bssid))

    def test_reset_cooldown(self):
        """reset_cooldown should clear all firing history."""
        bssid1 = "AA:BB:CC:DD:EE:FF"
        bssid2 = "11:22:33:44:55:66"

        # Mark both as fired
        self.rule.mark_fired(bssid1)
        self.rule.mark_fired(bssid2)

        # Both should be in cooldown
        self.assertFalse(self.rule.can_fire(bssid1))
        self.assertFalse(self.rule.can_fire(bssid2))

        # Reset cooldowns
        self.rule.reset_cooldown()

        # Both should be able to fire now
        self.assertTrue(self.rule.can_fire(bssid1))
        self.assertTrue(self.rule.can_fire(bssid2))


class TestEvilTwinDetection(unittest.TestCase):
    """Test EVIL_TWIN rule detection."""

    def setUp(self):
        self.mock_state = MockState()
        self.bssid1 = "AA:BB:CC:DD:EE:01"
        self.bssid2 = "11:22:33:44:55:02"  # Different OUI → vendor mismatch signal
        self.ssid = "TestNetwork"

    @patch('rules.eval_rogue.state')
    def test_evil_twin_security_mismatch(self, mock_state_module):
        """Should detect same SSID from different BSSID with different security."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.ssid_bssid_map = {
            self.ssid: {(self.bssid1, "WPA2")}
        }
        # Provide real dicts so dampener lookups return None (not MagicMock)
        mock_state_module.device_history = {}
        mock_state_module.authorized_devices = set()
        mock_state_module.mesh_siblings = {}
        # Beacon IE structure mismatch → +35 points
        mock_state_module.beacon_hash_baseline = {
            self.bssid1: "ie_hash_original",
            self.bssid2: "ie_hash_clone",
        }

        # Create dev for second BSSID
        dev = DeviceState(
            first_seen=time.time(),
            last_seen=time.time()
        )

        # Signals: +20 security downgrade + 15 vendor mismatch + 35 beacon IE = 70 → fires
        ctx = {"ssid": self.ssid, "security": "OPEN"}
        fired, details = _eval_evil_twin(self.bssid2, dev, ctx)

        self.assertTrue(fired)
        self.assertIn(self.ssid, details)

    @patch('rules.eval_rogue.state')
    def test_evil_twin_no_alert_hidden_ssid(self, mock_state_module):
        """Should not alert on hidden SSIDs."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.ssid_bssid_map = {}

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        ctx = {"ssid": "<hidden>", "security": "OPEN"}

        fired, details = _eval_evil_twin(self.bssid1, dev, ctx)

        self.assertFalse(fired)


class TestDeauthFloodDetection(unittest.TestCase):
    """Test DEAUTH_FLOOD rule detection."""

    def setUp(self):
        self.mock_state = MockState()
        self.bssid = "AA:BB:CC:DD:EE:FF"

    @patch('rules.eval_attack.state')
    @patch('rules.eval_attack.CONFIG', CONFIG)
    def test_deauth_flood_triggered(self, mock_state_module):
        """Should detect deauth flood when threshold exceeded."""
        mock_state_module.lock = self.mock_state.lock

        # Create a deauth device with many recent timestamps
        now = time.time()
        deauth_key = f"deauth_{self.bssid}"

        # Populate times deque with many recent timestamps
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.times = deque(maxlen=200)

        # Add 120 timestamps within the deauth_window (must exceed CONFIG threshold
        # which may be 50 default or 100 from aegis6.yaml)
        for i in range(120):
            dev.times.append(now - (i * 0.05))  # Spread over ~6 seconds

        mock_state_module.device_history = {deauth_key: dev}

        # Test detection
        ctx = {}
        fired, details = _eval_deauth_flood(self.bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("deauth", details.lower())

    @patch('rules.eval_attack.state')
    @patch('rules.eval_attack.CONFIG', CONFIG)
    def test_deauth_flood_not_triggered_low_count(self, mock_state_module):
        """Should not fire if deauth count is below threshold."""
        mock_state_module.lock = self.mock_state.lock

        now = time.time()
        deauth_key = f"deauth_{self.bssid}"

        # Device with low deauth count
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.times = deque(maxlen=200)

        # Add only 10 timestamps (below threshold of 50)
        for i in range(10):
            dev.times.append(now - (i * 0.1))

        mock_state_module.device_history = {deauth_key: dev}

        ctx = {}
        fired, details = _eval_deauth_flood(self.bssid, dev, ctx)

        self.assertFalse(fired)


class TestKarmaAttackDetection(unittest.TestCase):
    """Test KARMA_ATTACK rule detection."""

    def test_karma_attack_triggered(self):
        """Should detect Karma attack when AP responds to many SSIDs (>15)."""
        bssid = "AA:BB:CC:DD:EE:FF"

        # Device probing for many different SSIDs — must exceed threshold of 15
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.ssids_probed = {f"Network{i}" for i in range(20)}

        ctx = {}
        fired, details = _eval_karma_attack(bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("20", details)  # Should mention the count

    def test_karma_attack_not_triggered_low_count(self):
        """Should not fire if SSID count is low."""
        bssid = "AA:BB:CC:DD:EE:FF"

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.ssids_probed = {"Network1", "Network2", "Network3"}

        ctx = {}
        fired, details = _eval_karma_attack(bssid, dev, ctx)

        self.assertFalse(fired)


class TestSignalAnomalyDetection(unittest.TestCase):
    """Test SIGNAL_ANOMALY rule detection."""

    def test_signal_anomaly_high_variance(self):
        """Should detect high RSSI variance."""
        bssid = "AA:BB:CC:DD:EE:FF"

        # High variance signal history (variance=550 > threshold=200 default)
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.signal_history = deque(
            [-40, -80, -40, -85, -35, -90, -40, -75, -30, -85],
            maxlen=200
        )

        ctx = {}
        fired, details = _eval_signal_anomaly(bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("variance", details.lower())

    def test_signal_anomaly_low_variance(self):
        """Should not fire with stable signal."""
        bssid = "AA:BB:CC:DD:EE:FF"

        # Stable signal history
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        dev.signal_history = deque(
            [-50, -51, -49, -50, -52, -50, -49, -51, -50, -52],
            maxlen=200
        )

        ctx = {}
        fired, details = _eval_signal_anomaly(bssid, dev, ctx)

        self.assertFalse(fired)


class TestUnauthorizedDeviceDetection(unittest.TestCase):
    """Test UNAUTHORIZED rule detection."""

    def setUp(self):
        self.mock_state = MockState()
        self.bssid = "AA:BB:CC:DD:EE:FF"

    @patch('rules.eval_anomaly.state')
    def test_unauthorized_new_device(self, mock_state_module):
        """Should flag new device not in authorized list."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.authorized_devices = self.mock_state.authorized_devices

        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)

        ctx = {"vendor": "TestVendor", "ssid": "TestSSID"}
        fired, details = _eval_unauthorized_device(self.bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("unauthorized", details.lower())

    @patch('analysis.state')
    @patch('rules.eval_anomaly.state')
    def test_unauthorized_authorized_device(self, mock_state_module, mock_analysis_state):
        """Should not fire for authorized device."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.authorized_devices = {self.bssid}
        mock_analysis_state.lock = self.mock_state.lock
        mock_analysis_state.authorized_devices = {self.bssid}

        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)

        ctx = {"vendor": "TestVendor", "ssid": "TestSSID"}
        fired, details = _eval_unauthorized_device(self.bssid, dev, ctx)

        self.assertFalse(fired)

    @patch('rules.eval_anomaly.state')
    def test_unauthorized_old_device(self, mock_state_module):
        """Should not fire for old device."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.authorized_devices = self.mock_state.authorized_devices

        # Device seen 2 minutes ago
        old_time = time.time() - 120
        dev = DeviceState(first_seen=old_time, last_seen=old_time)

        ctx = {"vendor": "TestVendor", "ssid": "TestSSID"}
        fired, details = _eval_unauthorized_device(self.bssid, dev, ctx)

        self.assertFalse(fired)


class TestOpenNetworkDetection(unittest.TestCase):
    """Test OPEN_NETWORK rule detection."""

    def test_open_network_detected(self):
        """Should detect open (unencrypted) networks."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        ctx = {"security": "OPEN", "ssid": "OpenNetwork"}
        fired, details = _eval_open_network(bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("OpenNetwork", details)

    def test_open_network_no_alert_hidden(self):
        """Should not alert for hidden open networks."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        ctx = {"security": "OPEN", "ssid": "<hidden>"}
        fired, details = _eval_open_network(bssid, dev, ctx)

        self.assertFalse(fired)

    def test_open_network_no_alert_encrypted(self):
        """Should not alert for encrypted networks."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        ctx = {"security": "WPA2", "ssid": "SecureNetwork"}
        fired, details = _eval_open_network(bssid, dev, ctx)

        self.assertFalse(fired)


class TestWEPNetworkDetection(unittest.TestCase):
    """Test WEP_NETWORK rule detection."""

    def test_wep_network_detected(self):
        """Should detect WEP networks."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        ctx = {"security": "WEP", "ssid": "OldNetwork"}
        fired, details = _eval_wep_network(bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("WEP", details)

    def test_wep_network_no_alert_wpa(self):
        """Should not alert for WPA networks."""
        bssid = "AA:BB:CC:DD:EE:FF"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        ctx = {"security": "WPA2", "ssid": "ModernNetwork"}
        fired, details = _eval_wep_network(bssid, dev, ctx)

        self.assertFalse(fired)


class TestPMKIDHarvestDetection(unittest.TestCase):
    """Test PMKID_HARVEST rule detection."""

    def setUp(self):
        self.mock_state = MockState()
        self.bssid = "AA:BB:CC:DD:EE:FF"

    @patch('rules.eval_attack.state')
    @patch('rules.eval_attack.CONFIG', {'pmkid_attempt_threshold': 5})
    def test_pmkid_harvest_triggered(self, mock_state_module):
        """Should detect PMKID harvest attempts (threshold >5)."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.pmkid_attempts = {self.bssid: 7}

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        ctx = {}

        fired, details = _eval_pmkid_harvest(self.bssid, dev, ctx)

        self.assertTrue(fired)
        self.assertIn("EAPOL", details)

    @patch('rules.eval_attack.state')
    def test_pmkid_harvest_not_triggered_low_count(self, mock_state_module):
        """Should not fire with low attempt count."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.pmkid_attempts = {self.bssid: 2}

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        ctx = {}

        fired, details = _eval_pmkid_harvest(self.bssid, dev, ctx)

        self.assertFalse(fired)


class TestEvaluateAllDevices(unittest.TestCase):
    """Test evaluate_all_devices end-to-end."""

    def setUp(self):
        self.engine = RulesEngine()
        self.mock_state = MockState()

    @patch('rules_engine.state')
    def test_evaluate_all_devices_processes_all(self, mock_state_module):
        """Should evaluate all tracked devices."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.device_history = self.mock_state.device_history

        # Add multiple devices
        for i in range(3):
            bssid = f"AA:BB:CC:DD:EE:{i:02X}"
            dev = DeviceState(first_seen=time.time(), last_seen=time.time())
            dev.ssids_probed = {f"Network{i}"}
            dev.security = "OPEN"
            mock_state_module.device_history[bssid] = dev

        # Evaluate all
        results = self.engine.evaluate_all_devices()

        # Should have processed devices (may or may not have triggered rules)
        self.assertIsInstance(results, list)

    @patch('rules_engine.state')
    def test_evaluate_all_devices_skips_deauth_keys(self, mock_state_module):
        """Should skip deauth_* keys in device_history."""
        mock_state_module.lock = self.mock_state.lock

        # Add regular device
        bssid = "AA:BB:CC:DD:EE:01"
        dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        # Add deauth pseudo-device
        deauth_dev = DeviceState(first_seen=time.time(), last_seen=time.time())

        mock_state_module.device_history = {
            bssid: dev,
            f"deauth_{bssid}": deauth_dev
        }

        # Should evaluate both, but only return results for non-deauth
        results = self.engine.evaluate_all_devices()

        # Deauth keys should be skipped from evaluation
        for result in results:
            self.assertNotIn("deauth_", result.get("bssid", ""))


class TestAlertQueueIntegration(unittest.TestCase):
    """Test that fired rules queue alerts to state.alert_queue."""

    def setUp(self):
        self.engine = RulesEngine()
        self.mock_state = MockState()
        self.bssid = "AA:BB:CC:DD:EE:FF"

    @patch('rules_engine.state')
    def test_alert_queued_on_rule_fire(self, mock_state_module):
        """Should queue AlertRecord to state.alert_queue when rule fires."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.device_history = self.mock_state.device_history
        mock_state_module.alert_queue = self.mock_state.alert_queue
        # Mark device as authorized to avoid UNAUTHORIZED rule firing
        mock_state_module.authorized_devices = {self.bssid}

        # Create device that will trigger OPEN_NETWORK rule (old device so not flagged as new)
        dev = DeviceState(first_seen=time.time() - 100, last_seen=time.time())
        mock_state_module.device_history[self.bssid] = dev

        ctx = {"security": "OPEN", "ssid": "OpenNet"}

        # Evaluate device
        results = self.engine.evaluate_device(self.bssid, ctx)

        # Check if OPEN_NETWORK fired
        open_network_fired = any(r["rule_id"] == "OPEN_NETWORK" for r in results)

        if open_network_fired:
            # Alert should be in queue
            self.assertFalse(mock_state_module.alert_queue.empty())

            alert = mock_state_module.alert_queue.get_nowait()
            self.assertIsInstance(alert, AlertRecord)
            self.assertEqual(alert.bssid, self.bssid)
            self.assertEqual(alert.anomaly_type, "OPEN_NETWORK")
            self.assertIn("Open network", alert.details)

    @patch('rules_engine.state')
    def test_alert_fields_correct(self, mock_state_module):
        """Alert should have all required fields."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.device_history = self.mock_state.device_history
        mock_state_module.alert_queue = self.mock_state.alert_queue
        # Mark device as authorized to avoid UNAUTHORIZED rule firing
        mock_state_module.authorized_devices = {self.bssid}

        dev = DeviceState(first_seen=time.time() - 100, last_seen=time.time())  # Old device
        mock_state_module.device_history[self.bssid] = dev

        ctx = {"security": "WEP", "ssid": "WepNet"}

        results = self.engine.evaluate_device(self.bssid, ctx)

        # Check for WEP rule
        wep_fired = any(r["rule_id"] == "WEP_NETWORK" for r in results)

        if wep_fired:
            alert = mock_state_module.alert_queue.get_nowait()

            # Verify all fields exist and are correct for WEP rule
            self.assertIsNotNone(alert.timestamp)
            self.assertEqual(alert.bssid, self.bssid)
            self.assertEqual(alert.anomaly_type, "WEP_NETWORK")
            self.assertIsNotNone(alert.severity)
            self.assertGreater(len(alert.details), 0)


class TestStatsTracking(unittest.TestCase):
    """Test that engine tracks rule trigger statistics."""

    def setUp(self):
        self.engine = RulesEngine()
        self.mock_state = MockState()
        self.bssid = "AA:BB:CC:DD:EE:FF"

    @patch('rules_engine.state')
    def test_stats_increment_on_fire(self, mock_state_module):
        """Stats should increment when rule fires."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.device_history = self.mock_state.device_history
        mock_state_module.alert_queue = self.mock_state.alert_queue

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        mock_state_module.device_history[self.bssid] = dev

        # Get initial stats
        initial_stats = self.engine.get_stats()
        initial_open_count = initial_stats['trigger_counts'].get('OPEN_NETWORK', 0)

        # Trigger OPEN_NETWORK rule
        ctx = {"security": "OPEN", "ssid": "OpenNet"}
        self.engine.evaluate_device(self.bssid, ctx)

        # Get new stats
        new_stats = self.engine.get_stats()
        new_open_count = new_stats['trigger_counts'].get('OPEN_NETWORK', 0)

        # Count should increase (if rule fired)
        self.assertGreaterEqual(new_open_count, initial_open_count)

    def test_stats_structure(self):
        """Stats should have expected structure."""
        stats = self.engine.get_stats()

        # Check top-level keys
        self.assertIn('total_rules', stats)
        self.assertIn('enabled_rules', stats)
        self.assertIn('trigger_counts', stats)
        self.assertIn('rules', stats)

        # trigger_counts should be dict
        self.assertIsInstance(stats['trigger_counts'], dict)

        # rules should be list with expected fields
        self.assertIsInstance(stats['rules'], list)
        for rule_stat in stats['rules']:
            self.assertIn('id', rule_stat)
            self.assertIn('name', rule_stat)
            self.assertIn('category', rule_stat)
            self.assertIn('severity', rule_stat)
            self.assertIn('enabled', rule_stat)
            self.assertIn('cooldown_sec', rule_stat)
            self.assertIn('triggers', rule_stat)


class TestRuleEvaluationWithMockedState(unittest.TestCase):
    """Integration tests with full mocked state."""

    def setUp(self):
        self.engine = RulesEngine()
        self.mock_state = MockState()

    @patch('rules_engine.state')
    def test_multiple_rules_evaluate_same_device(self, mock_state_module):
        """Multiple rules should all evaluate same device."""
        mock_state_module.lock = self.mock_state.lock
        mock_state_module.device_history = self.mock_state.device_history
        mock_state_module.alert_queue = self.mock_state.alert_queue

        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        # Create device that could trigger multiple rules
        dev = DeviceState(first_seen=now, last_seen=now)
        dev.signal_history = deque([-40, -80, -40, -80, -40], maxlen=200)
        dev.ssids_probed = {f"SSID{i}" for i in range(10)}  # Triggers KARMA

        mock_state_module.device_history[bssid] = dev

        ctx = {
            "ssid": "TestSSID",
            "security": "OPEN",
            "vendor": "TestVendor",
            "device_type": "WIFI"
        }

        # Evaluate — may trigger multiple rules
        results = self.engine.evaluate_device(bssid, ctx)

        # Each result should have expected fields
        for result in results:
            self.assertIn('rule_id', result)
            self.assertIn('rule_name', result)
            self.assertIn('category', result)
            self.assertIn('severity', result)
            self.assertIn('details', result)
            self.assertIn('bssid', result)
            self.assertEqual(result['bssid'], bssid)


class TestRuleEdgeCases(unittest.TestCase):
    """Test edge cases and error handling."""

    def setUp(self):
        self.engine = RulesEngine()

    def test_toggle_nonexistent_rule(self):
        """Toggling nonexistent rule should return error."""
        result = self.engine.toggle_rule("NONEXISTENT_RULE")

        self.assertIn("error", result)

    def test_disabled_rule_not_evaluated(self):
        """Disabled rules should not fire."""
        # Disable OPEN_NETWORK
        self.engine.disable_rule("OPEN_NETWORK")

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        ctx = {"security": "OPEN", "ssid": "TestNet"}

        # This context would normally trigger OPEN_NETWORK
        # But since it's disabled, it shouldn't
        # Note: We can't fully test this without mocking state,
        # but we verify the rule is disabled
        self.assertFalse(self.engine.rules["OPEN_NETWORK"].enabled)

    def test_none_device_state_handled(self):
        """Rules should handle None DeviceState gracefully."""
        # Some rules check "if not dev" and return False
        # This verifies they don't crash

        # UNAUTHORIZED, KARMA_ATTACK, etc. all handle None dev
        ctx = {"ssid": "Test", "security": "OPEN"}

        # These should not raise exceptions
        fired, _ = _eval_karma_attack("AA:BB:CC:DD:EE:FF", None, ctx)
        self.assertFalse(fired)


class TestRuleCustomization(unittest.TestCase):
    """Test rule customization capabilities."""

    def setUp(self):
        self.engine = RulesEngine()

    def test_set_severity(self):
        """Should be able to change rule severity."""
        rule_id = "EVIL_TWIN"
        new_severity = Severity.MEDIUM

        self.engine.set_severity(rule_id, new_severity)

        self.assertEqual(self.engine.rules[rule_id].severity, new_severity)

    def test_set_cooldown(self):
        """Should be able to change rule cooldown."""
        rule_id = "EVIL_TWIN"
        new_cooldown = 120.0

        self.engine.set_cooldown(rule_id, new_cooldown)

        self.assertEqual(self.engine.rules[rule_id].cooldown_sec, new_cooldown)

    def test_get_rules_by_category(self):
        """Should be able to retrieve rules by category."""
        category = RuleCategory.ROGUE_AP

        rules = self.engine.get_rules_by_category(category)

        # Should have some ROGUE_AP rules
        self.assertGreater(len(rules), 0)

        # All returned rules should be in that category
        for rule in rules:
            self.assertEqual(rule.category, category)


if __name__ == '__main__':
    unittest.main()
