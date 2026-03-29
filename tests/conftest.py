"""
Pytest shared fixtures for Aegis-6 tests.

Provides:
  - fake_device: factory fixture for mock DeviceState objects
  - fake_alert: factory fixture for FakeAlert dataclass instances
  - mock_state: fixture providing a properly mocked state object
  - mock_config: fixture providing CONFIG with test-safe defaults
  - sys_path_setup: autouse session fixture ensuring parent dir is on sys.path
"""

import sys
import os
import time
import pytest
from unittest.mock import MagicMock, patch
from collections import deque, defaultdict
from dataclasses import dataclass


# ═══════════════════════════════════════════════════════════════════
#  Session-level: sys.path setup
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture(scope="session", autouse=True)
def sys_path_setup():
    """Ensure parent directory is on sys.path for imports."""
    parent_dir = os.path.join(os.path.dirname(__file__), "..")
    if parent_dir not in sys.path:
        sys.path.insert(0, parent_dir)
    yield


# ═══════════════════════════════════════════════════════════════════
#  Test-level: Reset global state between tests
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture(autouse=True)
def reset_state():
    """
    Autouse fixture that resets commonly mutated global state fields
    after each test to ensure test isolation.

    Resets these mutable state fields with thread safety:
      - device_history (dict)
      - ble_devices (dict)
      - authorized_devices (set)
      - muted_ouis (set)
      - muted_ssids (set)
      - recent_alerts (deque)
      - _alert_cooldowns (dict)
      - detected_chains (deque)
      - reported_chains (set)
      - p2p_sessions (dict)
      - p2p_graph (defaultdict)

    Uses hasattr() to gracefully handle missing attributes on test
    fixtures that use mocked state objects.
    """
    # Yield to run test first
    yield

    # After test: reset state under lock for thread safety
    try:
        from state import state
    except ImportError:
        # State not imported, skip reset
        return

    with state.lock:
        # Device tracking
        if hasattr(state, 'device_history'):
            state.device_history.clear()
        if hasattr(state, 'ble_devices'):
            state.ble_devices.clear()

        # Authorization / muting
        if hasattr(state, 'authorized_devices'):
            state.authorized_devices.clear()
        if hasattr(state, 'muted_ouis'):
            state.muted_ouis.clear()
        if hasattr(state, 'muted_ssids'):
            state.muted_ssids.clear()

        # Chains (detection)
        if hasattr(state, 'detected_chains'):
            state.detected_chains.clear()
        if hasattr(state, 'reported_chains'):
            state.reported_chains.clear()

        # P2P / correlation
        if hasattr(state, 'p2p_sessions'):
            state.p2p_sessions.clear()
        if hasattr(state, 'p2p_graph'):
            state.p2p_graph.clear()

    # Alert cooldowns use alert_lock (different lock)
    if hasattr(state, 'alert_lock'):
        with state.alert_lock:
            if hasattr(state, '_alert_cooldowns'):
                state._alert_cooldowns.clear()
            if hasattr(state, 'recent_alerts'):
                state.recent_alerts.clear()


# ═══════════════════════════════════════════════════════════════════
#  FakeAlert dataclass
# ═══════════════════════════════════════════════════════════════════

@dataclass
class FakeAlert:
    """Mock alert object for testing."""
    bssid: str
    anomaly_type: str
    severity: str


# ═══════════════════════════════════════════════════════════════════
#  fake_device: Factory fixture for mock DeviceState
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
def fake_device():
    """
    Factory fixture that creates mock DeviceState objects.

    Usage:
        dev = fake_device()  # Create with defaults
        dev = fake_device(security="OPEN", first_seen=time.time() - 3600)
    """
    def _make_dev(**kwargs):
        """Create a mock DeviceState with sensible defaults."""
        dev = MagicMock()
        now = time.time()

        # Timing
        dev.first_seen = kwargs.get("first_seen", now - 3600)
        dev.last_seen = kwargs.get("last_seen", now)

        # Signal history (deque for signal tracking)
        dev.signal_history = deque(
            kwargs.get("signal_history", [-60] * 20),
            maxlen=200
        )
        dev.signals = dev.signal_history  # Some modules use dev.signals

        # SSID tracking
        dev.ssids_probed = kwargs.get("ssids_probed", set())
        dev.ssids = kwargs.get("ssids", set())

        # Channel tracking
        dev.channels_seen = deque(
            kwargs.get("channels_seen", [6]),
            maxlen=50
        )

        # Security and capability fields
        dev.vendor = kwargs.get("vendor", "TestVendor")
        dev.security = kwargs.get("security", "WPA2")
        dev.he_capable = kwargs.get("he_capable", False)
        dev.mfp_capable = kwargs.get("mfp_capable", True)

        # Anomaly tracking
        dev.last_anomaly = kwargs.get("last_anomaly", "")
        dev.last_ssid = kwargs.get("last_ssid", "TestSSID")

        # Optional fields that some tests use
        if "times" in kwargs:
            dev.times = kwargs["times"]

        return dev

    return _make_dev


# ═══════════════════════════════════════════════════════════════════
#  fake_alert: Factory fixture for FakeAlert instances
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
def fake_alert():
    """
    Factory fixture that creates FakeAlert instances.

    Usage:
        alert = fake_alert("AA:BB:CC:DD:EE:FF", "EVIL_TWIN", "CRITICAL")
    """
    def _make_alert(bssid="AA:BB:CC:DD:EE:FF", anomaly_type="DEAUTH_FLOOD", severity="HIGH"):
        return FakeAlert(bssid=bssid, anomaly_type=anomaly_type, severity=severity)

    return _make_alert


# ═══════════════════════════════════════════════════════════════════
#  mock_state: Fixture for mocked global state object
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_state():
    """
    Provide a fully mocked state object with common fields.

    Returns a MagicMock with these attributes pre-configured:
      - lock: MagicMock for thread safety
      - device_history: dict
      - alerts / recent_alerts: deque
      - gps_cache: dict
      - authorized_devices: set
      - and other common fields

    Usage:
        with patch('module_name.state', mock_state):
            # test code here
    """
    mock = MagicMock()

    # Thread safety
    mock.lock = MagicMock()
    mock.lock.__enter__ = MagicMock(return_value=None)
    mock.lock.__exit__ = MagicMock(return_value=None)

    # Device tracking
    mock.device_history = {}
    mock.gps_cache = {}
    mock.authorized_devices = set()

    # Alert tracking
    mock.recent_alerts = deque(maxlen=500)
    mock.alert_queue = MagicMock()

    # Anomaly detection state
    mock.ssid_bssid_map = {}
    mock.mac_seq_tracker = {}
    mock.mac_bssid_map = {}
    mock.deauth_tracker = {}
    mock.pmkid_attempts = {}
    mock.hidden_ssid_map = {}
    mock.probe_tracker = {}

    # Chain and correlation state
    mock.chain_candidates = {}
    mock.detected_chains = deque(maxlen=200)
    mock.p2p_graph = {}
    mock.mac_clusters = {}

    # Isolation bypass detection
    mock.ap_broadcast_rate = {}
    mock.broadcast_reflection_tracker = {}

    # Mesh detection
    mock.mesh_beacons = {}
    mock.mesh_action_sources = {}

    # Device classification
    mock.unassociated_data_devices = set()
    mock.data_only_devices = {}

    # Write queue for logging
    mock.write_queue = MagicMock()

    # Transmission state
    mock.countermeasures_active = False
    mock.monitor_mode_active = False

    # Baseline and correlation
    mock.active_baseline = None
    mock.correlation_engine = None
    mock.burst_detector = None
    mock.shared_probe_ssids = {}

    # Attack sources (for countermeasures)
    mock.attack_sources = set()

    return mock


# ═══════════════════════════════════════════════════════════════════
#  mock_config: Fixture for CONFIG with test-safe defaults
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_config():
    """
    Provide CONFIG dict with test-safe defaults via patch.

    Returns a context manager that patches CONFIG in the calling module.

    Usage:
        def test_something(mock_config):
            with mock_config({
                "hunt_kalman_q_rssi": 0.01,
                "wifi_interface": "wlan0mon",
            }):
                # test code here with patched CONFIG
    """
    def _patch_config(config_dict):
        """Apply config patch as context manager."""
        class ConfigPatcher:
            def __init__(self, config):
                self.config = config
                self.patches = []

            def __enter__(self):
                # Create patches for each module that imports CONFIG
                modules_to_patch = [
                    "risk_scoring",
                    "hunt_mode",
                    "countermeasures",
                    "rules_engine",
                ]
                for module in modules_to_patch:
                    try:
                        patcher = patch(f"{module}.CONFIG", self.config)
                        patcher.start()
                        self.patches.append(patcher)
                    except (AttributeError, ImportError):
                        # Module may not be imported yet
                        pass
                return self

            def __exit__(self, *args):
                for patcher in self.patches:
                    patcher.stop()

        return ConfigPatcher(config_dict)

    return _patch_config


# ═══════════════════════════════════════════════════════════════════
#  Convenience fixtures combining common patterns
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture
def fake_chain():
    """
    Factory fixture for chain objects used in risk_scoring tests.

    Usage:
        chain = fake_chain(devices={"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"})
    """
    from dataclasses import dataclass

    @dataclass
    class FakeChain:
        devices: set
        correlation_score: float = 0.9

    def _make_chain(devices=None, correlation_score=0.9):
        if devices is None:
            devices = set()
        return FakeChain(devices=devices, correlation_score=correlation_score)

    return _make_chain
