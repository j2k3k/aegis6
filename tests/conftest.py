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
from collections import deque
from dataclasses import dataclass

# Windows-local workaround: ~/.cache/scapy has broken ACLs that cannot be
# cleared by this user. Redirect scapy to a writable cache dir via XDG_CACHE_HOME,
# which scapy.main._probe_cache_folder honors before falling back to ~/.cache.
# No effect on Linux/Pi since XDG_CACHE_HOME is already set there.
if sys.platform == "win32":
    _alt_cache = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "scapy_cache")
    os.makedirs(_alt_cache, exist_ok=True)
    os.environ["XDG_CACHE_HOME"] = _alt_cache


# ═══════════════════════════════════════════════════════════════════
#  Session-level: sys.path setup + OrderedLock enforcement
# ═══════════════════════════════════════════════════════════════════

@pytest.fixture(scope="session", autouse=True)
def sys_path_setup():
    """Ensure parent directory is on sys.path for imports."""
    parent_dir = os.path.join(os.path.dirname(__file__), "..")
    if parent_dir not in sys.path:
        sys.path.insert(0, parent_dir)
    yield


@pytest.fixture(scope="session", autouse=True)
def enable_ordered_locks(sys_path_setup):
    """Enable OrderedLock debug mode to catch lock ordering violations in CI.

    Replaces state.lock and state.alert_lock with OrderedLock instances
    that raise AssertionError on lock hierarchy violations (e.g. acquiring
    state.lock while holding state.alert_lock).

    This catches deadlocks at test time instead of in production.
    """
    from state import state
    from utils.locks import OrderedLock, enable_debug_lock_ordering

    enable_debug_lock_ordering(True)
    state.lock = OrderedLock("state.lock", order=1)
    state.alert_lock = OrderedLock("state.alert_lock", order=2)
    yield
    enable_debug_lock_ordering(False)


# ═══════════════════════════════════════════════════════════════════
#  Test-level: Reset global state between tests
# ═══════════════════════════════════════════════════════════════════

def _do_state_reset():
    """
    Full reset of global state singleton.

    Calls the domain reset_* methods (devices/engines/sensor/alerts/detection/
    operator) on the flattened GlobalState, drains queues, and resets
    start_time to 5 minutes ago (so startup grace period never suppresses
    alerts in tests).

    Note: GlobalState uses __slots__ after the v1.0.1 flatten — there is no
    instance __dict__ to walk for shadow keys, which is the desired behavior
    (typos become AttributeError instead of silent new fields).
    """
    from state import state

    with state.lock:
        state.reset_devices()
        state.reset_engines()
        state.reset_sensor()
        state.reset_detection()
        state.reset_operator()

    with state.alert_lock:
        # Tests may have registered callbacks via state._alert_callbacks.append;
        # drop them here for a truly fresh start.
        state.reset_alerts(preserve_callbacks=False)

    # Drain queues
    import queue as _q
    for q in (state.write_queue, state.signal_queue, state.alert_queue):
        while True:
            try:
                q.get_nowait()
            except _q.Empty:
                break

    # Reset shutdown event and replay timestamp
    state.shutdown.clear()
    state.replay_packet_time = 0.0

    # Reset start_time to 5 min ago so startup grace period never fires
    state.start_time = time.time() - 300


@pytest.fixture(autouse=True)
def reset_state():
    """
    Autouse fixture that resets global state BEFORE and AFTER each test.

    Runs reset before the test so the first test in a suite sees clean
    state (not just whatever module-level imports left behind), and
    again after so the next test is isolated even if this one crashes.
    """
    _do_state_reset()
    yield
    _do_state_reset()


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
                # Create patches for each module that imports CONFIG at module scope.
                # This list must include every module that does `from config import CONFIG`
                # to avoid tests seeing unpatched CONFIG values.
                modules_to_patch = [
                    "engines.risk_scoring",
                    "engines.zone_engine",
                    "engines.spectrum_anomaly",
                    "engines.rsn_compare",
                    "engines.privacy",
                    "engines.pcap_replay",
                    "engines.pcap_on_alert",
                    "engines.pcap_indexer",
                    "engines.ml_profiler",
                    "handlers.beacon",
                    "handlers.pipeline",
                    "handlers.mgmt",
                    "handlers.shared",
                    "wifi_handler",
                    "gps_handler",
                    "engine_init",
                    "web.routes_hardware",
                    "web.routes_system",
                    "web.routes_sensor",
                    "web.routes_oui",
                    "web.routes_ops_reports",
                    "web.routes_ops_irk",
                    "web.routes_ops_auth",
                    "web.routes_ops_airsnitch",
                    "web.routes_engines.spatial",
                    "config",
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
#  Polling waiters (re-export from helpers.py for fixture availability)
# ═══════════════════════════════════════════════════════════════════

from tests.helpers import wait_for, wait_until_equal  # noqa: F401 — re-export

@pytest.fixture
def poll_wait():
    """Fixture exposing wait_for/wait_until_equal helpers.

    Usage:
        def test_something(poll_wait):
            poll_wait.wait_for(lambda: state.ble_active)
            poll_wait.wait_until_equal(lambda: q.qsize(), 0)
    """
    from tests import helpers
    return helpers


# ═══════════════════════════════════════════════════════════════════
#  CONFIG Fixture: frozen_config — prevents config bleed between tests
# ═══════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════
#  Singleton Reset Fixture: cleanup module-level singletons — Finding #25
# ═══════════════════════════════════════════════════════════════════

def _reset_module_singletons():
    """Re-init module-level singletons that accumulate state between tests."""
    try:
        from engines.detection_metrics import DetectionMetrics
        import engines.detection_metrics as dm_module
        dm_module.detection_metrics = DetectionMetrics()
    except Exception:
        pass

    try:
        from engines.coverage_analysis import CoverageAnalyzer
        import engines.coverage_analysis as ca_module
        ca_module.coverage_analyzer = CoverageAnalyzer()
    except Exception:
        pass

    try:
        from engines.spectrum_anomaly import SpectrumAnalyzer
        import engines.spectrum_anomaly as sa_module
        sa_module.spectrum_analyzer = SpectrumAnalyzer()
    except Exception:
        pass


@pytest.fixture
def reset_singletons():
    """
    Fixture that guarantees fresh module-level singletons for this test AND
    cleans up after so the next test is not polluted by our mutations.

    Singletons that accumulate state between tests:
      • detection_metrics (engines.detection_metrics.DetectionMetrics)
      • coverage_analyzer (engines.coverage_analysis.CoverageAnalyzer)
      • spectrum_analyzer (engines.spectrum_anomaly.SpectrumAnalyzer)

    Reset happens BEFORE yield (so this test starts clean, regardless of
    what the previous test did) and AFTER yield (so a crash mid-test
    does not leak state into the next one).

    Usage (request explicitly, not autouse):
        def test_with_fresh_engines(reset_singletons):
            from engines.detection_metrics import detection_metrics
            # detection_metrics has been reset to fresh state
    """
    _reset_module_singletons()
    try:
        yield
    finally:
        _reset_module_singletons()


@pytest.fixture
def frozen_config():
    """
    Fixture that saves and restores CONFIG state between tests.

    Use this when a test modifies global CONFIG and you want to ensure
    it doesn't affect other tests. Automatically restores CONFIG after test.

    Usage (with autouse=False, so you must request it explicitly):
        def test_something(frozen_config):
            from config import CONFIG
            # Test can safely modify CONFIG
            CONFIG["some_key"] = "test_value"
            # CONFIG is restored after test

    Note: This fixture is NOT autouse=True (unlike reset_state). You must
    explicitly request it in tests that modify CONFIG. This prevents overhead
    for tests that don't need it.
    """
    from config import CONFIG as actual_config

    # Save current CONFIG state (deep copy of dict)
    saved_config = dict(actual_config)

    yield  # Test runs here

    # Restore CONFIG after test
    actual_config.clear()
    actual_config.update(saved_config)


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
