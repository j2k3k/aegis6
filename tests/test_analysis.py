"""Tests for analysis.py — distance, timing, threat checks, clustering."""

import threading
from collections import defaultdict, deque
from unittest.mock import patch, MagicMock


from models import DeviceState, MACFingerprint


# ── Frequency / Distance ────────────────────────────────────────

class TestGetFrequencyFromChannel:
    def test_channel_1(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(1) == 2412

    def test_channel_6(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(6) == 2437

    def test_channel_14(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(14) == 2484

    def test_5ghz_channel_36(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(36) == 5180

    def test_5ghz_channel_149(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(149) == 5745

    def test_6ghz_channel_233(self):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(233) == 7115


class TestCalculateDistance:
    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_typical_signal(self):
        from analysis import calculate_distance
        dist = calculate_distance(-50, 2437)
        assert dist > 0
        assert dist < 200  # reasonable indoor range

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_none_signal(self):
        from analysis import calculate_distance
        assert calculate_distance(None, 2437) == 0.0

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_none_freq(self):
        from analysis import calculate_distance
        assert calculate_distance(-50, None) == 0.0

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_positive_signal(self):
        from analysis import calculate_distance
        assert calculate_distance(10, 2437) == 0.0

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_zero_freq(self):
        from analysis import calculate_distance
        assert calculate_distance(-50, 0) == 0.0

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_custom_antenna_gain(self):
        from analysis import calculate_distance
        d1 = calculate_distance(-60, 2437, antenna_gain=0.0)
        d2 = calculate_distance(-60, 2437, antenna_gain=10.0)
        # Higher antenna gain → shorter perceived distance
        assert d2 < d1

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_weaker_signal_farther(self):
        from analysis import calculate_distance
        d_close = calculate_distance(-40, 2437)
        d_far = calculate_distance(-70, 2437)
        assert d_far > d_close


class TestEstimateDistanceFt:
    def test_basic(self):
        from analysis import estimate_distance_ft
        dist = estimate_distance_ft(-50, 2437)
        assert dist is not None
        assert dist > 0

    def test_zero_freq_returns_none(self):
        from analysis import estimate_distance_ft
        assert estimate_distance_ft(-50, 0) is None


class TestGetDiscoveryChannels:
    def test_all(self):
        from analysis import get_discovery_channels, ALL_CHANNELS
        assert get_discovery_channels("all") == ALL_CHANNELS

    def test_2ghz(self):
        from analysis import get_discovery_channels
        chs = get_discovery_channels("2ghz")
        assert 1 in chs and 13 in chs
        assert all(c <= 14 for c in chs)

    def test_5ghz(self):
        from analysis import get_discovery_channels
        chs = get_discovery_channels("5ghz")
        assert 36 in chs and 165 in chs

    def test_6ghz(self):
        from analysis import get_discovery_channels
        chs = get_discovery_channels("6ghz")
        assert 1 in chs and 233 in chs


# ── Threat Checks ───────────────────────────────────────────────

class TestCheckEvilTwin:
    @patch("detection.anomaly.state")
    def test_hidden_ssid_returns_false(self, mock_state):
        from analysis import check_evil_twin
        assert check_evil_twin("aa:bb:cc:dd:ee:ff", "<HIDDEN>", "WPA3") is False

    @patch("detection.anomaly.state")
    def test_empty_ssid_returns_false(self, mock_state):
        from analysis import check_evil_twin
        assert check_evil_twin("aa:bb:cc:dd:ee:ff", "", "WPA3") is False

    @patch("detection.anomaly.state")
    def test_single_bssid_no_twin(self, mock_state):
        from analysis import check_evil_twin
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        mock_state.ssid_bssid_map = {"TestNet": {("aa:bb:cc:dd:ee:ff", "WPA3")}}
        assert check_evil_twin("aa:bb:cc:dd:ee:ff", "TestNet", "WPA3") is False

    @patch("detection.anomaly.state")
    def test_security_mismatch_detected(self, mock_state):
        from analysis import check_evil_twin
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        mock_state.ssid_bssid_map = {
            "TestNet": {
                ("aa:bb:cc:dd:ee:ff", "WPA3"),
                ("11:22:33:44:55:66", "OPEN"),
            }
        }
        assert check_evil_twin("aa:bb:cc:dd:ee:ff", "TestNet", "WPA3") is True


class TestCheckKarmaAttack:
    @patch("detection.anomaly.state")
    def test_below_threshold(self, mock_state):
        from analysis import check_karma_attack
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.ssids_probed = {"A", "B", "C"}
        mock_state.device_history.get.return_value = dev
        assert check_karma_attack("aa:bb:cc:dd:ee:ff", "D") is False

    @patch("detection.anomaly.state")
    def test_above_threshold(self, mock_state):
        from analysis import check_karma_attack
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.ssids_probed = {"A", "B", "C", "D", "E"}
        mock_state.device_history.get.return_value = dev
        assert check_karma_attack("aa:bb:cc:dd:ee:ff", "F") is True

    @patch("detection.anomaly.state")
    def test_unknown_device(self, mock_state):
        from analysis import check_karma_attack
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        mock_state.device_history = {}
        assert check_karma_attack("aa:bb:cc:dd:ee:ff", "Test") is False


class TestCheckSignalAnomaly:
    @patch("detection.anomaly.state")
    def test_too_few_samples(self, mock_state):
        from analysis import check_signal_anomaly
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque([-50, -51, -49])
        mock_state.device_history.get.return_value = dev
        assert check_signal_anomaly("aa:bb:cc:dd:ee:ff", -50) is False

    @patch("detection.anomaly.state")
    def test_normal_signal(self, mock_state):
        from analysis import check_signal_anomaly
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque([-50] * 10)
        mock_state.device_history.get.return_value = dev
        assert not check_signal_anomaly("aa:bb:cc:dd:ee:ff", -52)

    @patch("detection.anomaly.state")
    def test_anomalous_jump(self, mock_state):
        from analysis import check_signal_anomaly
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque([-50] * 10)
        mock_state.device_history.get.return_value = dev
        assert check_signal_anomaly("aa:bb:cc:dd:ee:ff", -20)


class TestCheckTwtAnomaly:
    def test_none(self):
        from analysis import check_twt_anomaly
        assert check_twt_anomaly(None) is False

    def test_normal(self):
        from analysis import check_twt_anomaly
        assert check_twt_anomaly({"negotiation_type": 1}) is False

    def test_anomalous_type_3(self):
        from analysis import check_twt_anomaly
        assert check_twt_anomaly({"negotiation_type": 3}) is True


# ── Clustering ──────────────────────────────────────────────────

class TestClusterMac:
    @patch("analysis.fingerprint.state")
    def test_exact_match_uses_hash_index(self, mock_state):
        """Two identical fingerprints should cluster via hash index (O(1) path)."""
        from analysis import cluster_mac
        mock_state.lock = threading.Lock()
        mock_state.mac_fingerprints = {}
        mock_state.mac_clusters = defaultdict(set)
        mock_state.fp_hash_index = defaultdict(set)

        fp = MACFingerprint(supported_rates=(1, 2, 5.5, 11), ht_capabilities=b'\x00' * 26)

        cluster_mac("aa:aa:aa:aa:aa:aa", fp)
        cluster_mac("bb:bb:bb:bb:bb:bb", fp)  # exact match → hash index hit

        # Both should be in same cluster
        found = False
        for members in mock_state.mac_clusters.values():
            if "aa:aa:aa:aa:aa:aa" in members and "bb:bb:bb:bb:bb:bb" in members:
                found = True
        assert found

    @patch("analysis.fingerprint.state")
    def test_no_match_no_cluster(self, mock_state):
        """Different fingerprints below threshold should not cluster."""
        from analysis import cluster_mac
        mock_state.lock = threading.Lock()
        mock_state.mac_fingerprints = {}
        mock_state.mac_clusters = defaultdict(set)
        mock_state.fp_hash_index = defaultdict(set)

        fp1 = MACFingerprint(supported_rates=(1, 2, 5.5, 11), ht_capabilities=b'\x00' * 26)
        fp2 = MACFingerprint(supported_rates=(6, 9, 12, 18), ht_capabilities=b'\xff' * 26)

        cluster_mac("aa:aa:aa:aa:aa:aa", fp1)
        cluster_mac("bb:bb:bb:bb:bb:bb", fp2)

        # No cluster should contain both
        for members in mock_state.mac_clusters.values():
            assert not ("aa:aa:aa:aa:aa:aa" in members and "bb:bb:bb:bb:bb:bb" in members)

    @patch("analysis.fingerprint.state")
    def test_third_device_joins_existing_cluster(self, mock_state):
        """A third device with same fingerprint should join existing cluster."""
        from analysis import cluster_mac
        mock_state.lock = threading.Lock()
        mock_state.mac_fingerprints = {}
        mock_state.mac_clusters = defaultdict(set)
        mock_state.fp_hash_index = defaultdict(set)

        fp = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)

        cluster_mac("aa:aa:aa:aa:aa:aa", fp)
        cluster_mac("bb:bb:bb:bb:bb:bb", fp)
        cluster_mac("cc:cc:cc:cc:cc:cc", fp)

        # All three should be in same cluster
        found = False
        for members in mock_state.mac_clusters.values():
            if len(members) == 3:
                found = True
        assert found


# ── Timing Analysis ─────────────────────────────────────────────

class TestAnalyzeTiming:
    @patch("analysis.timing.CONFIG", {
        "exfil_timing_burst_window": 2.0,
        "exfil_timing_burst_count": 10,
        "jitter_threshold": 100.0,
    })
    @patch("analysis.timing.state")
    def test_normal_timing(self, mock_state):
        from analysis import analyze_timing
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.times = deque([1.0, 1.1, 1.2])
        dev.burst_frames = deque()
        mock_state.device_history = {"aa:bb:cc:dd:ee:ff": dev}

        jitter, status = analyze_timing("aa:bb:cc:dd:ee:ff", 1.3)
        assert status == "NORMAL"

    @patch("analysis.timing.state")
    def test_unknown_device(self, mock_state):
        from analysis import analyze_timing
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        mock_state.device_history = {}
        jitter, status = analyze_timing("aa:bb:cc:dd:ee:ff", 1.0)
        assert status == "NORMAL"
        assert jitter == 0.0

    @patch("analysis.timing.state")
    def test_too_few_samples(self, mock_state):
        from analysis import analyze_timing
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.times = deque([1.0])
        mock_state.device_history = {"aa:bb:cc:dd:ee:ff": dev}
        jitter, status = analyze_timing("aa:bb:cc:dd:ee:ff", 1.1)
        assert status == "NORMAL"


# ── Exfil Detection ─────────────────────────────────────────────

class TestCheckExfilPattern:
    @staticmethod
    def _mock_typed_config(overrides):
        """Create a typed_config mock that returns a TypedConfig from overrides."""
        from config_schema import TypedConfig
        from config import DEFAULTS
        cfg = dict(DEFAULTS)
        cfg.update(overrides)
        return lambda: TypedConfig(cfg)

    @patch("detection.exfil.state")
    def test_no_device_returns_none(self, mock_state):
        from analysis import check_exfil_pattern
        cfg = {
            "exfil_volume_window": 60.0,
            "exfil_volume_threshold": 1000000,
            "exfil_timing_burst_window": 2.0,
            "exfil_timing_burst_count": 10,
        }
        with patch("detection.exfil.typed_config", self._mock_typed_config(cfg)):
            mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                        __exit__=MagicMock(return_value=False))
            mock_state.device_history = {}
            assert check_exfil_pattern("aa:bb:cc:dd:ee:ff", 1.0, 100) is None

    @patch("detection.exfil.state")
    def test_volume_exfil(self, mock_state):
        import time
        from analysis import check_exfil_pattern
        cfg = {
            "exfil_volume_window": 60.0,
            "exfil_volume_threshold": 500,
            "exfil_timing_burst_window": 2.0,
            "exfil_timing_burst_count": 100,
        }
        with patch("detection.exfil.typed_config", self._mock_typed_config(cfg)):
            mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                        __exit__=MagicMock(return_value=False))
            dev = DeviceState(first_seen=0, last_seen=0)
            t0 = time.time()
            dev.data_bytes = deque([(t0, 300), (t0 + 0.1, 300)], maxlen=500)
            dev.burst_frames = deque(maxlen=500)
            dev.times = deque(maxlen=200)
            mock_state.device_history.get.return_value = dev

            result = check_exfil_pattern("aa:bb:cc:dd:ee:ff", t0 + 0.2, 100)
            assert result == "VOLUME_EXFIL"
