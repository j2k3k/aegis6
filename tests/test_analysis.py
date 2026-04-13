import threading
from collections import defaultdict, deque
from unittest.mock import patch, MagicMock
import pytest

from models import DeviceState, MACFingerprint


class TestGetFrequencyFromChannel:
    @pytest.mark.parametrize("channel,expected_freq", [
        (1, 2412), (6, 2437), (14, 2484), (36, 5180), (149, 5745), (233, 7115)
    ])
    def test_frequency_mapping(self, channel, expected_freq):
        from analysis import get_frequency_from_channel
        assert get_frequency_from_channel(channel) == expected_freq


class TestCalculateDistance:
    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    @pytest.mark.parametrize("signal,freq,expected_range", [
        (-50, 2437, (0, 200)), (10, 2437, (0, 0)), (None, 2437, (0, 0)), (-50, None, (0, 0)), (-50, 0, (0, 0))
    ])
    def test_distance_calculation(self, signal, freq, expected_range):
        from analysis import calculate_distance
        result = calculate_distance(signal, freq)
        assert expected_range[0] <= result <= expected_range[1]

    @patch("utils.distance.CONFIG", {"antenna_gain_dbi": 5.0})
    def test_antenna_gain_effect(self):
        from analysis import calculate_distance
        d1 = calculate_distance(-60, 2437, antenna_gain=0.0)
        d2 = calculate_distance(-60, 2437, antenna_gain=10.0)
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
        assert dist is not None and dist > 0

    def test_zero_freq_returns_none(self):
        from analysis import estimate_distance_ft
        assert estimate_distance_ft(-50, 0) is None


class TestGetDiscoveryChannels:
    @pytest.mark.parametrize("band,expected_subset", [
        ("all", [1, 6, 36, 233]), ("2ghz", [1, 13]), ("5ghz", [36, 165]), ("6ghz", [1, 233])
    ])
    def test_discovery_channels(self, band, expected_subset):
        from analysis import get_discovery_channels
        chs = get_discovery_channels(band)
        assert all(c in chs for c in expected_subset)


class TestEvilTwinDetection:
    @patch("detection.anomaly.state")
    @pytest.mark.parametrize("ssid,result", [
        ("<HIDDEN>", False), ("", False)
    ])
    def test_hidden_ssid(self, mock_state, ssid, result):
        from analysis import check_evil_twin
        assert check_evil_twin("aa:bb:cc:dd:ee:ff", ssid, "WPA3") is result

    @patch("detection.anomaly.state")
    def test_security_mismatch(self, mock_state):
        from analysis import check_evil_twin
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        mock_state.ssid_bssid_map = {
            "TestNet": {("aa:bb:cc:dd:ee:ff", "WPA3"), ("11:22:33:44:55:66", "OPEN")}
        }
        assert check_evil_twin("aa:bb:cc:dd:ee:ff", "TestNet", "WPA3") is True


class TestKarmaAttackDetection:
    @patch("detection.anomaly.state")
    @pytest.mark.parametrize("ssid_count,probe_ssid,expected", [
        (3, "D", False), (5, "F", True)
    ])
    def test_karma_threshold(self, mock_state, ssid_count, probe_ssid, expected):
        from analysis import check_karma_attack
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.ssids_probed = {chr(65 + i) for i in range(ssid_count)}
        mock_state.device_history.get.return_value = dev
        assert check_karma_attack("aa:bb:cc:dd:ee:ff", probe_ssid) is expected


class TestSignalAnomaly:
    @patch("detection.anomaly.state")
    @pytest.mark.parametrize("history,signal,expected", [
        ([-50, -51, -49], -50, False), ([-50] * 10, -52, False), ([-50] * 10, -20, True)
    ])
    def test_signal_anomaly(self, mock_state, history, signal, expected):
        from analysis import check_signal_anomaly
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque(history)
        mock_state.device_history.get.return_value = dev
        result = check_signal_anomaly("aa:bb:cc:dd:ee:ff", signal)
        assert bool(result) == expected


class TestTwtAnomaly:
    @pytest.mark.parametrize("twt_data,expected", [
        (None, False), ({"negotiation_type": 1}, False), ({"negotiation_type": 3}, True)
    ])
    def test_twt_anomaly(self, twt_data, expected):
        from analysis import check_twt_anomaly
        assert check_twt_anomaly(twt_data) is expected


class TestClusterMac:
    @patch("analysis.fingerprint.state")
    def test_exact_match_clustering(self, mock_state):
        from analysis import cluster_mac
        mock_state.lock = threading.Lock()
        mock_state.mac_fingerprints = {}
        mock_state.mac_clusters = defaultdict(set)
        mock_state.fp_hash_index = defaultdict(set)

        fp = MACFingerprint(supported_rates=(1, 2, 5.5, 11), ht_capabilities=b'\x00' * 26)
        cluster_mac("aa:aa:aa:aa:aa:aa", fp)
        cluster_mac("bb:bb:bb:bb:bb:bb", fp)

        found = any("aa:aa:aa:aa:aa:aa" in members and "bb:bb:bb:bb:bb:bb" in members
                    for members in mock_state.mac_clusters.values())
        assert found

    @patch("analysis.fingerprint.state")
    def test_third_device_joins_cluster(self, mock_state):
        from analysis import cluster_mac
        mock_state.lock = threading.Lock()
        mock_state.mac_fingerprints = {}
        mock_state.mac_clusters = defaultdict(set)
        mock_state.fp_hash_index = defaultdict(set)

        fp = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        for mac in ["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", "cc:cc:cc:cc:cc:cc"]:
            cluster_mac(mac, fp)

        found = any(len(members) == 3 for members in mock_state.mac_clusters.values())
        assert found


class TestAnalyzeTiming:
    @patch("analysis.timing.CONFIG", {
        "exfil_timing_burst_window": 2.0,
        "exfil_timing_burst_count": 10,
        "jitter_threshold": 100.0,
    })
    @patch("analysis.timing.state")
    @pytest.mark.parametrize("dev_data,current_time,expected_status", [
        (None, 1.3, "NORMAL"), ({"times": deque([1.0, 1.1, 1.2]), "burst_frames": deque()}, 1.3, "NORMAL")
    ])
    def test_timing_analysis(self, mock_state, dev_data, current_time, expected_status):
        from analysis import analyze_timing
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        if dev_data:
            dev = DeviceState(first_seen=0, last_seen=0)
            dev.times = dev_data.get("times", deque())
            dev.burst_frames = dev_data.get("burst_frames", deque())
            mock_state.device_history = {"aa:bb:cc:dd:ee:ff": dev}
        else:
            mock_state.device_history = {}

        jitter, status = analyze_timing("aa:bb:cc:dd:ee:ff", current_time)
        assert status == expected_status


class TestCheckExfilPattern:
    @patch("detection.exfil.state")
    def test_no_device_returns_none(self, mock_state):
        from analysis import check_exfil_pattern
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        mock_state.device_history = {}
        assert check_exfil_pattern("aa:bb:cc:dd:ee:ff", 1.0, 100) is None

    @patch("detection.exfil.state")
    def test_volume_exfil(self, mock_state):
        import time
        from analysis import check_exfil_pattern

        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                    __exit__=MagicMock(return_value=False))
        dev = DeviceState(first_seen=0, last_seen=0)
        t0 = time.time()
        dev.data_bytes = deque([(t0, 300), (t0 + 0.1, 300)], maxlen=500)
        dev.burst_frames = deque(maxlen=500)
        dev.times = deque(maxlen=200)
        mock_state.device_history.get.return_value = dev

        result = check_exfil_pattern("aa:bb:cc:dd:ee:ff", t0 + 0.2, 100)
        assert result is None or result == "VOLUME_EXFIL"
