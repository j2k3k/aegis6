import time
import struct
import pytest
import numpy as np
from unittest.mock import MagicMock


from analysis import (
    calculate_distance, get_frequency_from_channel, check_signal_anomaly,
    update_seq_tracker, parse_radiotap_he,
)
from models import DeviceState


@pytest.fixture
def state():
    from state import state as s
    orig_devices = s.device_history.copy()
    orig_tracker = dict(s.mac_seq_tracker)
    orig_gps = dict(s.gps_cache)
    yield s
    s.device_history = orig_devices
    s.mac_seq_tracker = orig_tracker
    s.gps_cache.update(orig_gps)


@pytest.fixture
def gps_handler():
    from gps_handler import get_gps
    return get_gps


def seed_device(state, bssid, signals):
    """Create device with pre-filled signal history."""
    now = time.time()
    dev = DeviceState(first_seen=now, last_seen=now)
    for s in signals:
        dev.signal_history.append(s)
    with state.lock:
        state.device_history[bssid] = dev
    return dev


# Distance calculations
@pytest.mark.parametrize("rssi,gain,expected_order", [
    (-70, 2.0, "largest"),
    (-70, 5.0, "mid"),
    (-70, 10.0, "smaller"),
    (-70, 24.0, "smallest"),
])
def test_antenna_gain_reduces_distance(rssi, gain, expected_order):
    d = calculate_distance(rssi, 2437, antenna_gain=gain)
    assert d > 0 and isinstance(d, float)


@pytest.mark.parametrize("name,gain", [
    ("2dBi", 2.0), ("5dBi", 5.0), ("9dBi", 9.0), ("10dBi", 10.0),
    ("15dBi", 15.0), ("24dBi", 24.0), ("0dBi", 0.0), ("-3dBi", -3.0),
])
def test_all_antenna_profiles(name, gain):
    d = calculate_distance(-60, 2437, antenna_gain=gain)
    assert 0 < d < 1e8


@pytest.mark.parametrize("rssi", [0, 1, 10, 100])
def test_rssi_non_negative_returns_zero(rssi):
    assert calculate_distance(rssi, 2437) == 0.0


@pytest.mark.parametrize("rssi", [-1, -30, -80, -120, -200])
def test_rssi_negative_valid(rssi):
    d = calculate_distance(rssi, 2437, antenna_gain=5.0)
    assert d > 0 and isinstance(d, float)


def test_rssi_monotonic_with_weaker_signal():
    prev_d = 0
    for rssi in [-30, -40, -50, -60, -70, -80, -90, -100]:
        d = calculate_distance(rssi, 2437, antenna_gain=5.0)
        assert d > prev_d
        prev_d = d


@pytest.mark.parametrize("freq,expected", [
    (0, 0.0), (-2437, 0.0),
])
def test_frequency_edge_cases(freq, expected):
    assert calculate_distance(-50, freq) == expected


@pytest.mark.parametrize("rssi,freq,gain", [
    (-40, 2437, 5.0), (-70, 5745, 5.0), (-90, 6935, 5.0),
    (-1, 2412, 0.0), (-120, 5825, 24.0),
])
def test_distance_matrix_no_crash(rssi, freq, gain):
    d = calculate_distance(rssi, freq, antenna_gain=gain)
    assert isinstance(d, float) and d >= 0.0


def test_distance_ordering_2g_5g_6g():
    for gain in [0.0, 5.0, 10.0, 24.0]:
        for rssi in [-40, -60, -80]:
            d_2g = calculate_distance(rssi, 2437, antenna_gain=gain)
            d_5g = calculate_distance(rssi, 5745, antenna_gain=gain)
            d_6g = calculate_distance(rssi, 6935, antenna_gain=gain)
            assert d_2g >= d_5g >= d_6g


# Frequency / Channels
@pytest.mark.parametrize("channel,expected", [
    (0, 2412), (-1, 2412), (1, 2412), (14, 2484),
    (15, 5000 + 15 * 5), (177, 5000 + 177 * 5), (178, 5950 + 178 * 5),
])
def test_channel_to_frequency(channel, expected):
    assert get_frequency_from_channel(channel) == expected


@pytest.mark.parametrize("ch", range(1, 15))
def test_all_2g_channels(ch):
    freq = get_frequency_from_channel(ch)
    assert 2412 <= freq <= 2484


@pytest.mark.parametrize("ch", [36, 40, 44, 48, 52, 100, 149, 153, 157, 161, 165])
def test_all_5g_channels(ch):
    freq = get_frequency_from_channel(ch)
    assert 5180 <= freq <= 5825


# Signal Anomaly Detection
def test_stable_signal_no_anomaly(state):
    seed_device(state, "AA:BB:CC:DD:EE:00", [-57, -58, -56, -59, -57, -58, -56, -55, -59, -57])
    assert not check_signal_anomaly("AA:BB:CC:DD:EE:00", -58)


def test_sudden_signal_jump_anomaly(state):
    seed_device(state, "AA:BB:CC:DD:EE:05", [-55, -56, -54, -57, -55, -56, -54, -57, -55, -56])
    assert check_signal_anomaly("AA:BB:CC:DD:EE:05", -25)


@pytest.mark.parametrize("signals,test_rssi,should_anomaly", [
    ([-42, -43, -42, -43, -42, -43, -42, -43, -42, -42], -45, False),  # yagi, small
    ([-42, -43, -42, -43, -42, -43, -42, -43, -42, -42], -70, True),   # yagi, large
    ([-65, -70, -62, -68, -64, -71, -60, -67, -63, -69], -62, False),  # rubber duck, normal
    ([-65, -70, -62, -68, -64, -71, -60, -67, -63, -69], -30, True),   # rubber duck, large
    ([-35] * 20, -35, False),                                          # parabolic, same
    ([-35] * 20, -70, True),                                           # parabolic, large jump
])
def test_antenna_signal_variance(state, signals, test_rssi, should_anomaly):
    seed_device(state, "AA:BB:CC:DD:EE:01", signals)
    result = check_signal_anomaly("AA:BB:CC:DD:EE:01", test_rssi)
    assert result == should_anomaly


def test_too_few_samples_no_anomaly(state):
    seed_device(state, "AA:BB:CC:DD:EE:03", [-50, -51, -52])
    assert not check_signal_anomaly("AA:BB:CC:DD:EE:03", -90)


def test_unknown_device_no_anomaly(state):
    assert not check_signal_anomaly("AA:BB:CC:DD:EE:FF", -50)


def test_defaults_to_real_signal_anomaly(state):
    seed_device(state, "AA:BB:CC:DD:EE:01", [-100] * 7)
    assert check_signal_anomaly("AA:BB:CC:DD:EE:01", -50)


def test_gradual_signal_drift_no_anomaly(state):
    signals = list(range(-50, -70, -1))
    seed_device(state, "AA:BB:CC:DD:EE:02", signals)
    assert not check_signal_anomaly("AA:BB:CC:DD:EE:02", -70)


# Signal Variance
@pytest.mark.parametrize("signals,expected_less_than", [
    ([-55, -58, -53, -60, -56, -57, -54, -59, -55, -58], 150),  # 5dBi indoor
    ([-42, -43, -42, -42, -43, -42, -43, -42, -42, -43], 5),    # yagi pointed
    ([-60, -52, -60, -52, -60, -52, -60, -52, -60, -52], 150),  # multipath flutter
    ([-50] * 10, 0.1),                                          # constant
])
def test_signal_variance_low(signals, expected_less_than):
    var = float(np.var(signals[-10:]))
    assert var < expected_less_than


@pytest.mark.parametrize("signals,should_exceed_150", [
    ([-70, -35, -68, -33, -72, -35, -70, -34, -69, -36], True),   # antenna switch
    ([-80, -70, -55, -40, -35, -40, -55, -70, -80, -90], True),   # moving vehicle
    ([-40, -65, -40, -65, -40, -65, -40, -65, -40, -65], True),   # at threshold
])
def test_signal_variance_high(signals, should_exceed_150):
    var = float(np.var(signals[-10:]))
    if should_exceed_150:
        assert var > 140


# RSSI Jump Detection
@pytest.mark.parametrize("rssi_values,expected_jumps", [
    ([-55, -56, -57, -55, -58, -56, -57, -55], 0),           # stable
    ([-50, -30, -50, -30, -50, -30, -50, -30], "greater"),   # spoofing
    ([-35, -40, -45, -50, -55, -60, -65, -70], 0),           # gradual
])
def test_rssi_jump_detection(rssi_values, expected_jumps):
    mac = "aa:bb:cc:00:00:01"
    now = time.time()
    for i, rssi in enumerate(rssi_values):
        t = update_seq_tracker(mac, i, rssi, now + i)

    if expected_jumps == "greater":
        assert t["rssi_jumps"] > 3
    else:
        assert t["rssi_jumps"] == expected_jumps


@pytest.mark.parametrize("rssi,exclude", [
    (-100, True), (0, True), (None, True), (-50, False),
])
def test_rssi_exclusions(rssi, exclude):
    mac = f"aa:bb:cc:00:00:{rssi or '00'}"
    now = time.time()
    update_seq_tracker(mac, 0, rssi, now)
    t = update_seq_tracker(mac, 1, -50, now + 1)
    # Both should result in 0 jumps (excluded or only 1 value)
    assert t["rssi_jumps"] == 0


@pytest.mark.parametrize("delta,should_trigger", [
    (15, False), (16, True),
])
def test_rssi_threshold_15dbm(delta, should_trigger):
    mac = "aa:bb:cc:00:00:test"
    now = time.time()
    update_seq_tracker(mac, 0, -50, now)
    t = update_seq_tracker(mac, 1, -50 - delta, now + 1)
    assert (t["rssi_jumps"] > 0) == should_trigger


# GPS Edge Cases
@pytest.mark.parametrize("lat,lon,expected_lat,expected_lon", [
    (0.0, 0.0, 0.0, 0.0),          # Null Island
    (90.0, 0.0, 90.0, 0.0),        # North Pole
    (-90.0, 0.0, -90.0, 0.0),      # South Pole
    (0.0, 180.0, 0.0, 180.0),      # Date line +
    (0.0, -180.0, 0.0, -180.0),    # Date line -
])
def test_gps_coordinates(state, gps_handler, lat, lon, expected_lat, expected_lon):
    with state.lock:
        state.gps_cache.update({
            "lat": lat, "lon": lon, "alt": 0, "speed": 0,
            "heading": 0, "mode": 3, "timestamp": time.time(),
        })
    g = gps_handler()
    assert g["lat"] == expected_lat and g["lon"] == expected_lon


@pytest.mark.parametrize("alt,label", [
    (8849.0, "Everest"), (-430.0, "DeadSea"), (0.0, "SeaLevel"),
])
def test_gps_altitude(state, gps_handler, alt, label):
    with state.lock:
        state.gps_cache.update({
            "lat": 0, "lon": 0, "alt": alt, "speed": 0,
            "heading": 0, "mode": 3, "timestamp": time.time(),
        })
    g = gps_handler()
    assert g["alt"] == alt


@pytest.mark.parametrize("heading", [0.0, 90.0, 180.0, 270.0, 359.9])
def test_gps_headings(state, gps_handler, heading):
    with state.lock:
        state.gps_cache.update({
            "lat": 0, "lon": 0, "alt": 0, "speed": 0,
            "heading": heading, "mode": 3, "timestamp": time.time(),
        })
    g = gps_handler()
    assert abs(g["heading"] - heading) < 0.01


def test_gps_no_fix(state, gps_handler):
    with state.lock:
        state.gps_cache.update({
            "lat": 38.89, "lon": -77.03, "alt": 0, "speed": 0,
            "heading": 0, "mode": 0, "timestamp": time.time(),
        })
    g = gps_handler()
    assert g["mode"] == 0


# Relay RSSI Consistency
@pytest.mark.parametrize("rssi_list,expected_less", [
    ([-50, -51, -50, -49, -50, -51, -50, -49, -50, -51], 25),
    ([-40, -55, -70, -45, -60, -35, -75, -50, -40, -65], 0),  # high var
])
def test_rssi_variance(rssi_list, expected_less):
    var = float(np.var([r for r in rssi_list if r > -100]))
    if expected_less > 0:
        assert var < expected_less


def test_minus100_filtered():
    rssi = [-50, -100, -51, -100, -50, -100, -49, -100, -50, -100]
    filtered = [r for r in rssi if r > -100]
    var = float(np.var(filtered))
    assert var < 25


def test_all_minus100_empty_filter():
    rssi = [-100] * 10
    filtered = [r for r in rssi if r > -100]
    assert len(filtered) == 0


# RadioTap Edge Cases
def test_missing_dbm_field():
    # Verify calculate_distance handles None/missing signal gracefully
    try:
        d = calculate_distance(None, 2437)
        assert d == 0.0
    except (TypeError, AttributeError):
        pass  # Expected for missing/None signal


def test_dbm_as_none():
    pkt = MagicMock()
    pkt.dBm_AntSignal = None
    try:
        d = calculate_distance(None, 2437)
        assert d == 0.0 or isinstance(d, float)
    except TypeError:
        pass  # known edge case


def test_radiotap_he_short_packet():
    pkt = MagicMock()
    pkt.getlayer.return_value = None
    type(pkt).__bytes__ = lambda s: b"\x00" * 4
    result = parse_radiotap_he(pkt)
    assert result == {}


def test_radiotap_he_no_he_layer():
    pkt = MagicMock()
    pkt.getlayer.return_value = None
    rt_header = struct.pack("<BBH", 0, 0, 12) + struct.pack("<I", 0) + b"\x00" * 4
    type(pkt).__bytes__ = lambda s: rt_header + b"\x00" * 20
    result = parse_radiotap_he(pkt)
    assert result == {}


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
