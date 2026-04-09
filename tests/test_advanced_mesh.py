import time
import pytest


from state import state
from analysis import (
    track_new_ap, check_multi_channel_mesh,
    track_frame_size, check_frame_size_bimodal, record_near_miss,
    check_slow_burn, flag_suspicion, get_suspicion_bonus,
    record_detection_hit, check_cross_detection, start_learning_mode,
    learn_device, finish_learning, is_learned_device,
)


@pytest.mark.parametrize("channels,should_trigger", [
    ([1, 6, 11], True),
    ([6, 6, 6], False),
    ([1, 6], False),
])
def test_multi_channel_mesh(channels, should_trigger):
    now = time.time()
    for i, ch in enumerate(channels):
        track_new_ap(f"AP:0{i}:01:01:01:01", ch, now, True, False)
    result = check_multi_channel_mesh("AP:00:01:01:01:01", now)
    if should_trigger:
        assert result is not None
        assert "Multi-channel" in result
    else:
        assert result is None


def test_authorized_aps_excluded():
    now = time.time()
    with state.lock:
        state.authorized_devices.add("AP:02:02:02:02:02")
        state.authorized_devices.add("AP:03:03:03:03:03")
    track_new_ap("AP:01:01:01:01:01", 1, now, True, False)
    track_new_ap("AP:02:02:02:02:02", 6, now, True, False)
    track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
    result = check_multi_channel_mesh("AP:01:01:01:01:01", now)
    assert result is None
    with state.lock:
        state.authorized_devices.discard("AP:02:02:02:02:02")
        state.authorized_devices.discard("AP:03:03:03:03:03")


def test_old_aps_outside_window_no_trigger():
    old = time.time() - 600
    now = time.time()
    track_new_ap("AP:01:01:01:01:01", 1, old, True, False)
    track_new_ap("AP:02:02:02:02:02", 6, old, True, False)
    track_new_ap("AP:03:03:03:03:03", 11, now, True, False)
    result = check_multi_channel_mesh("AP:03:03:03:03:03", now)
    assert result is None


@pytest.mark.parametrize("small,large,sparse,should_trigger", [
    (25, 25, 3, True),
    (60, 0, 0, False),
    (10, 0, 0, False),
])
def test_frame_size_distribution(small, large, sparse, should_trigger):
    mac = "AA:BB:CC:DD:EE:01"
    for _ in range(small):
        track_frame_size(mac, 48)
    for _ in range(large):
        track_frame_size(mac, 1400)
    for _ in range(sparse):
        track_frame_size(mac, 300)
    result = check_frame_size_bimodal(mac)
    if should_trigger:
        assert result is not None
        assert "Bimodal" in result
    else:
        assert result is None


def test_frame_size_authorized_no_trigger():
    mac = "AA:BB:CC:DD:EE:04"
    with state.lock:
        state.authorized_devices.add(mac)
    for _ in range(25):
        track_frame_size(mac, 48)
    for _ in range(25):
        track_frame_size(mac, 1400)
    result = check_frame_size_bimodal(mac)
    assert result is None
    with state.lock:
        state.authorized_devices.discard(mac)


@pytest.mark.parametrize("num_misses,score_threshold,should_trigger", [
    (5, 35, True),
    (1, 35, False),
    (10, 10, False),
])
def test_slow_burn_detection(num_misses, score_threshold, should_trigger):
    mac = "AA:BB:CC:DD:EE:01"
    now = time.time()
    for i in range(num_misses):
        record_near_miss(mac, score_threshold, 50, now + i * 10)
    result = check_slow_burn(mac, now + 50)
    if should_trigger:
        assert result is not None
        assert "Slow-burn" in result
    else:
        assert result is None


@pytest.mark.parametrize("num_reasons,expected_bonus", [
    (1, 5),
    (2, 10),
    (10, 20),
])
def test_suspicion_bonus_scaling(num_reasons, expected_bonus):
    now = time.time()
    mac = "AA:BB:CC:DD:EE:01"
    for i in range(num_reasons):
        flag_suspicion(mac, f"reason_{i}", 30, now)
    bonus = get_suspicion_bonus(mac)
    assert bonus == expected_bonus


def test_multiple_reasons_accumulate():
    now = time.time()
    flag_suspicion("AA:BB:CC:DD:EE:01", "vendor_cluster", 30, now)
    flag_suspicion("AA:BB:CC:DD:EE:01", "broadcast_relay", 35, now)
    flag_suspicion("AA:BB:CC:DD:EE:01", "heartbeat", 25, now)
    with state.lock:
        entry = state.suspicion_tracker["AA:BB:CC:DD:EE:01"]
    assert len(entry["reasons"]) == 3
    assert entry["score"] == 35


def test_no_suspicion_zero_bonus():
    bonus = get_suspicion_bonus("FF:FF:FF:FF:FF:FF")
    assert bonus == 0


def test_authorized_device_not_flagged():
    now = time.time()
    with state.lock:
        state.authorized_devices.add("AA:BB:CC:DD:EE:01")
    flag_suspicion("AA:BB:CC:DD:EE:01", "test", 30, now)
    with state.lock:
        assert "AA:BB:CC:DD:EE:01" not in state.suspicion_tracker
        state.authorized_devices.discard("AA:BB:CC:DD:EE:01")


@pytest.mark.parametrize("num_types,should_trigger", [
    (3, True),
    (1, False),
])
def test_cross_detection(num_types, should_trigger):
    mac = "AA:BB:CC:DD:EE:01"
    now = time.time()
    detectors = ["vendor_ie", "broadcast_relay", "dual_role"][:num_types]
    for detector in detectors:
        record_detection_hit(mac, detector, now)
    result = check_cross_detection(mac, now)
    if should_trigger:
        assert result is not None
        assert "Cross-detection compound" in result
    else:
        assert result is None


def test_old_detections_outside_window_no_trigger():
    mac = "AA:BB:CC:DD:EE:03"
    old = time.time() - 600
    now = time.time()
    record_detection_hit(mac, "vendor_ie", old)
    record_detection_hit(mac, "broadcast_relay", old)
    record_detection_hit(mac, "dual_role", now)
    result = check_cross_detection(mac, now)
    assert result is None


def test_cross_detection_authorized_no_trigger():
    mac = "AA:BB:CC:DD:EE:04"
    now = time.time()
    with state.lock:
        state.authorized_devices.add(mac)
    record_detection_hit(mac, "vendor_ie", now)
    record_detection_hit(mac, "broadcast_relay", now)
    record_detection_hit(mac, "dual_role", now)
    result = check_cross_detection(mac, now)
    assert result is None
    with state.lock:
        state.authorized_devices.discard(mac)


@pytest.mark.parametrize("num_beacons,should_recommend", [
    (15, True),
    (3, False),
])
def test_learning_stability(num_beacons, should_recommend):
    start_learning_mode(300)
    now = time.time()
    for i in range(num_beacons):
        learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                     True, 6, now + i)
    recs = finish_learning()
    if should_recommend:
        assert "AP:01:01:01:01:01" in recs
    else:
        assert "AP:01:01:01:01:01" not in recs


def test_learning_off_doesnt_record():
    now = time.time()
    learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                 True, 6, now)
    assert is_learned_device("AP:01:01:01:01:01") is False


def test_already_authorized_not_recommended():
    with state.lock:
        state.authorized_devices.add("AP:01:01:01:01:01")
    start_learning_mode(300)
    now = time.time()
    for i in range(15):
        learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                     True, 6, now + i)
    recs = finish_learning()
    assert "AP:01:01:01:01:01" not in recs
    with state.lock:
        state.authorized_devices.discard("AP:01:01:01:01:01")


def test_finish_disables_learning():
    start_learning_mode(300)
    assert state._operator.learning_mode is True
    finish_learning()
    assert state._operator.learning_mode is False


def test_channel_tracking_during_learning():
    start_learning_mode(300)
    now = time.time()
    learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                 True, 1, now)
    learn_device("AP:01:01:01:01:01", "TestNet", "Cisco", "WPA3",
                 True, 6, now + 1)
    with state.lock:
        dev = state.learned_devices["AP:01:01:01:01:01"]
    assert dev["channels"] == {1, 6}
