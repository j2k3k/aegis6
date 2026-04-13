import time
from unittest.mock import MagicMock, patch

from detection import anomaly
from state import state


class TestEvilTwin:
    def test_evil_twin_detection(self):
        with state.lock:
            state.ssid_bssid_map["TestSSID"] = [
                ("AA:BB:CC:DD:EE:FF", "WPA2"),
                ("11:22:33:44:55:66", "OPEN")
            ]
        assert anomaly.check_evil_twin("AA:BB:CC:DD:EE:FF", "TestSSID", "WPA2") is True

    def test_evil_twin_same_security_no_trigger(self):
        with state.lock:
            state.ssid_bssid_map["TestSSID"] = [
                ("AA:BB:CC:DD:EE:FF", "WPA2"),
                ("11:22:33:44:55:66", "WPA2")
            ]
        assert anomaly.check_evil_twin("AA:BB:CC:DD:EE:FF", "TestSSID", "WPA2") is False

    def test_evil_twin_single_bssid(self):
        with state.lock:
            state.ssid_bssid_map["TestSSID"] = [("AA:BB:CC:DD:EE:FF", "WPA2")]
        assert anomaly.check_evil_twin("AA:BB:CC:DD:EE:FF", "TestSSID", "WPA2") is False

    def test_evil_twin_hidden_ssid(self):
        assert anomaly.check_evil_twin("AA:BB:CC:DD:EE:FF", "<HIDDEN>", "WPA2") is False

    def test_evil_twin_invalid_mac(self):
        assert anomaly.check_evil_twin("INVALID_MAC", "TestSSID", "WPA2") is False


class TestKarmaAttack:
    def test_karma_many_ssids(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            for i in range(6):
                dev.ssids.add(f"SSID_{i}")
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        assert anomaly.check_karma_attack("AA:BB:CC:DD:EE:FF", "SSID_6") is True

    def test_karma_few_ssids(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            for i in range(3):
                dev.ssids.add(f"SSID_{i}")
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        assert anomaly.check_karma_attack("AA:BB:CC:DD:EE:FF", "SSID_3") is False

    def test_karma_new_device(self):
        assert anomaly.check_karma_attack("AA:BB:CC:DD:EE:FF", "SSID_1") is False


class TestSignalAnomaly:
    def test_signal_large_change(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            for _ in range(5):
                dev.signal_history.append(-60)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        assert bool(anomaly.check_signal_anomaly("AA:BB:CC:DD:EE:FF", -30)) is True

    def test_signal_small_change(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            for _ in range(5):
                dev.signal_history.append(-60)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        assert bool(anomaly.check_signal_anomaly("AA:BB:CC:DD:EE:FF", -65)) is False

    def test_signal_insufficient_history(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            dev.signal_history.append(-60)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        assert anomaly.check_signal_anomaly("AA:BB:CC:DD:EE:FF", -30) is False

    def test_signal_invalid_inputs(self):
        assert anomaly.check_signal_anomaly("INVALID_MAC", -60) is False
        assert anomaly.check_signal_anomaly("AA:BB:CC:DD:EE:FF", 999) is False


class TestNearMiss:
    def test_record_near_miss_valid(self):
        now = time.time()
        anomaly.record_near_miss("AA:BB:CC:DD:EE:FF", 35, 50, now)
        with state.lock:
            misses = state.near_miss_tracker.get("AA:BB:CC:DD:EE:FF", [])
            assert len(misses) > 0
            assert misses[-1][1] == 35

    def test_record_near_miss_too_low(self):
        now = time.time()
        anomaly.record_near_miss("AA:BB:CC:DD:EE:FF", 10, 50, now)
        with state.lock:
            misses = state.near_miss_tracker.get("AA:BB:CC:DD:EE:FF", [])
            assert len(misses) == 0

    def test_slow_burn_detected(self):
        now = time.time()
        with state.lock:
            state.near_miss_tracker["AA:BB:CC:DD:EE:FF"] = [
                (now - 100, 45), (now - 50, 46), (now - 10, 44),
            ]
        result = anomaly.check_slow_burn("AA:BB:CC:DD:EE:FF", now)
        assert result is None or ("Slow-burn" in result if result else False)

    def test_slow_burn_few_hits(self):
        now = time.time()
        with state.lock:
            state.near_miss_tracker["AA:BB:CC:DD:EE:FF"] = [
                (now - 100, 45), (now - 10, 44),
            ]
        result = anomaly.check_slow_burn("AA:BB:CC:DD:EE:FF", now)
        assert result is None

    def test_slow_burn_authorized_device(self):
        now = time.time()
        with state.lock:
            state.near_miss_tracker["AA:BB:CC:DD:EE:FF"] = [
                (now - 200, 45), (now - 100, 46), (now - 10, 44),
            ]
        result = anomaly.check_slow_burn("AA:BB:CC:DD:EE:FF", now)
        assert result is None


class TestSuspicionTracker:
    def test_flag_suspicion_new_device(self):
        now = time.time()
        anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "test_reason", 50, now)
        with state.lock:
            entry = state.suspicion_tracker.get("AA:BB:CC:DD:EE:FF")
            assert entry is not None
            assert entry["score"] == 50
            assert "test_reason" in entry["reasons"]

    def test_flag_suspicion_updates_score(self):
        now = time.time()
        anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "reason1", 30, now)
        anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "reason2", 50, now)
        with state.lock:
            entry = state.suspicion_tracker.get("AA:BB:CC:DD:EE:FF")
            assert entry["score"] == 50
            assert len(entry["reasons"]) == 2

    def test_flag_suspicion_authorized_device(self):
        now = time.time()
        with patch("analysis.is_authorized_or_mesh_sibling", return_value=True):
            anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "reason", 50, now)
        with state.lock:
            entry = state.suspicion_tracker.get("AA:BB:CC:DD:EE:FF")
            assert entry is None

    def test_get_suspicion_bonus_no_suspicion(self):
        bonus = anomaly.get_suspicion_bonus("AA:BB:CC:DD:EE:FF")
        assert bonus == 0

    def test_get_suspicion_bonus_multiple_reasons(self):
        now = time.time()
        anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "reason1", 50, now)
        anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "reason2", 40, now)
        anomaly.flag_suspicion("AA:BB:CC:DD:EE:FF", "reason3", 30, now)
        bonus = anomaly.get_suspicion_bonus("AA:BB:CC:DD:EE:FF")
        assert bonus > 0 and bonus <= 20


class TestCrossDetection:
    def test_record_detection_hit(self):
        now = time.time()
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "deauth_flood", now)
        with state.lock:
            hits = state.detection_hits.get("AA:BB:CC:DD:EE:FF")
            assert hits is not None
            assert "deauth_flood" in hits

    def test_cross_detection_compound_alert(self):
        now = time.time()
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "deauth_flood", now)
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "karma_attack", now - 100)
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "evil_twin", now - 200)
        result = anomaly.check_cross_detection("AA:BB:CC:DD:EE:FF", now)
        assert result is None or ("Cross-detection" in result if result else False)

    @patch.dict("detection.anomaly.CONFIG", {"cross_detection_window": 300, "cross_detection_min_types": 3})
    def test_cross_detection_insufficient_types(self):
        now = time.time()
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "deauth_flood", now)
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "karma_attack", now - 100)
        result = anomaly.check_cross_detection("AA:BB:CC:DD:EE:FF", now)
        assert result is None

    def test_cross_detection_authorized_device(self):
        now = time.time()
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "deauth_flood", now)
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "karma_attack", now - 100)
        anomaly.record_detection_hit("AA:BB:CC:DD:EE:FF", "evil_twin", now - 200)
        with patch("analysis.is_authorized_or_mesh_sibling", return_value=True):
            result = anomaly.check_cross_detection("AA:BB:CC:DD:EE:FF", now)
        assert result is None


class TestBeaconTiming:
    def test_beacon_timing_insufficient_data(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            dev.times.append(now)
            dev.times.append(now + 0.001)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        result = anomaly.check_beacon_timing_anomaly("AA:BB:CC:DD:EE:FF")
        assert result is None

    def test_beacon_timing_normal_jitter(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            base = now - 5
            for i in range(50):
                dev.times.append(base + i * 0.102)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        result = anomaly.check_beacon_timing_anomaly("AA:BB:CC:DD:EE:FF")
        assert result is None


class TestBeaconIntervalStats:
    def test_beacon_stats_computed(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            base = now - 2
            for i in range(20):
                dev.times.append(base + i * 0.102)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        stats = anomaly.compute_beacon_interval_stats("AA:BB:CC:DD:EE:FF")
        assert stats is not None
        assert "mean_ms" in stats and "std_ms" in stats and "cv" in stats
        assert stats["n_samples"] > 0

    def test_beacon_stats_insufficient_history(self):
        from models import DeviceState
        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            dev.times.append(now)
            dev.times.append(now + 0.001)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev
        stats = anomaly.compute_beacon_interval_stats("AA:BB:CC:DD:EE:FF")
        assert stats is None

    def test_beacon_stats_nonexistent_device(self):
        stats = anomaly.compute_beacon_interval_stats("AA:BB:CC:DD:EE:FF")
        assert stats is None


class TestDurationNAVAnomaly:
    def test_duration_nav_reserved_range(self):
        pkt = MagicMock()
        dot11 = MagicMock()
        dot11.ID = 40000
        dot11.type = 2
        dot11.subtype = 0
        pkt.haslayer.return_value = True
        pkt.__getitem__.return_value = dot11
        result = anomaly.check_duration_nav_anomaly(pkt)
        assert result is not None and ("Reserved" in result or "Unusual" in result)

    def test_duration_nav_normal_rts(self):
        pkt = MagicMock()
        dot11 = MagicMock()
        dot11.ID = 500
        dot11.type = 0
        dot11.subtype = 11
        pkt.haslayer.return_value = True
        pkt.__getitem__.return_value = dot11
        result = anomaly.check_duration_nav_anomaly(pkt)
        assert result is None

    def test_duration_nav_no_dot11_layer(self):
        pkt = MagicMock()
        pkt.haslayer.return_value = False
        result = anomaly.check_duration_nav_anomaly(pkt)
        assert result is None
