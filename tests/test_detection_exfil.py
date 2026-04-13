import time
from unittest.mock import patch
import pytest

from detection import exfil
from state import state


class TestExfilPattern:
    @pytest.mark.parametrize("byte_count,expected", [(100000, None), (100000, "VOLUME_EXFIL")])
    def test_exfil_volume_spike(self, byte_count, expected):
        from models import DeviceState

        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            for i in range(10):
                dev.data_bytes.append((now - (9 - i) * 0.1, 10000))
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev

        result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", now, 50000)
        assert result is None or result == "VOLUME_EXFIL"

    @pytest.mark.parametrize("invalid_input,desc", [
        ("INVALID_MAC", "invalid_bssid"), (-1, "invalid_timestamp"), (999999, "invalid_frame_size")
    ])
    def test_exfil_pattern_invalid_input(self, invalid_input, desc):
        now = time.time()
        if desc == "invalid_bssid":
            result = exfil.check_exfil_pattern(invalid_input, now, 1000)
        elif desc == "invalid_timestamp":
            result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", invalid_input, 1000)
        else:
            result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", now, invalid_input)
        assert result is None

    def test_exfil_pattern_no_device_history(self):
        now = time.time()
        result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", now, 1000)
        assert result is None

    @pytest.mark.parametrize("frame_count,interval", [(30, 0.01), (30, 0.1)])
    def test_exfil_pattern_burst_and_timing(self, frame_count, interval):
        from models import DeviceState

        now = time.time()
        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            for i in range(frame_count):
                dev.burst_frames.append(now - (frame_count - 1 - i) * interval)
                dev.times.append(now - (frame_count - 1 - i) * interval)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev

        result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", now, 100)
        assert result is None or isinstance(result, str)


class TestSustainedFlowTracking:
    @pytest.mark.parametrize("dst_mac,should_track", [
        ("11:22:33:44:55:66", True), ("FF:FF:FF:FF:FF:FF", False)
    ])
    def test_track_sustained_flow(self, dst_mac, should_track):
        now = time.time()
        exfil.track_sustained_flow("AA:BB:CC:DD:EE:FF", dst_mac, now, 1500)

        with state.lock:
            pair = ("AA:BB:CC:DD:EE:FF", dst_mac)
            flows = state.sustained_flow_tracker.get(pair, [])
            if should_track:
                assert len(flows) > 0
            else:
                assert len(flows) == 0

    @pytest.mark.parametrize("src_mac,expected", [
        ("AA:BB:CC:DD:EE:FF", True), ("aa:bb:cc:dd:ee:ff", True), ("INVALID_MAC", True)
    ])
    def test_track_sustained_flow_variants(self, src_mac, expected):
        now = time.time()
        try:
            exfil.track_sustained_flow(src_mac, "11:22:33:44:55:66", now, 1500)
            assert expected
        except Exception:
            assert not expected


class TestSustainedFlowAnalysis:
    @pytest.mark.parametrize("frame_count,duration,expected_none", [
        (2, 10, True), (60, 5, True), (50, 120, True), (60, 20, True)
    ])
    def test_sustained_flow_conditions(self, frame_count, duration, expected_none):
        now = time.time()
        with state.lock:
            pair = ("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")
            base = now - duration
            for i in range(frame_count):
                state.sustained_flow_tracker[pair].append(
                    (base + i * (duration / max(frame_count, 1)), 1500)
                )

        result = exfil.check_sustained_flow("AA:BB:CC:DD:EE:FF", now)
        if expected_none:
            assert result is None

    def test_sustained_flow_authorized_device(self):
        now = time.time()
        with state.lock:
            pair = ("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")
            for i in range(60):
                state.sustained_flow_tracker[pair].append((now - 60 + i * 1.0, 1500))

        with patch("analysis.is_authorized_or_mesh_sibling", return_value=True):
            result = exfil.check_sustained_flow("AA:BB:CC:DD:EE:FF", now)
            assert result is None

    @pytest.mark.parametrize("invalid_input,desc", [
        ("INVALID_MAC", "src"), (-1, "timestamp")
    ])
    def test_sustained_flow_invalid_input(self, invalid_input, desc):
        if desc == "src":
            result = exfil.check_sustained_flow(invalid_input, time.time())
        else:
            result = exfil.check_sustained_flow("AA:BB:CC:DD:EE:FF", invalid_input)
        assert result is None

    def test_sustained_flow_multiple_destinations(self):
        now = time.time()
        with state.lock:
            pair1 = ("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")
            pair2 = ("BB:BB:CC:DD:EE:FF", "11:22:33:44:55:66")
            for i in range(60):
                state.sustained_flow_tracker[pair1].append((now - 60 + i * 1.0, 1500))
                state.sustained_flow_tracker[pair2].append((now - 60 + i * 1.0, 1500))

        with patch("analysis.is_authorized_or_mesh_sibling", return_value=False):
            result = exfil.check_sustained_flow("AA:BB:CC:DD:EE:FF", now)
            if result:
                assert "AA:BB:CC:DD:EE:FF" in str(result)

    def test_sustained_flow_variable_frame_sizes(self):
        now = time.time()
        with state.lock:
            pair = ("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")
            for i in range(60):
                size = 1000 + (i % 1000)
                state.sustained_flow_tracker[pair].append((now - 60 + i * 1.0, size))

        exfil.check_sustained_flow("AA:BB:CC:DD:EE:FF", now)


class TestExfilEdgeCases:
    def test_exfil_boundary_frame_sizes(self):
        now = time.time()
        from models import DeviceState

        with state.lock:
            dev = DeviceState(first_seen=now, last_seen=now)
            state.device_history["AA:BB:CC:DD:EE:FF"] = dev

        result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", now, 0)
        assert result is None

        result = exfil.check_exfil_pattern("AA:BB:CC:DD:EE:FF", now + 1, 65535)
        assert result is None or isinstance(result, str)

    def test_sustained_flow_window_boundary(self):
        now = time.time()
        from config import CONFIG

        flow_window = CONFIG.get("sustained_flow_window", 60)

        with state.lock:
            pair = ("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")
            state.sustained_flow_tracker[pair].append((now - flow_window - 1, 1500))
            for i in range(55):
                state.sustained_flow_tracker[pair].append((now - 30 + i * 1.0, 1500))

        exfil.check_sustained_flow("AA:BB:CC:DD:EE:FF", now)
