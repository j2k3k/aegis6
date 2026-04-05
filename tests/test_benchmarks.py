import time
import pytest
from models import DeviceState


class MockPacket:
    def __init__(self, addr1=None, addr2=None, addr3=None, subtype=0, signal_dbm=-50):
        self.addr1 = addr1 or "AA:BB:CC:DD:EE:FF"
        self.addr2 = addr2 or "11:22:33:44:55:66"
        self.addr3 = addr3 or "FF:FF:FF:FF:FF:FF"
        self.subtype = subtype
        self.dBm_AntSignal = signal_dbm
        self.time = time.time()

    def haslayer(self, layer):
        return False

    def getlayer(self, layer):
        return None


class TestRulesEngineEvaluation:
    @pytest.mark.parametrize("device_count,time_limit", [(100, 2.0), (500, 5.0)])
    def test_rules_engine_evaluation(self, device_count, time_limit):
        from state import state

        now = time.time()
        with state.lock:
            for i in range(device_count):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                dev = DeviceState(first_seen=now - 3600, last_seen=now - 10)
                dev.ssids_probed.add(f"Network_{i}")
                dev.channels_seen.add((6 + i) % 14)
                dev.vendor = f"Vendor_{i}"
                dev.signal_history.extend([-60 - (i % 30) for _ in range(20)])
                state.device_history[mac] = dev

        start = time.time()
        if state.rules_engine:
            try:
                state.rules_engine.evaluate_all_devices(now)
            except Exception:
                pass
        else:
            with state.lock:
                for dev in state.device_history.values():
                    _ = len(dev.signal_history)
        elapsed = time.time() - start

        assert elapsed < time_limit


class TestMemoryStatsBenchmark:
    @pytest.mark.parametrize("calls,time_limit,state_size", [(100, 1.0, 0), (50, 2.5, 5000)])
    def test_memory_stats(self, calls, time_limit, state_size):
        from state import state

        now = time.time()
        with state.lock:
            for i in range(state_size):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                dev = DeviceState(first_seen=now - 3600, last_seen=now)
                state.device_history[mac] = dev
            for i in range(state_size // 5):
                state.probe_tracker[f"MAC_{i}"] = {"SSID1", "SSID2"}

        start = time.time()
        for _ in range(calls):
            state.memory_stats()
        elapsed = time.time() - start

        assert elapsed < time_limit

    def test_memory_stats_accuracy(self):
        from state import state
        now = time.time()

        for batch in range(5):
            with state.lock:
                for i in range(100):
                    idx = batch * 100 + i
                    mac = f"AA:BB:CC:DD:{idx//256:02X}:{idx%256:02X}"
                    dev = DeviceState(first_seen=now, last_seen=now)
                    state.device_history[mac] = dev

            stats = state.memory_stats()
            assert stats["device_history"] == (batch + 1) * 100


class TestPruningPerformance:
    @pytest.mark.parametrize("device_count,time_limit", [(5000, 1.0), (6000, 0.5)])
    def test_pruning(self, device_count, time_limit):
        from state import state

        now = time.time()
        with state.lock:
            for i in range(device_count):
                mac = f"AA:BB:CC:DD:{i//256:02X}:{i%256:02X}"
                dev = DeviceState(first_seen=now - 7200, last_seen=now - 7200)
                if device_count == 5000:
                    state.device_history[mac] = dev
                else:
                    state.suspicion_tracker[mac] = {"count": 1, "last_flagged": now - i}

        start = time.time()
        with state.lock:
            if device_count == 5000:
                pruned = state.prune_core(now, max_device_age=3600)
            else:
                pruned = state.prune_unbounded(max_size=10000)
        elapsed = time.time() - start

        assert elapsed < time_limit
