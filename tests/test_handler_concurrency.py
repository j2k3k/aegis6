import time
import threading
from unittest.mock import patch
import pytest

from state import state


class MockDot11Frame:
    def __init__(self, addr1="AA:BB:CC:DD:EE:FF", addr2="11:22:33:44:55:66",
                 addr3="FF:FF:FF:FF:FF:FF", subtype=8, signal_dbm=-50, time_val=None):
        self.addr1 = addr1
        self.addr2 = addr2
        self.addr3 = addr3
        self.subtype = subtype
        self.dBm_AntSignal = signal_dbm
        self.time = time_val or time.time()
        self.haslayer_map = {}

    def haslayer(self, layer_class):
        return layer_class in self.haslayer_map

    def getlayer(self, layer_class, **kwargs):
        return self.haslayer_map.get(layer_class)


class MockBeaconPacket(MockDot11Frame):
    def __init__(self, bssid="AA:BB:CC:DD:EE:FF", ssid="TestSSID", **kwargs):
        super().__init__(addr3=bssid, subtype=8, **kwargs)
        self.bssid = bssid
        self.ssid = ssid
        self.elements = []


class MockDeauthPacket(MockDot11Frame):
    def __init__(self, src="11:22:33:44:55:66", target="AA:BB:CC:DD:EE:FF", **kwargs):
        super().__init__(addr2=src, addr1=target, subtype=12, **kwargs)
        self.reason_code = 2


@pytest.fixture(autouse=True)
def _clean_state():
    yield
    with state.lock:
        state.device_history.clear()
        state.deauth_tracker.clear()
        state.probe_tracker.clear()
        while not state.signal_queue.empty():
            try:
                state.signal_queue.get_nowait()
            except Exception:
                break
        while not state.alert_queue.empty():
            try:
                state.alert_queue.get_nowait()
            except Exception:
                break


class TestHandleBeaconConcurrency:
    def test_beacon_handler_concurrent_calls(self):
        from handlers.beacon import handle_beacon

        exceptions = []
        barrier = threading.Barrier(5)

        def call_beacon_handler(thread_id, extract_fn):
            try:
                barrier.wait()
                for i in range(20):
                    bssid = f"AA:BB:CC:DD:{thread_id:02X}:{i:02X}"
                    pkt = MockBeaconPacket(bssid=bssid, ssid=f"SSID_{thread_id}_{i}")
                    extract_fn.return_value = {
                        "bssid": bssid, "timestamp": pkt.time,
                        "ssid": f"SSID_{thread_id}_{i}", "security": "WPA2",
                        "he_capable": False, "signal_dbm": -50,
                        "channel": 6, "frequency": 2437, "dist_ft": 50,
                        "twt_info": None, "he_op": None, "he_fp": {},
                        "rt_he": None, "tsf": 0, "b_hash": "hash123",
                        "rsn_details": {}, "phy_caps": {},
                    }
                    try:
                        handle_beacon(pkt)
                    except Exception as e:
                        exceptions.append((thread_id, e))
            except Exception as e:
                exceptions.append((thread_id, e))

        with patch('handlers.beacon._extract_beacon_metadata') as mock_extract, \
             patch('gps_handler.get_gps', return_value=None):
            threads = [threading.Thread(target=call_beacon_handler, args=(i, mock_extract)) for i in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        assert not exceptions
        with state.lock:
            assert len(state.device_history) > 0


class TestHandleMgmtConcurrency:
    def test_deauth_handler_concurrent_calls(self):
        from handlers.mgmt import handle_deauth

        exceptions = []
        barrier = threading.Barrier(5)

        def deauth_caller(thread_id):
            try:
                barrier.wait()
                for i in range(20):
                    src_mac = f"AA:AA:AA:AA:{thread_id:02X}:{i:02X}"
                    target_mac = f"BB:BB:BB:BB:{thread_id:02X}:{i:02X}"
                    bssid = f"CC:CC:CC:CC:{thread_id:02X}:{i:02X}"

                    pkt = MockDeauthPacket(src=src_mac, target=target_mac)
                    pkt.addr3 = bssid

                    with patch('handlers.mgmt.get_frequency_from_channel', return_value=2437), \
                         patch('handlers.mgmt.check_deauth_flood', return_value=False), \
                         patch('handlers.mgmt.get_gps', return_value={'lat': 0, 'lon': 0}):
                        try:
                            handle_deauth(pkt)
                        except Exception as e:
                            exceptions.append((thread_id, e))
            except Exception as e:
                exceptions.append((thread_id, e))

        threads = [threading.Thread(target=deauth_caller, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions
        assert not state.signal_queue.empty()

    def test_concurrent_deauth_on_same_source(self):
        from handlers.mgmt import handle_deauth

        exceptions = []
        barrier = threading.Barrier(3)
        shared_src = "AA:BB:CC:DD:EE:FF"

        def concurrent_deauth(thread_id):
            try:
                barrier.wait()
                for i in range(25):
                    target = f"11:22:33:44:{thread_id:02X}:{i:02X}"
                    pkt = MockDeauthPacket(src=shared_src, target=target)
                    pkt.addr3 = "CC:CC:CC:CC:CC:CC"

                    with patch('handlers.mgmt.get_frequency_from_channel', return_value=2437), \
                         patch('handlers.mgmt.check_deauth_flood', return_value=False), \
                         patch('handlers.mgmt.get_gps', return_value={'lat': 0, 'lon': 0}):
                        try:
                            handle_deauth(pkt)
                        except Exception as e:
                            exceptions.append(e)
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=concurrent_deauth, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions


class TestConcurrentStateIntegrity:
    @pytest.mark.parametrize("thread_count,items_per_thread", [(4, 50), (3, 40)])
    def test_concurrent_device_history(self, thread_count, items_per_thread):
        from models import DeviceState

        exceptions = []
        barrier = threading.Barrier(thread_count)
        now = time.time()

        def device_adder(thread_id):
            try:
                barrier.wait()
                for i in range(items_per_thread):
                    mac = f"{thread_id:02X}:{thread_id:02X}:{thread_id:02X}:{thread_id:02X}:{i//256:02X}:{i%256:02X}"
                    dev = DeviceState(first_seen=now - 100 + i, last_seen=now)
                    with state.lock:
                        state.device_history[mac] = dev
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=device_adder, args=(i,)) for i in range(thread_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions
        with state.lock:
            assert len(state.device_history) == thread_count * items_per_thread

    @pytest.mark.parametrize("thread_count,probes_per_thread", [(3, 40)])
    def test_probe_tracker_consistency(self, thread_count, probes_per_thread):
        exceptions = []
        barrier = threading.Barrier(thread_count)

        def probe_updater(thread_id):
            try:
                barrier.wait()
                for i in range(probes_per_thread):
                    mac = f"AA:AA:AA:{thread_id:02X}:{i//256:02X}:{i%256:02X}"
                    ssid = f"Network_{thread_id}_{i}"
                    with state.lock:
                        if mac not in state.probe_tracker:
                            state.probe_tracker[mac] = set()
                        state.probe_tracker[mac].add(ssid)
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=probe_updater, args=(i,)) for i in range(thread_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions
        with state.lock:
            assert len(state.probe_tracker) == thread_count * probes_per_thread

    def test_concurrent_alert_queue_writes(self):
        from models import AlertRecord

        exceptions = []
        barrier = threading.Barrier(4)

        def alert_emitter(thread_id):
            try:
                barrier.wait()
                for i in range(25):
                    alert = AlertRecord(
                        timestamp=time.time(),
                        bssid=f"AA:BB:CC:DD:{thread_id:02X}:{i:02X}",
                        anomaly_type="TEST_ALERT",
                        severity="HIGH",
                        details=f"Test from thread {thread_id}",
                    )
                    try:
                        state.alert_queue.put_nowait(alert)
                    except Exception:
                        pass
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=alert_emitter, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions
        assert state.alert_queue.qsize() > 0
