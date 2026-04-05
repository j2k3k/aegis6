"""
Test Suite for Handler Concurrency — Finding #11

Tests for concurrent handler invocations to verify:
1. Thread safety of handle_beacon() calls
2. Thread safety of handle_mgmt() calls
3. State consistency under concurrent load
4. No exceptions raised during concurrent execution

Run: python -m pytest tests/test_handler_concurrency.py -v
"""

import time
import threading
import pytest
from unittest.mock import MagicMock, patch
from collections import deque


class MockDot11Frame:
    """Mock Scapy Dot11 frame for testing."""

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
        """Mock haslayer() method."""
        return layer_class in self.haslayer_map

    def getlayer(self, layer_class):
        """Mock getlayer() method."""
        return self.haslayer_map.get(layer_class)

    def __getitem__(self, item):
        """Support indexing for layer access."""
        return self.haslayer_map.get(item)


class MockBeaconPacket(MockDot11Frame):
    """Mock beacon frame with beacon element."""

    def __init__(self, bssid="AA:BB:CC:DD:EE:FF", ssid="TestSSID", **kwargs):
        super().__init__(addr3=bssid, subtype=8, **kwargs)
        self.bssid = bssid
        self.ssid = ssid
        # Would contain beacon elements in real packet
        self.elements = []


class MockDeauthPacket(MockDot11Frame):
    """Mock deauth frame."""

    def __init__(self, src="11:22:33:44:55:66", target="AA:BB:CC:DD:EE:FF", **kwargs):
        super().__init__(addr2=src, addr1=target, subtype=12, **kwargs)
        self.reason_code = 2


class TestHandleBeaconConcurrency:
    """Test concurrent invocations of handle_beacon()."""

    def test_beacon_handler_concurrent_calls(self):
        """Verify handle_beacon() is thread-safe with concurrent calls."""
        from state import state
        from handlers.beacon import handle_beacon
        import threading

        exceptions = []
        barrier = threading.Barrier(5)  # 5 threads

        def call_beacon_handler(thread_id):
            try:
                barrier.wait()  # Synchronize all threads to start together
                for i in range(20):
                    # Create mock beacon packet
                    bssid = f"AA:BB:CC:DD:{thread_id:02X}:{i:02X}"
                    pkt = MockBeaconPacket(bssid=bssid, ssid=f"SSID_{thread_id}_{i}")
                    # Mock out expensive operations
                    with patch('handlers.beacon.get_ssid', return_value=f"SSID_{thread_id}_{i}"):
                        with patch('handlers.beacon.parse_security', return_value="WPA2"):
                            with patch('handlers.beacon.parse_he_capabilities', return_value=False):
                                with patch('handlers.beacon.get_frequency_from_channel', return_value=2437):
                                    with patch('handlers.beacon.calculate_distance', return_value=50):
                                        with patch('handlers.beacon.parse_twt_info', return_value=None):
                                            with patch('handlers.beacon.parse_he_operation', return_value=None):
                                                with patch('handlers.beacon.analyze_timing', return_value={}):
                                                    with patch('handlers.beacon.parse_rsn_details', return_value={}):
                                                        with patch('handlers.beacon.record_tsf', return_value=None):
                                                            with patch('handlers.beacon.beacon_element_hash', return_value="hash123"):
                                                                with patch('handlers.beacon.track_bss_color', return_value=None):
                                                                    with patch('handlers.beacon.parse_he_capabilities_full', return_value=None):
                                                                        with patch('handlers.beacon.parse_radiotap_he', return_value=None):
                                                                            with patch('gps_handler.get_gps', return_value=None):
                                                                                try:
                                                                                    handle_beacon(pkt)
                                                                                except Exception as e:
                                                                                    exceptions.append((thread_id, e))
            except Exception as e:
                exceptions.append((thread_id, e))

        # Spawn 5 threads, each calling handle_beacon 20 times
        threads = [
            threading.Thread(target=call_beacon_handler, args=(i,))
            for i in range(5)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Verify no exceptions were raised
        assert not exceptions, f"Exceptions in beacon handler: {exceptions}"

        # Verify state is consistent (has some devices)
        with state.lock:
            device_count = len(state.device_history)
            assert device_count > 0  # Should have created devices

    def test_beacon_handler_concurrent_device_updates(self):
        """Verify concurrent beacon handlers update device state safely."""
        from state import state
        from handlers.beacon import handle_beacon
        from models import DeviceState

        exceptions = []
        barrier = threading.Barrier(3)

        def beacon_updater(thread_id):
            try:
                barrier.wait()
                # Create same BSSID from multiple threads
                bssid = "AA:BB:CC:DD:EE:FF"
                for i in range(30):
                    pkt = MockBeaconPacket(bssid=bssid, ssid="SharedSSID", signal_dbm=-50 + i)
                    with patch('handlers.beacon.get_ssid', return_value="SharedSSID"):
                        with patch('handlers.beacon.parse_security', return_value="WPA2"):
                            with patch('handlers.beacon.parse_he_capabilities', return_value=False):
                                with patch('handlers.beacon.get_frequency_from_channel', return_value=2437):
                                    with patch('handlers.beacon.calculate_distance', return_value=50):
                                        with patch('handlers.beacon.parse_twt_info', return_value=None):
                                            with patch('handlers.beacon.parse_he_operation', return_value=None):
                                                with patch('handlers.beacon.analyze_timing', return_value={}):
                                                    with patch('handlers.beacon.parse_rsn_details', return_value={}):
                                                        with patch('handlers.beacon.record_tsf', return_value=None):
                                                            with patch('handlers.beacon.beacon_element_hash', return_value="hash123"):
                                                                with patch('handlers.beacon.track_bss_color', return_value=None):
                                                                    with patch('handlers.beacon.parse_he_capabilities_full', return_value=None):
                                                                        with patch('handlers.beacon.parse_radiotap_he', return_value=None):
                                                                            with patch('gps_handler.get_gps', return_value=None):
                                                                                try:
                                                                                    handle_beacon(pkt)
                                                                                except Exception as e:
                                                                                    exceptions.append(e)
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=beacon_updater, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions
        # Verify device exists and has been updated
        with state.lock:
            dev = state.device_history.get("AA:BB:CC:DD:EE:FF")
            assert dev is not None


class TestHandleMgmtConcurrency:
    """Test concurrent invocations of management frame handlers."""

    def test_deauth_handler_concurrent_calls(self):
        """Verify handle_deauth() is thread-safe with concurrent calls."""
        from handlers.mgmt import handle_deauth
        from state import state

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
                    pkt.addr3 = bssid  # BSSID field

                    with patch('handlers.mgmt.get_frequency_from_channel', return_value=2437):
                        with patch('handlers.mgmt.check_deauth_flood', return_value=False):
                            with patch('gps_handler.get_gps', return_value=None):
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

        assert not exceptions, f"Exceptions in deauth handler: {exceptions}"

        # Verify deauth entries were tracked
        with state.lock:
            deauth_count = len(state.deauth_tracker)
            assert deauth_count > 0

    def test_concurrent_deauth_on_same_source(self):
        """Verify multiple threads can safely handle deauth from same source."""
        from handlers.mgmt import handle_deauth
        from state import state

        exceptions = []
        barrier = threading.Barrier(3)

        # All threads send deauth from same source
        shared_src = "AA:BB:CC:DD:EE:FF"

        def concurrent_deauth(thread_id):
            try:
                barrier.wait()
                for i in range(25):
                    target = f"11:22:33:44:{thread_id:02X}:{i:02X}"
                    pkt = MockDeauthPacket(src=shared_src, target=target)
                    pkt.addr3 = "CC:CC:CC:CC:CC:CC"

                    with patch('handlers.mgmt.get_frequency_from_channel', return_value=2437):
                        with patch('handlers.mgmt.check_deauth_flood', return_value=False):
                            with patch('gps_handler.get_gps', return_value=None):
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
    """Test state consistency under concurrent handler load."""

    def test_device_history_consistency(self):
        """Verify device_history remains consistent during concurrent updates."""
        from state import state
        from models import DeviceState

        exceptions = []
        barrier = threading.Barrier(4)
        now = time.time()

        def device_adder(thread_id):
            try:
                barrier.wait()
                for i in range(50):
                    mac = f"{thread_id:02X}:{thread_id:02X}:{thread_id:02X}:{thread_id:02X}:{i//256:02X}:{i%256:02X}"
                    dev = DeviceState(
                        first_seen=now - 100 + i,
                        last_seen=now,
                    )
                    with state.lock:
                        state.device_history[mac] = dev
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=device_adder, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions

        # Verify all devices were added
        with state.lock:
            count = len(state.device_history)
            assert count == 200  # 4 threads * 50 devices

    def test_probe_tracker_consistency(self):
        """Verify probe_tracker remains consistent with concurrent updates."""
        from state import state

        exceptions = []
        barrier = threading.Barrier(3)

        def probe_updater(thread_id):
            try:
                barrier.wait()
                for i in range(40):
                    mac = f"AA:AA:AA:{thread_id:02X}:{i//256:02X}:{i%256:02X}"
                    ssid = f"Network_{thread_id}_{i}"
                    with state.lock:
                        if mac not in state.probe_tracker:
                            state.probe_tracker[mac] = set()
                        state.probe_tracker[mac].add(ssid)
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=probe_updater, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions

        with state.lock:
            total_entries = len(state.probe_tracker)
            assert total_entries == 120  # 3 threads * 40 MACs

    def test_concurrent_alert_queue_writes(self):
        """Verify alert_queue can handle concurrent writes safely."""
        from state import state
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
                    except Exception as e:
                        # Queue might be full, which is OK in tests
                        pass
            except Exception as e:
                exceptions.append(e)

        threads = [threading.Thread(target=alert_emitter, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not exceptions

        # Verify some alerts were queued
        queue_size = state.alert_queue.qsize()
        assert queue_size > 0
