"""
End-to-end tests for wifi_handler functions.
Tests that handle_beacon, handle_probe_request, handle_data_frame
actually populate state correctly with mock scapy packets.
"""

import time
import unittest
from unittest.mock import MagicMock, patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state

try:
    from scapy.layers.dot11 import (
        Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Deauth, Dot11Disas, Dot11Elt
    )
    import scapy.all as scapy
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class HandlerE2EBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.probe_tracker.clear()
            state.shared_probe_ssids.clear()
            state.ssid_bssid_map.clear()
            state.hidden_ssid_map.clear()
            state.deauth_tracker.clear()
            state.pmkid_attempts.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.mac_seq_tracker.clear()
            state.mac_bssid_map.clear()
            state.ap_rssi_baseline.clear()
            state.association_map.clear()
            state.correlation_engine = None
            state.burst_detector = None
            state.pcap_active = False
        # Drain queues
        while not state.signal_queue.empty():
            state.signal_queue.get_nowait()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()


def _make_fake_meta(bssid, ssid="TestNetwork", security="WPA2", he_capable=False,
                    signal_dbm=-55, channel=6, vendor="Unknown"):
    """Build a fake metadata dict matching _extract_beacon_metadata output."""
    return {
        "bssid": bssid,
        "timestamp": time.time(),
        "ssid": ssid,
        "security": security,
        "he_capable": he_capable,
        "signal_dbm": signal_dbm,
        "channel": channel,
        "frequency": 2437,
        "dist_ft": 0.0,
        "twt_info": None,
        "he_op": None,
        "he_fp": {},
        "rt_he": None,
        "tsf": 0,
        "b_hash": "abc",
        "rsn_details": {},
        "phy_caps": {},
    }


def _beacon_e2e_patches():
    """Patch _extract_beacon_metadata + gps + analysis functions."""
    analysis_patches = [
        "learn_device", "track_bss_color", "track_vendor_cluster",
        "track_periodic_frame", "track_dual_role", "track_new_ap",
        "check_mesh_beacon", "check_mesh_vendor_ie", "detect_easymesh_ie",
        "build_mesh_clusters", "check_vendor_cluster", "check_dual_role_device",
        "check_coordinated_heartbeat", "check_ie_fingerprint_mesh",
        "check_multi_channel_mesh", "check_slow_burn", "check_cross_detection",
        "record_detection_hit", "execute_countermeasure",
        "analyze_timing",
    ]
    analysis_defaults = {"analyze_timing": (0.0, None), "check_coordinated_heartbeat": []}

    def decorator(func):
        import functools
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            patches = []
            for name in analysis_patches:
                ret = analysis_defaults.get(name)
                p = patch(f"handlers.beacon.{name}", return_value=ret)
                patches.append(p)
            patches.append(patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0}))
            for p in patches:
                p.start()
            try:
                return func(*args, **kwargs)
            finally:
                for p in patches:
                    p.stop()
        return wrapper
    return decorator


class _FakePkt:
    """Minimal packet mock that doesn't trigger MagicMock infinite attribute loops."""
    def __init__(self, bssid=None, signal_dbm=-55, ts=None, addr2=None):
        self.addr1 = None
        self.addr2 = addr2
        self.addr3 = bssid
        self.time = ts or time.time()
        self.dBm_AntSignal = signal_dbm
        self.timestamp = None
    def haslayer(self, cls):
        return False
    def getlayer(self, cls, **kwargs):
        return None
    def __len__(self):
        return 200
    def __getitem__(self, cls):
        return None


# ── Beacon tests ──────────────────────────────────────────────────────────

@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleBeaconE2E(HandlerE2EBase):
    """Test that handle_beacon populates state.device_history correctly."""

    @_beacon_e2e_patches()
    def test_beacon_creates_device_entry(self):
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:01"
        meta = _make_fake_meta(bssid, ssid="TestNetwork", security="WPA3",
                               he_capable=True, vendor="Cisco", signal_dbm=-55)
        pkt = _FakePkt(bssid, signal_dbm=-55, ts=meta["timestamp"])

        with patch("handlers.beacon._extract_beacon_metadata", return_value=meta), \
             patch("handlers.beacon.get_vendor", return_value="Cisco"):
            handle_beacon(pkt)

        self.assertIn(bssid, state.device_history)
        dev = state.device_history[bssid]
        self.assertEqual(dev.security, "WPA3")
        self.assertEqual(dev.vendor, "Cisco")
        self.assertTrue(dev.he_capable)
        self.assertEqual(dev.last_ssid, "TestNetwork")
        self.assertEqual(dev.frame_count, 1)

    @_beacon_e2e_patches()
    def test_second_beacon_updates_device(self):
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:02"
        for i in range(3):
            meta = _make_fake_meta(bssid, ssid="MyNet", security="WPA2",
                                   signal_dbm=-60 + i, vendor="Intel")
            meta["timestamp"] = time.time() + i
            pkt = _FakePkt(bssid, signal_dbm=-60 + i, ts=meta["timestamp"])
            with patch("handlers.beacon._extract_beacon_metadata", return_value=meta), \
                 patch("handlers.beacon.get_vendor", return_value="Intel"):
                handle_beacon(pkt)

        dev = state.device_history[bssid]
        self.assertEqual(dev.frame_count, 3)
        self.assertEqual(len(dev.signal_history), 3)

    @_beacon_e2e_patches()
    def test_beacon_populates_ssid_bssid_map(self):
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:03"
        meta = _make_fake_meta(bssid, ssid="OpenNet", security="OPEN")
        pkt = _FakePkt(bssid, ts=meta["timestamp"])

        with patch("handlers.beacon._extract_beacon_metadata", return_value=meta):
            handle_beacon(pkt)

        self.assertIn("OpenNet", state.ssid_bssid_map)

    def test_beacon_ignores_broadcast_bssid(self):
        from handlers.beacon import handle_beacon
        pkt = _FakePkt("ff:ff:ff:ff:ff:ff")
        handle_beacon(pkt)
        self.assertEqual(len(state.device_history), 0)

    def test_beacon_ignores_none_bssid(self):
        from handlers.beacon import handle_beacon
        pkt = _FakePkt(None)
        pkt.addr3 = None
        handle_beacon(pkt)
        self.assertEqual(len(state.device_history), 0)


# ── Probe tests ───────────────────────────────────────────────────────────

@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleProbeRequestE2E(HandlerE2EBase):
    """Test that handle_probe_request populates state correctly.

    Strategy: patch _track_probe_device and _run_probe_detections to avoid
    deep analysis calls, but let _extract_probe_metadata run (with patched
    get_ssid/is_mac_randomized). This tests the top-level flow and state
    population (probe_tracker, shared_probe_ssids) via _track_probe_device's
    real implementation.
    """

    @patch("handlers.probe.get_frequency_from_channel", return_value=2437)
    @patch("handlers.probe.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.probe.get_vendor", return_value="Intel")
    @patch("handlers.probe.get_ssid", return_value="ProbeNet")
    @patch("handlers.probe.is_mac_randomized", return_value=False)
    @patch("handlers.probe.extract_mac_fingerprint", return_value=MagicMock(supported_rates=(), he_capabilities=None))
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.parse_he_capabilities_full", return_value=None)
    @patch("handlers.probe.ie_fingerprint_hash", return_value=0)
    @patch("handlers.probe.check_sn_continuity", return_value=None)
    @patch("handlers.probe.extract_wps_uuid", return_value=None)
    @patch("handlers.probe.execute_countermeasure")
    def test_probe_request_populates_tracker(self, *mocks):
        from handlers.probe import handle_probe_request

        pkt = _FakePkt(addr2="AA:BB:CC:DD:EE:10", signal_dbm=-65)
        handle_probe_request(pkt)

        self.assertIn("AA:BB:CC:DD:EE:10", state.probe_tracker)

    @patch("handlers.probe.get_frequency_from_channel", return_value=2437)
    @patch("handlers.probe.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.probe.get_vendor", return_value="Intel")
    @patch("handlers.probe.get_ssid", return_value="ProbeNet")
    @patch("handlers.probe.is_mac_randomized", return_value=False)
    @patch("handlers.probe.extract_mac_fingerprint", return_value=MagicMock(supported_rates=(), he_capabilities=None))
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.parse_he_capabilities_full", return_value=None)
    @patch("handlers.probe.ie_fingerprint_hash", return_value=0)
    @patch("handlers.probe.check_sn_continuity", return_value=None)
    @patch("handlers.probe.extract_wps_uuid", return_value=None)
    @patch("handlers.probe.execute_countermeasure")
    def test_probe_ignores_none_mac(self, *mocks):
        from handlers.probe import handle_probe_request
        pkt = _FakePkt()
        pkt.addr2 = None
        handle_probe_request(pkt)
        self.assertEqual(len(state.probe_tracker), 0)

    @patch("handlers.probe.get_frequency_from_channel", return_value=2437)
    @patch("handlers.probe.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.probe.get_vendor", return_value="Intel")
    @patch("handlers.probe.get_ssid", return_value="SharedSSID")
    @patch("handlers.probe.is_mac_randomized", return_value=False)
    @patch("handlers.probe.extract_mac_fingerprint", return_value=MagicMock(supported_rates=(), he_capabilities=None))
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.parse_he_capabilities_full", return_value=None)
    @patch("handlers.probe.ie_fingerprint_hash", return_value=0)
    @patch("handlers.probe.check_sn_continuity", return_value=None)
    @patch("handlers.probe.extract_wps_uuid", return_value=None)
    @patch("handlers.probe.execute_countermeasure")
    def test_probe_populates_shared_ssids(self, *mocks):
        from handlers.probe import handle_probe_request

        for i in range(3):
            pkt = _FakePkt(addr2=f"AA:BB:CC:DD:EE:{i:02X}", signal_dbm=-50)
            handle_probe_request(pkt)

        self.assertIn("SharedSSID", state.shared_probe_ssids)
        self.assertEqual(len(state.shared_probe_ssids["SharedSSID"]), 3)


# ── Data frame tests ──────────────────────────────────────────────────────

class _FakeDataPkt:
    """Fake data packet that properly supports pkt.haslayer(Dot11) and pkt[Dot11]."""
    def __init__(self, fc, addr1, addr2, addr3, signal_dbm=-60, ts=None):
        self.time = ts or time.time()
        self.dBm_AntSignal = signal_dbm
        self.timestamp = None
        self._dot11 = _FakeDot11(fc, addr1, addr2, addr3)

    def haslayer(self, cls):
        if cls is Dot11:
            return True
        return False

    def getlayer(self, cls, **kwargs):
        return None

    def __getitem__(self, cls):
        if cls is Dot11:
            return self._dot11
        return None

    def __len__(self):
        return 300


class _FakeDot11:
    """Fake Dot11 layer with FCfield and addresses."""
    def __init__(self, fc, addr1, addr2, addr3):
        self.FCfield = fc
        self.addr1 = addr1
        self.addr2 = addr2
        self.addr3 = addr3
        self.SC = 0  # Sequence control


# Patch all analysis imports in handlers.data
_DATA_PATCHES = [
    "check_gtk_abuse", "check_port_stealing", "check_gateway_bounce",
    "check_broadcast_reflection", "check_mac_spoofing",
    "track_vendor_cluster", "track_broadcast_relay", "check_broadcast_relay_pattern",
    "track_dual_role", "track_sustained_flow", "check_sustained_flow",
    "check_exfil_pattern",
    "update_seq_tracker", "track_frame_size",
    "parse_radiotap_he", "is_mac_randomized",
    "record_detection_hit", "check_duration_nav_anomaly",
    "execute_countermeasure",
    "track_mesh_association",
    "airsnitch_throttled", "enqueue_alert_nowait",
]
_DATA_DEFAULTS = {
    "check_duration_nav_anomaly": None,
    "check_exfil_pattern": None,
    "is_mac_randomized": False,
}


def _data_e2e_patches():
    """Patch analysis functions called by data handler."""
    def decorator(func):
        import functools
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            patches = []
            for name in _DATA_PATCHES:
                ret = _DATA_DEFAULTS.get(name)
                p = patch(f"handlers.data.{name}", return_value=ret)
                patches.append(p)
            patches.append(patch("handlers.data.get_vendor", return_value="TestVendor"))
            for p in patches:
                p.start()
            try:
                return func(*args, **kwargs)
            finally:
                for p in patches:
                    p.stop()
        return wrapper
    return decorator


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleDataFrameE2E(HandlerE2EBase):
    """Test that handle_data_frame populates state correctly."""

    @_data_e2e_patches()
    def test_data_frame_tods(self):
        from handlers.data import handle_data_frame

        # To DS: addr1=BSSID, addr2=STA(src), addr3=DA
        pkt = _FakeDataPkt(
            fc=0x01,  # To DS
            addr1="11:22:33:44:55:66",  # BSSID
            addr2="AA:BB:CC:DD:EE:20",  # STA
            addr3="FF:FF:FF:FF:FF:FF",
            signal_dbm=-60,
        )

        handle_data_frame(pkt)

        self.assertIn("AA:BB:CC:DD:EE:20", state.device_history)

    @_data_e2e_patches()
    def test_data_frame_fromds(self):
        from handlers.data import handle_data_frame

        # From DS: addr1=STA(dst), addr2=BSSID(src), addr3=SA
        pkt = _FakeDataPkt(
            fc=0x02,  # From DS
            addr1="AA:BB:CC:DD:EE:21",  # STA
            addr2="11:22:33:44:55:66",  # BSSID
            addr3="AA:BB:CC:DD:EE:21",  # STA
            signal_dbm=-55,
        )

        handle_data_frame(pkt)

        # FromDS: src=addr2=BSSID gets tracked in device_history
        self.assertIn("11:22:33:44:55:66", state.device_history)

    def test_data_frame_no_dot11_returns(self):
        """Data frame with no Dot11 layer returns early."""
        from handlers.data import handle_data_frame
        pkt = _FakePkt()
        pkt.addr1 = None
        pkt.addr2 = None
        handle_data_frame(pkt)
        self.assertEqual(len(state.device_history), 0)
