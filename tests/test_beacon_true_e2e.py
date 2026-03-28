"""
True end-to-end beacon test — real Scapy packets, ZERO mocked analysis functions.

This test constructs real 802.11 beacon frames with embedded Information Elements
(SSID, RSN IE, HE Capabilities) and runs them through handle_beacon() to verify
the full extraction pipeline from raw bytes → DeviceState fields.

Unlike test_handler_e2e.py which mocks get_ssid/parse_security/etc, this test
validates that the actual parsers correctly extract data from real IE structures.
"""

import sys
import os
import time
import struct
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

try:
    from scapy.layers.dot11 import (
        Dot11, Dot11Beacon, Dot11Elt, RadioTap
    )
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

from state import state


def _build_rsn_ie_wpa2():
    """Build a real RSN IE for WPA2-PSK with CCMP-128."""
    data = bytearray()
    data.extend(struct.pack('<H', 1))          # Version 1
    data.extend(b'\x00\x0f\xac\x04')          # Group cipher: CCMP-128
    data.extend(struct.pack('<H', 1))          # Pairwise count: 1
    data.extend(b'\x00\x0f\xac\x04')          # Pairwise: CCMP-128
    data.extend(struct.pack('<H', 1))          # AKM count: 1
    data.extend(b'\x00\x0f\xac\x02')          # AKM: PSK
    data.extend(struct.pack('<H', 0x00C0))     # RSN Caps: MFP capable+required
    return bytes(data)


def _build_rsn_ie_wpa3_sae():
    """Build a real RSN IE for WPA3-SAE."""
    data = bytearray()
    data.extend(struct.pack('<H', 1))          # Version 1
    data.extend(b'\x00\x0f\xac\x04')          # Group cipher: CCMP-128
    data.extend(struct.pack('<H', 1))          # Pairwise count: 1
    data.extend(b'\x00\x0f\xac\x04')          # Pairwise: CCMP-128
    data.extend(struct.pack('<H', 1))          # AKM count: 1
    data.extend(b'\x00\x0f\xac\x08')          # AKM: SAE
    data.extend(struct.pack('<H', 0x00C0))     # RSN Caps: MFP capable+required
    return bytes(data)


def _build_beacon(bssid, ssid, rsn_bytes=None, signal_dbm=-55, channel=6,
                  cap=0x0411):
    """Construct a real Scapy beacon frame with embedded IEs.

    Returns a re-parsed packet so RadioTap fields resolve from the bitmask.
    Note: Scapy lowercases MAC addresses on re-parse.
    """
    radio = RadioTap(present='dBm_AntSignal', dBm_AntSignal=signal_dbm)

    dot11 = Dot11(
        type=0, subtype=8,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=bssid.lower(),
        addr3=bssid.lower(),
    )

    beacon = Dot11Beacon(
        timestamp=int(time.time() * 1000000),
        beacon_interval=100,
        cap=cap,
    )

    ssid_ie = Dot11Elt(ID=0, info=ssid.encode())
    rates_ie = Dot11Elt(ID=1, info=bytes([0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]))
    ds_ie = Dot11Elt(ID=3, info=bytes([channel]))

    pkt = radio / dot11 / beacon / ssid_ie / rates_ie / ds_ie

    if rsn_bytes:
        pkt = pkt / Dot11Elt(ID=48, info=rsn_bytes)

    # Re-parse from raw bytes so RadioTap fields resolve correctly
    pkt = RadioTap(bytes(pkt))
    return pkt


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestBeaconTrueE2E(unittest.TestCase):
    """True E2E: real Scapy packets → handle_beacon() → verify state."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.ssid_bssid_map.clear()
            state.ap_rssi_baseline.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.mac_seq_tracker.clear()
            state.detection_hits.clear()
            state.suspicion_tracker.clear()
            state.new_ap_tracker.clear()
            state.near_miss_tracker.clear()
            state.correlation_engine = None
            state.burst_detector = None
            state.rsn_compare_engine = None
            state.pcap_active = False
        while not state.signal_queue.empty():
            state.signal_queue.get_nowait()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

    def _get_dev(self, bssid):
        """Look up device by BSSID (Scapy lowercases MACs on re-parse)."""
        return state.device_history[bssid.lower()]

    @patch("handlers.beacon.get_gps", return_value={"lat": 37.77, "lon": -122.42})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_wpa2_beacon_full_extraction(self, mock_learn, mock_cm, mock_gps):
        """WPA2-PSK beacon: SSID, security, signal all extracted from real IEs."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:01"
        pkt = _build_beacon(
            bssid=bssid,
            ssid="RealTestNetwork",
            rsn_bytes=_build_rsn_ie_wpa2(),
            signal_dbm=-55,
            channel=6,
        )

        handle_beacon(pkt)

        self.assertIn(bssid, state.device_history)
        dev = self._get_dev(bssid)

        # These are extracted by REAL parsers, not mocked return values
        self.assertEqual(dev.last_ssid, "RealTestNetwork")
        self.assertEqual(dev.security, "WPA2")
        self.assertEqual(dev.frame_count, 1)
        self.assertIn(-55, dev.signal_history)
        self.assertIn("RealTestNetwork", dev.ssids_probed)

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_wpa3_sae_beacon_extraction(self, mock_learn, mock_cm, mock_gps):
        """WPA3-SAE beacon: security field correctly identifies SAE from RSN IE bytes."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:02"
        pkt = _build_beacon(
            bssid=bssid,
            ssid="WPA3Network",
            rsn_bytes=_build_rsn_ie_wpa3_sae(),
            signal_dbm=-60,
        )

        handle_beacon(pkt)

        dev = self._get_dev(bssid)
        self.assertEqual(dev.security, "WPA3-SAE")
        self.assertEqual(dev.last_ssid, "WPA3Network")

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_open_network_beacon(self, mock_learn, mock_cm, mock_gps):
        """Open network beacon (no RSN IE): security = OPEN."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:03"
        # ESS + Short Preamble, no Privacy bit = truly open
        pkt = _build_beacon(
            bssid=bssid,
            ssid="FreeWiFi",
            rsn_bytes=None,
            signal_dbm=-70,
            cap=0x0401,  # ESS + Short Preamble, no Privacy
        )

        handle_beacon(pkt)

        dev = self._get_dev(bssid)
        self.assertEqual(dev.security, "OPEN")
        self.assertEqual(dev.last_ssid, "FreeWiFi")

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_hidden_ssid_beacon(self, mock_learn, mock_cm, mock_gps):
        """Hidden SSID beacon (empty SSID IE): last_ssid stays empty."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:04"
        pkt = _build_beacon(
            bssid=bssid,
            ssid="",  # Hidden SSID
            rsn_bytes=_build_rsn_ie_wpa2(),
        )

        handle_beacon(pkt)

        dev = self._get_dev(bssid)
        self.assertEqual(dev.last_ssid, "")
        self.assertEqual(len(dev.ssids_probed), 0)

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_ssid_bssid_map_populated(self, mock_learn, mock_cm, mock_gps):
        """SSID→BSSID mapping populated from real beacon."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:05"
        pkt = _build_beacon(bssid=bssid, ssid="MappedNet", rsn_bytes=_build_rsn_ie_wpa2())

        handle_beacon(pkt)

        self.assertIn("MappedNet", state.ssid_bssid_map)

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_multiple_beacons_accumulate(self, mock_learn, mock_cm, mock_gps):
        """Multiple beacons from same AP: frame_count and signal_history grow."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:06"
        for signal in [-50, -55, -60]:
            pkt = _build_beacon(
                bssid=bssid, ssid="StableNet",
                rsn_bytes=_build_rsn_ie_wpa2(), signal_dbm=signal,
            )
            handle_beacon(pkt)

        dev = self._get_dev(bssid)
        self.assertEqual(dev.frame_count, 3)
        self.assertEqual(len(dev.signal_history), 3)
        self.assertEqual(list(dev.signal_history), [-50, -55, -60])

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_broadcast_bssid_ignored(self, mock_learn, mock_cm, mock_gps):
        """Broadcast BSSID should be skipped."""
        from handlers.beacon import handle_beacon

        radio = RadioTap(present='dBm_AntSignal', dBm_AntSignal=-50)
        dot11 = Dot11(type=0, subtype=8,
                      addr1="ff:ff:ff:ff:ff:ff",
                      addr2="ff:ff:ff:ff:ff:ff",
                      addr3="ff:ff:ff:ff:ff:ff")
        beacon = Dot11Beacon(timestamp=0, beacon_interval=100, cap=0x0411)
        ssid_ie = Dot11Elt(ID=0, info=b"BroadcastTest")

        pkt = RadioTap(bytes(radio / dot11 / beacon / ssid_ie))
        handle_beacon(pkt)

        self.assertNotIn("ff:ff:ff:ff:ff:ff", state.device_history)

    @patch("handlers.beacon.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.beacon.execute_countermeasure")
    @patch("handlers.beacon.learn_device")
    def test_rssi_baseline_seeded(self, mock_learn, mock_cm, mock_gps):
        """RSSI baseline for the AP should be populated from beacon signal."""
        from handlers.beacon import handle_beacon

        bssid = "aa:bb:cc:dd:ee:07"
        pkt = _build_beacon(bssid=bssid, ssid="BaselineNet",
                           rsn_bytes=_build_rsn_ie_wpa2(), signal_dbm=-62)
        handle_beacon(pkt)

        with state.lock:
            baseline = state.ap_rssi_baseline.get(bssid, [])
        self.assertIn(-62, baseline)


if __name__ == "__main__":
    unittest.main()
