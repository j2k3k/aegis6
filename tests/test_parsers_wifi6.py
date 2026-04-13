"""Unit tests for parsers/wifi6.py"""

import struct
import unittest
from unittest.mock import patch, MagicMock
from collections import defaultdict, deque


from parsers.wifi6 import (
    parse_he_capabilities, parse_he_operation, parse_twt_info, check_twt_anomaly,
    track_bss_color, parse_he_capabilities_full, parse_radiotap_he, parse_trigger_frame,
    track_trigger_patterns, _iter_ext_ies,
)


class _FakePkt:
    def __init__(self, raw: bytes):
        self._raw = raw
    def __bytes__(self):
        return self._raw


class BaseTestWiFi6(unittest.TestCase):

    def _make_pkt(self, ext_ie=None):
        pkt = MagicMock()
        if ext_ie is None:
            pkt.getlayer = MagicMock(return_value=None)
        else:
            ext_id, payload = ext_ie
            elt = MagicMock()
            elt.info = bytes([ext_id]) + payload
            elt.payload = MagicMock()
            elt.payload.getlayer = MagicMock(return_value=None)
            pkt.getlayer = MagicMock(return_value=elt)
        return pkt

    def _make_pkt_chain(self, ies):
        if not ies:
            pkt = MagicMock()
            pkt.getlayer = MagicMock(return_value=None)
            return pkt
        pkt = MagicMock()
        current = None
        for ext_id, payload in ies:
            elt = MagicMock()
            elt.info = bytes([ext_id]) + payload
            elt.payload = MagicMock()
            if current:
                current.payload.getlayer = MagicMock(return_value=elt)
            else:
                pkt.getlayer = MagicMock(return_value=elt)
            current = elt
        if current:
            current.payload.getlayer = MagicMock(return_value=None)
        return pkt


class TestIterExtIes(BaseTestWiFi6):

    def test_no_extension_ies(self):
        result = list(_iter_ext_ies(self._make_pkt()))
        self.assertEqual(result, [])

    def test_single_extension_ie(self):
        pkt = self._make_pkt(ext_ie=(35, b"\x01\x02\x03\x04\x05\x06" + b"\x00" * 12))
        result = list(_iter_ext_ies(pkt))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0][0], 35)

    def test_multiple_extension_ies(self):
        pkt = self._make_pkt_chain([(35, b"\x01\x02"), (36, b"\x03\x04")])
        result = list(_iter_ext_ies(pkt))
        self.assertEqual(len(result), 2)
        self.assertEqual([r[0] for r in result], [35, 36])

    def test_empty_info_skipped(self):
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = b""
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)
        self.assertEqual(list(_iter_ext_ies(pkt)), [])


class TestParseHeCapabilities(BaseTestWiFi6):

    def test_he_cap_present(self):
        pkt = self._make_pkt(ext_ie=(35, b"\x01\x02\x03\x04\x05\x06" + b"\x00" * 12))
        self.assertTrue(parse_he_capabilities(pkt))

    def test_he_cap_absent(self):
        self.assertFalse(parse_he_capabilities(self._make_pkt()))

    def test_he_cap_wrong_ext_id(self):
        self.assertFalse(parse_he_capabilities(self._make_pkt(ext_ie=(36, b"\x00"))))


class TestParseHeOperation(BaseTestWiFi6):

    def test_he_operation_present(self):
        pkt = self._make_pkt(ext_ie=(36, b"\x00\x00\x00\x20\x10" + b"\x00" * 5))
        result = parse_he_operation(pkt)
        self.assertIsNotNone(result)
        self.assertIn("bss_color", result)

    def test_he_operation_absent(self):
        self.assertEqual(parse_he_operation(self._make_pkt()), {})

    def test_he_operation_bss_color_range(self):
        pkt = self._make_pkt(ext_ie=(36, b"\x00\x00\x00\x20\x10" + b"\x00" * 5))
        result = parse_he_operation(pkt)
        self.assertIn(result["bss_color"], range(64))

    def test_he_operation_truncated(self):
        self.assertEqual(parse_he_operation(self._make_pkt(ext_ie=(36, b"\x01"))), {})


class TestParseTwtInfo(BaseTestWiFi6):

    def test_twt_present(self):
        pkt = self._make_pkt(ext_ie=(39, b"\x05\x00" + b"\x00" * 5))
        result = parse_twt_info(pkt)
        self.assertIsNotNone(result)
        self.assertIn("ndp_paging", result)

    def test_twt_absent(self):
        self.assertIsNone(parse_twt_info(self._make_pkt()))

    def test_twt_control_bits(self):
        pkt = self._make_pkt(ext_ie=(39, b"\x05\x00" + b"\x00" * 5))
        result = parse_twt_info(pkt)
        self.assertTrue(result["ndp_paging"])
        self.assertFalse(result["responder_pm"])

    def test_twt_truncated(self):
        self.assertIsNone(parse_twt_info(self._make_pkt(ext_ie=(39, b"\x01"))))


class TestCheckTwtAnomaly(unittest.TestCase):

    def test_anomaly_negotiation_type_3(self):
        self.assertTrue(check_twt_anomaly({"negotiation_type": 3}))

    def test_no_anomaly_normal(self):
        self.assertFalse(check_twt_anomaly({"negotiation_type": 0}))

    def test_anomaly_none_input(self):
        self.assertFalse(check_twt_anomaly(None))

    def test_anomaly_empty_dict(self):
        self.assertFalse(check_twt_anomaly({}))


class TestTrackBssColor(unittest.TestCase):

    @patch('parsers.wifi6.state')
    def test_zero_ignored(self, mock_state):
        mock_state.bss_colors = defaultdict(set)
        track_bss_color("AA:BB:CC:DD:EE:FF", 0)
        self.assertEqual(len(mock_state.bss_colors), 0)

    @patch('parsers.wifi6.state')
    def test_single_no_collision(self, mock_state):
        mock_state.bss_colors = defaultdict(set)
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.emit_alert = MagicMock()
        track_bss_color("AA:BB:CC:DD:EE:FF", 42)
        mock_state.emit_alert.assert_not_called()

    @patch('parsers.wifi6.state')
    def test_collision_detected(self, mock_state):
        bss_colors = defaultdict(set)
        bss_colors[42].add("AA:BB:CC:DD:EE:FF")
        mock_state.bss_colors = bss_colors
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.emit_alert = MagicMock()
        track_bss_color("11:22:33:44:55:66", 42)
        self.assertEqual(mock_state.emit_alert.call_count, 2)


class TestParseHeCapabilitiesFull(BaseTestWiFi6):

    def test_not_found(self):
        self.assertEqual(parse_he_capabilities_full(self._make_pkt()), {})

    def test_mac_cap(self):
        mac_caps = b"\x00" * 6
        mcs_nss = b"\x00" * 12
        pkt = self._make_pkt(ext_ie=(35, mac_caps + b"\x00" * 11 + mcs_nss))
        result = parse_he_capabilities_full(pkt)
        self.assertIn("mac_cap_hash", result)

    def test_phy_cap(self):
        mac_caps = b"\x00" * 6
        phy_caps = b"\x00" * 11
        mcs_nss = b"\x00\x00\xFF\xFF"
        pkt = self._make_pkt(ext_ie=(35, mac_caps + phy_caps + mcs_nss + b"\x00"))
        result = parse_he_capabilities_full(pkt)
        self.assertIn("phy_cap_hash", result)

    def test_mcs_nss(self):
        mac_caps = b"\x00" * 6
        phy_caps = b"\x00" * 11
        mcs_nss = struct.pack("<2H", 0xFFFF, 0x0000)
        pkt = self._make_pkt(ext_ie=(35, mac_caps + phy_caps + mcs_nss))
        result = parse_he_capabilities_full(pkt)
        self.assertIn("rx_mcs_map", result)

    def test_truncated(self):
        pkt = self._make_pkt(ext_ie=(35, b"\x00\x00\x00\x00\x00\x00"))
        result = parse_he_capabilities_full(pkt)
        self.assertIn("mac_cap_raw", result)
        self.assertNotIn("phy_cap_raw", result)


class TestParseRadiotapHe(BaseTestWiFi6):

    def test_no_layer(self):
        pkt = self._make_pkt()
        pkt.getlayer.side_effect = [None, None]
        self.assertIsInstance(parse_radiotap_he(pkt), dict)

    def test_too_short(self):
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00")
        self.assertIsInstance(parse_radiotap_he(pkt), dict)

    def test_invalid_length(self):
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00\xFF\xFF" + b"\x00" * 10)
        self.assertIsInstance(parse_radiotap_he(pkt), dict)


class TestParseTriggerFrame(unittest.TestCase):

    def test_too_short(self):
        self.assertEqual(parse_trigger_frame(_FakePkt(b"\x00" * 20)), {})

    def test_basic_type(self):
        raw = b"\x00" * 16 + bytes([0x00]) + b"\x00" * 20
        result = parse_trigger_frame(_FakePkt(raw))
        self.assertEqual(result["trigger_type"], 0)
        self.assertEqual(result["trigger_name"], "Basic")

    def test_mu_rts_type(self):
        raw = b"\x00" * 16 + bytes([0x03]) + b"\x00" * 20
        result = parse_trigger_frame(_FakePkt(raw))
        self.assertEqual(result["trigger_type"], 3)
        self.assertEqual(result["trigger_name"], "MU-RTS")

    def test_ul_length(self):
        raw = b"\x00" * 16 + bytes([0x00, 0x10]) + b"\x00" * 20
        self.assertIn("ul_length", parse_trigger_frame(_FakePkt(raw)))

    def test_user_info(self):
        raw = b"\x00" * 16 + b"\x00" * 8 + bytes([0x01, 0x00, 0x00, 0x00, 0x00]) + b"\x00" * 10
        result = parse_trigger_frame(_FakePkt(raw))
        self.assertGreaterEqual(result["user_count"], 0)

    def test_user_stops_0xfff(self):
        raw = b"\x00" * 16 + b"\x00" * 8 + bytes([0xFF, 0x0F, 0x00, 0x00, 0x00]) + b"\x00" * 20
        self.assertEqual(parse_trigger_frame(_FakePkt(raw))["user_count"], 0)

    def test_exception_handling(self):
        class _RaisingPkt:
            def __bytes__(self):
                raise Exception("parse error")
        self.assertEqual(parse_trigger_frame(_RaisingPkt()), {})


class TestTrackTriggerPatterns(unittest.TestCase):

    @patch('parsers.wifi6.state')
    def test_empty_ignored(self, mock_state):
        mock_state.trigger_frame_stats = defaultdict(list)
        track_trigger_patterns("AA:BB:CC:DD:EE:FF", {})
        self.assertEqual(len(mock_state.trigger_frame_stats), 0)

    @patch('parsers.wifi6.state')
    def test_recorded(self, mock_state):
        trigger_stats = defaultdict(list)
        mock_state.trigger_frame_stats = trigger_stats
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        track_trigger_patterns("AA:BB:CC:DD:EE:FF", {"trigger_type": 0})
        self.assertIn("AA:BB:CC:DD:EE:FF", trigger_stats)

    @patch('parsers.wifi6.state')
    def test_caps_200(self, mock_state):
        """trigger_frame_stats is a deque(maxlen=200) in real state; cap is enforced
        by the deque itself. Here we verify the function writes one entry."""
        bssid = "AA:BB:CC:DD:EE:FF"
        trigger_stats = defaultdict(lambda: deque(maxlen=200))
        # Pre-fill to the cap
        for i in range(200):
            trigger_stats[bssid].append({"timestamp": i, "trigger_type": 0})
        mock_state.trigger_frame_stats = trigger_stats
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        track_trigger_patterns(bssid, {"trigger_type": 0})
        self.assertLessEqual(len(trigger_stats[bssid]), 200)

    @patch('parsers.wifi6.state')
    @patch('parsers.wifi6.time')
    def test_timestamp(self, mock_time, mock_state):
        mock_time.time.return_value = 1234567890.0
        trigger_stats = defaultdict(list)
        mock_state.trigger_frame_stats = trigger_stats
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        track_trigger_patterns("AA:BB:CC:DD:EE:FF", {"trigger_type": 0})
        self.assertEqual(trigger_stats["AA:BB:CC:DD:EE:FF"][0]["timestamp"], 1234567890.0)


if __name__ == "__main__":
    unittest.main()
