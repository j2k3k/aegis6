"""
Unit tests for parsers/wifi6.py — WiFi 6 (802.11ax / HE) parsing.
Uses unittest.TestCase with MagicMock for Scapy layer simulation.
Run: python -m pytest tests/test_parsers_wifi6.py -v OR python -m unittest tests.test_parsers_wifi6
"""

import sys
import os
import struct
import unittest
from unittest.mock import Mock, patch, MagicMock
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.wifi6 import (
    parse_he_capabilities,
    parse_he_operation,
    parse_twt_info,
    check_twt_anomaly,
    track_bss_color,
    parse_he_capabilities_full,
    parse_radiotap_he,
    parse_trigger_frame,
    track_trigger_patterns,
    _iter_ext_ies,
)


# ═════════════════════════════════════════════════════════════════════
#  Helper: Fake packet wrapper (bytes() doesn't invoke __bytes__ on mocks)
# ═════════════════════════════════════════════════════════════════════

class _FakePkt:
    """Wrapper to make bytes(pkt) work correctly."""
    def __init__(self, raw: bytes):
        self._raw = raw

    def __bytes__(self):
        return self._raw


# ═════════════════════════════════════════════════════════════════════
#  Base test case with mock packet factories
# ═════════════════════════════════════════════════════════════════════

class BaseTestWiFi6(unittest.TestCase):
    """Base class with mock packet factory methods."""

    def _make_pkt_no_ext_ie(self):
        """Mock packet without any extension IEs."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        return pkt

    def _make_pkt_with_he_cap(self):
        """Mock packet with HE Capabilities IE (Extension 35)."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([35]) + b"\x01\x02\x03\x04\x05\x06" + (b"\x00" * 12)
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)
        return pkt

    def _make_pkt_with_he_operation(self):
        """Mock packet with HE Operation IE (Extension 36)."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([36, 0x00, 0x00, 0x00, 0x20, 0x10]) + b"\x00" * 5
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)
        return pkt

    def _make_pkt_with_twt(self):
        """Mock packet with TWT IE (Extension 39)."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([39, 0x05, 0x00]) + b"\x00" * 5
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)
        return pkt


# ═════════════════════════════════════════════════════════════════════
#  Test: Extension IE Iterator
# ═════════════════════════════════════════════════════════════════════

class TestIterExtIes(BaseTestWiFi6):
    """Test _iter_ext_ies generator."""

    def test_no_extension_ies(self):
        """No IEs yields nothing."""
        pkt = self._make_pkt_no_ext_ie()
        result = list(_iter_ext_ies(pkt))
        self.assertEqual(result, [])

    def test_single_extension_ie(self):
        """Single extension IE yields one item."""
        pkt = self._make_pkt_with_he_cap()
        result = list(_iter_ext_ies(pkt))
        self.assertEqual(len(result), 1)
        ext_id, info = result[0]
        self.assertEqual(ext_id, 35)

    def test_multiple_extension_ies(self):
        """Multiple extension IEs all yielded."""
        pkt = MagicMock()

        elt1 = MagicMock()
        elt1.info = bytes([35, 0x01, 0x02])
        elt2 = MagicMock()
        elt2.info = bytes([36, 0x03, 0x04])
        elt2.payload = MagicMock()
        elt2.payload.getlayer = MagicMock(return_value=None)

        elt1.payload = MagicMock()
        elt1.payload.getlayer = MagicMock(return_value=elt2)

        pkt.getlayer = MagicMock(return_value=elt1)

        result = list(_iter_ext_ies(pkt))
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0][0], 35)
        self.assertEqual(result[1][0], 36)

    def test_empty_info_skipped(self):
        """IEs with empty info are skipped."""
        pkt = MagicMock()

        elt = MagicMock()
        elt.info = b""  # Empty
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)

        result = list(_iter_ext_ies(pkt))
        self.assertEqual(result, [])


# ═════════════════════════════════════════════════════════════════════
#  Test: HE Capabilities Detection
# ═════════════════════════════════════════════════════════════════════

class TestParseHeCapabilities(BaseTestWiFi6):
    """Test parse_he_capabilities boolean check."""

    def test_he_cap_present(self):
        """Returns True when HE Capabilities IE found."""
        pkt = self._make_pkt_with_he_cap()
        self.assertTrue(parse_he_capabilities(pkt))

    def test_he_cap_absent(self):
        """Returns False when not present."""
        pkt = self._make_pkt_no_ext_ie()
        self.assertFalse(parse_he_capabilities(pkt))

    def test_he_cap_finds_correct_extension_id(self):
        """Only extension 35 is HE Capabilities."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([36, 0x00])
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)

        self.assertFalse(parse_he_capabilities(pkt))


# ═════════════════════════════════════════════════════════════════════
#  Test: HE Operation Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseHeOperation(BaseTestWiFi6):
    """Test parse_he_operation detailed extraction."""

    def test_he_operation_present(self):
        """Parses HE Operation IE fields."""
        pkt = self._make_pkt_with_he_operation()
        result = parse_he_operation(pkt)

        self.assertIsNotNone(result)
        self.assertIn("default_pe_duration", result)
        self.assertIn("twt_required", result)
        self.assertIn("bss_color", result)

    def test_he_operation_absent(self):
        """Returns empty dict when not present."""
        pkt = self._make_pkt_no_ext_ie()
        result = parse_he_operation(pkt)
        self.assertEqual(result, {})

    def test_he_operation_parses_pe_duration(self):
        """Extracts PE duration bits."""
        pkt = self._make_pkt_with_he_operation()
        result = parse_he_operation(pkt)
        self.assertIn("default_pe_duration", result)

    def test_he_operation_parses_twt_required(self):
        """Extracts TWT required flag (bit 3)."""
        pkt = self._make_pkt_with_he_operation()
        result = parse_he_operation(pkt)
        self.assertIn("twt_required", result)
        self.assertIsInstance(result["twt_required"], bool)

    def test_he_operation_parses_bss_color(self):
        """Extracts BSS color (6 bits from info[4])."""
        pkt = self._make_pkt_with_he_operation()
        result = parse_he_operation(pkt)
        self.assertIn("bss_color", result)
        self.assertGreaterEqual(result["bss_color"], 0)
        self.assertLessEqual(result["bss_color"], 63)

    def test_he_operation_too_short_truncated(self):
        """Handles truncated HE Operation IE gracefully."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([36, 0x01])
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_operation(pkt)
        self.assertEqual(result, {})


# ═════════════════════════════════════════════════════════════════════
#  Test: TWT Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseTwtInfo(BaseTestWiFi6):
    """Test parse_twt_info extraction."""

    def test_twt_present(self):
        """Parses TWT IE when present."""
        pkt = self._make_pkt_with_twt()
        result = parse_twt_info(pkt)

        self.assertIsNotNone(result)
        self.assertIn("ndp_paging", result)
        self.assertIn("responder_pm", result)
        self.assertIn("negotiation_type", result)
        self.assertIn("info_length", result)

    def test_twt_absent(self):
        """Returns None when TWT not present."""
        pkt = self._make_pkt_no_ext_ie()
        result = parse_twt_info(pkt)
        self.assertIsNone(result)

    def test_twt_parses_control_bits(self):
        """Extracts control field bit flags."""
        pkt = self._make_pkt_with_twt()
        result = parse_twt_info(pkt)
        self.assertTrue(result["ndp_paging"])
        self.assertFalse(result["responder_pm"])
        self.assertIsInstance(result["negotiation_type"], int)

    def test_twt_too_short(self):
        """Handles truncated TWT IE."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([39, 0x01])
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_twt_info(pkt)
        self.assertIsNone(result)


# ═════════════════════════════════════════════════════════════════════
#  Test: TWT Anomaly Detection
# ═════════════════════════════════════════════════════════════════════

class TestCheckTwtAnomaly(unittest.TestCase):
    """Test TWT anomaly flagging."""

    def test_anomaly_detected_negotiation_type_3(self):
        """Flags negotiation type 3 as anomaly."""
        twt = {
            "ndp_paging": False,
            "responder_pm": False,
            "negotiation_type": 3,
            "info_length": 10,
        }
        self.assertTrue(check_twt_anomaly(twt))

    def test_no_anomaly_negotiation_type_0(self):
        """No anomaly for normal negotiation types."""
        twt = {
            "negotiation_type": 0,
            "ndp_paging": False,
        }
        self.assertFalse(check_twt_anomaly(twt))

    def test_anomaly_none_input(self):
        """None input returns False."""
        self.assertFalse(check_twt_anomaly(None))

    def test_anomaly_empty_dict(self):
        """Empty dict treated as negotiation_type 0."""
        self.assertFalse(check_twt_anomaly({}))


# ═════════════════════════════════════════════════════════════════════
#  Test: BSS Color Tracking
# ═════════════════════════════════════════════════════════════════════

class TestTrackBssColor(unittest.TestCase):
    """Test BSS color collision tracking."""

    @patch('parsers.wifi6.state')
    def test_track_bss_color_zero_ignored(self, mock_state):
        """Color 0 is not tracked."""
        mock_state.bss_colors = defaultdict(set)
        track_bss_color("AA:BB:CC:DD:EE:FF", 0)
        self.assertEqual(len(mock_state.bss_colors), 0)

    @patch('parsers.wifi6.state')
    def test_track_bss_color_single_bssid(self, mock_state):
        """Single BSSID per color, no collision."""
        mock_state.bss_colors = defaultdict(set)
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.emit_alert = MagicMock()

        track_bss_color("AA:BB:CC:DD:EE:FF", 42)
        mock_state.emit_alert.assert_not_called()

    @patch('parsers.wifi6.state')
    def test_track_bss_color_collision_detected(self, mock_state):
        """Collision alert emitted for duplicate color."""
        bss_colors = defaultdict(set)
        mock_state.bss_colors = bss_colors
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.emit_alert = MagicMock()

        bss_colors[42].add("AA:BB:CC:DD:EE:FF")
        track_bss_color("11:22:33:44:55:66", 42)

        self.assertEqual(mock_state.emit_alert.call_count, 2)
        for call_args in mock_state.emit_alert.call_args_list:
            self.assertEqual(call_args[0][0], "BSS_COLOR_COLLISION")
        alerted_bssids = {c[0][1] for c in mock_state.emit_alert.call_args_list}
        self.assertEqual(alerted_bssids, {"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"})


# ═════════════════════════════════════════════════════════════════════
#  Test: HE Capabilities Full Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseHeCapabilitiesFull(BaseTestWiFi6):
    """Test comprehensive HE Capabilities IE parsing."""

    def test_he_cap_not_found_returns_empty(self):
        """Returns empty dict when IE not present."""
        pkt = self._make_pkt_no_ext_ie()
        result = parse_he_capabilities_full(pkt)
        self.assertEqual(result, {})

    def test_he_cap_mac_capabilities_parsing(self):
        """Parses MAC capability bits."""
        pkt = MagicMock()
        mac_caps = struct.pack("<6B", 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        mcs_nss = b"\x00" * 12

        elt = MagicMock()
        elt.info = bytes([35]) + mac_caps + b"\x00" * 11 + mcs_nss
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        self.assertIn("mac_cap_raw", result)
        self.assertIn("mac_cap_hash", result)

    def test_he_cap_phy_capabilities_parsing(self):
        """Parses PHY capability bits."""
        pkt = MagicMock()
        mac_caps = b"\x00" * 6
        phy_caps = b"\x00" * 11
        mcs_nss = b"\x00\x00\xFF\xFF"

        elt = MagicMock()
        elt.info = bytes([35]) + mac_caps + phy_caps + mcs_nss + b"\x00"
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        self.assertIn("phy_cap_raw", result)
        self.assertIn("phy_cap_hash", result)

    def test_he_cap_mcs_nss_parsing(self):
        """Parses MCS/NSS set."""
        pkt = MagicMock()
        mac_caps = b"\x00" * 6
        phy_caps = b"\x00" * 11
        mcs_nss = struct.pack("<2H", 0xFFFF, 0x0000)

        elt = MagicMock()
        elt.info = bytes([35]) + mac_caps + phy_caps + mcs_nss
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        self.assertIn("rx_mcs_map", result)
        self.assertIn("tx_mcs_map", result)

    def test_he_cap_truncated_ignores_missing_sections(self):
        """Gracefully handles truncated data."""
        pkt = MagicMock()
        elt = MagicMock()
        elt.info = bytes([35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        self.assertIn("mac_cap_raw", result)
        self.assertNotIn("phy_cap_raw", result)


# ═════════════════════════════════════════════════════════════════════
#  Test: Radiotap HE Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseRadiotapHe(BaseTestWiFi6):
    """Test radiotap HE field extraction."""

    def test_radiotap_he_no_layer_fallback(self):
        """Falls back to raw parsing when layer unavailable."""
        pkt = self._make_pkt_no_ext_ie()
        pkt.getlayer.side_effect = [None, None]
        result = parse_radiotap_he(pkt)
        self.assertIsInstance(result, dict)

    def test_radiotap_he_too_short(self):
        """Handles packets shorter than radiotap header."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00")

        result = parse_radiotap_he(pkt)
        self.assertIsInstance(result, dict)

    def test_radiotap_he_invalid_length(self):
        """Handles invalid radiotap length field."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00\xFF\xFF" + b"\x00" * 10)

        result = parse_radiotap_he(pkt)
        self.assertIsInstance(result, dict)

    def test_radiotap_he_missing_field_23(self):
        """Returns empty dict when HE field (23) not present."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00\x08\x00\x00\x00\x00\x00")

        result = parse_radiotap_he(pkt)
        self.assertIsInstance(result, dict)


# ═════════════════════════════════════════════════════════════════════
#  Test: Trigger Frame Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseTriggerFrame(unittest.TestCase):
    """Test WiFi 6 trigger frame parsing."""

    def test_trigger_frame_too_short(self):
        """Handles packets shorter than minimum."""
        pkt = _FakePkt(b"\x00" * 20)
        result = parse_trigger_frame(pkt)
        self.assertEqual(result, {})

    def test_trigger_frame_basic_type(self):
        """Identifies basic trigger type."""
        raw = (
            b"\x00" * 16 +
            bytes([0x00]) +
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)
        result = parse_trigger_frame(pkt)

        self.assertIn("trigger_type", result)
        self.assertEqual(result["trigger_type"], 0)
        self.assertEqual(result["trigger_name"], "Basic")

    def test_trigger_frame_mu_rts_type(self):
        """Identifies MU-RTS trigger type."""
        raw = (
            b"\x00" * 16 +
            bytes([0x03]) +
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)
        result = parse_trigger_frame(pkt)

        self.assertEqual(result["trigger_type"], 3)
        self.assertEqual(result["trigger_name"], "MU-RTS")

    def test_trigger_frame_ul_length(self):
        """Extracts UL length field."""
        raw = (
            b"\x00" * 16 +
            bytes([0x00, 0x10]) +
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)
        result = parse_trigger_frame(pkt)

        self.assertIn("ul_length", result)

    def test_trigger_frame_user_info_parsing(self):
        """Parses per-user RU allocations."""
        raw = (
            b"\x00" * 16 +
            b"\x00" * 8 +
            bytes([0x01, 0x00, 0x00, 0x00, 0x00]) +
            b"\x00" * 10
        )
        pkt = _FakePkt(raw)
        result = parse_trigger_frame(pkt)

        self.assertIn("user_count", result)
        self.assertGreaterEqual(result["user_count"], 0)

    def test_trigger_frame_user_info_stops_at_0xfff(self):
        """Stops parsing users when AID12=0xFFF."""
        raw = (
            b"\x00" * 16 +
            b"\x00" * 8 +
            bytes([0xFF, 0x0F, 0x00, 0x00, 0x00]) +
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)
        result = parse_trigger_frame(pkt)

        self.assertEqual(result["user_count"], 0)

    def test_trigger_frame_exception_handling(self):
        """Exceptions in parsing return empty dict."""
        class _RaisingPkt:
            def __bytes__(self):
                raise Exception("parse error")

        pkt = _RaisingPkt()
        result = parse_trigger_frame(pkt)

        self.assertEqual(result, {})


# ═════════════════════════════════════════════════════════════════════
#  Test: Trigger Pattern Tracking
# ═════════════════════════════════════════════════════════════════════

class TestTrackTriggerPatterns(unittest.TestCase):
    """Test trigger frame pattern tracking."""

    @patch('parsers.wifi6.state')
    def test_track_trigger_empty_info(self, mock_state):
        """Ignores empty trigger info."""
        mock_state.trigger_frame_stats = defaultdict(list)
        track_trigger_patterns("AA:BB:CC:DD:EE:FF", {})
        self.assertEqual(len(mock_state.trigger_frame_stats), 0)

    @patch('parsers.wifi6.state')
    def test_track_trigger_pattern_recorded(self, mock_state):
        """Trigger pattern stored per BSSID."""
        trigger_stats = defaultdict(list)
        mock_state.trigger_frame_stats = trigger_stats
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        trigger_info = {
            "trigger_type": 0,
            "user_count": 5,
        }

        track_trigger_patterns("AA:BB:CC:DD:EE:FF", trigger_info)
        self.assertIn("AA:BB:CC:DD:EE:FF", trigger_stats)

    @patch('parsers.wifi6.state')
    def test_track_trigger_caps_at_200(self, mock_state):
        """Keeps only last 200 trigger frame records."""
        bssid = "AA:BB:CC:DD:EE:FF"
        trigger_stats = defaultdict(list)
        trigger_stats[bssid] = [{"timestamp": i, "trigger_type": 0, "user_count": 1}
                                for i in range(200)]

        mock_state.trigger_frame_stats = trigger_stats
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        trigger_info = {
            "trigger_type": 0,
            "user_count": 5,
        }

        track_trigger_patterns(bssid, trigger_info)
        self.assertLessEqual(len(trigger_stats[bssid]), 200)

    @patch('parsers.wifi6.state')
    @patch('parsers.wifi6.time')
    def test_track_trigger_timestamp_recorded(self, mock_time, mock_state):
        """Trigger timestamp is recorded."""
        mock_time.time.return_value = 1234567890.0

        trigger_stats = defaultdict(list)
        mock_state.trigger_frame_stats = trigger_stats
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)

        trigger_info = {
            "trigger_type": 0,
            "user_count": 5,
        }

        track_trigger_patterns("AA:BB:CC:DD:EE:FF", trigger_info)

        self.assertGreater(len(trigger_stats["AA:BB:CC:DD:EE:FF"]), 0)
        record = trigger_stats["AA:BB:CC:DD:EE:FF"][0]
        self.assertEqual(record["timestamp"], 1234567890.0)


if __name__ == "__main__":
    unittest.main()
