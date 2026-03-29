"""
Tests for parsers/wifi6.py — WiFi 6 (802.11ax) parsing.
Run: python -m pytest tests/test_parsers_wifi6.py -v --tb=short
"""

import struct
import pytest
from unittest.mock import Mock, patch, MagicMock
from collections import defaultdict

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
#  Fixtures
# ═════════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_pkt_no_ext_ie():
    """Mock packet without any extension IEs."""
    pkt = MagicMock()
    pkt.getlayer = MagicMock(return_value=None)
    return pkt


@pytest.fixture
def mock_pkt_with_he_cap():
    """Mock packet with HE Capabilities IE (Extension 35)."""
    pkt = MagicMock()

    # Create mock Dot11Elt with HE Capabilities (ext id 35)
    elt = MagicMock()
    elt.info = bytes([35]) + b"\x01\x02\x03\x04\x05\x06" + (b"\x00" * 12)
    elt.payload = MagicMock()
    elt.payload.getlayer = MagicMock(return_value=None)

    pkt.getlayer = MagicMock(return_value=elt)
    return pkt


@pytest.fixture
def mock_pkt_with_he_operation():
    """Mock packet with HE Operation IE (Extension 36)."""
    pkt = MagicMock()

    elt = MagicMock()
    # Extension 36 + at least 6 bytes of data
    elt.info = bytes([36, 0x00, 0x00, 0x00, 0x20, 0x10]) + b"\x00" * 5
    elt.payload = MagicMock()
    elt.payload.getlayer = MagicMock(return_value=None)

    pkt.getlayer = MagicMock(return_value=elt)
    return pkt


@pytest.fixture
def mock_pkt_with_twt():
    """Mock packet with TWT IE (Extension 39)."""
    pkt = MagicMock()

    elt = MagicMock()
    # Extension 39 + control field + more bytes
    elt.info = bytes([39, 0x05, 0x00]) + b"\x00" * 5
    elt.payload = MagicMock()
    elt.payload.getlayer = MagicMock(return_value=None)

    pkt.getlayer = MagicMock(return_value=elt)
    return pkt


# ═════════════════════════════════════════════════════════════════════
#  Test: Extension IE Iterator
# ═════════════════════════════════════════════════════════════════════

class TestIterExtIes:
    """Test _iter_ext_ies generator."""

    def test_no_extension_ies(self, mock_pkt_no_ext_ie):
        """No IEs yields nothing."""
        result = list(_iter_ext_ies(mock_pkt_no_ext_ie))
        assert result == []

    def test_single_extension_ie(self, mock_pkt_with_he_cap):
        """Single extension IE yields one item."""
        result = list(_iter_ext_ies(mock_pkt_with_he_cap))
        assert len(result) == 1
        ext_id, info = result[0]
        assert ext_id == 35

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
        assert len(result) == 2
        assert result[0][0] == 35
        assert result[1][0] == 36

    def test_empty_info_skipped(self):
        """IEs with empty info are skipped."""
        pkt = MagicMock()

        elt = MagicMock()
        elt.info = b""  # Empty
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)  # Terminate chain
        pkt.getlayer = MagicMock(return_value=elt)

        result = list(_iter_ext_ies(pkt))
        assert result == []


# ═════════════════════════════════════════════════════════════════════
#  Test: HE Capabilities Detection
# ═════════════════════════════════════════════════════════════════════

class TestParseHeCapabilities:
    """Test parse_he_capabilities boolean check."""

    def test_he_cap_present(self, mock_pkt_with_he_cap):
        """Returns True when HE Capabilities IE found."""
        assert parse_he_capabilities(mock_pkt_with_he_cap) is True

    def test_he_cap_absent(self, mock_pkt_no_ext_ie):
        """Returns False when not present."""
        assert parse_he_capabilities(mock_pkt_no_ext_ie) is False

    def test_he_cap_finds_correct_extension_id(self):
        """Only extension 35 is HE Capabilities."""
        pkt = MagicMock()

        # Extension 36 (HE Operation) should not match
        elt = MagicMock()
        elt.info = bytes([36, 0x00])
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        assert parse_he_capabilities(pkt) is False


# ═════════════════════════════════════════════════════════════════════
#  Test: HE Operation Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseHeOperation:
    """Test parse_he_operation detailed extraction."""

    def test_he_operation_present(self, mock_pkt_with_he_operation):
        """Parses HE Operation IE fields."""
        result = parse_he_operation(mock_pkt_with_he_operation)

        assert result is not None
        assert "default_pe_duration" in result
        assert "twt_required" in result
        assert "bss_color" in result

    def test_he_operation_absent(self, mock_pkt_no_ext_ie):
        """Returns empty dict when not present."""
        result = parse_he_operation(mock_pkt_no_ext_ie)
        assert result == {}

    def test_he_operation_parses_pe_duration(self, mock_pkt_with_he_operation):
        """Extracts PE duration bits."""
        result = parse_he_operation(mock_pkt_with_he_operation)
        # Bits 0-2 of params byte (index 1)
        assert "default_pe_duration" in result

    def test_he_operation_parses_twt_required(self, mock_pkt_with_he_operation):
        """Extracts TWT required flag (bit 3)."""
        result = parse_he_operation(mock_pkt_with_he_operation)
        assert "twt_required" in result
        assert isinstance(result["twt_required"], bool)

    def test_he_operation_parses_bss_color(self, mock_pkt_with_he_operation):
        """Extracts BSS color (6 bits from info[4])."""
        result = parse_he_operation(mock_pkt_with_he_operation)
        assert "bss_color" in result
        # Should be 0-63 or 0 if not present
        assert 0 <= result["bss_color"] <= 63

    def test_he_operation_too_short_truncated(self):
        """Handles truncated HE Operation IE gracefully."""
        pkt = MagicMock()

        elt = MagicMock()
        elt.info = bytes([36, 0x01])  # Only 2 bytes, need 7
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_operation(pkt)
        assert result == {}


# ═════════════════════════════════════════════════════════════════════
#  Test: TWT Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseTwtInfo:
    """Test parse_twt_info extraction."""

    def test_twt_present(self, mock_pkt_with_twt):
        """Parses TWT IE when present."""
        result = parse_twt_info(mock_pkt_with_twt)

        assert result is not None
        assert "ndp_paging" in result
        assert "responder_pm" in result
        assert "negotiation_type" in result
        assert "info_length" in result

    def test_twt_absent(self, mock_pkt_no_ext_ie):
        """Returns None when TWT not present."""
        result = parse_twt_info(mock_pkt_no_ext_ie)
        assert result is None

    def test_twt_parses_control_bits(self, mock_pkt_with_twt):
        """Extracts control field bit flags."""
        result = parse_twt_info(mock_pkt_with_twt)
        # Control field at info[1] = 0x05
        assert result["ndp_paging"] is True  # bit 0
        assert result["responder_pm"] is False  # bit 1
        assert isinstance(result["negotiation_type"], int)

    def test_twt_too_short(self):
        """Handles truncated TWT IE."""
        pkt = MagicMock()

        elt = MagicMock()
        elt.info = bytes([39, 0x01])  # Only 2 bytes, need 3+
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_twt_info(pkt)
        assert result is None


# ═════════════════════════════════════════════════════════════════════
#  Test: TWT Anomaly Detection
# ═════════════════════════════════════════════════════════════════════

class TestCheckTwtAnomaly:
    """Test TWT anomaly flagging."""

    def test_anomaly_detected_negotiation_type_3(self):
        """Flags negotiation type 3 as anomaly."""
        twt = {
            "ndp_paging": False,
            "responder_pm": False,
            "negotiation_type": 3,
            "info_length": 10,
        }
        assert check_twt_anomaly(twt) is True

    def test_no_anomaly_negotiation_type_0(self):
        """No anomaly for normal negotiation types."""
        twt = {
            "negotiation_type": 0,
            "ndp_paging": False,
        }
        assert check_twt_anomaly(twt) is False

    def test_anomaly_none_input(self):
        """None input returns False."""
        assert check_twt_anomaly(None) is False

    def test_anomaly_empty_dict(self):
        """Empty dict treated as negotiation_type 0."""
        assert check_twt_anomaly({}) is False


# ═════════════════════════════════════════════════════════════════════
#  Test: BSS Color Tracking
# ═════════════════════════════════════════════════════════════════════

class TestTrackBssColor:
    """Test BSS color collision tracking."""

    @patch('parsers.wifi6.state')
    def test_track_bss_color_zero_ignored(self, mock_state):
        """Color 0 is not tracked."""
        mock_state.bss_colors = defaultdict(set)

        track_bss_color("AA:BB:CC:DD:EE:FF", 0)

        # No entry should be created
        assert len(mock_state.bss_colors) == 0

    @patch('parsers.wifi6.state')
    def test_track_bss_color_single_bssid(self, mock_state):
        """Single BSSID per color, no collision."""
        mock_state.bss_colors = defaultdict(set)
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.emit_alert = MagicMock()

        track_bss_color("AA:BB:CC:DD:EE:FF", 42)

        # Should not emit alert for single entry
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

        # Pre-populate with first BSSID
        bss_colors[42].add("AA:BB:CC:DD:EE:FF")

        # Add second BSSID with same color
        track_bss_color("11:22:33:44:55:66", 42)

        # Should emit collision alert for each BSSID in the collision set
        assert mock_state.emit_alert.call_count == 2
        for call_args in mock_state.emit_alert.call_args_list:
            assert call_args[0][0] == "BSS_COLOR_COLLISION"
        # Verify both BSSIDs got alerts
        alerted_bssids = {c[0][1] for c in mock_state.emit_alert.call_args_list}
        assert alerted_bssids == {"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"}


# ═════════════════════════════════════════════════════════════════════
#  Test: HE Capabilities Full Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseHeCapabilitiesFull:
    """Test comprehensive HE Capabilities IE parsing."""

    def test_he_cap_not_found_returns_empty(self, mock_pkt_no_ext_ie):
        """Returns empty dict when IE not present."""
        result = parse_he_capabilities_full(mock_pkt_no_ext_ie)
        assert result == {}

    def test_he_cap_mac_capabilities_parsing(self):
        """Parses MAC capability bits."""
        pkt = MagicMock()

        # HE Capabilities with 6 bytes MAC caps
        mac_caps = struct.pack("<6B", 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        mcs_nss = b"\x00" * 12

        elt = MagicMock()
        elt.info = bytes([35]) + mac_caps + b"\x00" * 11 + mcs_nss
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        assert "mac_cap_raw" in result
        assert "mac_cap_hash" in result

    def test_he_cap_phy_capabilities_parsing(self):
        """Parses PHY capability bits."""
        pkt = MagicMock()

        # Full IE with MAC (6) + PHY (11) + MCS (4+) bytes
        mac_caps = b"\x00" * 6
        phy_caps = b"\x00" * 11
        mcs_nss = b"\x00\x00\xFF\xFF"

        elt = MagicMock()
        elt.info = bytes([35]) + mac_caps + phy_caps + mcs_nss + b"\x00"
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        assert "phy_cap_raw" in result
        assert "phy_cap_hash" in result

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

        assert "rx_mcs_map" in result
        assert "tx_mcs_map" in result

    def test_he_cap_truncated_ignores_missing_sections(self):
        """Gracefully handles truncated data."""
        pkt = MagicMock()

        # Only MAC caps, missing PHY and MCS
        elt = MagicMock()
        elt.info = bytes([35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)

        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_he_capabilities_full(pkt)

        assert "mac_cap_raw" in result
        # PHY section should be missing
        assert "phy_cap_raw" not in result


# ═════════════════════════════════════════════════════════════════════
#  Test: Radiotap HE Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseRadiotapHe:
    """Test radiotap HE field extraction."""

    def test_radiotap_he_no_layer_fallback(self, mock_pkt_no_ext_ie):
        """Falls back to raw parsing when layer unavailable."""
        mock_pkt_no_ext_ie.getlayer.side_effect = [None, None]  # No HE layer
        result = parse_radiotap_he(mock_pkt_no_ext_ie)
        # Should handle gracefully, return dict
        assert isinstance(result, dict)

    def test_radiotap_he_too_short(self):
        """Handles packets shorter than radiotap header."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00")  # Too short

        result = parse_radiotap_he(pkt)

        assert isinstance(result, dict)

    def test_radiotap_he_invalid_length(self):
        """Handles invalid radiotap length field."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        # Radiotap header with invalid length
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00\xFF\xFF" + b"\x00" * 10)

        result = parse_radiotap_he(pkt)

        assert isinstance(result, dict)

    def test_radiotap_he_missing_field_23(self):
        """Returns empty dict when HE field (23) not present."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        # Radiotap header: version, pad, length=8, present=0 (no HE field)
        pkt.__bytes__ = MagicMock(return_value=b"\x00\x00\x08\x00\x00\x00\x00\x00")

        result = parse_radiotap_he(pkt)

        assert isinstance(result, dict)


# ═════════════════════════════════════════════════════════════════════
#  Test: Trigger Frame Parsing
# ═════════════════════════════════════════════════════════════════════

class _FakePkt:
    """Helper: MagicMock's __bytes__ doesn't work with bytes() builtin
    because bytes() has C-level fast path that doesn't invoke __bytes__
    on mock objects. This wrapper makes bytes(pkt) return the raw data."""
    def __init__(self, raw: bytes):
        self._raw = raw
    def __bytes__(self):
        return self._raw


class TestParseTriggerFrame:
    """Test WiFi 6 trigger frame parsing."""

    def test_trigger_frame_too_short(self):
        """Handles packets shorter than minimum."""
        pkt = _FakePkt(b"\x00" * 20)

        result = parse_trigger_frame(pkt)

        assert result == {}

    def test_trigger_frame_basic_type(self):
        """Identifies basic trigger type."""
        raw = (
            b"\x00" * 16 +  # Header
            bytes([0x00]) +  # Common info: trigger type 0 (Basic)
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)

        result = parse_trigger_frame(pkt)

        assert "trigger_type" in result
        assert result["trigger_type"] == 0
        assert result["trigger_name"] == "Basic"

    def test_trigger_frame_mu_rts_type(self):
        """Identifies MU-RTS trigger type."""
        raw = (
            b"\x00" * 16 +
            bytes([0x03]) +  # Trigger type 3 (MU-RTS)
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)

        result = parse_trigger_frame(pkt)

        assert result["trigger_type"] == 3
        assert result["trigger_name"] == "MU-RTS"

    def test_trigger_frame_ul_length(self):
        """Extracts UL length field."""
        raw = (
            b"\x00" * 16 +
            bytes([0x00, 0x10]) +  # UL length 256 in low 12 bits
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)

        result = parse_trigger_frame(pkt)

        assert "ul_length" in result

    def test_trigger_frame_user_info_parsing(self):
        """Parses per-user RU allocations."""
        raw = (
            b"\x00" * 16 +  # MAC header
            b"\x00" * 8 +   # Common info
            bytes([0x01, 0x00, 0x00, 0x00, 0x00]) +  # User 1: AID12=1
            b"\x00" * 10
        )
        pkt = _FakePkt(raw)

        result = parse_trigger_frame(pkt)

        assert "user_count" in result
        assert result["user_count"] >= 0

    def test_trigger_frame_user_info_stops_at_0xfff(self):
        """Stops parsing users when AID12=0xFFF."""
        raw = (
            b"\x00" * 16 +
            b"\x00" * 8 +
            bytes([0xFF, 0x0F, 0x00, 0x00, 0x00]) +  # AID12=0xFFF (terminator)
            b"\x00" * 20
        )
        pkt = _FakePkt(raw)

        result = parse_trigger_frame(pkt)

        assert result["user_count"] == 0  # Stopped at first 0xFFF

    def test_trigger_frame_exception_handling(self):
        """Exceptions in parsing return empty dict."""
        class _RaisingPkt:
            def __bytes__(self):
                raise Exception("parse error")

        pkt = _RaisingPkt()
        result = parse_trigger_frame(pkt)

        assert result == {}


# ═════════════════════════════════════════════════════════════════════
#  Test: Trigger Pattern Tracking
# ═════════════════════════════════════════════════════════════════════

class TestTrackTriggerPatterns:
    """Test trigger frame pattern tracking."""

    @patch('parsers.wifi6.state')
    def test_track_trigger_empty_info(self, mock_state):
        """Ignores empty trigger info."""
        mock_state.trigger_frame_stats = defaultdict(list)

        track_trigger_patterns("AA:BB:CC:DD:EE:FF", {})

        # No tracking should occur
        assert len(mock_state.trigger_frame_stats) == 0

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

        # Should be recorded
        assert "AA:BB:CC:DD:EE:FF" in trigger_stats

    @patch('parsers.wifi6.state')
    def test_track_trigger_caps_at_200(self, mock_state):
        """Keeps only last 200 trigger frame records."""
        bssid = "AA:BB:CC:DD:EE:FF"
        # Pre-populate with 200 entries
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

        # Should still be <= 200
        assert len(trigger_stats[bssid]) <= 200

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

        # Check timestamp in record
        assert len(trigger_stats["AA:BB:CC:DD:EE:FF"]) > 0
        record = trigger_stats["AA:BB:CC:DD:EE:FF"][0]
        assert record["timestamp"] == 1234567890.0
