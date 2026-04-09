"""Tests for the radiotap HE field walker in parsers/wifi6.py."""

import struct
import unittest
from unittest.mock import MagicMock


class TestRadiotapHEFieldWalker(unittest.TestCase):
    """Test parse_radiotap_he raw byte parsing (fallback path)."""

    def _build_radiotap(self, present_bits, field_data, he_data):
        """Build a minimal radiotap header with specified fields."""
        present = 0
        for bit in present_bits:
            present |= (1 << bit)

        present_bytes = struct.pack("<I", present)
        body = field_data + he_data
        total_len = 4 + 4 + len(body)
        header = struct.pack("<BBH", 0, 0, total_len) + present_bytes + body
        return header + b'\x00' * 24  # dummy Dot11 frame

    def _make_pkt(self, raw_data):
        """Create a MagicMock packet that returns raw_data from bytes()."""
        pkt = MagicMock()
        pkt.getlayer.return_value = None  # no scapy HE layer
        type(pkt).__bytes__ = lambda s: raw_data
        return pkt

    def test_he_only_field(self):
        """Radiotap with only HE field (bit 23) present."""
        from parsers.wifi6 import parse_radiotap_he

        data3 = 42 | (7 << 8)          # color=42, MCS=7
        data5 = 2 | (1 << 4) | (1 << 6)  # BW=2, GI=1, coding=1
        data6 = 3                       # NSTS=3
        he_bytes = struct.pack("<6H", 0, 0, data3, 0, data5, data6)
        pkt = self._make_pkt(self._build_radiotap([23], b'', he_bytes))

        result = parse_radiotap_he(pkt)
        self.assertEqual(result.get("bss_color"), 42)
        self.assertEqual(result.get("mcs_index"), 7)
        self.assertEqual(result.get("bandwidth"), 2)
        self.assertEqual(result.get("gi"), 1)
        self.assertEqual(result.get("nsts"), 3)
        self.assertEqual(result.get("coding"), 1)

    def test_he_after_tsft_and_flags(self):
        """Radiotap with TSFT (8B, 8-align) + Flags (1B) + HE (2-align)."""
        from parsers.wifi6 import parse_radiotap_he

        # TSFT at offset 8 (8-aligned) = 8 bytes, then Flags = 1 byte,
        # then 1 byte padding for HE 2-byte alignment
        field_data = struct.pack("<Q", 123456789) + struct.pack("<B", 0x10) + b'\x00'
        data3 = 10 | (3 << 8)
        he_bytes = struct.pack("<6H", 0, 0, data3, 0, 1, 2)
        pkt = self._make_pkt(self._build_radiotap([0, 1, 23], field_data, he_bytes))

        result = parse_radiotap_he(pkt)
        self.assertEqual(result.get("bss_color"), 10)
        self.assertEqual(result.get("mcs_index"), 3)
        self.assertEqual(result.get("nsts"), 2)

    def test_no_he_field(self):
        """Radiotap without HE bit -> empty result."""
        from parsers.wifi6 import parse_radiotap_he

        pkt = self._make_pkt(self._build_radiotap([0], struct.pack("<Q", 0), b''))
        self.assertEqual(parse_radiotap_he(pkt), {})

    def test_truncated_packet(self):
        """Packet too short -> empty result."""
        from parsers.wifi6 import parse_radiotap_he

        pkt = self._make_pkt(b'\x00\x00\x08\x00' + b'\x00' * 4)
        self.assertEqual(parse_radiotap_he(pkt), {})

    def test_scapy_layer_preferred(self):
        """When scapy provides RadioTapExtHE layer, use it."""
        from parsers.wifi6 import parse_radiotap_he

        he_layer = MagicMock()
        he_layer.BSS_Color = 15
        he_layer.data_MCS = 9
        he_layer.data_BW_RU = 3
        he_layer.GI = 2
        he_layer.NSTS = 4
        he_layer.coding = 1

        pkt = MagicMock()
        pkt.getlayer.return_value = he_layer

        result = parse_radiotap_he(pkt)
        self.assertEqual(result["bss_color"], 15)
        self.assertEqual(result["mcs_index"], 9)
        self.assertEqual(result["nsts"], 4)

    def test_zero_bss_color_omitted(self):
        """BSS color of 0 should not appear in result (reserved)."""
        from parsers.wifi6 import parse_radiotap_he

        he_bytes = struct.pack("<6H", 0, 0, 0, 0, 0, 0)
        pkt = self._make_pkt(self._build_radiotap([23], b'', he_bytes))

        result = parse_radiotap_he(pkt)
        self.assertNotIn("bss_color", result)


if __name__ == "__main__":
    unittest.main()
