"""
Tests for aegis6.oui — Vendor lookup and MAC randomization detection.
"""

import os
import tempfile
import unittest
from unittest.mock import patch, MagicMock

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from oui import load_oui_database, get_vendor, is_randomized_mac


class TestLoadOuiDatabase(unittest.TestCase):
    """Tests for load_oui_database function."""

    def test_file_not_found(self):
        """Test behavior when OUI file does not exist."""
        mock_state = {"oui_db": {}}
        with patch("oui.CONFIG", {"oui_path": "/nonexistent/oui.txt"}):
            with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                # Should not raise, just log warning
                load_oui_database()
                # Database should remain empty
                self.assertEqual(len(mock_state["oui_db"]), 0)

    def test_valid_file_parsing(self):
        """Test parsing a valid OUI database file."""
        oui_content = """
# This is a comment
00-00-00 (hex)  Xerox
00-00-01 (hex)  XEROX
AA-BB-CC (hex)  Apple Inc.
DD-EE-FF (hex)  Intel Corp
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(oui_content)
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            # Verify 4 entries were loaded with proper formatting
            self.assertEqual(len(mock_state["oui_db"]), 4)
            self.assertIn("00:00:00", mock_state["oui_db"])
            self.assertIn("00:00:01", mock_state["oui_db"])
            self.assertIn("AA:BB:CC", mock_state["oui_db"])
            self.assertIn("DD:EE:FF", mock_state["oui_db"])
            self.assertEqual(mock_state["oui_db"]["00:00:00"], "Xerox")
            self.assertEqual(mock_state["oui_db"]["AA:BB:CC"], "Apple Inc.")
        finally:
            os.unlink(path)

    def test_malformed_lines_skipped(self):
        """Test that lines without '(hex)' are skipped."""
        oui_content = """
00-00-00 (hex)  Xerox
This is a bad line without hex marker
AA-BB-CC (hex)  Apple Inc.
Another bad line without the marker
DD-EE-FF (hex)  Intel Corp
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(oui_content)
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            # Only 3 valid entries should be loaded
            self.assertEqual(len(mock_state["oui_db"]), 3)
            self.assertIn("00:00:00", mock_state["oui_db"])
            self.assertIn("AA:BB:CC", mock_state["oui_db"])
            self.assertIn("DD:EE:FF", mock_state["oui_db"])
        finally:
            os.unlink(path)

    def test_hex_format_normalization(self):
        """Test that hyphens in hex OUIs are converted to colons."""
        oui_content = """
12-34-56 (hex)  Vendor One
AB-CD-EF (hex)  Vendor Two
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(oui_content)
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            # Check that hyphens are converted to colons
            self.assertIn("12:34:56", mock_state["oui_db"])
            self.assertIn("AB:CD:EF", mock_state["oui_db"])
            self.assertNotIn("12-34-56", mock_state["oui_db"])
            self.assertNotIn("AB-CD-EF", mock_state["oui_db"])
        finally:
            os.unlink(path)

    def test_case_normalization(self):
        """Test that OUI prefixes are normalized to uppercase."""
        oui_content = """
aa-bb-cc (hex)  Vendor Mixed Case
12-34-56 (hex)  Vendor Numbers
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(oui_content)
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            # Check that all keys are uppercase
            self.assertIn("AA:BB:CC", mock_state["oui_db"])
            self.assertIn("12:34:56", mock_state["oui_db"])
        finally:
            os.unlink(path)

    def test_whitespace_stripping(self):
        """Test that whitespace is properly stripped from OUI and vendor."""
        oui_content = """
  00-00-00  (hex)    Vendor With Spaces
  AA-BB-CC  (hex)    Another Vendor
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(oui_content)
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            # Verify whitespace was stripped
            self.assertEqual(mock_state["oui_db"]["00:00:00"], "Vendor With Spaces")
            self.assertEqual(mock_state["oui_db"]["AA:BB:CC"], "Another Vendor")
        finally:
            os.unlink(path)

    def test_empty_file(self):
        """Test that loading an empty file results in an empty database."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("")
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            self.assertEqual(len(mock_state["oui_db"]), 0)
        finally:
            os.unlink(path)


class TestGetVendor(unittest.TestCase):
    """Tests for get_vendor function."""

    def test_empty_mac_returns_unknown(self):
        """Test that empty MAC address returns 'Unknown'."""
        with patch("oui.state", MagicMock(oui_db={})):
            result = get_vendor("")
            self.assertEqual(result, "Unknown")

    def test_none_mac_returns_unknown(self):
        """Test that None MAC address returns 'Unknown'."""
        with patch("oui.state", MagicMock(oui_db={})):
            result = get_vendor(None)
            self.assertEqual(result, "Unknown")

    def test_known_prefix_returns_vendor(self):
        """Test that known MAC prefix returns correct vendor."""
        mock_oui_db = {
            "AA:BB:CC": "Apple Inc.",
            "00:00:00": "Xerox",
            "12:34:56": "Intel Corp"
        }
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            # First 8 chars (3 octets) are used for lookup
            result = get_vendor("AA:BB:CC:DD:EE:FF")
            self.assertEqual(result, "Apple Inc.")

    def test_unknown_prefix_returns_unknown(self):
        """Test that unknown MAC prefix returns 'Unknown'."""
        mock_oui_db = {
            "AA:BB:CC": "Apple Inc."
        }
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("FF:FF:FF:DD:EE:FF")
            self.assertEqual(result, "Unknown")

    def test_case_insensitive_lookup(self):
        """Test that lookup is case-insensitive."""
        mock_oui_db = {
            "AA:BB:CC": "Apple Inc."
        }
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            # Lowercase input should still match uppercase key
            result = get_vendor("aa:bb:cc:dd:ee:ff")
            self.assertEqual(result, "Apple Inc.")

    def test_short_mac_still_works(self):
        """Test that short MAC addresses are handled correctly."""
        mock_oui_db = {
            "AA:BB:CC": "Apple Inc."
        }
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            # Only 6 chars is still >= 8 needed for first octet + colon + second octet
            result = get_vendor("AA:BB")
            self.assertEqual(result, "Unknown")

    def test_full_mac_extracts_prefix(self):
        """Test that full MAC extracts correct 8-char prefix."""
        mock_oui_db = {
            "12:34:56": "Some Vendor"
        }
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("12:34:56:78:9A:BC")
            self.assertEqual(result, "Some Vendor")


class TestIsRandomizedMac(unittest.TestCase):
    """Tests for is_randomized_mac function."""

    def test_empty_mac_returns_false(self):
        """Test that empty MAC address returns False."""
        result = is_randomized_mac("")
        self.assertFalse(result)

    def test_none_mac_returns_false(self):
        """Test that None MAC address returns False."""
        result = is_randomized_mac(None)
        self.assertFalse(result)

    def test_short_mac_returns_false(self):
        """Test that MAC address shorter than 2 chars returns False."""
        result = is_randomized_mac("A")
        self.assertFalse(result)

    def test_universally_administered_mac_returns_false(self):
        """Test that MAC with U/L bit 0 (universal) returns False."""
        # First octet 00 (binary: 0000_0000) - U/L bit = 0
        result = is_randomized_mac("00:11:22:33:44:55")
        self.assertFalse(result)

    def test_universally_administered_even_octet_returns_false(self):
        """Test that MAC with even first octet (U/L bit 0) returns False."""
        # First octet 02 (binary: 0000_0010) - but the & 0x02 checks bit 1
        # 02 & 0x02 = 0x02 (non-zero, True) - this IS randomized!
        # Let's use 00: 00 (binary: 0000_0000) & 0x02 = 0
        result = is_randomized_mac("00:AA:BB:CC:DD:EE")
        self.assertFalse(result)

    def test_locally_administered_mac_returns_true(self):
        """Test that MAC with U/L bit 1 (local) returns True."""
        # First octet 02 (binary: 0000_0010) - U/L bit = 1
        # 0x02 & 0x02 = 0x02 (non-zero, True)
        result = is_randomized_mac("02:11:22:33:44:55")
        self.assertTrue(result)

    def test_locally_administered_other_bits_set(self):
        """Test randomization detection with other bits set."""
        # First octet 0E (binary: 0000_1110) - U/L bit (bit 1) = 1
        # 0x0E & 0x02 = 0x02 (non-zero, True)
        result = is_randomized_mac("0E:AA:BB:CC:DD:EE")
        self.assertTrue(result)

    def test_randomized_with_high_bits_set(self):
        """Test that randomization detection works with high bits set."""
        # First octet FE (binary: 1111_1110) - U/L bit (bit 1) = 1
        # 0xFE & 0x02 = 0x02 (non-zero, True)
        result = is_randomized_mac("FE:11:22:33:44:55")
        self.assertTrue(result)

    def test_randomized_minimum_value(self):
        """Test minimum value that triggers randomization (0x02)."""
        # First octet 02 - exactly the U/L bit
        result = is_randomized_mac("02:00:00:00:00:00")
        self.assertTrue(result)

    def test_non_randomized_with_other_bits(self):
        """Test that non-randomized MAC with other bits set returns False."""
        # First octet 0D (binary: 0000_1101) - U/L bit (bit 1) = 0
        # 0x0D & 0x02 = 0x00 (zero, False)
        result = is_randomized_mac("0D:AA:BB:CC:DD:EE")
        self.assertFalse(result)

    def test_invalid_hex_format_returns_false(self):
        """Test that invalid hex format returns False."""
        result = is_randomized_mac("ZZ:11:22:33:44:55")
        self.assertFalse(result)

    def test_missing_colon_returns_false(self):
        """Test that MAC without colon separator returns False."""
        result = is_randomized_mac("001122334455")
        self.assertFalse(result)

    def test_uppercase_and_lowercase_mixed(self):
        """Test that case doesn't affect detection."""
        # Both should be randomized (0x02 or 0x0E in first octet)
        result_upper = is_randomized_mac("02:AA:BB:CC:DD:EE")
        result_lower = is_randomized_mac("02:aa:bb:cc:dd:ee")
        self.assertEqual(result_upper, result_lower)
        self.assertTrue(result_upper)

    def test_non_hex_first_octet_returns_false(self):
        """Test that non-hex first octet causes parse failure."""
        result = is_randomized_mac("ZZ:11:22:33:44:55")
        self.assertFalse(result)

    def test_only_first_octet_checked(self):
        """Test that only first octet is checked for randomization."""
        # First octet matters, rest don't
        result1 = is_randomized_mac("02:FF:FF:FF:FF:FF")
        result2 = is_randomized_mac("02:00:00:00:00:00")
        self.assertEqual(result1, result2)
        self.assertTrue(result1)


class TestIntegration(unittest.TestCase):
    """Integration tests for oui module functions."""

    def test_load_and_get_vendor(self):
        """Test loading database and then querying vendors."""
        oui_content = """
00-1A-2B (hex)  Apple Inc.
00-50-F2 (hex)  Microsoft
08-00-27 (hex)  Oracle VirtualBox
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(oui_content)
            path = f.name

        try:
            mock_state = {"oui_db": {}}
            with patch("oui.CONFIG", {"oui_path": path}):
                with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                    load_oui_database()

            # Now test get_vendor with the loaded database
            with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                self.assertEqual(get_vendor("00:1A:2B:00:00:00"), "Apple Inc.")
                self.assertEqual(get_vendor("00:50:F2:FF:FF:FF"), "Microsoft")
                self.assertEqual(get_vendor("08:00:27:12:34:56"), "Oracle VirtualBox")
                self.assertEqual(get_vendor("FF:FF:FF:FF:FF:FF"), "Unknown")
        finally:
            os.unlink(path)

    def test_randomized_vs_real_mac_detection(self):
        """Test that randomized and real MACs are correctly identified."""
        # Real (universally administered)
        real_macs = [
            "00:1A:2B:00:00:00",  # Apple OUI
            "00:50:F2:00:00:00",  # Microsoft
            "08:00:27:00:00:00",  # VirtualBox
        ]

        # Randomized (locally administered)
        randomized_macs = [
            "02:1A:2B:00:00:00",  # Local version of Apple OUI
            "06:50:F2:00:00:00",  # Local version of Microsoft
            "0E:00:27:00:00:00",  # Local version of VirtualBox
        ]

        for mac in real_macs:
            with self.subTest(mac=mac):
                self.assertFalse(is_randomized_mac(mac), f"{mac} should not be randomized")

        for mac in randomized_macs:
            with self.subTest(mac=mac):
                self.assertTrue(is_randomized_mac(mac), f"{mac} should be randomized")


if __name__ == "__main__":
    unittest.main()
