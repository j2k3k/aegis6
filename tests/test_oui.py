import os, tempfile, unittest
from unittest.mock import patch, MagicMock

from oui import load_oui_database, get_vendor, is_randomized_mac


class TestLoadOuiDatabase(unittest.TestCase):
    def test_file_not_found(self):
        mock_state = {"oui_db": {}}
        with patch("oui.CONFIG", {"oui_path": "/nonexistent/oui.txt"}):
            with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                load_oui_database()
                self.assertEqual(len(mock_state["oui_db"]), 0)

    def test_valid_file_parsing(self):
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

            self.assertEqual(len(mock_state["oui_db"]), 4)
            self.assertIn("00:00:00", mock_state["oui_db"])
            self.assertEqual(mock_state["oui_db"]["AA:BB:CC"], "Apple Inc.")
        finally:
            os.unlink(path)

    def test_malformed_lines_skipped(self):
        oui_content = """
00-00-00 (hex)  Xerox
This is a bad line
AA-BB-CC (hex)  Apple Inc.
Bad line 2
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

            self.assertEqual(len(mock_state["oui_db"]), 3)
            self.assertIn("00:00:00", mock_state["oui_db"])
        finally:
            os.unlink(path)

    def test_hex_format_normalization(self):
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

            self.assertIn("12:34:56", mock_state["oui_db"])
            self.assertIn("AB:CD:EF", mock_state["oui_db"])
            self.assertNotIn("12-34-56", mock_state["oui_db"])
        finally:
            os.unlink(path)

    def test_case_normalization(self):
        oui_content = """
aa-bb-cc (hex)  Vendor Mixed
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

            self.assertIn("AA:BB:CC", mock_state["oui_db"])
            self.assertIn("12:34:56", mock_state["oui_db"])
        finally:
            os.unlink(path)

    def test_whitespace_stripping(self):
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

            self.assertEqual(mock_state["oui_db"]["00:00:00"], "Vendor With Spaces")
        finally:
            os.unlink(path)

    def test_empty_file(self):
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
    def test_empty_or_none_mac(self):
        for mac, expected in [("", "Unknown"), (None, "Unknown")]:
            with self.subTest(mac=mac):
                with patch("oui.state", MagicMock(oui_db={})):
                    result = get_vendor(mac)
                    self.assertEqual(result, expected)

    def test_known_prefix_returns_vendor(self):
        mock_oui_db = {
            "AA:BB:CC": "Apple Inc.",
            "00:00:00": "Xerox",
            "12:34:56": "Intel Corp"
        }
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("AA:BB:CC:DD:EE:FF")
            self.assertEqual(result, "Apple Inc.")

    def test_unknown_prefix_returns_unknown(self):
        mock_oui_db = {"AA:BB:CC": "Apple Inc."}
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("FF:FF:FF:DD:EE:FF")
            self.assertEqual(result, "Unknown")

    def test_case_insensitive_lookup(self):
        mock_oui_db = {"AA:BB:CC": "Apple Inc."}
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("aa:bb:cc:dd:ee:ff")
            self.assertEqual(result, "Apple Inc.")

    def test_short_mac_still_works(self):
        mock_oui_db = {"AA:BB:CC": "Apple Inc."}
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("AA:BB")
            self.assertEqual(result, "Unknown")

    def test_full_mac_extracts_prefix(self):
        mock_oui_db = {"12:34:56": "Some Vendor"}
        with patch("oui.state", MagicMock(oui_db=mock_oui_db)):
            result = get_vendor("12:34:56:78:9A:BC")
            self.assertEqual(result, "Some Vendor")


class TestIsRandomizedMac(unittest.TestCase):
    def test_invalid_mac_formats(self):
        for mac, expected in [("", False), (None, False), ("A", False)]:
            with self.subTest(mac=mac):
                result = is_randomized_mac(mac)
                self.assertEqual(result, expected)

    def test_randomized_detection(self):
        cases = [
            ("00:11:22:33:44:55", False),
            ("00:AA:BB:CC:DD:EE", False),
            ("02:11:22:33:44:55", True),
            ("0E:AA:BB:CC:DD:EE", True),
            ("FE:11:22:33:44:55", True),
            ("02:00:00:00:00:00", True),
            ("0D:AA:BB:CC:DD:EE", False),
        ]
        for mac, expected in cases:
            with self.subTest(mac=mac):
                result = is_randomized_mac(mac)
                self.assertEqual(result, expected)

    def test_invalid_hex_format_returns_false(self):
        result = is_randomized_mac("ZZ:11:22:33:44:55")
        self.assertFalse(result)

    def test_missing_colon_returns_false(self):
        result = is_randomized_mac("001122334455")
        self.assertFalse(result)

    def test_case_doesn_not_affect_detection(self):
        result_upper = is_randomized_mac("02:AA:BB:CC:DD:EE")
        result_lower = is_randomized_mac("02:aa:bb:cc:dd:ee")
        self.assertEqual(result_upper, result_lower)
        self.assertTrue(result_upper)

    def test_only_first_octet_checked(self):
        result1 = is_randomized_mac("02:FF:FF:FF:FF:FF")
        result2 = is_randomized_mac("02:00:00:00:00:00")
        self.assertEqual(result1, result2)
        self.assertTrue(result1)


class TestIntegration(unittest.TestCase):
    def test_load_and_get_vendor(self):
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

            with patch("oui.state", MagicMock(oui_db=mock_state["oui_db"])):
                self.assertEqual(get_vendor("00:1A:2B:00:00:00"), "Apple Inc.")
                self.assertEqual(get_vendor("00:50:F2:FF:FF:FF"), "Microsoft")
                self.assertEqual(get_vendor("FF:FF:FF:FF:FF:FF"), "Unknown")
        finally:
            os.unlink(path)

    def test_randomized_vs_real_mac_detection(self):
        real_macs = [
            "00:1A:2B:00:00:00",
            "00:50:F2:00:00:00",
            "08:00:27:00:00:00",
        ]

        randomized_macs = [
            "02:1A:2B:00:00:00",
            "06:50:F2:00:00:00",
            "0E:00:27:00:00:00",
        ]

        for mac in real_macs:
            with self.subTest(mac=mac):
                self.assertFalse(is_randomized_mac(mac))

        for mac in randomized_macs:
            with self.subTest(mac=mac):
                self.assertTrue(is_randomized_mac(mac))


if __name__ == "__main__":
    unittest.main()
