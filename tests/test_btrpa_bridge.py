"""
Tests for btrpa_bridge.py module

Comprehensive test coverage for:
  - is_rpa(mac) - Resolvable Private Address detection
  - IRKEntry dataclass with to_dict/from_dict serialization
  - BtrpaBridge._normalize_irk(irk_hex) - IRK normalization
  - BtrpaBridge.add_irk/remove_irk - IRK lifecycle management
  - BtrpaBridge.resolve(mac) - RPA resolution against known IRKs
  - BtrpaLiveScanner properties and get_status()
"""

import sys
import os
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from engines.btrpa_bridge import (
    is_rpa, IRKEntry, BtrpaBridge, BtrpaLiveScanner,
)
from config import DEFAULTS
from config_schema import TypedConfig


def _mock_typed_config(overrides):
    """Return a typed_config callable that merges overrides with DEFAULTS."""
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


# ═══════════════════════════════════════════════════════════════════
#  is_rpa() Tests — Resolvable Private Address Detection
# ═══════════════════════════════════════════════════════════════════

class TestIsRPA(unittest.TestCase):
    """Test is_rpa() function for RPA detection."""

    # Valid RPA tests (bits 7:6 = 01, so first_octet & 0xC0 == 0x40)
    def test_valid_rpa_lower_bound_0x40(self):
        """First octet 0x40 — lowest valid RPA (binary 01000000)."""
        self.assertTrue(is_rpa("40:11:22:33:44:55"))

    def test_valid_rpa_upper_bound_0x7F(self):
        """First octet 0x7F — highest valid RPA (binary 01111111)."""
        self.assertTrue(is_rpa("7F:11:22:33:44:55"))

    def test_valid_rpa_mid_range_0x5A(self):
        """First octet 0x5A — typical RPA (binary 01011010)."""
        self.assertTrue(is_rpa("5A:BB:CC:DD:EE:FF"))

    def test_valid_rpa_all_zeros_rest(self):
        """RPA with zero tail octets."""
        self.assertTrue(is_rpa("40:00:00:00:00:00"))

    def test_valid_rpa_all_ones_rest(self):
        """RPA with all-ones tail octets."""
        self.assertTrue(is_rpa("7F:FF:FF:FF:FF:FF"))

    # Non-RPA tests
    def test_non_rpa_below_range_0x3F(self):
        """First octet 0x3F — just below RPA range (binary 00111111)."""
        self.assertFalse(is_rpa("3F:11:22:33:44:55"))

    def test_non_rpa_above_range_0x80(self):
        """First octet 0x80 — above RPA range, static random (binary 10000000)."""
        self.assertFalse(is_rpa("80:11:22:33:44:55"))

    def test_non_rpa_0xC0_non_resolvable_private(self):
        """First octet 0xC0 — non-resolvable private (binary 11000000)."""
        self.assertFalse(is_rpa("C0:11:22:33:44:55"))

    def test_non_rpa_public_address_0xAA(self):
        """Standard public OUI address."""
        self.assertFalse(is_rpa("AA:BB:CC:DD:EE:FF"))

    def test_non_rpa_all_zeros(self):
        """All zero address."""
        self.assertFalse(is_rpa("00:00:00:00:00:00"))

    def test_non_rpa_broadcast(self):
        """Broadcast address."""
        self.assertFalse(is_rpa("FF:FF:FF:FF:FF:FF"))

    # Format tests
    def test_dash_separated_mac(self):
        """Dash-separated MAC should normalize and detect RPA."""
        self.assertTrue(is_rpa("5A-BB-CC-DD-EE-FF"))

    def test_lowercase_mac(self):
        """Lowercase MAC should work."""
        self.assertTrue(is_rpa("5a:bb:cc:dd:ee:ff"))

    def test_mixed_case_mac(self):
        """Mixed case MAC should work."""
        self.assertTrue(is_rpa("5a:Bb:cC:Dd:eE:fF"))

    def test_empty_string(self):
        """Empty string should return False."""
        self.assertFalse(is_rpa(""))

    def test_malformed_too_short(self):
        """Too few octets."""
        self.assertFalse(is_rpa("5A:BB:CC"))

    def test_malformed_too_long(self):
        """Too many octets."""
        self.assertFalse(is_rpa("5A:BB:CC:DD:EE:FF:00"))

    def test_malformed_non_hex_characters(self):
        """Non-hexadecimal characters."""
        self.assertFalse(is_rpa("ZZ:BB:CC:DD:EE:FF"))

    def test_malformed_no_separator(self):
        """Continuous string without separators."""
        self.assertFalse(is_rpa("5ABBCCDDEEFF"))

    def test_malformed_partial_hex(self):
        """Partial hex conversion failure."""
        self.assertFalse(is_rpa("GG:BB:CC:DD:EE:FF"))

    def test_mixed_separators_dash_colon(self):
        """Mixed separators (colons and dashes) are handled correctly."""
        # Both dashes and colons are replaced, so mixed formats work
        self.assertTrue(is_rpa("5A-BB:CC:DD:EE:FF"))


# ═══════════════════════════════════════════════════════════════════
#  IRKEntry Dataclass Tests
# ═══════════════════════════════════════════════════════════════════

class TestIRKEntry(unittest.TestCase):
    """Test IRKEntry dataclass and serialization."""

    def test_to_dict_full_fields(self):
        """to_dict() should include all fields."""
        e = IRKEntry(
            irk_hex="aabbccdd11223344aabbccdd11223344",
            label="Phone",
            identity_address="11:22:33:44:55:66",
            added_at=1000.0,
            last_resolved=2000.0,
            resolve_count=5,
        )
        d = e.to_dict()
        self.assertEqual(d["irk_hex"], "aabbccdd11223344aabbccdd11223344")
        self.assertEqual(d["label"], "Phone")
        self.assertEqual(d["identity_address"], "11:22:33:44:55:66")
        self.assertEqual(d["added_at"], 1000.0)
        self.assertEqual(d["last_resolved"], 2000.0)
        self.assertEqual(d["resolve_count"], 5)

    def test_to_dict_default_fields(self):
        """to_dict() with default values."""
        e = IRKEntry(irk_hex="aabbccdd11223344aabbccdd11223344")
        d = e.to_dict()
        self.assertEqual(d["label"], "")
        self.assertEqual(d["identity_address"], "")
        self.assertEqual(d["added_at"], 0.0)
        self.assertEqual(d["last_resolved"], 0.0)
        self.assertEqual(d["resolve_count"], 0)

    def test_from_dict_full_fields(self):
        """from_dict() should reconstruct all fields."""
        d = {
            "irk_hex": "11223344aabbccdd11223344aabbccdd",
            "label": "Watch",
            "identity_address": "AA:BB:CC:DD:EE:FF",
            "added_at": 500.0,
            "last_resolved": 600.0,
            "resolve_count": 10,
        }
        e = IRKEntry.from_dict(d)
        self.assertEqual(e.irk_hex, "11223344aabbccdd11223344aabbccdd")
        self.assertEqual(e.label, "Watch")
        self.assertEqual(e.identity_address, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(e.added_at, 500.0)
        self.assertEqual(e.last_resolved, 600.0)
        self.assertEqual(e.resolve_count, 10)

    def test_from_dict_minimal_required(self):
        """from_dict() with only irk_hex (required field)."""
        e = IRKEntry.from_dict({"irk_hex": "abcd1234abcd1234abcd1234abcd1234"})
        self.assertEqual(e.irk_hex, "abcd1234abcd1234abcd1234abcd1234")
        self.assertEqual(e.label, "")
        self.assertEqual(e.identity_address, "")
        self.assertEqual(e.resolve_count, 0)

    def test_from_dict_missing_optional_fields(self):
        """from_dict() should handle missing optional fields gracefully."""
        d = {
            "irk_hex": "deadbeefdeadbeefdeadbeefdeadbeef",
            "label": "Tracker",
            # identity_address, added_at, last_resolved, resolve_count omitted
        }
        e = IRKEntry.from_dict(d)
        self.assertEqual(e.label, "Tracker")
        self.assertEqual(e.identity_address, "")
        self.assertEqual(e.added_at, 0.0)
        self.assertEqual(e.resolve_count, 0)

    def test_round_trip_serialization(self):
        """to_dict() → from_dict() should preserve all data."""
        original = IRKEntry(
            irk_hex="deadbeefdeadbeefdeadbeefdeadbeef",
            label="Tracker",
            identity_address="DE:AD:BE:EF:00:01",
            added_at=1500.0,
            last_resolved=1600.0,
            resolve_count=25,
        )
        restored = IRKEntry.from_dict(original.to_dict())
        self.assertEqual(original.irk_hex, restored.irk_hex)
        self.assertEqual(original.label, restored.label)
        self.assertEqual(original.identity_address, restored.identity_address)
        self.assertEqual(original.added_at, restored.added_at)
        self.assertEqual(original.last_resolved, restored.last_resolved)
        self.assertEqual(original.resolve_count, restored.resolve_count)


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge._normalize_irk() Tests
# ═══════════════════════════════════════════════════════════════════

class TestNormalizeIRK(unittest.TestCase):
    """Test BtrpaBridge._normalize_irk() static method."""

    def test_valid_32_char_hex(self):
        """Valid 32-character lowercase hex string."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.assertEqual(BtrpaBridge._normalize_irk(irk), irk)

    def test_uppercase_normalized_to_lowercase(self):
        """Uppercase hex should be converted to lowercase."""
        irk = "AABBCCDD11223344AABBCCDD11223344"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_colon_separated_hex(self):
        """Colon-separated hex octets should be joined."""
        irk = "aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_dash_separated_hex(self):
        """Dash-separated hex octets should be joined."""
        irk = "aa-bb-cc-dd-11-22-33-44-aa-bb-cc-dd-11-22-33-44"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_0x_prefix_removed(self):
        """0x prefix should be stripped."""
        irk = "0xaabbccdd11223344aabbccdd11223344"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_0x_prefix_with_colons(self):
        """0x prefix with colon-separated octets."""
        irk = "0xaa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_whitespace_trimmed(self):
        """Leading and trailing whitespace should be stripped."""
        irk = "  aabbccdd11223344aabbccdd11223344  "
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_too_short_rejects(self):
        """String shorter than 32 chars should return None."""
        self.assertIsNone(BtrpaBridge._normalize_irk("aabbccdd"))

    def test_too_long_rejects(self):
        """String longer than 32 chars (after cleanup) should return None."""
        self.assertIsNone(BtrpaBridge._normalize_irk("aa" * 17))

    def test_non_hex_characters_rejects(self):
        """Invalid hex characters should return None."""
        irk = "zzbbccdd11223344aabbccdd11223344"
        self.assertIsNone(BtrpaBridge._normalize_irk(irk))

    def test_empty_string_rejects(self):
        """Empty string should return None."""
        self.assertIsNone(BtrpaBridge._normalize_irk(""))

    def test_mixed_separators(self):
        """Mix of colons and dashes should still normalize."""
        irk = "aa:bb-cc:dd-11:22-33:44-aa:bb-cc:dd-11:22-33:44"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")

    def test_partial_separator_removal(self):
        """Only separators and prefix should be removed."""
        irk = "0xaa-bb:cc-dd:11-22:33-44:aa-bb:cc-dd:11-22:33-44"
        result = BtrpaBridge._normalize_irk(irk)
        self.assertEqual(result, "aabbccdd11223344aabbccdd11223344")


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge add_irk/remove_irk Tests
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgeAddRemoveIRK(unittest.TestCase):
    """Test IRK add/remove lifecycle with mocked disk I/O."""

    def setUp(self):
        """Create bridge with mocked I/O and no actual btrpa module."""
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('engines.btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}
            self.bridge._save = MagicMock()

    def test_add_irk_valid(self):
        """add_irk() with valid IRK should succeed."""
        irk = "aabbccdd11223344aabbccdd11223344"
        result = self.bridge.add_irk(irk, label="Phone")
        self.assertTrue(result)
        self.assertIn(irk, self.bridge.irks)
        self.assertEqual(self.bridge.irks[irk].label, "Phone")

    def test_add_irk_calls_save(self):
        """add_irk() should call _save() to persist."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk)
        self.bridge._save.assert_called()

    def test_add_irk_invalid_format_rejects(self):
        """add_irk() with invalid format should return False."""
        result = self.bridge.add_irk("tooshort")
        self.assertFalse(result)
        self.assertEqual(len(self.bridge.irks), 0)

    def test_add_irk_with_label_and_identity(self):
        """add_irk() with label and identity_address."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="MyPhone", identity_address="11:22:33:44:55:66")
        self.assertEqual(self.bridge.irks[irk].label, "MyPhone")
        self.assertEqual(self.bridge.irks[irk].identity_address, "11:22:33:44:55:66")

    def test_add_irk_update_existing_label(self):
        """add_irk() on existing IRK should update label."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        self.bridge.add_irk(irk, label="Phone v2")
        self.assertEqual(self.bridge.irks[irk].label, "Phone v2")

    def test_add_irk_update_existing_identity(self):
        """add_irk() on existing IRK should update identity_address."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        self.bridge.add_irk(irk, identity_address="AA:BB:CC:DD:EE:FF")
        self.assertEqual(self.bridge.irks[irk].identity_address, "AA:BB:CC:DD:EE:FF")
        # Label should be preserved
        self.assertEqual(self.bridge.irks[irk].label, "Phone")

    def test_add_irk_normalizes_format(self):
        """add_irk() should normalize various input formats."""
        irk_colon = "aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        self.bridge.add_irk(irk_colon, label="Test")
        # Should be normalized to lowercase without separators
        self.assertIn("aabbccdd11223344aabbccdd11223344", self.bridge.irks)

    def test_add_irk_with_0x_prefix(self):
        """add_irk() with 0x prefix should be stripped."""
        irk = "0xaabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Prefixed")
        # Stored without prefix
        self.assertIn("aabbccdd11223344aabbccdd11223344", self.bridge.irks)

    def test_remove_irk_existing(self):
        """remove_irk() on existing IRK should succeed."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        result = self.bridge.remove_irk(irk)
        self.assertTrue(result)
        self.assertNotIn(irk, self.bridge.irks)

    def test_remove_irk_nonexistent(self):
        """remove_irk() on non-existent IRK should return False."""
        result = self.bridge.remove_irk("aabbccdd11223344aabbccdd11223344")
        self.assertFalse(result)

    def test_remove_irk_invalid_format(self):
        """remove_irk() with invalid format should return False."""
        result = self.bridge.remove_irk("bad")
        self.assertFalse(result)

    def test_remove_irk_calls_save(self):
        """remove_irk() should call _save() after removal."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk)
        self.bridge._save.reset_mock()
        self.bridge.remove_irk(irk)
        self.bridge._save.assert_called()

    def test_remove_irk_normalizes_format(self):
        """remove_irk() should normalize format like add_irk()."""
        irk_normalized = "aabbccdd11223344aabbccdd11223344"
        irk_with_prefix = "0xaa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        self.bridge.add_irk(irk_normalized)
        # Remove using different format
        result = self.bridge.remove_irk(irk_with_prefix)
        self.assertTrue(result)
        self.assertEqual(len(self.bridge.irks), 0)


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge.resolve() Tests
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgeResolve(unittest.TestCase):
    """Test resolve() RPA resolution against known IRKs."""

    def setUp(self):
        """Create bridge with mocked I/O."""
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('engines.btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}
            self.bridge._save = MagicMock()

    def test_resolve_non_rpa_mac_returns_none(self):
        """resolve() with non-RPA MAC should return None immediately."""
        result = self.bridge.resolve("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_not_available_returns_none(self):
        """resolve() when btrpa module not available should return None."""
        self.bridge.available = False
        result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_available_no_irks_returns_none(self):
        """resolve() with RPA but no IRKs should return None."""
        self.bridge.available = True
        result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_available_no_match_returns_none(self):
        """resolve() with RPA and IRKs but no match should return None."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone")
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=False):
            result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_match_returns_result(self):
        """resolve() with matching IRK should return ResolveResult."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(
            irk_hex=irk, label="Phone",
            identity_address="11:22:33:44:55:66"
        )
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNotNone(result)
        self.assertTrue(result.resolved)
        self.assertEqual(result.mac, "5A:BB:CC:DD:EE:FF")
        self.assertEqual(result.irk_label, "Phone")
        self.assertEqual(result.identity_address, "11:22:33:44:55:66")

    def test_resolve_increments_resolve_count(self):
        """resolve() should increment resolve_count on match."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", resolve_count=0)
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertEqual(self.bridge.irks[irk].resolve_count, 1)

    def test_resolve_updates_last_resolved(self):
        """resolve() should update last_resolved timestamp."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", last_resolved=0.0)
        before = time.time()
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        after = time.time()
        self.assertGreaterEqual(self.bridge.irks[irk].last_resolved, before)
        self.assertLessEqual(self.bridge.irks[irk].last_resolved, after)

    def test_resolve_saves_every_50_resolutions(self):
        """resolve() should call _save() every 50 resolutions."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        # Set resolve_count to 49, so next resolve will be the 50th
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", resolve_count=49)
        self.bridge._save.reset_mock()
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        # Should save after 50th resolution
        self.bridge._save.assert_called_once()

    def test_resolve_does_not_save_every_resolution(self):
        """resolve() should only save on 50-resolution boundary."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", resolve_count=0)
        self.bridge._save.reset_mock()
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        # Should not save for count=1
        self.bridge._save.assert_not_called()

    def test_resolve_tries_all_irks(self):
        """resolve() should try all IRKs until a match."""
        self.bridge.available = True
        irk1 = "aabbccdd11223344aabbccdd11223344"
        irk2 = "11223344aabbccdd11223344aabbccdd"
        self.bridge.irks[irk1] = IRKEntry(irk_hex=irk1, label="Phone")
        self.bridge.irks[irk2] = IRKEntry(irk_hex=irk2, label="Watch")

        resolve_mock = MagicMock(side_effect=[False, True])
        with patch('engines.btrpa_bridge.resolve_rpa', resolve_mock):
            result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")

        self.assertIsNotNone(result)
        self.assertEqual(result.irk_label, "Watch")


# ═══════════════════════════════════════════════════════════════════
#  BtrpaLiveScanner Properties and Status Tests
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaLiveScannerStatus(unittest.TestCase):
    """Test BtrpaLiveScanner properties and status reporting."""

    def setUp(self):
        """Create scanner instance with typed_config mocked."""
        with patch('engines.btrpa_bridge.typed_config', _mock_typed_config({'btrpa_gui_port': 8089, 'btrpa_gui_host': '0.0.0.0'})):
            self.scanner = BtrpaLiveScanner()

    def test_running_false_by_default(self):
        """Scanner should not be running by default."""
        self.assertFalse(self.scanner.running)

    def test_gui_url_default_port(self):
        """gui_url should use default port 8089."""
        self.assertEqual(self.scanner.gui_url, "http://127.0.0.1:8089")

    def test_gui_url_with_custom_port(self):
        """gui_url should reflect custom port."""
        self.scanner._gui_port = 9090
        self.assertEqual(self.scanner.gui_url, "http://127.0.0.1:9090")

    def test_gui_url_with_custom_host(self):
        """gui_url should reflect custom host."""
        self.scanner._gui_host = "192.168.1.100"
        self.assertEqual(self.scanner.gui_url, "http://192.168.1.100:8089")

    def test_gui_url_converts_0_0_0_0_to_localhost(self):
        """gui_url should convert 0.0.0.0 to 127.0.0.1."""
        self.scanner._gui_host = "0.0.0.0"
        self.assertEqual(self.scanner.gui_url, "http://127.0.0.1:8089")

    def test_get_status_not_running(self):
        """get_status() when not running should show inactive state."""
        status = self.scanner.get_status()
        self.assertFalse(status["running"])
        self.assertIsNone(status["gui_url"])
        self.assertIsNone(status["pid"])
        self.assertEqual(status["devices_ingested"], 0)

    def test_get_status_includes_required_fields(self):
        """get_status() should include all expected fields."""
        status = self.scanner.get_status()
        self.assertIn("running", status)
        self.assertIn("gui_url", status)
        self.assertIn("gui_port", status)
        self.assertIn("pid", status)
        self.assertIn("devices_ingested", status)
        self.assertIn("last_ingest", status)
        self.assertIn("uptime", status)
        self.assertIn("log_file", status)

    def test_get_devices_empty_by_default(self):
        """get_devices() should return empty list by default."""
        devices = self.scanner.get_devices()
        self.assertEqual(devices, [])

    def test_get_devices_returns_cached_devices(self):
        """get_devices() should return all cached devices."""
        self.scanner._devices = {
            "5A:BB:CC:DD:EE:FF": {"address": "5A:BB:CC:DD:EE:FF", "rssi": -65},
            "AA:BB:CC:DD:EE:FF": {"address": "AA:BB:CC:DD:EE:FF", "rssi": -70},
        }
        devices = self.scanner.get_devices()
        self.assertEqual(len(devices), 2)
        addresses = {d["address"] for d in devices}
        self.assertEqual(addresses, {"5A:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF"})

    def test_gui_port_from_config(self):
        """Scanner should read gui_port from typed_config."""
        with patch('engines.btrpa_bridge.typed_config', _mock_typed_config({'btrpa_gui_port': 9999, 'btrpa_gui_host': '0.0.0.0'})):
            scanner = BtrpaLiveScanner()
            self.assertEqual(scanner._gui_port, 9999)

    def test_gui_host_from_config(self):
        """Scanner should read gui_host from typed_config."""
        with patch('engines.btrpa_bridge.typed_config', _mock_typed_config({'btrpa_gui_port': 8089, 'btrpa_gui_host': '192.168.1.1'})):
            scanner = BtrpaLiveScanner()
            self.assertEqual(scanner._gui_host, '192.168.1.1')

    def test_get_status_uptime_increases(self):
        """uptime in get_status() should reflect elapsed time."""
        self.scanner._start_time = time.time() - 5.0
        status = self.scanner.get_status()
        self.assertGreaterEqual(status["uptime"], 4.0)


if __name__ == '__main__':
    unittest.main()
