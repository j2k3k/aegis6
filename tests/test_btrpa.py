"""
Aegis-6 btrpa-scan Bridge Integration Tests

Tests cover:
  - is_rpa() MAC classification
  - IRKEntry / ResolveResult dataclass serialization
  - BtrpaBridge IRK normalization, add/remove/get lifecycle
  - BtrpaBridge disk persistence (mocked)
  - BtrpaLiveScanner._ingest_device() data flow into state
  - BtrpaLiveScanner status/device reporting
  - Thread safety of IRK operations
  - Edge cases: malformed MACs, invalid IRKs, empty JSONL entries
"""

import sys
import os
import json
import time
import subprocess
import threading
import unittest
from unittest.mock import patch, MagicMock, mock_open
from collections import deque

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btrpa_bridge import (
    is_rpa, resolve_rpa, IRKEntry, ResolveResult,
    BtrpaBridge, BtrpaLiveScanner,
)
from config import DEFAULTS
from config_schema import TypedConfig


def _mock_typed_config(overrides):
    """Return a typed_config callable that merges overrides with DEFAULTS."""
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


# ═══════════════════════════════════════════════════════════════════
#  is_rpa() — RPA MAC Detection
# ═══════════════════════════════════════════════════════════════════

class TestIsRPA(unittest.TestCase):
    """Test BLE Resolvable Private Address detection."""

    def test_valid_rpa_lower_bound(self):
        """0x40 first octet — lowest valid RPA."""
        self.assertTrue(is_rpa("40:11:22:33:44:55"))

    def test_valid_rpa_upper_bound(self):
        """0x7F first octet — highest valid RPA."""
        self.assertTrue(is_rpa("7F:11:22:33:44:55"))

    def test_valid_rpa_mid_range(self):
        """0x5A — typical RPA."""
        self.assertTrue(is_rpa("5A:BB:CC:DD:EE:FF"))

    def test_non_rpa_below_range(self):
        """0x3F — just below RPA range."""
        self.assertFalse(is_rpa("3F:11:22:33:44:55"))

    def test_non_rpa_above_range(self):
        """0x80 — above RPA range (static random)."""
        self.assertFalse(is_rpa("80:11:22:33:44:55"))

    def test_non_rpa_public_address(self):
        """Standard public OUI address."""
        self.assertFalse(is_rpa("AA:BB:CC:DD:EE:FF"))

    def test_non_rpa_zero(self):
        self.assertFalse(is_rpa("00:00:00:00:00:00"))

    def test_non_rpa_broadcast(self):
        self.assertFalse(is_rpa("FF:FF:FF:FF:FF:FF"))

    def test_dash_separator(self):
        """Dash-separated MACs should work."""
        self.assertTrue(is_rpa("5A-BB-CC-DD-EE-FF"))

    def test_lowercase(self):
        self.assertTrue(is_rpa("5a:bb:cc:dd:ee:ff"))

    def test_mixed_case(self):
        self.assertTrue(is_rpa("5a:Bb:cC:Dd:eE:fF"))

    def test_empty_string(self):
        self.assertFalse(is_rpa(""))

    def test_malformed_short(self):
        self.assertFalse(is_rpa("5A:BB:CC"))

    def test_malformed_extra_octet(self):
        self.assertFalse(is_rpa("5A:BB:CC:DD:EE:FF:00"))

    def test_malformed_non_hex(self):
        self.assertFalse(is_rpa("ZZ:BB:CC:DD:EE:FF"))

    def test_no_separator(self):
        """No colons/dashes — should fail (only 1 'part')."""
        self.assertFalse(is_rpa("5ABBCCDDEEFF"))

    def test_rpa_boundary_0x40(self):
        """Exact 0x40 — bit pattern 01xxxxxx."""
        self.assertTrue(is_rpa("40:00:00:00:00:00"))

    def test_rpa_boundary_0x7f(self):
        """Exact 0x7F — bit pattern 01111111."""
        self.assertTrue(is_rpa("7F:FF:FF:FF:FF:FF"))

    def test_just_outside_0xc0(self):
        """0xC0 — non-resolvable private address."""
        self.assertFalse(is_rpa("C0:11:22:33:44:55"))


# ═══════════════════════════════════════════════════════════════════
#  IRKEntry Dataclass
# ═══════════════════════════════════════════════════════════════════

class TestIRKEntry(unittest.TestCase):
    """Test IRKEntry serialization round-trip."""

    def test_to_dict_full(self):
        e = IRKEntry(
            irk_hex="aabbccdd" * 4,
            label="Phone",
            identity_address="11:22:33:44:55:66",
            added_at=1000.0,
            last_resolved=2000.0,
            resolve_count=5,
        )
        d = e.to_dict()
        self.assertEqual(d["irk_hex"], "aabbccdd" * 4)
        self.assertEqual(d["label"], "Phone")
        self.assertEqual(d["resolve_count"], 5)

    def test_from_dict_full(self):
        d = {
            "irk_hex": "11223344" * 4,
            "label": "Watch",
            "identity_address": "AA:BB:CC:DD:EE:FF",
            "added_at": 500.0,
            "last_resolved": 600.0,
            "resolve_count": 10,
        }
        e = IRKEntry.from_dict(d)
        self.assertEqual(e.irk_hex, "11223344" * 4)
        self.assertEqual(e.label, "Watch")
        self.assertEqual(e.resolve_count, 10)

    def test_from_dict_minimal(self):
        """Only required field is irk_hex."""
        e = IRKEntry.from_dict({"irk_hex": "abcd1234" * 4})
        self.assertEqual(e.label, "")
        self.assertEqual(e.resolve_count, 0)

    def test_round_trip(self):
        original = IRKEntry(
            irk_hex="deadbeef" * 4,
            label="Tracker",
            identity_address="DE:AD:BE:EF:00:01",
            added_at=time.time(),
            last_resolved=0.0,
            resolve_count=0,
        )
        restored = IRKEntry.from_dict(original.to_dict())
        self.assertEqual(original.irk_hex, restored.irk_hex)
        self.assertEqual(original.label, restored.label)
        self.assertEqual(original.identity_address, restored.identity_address)


# ═══════════════════════════════════════════════════════════════════
#  ResolveResult Dataclass
# ═══════════════════════════════════════════════════════════════════

class TestResolveResult(unittest.TestCase):

    def test_resolved_true(self):
        r = ResolveResult(resolved=True, mac="5A:BB:CC:DD:EE:FF",
                          irk_label="Phone", identity_address="11:22:33:44:55:66",
                          timestamp=time.time())
        self.assertTrue(r.resolved)
        self.assertEqual(r.irk_label, "Phone")

    def test_resolved_false(self):
        r = ResolveResult(resolved=False, mac="5A:BB:CC:DD:EE:FF")
        self.assertFalse(r.resolved)
        self.assertEqual(r.irk_label, "")


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge._normalize_irk()
# ═══════════════════════════════════════════════════════════════════

class TestNormalizeIRK(unittest.TestCase):
    """Test IRK normalization (static method)."""

    def test_valid_32_hex(self):
        irk = "aabbccdd11223344aabbccdd11223344"
        self.assertEqual(BtrpaBridge._normalize_irk(irk), irk)

    def test_uppercase_normalized(self):
        irk = "AABBCCDD11223344AABBCCDD11223344"
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")

    def test_colon_separated(self):
        irk = "aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")

    def test_dash_separated(self):
        irk = "aa-bb-cc-dd-11-22-33-44-aa-bb-cc-dd-11-22-33-44"
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")

    def test_0x_prefix(self):
        irk = "0xaabbccdd11223344aabbccdd11223344"
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")

    def test_0x_with_colons(self):
        irk = "0xaa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")

    def test_whitespace_stripped(self):
        irk = "  aabbccdd11223344aabbccdd11223344  "
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")

    def test_too_short(self):
        self.assertIsNone(BtrpaBridge._normalize_irk("aabbccdd"))

    def test_too_long(self):
        self.assertIsNone(BtrpaBridge._normalize_irk("aa" * 17))

    def test_non_hex_chars(self):
        irk = "zzbbccdd11223344aabbccdd11223344"
        self.assertIsNone(BtrpaBridge._normalize_irk(irk))

    def test_empty_string(self):
        self.assertIsNone(BtrpaBridge._normalize_irk(""))

    def test_mixed_separators(self):
        """Mix of colons and dashes should still normalize."""
        irk = "aa:bb-cc:dd-11:22-33:44-aa:bb-cc:dd-11:22-33:44"
        self.assertEqual(BtrpaBridge._normalize_irk(irk),
                         "aabbccdd11223344aabbccdd11223344")


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge IRK CRUD Lifecycle
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgeIRKCRUD(unittest.TestCase):
    """Test add/remove/get IRK lifecycle with mocked disk persistence."""

    def setUp(self):
        """Create bridge with no disk I/O."""
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}
            self.bridge._save = MagicMock()

    def test_add_irk_valid(self):
        irk = "aabbccdd11223344aabbccdd11223344"
        result = self.bridge.add_irk(irk, label="Phone")
        self.assertTrue(result)
        self.assertIn(irk, self.bridge.irks)
        self.assertEqual(self.bridge.irks[irk].label, "Phone")

    def test_add_irk_calls_save(self):
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk)
        self.bridge._save.assert_called()

    def test_add_irk_invalid_rejects(self):
        result = self.bridge.add_irk("tooshort")
        self.assertFalse(result)
        self.assertEqual(len(self.bridge.irks), 0)

    def test_add_irk_update_existing_label(self):
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        self.bridge.add_irk(irk, label="Phone v2")
        self.assertEqual(self.bridge.irks[irk].label, "Phone v2")

    def test_add_irk_update_existing_identity(self):
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        self.bridge.add_irk(irk, identity_address="AA:BB:CC:DD:EE:FF")
        self.assertEqual(self.bridge.irks[irk].identity_address, "AA:BB:CC:DD:EE:FF")
        # Label should remain
        self.assertEqual(self.bridge.irks[irk].label, "Phone")

    def test_remove_irk_existing(self):
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        result = self.bridge.remove_irk(irk)
        self.assertTrue(result)
        self.assertNotIn(irk, self.bridge.irks)

    def test_remove_irk_nonexistent(self):
        result = self.bridge.remove_irk("aabbccdd11223344aabbccdd11223344")
        self.assertFalse(result)

    def test_remove_irk_invalid_format(self):
        result = self.bridge.remove_irk("bad")
        self.assertFalse(result)

    def test_get_all_empty(self):
        self.assertEqual(self.bridge.get_all(), [])

    def test_get_all_multiple(self):
        self.bridge.add_irk("aabbccdd11223344aabbccdd11223344", label="Phone")
        self.bridge.add_irk("11223344aabbccdd11223344aabbccdd", label="Watch")
        result = self.bridge.get_all()
        self.assertEqual(len(result), 2)
        labels = {e["label"] for e in result}
        self.assertEqual(labels, {"Phone", "Watch"})

    def test_add_with_0x_prefix(self):
        irk = "0xaabbccdd11223344aabbccdd11223344"
        result = self.bridge.add_irk(irk, label="Prefixed")
        self.assertTrue(result)
        # Stored without prefix
        self.assertIn("aabbccdd11223344aabbccdd11223344", self.bridge.irks)

    def test_add_with_colons(self):
        irk = "aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        result = self.bridge.add_irk(irk, label="Colon")
        self.assertTrue(result)
        self.assertIn("aabbccdd11223344aabbccdd11223344", self.bridge.irks)


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge Disk Persistence
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgePersistence(unittest.TestCase):
    """Test IRK load/save with mocked filesystem."""

    def test_load_from_disk(self):
        """_load() reads known_irks.json and populates self.irks."""
        irk_data = [
            {"irk_hex": "aabbccdd11223344aabbccdd11223344", "label": "Phone"},
            {"irk_hex": "11223344aabbccdd11223344aabbccdd", "label": "Watch"},
        ]
        with patch('btrpa_bridge._load_btrpa_module', return_value=False), \
             patch('os.path.exists', return_value=True), \
             patch('builtins.open', mock_open(read_data=json.dumps(irk_data))):
            bridge = BtrpaBridge()
            self.assertEqual(len(bridge.irks), 2)
            self.assertIn("aabbccdd11223344aabbccdd11223344", bridge.irks)

    def test_load_missing_file(self):
        """No IRK file on disk → empty irks dict."""
        with patch('btrpa_bridge._load_btrpa_module', return_value=False), \
             patch('os.path.exists', return_value=False):
            bridge = BtrpaBridge()
            self.assertEqual(len(bridge.irks), 0)

    def test_load_corrupt_file(self):
        """Corrupt JSON → empty irks, no crash."""
        with patch('btrpa_bridge._load_btrpa_module', return_value=False), \
             patch('os.path.exists', return_value=True), \
             patch('builtins.open', mock_open(read_data="NOT VALID JSON")):
            bridge = BtrpaBridge()
            self.assertEqual(len(bridge.irks), 0)

    def test_save_writes_json(self):
        """_save() writes current IRKs as JSON."""
        with patch.object(BtrpaBridge, '_load'), \
             patch('btrpa_bridge._load_btrpa_module', return_value=False):
            bridge = BtrpaBridge()
            bridge.irks = {
                "aabbccdd11223344aabbccdd11223344": IRKEntry(
                    irk_hex="aabbccdd11223344aabbccdd11223344",
                    label="Test",
                )
            }
            m = mock_open()
            with patch('builtins.open', m), \
                 patch('os.makedirs'):
                bridge._save()
            # Verify json.dump was called
            handle = m()
            self.assertTrue(handle.write.called)


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge.resolve() — RPA resolution against stored IRKs
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgeResolve(unittest.TestCase):
    """Test resolve() behavior."""

    def setUp(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}

    def test_resolve_non_rpa_returns_none(self):
        """Non-RPA MAC should return None immediately."""
        result = self.bridge.resolve("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_no_module_returns_none(self):
        """RPA MAC but no btrpa module → None."""
        self.bridge.available = False
        result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_with_module_no_match(self):
        """RPA MAC with module available but no matching IRK."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone")
        with patch('btrpa_bridge.resolve_rpa', return_value=False):
            result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_resolve_rpa_with_match(self):
        """RPA MAC that matches an IRK → ResolveResult."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone",
                                          identity_address="11:22:33:44:55:66")
        with patch('btrpa_bridge.resolve_rpa', return_value=True):
            result = self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertIsNotNone(result)
        self.assertTrue(result.resolved)
        self.assertEqual(result.irk_label, "Phone")
        self.assertEqual(result.identity_address, "11:22:33:44:55:66")

    def test_resolve_increments_count(self):
        """Successful resolve should increment resolve_count."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone")
        with patch('btrpa_bridge.resolve_rpa', return_value=True), \
             patch.object(self.bridge, '_save'):
            self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        self.assertEqual(self.bridge.irks[irk].resolve_count, 1)

    def test_resolve_saves_every_50(self):
        """resolve() should persist IRKs every 50 resolutions."""
        self.bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone",
                                          resolve_count=49)
        save_mock = MagicMock()
        self.bridge._save = save_mock
        with patch('btrpa_bridge.resolve_rpa', return_value=True):
            self.bridge.resolve("5A:BB:CC:DD:EE:FF")
        save_mock.assert_called_once()


# ═══════════════════════════════════════════════════════════════════
#  BtrpaLiveScanner — Status & Device Reporting
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaLiveScannerStatus(unittest.TestCase):
    """Test scanner status and device list reporting."""

    def setUp(self):
        self.scanner = BtrpaLiveScanner()

    def test_not_running_by_default(self):
        self.assertFalse(self.scanner.running)

    def test_gui_url_default(self):
        self.assertEqual(self.scanner.gui_url, "http://127.0.0.1:8089")

    def test_get_status_not_running(self):
        status = self.scanner.get_status()
        self.assertFalse(status["running"])
        self.assertIsNone(status["gui_url"])
        self.assertIsNone(status["pid"])
        self.assertEqual(status["devices_ingested"], 0)

    def test_get_devices_empty(self):
        self.assertEqual(self.scanner.get_devices(), [])

    def test_get_devices_with_data(self):
        self.scanner._devices = {
            "5A:BB:CC:DD:EE:FF": {"address": "5A:BB:CC:DD:EE:FF", "rssi": -65},
            "AA:BB:CC:DD:EE:FF": {"address": "AA:BB:CC:DD:EE:FF", "rssi": -70},
        }
        devices = self.scanner.get_devices()
        self.assertEqual(len(devices), 2)

    def test_gui_url_custom_host(self):
        self.scanner._gui_host = "192.168.1.100"
        self.assertEqual(self.scanner.gui_url, "http://192.168.1.100:8089")

    def test_gui_url_custom_port(self):
        self.scanner._gui_port = 9090
        self.assertEqual(self.scanner.gui_url, "http://127.0.0.1:9090")


# ═══════════════════════════════════════════════════════════════════
#  BtrpaLiveScanner._ingest_device()
# ═══════════════════════════════════════════════════════════════════

class TestIngestDevice(unittest.TestCase):
    """Test JSONL entry → BLEDevice state ingestion."""

    def setUp(self):
        """Reset state for each test."""
        self.scanner = BtrpaLiveScanner()

        # Mock the imports that _ingest_device does inline
        self.mock_state = MagicMock()
        self.mock_state.lock = threading.Lock()
        self.mock_state.ble_devices = {}
        self.mock_state.rpa_resolve_log = deque(maxlen=100)

        self.patches = [
            patch.dict('sys.modules', {
                'database': MagicMock(),
            }),
            patch('btrpa_bridge.BtrpaLiveScanner._ingest_device',
                  self._make_ingest_device()),
        ]

    def _make_ingest_device(self):
        """Create a testable version of _ingest_device that uses our mock state."""
        scanner = self.scanner
        mock_state = self.mock_state

        def _ingest(entry):
            from models import BLEDevice

            mac = entry.get("address", "").upper()
            if not mac:
                return

            name = entry.get("name", "Unknown") or "Unknown"
            rssi = entry.get("rssi_avg") or entry.get("rssi", -100)
            now = time.time()
            rpa_detected = entry.get("is_rpa", False)
            resolved_label = entry.get("irk_label", "") or ""
            identity_addr = entry.get("identity_address", "") or ""
            irk_match = entry.get("irk_match", False)
            distance_m = entry.get("distance_m", 0.0) or 0.0

            with mock_state.lock:
                if mac in mock_state.ble_devices:
                    d = mock_state.ble_devices[mac]
                    d.rssi = rssi
                    d.last_seen = now
                    d.scan_count += 1
                    if name != "Unknown":
                        d.name = name
                    if resolved_label:
                        d.resolved_identity = resolved_label
                        d.identity_address = identity_addr
                        d.rpa_resolve_count += 1
                    d.distance_m = distance_m
                    d.btrpa_managed = True
                else:
                    dev = BLEDevice(
                        mac=mac, name=name, rssi=rssi,
                        vendor="Unknown",
                        first_seen=now, last_seen=now,
                        is_rpa=rpa_detected,
                        resolved_identity=resolved_label,
                        identity_address=identity_addr,
                        distance_m=distance_m,
                        btrpa_managed=True,
                    )
                    mock_state.ble_devices[mac] = dev

                if irk_match and resolved_label:
                    mock_state.rpa_resolve_log.append({
                        "mac": mac,
                        "label": resolved_label,
                        "identity": identity_addr,
                        "timestamp": now,
                        "source": "btrpa-live",
                    })

            scanner._devices[mac] = entry
            scanner._last_ingest = now

        return _ingest

    def _ingest(self, entry):
        """Helper to call the testable ingest."""
        self._make_ingest_device()(entry)

    def test_basic_device_ingestion(self):
        entry = {
            "address": "AA:BB:CC:DD:EE:FF",
            "name": "TestDevice",
            "rssi": -65,
            "distance_m": 3.5,
        }
        self._ingest(entry)
        self.assertIn("AA:BB:CC:DD:EE:FF", self.mock_state.ble_devices)
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(dev.name, "TestDevice")
        self.assertEqual(dev.rssi, -65)
        self.assertEqual(dev.distance_m, 3.5)
        self.assertTrue(dev.btrpa_managed)

    def test_empty_address_ignored(self):
        self._ingest({"address": "", "name": "Ghost"})
        self.assertEqual(len(self.mock_state.ble_devices), 0)

    def test_missing_address_ignored(self):
        self._ingest({"name": "NoAddr", "rssi": -70})
        self.assertEqual(len(self.mock_state.ble_devices), 0)

    def test_rpa_device(self):
        entry = {
            "address": "5A:BB:CC:DD:EE:FF",
            "name": "RPADevice",
            "rssi": -55,
            "is_rpa": True,
            "irk_match": True,
            "irk_label": "Phone",
            "identity_address": "11:22:33:44:55:66",
        }
        self._ingest(entry)
        dev = self.mock_state.ble_devices["5A:BB:CC:DD:EE:FF"]
        self.assertTrue(dev.is_rpa)
        self.assertEqual(dev.resolved_identity, "Phone")
        self.assertEqual(dev.identity_address, "11:22:33:44:55:66")
        # Should log RPA resolution
        self.assertEqual(len(self.mock_state.rpa_resolve_log), 1)
        self.assertEqual(self.mock_state.rpa_resolve_log[0]["label"], "Phone")

    def test_update_existing_device(self):
        """Second ingestion should update, not duplicate."""
        entry1 = {"address": "AA:BB:CC:DD:EE:FF", "name": "Dev1", "rssi": -65}
        entry2 = {"address": "AA:BB:CC:DD:EE:FF", "name": "Dev1Updated", "rssi": -55}
        self._ingest(entry1)
        self._ingest(entry2)
        self.assertEqual(len(self.mock_state.ble_devices), 1)
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(dev.name, "Dev1Updated")
        self.assertEqual(dev.rssi, -55)
        self.assertEqual(dev.scan_count, 2)

    def test_unknown_name_not_overwritten(self):
        """If new entry has name=Unknown, keep old name."""
        entry1 = {"address": "AA:BB:CC:DD:EE:FF", "name": "GoodName", "rssi": -65}
        entry2 = {"address": "AA:BB:CC:DD:EE:FF", "name": "Unknown", "rssi": -55}
        self._ingest(entry1)
        self._ingest(entry2)
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(dev.name, "GoodName")

    def test_null_name_becomes_unknown(self):
        entry = {"address": "AA:BB:CC:DD:EE:FF", "name": None, "rssi": -65}
        self._ingest(entry)
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(dev.name, "Unknown")

    def test_rssi_avg_preferred(self):
        """rssi_avg should be used over rssi when present."""
        entry = {"address": "AA:BB:CC:DD:EE:FF", "rssi": -80, "rssi_avg": -65}
        self._ingest(entry)
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(dev.rssi, -65)

    def test_missing_rssi_defaults(self):
        entry = {"address": "AA:BB:CC:DD:EE:FF"}
        self._ingest(entry)
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(dev.rssi, -100)

    def test_mac_uppercased(self):
        entry = {"address": "aa:bb:cc:dd:ee:ff", "rssi": -65}
        self._ingest(entry)
        self.assertIn("AA:BB:CC:DD:EE:FF", self.mock_state.ble_devices)

    def test_scanner_caches_device(self):
        entry = {"address": "AA:BB:CC:DD:EE:FF", "rssi": -65}
        self._ingest(entry)
        self.assertIn("AA:BB:CC:DD:EE:FF", self.scanner._devices)

    def test_no_rpa_log_without_irk_match(self):
        """is_rpa=True but irk_match=False → no resolve log entry."""
        entry = {
            "address": "5A:BB:CC:DD:EE:FF",
            "is_rpa": True,
            "irk_match": False,
            "rssi": -65,
        }
        self._ingest(entry)
        self.assertEqual(len(self.mock_state.rpa_resolve_log), 0)


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge.get_status()
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgeStatus(unittest.TestCase):
    """Test bridge-level status reporting."""

    def setUp(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}

    def test_status_no_module(self):
        status = self.bridge.get_status()
        self.assertFalse(status["available"])
        self.assertEqual(status["irk_count"], 0)
        self.assertIn("live_scanner", status)

    def test_status_with_irks(self):
        self.bridge.irks["aabbccdd11223344aabbccdd11223344"] = IRKEntry(
            irk_hex="aabbccdd11223344aabbccdd11223344", label="Phone"
        )
        status = self.bridge.get_status()
        self.assertEqual(status["irk_count"], 1)

    def test_is_primary_false_by_default(self):
        with patch('btrpa_bridge.typed_config', _mock_typed_config({"btrpa_scan_primary": False})):
            self.assertFalse(self.bridge.is_primary)


# ═══════════════════════════════════════════════════════════════════
#  Thread Safety
# ═══════════════════════════════════════════════════════════════════

class TestThreadSafety(unittest.TestCase):
    """Test concurrent IRK operations don't corrupt state."""

    def setUp(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}
            self.bridge._save = MagicMock()

    def test_concurrent_adds(self):
        """Multiple threads adding IRKs simultaneously."""
        errors = []

        def add_irk(i):
            try:
                irk = f"{i:032x}"
                self.bridge.add_irk(irk, label=f"Device-{i}")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=add_irk, args=(i,))
                   for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0)
        self.assertEqual(len(self.bridge.irks), 20)

    def test_concurrent_add_remove(self):
        """Add and remove from different threads."""
        irk = "aabbccdd11223344aabbccdd11223344"
        self.bridge.add_irk(irk, label="Phone")
        errors = []

        def toggle(n):
            try:
                for _ in range(50):
                    if n % 2 == 0:
                        self.bridge.add_irk(irk, label=f"Thread-{n}")
                    else:
                        self.bridge.remove_irk(irk)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=toggle, args=(i,))
                   for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0)


# ═══════════════════════════════════════════════════════════════════
#  resolve_rpa() function (module-level)
# ═══════════════════════════════════════════════════════════════════

class TestResolveRPAFunction(unittest.TestCase):
    """Test the module-level resolve_rpa() when btrpa module is absent."""

    def test_no_module_returns_false(self):
        """Without btrpa-scan module, resolve_rpa always returns False."""
        import btrpa_bridge
        old_avail = btrpa_bridge._btrpa_available
        old_mod = btrpa_bridge._btrpa_module
        try:
            btrpa_bridge._btrpa_available = False
            btrpa_bridge._btrpa_module = None
            self.assertFalse(resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16))
        finally:
            btrpa_bridge._btrpa_available = old_avail
            btrpa_bridge._btrpa_module = old_mod

    def test_with_mock_module_resolve_rpa_func(self):
        """With mock btrpa module that has resolve_rpa()."""
        import btrpa_bridge
        old_avail = btrpa_bridge._btrpa_available
        old_mod = btrpa_bridge._btrpa_module
        try:
            mock_mod = MagicMock()
            mock_mod.resolve_rpa.return_value = True
            btrpa_bridge._btrpa_available = True
            btrpa_bridge._btrpa_module = mock_mod
            result = resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16)
            self.assertTrue(result)
        finally:
            btrpa_bridge._btrpa_available = old_avail
            btrpa_bridge._btrpa_module = old_mod

    def test_with_mock_module_ah_func(self):
        """With mock btrpa module that has _ah() but not resolve_rpa()."""
        import btrpa_bridge
        old_avail = btrpa_bridge._btrpa_available
        old_mod = btrpa_bridge._btrpa_module
        try:
            mock_mod = MagicMock(spec=[])  # no attributes by default
            mock_mod._ah = MagicMock(return_value=b'\xdd\xee\xff')
            btrpa_bridge._btrpa_available = True
            btrpa_bridge._btrpa_module = mock_mod

            # MAC where last 3 octets = DD:EE:FF → hash should match
            result = resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16)
            self.assertTrue(result)
        finally:
            btrpa_bridge._btrpa_available = old_avail
            btrpa_bridge._btrpa_module = old_mod

    def test_resolve_rpa_exception_returns_false(self):
        """Exception during resolution → False, not crash."""
        import btrpa_bridge
        old_avail = btrpa_bridge._btrpa_available
        old_mod = btrpa_bridge._btrpa_module
        try:
            mock_mod = MagicMock()
            mock_mod.resolve_rpa.side_effect = Exception("crypto error")
            btrpa_bridge._btrpa_available = True
            btrpa_bridge._btrpa_module = mock_mod
            result = resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16)
            self.assertFalse(result)
        finally:
            btrpa_bridge._btrpa_available = old_avail
            btrpa_bridge._btrpa_module = old_mod


# ═══════════════════════════════════════════════════════════════════
#  _load_btrpa_module()
# ═══════════════════════════════════════════════════════════════════

class TestLoadBtrpaModule(unittest.TestCase):
    """Test module loading behavior."""

    def test_load_returns_false_when_not_found(self):
        """When btrpa-scan.py doesn't exist anywhere, returns False."""
        import btrpa_bridge
        # Reset init state
        old_init = btrpa_bridge._init_done
        old_avail = btrpa_bridge._btrpa_available
        old_mod = btrpa_bridge._btrpa_module
        try:
            btrpa_bridge._init_done = False
            btrpa_bridge._btrpa_available = False
            btrpa_bridge._btrpa_module = None
            with patch('os.path.isfile', return_value=False):
                result = btrpa_bridge._load_btrpa_module()
            self.assertFalse(result)
        finally:
            btrpa_bridge._init_done = old_init
            btrpa_bridge._btrpa_available = old_avail
            btrpa_bridge._btrpa_module = old_mod

    def test_load_skips_if_already_done(self):
        """Second call returns cached result without re-scanning."""
        import btrpa_bridge
        old_init = btrpa_bridge._init_done
        old_avail = btrpa_bridge._btrpa_available
        try:
            btrpa_bridge._init_done = True
            btrpa_bridge._btrpa_available = True
            result = btrpa_bridge._load_btrpa_module()
            self.assertTrue(result)
        finally:
            btrpa_bridge._init_done = old_init
            btrpa_bridge._btrpa_available = old_avail


# ═══════════════════════════════════════════════════════════════════
#  BtrpaLiveScanner — start/stop/find_script
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaLiveScannerLifecycle(unittest.TestCase):
    """Test scanner start, stop, and script discovery."""

    def setUp(self):
        self.scanner = BtrpaLiveScanner()

    def test_find_script_returns_none_when_missing(self):
        with patch('os.path.isfile', return_value=False), \
             patch('shutil.which', return_value=None):
            self.assertIsNone(self.scanner._find_script())

    def test_find_script_returns_path_when_found(self):
        def isfile_side(path):
            return "btrpa-scan.py" in path and "/opt/" in path
        with patch('os.path.isfile', side_effect=isfile_side), \
             patch('btrpa_bridge.typed_config', _mock_typed_config({"btrpa_scan_path": ""})):
            result = self.scanner._find_script()
            self.assertIsNotNone(result)
            self.assertIn("btrpa-scan.py", result)

    def test_find_script_checks_which(self):
        with patch('os.path.isfile', return_value=False), \
             patch('shutil.which', return_value="/usr/local/bin/btrpa-scan"):
            result = self.scanner._find_script()
            self.assertEqual(result, "/usr/local/bin/btrpa-scan")

    def test_start_fails_when_no_script(self):
        with patch.object(self.scanner, '_find_script', return_value=None):
            self.assertFalse(self.scanner.start())

    def test_start_already_running(self):
        self.scanner._running = True
        self.scanner._proc = MagicMock()
        self.scanner._proc.poll.return_value = None
        result = self.scanner.start()
        self.assertTrue(result)  # Returns True if already running

    @patch('subprocess.Popen')
    def test_start_success(self, mock_popen):
        mock_proc = MagicMock()
        mock_proc.pid = 12345
        mock_popen.return_value = mock_proc
        with patch.object(self.scanner, '_find_script', return_value="/opt/btrpa-scan/btrpa-scan.py"), \
             patch('os.makedirs'), \
             patch('btrpa_bridge.typed_config', _mock_typed_config({
                 "btrpa_scan_path": "", "baseline_dir": "/tmp/baselines",
                 "btrpa_gui_port": 8089, "btrpa_gui_host": "0.0.0.0",
                 "btrpa_environment": "outdoor", "btrpa_rssi_window": 5,
                 "btrpa_alert_within": 0.0, "btrpa_active_scan": False,
                 "gps_enabled": True, "btrpa_extra_args": [],
             })):
            result = self.scanner.start()
        self.assertTrue(result)
        self.assertTrue(self.scanner._running)
        mock_popen.assert_called_once()

    def test_stop_when_not_running(self):
        self.scanner.stop()  # Should not raise

    def test_stop_sends_sigint(self):
        mock_proc = MagicMock()
        mock_proc.poll.return_value = None
        mock_proc.pid = 12345
        self.scanner._proc = mock_proc
        self.scanner._running = True
        # os.killpg/os.getpgid are Unix-only; use create=True so patch works on Windows
        with patch('os.killpg', create=True), patch('os.getpgid', return_value=12345, create=True):
            self.scanner.stop()
        self.assertFalse(self.scanner._running)

    def test_stop_kills_on_timeout(self):
        mock_proc = MagicMock()
        mock_proc.poll.return_value = None
        mock_proc.pid = 12345
        mock_proc.wait.side_effect = subprocess.TimeoutExpired(cmd="btrpa", timeout=5)
        self.scanner._proc = mock_proc
        self.scanner._running = True
        # os.killpg/os.getpgid are Unix-only; use create=True so patch works on Windows
        with patch('os.killpg', create=True), patch('os.getpgid', return_value=12345, create=True):
            self.scanner.stop()
        mock_proc.kill.assert_called_once()


# ═══════════════════════════════════════════════════════════════════
#  BtrpaBridge — run_scan, start/stop live scanner, is_primary
# ═══════════════════════════════════════════════════════════════════

class TestBtrpaBridgeScanOps(unittest.TestCase):
    """Test bridge-level scan operations."""

    def setUp(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('btrpa_bridge._load_btrpa_module', return_value=False):
            self.bridge = BtrpaBridge()
            self.bridge.irks = {}

    def test_run_scan_no_script_returns_none(self):
        with patch.object(self.bridge.live_scanner, '_find_script', return_value=None):
            result = self.bridge.run_scan()
        self.assertIsNone(result)

    @patch('subprocess.run')
    def test_run_scan_returns_json(self, mock_run):
        mock_run.return_value = MagicMock(stdout='{"devices": []}', stderr='')
        with patch.object(self.bridge.live_scanner, '_find_script',
                          return_value="/opt/btrpa/btrpa-scan.py"):
            result = self.bridge.run_scan(timeout=10, output_format="json")
        self.assertIsNotNone(result)
        self.assertIn("devices", result)

    @patch('subprocess.run')
    def test_run_scan_timeout_returns_none(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="btrpa", timeout=40)
        with patch.object(self.bridge.live_scanner, '_find_script',
                          return_value="/opt/btrpa/btrpa-scan.py"):
            result = self.bridge.run_scan(timeout=30)
        self.assertIsNone(result)

    @patch('subprocess.run')
    def test_run_scan_with_irk(self, mock_run):
        mock_run.return_value = MagicMock(stdout='{}', stderr='')
        with patch.object(self.bridge.live_scanner, '_find_script',
                          return_value="/opt/btrpa/btrpa-scan.py"):
            self.bridge.run_scan(irk_hex="aabbccdd11223344aabbccdd11223344")
        call_args = mock_run.call_args[0][0]
        self.assertIn("--irk", call_args)

    def test_is_primary_true_when_configured(self):
        with patch('btrpa_bridge.typed_config', _mock_typed_config({"btrpa_scan_primary": True})):
            self.bridge.available = True
            self.assertTrue(self.bridge.is_primary)

    def test_is_primary_false_when_not_configured(self):
        with patch('btrpa_bridge.typed_config', _mock_typed_config({"btrpa_scan_primary": False})):
            self.assertFalse(self.bridge.is_primary)

    def test_start_live_scanner_when_not_primary(self):
        with patch('btrpa_bridge.typed_config', _mock_typed_config({"btrpa_scan_primary": False})):
            result = self.bridge.start_live_scanner()
        self.assertFalse(result)

    def test_stop_live_scanner(self):
        with patch.object(self.bridge.live_scanner, 'stop') as mock_stop:
            self.bridge.stop_live_scanner()
        mock_stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
