"""Tests for btrpa_bridge.py — Resolvable Private Address (RPA) detection and IRK management."""

import time, pytest
from unittest.mock import patch, MagicMock


from engines.btrpa_bridge import is_rpa, IRKEntry, BtrpaBridge, BtrpaLiveScanner
from config import DEFAULTS
from config_schema import TypedConfig


def _mock_typed_config(overrides):
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


class TestIsRPA:
    """Test is_rpa() function for Resolvable Private Address detection."""

    @pytest.mark.parametrize("mac,should_be_rpa", [
        ("40:11:22:33:44:55", True),
        ("7F:11:22:33:44:55", True),
        ("5A:BB:CC:DD:EE:FF", True),
        ("40:00:00:00:00:00", True),
        ("7F:FF:FF:FF:FF:FF", True),
        ("3F:11:22:33:44:55", False),
        ("80:11:22:33:44:55", False),
        ("C0:11:22:33:44:55", False),
        ("AA:BB:CC:DD:EE:FF", False),
        ("00:00:00:00:00:00", False),
        ("FF:FF:FF:FF:FF:FF", False),
    ])
    def test_rpa_detection(self, mac, should_be_rpa):
        assert is_rpa(mac) == should_be_rpa

    @pytest.mark.parametrize("mac", [
        ("5A-BB-CC-DD-EE-FF"),
        ("5a:bb:cc:dd:ee:ff"),
        ("5a:Bb:cC:Dd:eE:fF"),
        ("5A-BB:CC:DD:EE:FF"),
    ])
    def test_rpa_format_variants(self, mac):
        assert is_rpa(mac)

    @pytest.mark.parametrize("mac", [
        (""),
        ("5A:BB:CC"),
        ("5A:BB:CC:DD:EE:FF:00"),
        ("ZZ:BB:CC:DD:EE:FF"),
        ("5ABBCCDDEEFF"),
        ("GG:BB:CC:DD:EE:FF"),
    ])
    def test_rpa_malformed(self, mac):
        assert not is_rpa(mac)


class TestIRKEntry:
    """Test IRKEntry dataclass and serialization."""

    def test_to_dict_full_fields(self):
        e = IRKEntry(
            irk_hex="aabbccdd11223344aabbccdd11223344",
            label="Phone",
            identity_address="11:22:33:44:55:66",
            added_at=1000.0,
            last_resolved=2000.0,
            resolve_count=5,
        )
        d = e.to_dict()
        assert d["irk_hex"] == "aabbccdd11223344aabbccdd11223344"
        assert d["label"] == "Phone"
        assert d["identity_address"] == "11:22:33:44:55:66"
        assert d["resolve_count"] == 5

    def test_to_dict_default_fields(self):
        e = IRKEntry(irk_hex="aabbccdd11223344aabbccdd11223344")
        d = e.to_dict()
        assert d["label"] == ""
        assert d["identity_address"] == ""
        assert d["resolve_count"] == 0

    def test_from_dict_full_fields(self):
        d = {
            "irk_hex": "11223344aabbccdd11223344aabbccdd",
            "label": "Watch",
            "identity_address": "AA:BB:CC:DD:EE:FF",
            "added_at": 500.0,
            "last_resolved": 600.0,
            "resolve_count": 10,
        }
        e = IRKEntry.from_dict(d)
        assert e.irk_hex == "11223344aabbccdd11223344aabbccdd"
        assert e.label == "Watch"
        assert e.resolve_count == 10

    def test_round_trip_serialization(self):
        original = IRKEntry(
            irk_hex="deadbeefdeadbeefdeadbeefdeadbeef",
            label="Tracker",
            identity_address="DE:AD:BE:EF:00:01",
            added_at=1500.0,
            last_resolved=1600.0,
            resolve_count=25,
        )
        restored = IRKEntry.from_dict(original.to_dict())
        assert original.irk_hex == restored.irk_hex
        assert original.label == restored.label
        assert original.resolve_count == restored.resolve_count


class TestNormalizeIRK:
    """Test BtrpaBridge._normalize_irk() normalization."""

    @pytest.mark.parametrize("input_irk,expected", [
        ("aabbccdd11223344aabbccdd11223344", "aabbccdd11223344aabbccdd11223344"),
        ("AABBCCDD11223344AABBCCDD11223344", "aabbccdd11223344aabbccdd11223344"),
        ("aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44", "aabbccdd11223344aabbccdd11223344"),
        ("aa-bb-cc-dd-11-22-33-44-aa-bb-cc-dd-11-22-33-44", "aabbccdd11223344aabbccdd11223344"),
        ("0xaabbccdd11223344aabbccdd11223344", "aabbccdd11223344aabbccdd11223344"),
        ("0xaa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44", "aabbccdd11223344aabbccdd11223344"),
        ("  aabbccdd11223344aabbccdd11223344  ", "aabbccdd11223344aabbccdd11223344"),
        ("0xaa-bb:cc-dd:11-22:33-44:aa-bb:cc-dd:11-22:33-44", "aabbccdd11223344aabbccdd11223344"),
    ])
    def test_normalize_irk_valid(self, input_irk, expected):
        result = BtrpaBridge._normalize_irk(input_irk)
        assert result == expected

    @pytest.mark.parametrize("input_irk", [
        ("aabbccdd"),
        ("aa" * 17),
        ("zzbbccdd11223344aabbccdd11223344"),
        (""),
    ])
    def test_normalize_irk_invalid(self, input_irk):
        assert BtrpaBridge._normalize_irk(input_irk) is None


class TestBtrpaBridgeAddRemoveIRK:
    """Test IRK add/remove lifecycle."""

    @pytest.fixture
    def bridge(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('engines.btrpa_bridge._load_btrpa_module', return_value=False):
            b = BtrpaBridge()
            b.irks = {}
            b._save = MagicMock()
            return b

    def test_add_irk_valid(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        result = bridge.add_irk(irk, label="Phone")
        assert result is True
        assert irk in bridge.irks
        assert bridge.irks[irk].label == "Phone"
        bridge._save.assert_called()

    def test_add_irk_invalid_format(self, bridge):
        result = bridge.add_irk("tooshort")
        assert result is False
        assert len(bridge.irks) == 0

    def test_add_irk_with_identity(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.add_irk(irk, label="MyPhone", identity_address="11:22:33:44:55:66")
        assert bridge.irks[irk].label == "MyPhone"
        assert bridge.irks[irk].identity_address == "11:22:33:44:55:66"

    def test_add_irk_update_existing(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.add_irk(irk, label="Phone")
        bridge.add_irk(irk, label="Phone v2")
        assert bridge.irks[irk].label == "Phone v2"

    def test_add_irk_normalizes_format(self, bridge):
        irk_colon = "aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        bridge.add_irk(irk_colon, label="Test")
        assert "aabbccdd11223344aabbccdd11223344" in bridge.irks

    def test_remove_irk_existing(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.add_irk(irk, label="Phone")
        result = bridge.remove_irk(irk)
        assert result is True
        assert irk not in bridge.irks
        bridge._save.assert_called()

    def test_remove_irk_nonexistent(self, bridge):
        result = bridge.remove_irk("aabbccdd11223344aabbccdd11223344")
        assert result is False

    def test_remove_irk_normalizes_format(self, bridge):
        irk_normalized = "aabbccdd11223344aabbccdd11223344"
        irk_with_prefix = "0xaa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44"
        bridge.add_irk(irk_normalized)
        result = bridge.remove_irk(irk_with_prefix)
        assert result is True
        assert len(bridge.irks) == 0


class TestBtrpaBridgeResolve:
    """Test resolve() RPA resolution."""

    @pytest.fixture
    def bridge(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch.object(BtrpaBridge, '_save'), \
             patch('engines.btrpa_bridge._load_btrpa_module', return_value=False):
            b = BtrpaBridge()
            b.irks = {}
            b._save = MagicMock()
            return b

    def test_resolve_non_rpa_mac_returns_none(self, bridge):
        result = bridge.resolve("AA:BB:CC:DD:EE:FF")
        assert result is None

    def test_resolve_rpa_not_available_returns_none(self, bridge):
        bridge.available = False
        result = bridge.resolve("5A:BB:CC:DD:EE:FF")
        assert result is None

    def test_resolve_rpa_no_irks_returns_none(self, bridge):
        bridge.available = True
        result = bridge.resolve("5A:BB:CC:DD:EE:FF")
        assert result is None

    def test_resolve_rpa_match_returns_result(self, bridge):
        bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.irks[irk] = IRKEntry(
            irk_hex=irk, label="Phone",
            identity_address="11:22:33:44:55:66"
        )
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            result = bridge.resolve("5A:BB:CC:DD:EE:FF")
        assert result is not None
        assert result.resolved is True
        assert result.mac == "5A:BB:CC:DD:EE:FF"
        assert result.irk_label == "Phone"

    def test_resolve_increments_count(self, bridge):
        bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", resolve_count=0)
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            bridge.resolve("5A:BB:CC:DD:EE:FF")
        assert bridge.irks[irk].resolve_count == 1

    def test_resolve_updates_last_resolved(self, bridge):
        bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", last_resolved=0.0)
        before = time.time()
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            bridge.resolve("5A:BB:CC:DD:EE:FF")
        after = time.time()
        assert before <= bridge.irks[irk].last_resolved <= after

    def test_resolve_saves_every_50_resolutions(self, bridge):
        bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", resolve_count=49)
        bridge._save.reset_mock()
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            bridge.resolve("5A:BB:CC:DD:EE:FF")
        bridge._save.assert_called_once()

    def test_resolve_tries_all_irks(self, bridge):
        bridge.available = True
        irk1 = "aabbccdd11223344aabbccdd11223344"
        irk2 = "11223344aabbccdd11223344aabbccdd"
        bridge.irks[irk1] = IRKEntry(irk_hex=irk1, label="Phone")
        bridge.irks[irk2] = IRKEntry(irk_hex=irk2, label="Watch")

        resolve_mock = MagicMock(side_effect=[False, True])
        with patch('engines.btrpa_bridge.resolve_rpa', resolve_mock):
            result = bridge.resolve("5A:BB:CC:DD:EE:FF")

        assert result is not None
        assert result.irk_label == "Watch"


class TestBtrpaLiveScannerStatus:
    """Test BtrpaLiveScanner properties and status."""

    @pytest.fixture
    def scanner(self):
        with patch('engines.btrpa_bridge.typed_config', _mock_typed_config({'btrpa_gui_port': 8089, 'btrpa_gui_host': '0.0.0.0'})):
            return BtrpaLiveScanner()

    def test_running_false_by_default(self, scanner):
        assert scanner.running is False

    def test_gui_url_default_port(self, scanner):
        assert scanner.gui_url == "http://127.0.0.1:8089"

    def test_gui_url_converts_0_0_0_0_to_localhost(self, scanner):
        scanner._gui_host = "0.0.0.0"
        assert scanner.gui_url == "http://127.0.0.1:8089"

    def test_gui_url_custom_host(self, scanner):
        scanner._gui_host = "192.168.1.100"
        assert "192.168.1.100" in scanner.gui_url

    def test_get_status_not_running(self, scanner):
        status = scanner.get_status()
        assert status["running"] is False
        assert status["gui_url"] is None
        assert status["pid"] is None
        assert status["devices_ingested"] == 0

    def test_get_status_includes_fields(self, scanner):
        status = scanner.get_status()
        for field in ["running", "gui_url", "gui_port", "pid", "devices_ingested", "uptime"]:
            assert field in status

    def test_get_devices_empty_by_default(self, scanner):
        devices = scanner.get_devices()
        assert devices == []

    def test_get_devices_returns_cached(self, scanner):
        scanner._devices = {
            "5A:BB:CC:DD:EE:FF": {"address": "5A:BB:CC:DD:EE:FF", "rssi": -65},
            "AA:BB:CC:DD:EE:FF": {"address": "AA:BB:CC:DD:EE:FF", "rssi": -70},
        }
        devices = scanner.get_devices()
        assert len(devices) == 2

    def test_gui_port_from_config(self):
        with patch('engines.btrpa_bridge.typed_config', _mock_typed_config({'btrpa_gui_port': 9999, 'btrpa_gui_host': '0.0.0.0'})):
            scanner = BtrpaLiveScanner()
            assert scanner._gui_port == 9999

    def test_get_status_uptime_increases(self, scanner):
        scanner._start_time = time.time() - 5.0
        status = scanner.get_status()
        assert status["uptime"] >= 4.0


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
