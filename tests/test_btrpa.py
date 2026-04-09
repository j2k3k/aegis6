"""Aegis-6 btrpa-scan Bridge Integration Tests"""

import json
import time
import subprocess
import threading
from unittest.mock import patch, MagicMock, mock_open
from collections import deque

import pytest


from engines.btrpa_bridge import (
    is_rpa, resolve_rpa, IRKEntry, ResolveResult,
    BtrpaBridge, BtrpaLiveScanner,
)
from config import DEFAULTS
from config_schema import TypedConfig


def _mock_typed_config(overrides):
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


@pytest.fixture
def bridge():
    with patch.object(BtrpaBridge, '_load'), \
         patch.object(BtrpaBridge, '_save'), \
         patch('engines.btrpa_bridge._load_btrpa_module', return_value=False):
        b = BtrpaBridge()
        b.irks = {}
        b._save = MagicMock()
        return b


@pytest.fixture
def scanner():
    return BtrpaLiveScanner()


class TestIsRPA:
    @pytest.mark.parametrize("mac,expected", [
        ("40:11:22:33:44:55", True), ("7F:11:22:33:44:55", True),
        ("5A:BB:CC:DD:EE:FF", True), ("3F:11:22:33:44:55", False),
        ("80:11:22:33:44:55", False), ("AA:BB:CC:DD:EE:FF", False),
        ("5A-BB-CC-DD-EE-FF", True), ("5a:bb:cc:dd:ee:ff", True),
        ("", False), ("5A:BB:CC", False), ("ZZ:BB:CC:DD:EE:FF", False),
    ])
    def test_is_rpa(self, mac, expected):
        assert is_rpa(mac) == expected


class TestIRKEntry:
    def test_round_trip(self):
        orig = IRKEntry(irk_hex="deadbeef" * 4, label="Tracker",
                        identity_address="DE:AD:BE:EF:00:01", added_at=time.time())
        restored = IRKEntry.from_dict(orig.to_dict())
        assert orig.irk_hex == restored.irk_hex
        assert orig.label == restored.label

    def test_minimal_from_dict(self):
        e = IRKEntry.from_dict({"irk_hex": "abcd1234" * 4})
        assert e.label == "" and e.resolve_count == 0


class TestResolveResult:
    @pytest.mark.parametrize("resolved,label", [
        (True, "Phone"), (False, ""),
    ])
    def test_result(self, resolved, label):
        r = ResolveResult(resolved=resolved, mac="5A:BB:CC:DD:EE:FF",
                          irk_label=label, timestamp=time.time())
        assert r.resolved == resolved and r.irk_label == label


class TestNormalizeIRK:
    @pytest.mark.parametrize("input_irk,expected", [
        ("aabbccdd11223344aabbccdd11223344", "aabbccdd11223344aabbccdd11223344"),
        ("AABBCCDD11223344AABBCCDD11223344", "aabbccdd11223344aabbccdd11223344"),
        ("aa:bb:cc:dd:11:22:33:44:aa:bb:cc:dd:11:22:33:44",
         "aabbccdd11223344aabbccdd11223344"),
        ("0xaabbccdd11223344aabbccdd11223344", "aabbccdd11223344aabbccdd11223344"),
    ])
    def test_normalize_valid(self, input_irk, expected):
        assert BtrpaBridge._normalize_irk(input_irk) == expected

    @pytest.mark.parametrize("invalid", [
        "aabbccdd", "aa" * 17, "zzbbccdd11223344aabbccdd11223344", "",
    ])
    def test_normalize_invalid(self, invalid):
        assert BtrpaBridge._normalize_irk(invalid) is None


class TestBtrpaBridgeIRKCRUD:
    def test_add_irk(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        assert bridge.add_irk(irk, label="Phone")
        assert bridge.irks[irk].label == "Phone"
        bridge._save.assert_called()

    def test_add_invalid(self, bridge):
        assert not bridge.add_irk("tooshort")
        assert len(bridge.irks) == 0

    def test_update_label(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.add_irk(irk, label="Phone")
        bridge.add_irk(irk, label="Phone v2")
        assert bridge.irks[irk].label == "Phone v2"

    def test_remove(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.add_irk(irk)
        assert bridge.remove_irk(irk)
        assert irk not in bridge.irks
        assert not bridge.remove_irk(irk)

    def test_get_all(self, bridge):
        assert bridge.get_all() == []
        bridge.add_irk("aabbccdd11223344aabbccdd11223344", label="Phone")
        bridge.add_irk("11223344aabbccdd11223344aabbccdd", label="Watch")
        result = bridge.get_all()
        assert len(result) == 2


class TestBtrpaBridgePersistence:
    def test_load_from_disk(self):
        data = [{"irk_hex": "aabbccdd11223344aabbccdd11223344", "label": "Phone"}]
        with patch('engines.btrpa_bridge._load_btrpa_module', return_value=False), \
             patch('os.path.exists', return_value=True), \
             patch('builtins.open', mock_open(read_data=json.dumps(data))):
            bridge = BtrpaBridge()
            assert len(bridge.irks) == 1

    def test_load_missing_or_corrupt(self):
        with patch('engines.btrpa_bridge._load_btrpa_module', return_value=False), \
             patch('os.path.exists', return_value=False):
            b1 = BtrpaBridge()
            assert len(b1.irks) == 0

        with patch('engines.btrpa_bridge._load_btrpa_module', return_value=False), \
             patch('os.path.exists', return_value=True), \
             patch('builtins.open', mock_open(read_data="INVALID")):
            b2 = BtrpaBridge()
            assert len(b2.irks) == 0

    def test_save(self):
        with patch.object(BtrpaBridge, '_load'), \
             patch('engines.btrpa_bridge._load_btrpa_module', return_value=False):
            bridge = BtrpaBridge()
            bridge.irks = {"aabbccdd11223344aabbccdd11223344":
                          IRKEntry(irk_hex="aabbccdd11223344aabbccdd11223344")}
            m = mock_open()
            with patch('builtins.open', m), patch('os.makedirs'):
                bridge._save()
            assert m().write.called


class TestBtrpaBridgeResolve:
    def test_non_rpa_ignored(self, bridge):
        assert bridge.resolve("AA:BB:CC:DD:EE:FF") is None

    def test_rpa_no_module(self, bridge):
        bridge.available = False
        assert bridge.resolve("5A:BB:CC:DD:EE:FF") is None

    def test_rpa_no_match(self, bridge):
        bridge.available = True
        bridge.irks["aabbccdd11223344aabbccdd11223344"] = \
            IRKEntry(irk_hex="aabbccdd11223344aabbccdd11223344", label="Phone")
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=False):
            assert bridge.resolve("5A:BB:CC:DD:EE:FF") is None

    def test_rpa_match(self, bridge):
        bridge.available = True
        bridge.irks["aabbccdd11223344aabbccdd11223344"] = \
            IRKEntry(irk_hex="aabbccdd11223344aabbccdd11223344", label="Phone",
                     identity_address="11:22:33:44:55:66")
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            result = bridge.resolve("5A:BB:CC:DD:EE:FF")
        assert result and result.resolved and result.irk_label == "Phone"

    def test_saves_every_50(self, bridge):
        bridge.available = True
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.irks[irk] = IRKEntry(irk_hex=irk, label="Phone", resolve_count=49)
        with patch('engines.btrpa_bridge.resolve_rpa', return_value=True):
            bridge.resolve("5A:BB:CC:DD:EE:FF")
        assert bridge.irks[irk].resolve_count == 50
        bridge._save.assert_called()


class TestBtrpaLiveScannerStatus:
    def test_status_defaults(self, scanner):
        assert not scanner.running
        assert scanner.gui_url == "http://127.0.0.1:8089"
        status = scanner.get_status()
        assert not status["running"] and status["devices_ingested"] == 0

    def test_devices(self, scanner):
        assert scanner.get_devices() == []
        scanner._devices = {"5A:BB:CC:DD:EE:FF": {"address": "5A:BB:CC:DD:EE:FF"}}
        assert len(scanner.get_devices()) == 1

    def test_gui_url_custom(self, scanner):
        scanner._gui_host = "192.168.1.100"
        scanner._gui_port = 9090
        assert scanner.gui_url == "http://192.168.1.100:9090"


class TestIngestDevice:
    @pytest.fixture(autouse=True)
    def setup(self):
        self.scanner = BtrpaLiveScanner()
        self.mock_state = MagicMock()
        self.mock_state.lock = threading.Lock()
        self.mock_state.ble_devices = {}
        self.mock_state.rpa_resolve_log = deque(maxlen=100)

    def _ingest(self, entry):
        from models import BLEDevice
        mac = entry.get("address", "").upper()
        if not mac:
            return
        name = entry.get("name", "Unknown") or "Unknown"
        rssi = entry.get("rssi_avg") or entry.get("rssi", -100)
        now = time.time()
        resolved_label = entry.get("irk_label", "") or ""
        identity_addr = entry.get("identity_address", "") or ""
        irk_match = entry.get("irk_match", False)

        with self.mock_state.lock:
            if mac in self.mock_state.ble_devices:
                d = self.mock_state.ble_devices[mac]
                d.rssi = rssi
                d.last_seen = now
                d.scan_count += 1
                if name != "Unknown":
                    d.name = name
                if resolved_label:
                    d.resolved_identity = resolved_label
                    d.identity_address = identity_addr
                    d.rpa_resolve_count += 1
                d.btrpa_managed = True
            else:
                dev = BLEDevice(
                    mac=mac, name=name, rssi=rssi, vendor="Unknown",
                    first_seen=now, last_seen=now,
                    resolved_identity=resolved_label,
                    identity_address=identity_addr, btrpa_managed=True,
                )
                self.mock_state.ble_devices[mac] = dev

            if irk_match and resolved_label:
                self.mock_state.rpa_resolve_log.append({
                    "mac": mac, "label": resolved_label, "identity": identity_addr,
                    "timestamp": now, "source": "btrpa-live",
                })
        self.scanner._devices[mac] = entry

    def test_basic(self):
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "name": "Dev", "rssi": -65})
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        assert dev.name == "Dev" and dev.rssi == -65 and dev.btrpa_managed

    def test_missing_address(self):
        self._ingest({"name": "NoAddr"})
        assert len(self.mock_state.ble_devices) == 0

    def test_rpa_logged(self):
        self._ingest({
            "address": "5A:BB:CC:DD:EE:FF", "is_rpa": True,
            "irk_match": True, "irk_label": "Phone",
            "identity_address": "11:22:33:44:55:66",
        })
        dev = self.mock_state.ble_devices["5A:BB:CC:DD:EE:FF"]
        assert dev.resolved_identity == "Phone"
        assert len(self.mock_state.rpa_resolve_log) == 1

    def test_update_existing(self):
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "name": "Dev1", "rssi": -65})
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "name": "Dev2", "rssi": -55})
        dev = self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"]
        assert dev.name == "Dev2" and dev.scan_count == 2

    def test_unknown_name_not_overwritten(self):
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "name": "GoodName"})
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "name": "Unknown"})
        assert self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"].name == "GoodName"

    def test_null_name_defaults(self):
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "name": None})
        assert self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"].name == "Unknown"

    def test_rssi_priority(self):
        self._ingest({"address": "AA:BB:CC:DD:EE:FF", "rssi": -80, "rssi_avg": -65})
        assert self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"].rssi == -65

    def test_missing_rssi(self):
        self._ingest({"address": "AA:BB:CC:DD:EE:FF"})
        assert self.mock_state.ble_devices["AA:BB:CC:DD:EE:FF"].rssi == -100

    def test_no_log_without_match(self):
        self._ingest({
            "address": "5A:BB:CC:DD:EE:FF", "is_rpa": True,
            "irk_match": False,
        })
        assert len(self.mock_state.rpa_resolve_log) == 0


class TestBtrpaBridgeStatus:
    def test_status(self, bridge):
        status = bridge.get_status()
        assert not status["available"] and status["irk_count"] == 0
        bridge.irks["aabbccdd11223344aabbccdd11223344"] = \
            IRKEntry(irk_hex="aabbccdd11223344aabbccdd11223344")
        assert bridge.get_status()["irk_count"] == 1


class TestThreadSafety:
    def test_concurrent_adds(self, bridge):
        errors = []
        def add_irk(i):
            try:
                bridge.add_irk(f"{i:032x}")
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=add_irk, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(errors) == 0 and len(bridge.irks) == 20

    def test_concurrent_add_remove(self, bridge):
        irk = "aabbccdd11223344aabbccdd11223344"
        bridge.add_irk(irk)
        errors = []

        def toggle(n):
            try:
                for _ in range(50):
                    if n % 2 == 0:
                        bridge.add_irk(irk)
                    else:
                        bridge.remove_irk(irk)
            except Exception as e:
                errors.append(e)
        threads = [threading.Thread(target=toggle, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(errors) == 0


class TestResolveRPAFunction:
    def test_no_module(self):
        import engines.btrpa_bridge as m
        old = (m._btrpa_available, m._btrpa_module)
        try:
            m._btrpa_available = False
            m._btrpa_module = None
            assert resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16) is False
        finally:
            m._btrpa_available, m._btrpa_module = old

    def test_with_resolve_rpa(self):
        import engines.btrpa_bridge as m
        old = (m._btrpa_available, m._btrpa_module)
        try:
            mock_mod = MagicMock()
            mock_mod.resolve_rpa.return_value = True
            m._btrpa_available = True
            m._btrpa_module = mock_mod
            assert resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16) is True
        finally:
            m._btrpa_available, m._btrpa_module = old

    def test_exception_safe(self):
        import engines.btrpa_bridge as m
        old = (m._btrpa_available, m._btrpa_module)
        try:
            mock_mod = MagicMock()
            mock_mod.resolve_rpa.side_effect = Exception("err")
            m._btrpa_available = True
            m._btrpa_module = mock_mod
            assert resolve_rpa("5A:BB:CC:DD:EE:FF", "aa" * 16) is False
        finally:
            m._btrpa_available, m._btrpa_module = old


class TestLoadBtrpaModule:
    def test_not_found(self):
        import engines.btrpa_bridge as m
        old = (m._init_done, m._btrpa_available, m._btrpa_module)
        try:
            m._init_done = False
            m._btrpa_available = False
            m._btrpa_module = None
            with patch('os.path.isfile', return_value=False):
                assert m._load_btrpa_module() is False
        finally:
            m._init_done, m._btrpa_available, m._btrpa_module = old

    def test_cached(self):
        import engines.btrpa_bridge as m
        old = (m._init_done, m._btrpa_available)
        try:
            m._init_done = True
            m._btrpa_available = True
            assert m._load_btrpa_module() is True
        finally:
            m._init_done, m._btrpa_available = old


class TestBtrpaLiveScannerLifecycle:
    def test_find_script_missing(self, scanner):
        with patch('os.path.isfile', return_value=False), \
             patch('shutil.which', return_value=None):
            assert scanner._find_script() is None

    def test_find_script_via_which(self, scanner):
        with patch('os.path.isfile', return_value=False), \
             patch('shutil.which', return_value="/usr/bin/btrpa-scan"):
            assert scanner._find_script() == "/usr/bin/btrpa-scan"

    def test_start_no_script(self, scanner):
        with patch.object(scanner, '_find_script', return_value=None):
            assert scanner.start() is False

    def test_already_running(self, scanner):
        scanner._running = True
        scanner._proc = MagicMock(poll=MagicMock(return_value=None))
        assert scanner.start() is True

    @patch('subprocess.Popen')
    def test_start_success(self, mock_popen, scanner):
        mock_proc = MagicMock(pid=12345)
        mock_popen.return_value = mock_proc
        with patch.object(scanner, '_find_script', return_value="/opt/btrpa-scan.py"), \
             patch('os.makedirs'), \
             patch('engines.btrpa_bridge.typed_config', _mock_typed_config({
                 "btrpa_scan_path": "", "baseline_dir": "/tmp",
                 "btrpa_gui_port": 8089, "btrpa_gui_host": "0.0.0.0",
                 "btrpa_environment": "outdoor", "btrpa_rssi_window": 5,
                 "btrpa_alert_within": 0.0, "btrpa_active_scan": False,
                 "gps_enabled": True, "btrpa_extra_args": [],
             })):
            assert scanner.start() is True

    def test_stop(self, scanner):
        scanner.stop()  # not running should not raise
        scanner._proc = MagicMock(pid=12345, poll=MagicMock(return_value=None))
        scanner._running = True
        with patch('os.killpg', create=True), patch('os.getpgid', return_value=12345, create=True):
            scanner.stop()
        assert scanner._running is False

    def test_stop_kill_on_timeout(self, scanner):
        proc = MagicMock(pid=12345, poll=MagicMock(return_value=None))
        proc.wait.side_effect = subprocess.TimeoutExpired(cmd="x", timeout=5)
        scanner._proc = proc
        scanner._running = True
        with patch('os.killpg', create=True), patch('os.getpgid', return_value=12345, create=True):
            scanner.stop()
        proc.kill.assert_called_once()


class TestBtrpaBridgeScanOps:
    def test_run_scan_no_script(self, bridge):
        with patch.object(bridge.live_scanner, '_find_script', return_value=None):
            assert bridge.run_scan() is None

    @patch('subprocess.run')
    def test_run_scan_success(self, mock_run, bridge):
        mock_run.return_value = MagicMock(stdout='{"devices":[]}', stderr='')
        with patch.object(bridge.live_scanner, '_find_script', return_value="/opt/btrpa.py"):
            result = bridge.run_scan(timeout=10, output_format="json")
        assert result and "devices" in result

    @patch('subprocess.run')
    def test_run_scan_timeout(self, mock_run, bridge):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="x", timeout=40)
        with patch.object(bridge.live_scanner, '_find_script', return_value="/opt/btrpa.py"):
            assert bridge.run_scan(timeout=30) is None

    @patch('subprocess.run')
    def test_run_scan_with_irk(self, mock_run, bridge):
        mock_run.return_value = MagicMock(stdout='{}', stderr='')
        with patch.object(bridge.live_scanner, '_find_script', return_value="/opt/btrpa.py"):
            bridge.run_scan(irk_hex="aabbccdd11223344aabbccdd11223344")
        assert "--irk" in mock_run.call_args[0][0]

    def test_is_primary(self, bridge):
        with patch('engines.btrpa_bridge.typed_config',
                   _mock_typed_config({"btrpa_scan_primary": True})):
            bridge.available = True
            assert bridge.is_primary
        with patch('engines.btrpa_bridge.typed_config',
                   _mock_typed_config({"btrpa_scan_primary": False})):
            assert not bridge.is_primary

    def test_scanner_lifecycle(self, bridge):
        with patch('engines.btrpa_bridge.typed_config',
                   _mock_typed_config({"btrpa_scan_primary": False})):
            assert bridge.start_live_scanner() is False

        with patch.object(bridge.live_scanner, 'stop') as mock_stop:
            bridge.stop_live_scanner()
        mock_stop.assert_called_once()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
