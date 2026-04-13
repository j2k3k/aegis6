"""Aegis-6 ↔ btrpa-scan bridge for BLE RPA resolution and live GUI scanning."""

from __future__ import annotations

import os
import sys
import json
import time
import logging
import subprocess
import threading
import signal
from typing import Optional, List, Dict, Any
from dataclasses import dataclass

from config import CONFIG, typed_config

logger = logging.getLogger(__name__)

_btrpa_available = False
_btrpa_module = None
_init_done = False


@dataclass
class IRKEntry:
    """A known Identity Resolving Key."""
    irk_hex: str
    label: str = ""
    identity_address: str = ""
    added_at: float = 0.0
    last_resolved: float = 0.0
    resolve_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in (
            "irk_hex", "label", "identity_address",
            "added_at", "last_resolved", "resolve_count"
        )}

    @classmethod
    def from_dict(cls, d: dict) -> "IRKEntry":
        return cls(
            irk_hex=d["irk_hex"],
            label=d.get("label", ""),
            identity_address=d.get("identity_address", ""),
            added_at=d.get("added_at", 0.0),
            last_resolved=d.get("last_resolved", 0.0),
            resolve_count=d.get("resolve_count", 0),
        )


@dataclass
class ResolveResult:
    """Result of an RPA resolution attempt."""
    resolved: bool
    mac: str
    irk_label: str = ""
    identity_address: str = ""
    timestamp: float = 0.0


def _get_search_paths(configured_path: Optional[str] = None) -> List[str]:
    """Build list of paths to search for btrpa-scan."""
    paths = []
    if configured_path:
        paths.append(configured_path)
    paths.extend([
        os.path.expanduser("~/btrpa-scan"),
        os.path.join(os.path.dirname(__file__), "btrpa-scan"),
        os.path.join(os.path.dirname(__file__), "..", "btrpa-scan"),
        "/opt/btrpa-scan",
        "/tmp/btrpa-scan",
    ])
    # Also check pip-installed package location
    try:
        import btrpa_scan as _bs
        pkg_dir = os.path.dirname(os.path.abspath(_bs.__file__))
        if pkg_dir not in paths:
            paths.append(pkg_dir)
    except ImportError:
        pass
    try:
        import btrpa as _bp
        pkg_dir = os.path.dirname(os.path.abspath(_bp.__file__))
        if pkg_dir not in paths:
            paths.append(pkg_dir)
    except ImportError:
        pass
    return paths


def _load_btrpa_module() -> bool:
    """Load btrpa-scan module from disk or sys.path."""
    global _btrpa_available, _btrpa_module, _init_done

    if _init_done:
        return _btrpa_available
    _init_done = True

    tc = typed_config()
    for path in _get_search_paths(tc.btrpa.scan_path):
        for name in ("btrpa-scan.py", "btrpa_scan.py", "scan.py"):
            script = os.path.join(path, name)
            if os.path.isfile(script):
                try:
                    if path not in sys.path:
                        sys.path.insert(0, path)
                    import importlib.util
                    spec = importlib.util.spec_from_file_location("btrpa_scan", script)
                    if spec is None or spec.loader is None:
                        logger.debug(f"btrpa-scan at {script} has no loader")
                        continue
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    _btrpa_module = mod
                    _btrpa_available = True
                    logger.info(f"btrpa-scan loaded from {script}")
                    return True
                except Exception as e:
                    logger.debug(f"Failed to load btrpa-scan from {script}: {e}")

    logger.debug("btrpa-scan not found — install: git clone https://github.com/HackingDave/btrpa-scan.git")
    return False


def is_rpa(mac: str) -> bool:
    """Check if MAC is a Resolvable Private Address."""
    try:
        parts = mac.upper().replace("-", ":").split(":")
        if len(parts) != 6:
            return False
        return (int(parts[0], 16) & 0xC0) == 0x40
    except (ValueError, IndexError):
        return False


def resolve_rpa(mac: str, irk_hex: str) -> bool:
    """Resolve RPA against IRK via btrpa-scan module."""
    if not _btrpa_available or not _btrpa_module:
        return False

    try:
        irk_bytes = bytes.fromhex(irk_hex)
        if hasattr(_btrpa_module, 'resolve_rpa'):
            return bool(_btrpa_module.resolve_rpa(mac, irk_bytes))

        if hasattr(_btrpa_module, '_ah'):
            parts = mac.upper().replace("-", ":").split(":")
            addr_bytes = bytes(int(b, 16) for b in parts)
            prand = addr_bytes[0:3]
            expected_hash = addr_bytes[3:6]
            computed_hash = _btrpa_module._ah(irk_bytes, prand)
            return bool(computed_hash == expected_hash)

        logger.debug("btrpa-scan module loaded but no resolve function found")
        return False
    except Exception as e:
        logger.debug(f"RPA resolve error: {e}")
        return False


class BtrpaLiveScanner:
    """Manages long-running btrpa-scan subprocess with GUI and JSON log ingestion."""

    def __init__(self):
        tc = typed_config()
        self._proc: Optional[subprocess.Popen] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._running = False
        self._log_file: Optional[str] = None
        self._gui_port = tc.btrpa.gui_port
        self._gui_host = tc.btrpa.gui_host
        self._devices: Dict[str, dict] = {}
        self._last_ingest = 0.0
        self._start_time = 0.0

    @property
    def running(self) -> bool:
        with self._lock:
            return self._running and self._proc is not None and self._proc.poll() is None

    @property
    def gui_url(self) -> str:
        host = self._gui_host if self._gui_host != "0.0.0.0" else "127.0.0.1"
        return f"http://{host}:{self._gui_port}"

    def _find_script(self) -> Optional[str]:
        """Locate btrpa-scan.py on disk."""
        tc = typed_config()
        for path in _get_search_paths(tc.btrpa.scan_path):
            for name in ("btrpa-scan.py", "btrpa_scan.py", "scan.py"):
                script = os.path.join(path, name)
                if os.path.isfile(script):
                    return script

        import shutil
        for cmd in ("btrpa-scan", "btrpa_scan", "btrpa"):
            which = shutil.which(cmd)
            if which:
                return which
        return None

    def start(self, irk_hex: Optional[str] = None, target_mac: Optional[str] = None) -> bool:
        """Start btrpa-scan with GUI and JSON logging."""
        tc = typed_config()
        if self.running:
            logger.warning("btrpa live scanner already running")
            return True

        script = self._find_script()
        if not script:
            logger.error("btrpa-scan.py not found")
            return False

        log_dir = CONFIG.get("baseline_dir", "baselines")
        os.makedirs(log_dir, exist_ok=True)
        self._log_file = os.path.join(log_dir, "btrpa_live.jsonl")

        cmd = [sys.executable, script, target_mac or "--all"]
        cmd.extend(["--gui", "--gui-port", str(self._gui_port)])
        cmd.extend(["--log", self._log_file, "--log-format", "jsonl"])

        if irk_hex:
            cmd.extend(["--irk", irk_hex])

        if tc.btrpa.environment:
            cmd.extend(["--environment", tc.btrpa.environment])

        if tc.btrpa.rssi_window and tc.btrpa.rssi_window > 1:
            cmd.extend(["--rssi-window", str(tc.btrpa.rssi_window)])

        if tc.btrpa.alert_within > 0:
            cmd.extend(["--alert-within", str(tc.btrpa.alert_within)])

        if tc.btrpa.active_scan:
            cmd.append("--active")

        if not CONFIG.get("gps_enabled", True):
            cmd.append("--no-gps")

        if tc.btrpa.extra_args:
            cmd.extend(tc.btrpa.extra_args)

        cmd.append("-q")
        logger.info(f"Starting btrpa live scanner: {' '.join(cmd)}")

        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=os.setsid if hasattr(os, 'setsid') else None,
            )
            self._running = True
            self._start_time = time.time()

            try:
                self._reader_thread = threading.Thread(
                    target=self._read_log_loop,
                    daemon=True,
                    name="btrpa-log-reader",
                )
                self._reader_thread.start()
            except Exception as thread_err:
                logger.error(f"Failed to start reader thread: {thread_err}")
                self._running = False
                if self._proc:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                    self._proc = None
                return False

            logger.info(f"btrpa live scanner started (PID {self._proc.pid}), GUI at {self.gui_url}")
            return True

        except Exception as e:
            logger.error(f"Failed to start btrpa live scanner: {e}")
            self._running = False
            return False

    def stop(self) -> None:
        """Gracefully stop the btrpa-scan subprocess."""
        with self._lock:
            self._running = False

        if self._proc and self._proc.poll() is None:
            try:
                if hasattr(os, 'killpg'):
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGINT)  # type: ignore[attr-defined]
                else:
                    self._proc.send_signal(signal.SIGINT)
                self._proc.wait(timeout=5)
                logger.info("btrpa live scanner stopped gracefully")
            except subprocess.TimeoutExpired:
                self._proc.kill()
                logger.warning("btrpa live scanner killed (timeout)")
            except Exception as e:
                logger.error(f"Error stopping btrpa live scanner: {e}")
                try:
                    self._proc.kill()
                except Exception as kill_err:
                    logger.debug(f"Failed to kill btrpa process: {kill_err}")

        self._proc = None

    def _read_log_loop(self) -> None:
        """Tail JSONL log and ingest device data into Aegis state."""
        for _ in range(30):
            if not self._running:
                return
            if self._log_file and os.path.exists(self._log_file):
                break
            time.sleep(0.5)

        if not self._log_file or not os.path.exists(self._log_file):
            logger.warning("btrpa log file never appeared")
            return

        logger.info(f"Tailing btrpa log: {self._log_file}")

        try:
            with open(self._log_file, "r") as f:
                f.seek(0, 2)
                while self._running:
                    line = f.readline()
                    if not line:
                        time.sleep(0.3)
                        continue

                    line = line.strip()
                    if not line:
                        continue

                    try:
                        entry = json.loads(line)
                        self._ingest_device(entry)
                    except (json.JSONDecodeError, Exception) as e:
                        logger.debug(f"btrpa ingest error: {e}" if isinstance(e, Exception) else "")
                        continue

        except Exception as e:
            if self._running:
                logger.error(f"btrpa log reader error: {e}")

    def _ingest_device(self, entry: dict[str, Any]) -> None:
        """Convert btrpa-scan JSONL entry to Aegis BLE device state."""
        try:
            from state import state
            from models import BLEDevice
            from oui import get_vendor, is_randomized_mac
            from database import queue_ble
        except ImportError as e:
            logger.error(f"btrpa ingest import failed: {e}")
            return

        mac = entry.get("address", "").upper()
        if not mac:
            return

        name = entry.get("name", "Unknown") or "Unknown"
        rssi = entry.get("rssi_avg") or entry.get("rssi", -100)
        now = time.time()
        vendor = get_vendor(mac)
        randomized = is_randomized_mac(mac)

        rpa_detected = entry.get("is_rpa", False)
        resolved_label = entry.get("irk_label", "") or ""
        identity_addr = entry.get("identity_address", "") or ""
        irk_match = entry.get("irk_match", False)
        distance_m = entry.get("distance_m", 0.0) or 0.0
        gps_lat = entry.get("gps_lat", 0.0) or 0.0
        gps_lon = entry.get("gps_lon", 0.0) or 0.0

        with state.lock:
            if mac in state.ble_devices:
                d = state.ble_devices[mac]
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
                dev_ref = d
            else:
                dev = BLEDevice(
                    mac=mac, name=name, rssi=rssi,
                    vendor=vendor if not randomized else "Randomized",
                    first_seen=now, last_seen=now,
                    is_rpa=rpa_detected,
                    resolved_identity=resolved_label,
                    identity_address=identity_addr,
                    distance_m=distance_m,
                    btrpa_managed=True,
                )
                state.ble_devices[mac] = dev
                dev_ref = dev

            if irk_match and resolved_label:
                state.rpa_resolve_log.append({
                    "mac": mac,
                    "label": resolved_label,
                    "identity": identity_addr,
                    "timestamp": now,
                    "source": "btrpa-live",
                })

        self._devices[mac] = entry
        self._last_ingest = now
        queue_ble(dev_ref, gps_lat, gps_lon)

    def get_devices(self) -> List[dict[str, Any]]:
        return list(self._devices.values())

    def get_status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "gui_url": self.gui_url if self.running else None,
            "gui_port": self._gui_port,
            "pid": self._proc.pid if self._proc and self._proc.poll() is None else None,
            "devices_ingested": len(self._devices),
            "last_ingest": self._last_ingest,
            "uptime": time.time() - self._start_time if self._start_time else 0,
            "log_file": self._log_file,
        }


class BtrpaBridge:
    """Manages IRK storage, RPA resolution, and live scanner."""

    def __init__(self):
        self.irks: Dict[str, IRKEntry] = {}
        self._irk_file = os.path.join(
            CONFIG.get("baseline_dir", "baselines"), "known_irks.json"
        )
        self._lock = threading.Lock()
        self.available = _load_btrpa_module()
        self._load()
        self.live_scanner = BtrpaLiveScanner()

    @property
    def is_primary(self) -> bool:
        tc = typed_config()
        return (
            tc.btrpa.scan_primary
            and (self.available or self.live_scanner._find_script() is not None)
        )

    def start_live_scanner(self) -> bool:
        if not self.is_primary:
            return False
        irk = None
        with self._lock:
            if self.irks:
                irk = next(iter(self.irks.keys()))
        return self.live_scanner.start(irk_hex=irk)

    def stop_live_scanner(self) -> None:
        self.live_scanner.stop()

    def _load(self) -> None:
        """Load known IRKs from disk."""
        if not os.path.exists(self._irk_file):
            return
        try:
            with open(self._irk_file, "r") as f:
                data = json.load(f)
            for entry in data:
                e = IRKEntry.from_dict(entry)
                self.irks[e.irk_hex] = e
            logger.info(f"Loaded {len(self.irks)} known IRKs")
        except Exception as e:
            logger.error(f"Failed to load IRKs: {e}")

    def _save(self) -> None:
        """Persist IRKs to disk."""
        try:
            os.makedirs(os.path.dirname(self._irk_file), exist_ok=True)
            data = [e.to_dict() for e in self.irks.values()]
            with open(self._irk_file, "w") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save IRKs: {e}")

    @staticmethod
    def _normalize_irk(irk_hex: str) -> Optional[str]:
        """Normalize IRK to 32 lowercase hex chars."""
        clean = irk_hex.strip().lower().replace(":", "").replace("-", "")
        if clean.startswith("0x"):
            clean = clean[2:]
        if len(clean) == 32:
            try:
                int(clean, 16)
                return clean
            except ValueError as e:
                logger.debug(f"IRK is not valid hex: {e}")
        return None

    def add_irk(self, irk_hex: str, label: str = "", identity_address: str = "") -> bool:
        clean = self._normalize_irk(irk_hex)
        if not clean:
            return False

        with self._lock:
            if clean in self.irks:
                if label:
                    self.irks[clean].label = label
                if identity_address:
                    self.irks[clean].identity_address = identity_address
            else:
                self.irks[clean] = IRKEntry(
                    irk_hex=clean, label=label,
                    identity_address=identity_address,
                    added_at=time.time(),
                )
            self._save()
        logger.info(f"Added IRK: {label or clean[:16]}...")
        self._update_service_status()
        return True

    def remove_irk(self, irk_hex: str) -> bool:
        clean = self._normalize_irk(irk_hex)
        if not clean:
            return False
        with self._lock:
            if clean in self.irks:
                del self.irks[clean]
                self._save()
                self._update_service_status()
                return True
        return False

    def _update_service_status(self):
        """Update the service status with current IRK count."""
        try:
            from state import state
            irk_count = len(self.irks)
            state.set_service_status("btrpa-scan", {
                "status": "running",
                "reason": f"{irk_count} IRKs loaded",
            })
        except Exception as e:
            logger.debug(f"Failed to update btrpa-scan service status: {e}")

    def resolve(self, mac: str) -> Optional[ResolveResult]:
        """Try to resolve RPA against all known IRKs."""
        if not is_rpa(mac) or not self.available:
            return None

        with self._lock:
            for key, entry in self.irks.items():
                if resolve_rpa(mac, key):
                    entry.last_resolved = time.time()
                    entry.resolve_count += 1
                    if entry.resolve_count % 50 == 0:
                        self._save()
                    return ResolveResult(
                        resolved=True, mac=mac,
                        irk_label=entry.label,
                        identity_address=entry.identity_address,
                        timestamp=time.time(),
                    )
        return None

    def get_all(self) -> List[dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in self.irks.values()]

    def run_scan(self, timeout: int = 30, irk_hex: Optional[str] = None,
                 output_format: str = "json") -> Optional[dict[str, Any]]:
        """Launch btrpa-scan as subprocess for one-shot scan."""
        script = self.live_scanner._find_script()
        if not script:
            return None

        cmd = [sys.executable, script, "--all", "-t", str(timeout),
               "--output", output_format, "-q"]

        if irk_hex:
            clean = self._normalize_irk(irk_hex)
            if clean:
                cmd.extend(["--irk", clean])

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=timeout + 10,
            )
            if output_format == "json" and result.stdout:
                parsed = json.loads(result.stdout)
                return parsed if isinstance(parsed, dict) else {"result": parsed}
            return {"stdout": result.stdout, "stderr": result.stderr}
        except subprocess.TimeoutExpired:
            logger.warning("btrpa-scan subprocess timed out")
            return None
        except Exception as e:
            logger.error(f"btrpa-scan subprocess error: {e}")
            return None

    def import_irks(self, data: str, fmt: str = "auto") -> List[dict[str, Any]]:
        """Import IRKs from various formats (json, wireshark, hci, plain)."""
        results = []
        lines = data.strip().splitlines()

        if fmt == "auto":
            fmt = self._detect_irk_format(data)

        if fmt == "json":
            try:
                entries = json.loads(data)
                if not isinstance(entries, list):
                    entries = [entries]
                for entry in entries:
                    results.append(self._try_import_irk(
                        entry.get("irk", ""),
                        entry.get("label", ""),
                        entry.get("identity_address", "")
                    ))
            except json.JSONDecodeError:
                results.append({"irk": "", "label": "", "status": "invalid", "error": "Invalid JSON"})

        elif fmt == "wireshark":
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#") or line.lower().startswith("address"):
                    continue
                parts = [p.strip().strip('"').strip("'") for p in line.replace(",", " ").split()]
                if len(parts) >= 2:
                    if len(parts[0].replace(":", "").replace("-", "")) == 32:
                        irk, addr = parts[0], parts[1] if len(parts) > 1 else ""
                    elif len(parts[1].replace(":", "").replace("-", "")) == 32:
                        addr, irk = parts[0], parts[1]
                    else:
                        continue
                    label = parts[2] if len(parts) > 2 else addr
                    results.append(self._try_import_irk(irk, label, addr))

        elif fmt == "hci":
            import re
            irk_pattern = re.compile(r'(?:IRK|irk)[:\s=]*([0-9a-fA-F]{32})')
            addr_pattern = re.compile(r'([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})')
            current_addr = ""
            for line in lines:
                addr_match = addr_pattern.search(line)
                if addr_match:
                    current_addr = addr_match.group(1)
                irk_match = irk_pattern.search(line)
                if irk_match:
                    results.append(self._try_import_irk(irk_match.group(1), current_addr, current_addr))

        else:
            for line in lines:
                line = line.strip()
                if line and not line.startswith("#"):
                    results.append(self._try_import_irk(line, "", ""))

        if any(r.get("status") == "added" for r in results):
            self._update_service_status()
        return results

    def _try_import_irk(self, irk_hex: str, label: str, identity: str) -> dict[str, Any]:
        """Attempt to add single IRK, return status dict."""
        clean = self._normalize_irk(irk_hex)
        if not clean:
            return {"irk": irk_hex[:16], "label": label, "status": "invalid"}
        with self._lock:
            if clean in self.irks:
                return {"irk": clean[:16], "label": label, "status": "exists"}
        if self.add_irk(clean, label, identity):
            return {"irk": clean[:16], "label": label, "status": "added"}
        return {"irk": clean[:16], "label": label, "status": "error"}

    @staticmethod
    def _detect_irk_format(data: str) -> str:
        """Auto-detect IRK import format."""
        stripped = data.strip()
        if stripped.startswith(("[", "{")):
            return "json"
        if "IRK" in data or "irk:" in data.lower():
            return "hci"
        if '"' in data and "," in data:
            return "wireshark"
        return "plain"

    def get_status(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "is_primary": self.is_primary,
            "irk_count": len(self.irks),
            "script_found": self.live_scanner._find_script() is not None,
            "live_scanner": self.live_scanner.get_status(),
        }
