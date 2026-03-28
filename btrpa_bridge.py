"""
Aegis-6 ↔ btrpa-scan Bridge
External integration with HackingDave/btrpa-scan for BLE RPA resolution
AND full BLE scanning delegation with GUI radar/map support.
https://github.com/HackingDave/btrpa-scan

When btrpa-scan is available and btrpa_scan_primary is true:
  - BLE scanning is delegated entirely to btrpa-scan
  - The btrpa-scan GUI (radar + map) is launched on a configurable port
  - Device data is piped back into Aegis state for unified alerting
  - The Aegis dashboard embeds the btrpa GUI via iframe

Install btrpa-scan:
    git clone https://github.com/HackingDave/btrpa-scan.git
    pip install btrpa-scan[gui]   # or: pip install -r btrpa-scan/requirements.txt

Config (aegis6.yaml):
    btrpa_scan_path: "/path/to/btrpa-scan"
    ble_rpa_enabled: true
    irk_resolve_on_scan: true
    btrpa_scan_primary: true          # delegate BLE scanning to btrpa-scan
    btrpa_gui_port: 8089              # port for btrpa-scan GUI
    btrpa_gui_host: "0.0.0.0"        # bind address for btrpa-scan GUI
    btrpa_environment: "outdoor"      # outdoor|indoor|office (path-loss model)
    btrpa_rssi_window: 5              # RSSI averaging window
    btrpa_alert_within: 0.0           # proximity alert distance (meters), 0=off
    btrpa_active_scan: false          # use active scanning
    btrpa_extra_args: []              # additional CLI args
"""

import os
import sys
import json
import time
import logging
import subprocess
import threading
import signal
from typing import Optional, List, Dict, Tuple
from dataclasses import dataclass, field
from collections import deque

from config import CONFIG

logger = logging.getLogger(__name__)

# ── Module-level state ────────────────────────────────────────────
_btrpa_available = False
_btrpa_module = None
_init_done = False


# ═══════════════════════════════════════════════════════════════════
#  Data Models
# ═══════════════════════════════════════════════════════════════════

@dataclass
class IRKEntry:
    """A known Identity Resolving Key."""
    irk_hex: str
    label: str = ""
    identity_address: str = ""
    added_at: float = 0.0
    last_resolved: float = 0.0
    resolve_count: int = 0

    def to_dict(self) -> dict:
        return {
            "irk_hex": self.irk_hex,
            "label": self.label,
            "identity_address": self.identity_address,
            "added_at": self.added_at,
            "last_resolved": self.last_resolved,
            "resolve_count": self.resolve_count,
        }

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


# ═══════════════════════════════════════════════════════════════════
#  btrpa-scan Module Loading
# ═══════════════════════════════════════════════════════════════════

def _load_btrpa_module():
    """
    Try to import btrpa-scan's core functions.
    Checks CONFIG["btrpa_scan_path"] first, then common locations.
    """
    global _btrpa_available, _btrpa_module, _init_done

    if _init_done:
        return _btrpa_available
    _init_done = True

    search_paths = []

    configured = CONFIG.get("btrpa_scan_path", "")
    if configured:
        search_paths.append(configured)

    search_paths.extend([
        os.path.expanduser("~/btrpa-scan"),
        os.path.join(os.path.dirname(__file__), "btrpa-scan"),
        os.path.join(os.path.dirname(__file__), "..", "btrpa-scan"),
        "/opt/btrpa-scan",
    ])

    for path in search_paths:
        script = os.path.join(path, "btrpa-scan.py")
        if os.path.isfile(script):
            try:
                if path not in sys.path:
                    sys.path.insert(0, path)

                import importlib.util
                spec = importlib.util.spec_from_file_location("btrpa_scan", script)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                _btrpa_module = mod
                _btrpa_available = True
                logger.info(f"btrpa-scan loaded from {script}")
                return True
            except Exception as e:
                logger.debug(f"Failed to load btrpa-scan from {script}: {e}")
                continue

    logger.info("btrpa-scan not found — RPA resolution disabled. "
                "Install: git clone https://github.com/HackingDave/btrpa-scan.git")
    return False


# ═══════════════════════════════════════════════════════════════════
#  Core Resolution (delegates to btrpa-scan)
# ═══════════════════════════════════════════════════════════════════

def is_rpa(mac: str) -> bool:
    """Check if a MAC address is a Resolvable Private Address."""
    try:
        parts = mac.upper().replace("-", ":").split(":")
        if len(parts) != 6:
            return False
        first_octet = int(parts[0], 16)
        return (first_octet & 0xC0) == 0x40
    except (ValueError, IndexError):
        return False


def resolve_rpa(mac: str, irk_hex: str) -> bool:
    """
    Attempt to resolve an RPA against a single IRK.
    Delegates to btrpa-scan's resolution if available.
    """
    if not _btrpa_available or not _btrpa_module:
        return False

    try:
        irk_bytes = bytes.fromhex(irk_hex)
        if hasattr(_btrpa_module, 'resolve_rpa'):
            return _btrpa_module.resolve_rpa(mac, irk_bytes)
        elif hasattr(_btrpa_module, '_ah'):
            parts = mac.upper().replace("-", ":").split(":")
            addr_bytes = bytes(int(b, 16) for b in parts)
            prand = addr_bytes[0:3]
            expected_hash = addr_bytes[3:6]
            computed_hash = _btrpa_module._ah(irk_bytes, prand)
            return computed_hash == expected_hash
        else:
            logger.debug("btrpa-scan module loaded but no resolve function found")
            return False
    except Exception as e:
        logger.debug(f"RPA resolve error: {e}")
        return False


# ═══════════════════════════════════════════════════════════════════
#  Live Scanner — runs btrpa-scan as a managed subprocess
#  with GUI + JSON logging for real-time data feed into Aegis
# ═══════════════════════════════════════════════════════════════════

class BtrpaLiveScanner:
    """
    Manages a long-running btrpa-scan subprocess with --gui enabled.
    Reads the real-time CSV/JSON log to feed device data back into Aegis state.

    This gives us:
      - btrpa-scan's radar GUI + Leaflet map on a dedicated port
      - All BLE device data flowing into Aegis for unified alerting
      - RPA resolution handled natively by btrpa-scan
      - Distance estimation, RSSI windowing, proximity alerts
    """

    def __init__(self):
        self._proc: Optional[subprocess.Popen] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._running = False
        self._log_file: Optional[str] = None
        self._gui_port = CONFIG.get("btrpa_gui_port", 8089)
        self._gui_host = CONFIG.get("btrpa_gui_host", "0.0.0.0")
        self._devices: Dict[str, dict] = {}
        self._last_ingest = 0.0
        self._start_time = 0.0

    @property
    def running(self) -> bool:
        with self._lock:
            return self._running and self._proc is not None and self._proc.poll() is None

    @property
    def gui_url(self) -> str:
        """URL to the btrpa-scan GUI."""
        host = self._gui_host if self._gui_host != "0.0.0.0" else "127.0.0.1"
        return f"http://{host}:{self._gui_port}"

    def start(self, irk_hex: str = None, target_mac: str = None) -> bool:
        """
        Launch btrpa-scan with GUI + real-time JSON logging.
        Returns True if started successfully.
        """
        if self.running:
            logger.warning("btrpa live scanner already running")
            return True

        script = self._find_script()
        if not script:
            logger.error("btrpa-scan.py not found — cannot start live scanner")
            return False

        # Build the real-time log path
        log_dir = CONFIG.get("baseline_dir", "baselines")
        os.makedirs(log_dir, exist_ok=True)
        self._log_file = os.path.join(log_dir, "btrpa_live.jsonl")

        # Build command
        cmd = [sys.executable, script]

        # Scanning mode
        if target_mac:
            cmd.append(target_mac)
        else:
            cmd.append("--all")

        # GUI
        cmd.extend(["--gui", "--gui-port", str(self._gui_port)])

        # Real-time JSON log for data ingestion
        cmd.extend(["--log", self._log_file, "--log-format", "jsonl"])

        # IRK resolution
        if irk_hex:
            cmd.extend(["--irk", irk_hex])
        elif os.environ.get("BTRPA_IRK"):
            pass  # btrpa-scan reads BTRPA_IRK env var automatically

        # Environment / path-loss model
        env = CONFIG.get("btrpa_environment", "outdoor")
        if env:
            cmd.extend(["--environment", env])

        # RSSI windowing
        window = CONFIG.get("btrpa_rssi_window", 0)
        if window and window > 1:
            cmd.extend(["--rssi-window", str(window)])

        # Proximity alerts
        alert_dist = CONFIG.get("btrpa_alert_within", 0.0)
        if alert_dist > 0:
            cmd.extend(["--alert-within", str(alert_dist)])

        # Active scanning
        if CONFIG.get("btrpa_active_scan", False):
            cmd.append("--active")

        # GPS (enabled by default in btrpa-scan, --no-gps to disable)
        if not CONFIG.get("gps_enabled", True):
            cmd.append("--no-gps")

        # Extra args from config
        extra = CONFIG.get("btrpa_extra_args", [])
        if extra:
            cmd.extend(extra)

        # Quiet mode — we don't need terminal output, GUI + log is enough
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

            # Start log reader thread to ingest device data
            try:
                self._reader_thread = threading.Thread(
                    target=self._read_log_loop,
                    daemon=True,
                    name="btrpa-log-reader",
                )
                self._reader_thread.start()
            except Exception as thread_err:
                # Thread failed to start — terminate subprocess to prevent orphan
                logger.error(f"Failed to start reader thread: {thread_err}")
                self._running = False
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                self._proc = None
                return False

            logger.info(f"btrpa live scanner started (PID {self._proc.pid}), "
                        f"GUI at {self.gui_url}")
            return True

        except Exception as e:
            logger.error(f"Failed to start btrpa live scanner: {e}")
            self._running = False
            return False

    def stop(self):
        """Gracefully stop the btrpa-scan subprocess."""
        with self._lock:
            self._running = False

        if self._proc and self._proc.poll() is None:
            try:
                # Send SIGINT for graceful shutdown (btrpa-scan handles Ctrl+C)
                if hasattr(os, 'killpg'):
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGINT)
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
                except Exception:
                    pass

        self._proc = None

    def _read_log_loop(self):
        """
        Tail the JSONL log file written by btrpa-scan and ingest
        device detections into Aegis state.
        """
        # Wait for log file to appear
        for _ in range(30):
            if not self._running:
                return
            if self._log_file and os.path.exists(self._log_file):
                break
            time.sleep(0.5)

        if not self._log_file or not os.path.exists(self._log_file):
            logger.warning("btrpa log file never appeared — no data ingestion")
            return

        logger.info(f"Tailing btrpa log: {self._log_file}")

        try:
            with open(self._log_file, "r") as f:
                # Seek to end — we only want new entries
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
                    except json.JSONDecodeError:
                        continue
                    except Exception as e:
                        logger.debug(f"btrpa ingest error: {e}")
                        continue

        except Exception as e:
            if self._running:
                logger.error(f"btrpa log reader error: {e}")

    def _ingest_device(self, entry: dict):
        """
        Convert a btrpa-scan JSONL entry into Aegis BLE device state.

        btrpa-scan JSONL format (typical fields):
          address, name, rssi, rssi_avg, tx_power, distance_m,
          manufacturer_data, service_uuids, detection_count,
          first_seen, last_seen, is_rpa, irk_match, irk_label,
          gps_lat, gps_lon, gps_alt
        """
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

        # RPA info from btrpa-scan (it resolves natively)
        rpa_detected = entry.get("is_rpa", False)
        resolved_label = entry.get("irk_label", "") or ""
        identity_addr = entry.get("identity_address", "") or ""
        irk_match = entry.get("irk_match", False)

        # Distance from btrpa-scan's estimation
        distance_m = entry.get("distance_m", 0.0) or 0.0

        # GPS from btrpa-scan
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
                # Store btrpa-enhanced fields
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

            # Log RPA resolutions
            if irk_match and resolved_label:
                state.rpa_resolve_log.append({
                    "mac": mac,
                    "label": resolved_label,
                    "identity": identity_addr,
                    "timestamp": now,
                    "source": "btrpa-live",
                })

        # Store in local cache too
        self._devices[mac] = entry
        self._last_ingest = now

        # Queue to DB (use ref captured inside lock)
        queue_ble(dev_ref, gps_lat, gps_lon)

    def get_devices(self) -> List[dict]:
        """Return all devices seen by the live scanner."""
        return list(self._devices.values())

    def get_status(self) -> dict:
        """Status for API/dashboard."""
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

    def _find_script(self) -> Optional[str]:
        """Locate btrpa-scan.py on disk."""
        search_paths = []
        configured = CONFIG.get("btrpa_scan_path", "")
        if configured:
            search_paths.append(configured)

        search_paths.extend([
            os.path.expanduser("~/btrpa-scan"),
            os.path.join(os.path.dirname(__file__), "btrpa-scan"),      # <-- ADD THIS LINE
            os.path.join(os.path.dirname(__file__), "..", "btrpa-scan"),
            "/opt/btrpa-scan",
        ])

        for path in search_paths:
            script = os.path.join(path, "btrpa-scan.py")
            if os.path.isfile(script):
                return script

        # Also check if installed as a package (CLI entry point)
        import shutil
        which = shutil.which("btrpa-scan")
        if which:
            return which

        return None


# ═══════════════════════════════════════════════════════════════════
#  IRK Manager — stores known IRKs, resolves against them
# ═══════════════════════════════════════════════════════════════════

class BtrpaBridge:
    """
    Manages IRK storage and provides RPA resolution for Aegis-6.
    Also manages the live scanner when btrpa_scan_primary is enabled.
    """

    def __init__(self):
        self.irks: Dict[str, IRKEntry] = {}
        self._irk_file = os.path.join(
            CONFIG.get("baseline_dir", "baselines"), "known_irks.json"
        )
        self._lock = threading.Lock()
        self.available = _load_btrpa_module()
        self._load()

        # Live scanner (managed btrpa-scan subprocess with GUI)
        self.live_scanner = BtrpaLiveScanner()

    @property
    def is_primary(self) -> bool:
        """True if btrpa-scan is configured as the primary BLE scanner."""
        return (
            CONFIG.get("btrpa_scan_primary", False)
            and (self.available or self.live_scanner._find_script() is not None)
        )

    def start_live_scanner(self) -> bool:
        """
        Start the btrpa-scan live scanner with GUI.
        Called from ble_handler when btrpa is primary.
        """
        if not self.is_primary:
            return False

        # Build combined IRK if we have one stored
        irk = None
        with self._lock:
            if self.irks:
                # Use first IRK for now — btrpa-scan --irk-file for multiple
                irk = next(iter(self.irks.keys()))

        return self.live_scanner.start(irk_hex=irk)

    def stop_live_scanner(self):
        """Stop the managed btrpa-scan subprocess."""
        self.live_scanner.stop()

    def _load(self):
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

    def _save(self):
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
            except ValueError:
                pass
        return None

    def add_irk(self, irk_hex: str, label: str = "",
                identity_address: str = "") -> bool:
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
        return True

    def remove_irk(self, irk_hex: str) -> bool:
        clean = self._normalize_irk(irk_hex)
        if not clean:
            return False
        with self._lock:
            if clean in self.irks:
                del self.irks[clean]
                self._save()
                return True
        return False

    def resolve(self, mac: str) -> Optional[ResolveResult]:
        """Try to resolve an RPA against all known IRKs."""
        if not is_rpa(mac):
            return None
        if not self.available:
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

    def get_all(self) -> List[dict]:
        with self._lock:
            return [e.to_dict() for e in self.irks.values()]

    # ── Subprocess Integration (on-demand single scan) ────────────

    def run_scan(self, timeout: int = 30, irk_hex: str = None,
                 output_format: str = "json") -> Optional[dict]:
        """Launch btrpa-scan as a subprocess for a one-shot scan."""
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
                return json.loads(result.stdout)
            return {"stdout": result.stdout, "stderr": result.stderr}
        except subprocess.TimeoutExpired:
            logger.warning("btrpa-scan subprocess timed out")
            return None
        except Exception as e:
            logger.error(f"btrpa-scan subprocess error: {e}")
            return None

    def import_irks(self, data: str, fmt: str = "auto") -> List[dict]:
        """
        Import IRKs from various formats.
        Supported formats:
          - wireshark: Wireshark BLE identity resolving key table (CSV/text)
          - hci: HCI dump log with IRK entries
          - json: JSON array of {irk, label, identity_address}
          - auto: try to detect format

        Returns list of {"irk": ..., "label": ..., "status": "added"|"exists"|"invalid"}.
        """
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
                    irk = entry.get("irk", "")
                    label = entry.get("label", "")
                    identity = entry.get("identity_address", "")
                    results.append(self._try_import_irk(irk, label, identity))
            except json.JSONDecodeError:
                results.append({"irk": "", "label": "", "status": "invalid", "error": "Invalid JSON"})

        elif fmt == "wireshark":
            # Wireshark exports: "address","irk" or comma-separated
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#") or line.lower().startswith("address"):
                    continue
                # Strip quotes, split on comma or whitespace
                parts = [p.strip().strip('"').strip("'") for p in line.replace(",", " ").split()]
                if len(parts) >= 2:
                    # Could be addr,irk or irk,addr — detect by length
                    if len(parts[0].replace(":", "").replace("-", "")) == 32:
                        irk, addr = parts[0], parts[1] if len(parts) > 1 else ""
                    elif len(parts[1].replace(":", "").replace("-", "")) == 32:
                        addr, irk = parts[0], parts[1]
                    else:
                        continue
                    label = parts[2] if len(parts) > 2 else addr
                    results.append(self._try_import_irk(irk, label, addr))

        elif fmt == "hci":
            # HCI dump: look for lines containing IRK hex strings (32 hex chars)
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
                    irk = irk_match.group(1)
                    results.append(self._try_import_irk(irk, current_addr, current_addr))

        else:
            # Plain hex — one IRK per line
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                results.append(self._try_import_irk(line, "", ""))

        return results

    def _try_import_irk(self, irk_hex: str, label: str, identity: str) -> dict:
        """Attempt to add a single IRK, return status dict."""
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
        if stripped.startswith("[") or stripped.startswith("{"):
            return "json"
        if "IRK" in data or "irk:" in data.lower():
            return "hci"
        if '"' in data and "," in data:
            return "wireshark"
        return "plain"

    def get_status(self) -> dict:
        """Full status for dashboard/API."""
        return {
            "available": self.available,
            "is_primary": self.is_primary,
            "irk_count": len(self.irks),
            "script_found": self.live_scanner._find_script() is not None,
            "live_scanner": self.live_scanner.get_status(),
        }