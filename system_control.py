"""
Aegis-6 System Control — thin action layer.
Detection/start logic lives in hardware_detect.py.
This file keeps: stop ops, OUI download, system status, PCAP capture.

"""

import os
import struct
import threading
import time
import subprocess
import logging

from config import CONFIG
from state import state
from oui import load_oui_database
from hardware_detect import (
    get_hardware_status,
)

logger = logging.getLogger(__name__)

OUI_URLS = [
    "https://standards-oui.ieee.org/oui/oui.txt",
    "https://linuxnet.ca/ieee/oui.txt",
    "https://raw.githubusercontent.com/wireshark/wireshark/master/manuf",
]

# ── Lazy requests import (matches notifications.py pattern) ───────
_requests = None

def _get_requests():
    global _requests
    if _requests is None:
        try:
            import requests
            _requests = requests
        except ImportError:
            logger.warning("requests not installed — OUI download disabled")
    return _requests


# ── Stop Monitor Mode ────────────────────────────────────────────

def stop_monitor_mode(iface=None, phy=None, is_6g=False):
    """Restore interface to managed mode."""
    iface = iface or (CONFIG.get("wifi_interface_6g") if is_6g
                       else CONFIG.get("wifi_interface"))
    if not iface:
        return False, "No interface configured"
    try:
        for cmd in [["ip", "link", "set", iface, "down"],
                    ["iw", iface, "set", "type", "managed"],
                    ["ip", "link", "set", iface, "up"]]:
            r = subprocess.run(cmd, capture_output=True, timeout=5)
            if r.returncode != 0:
                err = r.stderr.decode(errors="replace").strip()
                logger.warning(f"Monitor stop command failed: {' '.join(cmd)} (rc={r.returncode}): {err}")
                return False, f"Command failed: {' '.join(cmd)} — {err}"
        with state.lock:
            if is_6g:
                state.monitor_mode_6g_active = False
            else:
                state.monitor_mode_active = False
        return True, f"Managed mode restored on {iface}"
    except subprocess.TimeoutExpired:
        return False, "Command timed out"
    except FileNotFoundError:
        return False, "iw/ip not found — install iw and iproute2"
    except Exception as e:
        return False, str(e)


# ── Stop BLE ──────────────────────────────────────────────────────

def stop_ble(iface=None):
    """Deactivate BLE interface."""
    iface = iface or CONFIG.get("ble_interface", "hci0")
    try:
        r = subprocess.run(["hciconfig", iface, "down"],
                           capture_output=True, timeout=5)
        if r.returncode != 0:
            err = r.stderr.decode(errors="replace").strip()
            logger.warning(f"BLE stop failed: hciconfig {iface} down (rc={r.returncode}): {err}")
            return False, f"hciconfig failed (rc={r.returncode})"
        with state.lock:
            state.ble_active = False
        return True, f"BLE stopped on {iface}"
    except Exception as e:
        return False, str(e)


# ── OUI Download ──────────────────────────────────────────────────

def download_oui_database():
    """Download latest IEEE OUI database and reload. Tries multiple mirrors."""
    requests = _get_requests()
    if not requests:
        return False, "requests library not installed (pip install requests)"

    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    }

    errors = []
    for url in OUI_URLS:
        try:
            logger.debug(f"Trying OUI download: {url}")
            resp = requests.get(url, timeout=60, stream=True, headers=headers)
            resp.raise_for_status()
            with open(CONFIG["oui_path"], "wb") as f:
                for chunk in resp.iter_content(chunk_size=8192):
                    f.write(chunk)
            load_oui_database()
            return True, f"Loaded {len(state.oui_db)} vendors from {url.split('/')[2]}"
        except requests.ConnectionError:
            errors.append(f"{url}: no connection")
        except Exception as e:
            errors.append(f"{url}: {e}")
            continue

    return False, f"All sources failed: {'; '.join(errors)}"

# ── System Status (dashboard endpoint) ───────────────────────────

def get_system_status():
    """
    Aggregate system status for the dashboard.
    Returns all fields the dashboard update() loop expects.
    """
    import time as _time

    hw = get_hardware_status()

    uptime_sec = _time.time() - getattr(state, "start_time", _time.time())
    hours, rem = divmod(int(uptime_sec), 3600)
    mins, secs = divmod(rem, 60)
    uptime_str = f"{hours:02d}:{mins:02d}" if hours < 100 else f"{hours}h"

    with state.lock:
        wifi_count = sum(
            1 for k in state.device_history
            if not k.startswith("deauth_")
        )
        ble_count = len(state.ble_devices)
        chain_count = len(state.reported_chains)
        alert_count = len(state.recent_alerts)
        channel = state.current_channel
        gps = state.gps_cache.copy() if hasattr(state, "gps_cache") else {}
        # Add computed 'fix' and 'fix_type' fields for frontend indicator
        try:
            gps_mode = int(gps.get("mode", 0))
        except (TypeError, ValueError):
            gps_mode = 0
        gps["fix"] = gps_mode >= 1  # 1=WiFi, 2=2D sat, 3=3D sat
        gps["fix_type"] = (
            "3D" if gps_mode == 3 else
            "2D" if gps_mode == 2 else
            "WiFi" if gps_mode == 1 else
            "none"
        )

    rules_triggered = 0
    if state.rules_engine:
        try:
            stats = state.rules_engine.get_rules_status()
            rules_triggered = sum(stats.get("trigger_counts", {}).values())
        except Exception as e:
            logger.error(f"Failed to get rules engine status: {e}")

    return {
        # ── Counts (stat grid) ──
        "wifi_count": wifi_count,
        "ble_count": ble_count,
        "chain_count": chain_count,
        "rules_triggered": rules_triggered,
        "alert_count": alert_count,
        "uptime": uptime_str,

        # ── System state ──
        "monitor_mode": state.monitor_mode_active,
        "monitor_mode_6g": state.monitor_mode_6g_active,
        "ble_active": state.ble_active,
        "countermeasures": state.countermeasures_active,
        "channel": channel,
        "gps": gps,
        "pcap_active": state.pcap_active,

        # ── Config info ──
        "setup_complete": CONFIG.get("setup_complete", False),
        "ingest_mode": CONFIG.get("ingest_mode", "live"),
        "wifi_interface": CONFIG.get("wifi_interface", ""),
        "wifi_interface_6g": CONFIG.get("wifi_interface_6g", ""),

        # ── Hardware (for settings modal) ──
        "wifi_adapters": hw.get("wifi_adapters", []),
        "ble_interfaces": hw.get("ble_interfaces", []),
        "antenna": hw.get("antenna", {}),
        "mission": state.active_mission,
    }


# ── PCAP Capture ──────────────────────────────────────────────────

class ThreadSafePcapWriter:
    """Minimal thread-safe pcap writer using raw file I/O.

    Scapy's PcapWriter is not thread-safe and corrupts files under concurrent
    writes from sniff callbacks. This writer uses a lock and explicit flush
    to guarantee atomic packet writes.
    """
    PCAP_GLOBAL_HEADER = struct.pack(
        '<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127  # radiotap
    )

    def __init__(self, filepath):
        self._lock = threading.Lock()
        self._f = None
        self._closed = False
        try:
            self._f = open(filepath, 'wb')
            self._f.write(self.PCAP_GLOBAL_HEADER)
            self._f.flush()
        except Exception:
            self._closed = True
            if self._f:
                self._f.close()
            raise

    def write(self, pkt):
        """Write a single packet (bytes or scapy packet) atomically."""
        raw = bytes(pkt)
        ts = float(pkt.time) if hasattr(pkt, 'time') else time.time()
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        pkt_hdr = struct.pack('<IIII', ts_sec, ts_usec, len(raw), len(raw))
        with self._lock:
            if self._closed or self._f is None:
                return
            self._f.write(pkt_hdr + raw)
            self._f.flush()

    def close(self):
        with self._lock:
            if not self._closed and self._f is not None:
                self._closed = True
                self._f.flush()
                self._f.close()


def start_pcap_capture(filename=None):
    """Start packet capture to file."""
    if state.pcap_active:
        return False, "PCAP capture already running"

    if not filename:
        ts = time.strftime("%Y%m%d_%H%M%S")
        filename = f"aegis6_{ts}.pcap"

    filepath = os.path.join(CONFIG.get("pcap_dir", "captures"), filename)
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
    except OSError as e:
        return False, f"Failed to create pcap directory: {e}"

    try:
        writer = ThreadSafePcapWriter(filepath)
        with state.lock:
            state.pcap_writer = writer
            state.pcap_file = filepath
            state.pcap_start_time = time.time()
            state.pcap_active = True  # set LAST so writer is ready
        logger.info(f"PCAP capture started: {filepath}")
        return True, filepath
    except Exception as e:
        return False, str(e)


def stop_pcap_capture():
    """Stop packet capture."""
    if not state.pcap_active:
        return False, "No capture running"

    try:
        with state.lock:
            state.pcap_active = False  # stop writes FIRST
            writer = state.pcap_writer
            state.pcap_writer = None
            filepath = state.pcap_file
            state.pcap_file = None
            state.pcap_start_time = 0.0
        # close outside lock to avoid blocking sniff thread
        if writer:
            writer.close()
        logger.info(f"PCAP capture stopped: {filepath}")
        return True, filepath
    except Exception as e:
        return False, str(e)


def check_pcap_rotation():
    """
    Check if the active PCAP file needs rotation (size or duration).
    Called periodically from packet_handler. Returns True if rotated.
    """
    if not state.pcap_active or not state.pcap_file:
        return False

    max_mb = CONFIG.get("pcap_max_size_mb", 100)
    max_sec = CONFIG.get("pcap_max_duration_sec", 3600)
    rotated = False

    # Check duration
    elapsed = time.time() - state.pcap_start_time
    if max_sec > 0 and elapsed >= max_sec:
        rotated = True

    # Check file size
    if not rotated and max_mb > 0:
        try:
            size_mb = os.path.getsize(state.pcap_file) / (1024 * 1024)
            if size_mb >= max_mb:
                rotated = True
        except OSError as e:
            logger.debug(f"System power control operation failed: {e}")

    if rotated:
        old_file = state.pcap_file
        logger.info(f"PCAP rotation triggered (elapsed={elapsed:.0f}s): {old_file}")
        stop_pcap_capture()
        # Start new capture with fresh timestamp
        start_pcap_capture()

    return rotated
