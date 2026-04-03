"""
Aegis-6 Hardware Detection & Antenna Management
Authoritative source for all hardware detection, adapter enumeration,
monitor mode start, BLE start, GPS detection, antenna profiles,
and the auto-setup wizard.
"""

import glob
import logging
import os
import re
import subprocess
import time
from typing import Dict, List, Optional

from config import CONFIG, typed_config, save_config
from state import state

logger = logging.getLogger(__name__)

IS_WINDOWS = os.name == "nt"
_MISSING = object()


def _snapshot_config_keys(*keys):
    return {key: CONFIG.get(key, _MISSING) for key in keys}


def _restore_config_keys(snapshot):
    for key, value in snapshot.items():
        if value is _MISSING:
            CONFIG.pop(key, None)
        else:
            CONFIG[key] = value


# ═══════════════════════════════════════════════════════════════════
#  Known Hardware Databases
# ═══════════════════════════════════════════════════════════════════

KNOWN_WIFI_ADAPTERS = {
    ("0e8d", "7961"): {
        "name": "ALFA AWUS036AXML",
        "chipset": "mt7921au",
        "wifi6e": True,
        "monitor": True,
        "bands": ["2.4GHz", "5GHz", "6GHz"],
        "default_gain": 5.0,
        "note": "WiFi 6E tri-band — primary adapter",
    },
    ("0e8d", "7922"): {
        "name": "ALFA AWUS036AXM",
        "chipset": "mt7921au",
        "wifi6e": True,
        "monitor": True,
        "bands": ["2.4GHz", "5GHz", "6GHz"],
        "default_gain": 5.0,
        "note": "WiFi 6E tri-band",
    },
    ("0b05", "17d2"): {
        "name": "MediaTek MT7921AU (generic)",
        "chipset": "mt7921au",
        "wifi6e": True,
        "monitor": True,
        "bands": ["2.4GHz", "5GHz", "6GHz"],
        "default_gain": 3.0,
        "note": "WiFi 6E capable",
    },
    ("0cf3", "9271"): {
        "name": "Atheros AR9271",
        "chipset": "ath9k_htc",
        "wifi6e": False,
        "monitor": True,
        "bands": ["2.4GHz"],
        "default_gain": 5.0,
        "note": "Legacy 2.4GHz only",
    },
    ("0bda", "8812"): {
        "name": "Realtek RTL8812AU",
        "chipset": "rtl8812au",
        "wifi6e": False,
        "monitor": True,
        "bands": ["2.4GHz", "5GHz"],
        "default_gain": 5.0,
        "note": "AC1200 dual-band",
    },
    ("0bda", "b812"): {
        "name": "Realtek RTL8812BU",
        "chipset": "rtl8812bu",
        "wifi6e": False,
        "monitor": True,
        "bands": ["2.4GHz", "5GHz"],
        "default_gain": 5.0,
        "note": "AC1200 dual-band",
    },
}

# Driver-based fallback lookup (when USB ID isn't matched)
KNOWN_CHIPSETS = {
    "mt7921": {
        "name": "ALFA AWUS036AXML",
        "wifi6e": True,
        "monitor": True,
        "note": "WiFi 6E tri-band — recommended primary adapter",
    },
    "mt7612": {
        "name": "ALFA AWUS036ACM",
        "wifi6e": False,
        "monitor": True,
        "note": "AC1200 dual-band — good secondary adapter",
    },
    "rtl8812au": {
        "name": "ALFA AWUS036ACH",
        "wifi6e": False,
        "monitor": True,
        "note": "AC1200 dual-band — wide Linux support",
    },
    "rtl8812bu": {
        "name": "Realtek 8812BU",
        "wifi6e": False,
        "monitor": True,
        "note": "AC1200 dual-band",
    },
    "ath9k_htc": {
        "name": "Atheros AR9271",
        "wifi6e": False,
        "monitor": True,
        "note": "Legacy 2.4GHz only",
    },
    "iwlwifi": {
        "name": "Intel WiFi (built-in)",
        "wifi6e": False,  # overridden by _supports_6ghz() dynamic check
        "monitor": True,  # AX200/210/211 support monitor mode on Linux
        "note": "Internal card — usually can't do monitor mode",
    },
}

KNOWN_GPS_DEVICES = {
    ("067b", "23a3"): "GlobalSat BU-353N (Prolific)",
    ("067b", "2303"): "GlobalSat BU-353S4 (Prolific)",
    ("10c4", "ea60"): "u-blox / CP2102 GPS",
    ("1546", "01a7"): "u-blox 7 GPS",
    ("1546", "01a8"): "u-blox 8 GPS",
}


# ═══════════════════════════════════════════════════════════════════
#  Antenna Profiles
# ═══════════════════════════════════════════════════════════════════

ANTENNA_PROFILES = {
    "stock_axml": {
        "name": "Stock AWUS036AXML Rubber Ducks",
        "gain_dbi": 5.0,
        "type": "omni",
        "beam_h": 360,
        "beam_v": 90,
        "bands": ["2.4", "5", "6"],
        "jitter_threshold": 12.0,
        "guidance": (
            "Omni-directional — good for 360° scanning. "
            "Place upright for best coverage. No aiming needed."
        ),
    },
    "apa_m25_6e": {
        "name": "ALFA APA-M25-6E Panel",
        "gain_dbi": 10.0,
        "type": "directional",
        "beam_h": 45,
        "beam_v": 90,
        "bands": ["2.4", "5", "6"],
        "jitter_threshold": 18.0,
        "guidance": (
            "Directional panel — aim the ALFA logo side toward the area of interest. "
            "Best for locating rogue APs: sweep slowly left-to-right and watch signal "
            "strength. Strongest signal = AP direction. NOT for 360° passive monitoring."
        ),
    },
    "alfa_9dbi_omni": {
        "name": "ALFA 9dBi Omni",
        "gain_dbi": 9.0,
        "type": "omni",
        "beam_h": 360,
        "beam_v": 60,
        "bands": ["2.4", "5"],
        "jitter_threshold": 14.0,
        "guidance": "Extended range omni. Good for outdoor / wardriving.",
    },
    "custom": {
        "name": "Custom Antenna",
        "gain_dbi": 5.0,
        "type": "omni",
        "beam_h": 360,
        "beam_v": 90,
        "bands": ["2.4", "5", "6"],
        "jitter_threshold": 12.0,
        "guidance": "Set gain manually via config.",
    },
}


# ═══════════════════════════════════════════════════════════════════
#  Low-Level Helpers (Linux only)
# ═══════════════════════════════════════════════════════════════════


def _get_usb_id(iface_name: str) -> tuple:
    """Get USB vendor:product ID for a network interface."""
    if IS_WINDOWS:
        return "", ""
    try:
        device_path = f"/sys/class/net/{iface_name}/device"
        real_path = os.path.realpath(device_path)
        path = real_path
        for _ in range(10):
            vid_path = os.path.join(path, "idVendor")
            pid_path = os.path.join(path, "idProduct")
            if os.path.exists(vid_path) and os.path.exists(pid_path):
                with open(vid_path) as f:
                    vid = f.read().strip()
                with open(pid_path) as f:
                    pid = f.read().strip()
                return vid, pid
            path = os.path.dirname(path)
    except Exception as e:
        logger.error(f"Failed to get VID/PID for interface {iface_name}: {e}")
    return "", ""


def _get_driver(iface_name: str) -> str:
    """Get kernel driver name for an interface."""
    if IS_WINDOWS:
        return ""
    try:
        link = os.readlink(f"/sys/class/net/{iface_name}/device/driver")
        return os.path.basename(link)
    except Exception as e:
        logger.error(f"Failed to get driver for interface {iface_name}: {e}")
        return ""


def _get_phy_for_iface(iface_name: str) -> str:
    """Get PHY name (e.g. 'phy0') for a wireless interface."""
    if IS_WINDOWS:
        return ""
    try:
        phy_path = f"/sys/class/net/{iface_name}/phy80211/name"
        if os.path.exists(phy_path):
            with open(phy_path) as f:
                return f.read().strip()
        r = subprocess.run(
            ["iw", "dev", iface_name, "info"], capture_output=True, text=True, timeout=5
        )
        for line in r.stdout.splitlines():
            if "wiphy" in line:
                idx = line.strip().split()[-1]
                return f"phy{idx}"
    except Exception as e:
        logger.error(f"Failed to get PHY for interface {iface_name}: {e}")
    return ""


def _get_iface_mode(iface_name: str) -> str:
    """Get current mode of interface (managed/monitor/etc)."""
    if IS_WINDOWS:
        return "unknown"
    try:
        r = subprocess.run(
            ["iw", "dev", iface_name, "info"], capture_output=True, text=True, timeout=5
        )
        for line in r.stdout.splitlines():
            if "type" in line:
                return line.strip().split()[-1]
    except Exception as e:
        logger.error(f"Failed to get interface mode for {iface_name}: {e}")
    return "unknown"


def _get_iface_mac(iface_name: str) -> str:
    """Get MAC address for an interface."""
    if IS_WINDOWS:
        return ""
    try:
        r = subprocess.run(
            ["iw", "dev", iface_name, "info"], capture_output=True, text=True, timeout=5
        )
        for line in r.stdout.splitlines():
            if "addr" in line:
                return line.strip().split()[-1]
    except Exception as e:
        logger.error(f"Failed to get MAC address for interface {iface_name}: {e}")
    return ""


def _supports_monitor(iface_name: str) -> bool:
    """Check if interface supports monitor mode."""
    if IS_WINDOWS:
        return False
    try:
        phy = _get_phy_for_iface(iface_name)
        if phy:
            r = subprocess.run(
                ["iw", phy, "info"], capture_output=True, text=True, timeout=5
            )
            return "monitor" in r.stdout.lower()
    except Exception as e:
        logger.error(f"Failed to check monitor mode support for {iface_name}: {e}")
    return True  # Assume yes if can't check


def _supports_6ghz(iface_name: str) -> bool:
    """Check if the interface's PHY supports 6GHz frequencies."""
    if IS_WINDOWS:
        return False
    try:
        phy = _get_phy_for_iface(iface_name)
        if phy:
            r = subprocess.run(
                ["iw", phy, "info"], capture_output=True, text=True, timeout=5
            )
            return "5955" in r.stdout or "6 GHz" in r.stdout
    except Exception as e:
        logger.error(f"Failed to check 6GHz support for {iface_name}: {e}")
    return False


# ═══════════════════════════════════════════════════════════════════
#  WiFi Adapter Detection
# ═══════════════════════════════════════════════════════════════════


def detect_wifi_adapters() -> List[Dict]:
    """
    Detect all WiFi adapters with driver, chipset, mode, and capability info.
    Tries USB ID matching first, falls back to driver-based matching.
    Returns list of dicts sorted by recommendation score.
    """
    if IS_WINDOWS:
        return []

    adapters = []
    try:
        net_dir = "/sys/class/net"
        for iface_name in os.listdir(net_dir):
            wireless_dir = os.path.join(net_dir, iface_name, "wireless")
            phy_dir = os.path.join(net_dir, iface_name, "phy80211")
            if not (os.path.exists(wireless_dir) or os.path.exists(phy_dir)):
                continue

            vid, pid = _get_usb_id(iface_name)
            phy = _get_phy_for_iface(iface_name)
            mode = _get_iface_mode(iface_name)
            mac = _get_iface_mac(iface_name)
            driver = _get_driver(iface_name)
            known_usb = KNOWN_WIFI_ADAPTERS.get((vid, pid))

            adapter = {
                "interface": iface_name,
                "phy": phy,
                "mode": mode,
                "mac": mac,
                "driver": driver,
                "usb_vid": vid,
                "usb_pid": pid,
                "chipset_id": "",
                "chipset_name": "",
                "wifi6e": False,
                "supports_monitor": _supports_monitor(iface_name),
                "recommended": False,
                "recommendation_score": 0,
                "note": "",
                "status": "unknown",
                "status_label": "Unknown",
                "status_color": "gray",
            }

            # First try: USB ID match (most accurate)
            if known_usb:
                adapter["chipset_id"] = known_usb["chipset"]
                adapter["chipset_name"] = known_usb["name"]
                adapter["wifi6e"] = known_usb["wifi6e"]
                adapter["supports_monitor"] = known_usb["monitor"]
                adapter["note"] = known_usb["note"]
            else:
                # Fallback: driver-based match
                driver_lower = driver.lower()
                for sig, info in KNOWN_CHIPSETS.items():
                    if sig in driver_lower:
                        adapter["chipset_name"] = info["name"]
                        adapter["wifi6e"] = adapter["wifi6e"] or info["wifi6e"]
                        adapter["supports_monitor"] = info["monitor"]
                        adapter["note"] = info["note"]
                        break

            # Double-check 6GHz via PHY capabilities
            if not adapter["wifi6e"]:
                adapter["wifi6e"] = _supports_6ghz(iface_name)

            # Score for recommendation sorting
            score = 0
            if adapter["supports_monitor"]:
                score += 10
            if adapter["wifi6e"]:
                score += 5
            if adapter["mode"] == "monitor":
                score += 3
            if "mt7921" in driver.lower():
                score += 8  # Best supported chipset
            adapter["recommendation_score"] = score
            adapter["recommended"] = score >= 15

            # Status labels
            if mode == "monitor":
                adapter["status"] = "monitor"
                adapter["status_label"] = "Monitor Mode ✓"
                adapter["status_color"] = "green"
            elif mode == "managed":
                adapter["status"] = "managed"
                adapter["status_label"] = "Managed — Ready"
                adapter["status_color"] = "blue"
            else:
                adapter["status"] = "other"
                adapter["status_label"] = mode
                adapter["status_color"] = "gray"

            adapters.append(adapter)

    except FileNotFoundError:
        logger.debug("sysfs net directory not found — expected on non-Linux")
    except Exception as e:
        logger.debug(f"WiFi adapter detection error: {e}")

    adapters.sort(key=lambda a: a["recommendation_score"], reverse=True)
    return adapters


# ═══════════════════════════════════════════════════════════════════
#  BLE Detection
# ═══════════════════════════════════════════════════════════════════


def detect_ble_interfaces() -> List[Dict]:
    """Detect available BLE interfaces using btmgmt (hciconfig-free)."""
    if IS_WINDOWS:
        return []

    interfaces = []
    try:
        r = subprocess.run(
            ["btmgmt", "info"], capture_output=True, text=True, timeout=5
        )
        current = None
        for line in r.stdout.splitlines():
            m = re.match(r"^(hci\d+):", line)
            if m:
                if current:
                    interfaces.append(current)
                current = {
                    "name": m.group(1),
                    "mac": "",
                    "status": "down",
                    "status_label": "Down",
                    "status_color": "red",
                }
            elif current:
                if "addr" in line.lower():
                    parts = line.strip().split()
                    for i, p in enumerate(parts):
                        if p.lower() in ("addr", "address:") and i + 1 < len(parts):
                            current["mac"] = parts[i + 1]
                if "powered: yes" in line.lower():
                    current["status"] = "up"
                    current["status_label"] = "Up & Running ✓"
                    current["status_color"] = "green"
        if current:
            interfaces.append(current)
        # De-duplicate: keep the first (richest) entry per interface name
        seen = {}
        for iface in interfaces:
            name = iface["name"]
            if name not in seen or (not seen[name].get("mac") and iface.get("mac")):
                seen[name] = iface
        interfaces = list(seen.values())

    except FileNotFoundError:
        pass
    # Always fall back to /sys if btmgmt found nothing
    if not interfaces:
        logger.debug("btmgmt returned no interfaces — using /sys fallback")
        try:
            for hci_path in sorted(glob.glob("/sys/class/bluetooth/hci*")):
                name = os.path.basename(hci_path)
                addr_file = os.path.join(hci_path, "address")
                mac = ""
                try:
                    with open(addr_file) as f:
                        mac = f.read().strip()
                except Exception as e:
                    logger.error(f"Failed to read MAC address from {addr_file}: {e}")
                interfaces.append(
                    {
                        "name": name,
                        "mac": mac,
                        "status": "up",
                        "status_label": "Up & Running ✓",
                        "status_color": "green",
                    }
                )
        except Exception as e:
            logger.debug(f"BLE detection error: {e}")
    return interfaces


# ═══════════════════════════════════════════════════════════════════
#  GPS Detection
# ═══════════════════════════════════════════════════════════════════


def detect_gps_device() -> Dict:
    """Detect connected GPS receiver (BU-353N, u-blox, etc.)."""
    result = {
        "found": False,
        "name": "",
        "port": "",
        "backend": "none",
        "method": "",
    }

    if IS_WINDOWS:
        return result

    # Method 1: Check gpsd
    try:
        r = subprocess.run(
            ["gpspipe", "-w", "-n", "1"], capture_output=True, text=True, timeout=5
        )
        if r.returncode == 0 and r.stdout.strip():
            result["found"] = True
            result["backend"] = "gpsd"
            result["method"] = "gpsd"
            result["name"] = "GPS via gpsd"
            return result
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Method 2: USB ID scan
    try:
        r = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            m = re.search(r"ID\s+([0-9a-f]{4}):([0-9a-f]{4})", line, re.I)
            if m:
                vid, pid = m.group(1), m.group(2)
                name = KNOWN_GPS_DEVICES.get((vid, pid))
                if name:
                    result["found"] = True
                    result["name"] = name
                    result["method"] = "usb_id"
                    break
    except Exception as e:
        logger.error(f"Failed to scan GPS devices via USB ID: {e}")

    # Method 3: Check serial ports
    if not result["found"]:
        for port in sorted(glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*")):
            result["found"] = True
            result["name"] = result["name"] or f"Serial GPS on {port}"
            result["port"] = port
            result["method"] = result["method"] or "serial_port"
            break

    # Determine backend
    if result["found"] and result["backend"] == "none":
        result["backend"] = "serial"

    return result


# ═══════════════════════════════════════════════════════════════════
#  Monitor Mode Start (merged: 6GHz param + airmon fallback)
# ═══════════════════════════════════════════════════════════════════


def start_monitor_mode(iface=None, phy=None, is_6g=False) -> tuple:
    """
    Put interface into monitor mode.
    Tries iw first, falls back to airmon-ng.
    Returns (success: bool, message: str).
    """
    if IS_WINDOWS:
        return False, "Monitor mode not supported on Windows"

    tc = typed_config()
    iface = iface or (
        CONFIG.get("wifi_interface_6g") if is_6g else tc.wifi.interface
    )
    phy = phy or (CONFIG.get("wifi_phy_6g") if is_6g else tc.wifi.phy)
    if not iface:
        return False, f"No {'6GHz ' if is_6g else ''}interface configured"

    # ALWAYS unblock rfkill first — interface can be in monitor mode but rfkill-blocked
    rfkill_was_blocked = False
    try:
        r = subprocess.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=5)
        if "Soft blocked: yes" in r.stdout:
            rfkill_was_blocked = True
            logger.info(f"WiFi rfkill soft-blocked — unblocking")
        subprocess.run(["rfkill", "unblock", "wifi"], capture_output=True, timeout=5)
        if rfkill_was_blocked:
            # Give the kernel a moment to re-enable the interface
            time.sleep(0.5)
    except Exception as e:
        logger.debug(f"rfkill check/unblock: {e}")

    # Already in monitor?
    try:
        r = subprocess.run(
            ["iw", "dev", iface, "info"], capture_output=True, text=True, timeout=5
        )
        if "monitor" in r.stdout.lower():
            # Re-apply monitor flags to ensure 'control otherbss' is set
            # (adapter may have been put in monitor without these flags)
            try:
                subprocess.run(["ip", "link", "set", iface, "down"],
                               capture_output=True, timeout=5)
                r2 = subprocess.run(
                    ["iw", iface, "set", "monitor", "control", "otherbss"],
                    capture_output=True, text=True, timeout=5,
                )
                if r2.returncode != 0:
                    logger.debug(f"Re-apply 'control otherbss' failed: {r2.stderr.strip()}")
                subprocess.run(["ip", "link", "set", iface, "up"],
                               capture_output=True, timeout=5)
            except Exception as e:
                logger.debug(f"Re-apply monitor flags: {e}")
                # Ensure interface is UP even if flag re-apply failed
                try:
                    subprocess.run(["ip", "link", "set", iface, "up"],
                                   capture_output=True, timeout=5)
                except Exception:
                    pass
            with state.lock:
                if is_6g:
                    state._sensor.monitor_mode_6g_active = True
                else:
                    state._sensor.monitor_mode_active = True
            msg = f"{iface} already in monitor mode (flags refreshed)"
            if rfkill_was_blocked:
                msg += " (rfkill unblocked)"
            return True, msg
    except Exception as e:
        logger.error(f"Failed to check monitor mode status for {iface}: {e}")

    # Method 1: iw (preferred)
    # Use 'control otherbss' flags so the firmware delivers ALL frames
    # including beacons from non-associated APs. Without these flags,
    # MediaTek/mt76 drivers silently filter beacon frames.
    try:
        subprocess.run(["ip", "link", "set", iface, "down"],
                       capture_output=True, text=True, timeout=5)

        # Try with 'control otherbss' first (needed for beacon capture)
        r = subprocess.run(
            ["iw", iface, "set", "monitor", "control", "otherbss"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode != 0:
            # Fallback: some drivers don't support these flags
            logger.debug(f"'control otherbss' failed ({r.stderr.strip()}), trying 'none'")
            r = subprocess.run(
                ["iw", iface, "set", "monitor", "none"],
                capture_output=True, text=True, timeout=5,
            )
            if r.returncode != 0:
                raise RuntimeError(f"iw set monitor: {r.stderr.strip()}")

        r = subprocess.run(["ip", "link", "set", iface, "up"],
                           capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            raise RuntimeError(f"ip link set up: {r.stderr.strip()}")

        with state.lock:
            if is_6g:
                state._sensor.monitor_mode_6g_active = True
            else:
                state._sensor.monitor_mode_active = True
        return True, f"Monitor mode active on {iface} (iw)"

    except Exception as iw_err:
        logger.debug(f"iw monitor failed: {iw_err}, trying airmon-ng")

    # Method 2: airmon-ng fallback
    try:
        r = subprocess.run(
            ["airmon-ng", "start", iface], capture_output=True, text=True, timeout=15
        )
        if r.returncode == 0:
            new_iface = iface + "mon"
            if os.path.exists(f"/sys/class/net/{new_iface}"):
                with state.lock:
                    if is_6g:
                        CONFIG["wifi_interface_6g"] = new_iface
                        state._sensor.monitor_mode_6g_active = True
                    else:
                        CONFIG["wifi_interface"] = new_iface
                        state._sensor.monitor_mode_active = True
                return True, f"Monitor mode active on {new_iface} (airmon-ng)"
            else:
                with state.lock:
                    if is_6g:
                        state._sensor.monitor_mode_6g_active = True
                    else:
                        state._sensor.monitor_mode_active = True
                return True, f"Monitor mode active on {iface} (airmon-ng)"
        return False, f"airmon-ng failed: {r.stderr.strip()}"
    except FileNotFoundError:
        return False, "Neither iw nor airmon-ng succeeded"
    except Exception as e:
        return False, str(e)


# ═══════════════════════════════════════════════════════════════════
#  BLE Start
# ═══════════════════════════════════════════════════════════════════


def start_ble(iface=None) -> tuple:
    """Activate BLE interface using btmgmt (hciconfig-free)."""
    if IS_WINDOWS:
        return False, "BLE hardware control not supported on Windows"

    tc = typed_config()
    iface = iface or tc.ble.interface
    # Validate interface name to prevent command injection via bluetoothctl
    if not re.fullmatch(r"hci\d{1,3}", iface):
        return False, f"Invalid BLE interface name: {iface}"
    idx = re.sub(r"[^0-9]", "", iface) or "0"

    # Try btmgmt first
    try:
        r = subprocess.run(
            ["btmgmt", "--index", idx, "power", "on"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        state.ble_active = True
        logger.info(f"BLE: {iface} activated via btmgmt")
        return True, f"BLE active on {iface}"
    except FileNotFoundError:
        pass
    except Exception as e:
        logger.debug(f"btmgmt power on failed: {e}")

    # Fall back to bluetoothctl
    try:
        script = f"select {iface}\npower on\nquit\n"
        r = subprocess.run(
            ["bluetoothctl"], input=script, capture_output=True, text=True, timeout=8
        )
        state.ble_active = True
        logger.info(f"BLE: {iface} activated via bluetoothctl")
        return True, f"BLE active on {iface}"
    except Exception as e:
        return False, str(e)


# ═══════════════════════════════════════════════════════════════════
#  Antenna Management
# ═══════════════════════════════════════════════════════════════════


def set_antenna_profile(profile_id: str, custom_gain: float = None) -> dict:
    """Switch antenna profile and update config."""
    profile = ANTENNA_PROFILES.get(profile_id)
    if not profile:
        return {"error": f"Unknown profile: {profile_id}", "status_code": 400}

    gain = (
        custom_gain if (profile_id == "custom" and custom_gain is not None) else profile["gain_dbi"]
    )

    snapshot = _snapshot_config_keys(
        "antenna_profile",
        "antenna_gain_dbi",
        "jitter_threshold",
    )
    CONFIG["antenna_profile"] = profile_id
    CONFIG["antenna_gain_dbi"] = gain
    CONFIG["jitter_threshold"] = profile["jitter_threshold"]
    if not save_config(CONFIG):
        _restore_config_keys(snapshot)
        return {"error": "Failed to persist antenna profile", "status_code": 500}

    state.hw_status["antenna"] = {"id": profile_id, "gain_dbi": gain, **profile}
    logger.info(f"Antenna profile changed: {profile['name']} ({gain} dBi)")

    return {
        "profile": profile_id,
        "name": profile["name"],
        "gain_dbi": gain,
        "type": profile["type"],
        "guidance": profile["guidance"],
    }


def get_antenna_profiles() -> list:
    """Return all available antenna profiles."""
    current = CONFIG.get("antenna_profile", "stock_axml")
    return [
        {"id": pid, "active": pid == current, **profile}
        for pid, profile in ANTENNA_PROFILES.items()
    ]


def get_active_antenna() -> dict:
    """Return the currently active antenna profile."""
    pid = CONFIG.get("antenna_profile", "stock_axml")
    profile = ANTENNA_PROFILES.get(pid, ANTENNA_PROFILES["stock_axml"])
    return {"id": pid, "gain_dbi": CONFIG.get("antenna_gain_dbi", 5.0), **profile}


# ═══════════════════════════════════════════════════════════════════
#  Full Hardware Status
# ═══════════════════════════════════════════════════════════════════


def get_hardware_status() -> Dict:
    """Full hardware status for dashboard / setup wizard."""
    wifi = detect_wifi_adapters()
    ble = detect_ble_interfaces()
    gps = detect_gps_device()
    antenna = get_active_antenna()

    primary_rec = None
    secondary_rec = None
    for a in wifi:
        if a["supports_monitor"]:
            if not primary_rec:
                primary_rec = a
            elif not secondary_rec and a["wifi6e"] != primary_rec.get("wifi6e"):
                secondary_rec = a

    return {
        "wifi_adapters": wifi,
        "ble_interfaces": ble,
        "gps": gps,
        "antenna": antenna,
        "monitor_mode": getattr(state, "monitor_mode_active", False),
        "ble_active": getattr(state, "ble_active", False),
        "recommendations": {
            "primary_wifi": primary_rec["interface"] if primary_rec else None,
            "primary_phy": primary_rec["phy"] if primary_rec else None,
            "secondary_wifi": secondary_rec["interface"] if secondary_rec else None,
            "secondary_phy": secondary_rec["phy"] if secondary_rec else None,
            "ble": ble[0]["name"] if ble else None,
            "gps_backend": gps["backend"],
        },
    }


# ═══════════════════════════════════════════════════════════════════
#  Setup Wizard — First Run Auto-Config
# ═══════════════════════════════════════════════════════════════════


def run_auto_setup() -> Dict:
    """
    Auto-detect hardware and apply best config.
    Called from setup wizard or first boot.
    """
    tc = typed_config()
    changes = []
    config_snapshot = _snapshot_config_keys(
        "wifi_interface",
        "wifi_phy",
        "wifi_interface_6g",
        "wifi_phy_6g",
        "enable_6g",
        "gps_port",
        "ble_interface",
        "antenna_gain_dbi",
        "jitter_threshold",
    )

    logger.info("=" * 50)
    logger.info("Hardware auto-detection starting...")
    logger.info("=" * 50)

    if IS_WINDOWS:
        changes.append("Windows: hardware auto-detection skipped")
        state.hw_status = get_hardware_status()
        return {
            "success": False,
            "steps": [{"status": "warn", "message": c} for c in changes],
        }

    # ── WiFi Adapters ────────────────────────────────────────
    adapters = detect_wifi_adapters()

    if not adapters:
        logger.error("No WiFi adapters found")
        changes.append("⚠ No WiFi adapters detected")
    else:
        for a in adapters:
            logger.info(
                f"  WiFi: {a['interface']} ({a['phy']}) — "
                f"{a.get('chipset_name', 'unknown')} [{a['mode']}]"
                f"{' ★ WiFi 6E' if a['wifi6e'] else ''}"
            )

        # Pick primary: prefer WiFi 6E + monitor-capable
        wifi6e = [a for a in adapters if a["wifi6e"] and a["supports_monitor"]]
        other = [a for a in adapters if not a["wifi6e"] and a["supports_monitor"]]

        primary = wifi6e[0] if wifi6e else other[0] if other else adapters[0]

        CONFIG["wifi_interface"] = primary["interface"]
        CONFIG["wifi_phy"] = primary["phy"]
        changes.append(
            f"Primary WiFi: {primary['interface']} "
            f"({primary.get('chipset_name', 'unknown')})"
        )

        # Dedicated 6GHz if we have a second WiFi 6E adapter
        # Include adapters that support 6GHz even if monitor flag is uncertain
        all_6e = [a for a in adapters if a["wifi6e"] and a["interface"] != primary["interface"]]
        if not all_6e and len(wifi6e) >= 2:
            all_6e = [wifi6e[1]]
        if all_6e:
            sec = all_6e[0]
            CONFIG["wifi_interface_6g"] = sec["interface"]
            CONFIG["wifi_phy_6g"] = sec["phy"]
            CONFIG["enable_6g"] = True
            changes.append(f"Dedicated 6GHz: {sec['interface']} ({sec.get('chipset_name', 'unknown')})")
        else:
            CONFIG.pop("wifi_interface_6g", None)
            CONFIG.pop("wifi_phy_6g", None)
            CONFIG["enable_6g"] = False

    # ── GPS ──────────────────────────────────────────────────
    gps_info = detect_gps_device()
    if gps_info["found"]:
        if gps_info["port"]:
            CONFIG["gps_port"] = gps_info["port"]
        changes.append(f"GPS: {gps_info['name']} ({gps_info['backend']})")
        logger.info(f"  GPS: {gps_info['name']} on {gps_info.get('port', 'gpsd')}")
    else:
        changes.append("GPS: not detected — will retry in background")
        logger.info("  GPS: not detected")

    # ── BLE ──────────────────────────────────────────────────
    ble = detect_ble_interfaces()
    if ble:
        CONFIG["ble_interface"] = ble[0]["name"]
        changes.append(f"BLE: {ble[0]['name']}")
        logger.info(f"  BLE: {ble[0]['name']} ({ble[0]['status']})")
    else:
        changes.append("BLE: not detected")
        logger.info("  BLE: not detected")

    # ── Antenna Profile ──────────────────────────────────────
    antenna_id = CONFIG.get("antenna_profile", "stock_axml")
    profile = ANTENNA_PROFILES.get(antenna_id, ANTENNA_PROFILES["stock_axml"])
    CONFIG["antenna_gain_dbi"] = profile["gain_dbi"]
    CONFIG["jitter_threshold"] = profile["jitter_threshold"]
    changes.append(f"Antenna: {profile['name']} ({profile['gain_dbi']} dBi)")

    if not save_config(CONFIG):
        _restore_config_keys(config_snapshot)
        changes.append("⚠ Failed to persist hardware configuration")
        state.hw_status = get_hardware_status()
        return {
            "success": False,
            "message": "Hardware auto-setup could not save configuration",
            "steps": [
                {"status": "warn" if c.startswith("⚠") else "ok", "message": c}
                for c in changes
            ],
        }

    # ── Auto Monitor Mode ────────────────────────────────────
    if tc.setup.auto_monitor and adapters:
        success, msg = start_monitor_mode()
        if success:
            changes.append(f"Monitor mode: {msg}")
        else:
            changes.append(f"⚠ Monitor mode failed: {msg}")

    # ── Auto BLE Up ──────────────────────────────────────────
    if tc.ble.enabled and ble:
        success, msg = start_ble(ble[0]["name"])
        if success:
            changes.append(f"BLE started: {msg}")

    # ── Persist hardware status (setup_complete set by wizard) ──

    # Build steps list matching frontend expectations
    steps = []
    for c in changes:
        steps.append({
            "status": "warn" if c.startswith("⚠") else "ok",
            "message": c,
        })

    state.hw_status = get_hardware_status()

    logger.info("=" * 50)
    if adapters:
        logger.info("Hardware detection complete — all systems ready")
    logger.info("=" * 50)

    return {
        "success": bool(adapters),
        "message": "Hardware auto-setup complete" if adapters else "Hardware auto-setup completed with warnings",
        "steps": steps,
    }


# ═══════════════════════════════════════════════════════════════════
#  Backward-Compat Aliases
# ═══════════════════════════════════════════════════════════════════

auto_start_monitor = start_monitor_mode
auto_start_ble = start_ble
list_wifi_interfaces = lambda: [a["interface"] for a in detect_wifi_adapters()]
list_ble_interfaces = lambda: [b["name"] for b in detect_ble_interfaces()]
