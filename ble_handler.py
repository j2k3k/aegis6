"""
Aegis-6 BLE Scanner — uses bleak for reliable BLE scanning.
Falls back to hcitool/hcidump if bleak is not available.

When btrpa-scan is installed and configured as primary (btrpa_scan_primary: true),
BLE scanning is delegated entirely to btrpa-scan with its GUI radar/map enabled.
The btrpa-scan GUI provides distance visualization, GPS mapping, and proximity
alerts — all device data is ingested back into Aegis state for unified alerting.

RPA resolution is handled by the external btrpa-scan tool via btrpa_bridge.
https://github.com/HackingDave/btrpa-scan

Install: pip install bleak

Note on Handler Architecture:
This module follows the same core pattern as wifi_handler (device tracking,
vendor lookup, alert emission, GPS capture) but operates on BLE advertisement
data rather than WiFi frames. Shared utilities are intentionally minimal
(get_vendor, is_randomized_mac, get_gps) to keep handlers independent.
Handlers communicate exclusively via state module; no inter-handler imports.
"""

import re
import time
import asyncio
import logging
from typing import Tuple

from config import CONFIG
from state import state
from models import BLEDevice
from oui import get_vendor, is_randomized_mac
from gps_handler import get_gps
from database import queue_ble

logger = logging.getLogger(__name__)


def _feed_hunt_mode(mac: str, rssi: int, timestamp: float) -> None:
    """Feed BLE RSSI into hunt mode when the active target is a BLE device."""
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return
    if getattr(hm, 'target_device_type', 'WIFI') != "BLE":
        return
    target_mac = getattr(hm, 'target_mac', None)
    if not target_mac or mac.lower() != target_mac.lower():
        return
    try:
        hm.feed_rssi(mac, rssi, timestamp)
    except Exception as e:
        logger.debug(f"BLE hunt mode feed error: {e}")


# ═══════════════════════════════════════════════════════════════════
#  RPA Resolution — delegates to btrpa_bridge (external btrpa-scan)
# ═══════════════════════════════════════════════════════════════════

def _try_resolve_rpa(mac: str) -> Tuple[bool, str, str]:
    """
    Attempt to resolve a BLE RPA via external btrpa-scan bridge.
    Returns (is_rpa, resolved_label, identity_address).
    """
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return False, "", ""

    try:
        from engines.btrpa_bridge import is_rpa
    except ImportError:
        return False, "", ""

    rpa_detected = is_rpa(mac)
    resolved_label = ""
    identity_addr = ""

    if rpa_detected and CONFIG.get("irk_resolve_on_scan") and bridge.available:
        result = bridge.resolve(mac)
        if result and result.resolved:
            resolved_label = result.irk_label
            identity_addr = result.identity_address
            logger.info(f"RPA resolved: {mac} → {resolved_label} ({identity_addr})")

            with state.lock:
                state.rpa_resolve_log.append({
                    "mac": mac,
                    "label": resolved_label,
                    "identity": identity_addr,
                    "timestamp": time.time(),
                })

    return rpa_detected, resolved_label, identity_addr


# ═══════════════════════════════════════════════════════════════════
#  btrpa-scan Primary Mode — delegate scanning entirely
# ═══════════════════════════════════════════════════════════════════

def _try_btrpa_primary():
    """
    Run BLE scanning via btrpa-scan as the primary scanner.
    This launches btrpa-scan with --gui for radar/map visualization
    and reads its JSONL log to feed device data into Aegis state.

    Returns True if btrpa-scan is configured as primary and started.
    """
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return False

    if not bridge.is_primary:
        return False

    logger.info("=" * 60)
    logger.info("  BLE scanning delegated to btrpa-scan (primary mode)")
    logger.info(f"  Radar/Map GUI will be at port {CONFIG.get('btrpa_gui_port', 8089)}")
    logger.info("=" * 60)

    state.ble_active = True

    # Update service status
    with state.lock:
        state.service_status["BLEScanner"] = {
            "status": "running",
            "engine": "btrpa-scan",
            "gui_url": bridge.live_scanner.gui_url,
        }

    if not bridge.start_live_scanner():
        logger.error("Failed to start btrpa live scanner — falling back to bleak")
        with state.lock:
            state.service_status["BLEScanner"] = {
                "status": "degraded",
                "reason": "btrpa-scan failed to start, falling back",
            }
        return False

    # Monitor the subprocess — if it dies, we'll fall back
    while not state.shutdown.is_set() and state.ble_active:
        if not bridge.live_scanner.running:
            logger.warning("btrpa live scanner stopped unexpectedly")
            break
        time.sleep(2)

    # Cleanup
    bridge.stop_live_scanner()
    logger.info("btrpa primary scanner stopped")
    return True


# ═══════════════════════════════════════════════════════════════════
#  Primary: bleak-based scanner
# ═══════════════════════════════════════════════════════════════════

def _try_bleak_scanner():
    """Run BLE scanner using bleak. Returns True if bleak is available."""
    try:
        from bleak import BleakScanner
    except ImportError:
        return False

    async def _scan_loop():
        logger.info("BLE scanner started (bleak)")
        state.ble_active = True

        while not state.shutdown.is_set() and state.ble_active:
            try:
                devices = await BleakScanner.discover(
                    timeout=CONFIG["ble_scan_duration"],
                    return_adv=True,
                )

                gps = get_gps()
                now = time.time()

                for addr, (dev, adv) in devices.items():
                    mac = addr.upper()
                    name = dev.name or adv.local_name or "Unknown"
                    rssi = adv.rssi or -100
                    vendor = get_vendor(mac)
                    randomized = is_randomized_mac(mac)

                    # ── RPA Resolution (via external btrpa-scan) ──
                    rpa_detected, resolved_label, identity_addr = _try_resolve_rpa(mac)

                    with state.lock:
                        if mac in state.ble_devices:
                            existing = state.ble_devices[mac]
                            existing.rssi = rssi
                            existing.last_seen = now
                            existing.scan_count += 1
                            if name != "Unknown":
                                existing.name = name
                            if resolved_label:
                                existing.resolved_identity = resolved_label
                                existing.identity_address = identity_addr
                                existing.rpa_resolve_count += 1
                        else:
                            state.ble_devices[mac] = BLEDevice(
                                mac=mac, name=name, rssi=rssi,
                                vendor=vendor if not randomized else "Randomized",
                                first_seen=now, last_seen=now,
                                is_rpa=rpa_detected,
                                resolved_identity=resolved_label,
                                identity_address=identity_addr,
                            )
                        ble_dev = state.ble_devices[mac]

                    # ── Store manufacturer data for rule evaluation ──
                    services = [str(s) for s in (adv.service_uuids or [])]
                    mfr_data = dict(adv.manufacturer_data) if adv.manufacturer_data else None
                    with state.lock:
                        ble_dev = state.ble_devices.get(mac)
                        if ble_dev:
                            ble_dev.services = services
                            if mfr_data:
                                ble_dev.mfr_data = mfr_data
                                # Detect Apple Find My / OpenHaystack signature
                                apple_data = mfr_data.get(0x004C) or mfr_data.get(76)
                                if apple_data and len(apple_data) >= 2:
                                    if apple_data[0] == 0x12 and apple_data[1] == 0x19:
                                        ble_dev.findmy_detected = True

                    _feed_hunt_mode(mac, rssi, now)
                    queue_ble(ble_dev, gps["lat"], gps["lon"])
                    if state.cross_protocol_engine:
                        try:
                            state.cross_protocol_engine.record_ble(
                                mac, now, rssi, vendor or "",
                                services=services, mfr_data=mfr_data)
                        except Exception as e:
                            logger.debug(f"Cross-protocol record_ble error: {e}")

                    # ── BLE cluster: record for identity clustering ──
                    if state.ble_cluster_engine:
                        try:
                            tx_pwr = adv.tx_power if hasattr(adv, 'tx_power') else None
                            state.ble_cluster_engine.record(
                                mac, now, rssi, name=name,
                                services=services, mfr_data=mfr_data,
                                tx_power=tx_pwr)
                        except Exception as e:
                            logger.debug(f"BLE cluster record error: {e}")

            except Exception as e:
                logger.debug(f"BLE scan error: {e}")
                await asyncio.sleep(2)

        logger.info("BLE scanner stopped")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(_scan_loop())
    finally:
        loop.close()

    return True


# ═══════════════════════════════════════════════════════════════════
#  Fallback: hcitool/hcidump (less reliable)
# ═══════════════════════════════════════════════════════════════════

def _fallback_hci_scanner():
    """Fallback BLE scanner using hcitool + hcidump."""
    import subprocess

    logger.info("BLE scanner started (hcitool fallback)")
    state.ble_active = True

    scan_proc = None
    dump_proc = None

    try:
        iface = CONFIG["ble_interface"]
        idx = re.sub(r"[^0-9]", "", iface) or "0"
        subprocess.run(["btmgmt", "--index", idx, "power", "on"], capture_output=True, timeout=5)

        scan_proc = subprocess.Popen(
            ["hcitool", "-i", iface, "lescan", "--duplicates"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        dump_proc = subprocess.Popen(
            ["hcidump", "-i", iface, "--raw"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )

        buffer = b""
        while not state.shutdown.is_set() and state.ble_active:
            data = dump_proc.stdout.read(256)
            if not data:
                time.sleep(0.1)
                continue

            buffer += data

            while len(buffer) >= 14:
                if buffer[0] != 0x04:
                    buffer = buffer[1:]
                    continue

                if buffer[1] != 0x3E:
                    plen = buffer[2] if len(buffer) > 2 else 0
                    if len(buffer) >= 3 + plen:
                        buffer = buffer[3 + plen:]
                    else:
                        break
                    continue

                plen = buffer[2]
                if len(buffer) < 3 + plen:
                    break

                pkt_data = buffer[3:3 + plen]
                buffer = buffer[3 + plen:]

                if len(pkt_data) >= 12 and pkt_data[0] == 0x02:
                    try:
                        num_reports = pkt_data[1]
                        offset = 2
                        for _ in range(min(num_reports, 5)):
                            if offset + 10 > len(pkt_data):
                                break
                            adv_type = pkt_data[offset]
                            addr_bytes = pkt_data[offset + 2:offset + 8]
                            mac = ":".join(f"{b:02X}" for b in reversed(addr_bytes))
                            data_len = pkt_data[offset + 8] if offset + 8 < len(pkt_data) else 0
                            rssi_offset = offset + 9 + data_len
                            if rssi_offset < len(pkt_data):
                                rssi = pkt_data[rssi_offset] - 256 if pkt_data[rssi_offset] > 127 else pkt_data[rssi_offset]
                            else:
                                rssi = -100

                            gps = get_gps()
                            now = time.time()
                            vendor = get_vendor(mac)

                            rpa_detected, resolved_label, identity_addr = _try_resolve_rpa(mac)

                            with state.lock:
                                if mac in state.ble_devices:
                                    d = state.ble_devices[mac]
                                    d.rssi = rssi
                                    d.last_seen = now
                                    d.scan_count += 1
                                    if resolved_label:
                                        d.resolved_identity = resolved_label
                                        d.identity_address = identity_addr
                                        d.rpa_resolve_count += 1
                                else:
                                    state.ble_devices[mac] = BLEDevice(
                                        mac=mac, name="Unknown", rssi=rssi,
                                        vendor=vendor, first_seen=now,
                                        last_seen=now, adv_type=adv_type,
                                        is_rpa=rpa_detected,
                                        resolved_identity=resolved_label,
                                        identity_address=identity_addr,
                                    )
                                ble_dev = state.ble_devices[mac]

                            _feed_hunt_mode(mac, rssi, now)
                            queue_ble(ble_dev, gps["lat"], gps["lon"])

                            # Cross-protocol: record BLE (hci fallback)
                            if state.cross_protocol_engine:
                                try:
                                    state.cross_protocol_engine.record_ble(
                                        mac, now, rssi, vendor or "")
                                except Exception as e:
                                    logger.debug(f"BLE advertisement processing failed: {e}")

                            offset += 9 + data_len + 1
                    except Exception:
                        continue

    except FileNotFoundError:
        logger.error("hcitool/hcidump not found — install bluez")
    except Exception as e:
        logger.error(f"BLE fallback error: {e}")
    finally:
        state.ble_active = False
        try:
            if scan_proc:
                scan_proc.terminate()
            if dump_proc:
                dump_proc.terminate()
        except Exception as e:
            logger.error(f"Failed to terminate BLE scan processes: {e}")


# ═══════════════════════════════════════════════════════════════════
#  Entry point — called from main.py as a thread target
# ═══════════════════════════════════════════════════════════════════

def ble_scanner():
    """
    BLE scanning thread.
    Priority: btrpa-scan (primary) → bleak → hcitool fallback.
    """
    if not CONFIG["ble_enabled"]:
        return

    while not state.shutdown.is_set():
        if not state.ble_active:
            time.sleep(1)
            continue

        # Priority 1: btrpa-scan as primary (with GUI radar/map)
        if _try_btrpa_primary():
            # btrpa handled scanning — if it exits, loop will retry
            if not state.shutdown.is_set():
                logger.info("btrpa primary scanner exited — will retry or fallback")
                time.sleep(2)
                continue

        # Priority 2: bleak
        if not _try_bleak_scanner():
            logger.warning("bleak not installed — falling back to hcitool. "
                           "pip install bleak for better BLE support.")
            # Priority 3: hcitool fallback
            _fallback_hci_scanner()

        if not state.shutdown.is_set():
            time.sleep(2)
