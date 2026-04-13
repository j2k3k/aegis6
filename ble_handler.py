"""Aegis-6 BLE Scanner — uses bleak, with fallback to hcitool/hcidump."""

import re
import time
import asyncio
import logging
import subprocess
from typing import Tuple

from config import CONFIG
from state import state
from models import BLEDevice
from oui import get_vendor, is_randomized_mac
from gps_handler import get_gps
from database import queue_ble

logger = logging.getLogger(__name__)


def _feed_hunt_mode(mac: str, rssi: int, timestamp: float) -> None:
    """Feed BLE RSSI into hunt mode for active BLE target."""
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active or getattr(hm, 'target_device_type', 'WIFI') != "BLE":
        return
    target_mac = getattr(hm, 'target_mac', None)
    if target_mac and mac.lower() == target_mac.lower():
        try:
            hm.feed_rssi(mac, rssi, timestamp)
        except Exception as e:
            logger.debug(f"BLE hunt mode feed error: {e}")


def _try_resolve_rpa(mac: str) -> Tuple[bool, str, str]:
    """Attempt RPA resolution via external btrpa-scan bridge. Returns (is_rpa, resolved_label, identity_address).

    LOCKS: Acquires state.lock (writes rpa_resolve_log on successful resolution).
    """
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return False, "", ""

    try:
        from engines.btrpa_bridge import is_rpa
    except ImportError:
        return False, "", ""

    rpa_detected = is_rpa(mac)
    resolved_label, identity_addr = "", ""

    if rpa_detected and CONFIG.get("irk_resolve_on_scan") and bridge.available:
        result = bridge.resolve(mac)
        if result and result.resolved:
            resolved_label, identity_addr = result.irk_label, result.identity_address
            logger.info(f"RPA resolved: {mac} → {resolved_label} ({identity_addr})")
            with state.lock:
                state.rpa_resolve_log.append({"mac": mac, "label": resolved_label, "identity": identity_addr, "timestamp": time.time()})

    return rpa_detected, resolved_label, identity_addr


def _try_btrpa_primary():
    """Run BLE scanning via btrpa-scan as primary. Returns True if started.

    LOCKS: Acquires state.lock (writes service_status["BLEScanner"]).
    """
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge or not bridge.is_primary:
        return False

    logger.info("=" * 60)
    logger.info(f"  BLE scanning via btrpa-scan (primary) at port {CONFIG.get('btrpa_gui_port', 8089)}")
    logger.info("=" * 60)
    state.ble_active = True

    with state.lock:
        state.service_status["BLEScanner"] = {"status": "running", "engine": "btrpa-scan", "gui_url": bridge.live_scanner.gui_url}

    if not bridge.start_live_scanner():
        logger.error("Failed to start btrpa live scanner — falling back to bleak")
        with state.lock:
            state.service_status["BLEScanner"] = {"status": "degraded", "reason": "btrpa-scan failed to start"}
        return False

    while not state.shutdown.is_set() and state.ble_active:
        if not bridge.live_scanner.running:
            logger.warning("btrpa live scanner stopped unexpectedly")
            break
        time.sleep(2)

    bridge.stop_live_scanner()
    logger.info("btrpa primary scanner stopped")
    return True


def _try_bleak_scanner():
    """Run BLE scanner using bleak. Returns True if available.

    LOCKS: Acquires state.lock (reads/writes ble_devices — creates and updates device records).
    """
    try:
        from bleak import BleakScanner
    except ImportError:
        return False

    async def _scan_loop():
        logger.info("BLE scanner started (bleak)")
        state.ble_active = True

        while not state.shutdown.is_set() and state.ble_active:
            try:
                devices = await BleakScanner.discover(timeout=CONFIG["ble_scan_duration"], return_adv=True)
                gps, now = get_gps(), time.time()

                for addr, (dev, adv) in devices.items():
                    mac = addr.upper()
                    name = dev.name or adv.local_name or "Unknown"
                    rssi = adv.rssi or -100
                    vendor = get_vendor(mac)
                    randomized = is_randomized_mac(mac)
                    rpa_detected, resolved_label, identity_addr = _try_resolve_rpa(mac)

                    with state.lock:
                        if mac in state.ble_devices:
                            existing = state.ble_devices[mac]
                            existing.rssi, existing.last_seen = rssi, now
                            existing.scan_count += 1
                            if name != "Unknown":
                                existing.name = name
                            if resolved_label:
                                existing.resolved_identity, existing.identity_address = resolved_label, identity_addr
                                existing.rpa_resolve_count += 1
                        else:
                            state.ble_devices[mac] = BLEDevice(
                                mac=mac, name=name, rssi=rssi,
                                vendor=vendor if not randomized else "Randomized",
                                first_seen=now, last_seen=now,
                                is_rpa=rpa_detected, resolved_identity=resolved_label,
                                identity_address=identity_addr,
                            )
                        ble_dev = state.ble_devices[mac]

                    services = [str(s) for s in (adv.service_uuids or [])]
                    mfr_data = dict(adv.manufacturer_data) if adv.manufacturer_data else None
                    with state.lock:
                        latest = state.ble_devices.get(mac)
                        if latest:
                            ble_dev = latest
                        if latest and mfr_data:
                            latest.services, latest.mfr_data = services, mfr_data
                            apple_data = mfr_data.get(0x004C) or mfr_data.get(76)
                            if apple_data and len(apple_data) >= 2 and apple_data[0] == 0x12 and apple_data[1] == 0x19:
                                latest.findmy_detected = True

                    _feed_hunt_mode(mac, rssi, now)
                    queue_ble(ble_dev, gps["lat"], gps["lon"])

                    if state.cross_protocol_engine:
                        try:
                            state.cross_protocol_engine.record_ble(mac, now, rssi, vendor or "", services=services, mfr_data=mfr_data)
                        except Exception as e:
                            logger.debug(f"Cross-protocol record_ble error: {e}")

                    if state.ble_cluster_engine:
                        try:
                            tx_pwr = adv.tx_power if hasattr(adv, 'tx_power') else None
                            state.ble_cluster_engine.record(mac, now, rssi, name=name, services=services, mfr_data=mfr_data, tx_power=tx_pwr)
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


def _fallback_hci_scanner():
    """Fallback BLE scanner using hcitool + hcidump.

    LOCKS: Acquires state.lock (reads/writes ble_devices — creates and updates device records).
    """
    logger.info("BLE scanner started (hcitool fallback)")
    state.ble_active = True
    scan_proc, dump_proc = None, None

    try:
        iface = CONFIG["ble_interface"]
        idx = re.sub(r"[^0-9]", "", iface) or "0"
        subprocess.run(["btmgmt", "--index", idx, "power", "on"], capture_output=True, timeout=5)

        scan_proc = subprocess.Popen(["hcitool", "-i", iface, "lescan", "--duplicates"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        dump_proc = subprocess.Popen(["hcidump", "-i", iface, "--raw"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        buffer = b""
        while not state.shutdown.is_set() and state.ble_active:
            if dump_proc.stdout is None:
                # subprocess closed stdout — can't read; back off briefly
                time.sleep(0.1)
                continue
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
                    buffer = buffer[3 + plen:] if len(buffer) >= 3 + plen else buffer
                    continue

                plen = buffer[2]
                if len(buffer) < 3 + plen:
                    break

                pkt_data = buffer[3:3 + plen]
                buffer = buffer[3 + plen:]

                if len(pkt_data) >= 12 and pkt_data[0] == 0x02:
                    try:
                        num_reports, offset = pkt_data[1], 2
                        for _ in range(min(num_reports, 5)):
                            if offset + 10 > len(pkt_data):
                                break
                            adv_type = pkt_data[offset]
                            addr_bytes = pkt_data[offset + 2:offset + 8]
                            mac = ":".join(f"{b:02X}" for b in reversed(addr_bytes))
                            data_len = pkt_data[offset + 8] if offset + 8 < len(pkt_data) else 0
                            rssi_offset = offset + 9 + data_len
                            rssi = pkt_data[rssi_offset] - 256 if rssi_offset < len(pkt_data) and pkt_data[rssi_offset] > 127 else (pkt_data[rssi_offset] if rssi_offset < len(pkt_data) else -100)

                            gps, now = get_gps(), time.time()
                            vendor = get_vendor(mac)
                            rpa_detected, resolved_label, identity_addr = _try_resolve_rpa(mac)

                            with state.lock:
                                if mac in state.ble_devices:
                                    d = state.ble_devices[mac]
                                    d.rssi, d.last_seen = rssi, now
                                    d.scan_count += 1
                                    if resolved_label:
                                        d.resolved_identity, d.identity_address = resolved_label, identity_addr
                                        d.rpa_resolve_count += 1
                                else:
                                    state.ble_devices[mac] = BLEDevice(
                                        mac=mac, name="Unknown", rssi=rssi, vendor=vendor,
                                        first_seen=now, last_seen=now, adv_type=adv_type,
                                        is_rpa=rpa_detected, resolved_identity=resolved_label,
                                        identity_address=identity_addr,
                                    )
                                ble_dev = state.ble_devices[mac]

                            _feed_hunt_mode(mac, rssi, now)
                            queue_ble(ble_dev, gps["lat"], gps["lon"])

                            if state.cross_protocol_engine:
                                try:
                                    state.cross_protocol_engine.record_ble(mac, now, rssi, vendor or "")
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
        for proc in [scan_proc, dump_proc]:
            try:
                if proc:
                    proc.terminate()
            except Exception as e:
                logger.error(f"Failed to terminate BLE process: {e}")


def ble_scanner():
    """BLE scanning thread. Priority: btrpa-scan (primary) → bleak → hcitool fallback."""
    if not CONFIG["ble_enabled"]:
        return

    while not state.shutdown.is_set():
        if not state.ble_active:
            time.sleep(1)
            continue

        if _try_btrpa_primary():
            if not state.shutdown.is_set():
                logger.info("btrpa primary scanner exited — will retry or fallback")
                time.sleep(2)
            continue

        if not _try_bleak_scanner():
            logger.warning("bleak not installed — falling back to hcitool. pip install bleak for better support.")
            _fallback_hci_scanner()

        if not state.shutdown.is_set():
            time.sleep(2)
