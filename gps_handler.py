"""
Aegis-6 GPS Handler — polls gpsd via raw TCP JSON protocol, caches position,
logs tracks. Falls back to direct serial NMEA parsing if gpsd unavailable,
then to WiFi-based geolocation (e.g. indoors).

NOTE: We do NOT use the python 'gps' module (broken on Python 3.9+).
Instead we speak the gpsd JSON protocol directly over TCP — simple, zero dependencies.

Install for serial fallback: pip install pyserial pynmea2
"""

from __future__ import annotations

import json
import subprocess
import socket
import sys
import time
import glob
import logging
import urllib.request
import urllib.error
from typing import Any, cast
from config import CONFIG
from state import state
from models import GPSTrackPoint
from database import queue_track

logger = logging.getLogger(__name__)

GPS_BAUD_RATES = [4800, 9600, 38400, 115200]
SERIAL_TIMEOUT = 2.0
SERIAL_TEST_TIMEOUT = 0.5

GPSD_HOST = "127.0.0.1"
GPSD_PORT = 2947
GPSD_WATCH_CMD = b'?WATCH={"enable":true,"json":true}\n'
GPSD_CONTROL_SOCK = "/var/run/gpsd.sock"
GPSD_CONNECT_TIMEOUT = 5.0
GPSD_READ_TIMEOUT = 10.0
GPSD_DEVICES_POLL_CMD = b'?DEVICES;\n'
GPSD_AUTO_ADD_COOLDOWN = 30
GPSD_NO_FIX_TIMEOUT_DEFAULT = 60
GPSD_RECONNECT_DELAY = 5
GPSD_SOCKET_RECV_TIMEOUT = 3.0

WIFI_GEOLOC_MIN_APS = 2
WIFI_GEOLOC_RSSI_THRESHOLD = -95
WIFI_GEOLOC_MAX_APS = 20
WIFI_GEOLOC_REQUEST_TIMEOUT = 10

STATUS_LOG_INTERVAL = 30
DIAGNOSTIC_LOG_INTERVAL = 30


def _find_gps_port() -> str | None:
    """Auto-detect GPS serial port."""
    configured = CONFIG.get("gps_serial_port", "")
    if configured:
        logger.debug(f"GPS: using configured port: {configured}")
        return str(configured)

    if sys.platform == "win32":
        candidates = []
        try:
            import serial.tools.list_ports
            gps_keywords = ["gps", "globalsat", "u-blox", "ublox", "sirf",
                            "prolific", "pl2303", "cp210", "ftdi", "ch340",
                            "serial", "nmea"]
            for port_info in serial.tools.list_ports.comports():
                desc = (port_info.description or "").lower()
                hwid = (port_info.hwid or "").lower()
                if any(kw in desc or kw in hwid for kw in gps_keywords):
                    candidates.append(port_info.device)
            if not candidates:
                candidates = [p.device for p in serial.tools.list_ports.comports()]
        except ImportError:
            logger.debug("GPS: pyserial not installed")
        return candidates[0] if candidates else ""

    candidates = (
        glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*") +
        glob.glob("/dev/serial/by-id/*GPS*") + glob.glob("/dev/serial/by-id/*gps*") +
        glob.glob("/dev/serial/by-id/*GlobalSat*") + glob.glob("/dev/serial/by-id/*Prolific*") +
        glob.glob("/dev/serial/by-id/*PL2303*") + glob.glob("/dev/serial/by-id/*u-blox*") +
        glob.glob("/dev/serial/by-id/*ublox*") + glob.glob("/dev/serial/by-id/*FTDI*") +
        glob.glob("/dev/serial/by-id/*CP210*") + glob.glob("/dev/serial/by-id/*SiRF*")
    )
    return candidates[0] if candidates else ""


def _auto_add_device_to_gpsd() -> bool:
    """Auto-detect GPS device and add to gpsd. Returns True if successful."""
    port = _find_gps_port()
    if not port:
        logger.info("GPS: no serial GPS device found")
        return False

    logger.info(f"GPS: auto-adding {port} to gpsd")

    try:
        r = subprocess.run(["gpsdctl", "add", port], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            logger.info(f"GPS: added {port} via gpsdctl")
            return True
        logger.debug(f"GPS: gpsdctl failed: {r.stderr.strip()}")
    except (FileNotFoundError, Exception) as e:
        logger.debug(f"GPS: gpsdctl error: {e}")

    try:
        ctrl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined]
        ctrl.settimeout(3)
        ctrl.connect(GPSD_CONTROL_SOCK)
        ctrl.sendall(f"+{port}\n".encode())
        resp = ctrl.recv(256)
        ctrl.close()
        logger.info(f"GPS: added {port} via control socket")
        return True
    except (FileNotFoundError, Exception) as e:
        logger.debug(f"GPS: control socket error: {e}")

    try:
        subprocess.run(["systemctl", "stop", "gpsd"], capture_output=True, timeout=5)
        time.sleep(0.5)
        subprocess.run(["gpsd", port, "-F", GPSD_CONTROL_SOCK], capture_output=True, timeout=5)
        logger.info(f"GPS: restarted gpsd with {port}")
        time.sleep(1)
        return True
    except Exception as e:
        logger.debug(f"GPS: gpsd restart failed: {e}")

    logger.warning(f"GPS: could not add {port}. Try: sudo gpsd {port} -F {GPSD_CONTROL_SOCK}")
    return False


def _detect_pl2303() -> bool:
    """Check if Prolific PL2303 USB adapter is present (crashes on DTR)."""
    if sys.platform == "win32":
        return False
    try:
        by_id = glob.glob("/dev/serial/by-id/*Prolific*") + glob.glob("/dev/serial/by-id/*PL2303*")
        if by_id:
            logger.debug(f"GPS: PL2303 detected")
            return True
        result = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=5)
        if "067b:" in result.stdout.lower():
            logger.debug("GPS: PL2303 detected via lsusb")
            return True
    except Exception as e:
        logger.debug(f"GPS: PL2303 detection failed: {e}")
    return False


def _gpsd_connect(sock, buf, connected, reconnect_count):
    """Connect to gpsd and enable watch mode."""
    reconnect_count += 1
    if reconnect_count <= 1:
        logger.info("GPS: connecting to gpsd...")
    elif reconnect_count % 15 == 0:
        logger.info(f"GPS: reconnecting (attempt {reconnect_count})...")
    state.service_status["GPS"] = {"status": "waiting", "detail": "connecting to gpsd"}

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(GPSD_CONNECT_TIMEOUT)
    s.connect((GPSD_HOST, GPSD_PORT))
    s.recv(4096)
    s.sendall(GPSD_WATCH_CMD)
    s.sendall(GPSD_DEVICES_POLL_CMD)
    s.settimeout(GPSD_READ_TIMEOUT)

    if not connected:
        logger.info("GPS: connected to gpsd")
    else:
        logger.info("GPS: reconnected to gpsd")

    state.service_status["GPS"] = {"status": "running", "detail": "connected, waiting for fix"}
    return s, b"", True, 0


def _gpsd_handle_sky_report(report, satellites_seen):
    """Process SKY report."""
    sats = report.get("satellites", [])
    satellites_seen = len(sats)
    sats_used = sum(1 for s in sats if s.get("used", False))
    logger.debug(f"GPS: {satellites_seen} satellites, {sats_used} used")
    state.set_gps_cache_atomic(satellites_seen=satellites_seen, satellites_used=sats_used)
    state.service_status["GPS"] = {
        "status": "running",
        "detail": f"{sats_used}/{satellites_seen} sats" if satellites_seen else "waiting for satellites",
    }
    return satellites_seen


def _gpsd_handle_tpv_report(report, satellites_seen, last_track, last_diag_log, track_interval):
    """Process TPV report and queue track if needed."""
    lat = report.get("lat", 0.0)
    lon = report.get("lon", 0.0)
    alt = report.get("alt", report.get("altHAE", 0.0))
    speed = report.get("speed", 0.0)
    heading = report.get("track", 0.0)
    mode = report.get("mode", 0)

    state.set_gps_cache_atomic(
        lat=lat, lon=lon, alt=alt, speed=speed, heading=heading,
        mode=mode, timestamp=time.time(),
    )

    now = time.time()
    if mode < 2 and (now - last_diag_log) >= 30:
        logger.info(f"GPS: no fix yet (mode={mode}, sats={satellites_seen})")
        state.service_status["GPS"] = {
            "status": "degraded",
            "detail": f"no fix (mode={mode}, {satellites_seen} sats)",
        }
        last_diag_log = now
    elif mode >= 2:
        fix_type = "3D" if mode == 3 else "2D"
        logger.debug(f"GPS: {fix_type} fix — {lat:.2f},{lon:.2f} alt={alt:.1f}m")
        state.service_status["GPS"] = {
            "status": "running",
            "detail": f"{fix_type} fix, {lat:.2f},{lon:.2f}",
        }

    if mode >= 2 and (now - last_track) >= track_interval:
        tp = GPSTrackPoint(timestamp=now, lat=lat, lon=lon, alt=alt, speed=speed, heading=heading)
        queue_track(tp)
        state.gps_track.append(tp)
        last_track = now

    return last_track, last_diag_log


def _gpsd_handle_devices_report(report, sock, buf, last_auto_add_attempt):
    """Process DEVICES report. Auto-add if needed."""
    devices = report.get("devices", [])
    if devices:
        dev_paths = [d.get("path", "?") for d in devices]
        logger.info(f"GPS: gpsd devices: {', '.join(dev_paths)}")
    else:
        now_ts = time.time()
        if (now_ts - last_auto_add_attempt) >= GPSD_AUTO_ADD_COOLDOWN:
            last_auto_add_attempt = now_ts
            logger.warning("GPS: gpsd has no devices — auto-detecting...")
            state.service_status["GPS"] = {"status": "degraded", "detail": "auto-detecting GPS"}
            if _auto_add_device_to_gpsd():
                try:
                    sock.close()
                except Exception as e:
                    logger.debug(f"GPS: error closing socket: {e}")
                sock = None
                buf = b""
                time.sleep(2)
            else:
                state.service_status["GPS"] = {
                    "status": "degraded",
                    "detail": "no GPS device found",
                }
    return sock, buf, last_auto_add_attempt


def _gpsd_parse_json_lines(buf):
    """Extract and parse one JSON line from buffer."""
    if b"\n" not in buf:
        return None, buf

    line, buf = buf.split(b"\n", 1)
    line = line.strip()
    if not line:
        return None, buf

    try:
        report = json.loads(line.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        logger.debug(f"GPS: malformed JSON: {e}")
        return None, buf

    return report if isinstance(report, dict) else None, buf


def _should_stop_gps() -> bool:
    """Check if GPS should stop."""
    return state.shutdown.is_set() or state.gps_reload.is_set()


def _gpsd_read_loop(sock, buf, satellites_seen, last_track, last_diag_log, track_interval):
    """Main read loop for gpsd data. Returns (socket, buffer, satellites_seen, last_track, last_diag_log, should_break)."""
    try:
        chunk = sock.recv(4096)
        if not chunk:
            logger.warning("GPS: gpsd closed connection")
            return None, b"", satellites_seen, last_track, last_diag_log, True

        buf += chunk

        while True:
            report, buf = _gpsd_parse_json_lines(buf)
            if report is None:
                break

            report_class = report.get("class", "")
            if report_class == "SKY":
                satellites_seen = _gpsd_handle_sky_report(report, satellites_seen)
            elif report_class == "TPV":
                last_track, last_diag_log = _gpsd_handle_tpv_report(
                    report, satellites_seen, last_track, last_diag_log, track_interval
                )
            elif report_class == "DEVICES":
                sock, buf, _ = _gpsd_handle_devices_report(report, sock, buf, 0)
            else:
                logger.debug(f"GPS: report class={report_class}")

        return sock, buf, satellites_seen, last_track, last_diag_log, False

    except socket.timeout:
        return sock, buf, satellites_seen, last_track, last_diag_log, False
    except (ConnectionRefusedError, OSError):
        return None, b"", satellites_seen, last_track, last_diag_log, True


def _try_gpsd() -> bool:
    """Poll gpsd for position data. Returns False if gpsd unavailable."""
    sock = None
    buf = b""
    last_track = 0.0
    last_diag_log = 0.0
    track_interval = max(1.0, float(CONFIG.get("gps_track_interval", 5.0)))
    connected = False
    satellites_seen = 0
    reconnect_count = 0
    last_status_log = 0.0
    tpv_count = 0
    sky_count = 0
    first_connected_at = 0.0
    got_fix = False
    gpsd_no_fix_timeout = CONFIG.get("gpsd_no_fix_timeout", GPSD_NO_FIX_TIMEOUT_DEFAULT)

    try:
        while not _should_stop_gps():
            try:
                if sock is None:
                    sock, buf, connected, reconnect_count = _gpsd_connect(
                        sock, buf, connected, reconnect_count
                    )
                    if first_connected_at == 0.0:
                        first_connected_at = time.time()

                if (not got_fix and first_connected_at > 0
                        and (time.time() - first_connected_at) > gpsd_no_fix_timeout):
                    logger.warning(f"GPS: no fix after {gpsd_no_fix_timeout}s — falling back to serial")
                    state.service_status["GPS"] = {
                        "status": "degraded",
                        "detail": f"no fix after {gpsd_no_fix_timeout}s",
                    }
                    return False

                sock, buf, satellites_seen, last_track, last_diag_log, should_reconnect = _gpsd_read_loop(
                    sock, buf, satellites_seen, last_track, last_diag_log, track_interval
                )

                while True:
                    report, _ = _gpsd_parse_json_lines(buf)
                    if report is None:
                        break
                    report_class = report.get("class", "")
                    if report_class == "TPV":
                        tpv_count += 1
                        if report.get("mode", 0) >= 2:
                            got_fix = True
                    elif report_class == "SKY":
                        sky_count += 1

                if should_reconnect:
                    sock = None
                    time.sleep(2)
                    continue

                now = time.time()
                if (now - last_status_log) >= STATUS_LOG_INTERVAL and tpv_count == 0 and sky_count == 0:
                    last_status_log = now
                    mode = state.gps_cache.get("mode", 0)
                    logger.info(f"GPS: mode={mode}, TPV={tpv_count}, SKY={sky_count}, sats={satellites_seen}")

            except ConnectionRefusedError:
                if not connected:
                    logger.info("GPS: gpsd not running — will try serial")
                    state.service_status["GPS"] = {"status": "failed", "detail": "gpsd not running"}
                    return False
                logger.warning("GPS: gpsd connection refused")
                sock = None
                time.sleep(GPSD_RECONNECT_DELAY)

            except socket.timeout:
                now = time.time()
                if (now - last_status_log) >= STATUS_LOG_INTERVAL:
                    last_status_log = now
                    mode = state.gps_cache.get("mode", 0)
                    status = "no TPV/SKY" if tpv_count == 0 and sky_count == 0 else f"fix={'yes' if mode >= 2 else 'no'}"
                    logger.info(f"GPS: mode={mode}, TPV={tpv_count}, SKY={sky_count} — {status}")
                continue

            except OSError as e:
                if not connected:
                    logger.info(f"GPS: gpsd error ({e}) — will try serial")
                    state.service_status["GPS"] = {"status": "failed", "detail": "gpsd error"}
                    return False
                logger.warning(f"GPS: connection error: {e}")
                state.service_status["GPS"] = {"status": "degraded", "detail": f"reconnecting: {e}"}
                time.sleep(GPSD_RECONNECT_DELAY)

            except Exception as e:
                logger.warning(f"GPS: error: {type(e).__name__}: {e}")
                if not connected:
                    state.service_status["GPS"] = {"status": "failed", "detail": str(e)[:100]}
                    return False
                time.sleep(2)

    finally:
        if sock:
            try:
                sock.close()
            except Exception as e:
                logger.debug(f"GPS: error closing socket: {e}")
    return True


def _open_serial_safe(serial, port, baud, timeout=SERIAL_TIMEOUT):
    """Open serial port without toggling DTR/RTS (PL2303 crash prevention)."""
    ser = serial.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.timeout = timeout
    ser.dsrdtr = False
    ser.rtscts = False
    ser.dtr = False
    ser.rts = False
    ser.open()
    return ser


def _serial_check_port_accessible(serial, port):
    """Test if GPS serial port is accessible."""
    try:
        test = _open_serial_safe(serial, port, GPS_BAUD_RATES[0], timeout=SERIAL_TEST_TIMEOUT)
        test.close()
        return True
    except serial.SerialException as e:
        err_str = str(e).lower()
        if any(x in err_str for x in ["busy", "in use", "resource"]):
            if _detect_pl2303():
                logger.info(f"GPS: {port} busy (gpsd) — stopping gpsd to protect PL2303")
                try:
                    subprocess.run(["systemctl", "stop", "gpsd", "gpsd.socket"],
                                   capture_output=True, timeout=5)
                    time.sleep(1)
                    test = _open_serial_safe(serial, port, 4800, timeout=0.5)
                    test.close()
                    return True
                except Exception as inner_e:
                    logger.debug(f"GPS: PL2303 release failed: {inner_e}")
            else:
                logger.info(f"GPS: {port} busy (likely held by gpsd)")
                return False
        # Use the already-lowered err_str so this check still works after
        # the inner try/except may have deleted its own local `e` binding.
        # Previous revision referenced `e` here, which is a runtime bug: the
        # inner `except Exception as e` clears `e` at block exit in Python 3,
        # leaving this line raising NameError on the PL2303 failure path.
        if "permission denied" in err_str:
            logger.error(f"GPS: Permission denied on {port}. Run: sudo usermod -aG dialout $USER")
            return False
        return False


def _serial_detect_baud_rate(serial, port):
    """Auto-detect working baud rate. Returns baud rate or 0 if not found."""
    configured_baud = CONFIG.get("gps_serial_baud", 0)
    baud_rates = [configured_baud] if configured_baud else GPS_BAUD_RATES

    for baud in baud_rates:
        try:
            test_ser = _open_serial_safe(serial, port, baud, timeout=5)
            test_ser.reset_input_buffer()
            time.sleep(0.5)
            valid_count = 0
            for _ in range(30):
                try:
                    raw = test_ser.readline()
                    line = raw.decode("ascii", errors="ignore").strip()
                    if line.startswith(("$GP", "$GN", "$GL")):
                        valid_count += 1
                        if valid_count >= 2:
                            test_ser.close()
                            return baud
                except Exception:
                    pass
            test_ser.close()
        except serial.SerialException as e:
            logger.debug(f"GPS: baud {baud} failed: {e}")

    logger.warning(f"GPS: could not detect baud rate. Set gps_serial_baud in config.")
    return 0


def _serial_handle_gga_sentence(msg, gsa_fix_mode):
    """Parse GGA sentence."""
    if msg.latitude and msg.longitude:
        lat = msg.latitude
        lon = msg.longitude
        alt = msg.altitude or 0.0
        mode = gsa_fix_mode if gsa_fix_mode >= 2 else 2 if msg.gps_qual and msg.gps_qual > 0 else 0
        return lat, lon, alt, mode, True
    return 0.0, 0.0, 0.0, 0, False


def _serial_handle_rmc_sentence(msg, gsa_fix_mode, speed_kt, heading):
    """Parse RMC sentence."""
    if msg.latitude and msg.longitude:
        lat = msg.latitude
        lon = msg.longitude
        speed_kt = msg.spd_over_grnd or 0.0
        heading = msg.true_course or 0.0
        mode = (gsa_fix_mode if gsa_fix_mode >= 2 else 2) if msg.status == "A" else 0
        return lat, lon, speed_kt, heading, mode, True
    elif msg.status == "V":
        # Don't overwrite WiFi-derived position with mode=0
        if state.gps_cache.get("source") != "wifi":
            state.set_gps_cache_atomic(mode=0, timestamp=time.time())
        return 0.0, 0.0, speed_kt, heading, 0, False
    return 0.0, 0.0, speed_kt, heading, 0, False


def _serial_handle_gsa_sentence(msg):
    """Parse GSA sentence."""
    fix_mode = getattr(msg, 'mode_fix_type', '1')
    return int(fix_mode) if fix_mode in ('2', '3') else 0


def _serial_handle_position_update(lat, lon, alt, speed_ms, heading, mode, last_track, track_interval):
    """Update GPS cache and queue track if needed."""
    state.set_gps_cache_atomic(
        lat=lat, lon=lon, alt=alt, speed=speed_ms, heading=heading,
        mode=mode, timestamp=time.time(),
    )

    fix_type = "3D" if mode == 3 else "2D"
    state.service_status["GPS"] = {
        "status": "running",
        "detail": f"{fix_type} fix, {lat:.2f},{lon:.2f} (serial)",
    }

    now = time.time()
    if (now - last_track) >= track_interval:
        tp = GPSTrackPoint(timestamp=now, lat=lat, lon=lon, alt=alt, speed=speed_ms, heading=heading)
        queue_track(tp)
        state.gps_track.append(tp)
        last_track = now

    return last_track


def _try_serial_gps() -> bool:
    """Read NMEA sentences from USB serial GPS receiver. Auto-detects baud rate."""
    try:
        import serial
        import pynmea2
    except ImportError:
        logger.warning("GPS: pyserial/pynmea2 not installed — pip install pyserial pynmea2")
        return False

    port = _find_gps_port()
    if not port:
        logger.info("GPS: no serial GPS device detected")
        return False

    if not _serial_check_port_accessible(serial, port):
        return False

    working_baud = _serial_detect_baud_rate(serial, port)
    if not working_baud:
        return False

    logger.info(f"GPS: using serial NMEA on {port} at {working_baud} baud")
    state.service_status["GPS"] = {"status": "running", "detail": f"serial {port} @ {working_baud}"}

    last_track = 0.0
    last_diag_log = 0.0
    track_interval = max(1.0, float(CONFIG.get("gps_track_interval", 5.0)))
    speed_kt = 0.0
    heading = 0.0
    nmea_count = 0
    gsa_fix_mode = 0

    ser = None
    try:
        ser = _open_serial_safe(serial, port, working_baud, timeout=SERIAL_TIMEOUT)

        while not _should_stop_gps():
            try:
                raw = ser.readline()
                line = raw.decode("ascii", errors="ignore").strip()
            except Exception:
                time.sleep(0.1)
                continue

            if not line.startswith("$"):
                continue

            try:
                msg = pynmea2.parse(line)
            except pynmea2.ParseError:
                continue

            nmea_count += 1
            lat = lon = alt = 0.0
            mode = 0
            updated = False
            now = time.time()

            if isinstance(msg, pynmea2.types.talker.GGA):
                lat, lon, alt, mode, updated = _serial_handle_gga_sentence(msg, gsa_fix_mode)
            elif isinstance(msg, pynmea2.types.talker.RMC):
                lat, lon, speed_kt, heading, mode, updated = _serial_handle_rmc_sentence(
                    msg, gsa_fix_mode, speed_kt, heading
                )
            elif hasattr(pynmea2.types.talker, 'GSA') and isinstance(msg, pynmea2.types.talker.GSA):
                gsa_fix_mode = _serial_handle_gsa_sentence(msg)
                state.set_gps_cache_atomic(mode=gsa_fix_mode)
                continue

            if updated and mode >= 2:
                speed_ms = speed_kt * 0.514444
                last_track = _serial_handle_position_update(
                    lat, lon, alt, speed_ms, heading, mode, last_track, track_interval
                )
            elif updated and mode < 2 and (now - last_diag_log) >= DIAGNOSTIC_LOG_INTERVAL:
                logger.info(f"GPS serial: no fix ({nmea_count} NMEA sentences)")
                state.service_status["GPS"] = {
                    "status": "degraded",
                    "detail": f"no fix ({nmea_count} NMEA sentences, serial)",
                }
                last_diag_log = now

        return True

    except serial.SerialException as e:
        logger.error(f"GPS serial error on {port}: {e}")
        return False
    except Exception as e:
        logger.error(f"GPS serial error: {e}")
        return False
    finally:
        if ser is not None:
            try:
                ser.close()
            except Exception as e:
                logger.debug(f"GPS: error closing serial port: {e}")


_WIFI_GEO_PROVIDERS = {
    "beacondb": "https://api.beacondb.net/v1/geolocate",
    "google":   "https://www.googleapis.com/geolocation/v1/geolocate",
}


def _gather_wifi_aps(min_aps: int = WIFI_GEOLOC_MIN_APS) -> list:
    """Collect visible WiFi APs from state.

    LOCKS: Acquires state.lock (reads device_history for AP RSSI/channel).
    """
    aps = []
    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_") or not dev.signal_history:
                continue
            rssi = dev.signal_history[-1] if dev.signal_history else -100
            if rssi < WIFI_GEOLOC_RSSI_THRESHOLD:
                continue
            channel = getattr(dev, 'channel', 0) or 0
            aps.append({
                "macAddress": bssid.upper(),
                "signalStrength": int(rssi),
                "channel": int(channel),
            })
    aps.sort(key=lambda a: int(cast(int, a["signalStrength"])), reverse=True)
    return aps[:WIFI_GEOLOC_MAX_APS] if len(aps) >= min_aps else []


def _wifi_geolocate(aps: list) -> dict:
    """Query WiFi geolocation API. Returns {lat, lon, accuracy} or empty dict."""
    provider = CONFIG.get("wifi_geo_provider", "beacondb")
    api_key = CONFIG.get("wifi_geo_api_key", "")

    url = _WIFI_GEO_PROVIDERS.get(provider)
    if not url:
        logger.warning(f"GPS: unknown wifi_geo_provider '{provider}'")
        return {}

    if provider == "google":
        if not api_key:
            logger.debug("GPS: Google geolocation requires wifi_geo_api_key")
            return {}
        url += f"?key={api_key}"

    payload = json.dumps({"wifiAccessPoints": aps}).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "Aegis6-WIDS/1.0"},
    )

    try:
        with urllib.request.urlopen(req, timeout=WIFI_GEOLOC_REQUEST_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        loc = data.get("location", {})
        lat = loc.get("lat", loc.get("latitude", 0.0))
        lon = loc.get("lng", loc.get("longitude", 0.0))
        accuracy = data.get("accuracy", 100.0)
        if lat and lon:
            logger.info(f"GPS: WiFi fix — {lat:.2f},{lon:.2f} ±{accuracy:.0f}m ({provider})")
            return {"lat": lat, "lon": lon, "accuracy": accuracy}
    except urllib.error.HTTPError as e:
        logger.debug(f"GPS: WiFi API HTTP {e.code}")
    except Exception as e:
        logger.debug(f"GPS: WiFi geolocation error: {e}")

    return {}


def _wifi_geo_loop():
    """Background loop: estimate position from WiFi APs when GPS has no fix."""
    interval = CONFIG.get("wifi_geo_interval", 60)
    logger.info(f"GPS: WiFi geolocation enabled (provider={CONFIG.get('wifi_geo_provider', 'beacondb')}, interval={interval}s)")

    while not _should_stop_gps():
        for _ in range(int(interval)):
            if _should_stop_gps():
                break
            state.shutdown.wait(1)
        if _should_stop_gps():
            break

        gps_source = CONFIG.get("gps_source", "both")
        if gps_source == "gps":
            continue

        mode = state.gps_cache.get("mode", 0)
        if mode >= 2 and gps_source != "wifi":
            continue

        aps = _gather_wifi_aps(min_aps=2)
        if not aps:
            logger.debug("GPS: WiFi geolocation skipped — fewer than 2 APs")
            continue

        result = _wifi_geolocate(aps)
        if result:
            now = time.time()
            state.set_gps_cache_atomic(
                lat=result["lat"], lon=result["lon"], alt=0.0, speed=0.0, heading=0.0,
                mode=1, accuracy=result["accuracy"], source="wifi", timestamp=now,
            )
            state.service_status["GPS"] = {
                "status": "running",
                "detail": f"WiFi fix, {result['lat']:.2f},{result['lon']:.2f} (±{result['accuracy']:.0f}m)",
            }
            tp = GPSTrackPoint(timestamp=now, lat=result["lat"], lon=result["lon"], alt=0.0, speed=0.0, heading=0.0)
            queue_track(tp)
            state.gps_track.append(tp)


def gps_poller() -> None:
    """
    Background GPS thread. Tries gpsd first, then serial NMEA, then WiFi geolocation.
    Config: gps_source = "both" (default) | "gps" | "wifi"
    """
    import threading

    while not state.shutdown.is_set():
        state.gps_reload.clear()
        gps_source = CONFIG.get("gps_source", "both")
        logger.info(f"GPS: source mode = {gps_source}")

        if CONFIG.get("wifi_geo_enabled", True) and gps_source in ("both", "wifi"):
            wifi_t = threading.Thread(target=_wifi_geo_loop, daemon=True, name="WiFiGeo")
            wifi_t.start()

        if gps_source == "wifi":
            logger.info("GPS: wifi-only mode")
            state.service_status["GPS"] = {"status": "running", "detail": "WiFi geolocation only"}
            while not state.shutdown.is_set() and not state.gps_reload.is_set():
                state.shutdown.wait(1)
            if state.gps_reload.is_set():
                logger.info("GPS: reload requested")
                continue
            return

        serial_first = _detect_pl2303()
        if serial_first:
            logger.info("GPS: PL2303 detected — trying direct serial first")

        while not state.shutdown.is_set() and not state.gps_reload.is_set():
            if serial_first:
                if _try_serial_gps():
                    break
                logger.info("GPS: serial failed — trying gpsd")
                if _try_gpsd():
                    break
            else:
                if _try_gpsd():
                    break
                if _try_serial_gps():
                    break

            logger.info("GPS: no backend available — retrying in 10s")
            state.service_status["GPS"] = {"status": "failed", "detail": "no GPS backend available"}
            state.shutdown.wait(10)

        if state.gps_reload.is_set():
            logger.info("GPS: reload requested")
            continue
        break


def get_gps() -> dict[str, Any]:
    """Return cached GPS data. Thread-safe."""
    with state.gps_cache_lock:
        return dict(state.gps_cache)
