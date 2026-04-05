"""
Aegis-6 GPS Handler — polls gpsd via raw TCP JSON protocol, caches position,
logs tracks. Falls back to direct serial NMEA parsing (e.g. GlobalSat BU-353N)
if gpsd is not available. Falls back further to WiFi-based geolocation when
GPS has no satellite fix (e.g. indoors).

NOTE: We do NOT use the python 'gps' module because it is broken on Python 3.9+
(passes removed 'encoding' kwarg to json.JSONDecoder). Instead we speak the gpsd
JSON protocol directly over TCP — it's simple and has zero dependencies.

Install for serial fallback:  pip install pyserial pynmea2
"""

import json
import subprocess
import socket
import sys
import time
import glob
import logging
import urllib.request
import urllib.error
from config import CONFIG
from state import state
from models import GPSTrackPoint
from database import queue_track

logger = logging.getLogger(__name__)

# Common GPS receiver baud rates (tried in order)
GPS_BAUD_RATES = [4800, 9600, 38400, 115200]

# gpsd JSON protocol constants
GPSD_HOST = "127.0.0.1"
GPSD_PORT = 2947
GPSD_WATCH_CMD = b'?WATCH={"enable":true,"json":true}\n'
GPSD_CONTROL_SOCK = "/var/run/gpsd.sock"


def _find_gps_port() -> str:
    """Auto-detect GPS serial port (Linux + Windows)."""
    configured = CONFIG.get("gps_serial_port", "")
    if configured:
        logger.debug(f"GPS: using configured port: {configured}")
        return configured

    # ── Windows: scan COM ports via pyserial ────────────────────
    if sys.platform == "win32":
        candidates = []
        try:
            import serial.tools.list_ports
            for port_info in serial.tools.list_ports.comports():
                desc = (port_info.description or "").lower()
                hwid = (port_info.hwid or "").lower()
                # Match common GPS chipset descriptors / USB-serial adapters
                gps_keywords = ["gps", "globalsat", "u-blox", "ublox", "sirf",
                                "prolific", "pl2303", "cp210", "ftdi", "ch340",
                                "serial", "nmea"]
                if any(kw in desc or kw in hwid for kw in gps_keywords):
                    candidates.append(port_info.device)
            # If no keyword match, fall back to all available COM ports
            if not candidates:
                candidates = [p.device for p in serial.tools.list_ports.comports()]
        except ImportError:
            logger.debug("GPS: pyserial not installed — cannot scan Windows COM ports")
        if candidates:
            logger.debug(f"GPS: found Windows serial candidates: {candidates}")
        else:
            logger.debug("GPS: no Windows COM ports found")
        return candidates[0] if candidates else ""

    # ── Linux/macOS: scan /dev paths ────────────────────────────
    candidates = (
        glob.glob("/dev/ttyUSB*")
        + glob.glob("/dev/ttyACM*")
        + glob.glob("/dev/serial/by-id/*GPS*")
        + glob.glob("/dev/serial/by-id/*gps*")
        + glob.glob("/dev/serial/by-id/*GlobalSat*")
        + glob.glob("/dev/serial/by-id/*Prolific*")
        + glob.glob("/dev/serial/by-id/*PL2303*")
        + glob.glob("/dev/serial/by-id/*u-blox*")
        + glob.glob("/dev/serial/by-id/*ublox*")
        + glob.glob("/dev/serial/by-id/*FTDI*")
        + glob.glob("/dev/serial/by-id/*CP210*")
        + glob.glob("/dev/serial/by-id/*SiRF*")
    )
    if candidates:
        logger.debug(f"GPS: found serial candidates: {candidates}")
    else:
        logger.debug("GPS: no serial candidates found in /dev/ttyUSB*, /dev/ttyACM*, /dev/serial/by-id/*")
    return candidates[0] if candidates else ""


def _auto_add_device_to_gpsd() -> bool:
    """Detect a GPS serial device and tell gpsd about it via gpsdctl / control socket.
    Returns True if a device was successfully added."""
    port = _find_gps_port()
    if not port:
        logger.info("GPS: no serial GPS device found to add to gpsd")
        return False

    logger.info(f"GPS: gpsd has no devices — auto-adding {port}")

    # Method 1: gpsdctl (preferred)
    try:
        r = subprocess.run(
            ["gpsdctl", "add", port],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode == 0:
            logger.info(f"GPS: added {port} to gpsd via gpsdctl")
            return True
        logger.debug(f"GPS: gpsdctl failed: {r.stderr.strip()}")
    except FileNotFoundError:
        logger.debug("GPS: gpsdctl not found")
    except Exception as e:
        logger.debug(f"GPS: gpsdctl error: {e}")

    # Method 2: send ADD command to gpsd control socket
    try:
        ctrl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ctrl.settimeout(3)
        ctrl.connect(GPSD_CONTROL_SOCK)
        ctrl.sendall(f"+{port}\n".encode())
        resp = ctrl.recv(256)
        ctrl.close()
        logger.info(f"GPS: added {port} to gpsd via control socket (resp: {resp.decode(errors='replace').strip()})")
        return True
    except FileNotFoundError:
        logger.debug(f"GPS: control socket {GPSD_CONTROL_SOCK} not found")
    except Exception as e:
        logger.debug(f"GPS: control socket error: {e}")

    # Method 3: restart gpsd with the device
    try:
        # Try to add device by restarting gpsd with it
        subprocess.run(["systemctl", "stop", "gpsd"], capture_output=True, timeout=5)
        time.sleep(0.5)
        subprocess.run(
            ["gpsd", port, "-F", GPSD_CONTROL_SOCK],
            capture_output=True, timeout=5,
        )
        logger.info(f"GPS: restarted gpsd with {port}")
        time.sleep(1)  # let gpsd initialize
        return True
    except Exception as e:
        logger.debug(f"GPS: gpsd restart failed: {e}")

    logger.warning(f"GPS: found device {port} but could not add it to gpsd. "
                   f"Try manually: sudo gpsd {port} -F {GPSD_CONTROL_SOCK}")
    return False


def _detect_pl2303() -> bool:
    """Check if a Prolific PL2303 USB-serial adapter is present.
    Clone PL2303 chips are extremely common in BU-353N and similar GPS pucks.
    They crash when DTR/RTS control lines are set, which gpsd does on open.
    Returns True if PL2303 detected (should use serial-first strategy)."""
    if sys.platform == "win32":
        return False  # Windows PL2303 drivers handle clones fine
    try:
        by_id = glob.glob("/dev/serial/by-id/*Prolific*") + glob.glob("/dev/serial/by-id/*PL2303*")
        if by_id:
            logger.debug(f"GPS: PL2303 detected via /dev/serial/by-id: {by_id}")
            return True
        # Also check lsusb output for Prolific vendor ID (067b)
        result = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=5)
        if "067b:" in result.stdout.lower():
            logger.debug("GPS: PL2303 detected via lsusb (vendor 067b)")
            return True
    except Exception as e:
        logger.debug(f"GPS: PL2303 detection failed: {e}")
    return False


# ═══════════════════════════════════════════════════════════════════
#  Primary: gpsd via raw TCP JSON protocol (no 'gps' module needed)
# ═══════════════════════════════════════════════════════════════════

def _gpsd_connect(sock, buf, connected, reconnect_count):
    """Establish connection to gpsd and send watch command."""
    reconnect_count += 1
    if reconnect_count <= 1:
        logger.info("GPS: connecting to gpsd (raw TCP)...")
    elif reconnect_count % 15 == 0:
        logger.info(f"GPS: reconnecting to gpsd (attempt {reconnect_count})...")
    state.service_status["GPS"] = {"status": "waiting", "detail": "connecting to gpsd"}

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)
    logger.debug(f"GPS: connecting to gpsd at {GPSD_HOST}:{GPSD_PORT}")
    s.connect((GPSD_HOST, GPSD_PORT))
    # Read the version banner
    s.recv(4096)
    # Enable JSON watch mode
    s.sendall(GPSD_WATCH_CMD)
    # Also request a DEVICES poll to confirm device is active
    s.sendall(b'?DEVICES;\n')
    s.settimeout(10.0)  # read timeout for ongoing data
    buf = b""
    sock = s
    if not connected:
        logger.info("GPS: connected to gpsd (raw TCP JSON)")
    else:
        logger.info("GPS: reconnected to gpsd")
    connected = True
    reconnect_count = 0
    state.service_status["GPS"] = {"status": "running", "detail": "connected, waiting for fix"}
    return sock, buf, connected, reconnect_count


def _gpsd_handle_sky_report(report, satellites_seen):
    """Process SKY (satellite info) report from gpsd."""
    sats = report.get("satellites", [])
    satellites_seen = len(sats)
    sats_used = sum(1 for s in sats if s.get("used", False))
    logger.debug(f"GPS: {satellites_seen} satellites in view, {sats_used} used")
    # FIX: Atomic dict swap instead of field-by-field update
    state.set_gps_cache_atomic(satellites_seen=satellites_seen, satellites_used=sats_used)
    state.service_status["GPS"] = {
        "status": "running",
        "detail": f"{sats_used}/{satellites_seen} sats used" if satellites_seen else "waiting for satellites",
    }
    return satellites_seen


def _gpsd_handle_tpv_report(report, satellites_seen, last_track, last_diag_log, track_interval):
    """Process TPV (position/time/velocity) report from gpsd."""
    lat = report.get("lat", 0.0)
    lon = report.get("lon", 0.0)
    alt = report.get("alt", report.get("altHAE", 0.0))
    speed = report.get("speed", 0.0)
    heading = report.get("track", 0.0)
    mode = report.get("mode", 0)

    # FIX: Atomic dict swap instead of field-by-field update
    state.set_gps_cache_atomic(
        lat=lat, lon=lon, alt=alt,
        speed=speed, heading=heading,
        mode=mode, timestamp=time.time(),
    )

    now = time.time()
    if mode < 2 and (now - last_diag_log) >= 30:
        logger.info(f"GPS: no fix yet (mode={mode}, sats={satellites_seen}). "
                    f"Ensure antenna has clear sky view.")
        state.service_status["GPS"] = {
            "status": "degraded",
            "detail": f"no fix (mode={mode}, {satellites_seen} sats visible)",
        }
        last_diag_log = now
    elif mode >= 2:
        fix_type = "3D" if mode == 3 else "2D"
        logger.debug(f"GPS: {fix_type} fix — lat={lat:.2f} lon={lon:.2f} alt={alt:.1f}m speed={speed:.1f}m/s")
        state.service_status["GPS"] = {
            "status": "running",
            "detail": f"{fix_type} fix, {lat:.2f},{lon:.2f}",
        }

    # Log track point periodically
    if mode >= 2 and (now - last_track) >= track_interval:
        tp = GPSTrackPoint(
            timestamp=now, lat=lat, lon=lon,
            alt=alt, speed=speed, heading=heading,
        )
        queue_track(tp)
        state.gps_track.append(tp)
        last_track = now

    return last_track, last_diag_log


def _gpsd_handle_devices_report(report, sock, buf, last_auto_add_attempt):
    """Process DEVICES report from gpsd. Auto-add devices if needed."""
    devices = report.get("devices", [])
    if devices:
        dev_paths = [d.get("path", "?") for d in devices]
        logger.info(f"GPS: gpsd devices: {', '.join(dev_paths)}")
    else:
        now_ts = time.time()
        # Cooldown: only try auto-add every 30s to avoid spamming
        if (now_ts - last_auto_add_attempt) >= 30:
            last_auto_add_attempt = now_ts
            logger.warning("GPS: gpsd reports no devices — auto-detecting...")
            state.service_status["GPS"] = {
                "status": "degraded",
                "detail": "gpsd has no devices — auto-detecting",
            }
            added = _auto_add_device_to_gpsd()
            if added:
                # Method 3 restarts gpsd, killing our socket —
                # close it so the main loop reconnects cleanly
                try:
                    sock.close()
                except Exception:
                    pass
                sock = None
                buf = b""
                time.sleep(2)  # give gpsd time to initialize
            else:
                state.service_status["GPS"] = {
                    "status": "degraded",
                    "detail": "no GPS device found — connect a USB GPS receiver",
                }
    return sock, buf, last_auto_add_attempt


def _gpsd_parse_json_lines(buf):
    """Extract and parse one complete JSON line from buffer. Returns (report, remaining_buf) or (None, buf)."""
    if b"\n" not in buf:
        return None, buf

    line, buf = buf.split(b"\n", 1)
    line = line.strip()
    if not line:
        return None, buf

    try:
        report = json.loads(line.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        logger.debug(f"GPS: malformed JSON from gpsd: {e} — {line[:80]}")
        return None, buf

    if not isinstance(report, dict):
        return None, buf

    return report, buf


def _gpsd_handle_connection_error(sock, connected):
    """Close socket and return (new_sock, should_return_false)."""
    if sock:
        try:
            sock.close()
        except Exception:
            pass
    return None, not connected


def _try_gpsd() -> bool:
    """Poll gpsd for position data using raw TCP JSON protocol.
    Returns False if gpsd is unavailable so caller can fall back to serial."""
    sock = None
    buf = b""
    last_track = 0.0
    last_diag_log = 0.0
    track_interval = max(1.0, float(CONFIG.get("gps_track_interval", 5.0)))
    connected = False
    satellites_seen = 0
    _reconnect_count = 0
    _last_auto_add_attempt = 0.0  # cooldown for _auto_add_device_to_gpsd

    _tpv_count = 0
    _sky_count = 0
    _last_status_log = 0.0
    _first_connected_at = 0.0  # timestamp of first successful gpsd connection
    _got_fix = False           # True once we've seen mode >= 2

    # How long to wait for a fix from gpsd before bailing to serial.
    # Covers the case where gpsd connects but has no device, wrong baud,
    # or the port is held open but not forwarding NMEA.
    gpsd_no_fix_timeout = CONFIG.get("gpsd_no_fix_timeout", 60)

    while not _should_stop_gps():
        try:
            if sock is None:
                sock, buf, connected, _reconnect_count = _gpsd_connect(sock, buf, connected, _reconnect_count)
                if _first_connected_at == 0.0:
                    _first_connected_at = time.time()

            # ── No-fix timeout: bail to serial if gpsd never delivers ──
            if (not _got_fix and _first_connected_at > 0
                    and (time.time() - _first_connected_at) > gpsd_no_fix_timeout):
                logger.warning(
                    f"GPS: gpsd connected but no fix after {gpsd_no_fix_timeout}s "
                    f"(TPV={_tpv_count}, SKY={_sky_count}, sats={satellites_seen}) "
                    f"— falling back to direct serial")
                state.service_status["GPS"] = {
                    "status": "degraded",
                    "detail": f"gpsd no fix after {gpsd_no_fix_timeout}s — trying serial",
                }
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass
                return False

            # Read data from gpsd
            chunk = sock.recv(4096)
            if not chunk:
                # Connection closed
                logger.warning("GPS: gpsd closed connection")
                sock = None
                time.sleep(2)
                continue

            buf += chunk

            # Process complete JSON lines
            while True:
                report, buf = _gpsd_parse_json_lines(buf)
                if report is None:
                    break

                report_class = report.get("class", "")

                if report_class == "SKY":
                    _sky_count += 1
                    satellites_seen = _gpsd_handle_sky_report(report, satellites_seen)

                elif report_class == "TPV":
                    _tpv_count += 1
                    last_track, last_diag_log = _gpsd_handle_tpv_report(
                        report, satellites_seen, last_track, last_diag_log, track_interval
                    )
                    # Mark fix achieved so we don't bail
                    if report.get("mode", 0) >= 2:
                        _got_fix = True

                elif report_class == "DEVICES":
                    sock, buf, _last_auto_add_attempt = _gpsd_handle_devices_report(
                        report, sock, buf, _last_auto_add_attempt
                    )

                else:
                    logger.debug(f"GPS: gpsd report class={report_class}")

        except ConnectionRefusedError:
            if not connected:
                logger.info("GPS: gpsd not running (connection refused) — will try serial")
                state.service_status["GPS"] = {"status": "failed", "detail": "gpsd not running"}
                return False
            logger.warning("GPS: gpsd connection refused — retrying")
            sock = None
            time.sleep(5)
        except socket.timeout:
            # No data in 10s — log diagnostic if we've never gotten useful data
            now = time.time()
            if (now - _last_status_log) >= 30:
                _last_status_log = now
                mode = state.gps_cache.get("mode", 0)
                logger.info(
                    f"GPS: status — mode={mode}, TPV={_tpv_count}, SKY={_sky_count}, "
                    f"sats={satellites_seen}. "
                    + ("No TPV/SKY reports from gpsd — check receiver/antenna."
                       if _tpv_count == 0 and _sky_count == 0
                       else f"fix={'yes' if mode >= 2 else 'no'}")
                )
            continue
        except OSError as e:
            sock, should_return = _gpsd_handle_connection_error(sock, connected)
            if should_return:
                logger.info(f"GPS: gpsd connection failed ({e}) — will try serial")
                state.service_status["GPS"] = {"status": "failed", "detail": f"gpsd: {e}"}
                return False
            logger.warning(f"GPS: gpsd connection error: {e} — reconnecting")
            state.service_status["GPS"] = {"status": "degraded", "detail": f"reconnecting: {e}"}
            time.sleep(5)
        except Exception as e:
            logger.warning(f"GPS: gpsd error: {type(e).__name__}: {e}")
            sock, should_return = _gpsd_handle_connection_error(sock, connected)
            if should_return:
                state.service_status["GPS"] = {"status": "failed", "detail": str(e)[:100]}
                return False
            time.sleep(2)

    # Clean up on shutdown
    if sock:
        try:
            sock.close()
        except Exception:
            pass
    return True


# ═══════════════════════════════════════════════════════════════════
#  Fallback: direct serial NMEA (BU-353N, u-blox, etc.)
# ═══════════════════════════════════════════════════════════════════

def _open_serial_safe(serial, port, baud, timeout=2):
    """Open serial port WITHOUT toggling DTR/RTS control lines.
    Clone PL2303 chips (common in BU-353N) crash when DTR is set,
    causing the USB device to disconnect entirely."""
    ser = serial.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.timeout = timeout
    ser.dsrdtr = False
    ser.rtscts = False
    ser.dtr = False   # critical: don't assert DTR on open
    ser.rts = False   # critical: don't assert RTS on open
    ser.open()
    return ser


def _serial_check_port_accessible(serial, port):
    """Test if GPS serial port is accessible. Returns True if accessible, False otherwise."""
    try:
        test = _open_serial_safe(serial, port, 4800, timeout=0.5)
        test.close()
        return True
    except serial.SerialException as e:
        if "busy" in str(e).lower() or "in use" in str(e).lower() or "resource" in str(e).lower():
            # If PL2303 detected, try to release port by stopping gpsd
            # (gpsd will crash the PL2303 clone when it sets DTR)
            if _detect_pl2303():
                logger.info(f"GPS: {port} is busy (gpsd) — stopping gpsd to protect PL2303 clone chip")
                try:
                    subprocess.run(["systemctl", "stop", "gpsd", "gpsd.socket"],
                                   capture_output=True, timeout=5)
                    time.sleep(1)
                    # Retry open
                    test = _open_serial_safe(serial, port, 4800, timeout=0.5)
                    test.close()
                    return True
                except Exception:
                    pass
            logger.info(f"GPS: {port} is busy (likely held by gpsd). "
                        f"Using gpsd backend instead. If gpsd isn't working, "
                        f"stop it with: sudo systemctl stop gpsd")
            return False
        if "Permission denied" in str(e):
            logger.error(
                f"GPS: Permission denied on {port}. "
                f"Fix: sudo usermod -aG dialout $USER && logout/login, "
                f"or run Aegis-6 with sudo."
            )
            return False
        # Other exceptions fall through to return False
        return False


def _serial_detect_baud_rate(serial, port):
    """Auto-detect working baud rate. Returns baud rate or 0 if not found."""
    configured_baud = CONFIG.get("gps_serial_baud", 0)
    baud_rates = [configured_baud] if configured_baud else GPS_BAUD_RATES

    for baud in baud_rates:
        try:
            # 5s timeout: BU-353N and similar receivers can take 2-4s
            # after port open before emitting NMEA sentences
            test_ser = _open_serial_safe(serial, port, baud, timeout=5)
            # Flush stale buffer data from previous baud attempts
            test_ser.reset_input_buffer()
            time.sleep(0.5)  # let receiver settle after port open
            valid_count = 0
            for _ in range(30):
                try:
                    raw = test_ser.readline()
                    line = raw.decode("ascii", errors="ignore").strip()
                    if line.startswith("$GP") or line.startswith("$GN") or line.startswith("$GL"):
                        valid_count += 1
                        if valid_count >= 2:
                            test_ser.close()
                            return baud
                except Exception as e:
                    logger.error(f"Failed to parse GPS NMEA sentence on {port} at {baud}baud: {e}")
            test_ser.close()
        except serial.SerialException as e:
            logger.debug(f"GPS: baud {baud} failed on {port}: {e}")
            continue

    logger.warning(f"GPS: could not auto-detect baud rate on {port}. "
                   f"Tried: {baud_rates}. Set gps_serial_baud in aegis6.yaml.")
    return 0


def _serial_handle_gga_sentence(msg, gsa_fix_mode):
    """Parse GGA (Global Positioning System Fix Data) sentence. Returns (lat, lon, alt, mode, updated)."""
    if msg.latitude and msg.longitude:
        lat = msg.latitude
        lon = msg.longitude
        alt = msg.altitude or 0.0
        # GGA gps_qual: 0=invalid, 1=GPS fix, 2=DGPS, etc.
        # Use GSA fix type if available for 2D/3D distinction,
        # otherwise default to 2D (safe minimum) for any valid fix
        if msg.gps_qual and msg.gps_qual > 0:
            mode = gsa_fix_mode if gsa_fix_mode >= 2 else 2
        else:
            mode = 0
        return lat, lon, alt, mode, True
    return 0.0, 0.0, 0.0, 0, False


def _serial_handle_rmc_sentence(msg, gsa_fix_mode, speed_kt, heading):
    """Parse RMC (Recommended Minimum Navigation Information) sentence. Returns (lat, lon, speed_kt, heading, mode, updated)."""
    if msg.latitude and msg.longitude:
        lat = msg.latitude
        lon = msg.longitude
        speed_kt = msg.spd_over_grnd or 0.0
        heading = msg.true_course or 0.0
        mode = (gsa_fix_mode if gsa_fix_mode >= 2 else 2) if msg.status == "A" else 0
        return lat, lon, speed_kt, heading, mode, True
    elif msg.status == "V":
        # Void/no fix — still update timestamp so debug panel knows receiver is alive
        return 0.0, 0.0, speed_kt, heading, 0, False
    return 0.0, 0.0, speed_kt, heading, 0, False


def _serial_handle_gsa_sentence(msg):
    """Parse GSA (GPS DOP and Active Satellites) sentence. Returns updated gsa_fix_mode."""
    fix_mode = getattr(msg, 'mode_fix_type', '1')
    if fix_mode in ('2', '3'):
        return int(fix_mode)
    return 0


def _serial_handle_position_update(lat, lon, alt, speed_ms, heading, mode, last_track, track_interval):
    """Update GPS cache with position data and queue track if needed. Returns updated last_track."""
    # FIX: Atomic dict swap instead of field-by-field update
    state.set_gps_cache_atomic(
        lat=lat, lon=lon, alt=alt,
        speed=speed_ms, heading=heading,
        mode=mode, timestamp=time.time(),
    )

    fix_type = "3D" if mode == 3 else "2D"
    state.service_status["GPS"] = {
        "status": "running",
        "detail": f"{fix_type} fix, {lat:.2f},{lon:.2f} (serial)",
    }

    now = time.time()
    if (now - last_track) >= track_interval:
        tp = GPSTrackPoint(
            timestamp=now, lat=lat, lon=lon,
            alt=alt, speed=speed_ms, heading=heading,
        )
        queue_track(tp)
        state.gps_track.append(tp)
        last_track = now

    return last_track


def _try_serial_gps() -> bool:
    """
    Read NMEA sentences directly from a USB serial GPS receiver.
    Works with GlobalSat BU-353N (4800 baud), BU-353S4, u-blox,
    and any NMEA-0183 device. Auto-detects baud rate.
    Returns False if pyserial/pynmea2 are not installed or no device found.
    """
    try:
        import serial
        import pynmea2
    except ImportError:
        logger.warning("GPS: pyserial/pynmea2 not installed — "
                       "pip install pyserial pynmea2")
        return False

    port = _find_gps_port()
    if not port:
        logger.info("GPS: no serial GPS device detected")
        return False

    # Check if port is accessible (gpsd might hold it)
    if not _serial_check_port_accessible(serial, port):
        return False

    # Auto-detect baud rate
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
    gsa_fix_mode = 0  # 0=none, 2=2D, 3=3D — from GSA sentences

    ser = None
    try:
        ser = _open_serial_safe(serial, port, working_baud, timeout=2)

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
                lat, lon, speed_kt, heading, mode, updated = _serial_handle_rmc_sentence(msg, gsa_fix_mode, speed_kt, heading)
                if not updated and mode == 0:
                    # RMC void status — update timestamp
                    # FIX: Atomic dict swap
                    state.set_gps_cache_atomic(mode=0, timestamp=now)

            elif hasattr(pynmea2.types.talker, 'GSA') and isinstance(msg, pynmea2.types.talker.GSA):
                gsa_fix_mode = _serial_handle_gsa_sentence(msg)
                # FIX: Atomic dict swap
                state.set_gps_cache_atomic(mode=gsa_fix_mode)
                continue

            if updated and mode >= 2:
                speed_ms = speed_kt * 0.514444
                last_track = _serial_handle_position_update(lat, lon, alt, speed_ms, heading, mode, last_track, track_interval)

            elif updated and mode < 2 and (now - last_diag_log) >= 30:
                logger.info(f"GPS serial: no fix yet ({nmea_count} NMEA sentences received). "
                            f"Ensure antenna has clear sky view.")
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
        logger.error(f"GPS serial fallback error: {e}")
        return False
    finally:
        if ser is not None:
            try:
                ser.close()
            except Exception as e:
                logger.error(f"Failed to close GPS serial connection: {e}")


# ═══════════════════════════════════════════════════════════════════
#  Fallback: WiFi-based geolocation (indoor / no-GPS-fix)
# ═══════════════════════════════════════════════════════════════════

# Supported providers (MLS/Ichnaea-compatible JSON format)
_WIFI_GEO_PROVIDERS = {
    "beacondb": "https://api.beacondb.net/v1/geolocate",
    "google":   "https://www.googleapis.com/geolocation/v1/geolocate",
    # Add more Ichnaea-compatible endpoints here
}


def _gather_wifi_aps(min_aps: int = 2) -> list:
    """Collect visible WiFi APs from state for geolocation lookup.
    Returns list of dicts with macAddress, signalStrength, channel."""
    aps = []
    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_") or not dev.signal_history:
                continue
            rssi = dev.signal_history[-1] if dev.signal_history else -100
            if rssi < -95:
                continue  # too weak to be useful
            channel = getattr(dev, 'channel', 0) or 0
            aps.append({
                "macAddress": bssid.upper(),
                "signalStrength": int(rssi),
                "channel": int(channel),
            })
    # Sort by signal strength (strongest first), limit to top 20
    aps.sort(key=lambda a: a["signalStrength"], reverse=True)
    return aps[:20] if len(aps) >= min_aps else []


def _wifi_geolocate(aps: list) -> dict:
    """Query WiFi geolocation API. Returns {lat, lon, accuracy} or empty dict.

    Supports BeaconDB (free, no key) and Google Geolocation API (requires key).
    Both use the Ichnaea/MLS-compatible JSON format.
    """
    provider = CONFIG.get("wifi_geo_provider", "beacondb")
    api_key = CONFIG.get("wifi_geo_api_key", "")

    url = _WIFI_GEO_PROVIDERS.get(provider)
    if not url:
        logger.warning(f"GPS: unknown wifi_geo_provider '{provider}'. "
                       f"Valid: {', '.join(_WIFI_GEO_PROVIDERS.keys())}")
        return {}

    if provider == "google":
        if not api_key:
            logger.debug("GPS: Google geolocation requires wifi_geo_api_key in aegis6.yaml")
            return {}
        url += f"?key={api_key}"

    payload = json.dumps({"wifiAccessPoints": aps}).encode("utf-8")

    req = urllib.request.Request(
        url, data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Aegis6-WIDS/1.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        loc = data.get("location", {})
        lat = loc.get("lat", loc.get("latitude", 0.0))
        lon = loc.get("lng", loc.get("longitude", 0.0))
        accuracy = data.get("accuracy", 100.0)
        if lat and lon:
            logger.info(f"GPS: WiFi geolocation fix — lat={lat:.2f} lon={lon:.2f} "
                        f"accuracy={accuracy:.0f}m ({provider}, {len(aps)} APs)")
            return {"lat": lat, "lon": lon, "accuracy": accuracy}
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:200]
        except Exception:
            pass
        logger.debug(f"GPS: WiFi geolocation HTTP {e.code}: {body}")
    except Exception as e:
        logger.debug(f"GPS: WiFi geolocation error: {e}")

    return {}


def _wifi_geo_loop():
    """Background loop: periodically estimate position from WiFi APs
    when GPS has no satellite fix. Updates gps_cache with WiFi-derived
    position (mode=1 to distinguish from satellite fix)."""
    interval = CONFIG.get("wifi_geo_interval", 60)  # seconds between lookups
    logger.info("GPS: WiFi geolocation fallback enabled "
                f"(provider={CONFIG.get('wifi_geo_provider', 'beacondb')}, "
                f"interval={interval}s)")

    while not _should_stop_gps():
        state.shutdown.wait(interval)
        if _should_stop_gps():
            break

        # Check gps_source config: "both" (default), "gps", "wifi"
        gps_source = CONFIG.get("gps_source", "both")
        if gps_source == "gps":
            # WiFi geolocation disabled by config
            continue

        # Only run if GPS doesn't have a satellite fix (unless wifi-only mode)
        mode = state.gps_cache.get("mode", 0)
        if mode >= 2 and gps_source != "wifi":
            # Satellite fix is active — WiFi geolocation not needed
            continue

        aps = _gather_wifi_aps(min_aps=2)
        if not aps:
            logger.debug("GPS: WiFi geolocation skipped — fewer than 2 APs with signal")
            continue

        result = _wifi_geolocate(aps)
        if result:
            now = time.time()
            # FIX: Atomic dict swap instead of field-by-field update
            state.set_gps_cache_atomic(
                lat=result["lat"],
                lon=result["lon"],
                alt=0.0,
                speed=0.0,
                heading=0.0,
                mode=1,  # 1 = WiFi-estimated (not satellite)
                accuracy=result["accuracy"],
                source="wifi",
                timestamp=now,
            )
            state.service_status["GPS"] = {
                "status": "running",
                "detail": f"WiFi fix, {result['lat']:.2f},{result['lon']:.2f} "
                          f"(±{result['accuracy']:.0f}m)",
            }
            # Log track point
            tp = GPSTrackPoint(
                timestamp=now, lat=result["lat"], lon=result["lon"],
                alt=0.0, speed=0.0, heading=0.0,
            )
            queue_track(tp)
            state.gps_track.append(tp)


# ═══════════════════════════════════════════════════════════════════
#  Entry point — called from main.py as a thread target
# ═══════════════════════════════════════════════════════════════════

def _should_stop_gps():
    """Check if GPS poller should stop (shutdown or reload requested)."""
    return state.shutdown.is_set() or state.gps_reload.is_set()


def gps_poller():
    """
    Background GPS thread. Tries gpsd first, then falls back to
    direct serial NMEA parsing. Also starts WiFi geolocation as a
    parallel fallback for indoor/no-fix scenarios.

    Config: gps_source = "both" (default) | "gps" | "wifi"
      - "both": GPS hardware + WiFi fallback when no satellite fix
      - "gps":  GPS hardware only, no WiFi geolocation
      - "wifi": WiFi geolocation only, skip GPS hardware entirely

    Supports hot-reload: setting state.gps_reload triggers a restart
    with the new gps_source config without restarting the application.
    """
    import threading

    while not state.shutdown.is_set():
        # Clear reload flag at the start of each cycle
        state.gps_reload.clear()

        gps_source = CONFIG.get("gps_source", "both")
        logger.info(f"GPS: source mode = {gps_source}")

        # Start WiFi geolocation fallback thread (runs alongside GPS in "both" and "wifi" modes)
        if CONFIG.get("wifi_geo_enabled", True) and gps_source in ("both", "wifi"):
            wifi_t = threading.Thread(target=_wifi_geo_loop, daemon=True, name="WiFiGeo")
            wifi_t.start()

        # In wifi-only mode, skip hardware GPS entirely
        if gps_source == "wifi":
            logger.info("GPS: wifi-only mode — skipping hardware GPS")
            state.service_status["GPS"] = {"status": "running", "detail": "WiFi geolocation only (by config)"}
            # Wait until shutdown or reload
            while not state.shutdown.is_set() and not state.gps_reload.is_set():
                state.shutdown.wait(1)
            if state.gps_reload.is_set():
                logger.info("GPS: reload requested — restarting with new config")
                continue
            return

        # Detect PL2303 clone chips — these crash when gpsd sets DTR/RTS,
        # which can also take down other USB devices on the same bus (e.g. wlan1).
        # If detected, try serial first (DTR-safe) to avoid USB bus crashes.
        serial_first = _detect_pl2303()
        if serial_first:
            logger.info("GPS: PL2303 USB-serial adapter detected — trying direct serial first "
                         "(gpsd sets DTR/RTS which crashes clone PL2303 chips)")

        while not state.shutdown.is_set() and not state.gps_reload.is_set():
            if serial_first:
                # PL2303 detected: serial first, gpsd as fallback
                if _try_serial_gps():
                    break
                logger.info("GPS: serial failed — trying gpsd (may crash PL2303 clones)")
                if _try_gpsd():
                    break
            else:
                # Normal order: gpsd first (better features), serial fallback
                if _try_gpsd():
                    break
                if _try_serial_gps():
                    break

            # Neither worked — wait and retry
            logger.info("GPS: no backend available — retrying in 10s. "
                         "Start gpsd or connect a USB GPS receiver. "
                         "If using BU-353N, ensure you're in the 'dialout' group.")
            state.service_status["GPS"] = {"status": "failed", "detail": "no GPS backend — start gpsd or connect USB GPS"}
            state.shutdown.wait(10)

        if state.gps_reload.is_set():
            logger.info("GPS: reload requested — restarting with new config")
            continue
        # Normal exit (backend found or shutdown)
        break


def get_gps() -> dict:
    """Return cached GPS data. Safe to call from any thread."""
    # FIX: Use gps_cache_lock (not state.lock) to reduce contention
    with state.gps_cache_lock:
        return dict(state.gps_cache)
