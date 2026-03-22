"""
Aegis-6 GPS Handler — polls gpsd, caches position, logs tracks.
Falls back to direct serial NMEA parsing (e.g. GlobalSat BU-353N)
if python-gps / gpsd is not available.

Install for gpsd:   pip install gps
Install for serial:  pip install pyserial pynmea2
"""

import time
import glob
import logging
from config import CONFIG
from state import state
from models import GPSTrackPoint
from database import queue_track

logger = logging.getLogger("aegis6.gps")

# Common GPS receiver baud rates (tried in order)
GPS_BAUD_RATES = [4800, 9600, 38400, 115200]


# ═══════════════════════════════════════════════════════════════════
#  Primary: gpsd-based poller
# ═══════════════════════════════════════════════════════════════════

def _try_gpsd() -> bool:
    """Poll gpsd for position data. Returns False if gpsd unavailable."""
    try:
        from gps import gps as gpsd_client, WATCH_ENABLE, WATCH_NEWSTYLE
    except ImportError:
        logger.debug("GPS: python gps module not installed (pip install gps)")
        state.service_status["GPS"] = {"status": "degraded", "detail": "python gps module not installed"}
        return False

    session = None
    last_track = 0.0
    last_diag_log = 0.0
    track_interval = CONFIG["gps_track_interval"]
    connected = False
    satellites_seen = 0
    _reconnect_count = 0
    _stop_iter_count = 0

    while not state.shutdown.is_set():
        try:
            if session is None:
                _reconnect_count += 1
                if _reconnect_count <= 1:
                    logger.info("GPS: connecting to gpsd...")
                elif _reconnect_count % 15 == 0:
                    logger.info(f"GPS: reconnecting to gpsd (attempt {_reconnect_count})...")
                state.service_status["GPS"] = {"status": "waiting", "detail": "connecting to gpsd"}
                session = gpsd_client(mode=WATCH_ENABLE | WATCH_NEWSTYLE)
                if not connected:
                    logger.info("GPS: connected to gpsd")
                    connected = True
                    _reconnect_count = 0
                    _stop_iter_count = 0
                    state.service_status["GPS"] = {"status": "running", "detail": "connected, waiting for fix"}

            # Read next report — use read() if available (newer gps module),
            # fall back to next() for older versions
            if hasattr(session, 'read'):
                # Newer gps module: read() returns 0 on success, -1 on error
                if session.read() == -1:
                    raise StopIteration("read() returned -1")
                report = session.data
            else:
                report = session.next()

            # Got data — reset StopIteration counter
            _stop_iter_count = 0

            # Ensure report is a dict
            if not isinstance(report, dict):
                # Some gps module versions return the session object itself
                report = {
                    "class": getattr(session, 'data', {}).get('class', ''),
                } if hasattr(session, 'data') and isinstance(getattr(session, 'data', None), dict) else {}
                if not report.get("class"):
                    # Try reading attributes directly from session
                    report = {}
                    for attr in ('fix', 'data'):
                        obj = getattr(session, attr, None)
                        if isinstance(obj, dict) and obj.get("class"):
                            report = obj
                            break

            report_class = report.get("class", "")

            # Track satellite info from SKY reports
            if report_class == "SKY":
                sats = report.get("satellites", [])
                satellites_seen = len(sats)
                sats_used = sum(1 for s in sats if s.get("used", False))
                logger.debug(f"GPS: {satellites_seen} satellites in view, {sats_used} used")
                with state.lock:
                    state.gps_cache["satellites_seen"] = satellites_seen
                    state.gps_cache["satellites_used"] = sats_used
                state.service_status["GPS"] = {
                    "status": "running",
                    "detail": f"{sats_used}/{satellites_seen} sats used" if satellites_seen else "waiting for satellites",
                }

            elif report_class == "TPV":
                lat = report.get("lat", 0.0)
                lon = report.get("lon", 0.0)
                alt = report.get("alt", 0.0)
                speed = report.get("speed", 0.0)
                heading = report.get("track", 0.0)
                mode = report.get("mode", 0)

                with state.lock:
                    state.gps_cache.update({
                        "lat": lat, "lon": lon, "alt": alt,
                        "speed": speed, "heading": heading,
                        "mode": mode, "timestamp": time.time(),
                    })

                # Periodic diagnostic logging for no-fix condition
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
                    state.service_status["GPS"] = {
                        "status": "running",
                        "detail": f"{fix_type} fix, {lat:.6f},{lon:.6f}",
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

            elif report_class == "DEVICES":
                devices = report.get("devices", [])
                if devices:
                    dev_paths = [d.get("path", "?") for d in devices]
                    logger.info(f"GPS: gpsd devices: {', '.join(dev_paths)}")
                else:
                    logger.warning("GPS: gpsd reports no devices attached")
                    state.service_status["GPS"] = {
                        "status": "degraded",
                        "detail": "gpsd running but no GPS devices attached",
                    }

        except StopIteration:
            _stop_iter_count += 1
            if _stop_iter_count == 1:
                logger.warning("GPS: gpsd session ended (StopIteration) — will retry")
            elif _stop_iter_count % 30 == 0:
                logger.warning(f"GPS: gpsd StopIteration x{_stop_iter_count} — "
                               f"check: gpsd running? GPS device attached? "
                               f"Try: gpsmon or cgps to verify gpsd data flow")
            session = None
            state.service_status["GPS"] = {
                "status": "degraded",
                "detail": f"gpsd not streaming data (retry {_stop_iter_count})",
            }
            # Backoff: 2s initially, up to 10s
            time.sleep(min(2 + _stop_iter_count * 0.5, 10))
        except ConnectionRefusedError:
            logger.warning("GPS: gpsd connection refused — is gpsd running?")
            state.service_status["GPS"] = {"status": "failed", "detail": "gpsd connection refused"}
            return False
        except OSError as e:
            # Covers socket.error, ConnectionError, etc.
            logger.warning(f"GPS: gpsd connection error: {e}")
            session = None
            if not connected:
                state.service_status["GPS"] = {"status": "failed", "detail": f"gpsd: {e}"}
                return False  # Never connected — fall back to serial
            state.service_status["GPS"] = {"status": "degraded", "detail": f"reconnecting: {e}"}
            time.sleep(5)     # Was connected, lost it — retry
        except Exception as e:
            err_str = str(e)
            logger.warning(f"GPS: gpsd error: {type(e).__name__}: {err_str}")
            session = None
            # If we've never successfully connected, give up and try serial
            if not connected:
                if "Connection refused" in err_str or "No route" in err_str:
                    state.service_status["GPS"] = {"status": "failed", "detail": err_str[:100]}
                    return False
                # Give gpsd a few seconds to start up
                time.sleep(3)
                state.service_status["GPS"] = {"status": "failed", "detail": err_str[:100]}
                return False
            time.sleep(2)

    return True


# ═══════════════════════════════════════════════════════════════════
#  Fallback: direct serial NMEA (BU-353N, u-blox, etc.)
# ═══════════════════════════════════════════════════════════════════

def _find_gps_port() -> str:
    """Auto-detect GPS serial port."""
    configured = CONFIG.get("gps_serial_port", "")
    if configured:
        return configured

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
    return candidates[0] if candidates else ""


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
    try:
        test = serial.Serial(port, 4800, timeout=0.5)
        test.close()
    except serial.SerialException as e:
        if "busy" in str(e).lower() or "in use" in str(e).lower() or "resource" in str(e).lower():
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

    # Get baud rate from config, or auto-detect
    configured_baud = CONFIG.get("gps_serial_baud", 0)
    baud_rates = [configured_baud] if configured_baud else GPS_BAUD_RATES

    working_baud = None
    for baud in baud_rates:
        try:
            # 5s timeout: BU-353N and similar receivers can take 2-4s
            # after port open before emitting NMEA sentences
            test_ser = serial.Serial(port, baud, timeout=5)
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
                            working_baud = baud
                            break
                except Exception as e:
                    logger.error(f"Failed to parse GPS NMEA sentence on {port} at {baud}baud: {e}")
            test_ser.close()
            if working_baud:
                break
        except serial.SerialException as e:
            logger.debug(f"GPS: baud {baud} failed on {port}: {e}")
            continue

    if not working_baud:
        logger.warning(f"GPS: could not auto-detect baud rate on {port}. "
                       f"Tried: {baud_rates}. Set gps_serial_baud in aegis6.yaml.")
        return False

    logger.info(f"GPS: using serial NMEA on {port} at {working_baud} baud")
    state.service_status["GPS"] = {"status": "running", "detail": f"serial {port} @ {working_baud}"}

    last_track = 0.0
    last_diag_log = 0.0
    track_interval = CONFIG["gps_track_interval"]
    speed_kt = 0.0
    heading = 0.0
    nmea_count = 0
    gsa_fix_mode = 0  # 0=none, 2=2D, 3=3D — from GSA sentences

    ser = None
    try:
        ser = serial.Serial(port, working_baud, timeout=2)

        while not state.shutdown.is_set():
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

            if isinstance(msg, pynmea2.types.talker.GGA):
                if msg.latitude and msg.longitude:
                    lat = msg.latitude
                    lon = msg.longitude
                    alt = msg.altitude or 0.0
                    # GGA gps_qual: 0=invalid, 1=GPS fix, 2=DGPS, etc.
                    # Use GSA fix type if available for 2D/3D distinction,
                    # otherwise default to 2D (safe minimum) for any valid fix
                    if msg.gps_qual and msg.gps_qual > 0:
                        mode = gsa_fix_mode if gsa_fix_mode >= 2 else 2
                    updated = True

            elif isinstance(msg, pynmea2.types.talker.RMC):
                if msg.latitude and msg.longitude:
                    lat = msg.latitude
                    lon = msg.longitude
                    speed_kt = msg.spd_over_grnd or 0.0
                    heading = msg.true_course or 0.0
                    mode = (gsa_fix_mode if gsa_fix_mode >= 2 else 2) if msg.status == "A" else 0
                    updated = True
                elif msg.status == "V":
                    # Void/no fix — still update timestamp so debug panel
                    # knows the receiver is alive
                    now = time.time()
                    with state.lock:
                        state.gps_cache.update({
                            "mode": 0, "timestamp": now,
                        })

            elif hasattr(pynmea2.types.talker, 'GSA') and isinstance(msg, pynmea2.types.talker.GSA):
                fix_mode = getattr(msg, 'mode_fix_type', '1')
                if fix_mode in ('2', '3'):
                    gsa_fix_mode = int(fix_mode)
                    with state.lock:
                        state.gps_cache["mode"] = gsa_fix_mode
                else:
                    gsa_fix_mode = 0
                continue

            now = time.time()

            if updated and mode >= 2:
                speed_ms = speed_kt * 0.514444

                with state.lock:
                    state.gps_cache.update({
                        "lat": lat, "lon": lon, "alt": alt,
                        "speed": speed_ms, "heading": heading,
                        "mode": mode, "timestamp": now,
                    })

                fix_type = "3D" if mode == 3 else "2D"
                state.service_status["GPS"] = {
                    "status": "running",
                    "detail": f"{fix_type} fix, {lat:.6f},{lon:.6f} (serial)",
                }

                if (now - last_track) >= track_interval:
                    tp = GPSTrackPoint(
                        timestamp=now, lat=lat, lon=lon,
                        alt=alt, speed=speed_ms, heading=heading,
                    )
                    queue_track(tp)
                    state.gps_track.append(tp)
                    last_track = now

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
#  Entry point — called from main.py as a thread target
# ═══════════════════════════════════════════════════════════════════

def gps_poller():
    """
    Background GPS thread. Tries gpsd first, then falls back to
    direct serial NMEA parsing. Retries on failure.
    """
    while not state.shutdown.is_set():
        # Try gpsd first
        if _try_gpsd():
            break  # gpsd ran until shutdown

        # gpsd failed or unavailable — try serial
        if _try_serial_gps():
            break  # serial ran until shutdown

        # Neither worked — wait and retry
        logger.info("GPS: no backend available — retrying in 10s. "
                     "Start gpsd or connect a USB GPS receiver. "
                     "If using BU-353N, ensure you're in the 'dialout' group.")
        state.service_status["GPS"] = {"status": "failed", "detail": "no GPS backend — start gpsd or connect USB GPS"}
        state.shutdown.wait(10)


def get_gps() -> dict:
    """Return cached GPS data. Safe to call from any thread."""
    with state.lock:
        return dict(state.gps_cache)
