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
# BU-353N/BU-353S4 = 4800, u-blox = 9600, some modern = 115200
GPS_BAUD_RATES = [4800, 9600, 38400, 115200]


# ═══════════════════════════════════════════════════════════════════
#  Primary: gpsd-based poller
# ═══════════════════════════════════════════════════════════════════

def _try_gpsd() -> bool:
    """Poll gpsd for position data. Returns False if gpsd unavailable."""
    try:
        from gps import gps as gpsd_client, WATCH_ENABLE, WATCH_NEWSTYLE
    except ImportError:
        return False

    session = None
    last_track = 0.0
    track_interval = CONFIG["gps_track_interval"]

    logger.info("GPS: using gpsd backend")

    while not state.shutdown.is_set():
        try:
            if session is None:
                session = gpsd_client(mode=WATCH_ENABLE | WATCH_NEWSTYLE)

            report = session.next()
            if report.get("class") == "TPV":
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

                # Log track point periodically
                now = time.time()
                if mode >= 2 and (now - last_track) >= track_interval:
                    tp = GPSTrackPoint(
                        timestamp=now, lat=lat, lon=lon,
                        alt=alt, speed=speed, heading=heading,
                    )
                    queue_track(tp)
                    state.gps_track.append(tp)
                    last_track = now

        except StopIteration:
            session = None
            time.sleep(2)
        except ConnectionRefusedError:
            logger.warning("GPS: gpsd not running — will retry or fall back")
            return False
        except Exception as e:
            logger.debug(f"GPS gpsd error: {e}")
            session = None
            time.sleep(2)

    return True


# ═══════════════════════════════════════════════════════════════════
#  Fallback: direct serial NMEA (BU-353N, u-blox, etc.)
# ═══════════════════════════════════════════════════════════════════

def _find_gps_port() -> str:
    """Auto-detect GPS serial port."""
    # Check config override first
    configured = CONFIG.get("gps_serial_port", "")
    if configured:
        return configured

    # Auto-detect from common paths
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

    # Get baud rate from config, or auto-detect
    configured_baud = CONFIG.get("gps_serial_baud", 0)
    baud_rates = [configured_baud] if configured_baud else GPS_BAUD_RATES

    # Try each baud rate
    working_baud = None
    for baud in baud_rates:
        try:
            test_ser = serial.Serial(port, baud, timeout=3)
            # Read a few lines and check if we get valid NMEA
            valid_count = 0
            for _ in range(20):
                try:
                    raw = test_ser.readline()
                    line = raw.decode("ascii", errors="ignore").strip()
                    if line.startswith("$GP") or line.startswith("$GN") or line.startswith("$GL"):
                        valid_count += 1
                        if valid_count >= 2:
                            working_baud = baud
                            break
                except Exception:
                    pass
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

    last_track = 0.0
    track_interval = CONFIG["gps_track_interval"]
    speed_kt = 0.0
    heading = 0.0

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

            lat = lon = alt = 0.0
            mode = 0
            updated = False

            # GGA — position + altitude + fix quality
            if isinstance(msg, pynmea2.types.talker.GGA):
                if msg.latitude and msg.longitude:
                    lat = msg.latitude
                    lon = msg.longitude
                    alt = msg.altitude or 0.0
                    mode = 3 if msg.gps_qual and msg.gps_qual > 0 else 0
                    updated = True

            # RMC — position + speed + heading
            elif isinstance(msg, pynmea2.types.talker.RMC):
                if msg.latitude and msg.longitude:
                    lat = msg.latitude
                    lon = msg.longitude
                    speed_kt = msg.spd_over_grnd or 0.0
                    heading = msg.true_course or 0.0
                    mode = 3 if msg.status == "A" else 0
                    updated = True

            # GSA — satellite fix data (DOP values)
            elif hasattr(pynmea2.types.talker, 'GSA') and isinstance(msg, pynmea2.types.talker.GSA):
                # Mode: 1=no fix, 2=2D, 3=3D
                fix_mode = getattr(msg, 'mode_fix_type', '1')
                if fix_mode in ('2', '3'):
                    with state.lock:
                        state.gps_cache["mode"] = int(fix_mode)
                continue

            if updated and mode >= 2:
                speed_ms = speed_kt * 0.514444  # knots → m/s
                now = time.time()

                with state.lock:
                    state.gps_cache.update({
                        "lat": lat, "lon": lon, "alt": alt,
                        "speed": speed_ms, "heading": heading,
                        "mode": mode, "timestamp": now,
                    })

                if (now - last_track) >= track_interval:
                    tp = GPSTrackPoint(
                        timestamp=now, lat=lat, lon=lon,
                        alt=alt, speed=speed_ms, heading=heading,
                    )
                    queue_track(tp)
                    state.gps_track.append(tp)
                    last_track = now

        return True

    except serial.SerialException as e:
        logger.error(f"GPS serial error on {port}: {e}")
        # Check common issues
        if "Permission denied" in str(e):
            logger.error(
                f"GPS: Permission denied on {port}. "
                f"Fix: sudo usermod -aG dialout $USER && logout/login, "
                f"or run Aegis-6 with sudo."
            )
        return False
    except Exception as e:
        logger.error(f"GPS serial fallback error: {e}")
        return False
    finally:
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass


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
        state.shutdown.wait(10)


def get_gps() -> dict:
    """Return cached GPS data. Safe to call from any thread."""
    with state.lock:
        return dict(state.gps_cache)
