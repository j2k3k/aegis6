#!/usr/bin/env python3
"""
Aegis-6 GPS Receiver Test Utility
==================================
Tests a USB GPS receiver on Windows, Linux, or macOS.
No dependencies beyond pyserial (pip install pyserial).

Usage:
    python gps_test.py                  # auto-detect port and baud
    python gps_test.py COM5             # specify port (Windows)
    python gps_test.py /dev/ttyUSB0     # specify port (Linux)
    python gps_test.py COM5 9600        # specify port and baud rate

What it checks:
    1. Detects available serial ports
    2. Opens the GPS receiver and reads raw NMEA sentences
    3. Parses GGA (position), RMC (nav), GSV (satellites) sentences
    4. Reports fix status, coordinates, satellite count, signal quality
    5. Runs for 60 seconds (Ctrl+C to stop early)
"""

import sys
import time


def find_serial_ports():
    """List available serial ports on any platform."""
    ports = []
    if sys.platform == "win32":
        import winreg
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"HARDWARE\DEVICEMAP\SERIALCOMM")
            i = 0
            while True:
                try:
                    _, val, _ = winreg.EnumValue(key, i)
                    ports.append(val)
                    i += 1
                except OSError:
                    break
        except Exception:
            # Fallback: brute-force check COM1-COM20
            for i in range(1, 21):
                ports.append(f"COM{i}")
    else:
        import glob
        ports = (
            glob.glob("/dev/ttyUSB*") +
            glob.glob("/dev/ttyACM*") +
            glob.glob("/dev/serial/by-id/*")
        )
    return ports


def open_serial_safe(serial_mod, port, baud, timeout=2):
    """Open serial port WITHOUT toggling DTR/RTS control lines.
    Clone PL2303 chips (common in BU-353N) crash when DTR is set."""
    ser = serial_mod.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.timeout = timeout
    ser.dsrdtr = False
    ser.rtscts = False
    ser.dtr = False
    ser.rts = False
    ser.open()
    return ser


def test_port_accessible(serial_mod, port):
    """Check if a port can be opened."""
    try:
        s = open_serial_safe(serial_mod, port, 4800, timeout=0.5)
        s.close()
        return True
    except Exception:
        return False


def auto_detect_port(serial_mod):
    """Find the first accessible GPS port."""
    ports = find_serial_ports()
    print(f"  Available serial ports: {ports if ports else 'none found'}")
    for port in ports:
        if test_port_accessible(serial_mod, port):
            print(f"  Accessible: {port}")
            return port
        else:
            print(f"  Skipped (busy/inaccessible): {port}")
    return None


def auto_detect_baud(serial_mod, port):
    """Try common baud rates and return the one that produces NMEA."""
    bauds = [4800, 9600, 38400, 115200]
    for baud in bauds:
        print(f"  Trying {baud} baud...", end=" ", flush=True)
        try:
            s = open_serial_safe(serial_mod, port, baud, timeout=3)
            s.reset_input_buffer()
            time.sleep(0.5)
            nmea_count = 0
            for _ in range(20):
                try:
                    line = s.readline().decode("ascii", errors="ignore").strip()
                    if line.startswith("$G"):
                        nmea_count += 1
                        if nmea_count >= 2:
                            s.close()
                            print("OK (NMEA detected)")
                            return baud
                except Exception:
                    pass
            s.close()
            print("no NMEA")
        except Exception as e:
            print(f"error: {e}")
    return None


def parse_nmea_checksum(sentence):
    """Verify NMEA checksum. Returns True if valid or no checksum."""
    if "*" not in sentence:
        return True
    body, chk = sentence.rsplit("*", 1)
    if body.startswith("$"):
        body = body[1:]
    calc = 0
    for c in body:
        calc ^= ord(c)
    try:
        return calc == int(chk, 16)
    except ValueError:
        return False


def parse_lat_lon(lat_str, lat_dir, lon_str, lon_dir):
    """Parse NMEA lat/lon (DDMM.MMMM format) to decimal degrees."""
    try:
        lat_deg = int(lat_str[:2])
        lat_min = float(lat_str[2:])
        lat = lat_deg + lat_min / 60.0
        if lat_dir == "S":
            lat = -lat

        lon_deg = int(lon_str[:3])
        lon_min = float(lon_str[3:])
        lon = lon_deg + lon_min / 60.0
        if lon_dir == "W":
            lon = -lon

        return lat, lon
    except (ValueError, IndexError):
        return None, None


def format_time_elapsed(start):
    """Format elapsed time."""
    elapsed = int(time.time() - start)
    return f"{elapsed}s"


def main():
    try:
        import serial
    except ImportError:
        print("ERROR: pyserial not installed.")
        print("  Install: pip install pyserial")
        print("  Or:      python -m pip install pyserial")
        sys.exit(1)

    print("=" * 60)
    print("  Aegis-6 GPS Receiver Test")
    print("=" * 60)
    print()

    # Parse args
    port = sys.argv[1] if len(sys.argv) > 1 else None
    baud = int(sys.argv[2]) if len(sys.argv) > 2 else None

    # Step 1: Find port
    print("[1/4] Detecting GPS receiver...")
    if not port:
        port = auto_detect_port(serial)
        if not port:
            print("\n  ERROR: No GPS receiver found.")
            print("  - Plug in a USB GPS receiver")
            if sys.platform == "win32":
                print("  - Check Device Manager > Ports (COM & LPT)")
                print("  - Install Prolific PL2303 driver if needed:")
                print("    http://www.prolific.com.tw/US/ShowProduct.aspx?p_id=225&pcid=41")
            else:
                print("  - Check: ls /dev/ttyUSB* /dev/ttyACM*")
                print("  - Add yourself to dialout group: sudo usermod -aG dialout $USER")
            sys.exit(1)
    else:
        print(f"  Using specified port: {port}")
        if not test_port_accessible(serial, port):
            print(f"  ERROR: Cannot open {port}")
            if sys.platform == "win32":
                print("  - Close any other GPS software (u-center, etc.)")
                print("  - Check Device Manager for the correct COM port")
            else:
                print("  - Is gpsd running? (sudo systemctl stop gpsd)")
                print("  - Permission? (sudo usermod -aG dialout $USER)")
            sys.exit(1)

    # Step 2: Detect baud rate
    print(f"\n[2/4] Detecting baud rate on {port}...")
    if not baud:
        baud = auto_detect_baud(serial, port)
        if not baud:
            print("\n  ERROR: Could not detect baud rate.")
            print("  - Try specifying it: python gps_test.py", port, "4800")
            print("  - Common rates: 4800 (BU-353N), 9600 (u-blox), 38400, 115200")
            sys.exit(1)
    else:
        print(f"  Using specified baud: {baud}")

    # Step 3: Open and read
    print(f"\n[3/4] Opening {port} at {baud} baud...")
    try:
        ser = open_serial_safe(serial, port, baud, timeout=2)
    except Exception as e:
        print(f"  ERROR: {e}")
        sys.exit(1)

    ser.reset_input_buffer()
    print("  Connected. Reading NMEA sentences for 60 seconds (Ctrl+C to stop)...\n")

    # Step 4: Parse and display
    print("-" * 60)
    start = time.time()
    duration = 60
    sentence_count = 0
    fix_count = 0
    last_lat, last_lon = None, None
    last_fix_quality = 0
    sats_in_view = 0
    sats_used = 0
    hdop = 0.0
    best_snr = 0
    seen_types = set()

    try:
        while (time.time() - start) < duration:
            try:
                raw = ser.readline()
                line = raw.decode("ascii", errors="ignore").strip()
            except Exception:
                continue

            if not line.startswith("$G"):
                continue

            sentence_count += 1

            # Show raw NMEA for first 5 sentences
            if sentence_count <= 5:
                print(f"  RAW: {line}")

            if not parse_nmea_checksum(line):
                continue

            parts = line.split(",")
            msg_type = parts[0]
            seen_types.add(msg_type)

            # GGA — fix data
            if msg_type in ("$GPGGA", "$GNGGA") and len(parts) >= 10:
                quality = int(parts[6]) if parts[6] else 0
                last_fix_quality = quality
                sats_used = int(parts[7]) if parts[7] else 0
                hdop = float(parts[8]) if parts[8] else 99.9

                if quality > 0 and parts[2] and parts[4]:
                    lat, lon = parse_lat_lon(parts[2], parts[3], parts[4], parts[5])
                    if lat is not None:
                        last_lat, last_lon = lat, lon
                        fix_count += 1
                        alt = parts[9] if parts[9] else "?"
                        elapsed = format_time_elapsed(start)
                        print(f"  [{elapsed}] FIX: lat={lat:.6f} lon={lon:.6f} "
                              f"alt={alt}m sats={sats_used} hdop={hdop:.1f} "
                              f"quality={quality}")

            # RMC — nav status
            elif msg_type in ("$GPRMC", "$GNRMC") and len(parts) >= 7:
                status = parts[2]  # A=active, V=void
                if status == "A" and parts[3] and parts[5]:
                    lat, lon = parse_lat_lon(parts[3], parts[4], parts[5], parts[6])
                    speed_knots = float(parts[7]) if len(parts) > 7 and parts[7] else 0.0
                    if lat is not None and fix_count == 0:
                        # Use RMC if no GGA fix yet
                        last_lat, last_lon = lat, lon
                        fix_count += 1
                        elapsed = format_time_elapsed(start)
                        print(f"  [{elapsed}] NAV: lat={lat:.6f} lon={lon:.6f} "
                              f"speed={speed_knots:.1f}kn")

            # GSV — satellites in view
            elif msg_type in ("$GPGSV", "$GNGSV", "$GLGSV") and len(parts) >= 4:
                try:
                    sats_in_view = int(parts[3]) if parts[3] else 0
                except ValueError:
                    pass
                # Parse individual sat SNR values
                for i in range(4, len(parts) - 3, 4):
                    try:
                        snr = int(parts[i + 3].split("*")[0]) if parts[i + 3] else 0
                        if snr > best_snr:
                            best_snr = snr
                    except (ValueError, IndexError):
                        pass

            # Print status every 10 seconds
            if sentence_count % 50 == 0:
                status_str = (
                    f"  [{format_time_elapsed(start)}] STATUS: "
                    f"sentences={sentence_count}, fixes={fix_count}, "
                    f"sats_view={sats_in_view}, sats_used={sats_used}, "
                    f"best_snr={best_snr}dB, hdop={hdop:.1f}"
                )
                if fix_count == 0:
                    status_str += " — WAITING FOR FIX (need clear sky view)"
                print(status_str)

    except KeyboardInterrupt:
        print("\n  Stopped by user.")

    ser.close()

    # Summary
    elapsed = time.time() - start
    print()
    print("=" * 60)
    print("  TEST RESULTS")
    print("=" * 60)
    print(f"  Duration:          {elapsed:.0f}s")
    print(f"  NMEA sentences:    {sentence_count}")
    print(f"  Sentence types:    {', '.join(sorted(seen_types)) if seen_types else 'none'}")
    print(f"  Satellites in view:{sats_in_view}")
    print(f"  Satellites used:   {sats_used}")
    print(f"  Best SNR:          {best_snr} dB")
    print(f"  HDOP:              {hdop:.1f}")
    print(f"  Fix count:         {fix_count}")
    if last_lat is not None:
        print(f"  Last position:     {last_lat:.6f}, {last_lon:.6f}")
        print(f"  Fix quality:       {last_fix_quality} "
              f"({'GPS' if last_fix_quality == 1 else 'DGPS' if last_fix_quality == 2 else '?'})")
    print()

    # Diagnosis
    if sentence_count == 0:
        print("  DIAGNOSIS: No NMEA data received.")
        print("  - Check USB connection")
        print("  - Try different baud rate (4800, 9600)")
        if sys.platform == "win32":
            print("  - Install/update PL2303 driver")
            print("  - Check Device Manager for errors")
    elif fix_count == 0:
        print("  DIAGNOSIS: Receiver works but NO GPS FIX.")
        if sats_in_view == 0:
            print("  - No satellites visible at all")
            print("  - Move to a window or outdoors")
            print("  - GPS does NOT work indoors without sky view")
            print("  - USB GPS pucks have weak ceramic antennas")
        elif sats_in_view < 4:
            print(f"  - Only {sats_in_view} satellites visible (need 4+ for fix)")
            print("  - Move closer to a window")
            print("  - Give it more time (cold start can take 5-10 min)")
        else:
            print(f"  - {sats_in_view} satellites visible but no fix")
            if best_snr < 20:
                print(f"  - Signal too weak (best SNR={best_snr}dB, need >25)")
                print("  - Move antenna closer to window/outside")
            else:
                print("  - Should fix soon — give it more time")
                print("  - Try: python gps_test.py", port, baud)
        print()
        print("  TIP: Aegis-6 includes WiFi-based geolocation as a fallback")
        print("       for indoor use. Set wifi_geo_enabled: true in aegis6.yaml")
    else:
        print(f"  DIAGNOSIS: GPS WORKING! {fix_count} fixes obtained.")
        if hdop > 5:
            print(f"  - HDOP={hdop:.1f} is high — position accuracy is degraded")
            print("  - Better sky view would improve accuracy")
        else:
            print("  - Position accuracy looks good")
        print()
        print("  Your GPS receiver is working correctly.")
        print("  If Aegis-6 still shows 'No Fix', ensure gpsd is configured:")
        print("    sudo gpsd /dev/ttyUSB0 -F /var/run/gpsd.sock")

    print()


if __name__ == "__main__":
    main()
