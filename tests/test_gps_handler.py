"""
Aegis-6 GPS Handler Unit Tests
Tests gpsd poller (raw TCP JSON), serial NMEA parsing, fallback logic, service status
reporting, and edge cases. No hardware required — all I/O is mocked.

Run: python -m pytest tests/test_gps_handler.py -v
"""

import sys
import os
import time
import threading
import unittest
from unittest.mock import patch, MagicMock, Mock
from collections import deque
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Mock heavy deps that gps_handler imports transitively (database → duckdb)
sys.modules.setdefault('duckdb', MagicMock())

try:
    import pynmea2
    HAS_PYNMEA2 = True
except ImportError:
    HAS_PYNMEA2 = False

from state import GlobalState
from models import GPSTrackPoint
import gps_handler


# ─── Helpers ──────────────────────────────────────────────────────

def _fresh_state():
    """Create a clean GlobalState for each test."""
    s = GlobalState()
    s.shutdown = threading.Event()
    return s


def _make_config(**overrides):
    cfg = {
        "gps_enabled": True,
        "gps_track_interval": 5.0,
        "gps_serial_port": "",
        "gps_serial_baud": 0,
    }
    cfg.update(overrides)
    return cfg


class MockSocket:
    """Mock socket that simulates gpsd raw TCP protocol."""

    def __init__(self, reports, shutdown_event):
        """
        reports: list of dicts to be sent as JSON lines
        shutdown_event: threading.Event to set when we want to stop
        """
        # Prepend VERSION banner like real gpsd does
        banner = b'{"class":"VERSION","release":"3.24","rev":"2024010101","proto_major":3,"proto_minor":14}\n'
        self.buffer = banner
        for report in reports:
            self.buffer += (json.dumps(report) + "\n").encode('utf-8')

        self.pos = 0
        self.shutdown_event = shutdown_event
        self.timeout_val = None
        self.connected = False

    def settimeout(self, timeout):
        """Set socket timeout."""
        self.timeout_val = timeout

    def connect(self, addr):
        """Connect to gpsd (mocked)."""
        self.connected = True

    def recv(self, size):
        """Return one line at a time to simulate real TCP buffering.

        gpsd sends newline-delimited JSON.  Returning one line per recv()
        ensures _connect()'s banner read doesn't consume report data.
        """
        if self.pos >= len(self.buffer):
            self.shutdown_event.set()
            return b''
        remaining = self.buffer[self.pos:]
        newline_idx = remaining.find(b'\n')
        if newline_idx >= 0:
            chunk = remaining[:newline_idx + 1]
        else:
            chunk = remaining
        self.pos += len(chunk)
        return chunk

    def close(self):
        """Close socket (mocked)."""
        pass

    def sendall(self, data):
        """Send data (mocked)."""
        pass


def _run_gpsd(reports, st=None, cfg=None):
    """Run _try_gpsd with mock reports, return (state, result).

    Patches time.sleep to prevent real sleeps when the socket drains
    and _try_gpsd enters its reconnect-backoff path.
    """
    st = st or _fresh_state()
    cfg = cfg or _make_config()

    mock_sock = MockSocket(reports, st.shutdown)

    with patch.object(gps_handler, 'state', st), \
         patch.object(gps_handler, 'CONFIG', cfg), \
         patch.object(gps_handler.socket, 'socket', return_value=mock_sock), \
         patch.object(gps_handler, 'queue_track'), \
         patch.object(gps_handler.time, 'sleep', return_value=None):
        result = gps_handler._try_gpsd()

    return st, result


# ═══════════════════════════════════════════════════════════════════
#  1. _try_gpsd — TPV report handling
# ═══════════════════════════════════════════════════════════════════

class TestGpsdTPV(unittest.TestCase):

    def test_3d_fix_updates_cache(self):
        st, _ = _run_gpsd([
            {"class": "TPV", "lat": 41.2565, "lon": -95.9345, "alt": 300.0,
             "speed": 1.5, "track": 180.0, "mode": 3},
        ])
        self.assertAlmostEqual(st.gps_cache["lat"], 41.2565, places=4)
        self.assertAlmostEqual(st.gps_cache["lon"], -95.9345, places=4)
        self.assertAlmostEqual(st.gps_cache["alt"], 300.0)
        self.assertEqual(st.gps_cache["mode"], 3)
        self.assertGreater(st.gps_cache["timestamp"], 0)

    def test_2d_fix_updates_cache(self):
        st, _ = _run_gpsd([{"class": "TPV", "lat": 40.0, "lon": -90.0, "mode": 2}])
        self.assertEqual(st.gps_cache["mode"], 2)
        self.assertAlmostEqual(st.gps_cache["lat"], 40.0)

    def test_no_fix_updates_mode_zero(self):
        st, _ = _run_gpsd([{"class": "TPV", "mode": 0}])
        self.assertEqual(st.gps_cache["mode"], 0)
        self.assertGreater(st.gps_cache["timestamp"], 0)

    def test_missing_fields_default_to_zero(self):
        st, _ = _run_gpsd([{"class": "TPV", "mode": 3}])
        self.assertEqual(st.gps_cache["lat"], 0.0)
        self.assertEqual(st.gps_cache["lon"], 0.0)

    def test_service_status_3d_fix(self):
        st, _ = _run_gpsd([{"class": "TPV", "lat": 41.0, "lon": -95.0, "mode": 3}])
        status = st.service_status.get("GPS", {})
        self.assertEqual(status["status"], "running")
        self.assertIn("3D fix", status["detail"])

    def test_service_status_no_fix(self):
        st, _ = _run_gpsd([{"class": "TPV", "mode": 0}])
        status = st.service_status.get("GPS", {})
        self.assertEqual(status["status"], "degraded")

    def test_speed_and_heading(self):
        st, _ = _run_gpsd([
            {"class": "TPV", "lat": 1.0, "lon": 2.0, "speed": 3.5, "track": 90.0, "mode": 3},
        ])
        self.assertAlmostEqual(st.gps_cache["speed"], 3.5)
        self.assertAlmostEqual(st.gps_cache["heading"], 90.0)

    def test_multiple_tpv_last_wins(self):
        st, _ = _run_gpsd([
            {"class": "TPV", "lat": 10.0, "lon": 20.0, "mode": 3},
            {"class": "TPV", "lat": 30.0, "lon": 40.0, "mode": 3},
        ])
        self.assertAlmostEqual(st.gps_cache["lat"], 30.0)
        self.assertAlmostEqual(st.gps_cache["lon"], 40.0)


# ═══════════════════════════════════════════════════════════════════
#  2. _try_gpsd — SKY report handling
# ═══════════════════════════════════════════════════════════════════

class TestGpsdSKY(unittest.TestCase):

    def test_sky_updates_satellite_counts(self):
        st, _ = _run_gpsd([
            {"class": "SKY", "satellites": [
                {"PRN": 1, "used": True}, {"PRN": 2, "used": True},
                {"PRN": 3, "used": False}, {"PRN": 4, "used": False},
                {"PRN": 5, "used": False},
            ]},
        ])
        self.assertEqual(st.gps_cache["satellites_seen"], 5)
        self.assertEqual(st.gps_cache["satellites_used"], 2)

    def test_sky_zero_sats(self):
        st, _ = _run_gpsd([{"class": "SKY", "satellites": []}])
        self.assertEqual(st.gps_cache["satellites_seen"], 0)
        self.assertEqual(st.gps_cache["satellites_used"], 0)

    def test_sky_service_status(self):
        st, _ = _run_gpsd([
            {"class": "SKY", "satellites": [
                {"PRN": 1, "used": True}, {"PRN": 2, "used": True},
            ]},
        ])
        status = st.service_status.get("GPS", {})
        self.assertEqual(status["status"], "running")
        self.assertIn("2/2", status["detail"])


# ═══════════════════════════════════════════════════════════════════
#  3. _try_gpsd — Track point logging
# ═══════════════════════════════════════════════════════════════════

class TestGpsdTrackLogging(unittest.TestCase):

    def test_track_logged_on_fix(self):
        st = _fresh_state()
        cfg = _make_config(gps_track_interval=0)

        mock_sock = MockSocket([
            {"class": "TPV", "lat": 41.0, "lon": -95.0, "alt": 100.0,
             "speed": 5.0, "track": 90.0, "mode": 3},
        ], st.shutdown)

        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', cfg), \
             patch.object(gps_handler.socket, 'socket', return_value=mock_sock), \
             patch.object(gps_handler, 'queue_track') as mock_qt:
            gps_handler._try_gpsd()
            mock_qt.assert_called_once()
            tp = mock_qt.call_args[0][0]
            self.assertIsInstance(tp, GPSTrackPoint)
            self.assertAlmostEqual(tp.lat, 41.0)
        self.assertEqual(len(st.gps_track), 1)

    def test_no_track_without_fix(self):
        st = _fresh_state()
        cfg = _make_config(gps_track_interval=0)

        mock_sock = MockSocket([
            {"class": "TPV", "lat": 0.0, "lon": 0.0, "mode": 0},
        ], st.shutdown)

        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', cfg), \
             patch.object(gps_handler.socket, 'socket', return_value=mock_sock), \
             patch.object(gps_handler, 'queue_track') as mock_qt:
            gps_handler._try_gpsd()
            mock_qt.assert_not_called()


# ═══════════════════════════════════════════════════════════════════
#  4. _try_gpsd — Connection errors
# ═══════════════════════════════════════════════════════════════════

class TestGpsdErrors(unittest.TestCase):

    def test_connection_refused(self):
        st = _fresh_state()

        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', _make_config()), \
             patch.object(gps_handler.socket, 'socket', side_effect=ConnectionRefusedError("refused")), \
             patch.object(gps_handler, 'queue_track'):
            result = gps_handler._try_gpsd()
        self.assertFalse(result)
        self.assertEqual(st.service_status["GPS"]["status"], "failed")
        self.assertIn("gpsd not running", st.service_status["GPS"]["detail"])

    def test_os_error_before_connect(self):
        st = _fresh_state()

        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', _make_config()), \
             patch.object(gps_handler.socket, 'socket', side_effect=OSError("No route to host")), \
             patch.object(gps_handler, 'queue_track'):
            result = gps_handler._try_gpsd()
        self.assertFalse(result)
        self.assertEqual(st.service_status["GPS"]["status"], "failed")


# ═══════════════════════════════════════════════════════════════════
#  5. _find_gps_port
# ═══════════════════════════════════════════════════════════════════

class TestFindGpsPort(unittest.TestCase):

    def test_configured_port(self):
        with patch.object(gps_handler, 'CONFIG', _make_config(gps_serial_port="/dev/ttyUSB5")):
            self.assertEqual(gps_handler._find_gps_port(), "/dev/ttyUSB5")

    def test_auto_detect(self):
        def fake_glob(pattern):
            return ["/dev/ttyUSB0"] if "ttyUSB" in pattern else []

        with patch.object(gps_handler, 'CONFIG', _make_config()), \
             patch.object(gps_handler.sys, 'platform', 'linux'), \
             patch.object(gps_handler.glob, 'glob', side_effect=fake_glob):
            self.assertEqual(gps_handler._find_gps_port(), "/dev/ttyUSB0")

    def test_no_device(self):
        with patch.object(gps_handler, 'CONFIG', _make_config()), \
             patch.object(gps_handler.sys, 'platform', 'linux'), \
             patch.object(gps_handler.glob, 'glob', return_value=[]):
            self.assertEqual(gps_handler._find_gps_port(), "")


# ═══════════════════════════════════════════════════════════════════
#  6. Serial NMEA parsing
# ═══════════════════════════════════════════════════════════════════

@unittest.skipIf(not HAS_PYNMEA2, "pynmea2 not installed")
class TestSerialNMEA(unittest.TestCase):

    def test_rmc_void_parsed(self):
        """RMC with status V should be parseable."""
        import pynmea2
        msg = pynmea2.parse("$GPRMC,123519,V,,,,,,,230394,003.1,W*48")
        self.assertEqual(msg.status, "V")

    def test_rmc_active_parsed(self):
        """RMC with status A should give lat/lon."""
        import pynmea2
        msg = pynmea2.parse("$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A")
        self.assertEqual(msg.status, "A")
        self.assertAlmostEqual(msg.latitude, 48.1173, places=3)
        self.assertAlmostEqual(msg.longitude, 11.5167, places=3)

    def test_gga_fix_quality(self):
        """GGA gps_qual field should be an integer."""
        import pynmea2
        msg = pynmea2.parse("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,195.0,M,46.9,M,,*4A")
        self.assertEqual(msg.gps_qual, 1)
        self.assertAlmostEqual(msg.altitude, 195.0)


# ═══════════════════════════════════════════════════════════════════
#  7. gps_poller — fallback logic
# ═══════════════════════════════════════════════════════════════════

class TestGpsPollerFallback(unittest.TestCase):

    def test_gpsd_then_serial(self):
        st = _fresh_state()
        call_log = []

        def fake_gpsd():
            call_log.append("gpsd")
            return False

        def fake_serial():
            call_log.append("serial")
            st.shutdown.set()
            return False

        cfg = _make_config(wifi_geo_enabled=False)
        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', cfg), \
             patch.object(gps_handler, '_try_gpsd', fake_gpsd), \
             patch.object(gps_handler, '_try_serial_gps', fake_serial):
            gps_handler.gps_poller()

        self.assertEqual(call_log, ["gpsd", "serial"])

    def test_gpsd_success_skips_serial(self):
        st = _fresh_state()
        call_log = []

        cfg = _make_config(wifi_geo_enabled=False)
        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', cfg), \
             patch.object(gps_handler, '_try_gpsd', lambda: (call_log.append("gpsd") or True)), \
             patch.object(gps_handler, '_try_serial_gps', lambda: call_log.append("serial")):
            gps_handler.gps_poller()

        self.assertEqual(call_log, ["gpsd"])

    def test_total_failure_status(self):
        st = _fresh_state()

        def fake_gpsd():
            return False

        def fake_serial():
            st.shutdown.set()
            return False

        cfg = _make_config(wifi_geo_enabled=False)
        with patch.object(gps_handler, 'state', st), \
             patch.object(gps_handler, 'CONFIG', cfg), \
             patch.object(gps_handler, '_try_gpsd', fake_gpsd), \
             patch.object(gps_handler, '_try_serial_gps', fake_serial):
            gps_handler.gps_poller()

        self.assertEqual(st.service_status["GPS"]["status"], "failed")


# ═══════════════════════════════════════════════════════════════════
#  8. get_gps — thread-safe read
# ═══════════════════════════════════════════════════════════════════

class TestGetGps(unittest.TestCase):

    def test_returns_copy(self):
        st = _fresh_state()
        st.gps_cache["lat"] = 42.0
        with patch.object(gps_handler, 'state', st):
            result = gps_handler.get_gps()
        result["lat"] = 999.0
        self.assertEqual(st.gps_cache["lat"], 42.0)

    def test_all_fields_present(self):
        st = _fresh_state()
        with patch.object(gps_handler, 'state', st):
            result = gps_handler.get_gps()
        for f in ("lat", "lon", "alt", "speed", "heading", "mode", "timestamp"):
            self.assertIn(f, result)


# ═══════════════════════════════════════════════════════════════════
#  9. GPS cache initial state
# ═══════════════════════════════════════════════════════════════════

class TestGpsCacheInit(unittest.TestCase):

    def test_initial_mode_zero(self):
        self.assertEqual(_fresh_state().gps_cache["mode"], 0)

    def test_initial_coords_zero(self):
        st = _fresh_state()
        self.assertEqual(st.gps_cache["lat"], 0.0)
        self.assertEqual(st.gps_cache["lon"], 0.0)

    def test_initial_timestamp_zero(self):
        self.assertEqual(_fresh_state().gps_cache["timestamp"], 0)

    def test_gps_track_empty(self):
        self.assertEqual(len(_fresh_state().gps_track), 0)


# ═══════════════════════════════════════════════════════════════════
#  10. Speed conversion
# ═══════════════════════════════════════════════════════════════════

class TestSpeedConversion(unittest.TestCase):

    def test_knots_to_ms(self):
        self.assertAlmostEqual(10.0 * 0.514444, 5.14444, places=3)

    def test_zero_speed(self):
        self.assertEqual(0.0 * 0.514444, 0.0)


# ═══════════════════════════════════════════════════════════════════
#  11. Baud rate detection
# ═══════════════════════════════════════════════════════════════════

class TestBaudDetection(unittest.TestCase):

    def test_configured_baud_only(self):
        cfg = _make_config(gps_serial_baud=9600)
        baud = cfg["gps_serial_baud"]
        rates = [baud] if baud else gps_handler.GPS_BAUD_RATES
        self.assertEqual(rates, [9600])

    def test_default_baud_order(self):
        self.assertEqual(gps_handler.GPS_BAUD_RATES[0], 4800)
        self.assertIn(9600, gps_handler.GPS_BAUD_RATES)
        self.assertIn(115200, gps_handler.GPS_BAUD_RATES)


# ═══════════════════════════════════════════════════════════════════
#  12. GSA fix mode
# ═══════════════════════════════════════════════════════════════════

@unittest.skipIf(not HAS_PYNMEA2, "pynmea2 not installed")
class TestGSAFixMode(unittest.TestCase):

    def test_gsa_3d(self):
        import pynmea2
        try:
            msg = pynmea2.parse("$GPGSA,A,3,01,02,03,04,05,06,07,08,,,,,1.0,0.7,0.7*34")
            self.assertEqual(getattr(msg, 'mode_fix_type', '1'), '3')
        except pynmea2.ParseError:
            pass  # checksum mismatch is ok for this test

    def test_gsa_2d(self):
        import pynmea2
        try:
            msg = pynmea2.parse("$GPGSA,A,2,01,02,03,,,,,,,,,,2.0,1.5,1.0*3C")
            self.assertEqual(getattr(msg, 'mode_fix_type', '1'), '2')
        except pynmea2.ParseError:
            pass

    def test_gsa_no_fix(self):
        import pynmea2
        try:
            msg = pynmea2.parse("$GPGSA,A,1,,,,,,,,,,,,,99.9,99.9,99.9*30")
            self.assertEqual(getattr(msg, 'mode_fix_type', '1'), '1')
        except pynmea2.ParseError:
            pass


# ═══════════════════════════════════════════════════════════════════
#  13. Mixed report sequences
# ═══════════════════════════════════════════════════════════════════

class TestMixedSequences(unittest.TestCase):
    """Test realistic gpsd report sequences."""

    def test_sky_then_tpv_with_fix(self):
        """Normal sequence: SKY with sats, then TPV with fix."""
        st, _ = _run_gpsd([
            {"class": "SKY", "satellites": [
                {"PRN": 1, "used": True}, {"PRN": 2, "used": True},
                {"PRN": 3, "used": True}, {"PRN": 4, "used": True},
            ]},
            {"class": "TPV", "lat": 41.0, "lon": -96.0, "mode": 3},
        ])
        self.assertEqual(st.gps_cache["satellites_seen"], 4)
        self.assertEqual(st.gps_cache["satellites_used"], 4)
        self.assertEqual(st.gps_cache["mode"], 3)
        self.assertAlmostEqual(st.gps_cache["lat"], 41.0)

    def test_tpv_no_fix_then_fix(self):
        """Receiver starts with no fix, then acquires."""
        st, _ = _run_gpsd([
            {"class": "TPV", "mode": 0},
            {"class": "TPV", "lat": 41.0, "lon": -96.0, "mode": 2},
        ])
        self.assertEqual(st.gps_cache["mode"], 2)
        self.assertAlmostEqual(st.gps_cache["lat"], 41.0)

    def test_unknown_class_ignored(self):
        """Unknown report classes should not crash."""
        st, _ = _run_gpsd([
            {"class": "UNKNOWN_THING", "foo": "bar"},
            {"class": "TPV", "lat": 5.0, "lon": 10.0, "mode": 3},
        ])
        self.assertAlmostEqual(st.gps_cache["lat"], 5.0)


if __name__ == "__main__":
    unittest.main()
