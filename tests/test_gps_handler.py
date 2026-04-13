"""
Aegis-6 GPS Handler Unit Tests — Run: python -m pytest tests/test_gps_handler.py -v
"""

import threading, json
from unittest.mock import patch, MagicMock
import pytest

import sys
sys.modules.setdefault('duckdb', MagicMock())

try:
    import pynmea2
    HAS_PYNMEA2 = True
except ImportError:
    HAS_PYNMEA2 = False

from state import GlobalState
from models import GPSTrackPoint
import gps_handler


def _fresh_state():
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
    """Mock socket simulating gpsd raw TCP protocol."""

    def __init__(self, reports, shutdown_event):
        banner = b'{"class":"VERSION","release":"3.24","rev":"2024010101","proto_major":3,"proto_minor":14}\n'
        self.buffer = banner
        for report in reports:
            self.buffer += (json.dumps(report) + "\n").encode('utf-8')
        self.pos = 0
        self.shutdown_event = shutdown_event
        self.timeout_val = None
        self.connected = False

    def settimeout(self, timeout):
        self.timeout_val = timeout

    def connect(self, addr):
        self.connected = True

    def recv(self, size):
        if self.pos >= len(self.buffer):
            self.shutdown_event.set()
            return b''
        remaining = self.buffer[self.pos:]
        newline_idx = remaining.find(b'\n')
        chunk = remaining[:newline_idx + 1] if newline_idx >= 0 else remaining
        self.pos += len(chunk)
        return chunk

    def close(self):
        pass

    def sendall(self, data):
        pass


def _run_gpsd(reports, st=None, cfg=None):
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


@pytest.mark.parametrize("tpv_data,expected_lat,expected_lon,expected_mode", [
    ({"class": "TPV", "lat": 41.2565, "lon": -95.9345, "alt": 300.0, "speed": 1.5, "track": 180.0, "mode": 3}, 41.2565, -95.9345, 3),
    ({"class": "TPV", "lat": 40.0, "lon": -90.0, "mode": 2}, 40.0, -90.0, 2),
    ({"class": "TPV", "mode": 0}, 0.0, 0.0, 0),
    ({"class": "TPV", "mode": 3}, 0.0, 0.0, 3),
])
def test_tpv_updates_cache(tpv_data, expected_lat, expected_lon, expected_mode):
    st, _ = _run_gpsd([tpv_data])
    assert abs(st.gps_cache["lat"] - expected_lat) < 0.01
    assert abs(st.gps_cache["lon"] - expected_lon) < 0.01
    assert st.gps_cache["mode"] == expected_mode
    assert st.gps_cache["timestamp"] > 0


@pytest.mark.parametrize("sky_sats,expected_seen,expected_used", [
    ([{"PRN": 1, "used": True}, {"PRN": 2, "used": False}, {"PRN": 3, "used": False}], 3, 1),
    ([], 0, 0),
])
def test_sky_updates_satellites(sky_sats, expected_seen, expected_used):
    st, _ = _run_gpsd([{"class": "SKY", "satellites": sky_sats}])
    assert st.gps_cache["satellites_seen"] == expected_seen
    assert st.gps_cache["satellites_used"] == expected_used


def test_track_logging():
    st = _fresh_state()
    mock_sock = MockSocket([
        {"class": "TPV", "lat": 41.0, "lon": -95.0, "alt": 100.0, "speed": 5.0, "track": 90.0, "mode": 3},
    ], st.shutdown)

    with patch.object(gps_handler, 'state', st), \
         patch.object(gps_handler, 'CONFIG', _make_config(gps_track_interval=0)), \
         patch.object(gps_handler.socket, 'socket', return_value=mock_sock), \
         patch.object(gps_handler.time, 'sleep', return_value=None), \
         patch.object(gps_handler, 'queue_track') as mock_qt:
        gps_handler._try_gpsd()
        mock_qt.assert_called_once()
        assert isinstance(mock_qt.call_args[0][0], GPSTrackPoint)


def test_no_track_without_fix():
    st = _fresh_state()
    mock_sock = MockSocket([{"class": "TPV", "lat": 0.0, "lon": 0.0, "mode": 0}], st.shutdown)

    with patch.object(gps_handler, 'state', st), \
         patch.object(gps_handler, 'CONFIG', _make_config(gps_track_interval=0)), \
         patch.object(gps_handler.socket, 'socket', return_value=mock_sock), \
         patch.object(gps_handler.time, 'sleep', return_value=None), \
         patch.object(gps_handler, 'queue_track') as mock_qt:
        gps_handler._try_gpsd()
        mock_qt.assert_not_called()


@pytest.mark.parametrize("error,expected_status", [
    (ConnectionRefusedError("refused"), "failed"),
    (OSError("No route"), "failed"),
])
def test_connection_errors(error, expected_status):
    st = _fresh_state()
    with patch.object(gps_handler, 'state', st), \
         patch.object(gps_handler, 'CONFIG', _make_config()), \
         patch.object(gps_handler.socket, 'socket', side_effect=error), \
         patch.object(gps_handler, 'queue_track'):
        gps_handler._try_gpsd()
    assert st.service_status["GPS"]["status"] == expected_status


@pytest.mark.parametrize("config,expected_port", [
    ({"gps_serial_port": "/dev/ttyUSB5"}, "/dev/ttyUSB5"),
    ({"gps_serial_port": ""}, ""),
])
def test_find_gps_port(config, expected_port):
    with patch.object(gps_handler, 'CONFIG', _make_config(**config)):
        if expected_port:
            assert gps_handler._find_gps_port() == expected_port
        else:
            with patch.object(gps_handler.glob, 'glob', return_value=[]):
                assert gps_handler._find_gps_port() == ""


@pytest.mark.skipif(not HAS_PYNMEA2, reason="pynmea2 not installed")
@pytest.mark.parametrize("nmea_str,expected_attr,expected_val", [
    ("$GPRMC,123519,V,,,,,,,230394,003.1,W*48", "status", "V"),
    ("$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A", "status", "A"),
])
def test_nmea_parsing(nmea_str, expected_attr, expected_val):
    msg = pynmea2.parse(nmea_str)
    assert getattr(msg, expected_attr) == expected_val


def test_fallback_logic():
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

    assert call_log == ["gpsd", "serial"]


def test_get_gps_returns_copy():
    st = _fresh_state()
    st.gps_cache["lat"] = 42.0
    with patch.object(gps_handler, 'state', st):
        result = gps_handler.get_gps()
    result["lat"] = 999.0
    assert st.gps_cache["lat"] == 42.0


def test_gps_cache_init():
    st = _fresh_state()
    assert st.gps_cache["mode"] == 0
    assert st.gps_cache["lat"] == 0.0
    assert st.gps_cache["lon"] == 0.0
    assert st.gps_cache["timestamp"] == 0


@pytest.mark.parametrize("baud", [4800, 9600, 115200])
def test_baud_rate_in_defaults(baud):
    assert baud in gps_handler.GPS_BAUD_RATES


@pytest.mark.parametrize("seq,expected_mode", [
    ([{"class": "SKY", "satellites": [{"PRN": i, "used": True} for i in range(1, 5)]},
      {"class": "TPV", "lat": 41.0, "lon": -96.0, "mode": 3}], 3),
    ([{"class": "TPV", "mode": 0}, {"class": "TPV", "lat": 41.0, "lon": -96.0, "mode": 2}], 2),
])
def test_mixed_sequences(seq, expected_mode):
    st, _ = _run_gpsd(seq)
    assert st.gps_cache["mode"] == expected_mode


if __name__ == "__main__":
    pytest.main([__file__, '-v', '--tb=short'])
