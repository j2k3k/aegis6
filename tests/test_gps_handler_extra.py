"""Additional GPS handler tests — gpsd/serial/WiFi-geolocation paths."""

import time
import json
import pytest
from unittest.mock import patch, MagicMock

from state import state


@pytest.fixture(autouse=True)
def clean_state():
    with state.lock:
        state.device_history.clear()
    yield
    with state.lock:
        state.device_history.clear()


# ──────────────────────────────────────────────────────────────────
#  _find_gps_port
# ──────────────────────────────────────────────────────────────────

class TestFindGpsPort:
    def test_configured_port_returned(self):
        from gps_handler import _find_gps_port
        with patch("gps_handler.CONFIG", {"gps_serial_port": "/dev/ttyUSB0"}):
            assert _find_gps_port() == "/dev/ttyUSB0"

    def test_no_config_no_detection_returns_empty(self):
        from gps_handler import _find_gps_port
        with patch("gps_handler.CONFIG", {"gps_serial_port": ""}):
            with patch("gps_handler.sys.platform", "linux"):
                with patch("gps_handler.glob.glob", return_value=[]):
                    # No ports exist → returns empty string (falsy sentinel)
                    assert _find_gps_port() == ""


# ──────────────────────────────────────────────────────────────────
#  _gpsd_parse_json_lines
# ──────────────────────────────────────────────────────────────────

class TestGpsdParseJsonLines:
    def test_no_newline_returns_none(self):
        from gps_handler import _gpsd_parse_json_lines
        report, buf = _gpsd_parse_json_lines(b"incomplete")
        assert report is None
        assert buf == b"incomplete"

    def test_valid_json_line(self):
        from gps_handler import _gpsd_parse_json_lines
        line = b'{"class":"TPV","lat":37.5}\n'
        report, buf = _gpsd_parse_json_lines(line)
        assert report == {"class": "TPV", "lat": 37.5}
        assert buf == b""

    def test_malformed_json_returns_none(self):
        from gps_handler import _gpsd_parse_json_lines
        report, buf = _gpsd_parse_json_lines(b"{broken\n")
        assert report is None

    def test_non_dict_json_returns_none(self):
        from gps_handler import _gpsd_parse_json_lines
        report, buf = _gpsd_parse_json_lines(b"[1,2,3]\n")
        assert report is None

    def test_empty_line_returns_none(self):
        from gps_handler import _gpsd_parse_json_lines
        report, buf = _gpsd_parse_json_lines(b"\n")
        assert report is None

    def test_leaves_remainder_in_buffer(self):
        from gps_handler import _gpsd_parse_json_lines
        line = b'{"class":"SKY"}\nnext_line_incomplete'
        report, buf = _gpsd_parse_json_lines(line)
        assert report == {"class": "SKY"}
        assert buf == b"next_line_incomplete"


# ──────────────────────────────────────────────────────────────────
#  _gpsd_handle_sky_report
# ──────────────────────────────────────────────────────────────────

class TestGpsdHandleSkyReport:
    def test_empty_sats(self):
        from gps_handler import _gpsd_handle_sky_report
        report = {"satellites": []}
        result = _gpsd_handle_sky_report(report, 0)
        assert result == 0

    def test_counts_used_satellites(self):
        from gps_handler import _gpsd_handle_sky_report
        report = {
            "satellites": [
                {"used": True}, {"used": True}, {"used": False},
                {"used": True}, {"used": False},
            ],
        }
        result = _gpsd_handle_sky_report(report, 0)
        assert result == 5


# ──────────────────────────────────────────────────────────────────
#  _gpsd_handle_tpv_report
# ──────────────────────────────────────────────────────────────────

class TestGpsdHandleTpvReport:
    def test_no_fix_updates_state(self):
        from gps_handler import _gpsd_handle_tpv_report
        report = {"lat": 0.0, "lon": 0.0, "mode": 0}
        last_track, last_diag = _gpsd_handle_tpv_report(
            report, satellites_seen=0,
            last_track=0.0, last_diag_log=0.0, track_interval=5.0,
        )
        assert last_diag > 0  # Diag log was updated

    def test_2d_fix_sets_state_running(self):
        from gps_handler import _gpsd_handle_tpv_report
        report = {"lat": 37.5, "lon": -122.5, "mode": 2, "alt": 10.0}
        last_track, _ = _gpsd_handle_tpv_report(
            report, satellites_seen=6,
            last_track=0.0, last_diag_log=0.0, track_interval=5.0,
        )
        assert last_track > 0  # Track was queued

    def test_3d_fix(self):
        from gps_handler import _gpsd_handle_tpv_report
        report = {"lat": 37.5, "lon": -122.5, "mode": 3, "alt": 100.0, "speed": 5.0}
        last_track, _ = _gpsd_handle_tpv_report(
            report, satellites_seen=10,
            last_track=0.0, last_diag_log=0.0, track_interval=5.0,
        )
        assert last_track > 0

    def test_track_throttled_by_interval(self):
        from gps_handler import _gpsd_handle_tpv_report
        now = time.time()
        report = {"lat": 37.5, "lon": -122.5, "mode": 2, "alt": 10.0}
        # last_track == now, so no track should be queued
        last_track, _ = _gpsd_handle_tpv_report(
            report, satellites_seen=6,
            last_track=now, last_diag_log=0.0, track_interval=5.0,
        )
        # last_track unchanged (no queue)
        assert last_track == now


# ──────────────────────────────────────────────────────────────────
#  _gpsd_handle_devices_report
# ──────────────────────────────────────────────────────────────────

class TestGpsdHandleDevicesReport:
    def test_devices_present(self):
        from gps_handler import _gpsd_handle_devices_report
        sock_mock = MagicMock()
        report = {"devices": [{"path": "/dev/ttyUSB0"}]}
        new_sock, new_buf, last = _gpsd_handle_devices_report(
            report, sock_mock, b"", last_auto_add_attempt=0.0,
        )
        assert new_sock is sock_mock  # Sock not reset

    def test_no_devices_triggers_auto_add_attempt(self):
        from gps_handler import _gpsd_handle_devices_report
        sock_mock = MagicMock()
        report = {"devices": []}
        with patch("gps_handler._auto_add_device_to_gpsd", return_value=True):
            with patch("gps_handler.time.sleep"):  # skip real sleep
                new_sock, _, last = _gpsd_handle_devices_report(
                    report, sock_mock, b"aaa",
                    last_auto_add_attempt=0.0,
                )
        assert new_sock is None  # Sock closed for re-init
        assert last > 0  # Attempt timestamp updated

    def test_no_devices_throttled_by_cooldown(self):
        from gps_handler import _gpsd_handle_devices_report
        sock_mock = MagicMock()
        report = {"devices": []}
        now = time.time()
        # Recent auto-add attempt — should be throttled
        new_sock, _, last = _gpsd_handle_devices_report(
            report, sock_mock, b"", last_auto_add_attempt=now,
        )
        assert new_sock is sock_mock  # No reset — still throttled
        assert last == now


# ──────────────────────────────────────────────────────────────────
#  _should_stop_gps
# ──────────────────────────────────────────────────────────────────

class TestShouldStopGps:
    def test_neither_set(self):
        from gps_handler import _should_stop_gps
        state.shutdown.clear()
        state.gps_reload.clear()
        assert _should_stop_gps() is False

    def test_shutdown_set(self):
        from gps_handler import _should_stop_gps
        state.shutdown.set()
        try:
            assert _should_stop_gps() is True
        finally:
            state.shutdown.clear()

    def test_reload_set(self):
        from gps_handler import _should_stop_gps
        state.shutdown.clear()
        state.gps_reload.set()
        try:
            assert _should_stop_gps() is True
        finally:
            state.gps_reload.clear()


# ──────────────────────────────────────────────────────────────────
#  _gather_wifi_aps
# ──────────────────────────────────────────────────────────────────

class TestGatherWifiAps:
    def test_empty_state_returns_empty(self):
        from gps_handler import _gather_wifi_aps
        assert _gather_wifi_aps(min_aps=2) == []

    def test_strong_aps_collected(self):
        from gps_handler import _gather_wifi_aps
        from models import DeviceState
        from collections import deque
        dev1 = DeviceState(first_seen=0, last_seen=0)
        dev1.signal_history = deque([-50], maxlen=200)
        dev1.channel = 6
        dev2 = DeviceState(first_seen=0, last_seen=0)
        dev2.signal_history = deque([-60], maxlen=200)
        dev2.channel = 11
        with state.lock:
            state.device_history["aa:bb:cc:dd:ee:01"] = dev1
            state.device_history["aa:bb:cc:dd:ee:02"] = dev2

        aps = _gather_wifi_aps(min_aps=2)
        assert len(aps) == 2
        # Sorted by signal strength, strongest first
        assert aps[0]["signalStrength"] == -50
        assert aps[1]["signalStrength"] == -60

    def test_weak_aps_excluded(self):
        from gps_handler import _gather_wifi_aps
        from models import DeviceState
        from collections import deque
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque([-100], maxlen=200)  # below threshold
        with state.lock:
            state.device_history["aa:bb"] = dev

        aps = _gather_wifi_aps(min_aps=2)
        assert aps == []

    def test_deauth_prefixed_skipped(self):
        from gps_handler import _gather_wifi_aps
        from models import DeviceState
        from collections import deque
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque([-50], maxlen=200)
        with state.lock:
            state.device_history["deauth_aa"] = dev

        aps = _gather_wifi_aps(min_aps=2)
        assert aps == []

    def test_below_min_aps_returns_empty(self):
        from gps_handler import _gather_wifi_aps
        from models import DeviceState
        from collections import deque
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history = deque([-50], maxlen=200)
        with state.lock:
            state.device_history["aa"] = dev

        # Only 1 AP, min_aps=2
        aps = _gather_wifi_aps(min_aps=2)
        assert aps == []


# ──────────────────────────────────────────────────────────────────
#  _wifi_geolocate
# ──────────────────────────────────────────────────────────────────

class TestWifiGeolocate:
    def test_unknown_provider_returns_empty(self):
        from gps_handler import _wifi_geolocate
        with patch("gps_handler.CONFIG", {"wifi_geo_provider": "bogus"}):
            assert _wifi_geolocate([{"macAddress": "aa"}]) == {}

    def test_google_without_api_key(self):
        from gps_handler import _wifi_geolocate
        with patch("gps_handler.CONFIG", {
            "wifi_geo_provider": "google",
            "wifi_geo_api_key": "",
        }):
            assert _wifi_geolocate([{"macAddress": "aa"}]) == {}

    def test_successful_beacondb_response(self):
        from gps_handler import _wifi_geolocate
        mock_resp = MagicMock()
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=None)
        mock_resp.read = MagicMock(return_value=json.dumps({
            "location": {"lat": 37.5, "lng": -122.5},
            "accuracy": 50.0,
        }).encode("utf-8"))

        with patch("gps_handler.CONFIG", {"wifi_geo_provider": "beacondb", "wifi_geo_api_key": ""}):
            with patch("gps_handler.urllib.request.urlopen", return_value=mock_resp):
                result = _wifi_geolocate([{"macAddress": "aa"}])

        assert result == {"lat": 37.5, "lon": -122.5, "accuracy": 50.0}

    def test_http_error_returns_empty(self):
        from gps_handler import _wifi_geolocate
        import urllib.error
        with patch("gps_handler.CONFIG", {"wifi_geo_provider": "beacondb", "wifi_geo_api_key": ""}):
            with patch("gps_handler.urllib.request.urlopen",
                       side_effect=urllib.error.HTTPError("url", 403, "Forbidden", {}, None)):
                result = _wifi_geolocate([{"macAddress": "aa"}])
        assert result == {}

    def test_generic_exception_returns_empty(self):
        from gps_handler import _wifi_geolocate
        with patch("gps_handler.CONFIG", {"wifi_geo_provider": "beacondb", "wifi_geo_api_key": ""}):
            with patch("gps_handler.urllib.request.urlopen", side_effect=TimeoutError()):
                result = _wifi_geolocate([{"macAddress": "aa"}])
        assert result == {}


# ──────────────────────────────────────────────────────────────────
#  _serial_handle_gga_sentence
# ──────────────────────────────────────────────────────────────────

class TestSerialHandleGga:
    def test_valid_gga(self):
        from gps_handler import _serial_handle_gga_sentence
        msg = MagicMock(latitude=37.5, longitude=-122.5, altitude=100.0, gps_qual=1)
        lat, lon, alt, mode, ok = _serial_handle_gga_sentence(msg, 0)
        assert ok is True
        assert lat == 37.5
        assert lon == -122.5
        assert alt == 100.0

    def test_no_lat_lon(self):
        from gps_handler import _serial_handle_gga_sentence
        msg = MagicMock(latitude=0, longitude=0, altitude=100.0, gps_qual=1)
        lat, lon, alt, mode, ok = _serial_handle_gga_sentence(msg, 0)
        assert ok is False
        assert mode == 0


# ──────────────────────────────────────────────────────────────────
#  _serial_handle_rmc_sentence
# ──────────────────────────────────────────────────────────────────

class TestSerialHandleRmc:
    def test_valid_rmc_with_fix(self):
        from gps_handler import _serial_handle_rmc_sentence
        msg = MagicMock(latitude=37.5, longitude=-122.5,
                         spd_over_grnd=5.0, true_course=180.0, status="A")
        lat, lon, speed, heading, mode, ok = _serial_handle_rmc_sentence(msg, 2, 0.0, 0.0)
        assert ok is True
        assert lat == 37.5
        assert speed == 5.0
        assert heading == 180.0
        assert mode == 2

    def test_rmc_invalid_status(self):
        from gps_handler import _serial_handle_rmc_sentence
        msg = MagicMock(latitude=0, longitude=0, status="V")
        # When status=V, state.gps_cache.get("source") != "wifi" so cache gets reset
        with patch.object(state, "gps_cache", {"source": "serial"}):
            lat, lon, speed, heading, mode, ok = _serial_handle_rmc_sentence(msg, 0, 0.0, 0.0)
        assert ok is False
        assert mode == 0


# ──────────────────────────────────────────────────────────────────
#  _serial_handle_gsa_sentence
# ──────────────────────────────────────────────────────────────────

class TestSerialHandleGsa:
    def test_3d_fix(self):
        from gps_handler import _serial_handle_gsa_sentence
        msg = MagicMock(mode_fix_type="3")
        assert _serial_handle_gsa_sentence(msg) == 3

    def test_2d_fix(self):
        from gps_handler import _serial_handle_gsa_sentence
        msg = MagicMock(mode_fix_type="2")
        assert _serial_handle_gsa_sentence(msg) == 2

    def test_no_fix(self):
        from gps_handler import _serial_handle_gsa_sentence
        msg = MagicMock(mode_fix_type="1")
        assert _serial_handle_gsa_sentence(msg) == 0


# ──────────────────────────────────────────────────────────────────
#  _serial_handle_position_update
# ──────────────────────────────────────────────────────────────────

class TestSerialHandlePositionUpdate:
    def test_track_queued_when_interval_elapsed(self):
        from gps_handler import _serial_handle_position_update
        last_track = _serial_handle_position_update(
            lat=37.5, lon=-122.5, alt=100.0, speed_ms=0.0, heading=0.0,
            mode=3, last_track=0.0, track_interval=5.0,
        )
        assert last_track > 0

    def test_track_throttled(self):
        from gps_handler import _serial_handle_position_update
        now = time.time()
        last_track = _serial_handle_position_update(
            lat=37.5, lon=-122.5, alt=100.0, speed_ms=0.0, heading=0.0,
            mode=2, last_track=now, track_interval=5.0,
        )
        assert last_track == now
