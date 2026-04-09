"""Tests for trilateration.py — Multi-Adapter GPS Trilateration Engine"""

import time, pytest
from unittest.mock import Mock, patch, MagicMock
from collections import deque

import engines.trilateration as trilateration
from engines.trilateration import (
    BearingObs, register_sensor, remove_sensor, get_sensors,
    get_sensor_position, record_bearing, get_observations,
    compute_trilateration, get_trilaterated_devices,
    _filter_distinct_positions, _haversine_m
)


class TestBearingObsClass:
    """Test BearingObs data structure."""

    def test_bearing_obs_creation(self):
        obs = BearingObs(
            sensor_lat=40.7128, sensor_lon=-74.0060, sensor_id="sensor1",
            bearing_deg=45.0, confidence=0.95
        )
        assert obs.sensor_lat == 40.7128
        assert obs.sensor_lon == -74.0060
        assert obs.sensor_id == "sensor1"
        assert obs.bearing_deg == 45.0
        assert obs.confidence == 0.95
        assert obs.timestamp > 0

    def test_bearing_obs_default_timestamp(self):
        before = time.time()
        obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        after = time.time()
        assert before <= obs.timestamp <= after

    def test_bearing_obs_custom_timestamp(self):
        ts = 1000.0
        obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95, timestamp=ts)
        assert obs.timestamp == ts


class TestSensorPositionManagement:
    """Test sensor registration and position management."""

    @pytest.mark.parametrize("adapter,lat,lon,alt,label", [
        ("adapter1", 40.7128, -74.0060, None, None),
        ("adapter2", 40.7128, -74.0060, 100.0, "NYC Sensor"),
    ])
    def test_register_sensor(self, adapter, lat, lon, alt, label):
        register_sensor(adapter, lat, lon, alt=alt, label=label)
        pos = get_sensor_position(adapter)
        assert pos == (lat, lon)
        sensors = get_sensors()
        if alt is not None:
            assert sensors[adapter]["alt"] == alt
        if label is not None:
            assert sensors[adapter]["label"] == label

    def test_register_sensor_overwrites(self):
        register_sensor("adapter1", 40.0, -74.0)
        register_sensor("adapter1", 41.0, -75.0)
        pos = get_sensor_position("adapter1")
        assert pos == (41.0, -75.0)

    def test_remove_sensor(self):
        register_sensor("adapter1", 40.7128, -74.0060)
        remove_sensor("adapter1")
        pos = get_sensor_position("adapter1")
        assert pos is None

    def test_remove_nonexistent_sensor(self):
        remove_sensor("nonexistent")
        assert True

    def test_get_sensors_returns_all(self):
        register_sensor("adapter1", 40.0, -74.0)
        register_sensor("adapter2", 41.0, -75.0)
        sensors = get_sensors()
        assert "adapter1" in sensors
        assert "adapter2" in sensors

    def test_get_sensor_position_fallback_to_gps(self):
        with patch('engines.trilateration.state') as mock_state:
            mock_state.sensor_positions = {}
            mock_state.gps_cache = {"lat": 40.0, "lon": -74.0}
            pos = get_sensor_position("default")
            assert pos == (40.0, -74.0)

    def test_get_sensor_position_no_gps_cache(self):
        with patch('engines.trilateration.state') as mock_state:
            mock_state.sensor_positions = {}
            mock_state.gps_cache = {}
            pos = get_sensor_position("default")
            assert pos is None


class TestHaversineDistance:
    """Test _haversine_m() distance calculation."""

    @pytest.mark.parametrize("lat1,lon1,lat2,lon2,expected_range", [
        (40.7128, -74.0060, 40.7128, -74.0060, (0, 1.0)),
        (40.7128, -74.0060, 42.3601, -71.0589, (300000, 320000)),
        (0, 0, 1, 0, (111000, 112000)),
    ])
    def test_haversine_distance(self, lat1, lon1, lat2, lon2, expected_range):
        dist = _haversine_m(lat1, lon1, lat2, lon2)
        assert expected_range[0] <= dist <= expected_range[1]

    def test_haversine_antimeridian(self):
        dist = _haversine_m(0, -179, 0, 179)
        assert 0 < dist < 222640


class TestBearingRecording:
    """Test bearing observation recording."""

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_adds_observation(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0, confidence=0.95)

        obs_list = trilateration._observations["AA:BB:CC:DD:EE:FF"]
        assert len(obs_list) == 1
        assert obs_list[0].bearing_deg == 45.0
        assert obs_list[0].confidence == 0.95

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_normalizes_bssid(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        record_bearing("aa:bb:cc:dd:ee:ff", bearing_deg=45.0, confidence=0.95)

        assert "AA:BB:CC:DD:EE:FF" in trilateration._observations

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_no_sensor_position(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = None
        trilateration._observations.clear()
        record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0, confidence=0.95)
        assert "AA:BB:CC:DD:EE:FF" not in trilateration._observations

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_trims_old_observations(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        for i in range(30):
            record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0 + i, confidence=0.95)

        obs_list = trilateration._observations["AA:BB:CC:DD:EE:FF"]
        assert len(obs_list) <= trilateration._MAX_OBS

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_triggers_trilateration(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0, confidence=0.95)

        mock_tril.assert_called_once_with("AA:BB:CC:DD:EE:FF")


class TestGetObservations:
    """Test observation retrieval."""

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_get_observations_returns_valid(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0, confidence=0.95)

        obs = get_observations("AA:BB:CC:DD:EE:FF")
        assert len(obs) == 1
        assert obs[0]["bearing_deg"] == 45.0
        assert "age_sec" in obs[0]

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_get_observations_filters_old(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        old_obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95,
                             timestamp=time.time() - trilateration._OBS_MAX_AGE - 100)
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(old_obs)

        obs_list = get_observations("AA:BB:CC:DD:EE:FF")
        assert len(obs_list) == 0

    def test_get_observations_missing_device(self):
        trilateration._observations.clear()
        obs = get_observations("AA:BB:CC:DD:EE:FF")
        assert obs == []


class TestFilterDistinctPositions:
    """Test _filter_distinct_positions() sensor deduplication."""

    def test_filter_distinct_same_position(self):
        obs1 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.80)
        obs2 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.95)
        obs3 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.85)

        distinct = _filter_distinct_positions([obs1, obs2, obs3])

        assert len(distinct) == 1
        assert distinct[0].confidence == 0.95

    def test_filter_distinct_different_positions(self):
        obs1 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.95)
        obs2 = BearingObs(41.0, -75.0, "sensor2", 90.0, confidence=0.90)

        distinct = _filter_distinct_positions([obs1, obs2])
        assert len(distinct) == 2

    @pytest.mark.parametrize("obs_list,expected_len", [
        ([], 0),
        ([BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)], 1),
    ])
    def test_filter_distinct_edge_cases(self, obs_list, expected_len):
        distinct = _filter_distinct_positions(obs_list)
        assert len(distinct) == expected_len


class TestTrilaterationComputation:
    """Test trilateration calculation and position estimation."""

    @patch('engines.trilateration.state')
    def test_try_trilaterate_insufficient_observations(self, mock_state):
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        trilateration._observations.clear()
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        )

        with patch('engines.antenna_profile.triangulate_from_bearings') as mock_triangle:
            trilateration._try_trilaterate("AA:BB:CC:DD:EE:FF")
            mock_triangle.assert_not_called()

    @patch('engines.trilateration.state')
    def test_try_trilaterate_updates_device_state(self, mock_state):
        dev = MagicMock()
        dev.estimated_pos = None
        dev.position_accuracy_m = None

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        trilateration._observations.clear()
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        )
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(41.0, -75.0, "sensor2", 90.0, 0.90)
        )

        with patch('engines.antenna_profile.triangulate_from_bearings', return_value={
            "lat": 40.7, "lon": -74.0, "accuracy_m": 50.0
        }):
            trilateration._try_trilaterate("AA:BB:CC:DD:EE:FF")
            assert dev.estimated_pos == (40.7, -74.0)
            assert dev.position_accuracy_m == 50.0

    @patch('engines.trilateration.state')
    def test_compute_trilateration_on_demand(self, mock_state):
        dev = MagicMock()
        dev.estimated_pos = (40.7, -74.0)
        dev.position_accuracy_m = 50.0

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        trilateration._observations.clear()
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        )
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(41.0, -75.0, "sensor2", 90.0, 0.90)
        )

        with patch('engines.antenna_profile.triangulate_from_bearings', return_value={
            "lat": 40.7, "lon": -74.0, "accuracy_m": 50.0
        }):
            result = compute_trilateration("AA:BB:CC:DD:EE:FF")
            assert result is not None
            assert result["bssid"] == "AA:BB:CC:DD:EE:FF"
            assert result["lat"] == 40.7

    @patch('engines.trilateration.state')
    def test_compute_trilateration_missing_device(self, mock_state):
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        result = compute_trilateration("AA:BB:CC:DD:EE:FF")
        assert result is None


class TestGetTrilateratedDevices:
    """Test retrieval of all trilaterated devices."""

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_filters_deauth(self, mock_state):
        dev = MagicMock()
        dev.estimated_pos = (40.7, -74.0)
        dev.position_accuracy_m = 50.0
        dev.signal_history = deque([-50])
        dev.bearing_deg = 45.0
        dev.bearing_confidence = 0.95

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:FF": dev,
            "deauth_flooders": MagicMock(),
        }

        with patch('oui.get_vendor', return_value="TestVendor"):
            result = get_trilaterated_devices()

        bssids = [d["bssid"] for d in result]
        assert "AA:BB:CC:DD:EE:FF" in bssids
        assert "deauth_flooders" not in bssids

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_only_with_position(self, mock_state):
        dev_with = MagicMock()
        dev_with.estimated_pos = (40.7, -74.0)
        dev_with.position_accuracy_m = 50.0
        dev_with.signal_history = deque([-50])
        dev_with.bearing_deg = 45.0
        dev_with.bearing_confidence = 0.95

        dev_without = MagicMock()
        dev_without.estimated_pos = None

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:FF": dev_with,
            "11:22:33:44:55:66": dev_without,
        }

        with patch('oui.get_vendor', return_value="TestVendor"):
            result = get_trilaterated_devices()

        assert len(result) >= 1
        assert result[0]["bssid"] == "AA:BB:CC:DD:EE:FF"

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_includes_metadata(self, mock_state):
        dev = MagicMock()
        dev.estimated_pos = (40.7, -74.0)
        dev.position_accuracy_m = 50.0
        dev.signal_history = deque([-50])
        dev.bearing_deg = 45.0
        dev.bearing_confidence = 0.95

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        with patch('oui.get_vendor', return_value="Apple"):
            result = get_trilaterated_devices()

        assert len(result) >= 1
        device = result[0]
        assert device["vendor"] == "Apple"
        assert device["signal_dbm"] == -50
        assert device["bearing_deg"] == 45.0

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_empty(self, mock_state):
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        result = get_trilaterated_devices()
        assert result == []


class TestObservationAging:
    """Test observation age filtering and cleanup."""

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_observations_expire_after_max_age(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        old_obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95,
                             timestamp=time.time() - trilateration._OBS_MAX_AGE - 10)
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(old_obs)

        obs_list = get_observations("AA:BB:CC:DD:EE:FF")
        assert len(obs_list) == 0

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_observations_fresh_within_max_age(self, mock_tril, mock_pos, mock_state):
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        fresh_obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95,
                               timestamp=time.time() - 10)
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(fresh_obs)

        obs_list = get_observations("AA:BB:CC:DD:EE:FF")
        assert len(obs_list) == 1


if __name__ == "__main__":
    pytest.main([__file__, '-v'])
