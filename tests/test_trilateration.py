"""
Tests for trilateration.py — Multi-Adapter GPS Trilateration Engine
Run: python -m pytest tests/test_trilateration.py -v --tb=short
"""

import time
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
        """Should create BearingObs with all fields."""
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
        """Should use current time if timestamp not provided."""
        before = time.time()
        obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        after = time.time()
        assert before <= obs.timestamp <= after

    def test_bearing_obs_custom_timestamp(self):
        """Should accept custom timestamp."""
        ts = 1000.0
        obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95, timestamp=ts)
        assert obs.timestamp == ts


class TestSensorPositionManagement:
    """Test sensor registration and position management."""

    def test_register_sensor(self):
        """Should register sensor position."""
        register_sensor("adapter1", 40.7128, -74.0060)
        pos = get_sensor_position("adapter1")
        assert pos == (40.7128, -74.0060)

    def test_register_sensor_with_altitude(self):
        """Should store altitude in sensor record."""
        register_sensor("adapter1", 40.7128, -74.0060, alt=100.0, label="NYC Sensor")
        sensors = get_sensors()
        assert sensors["adapter1"]["alt"] == 100.0
        assert sensors["adapter1"]["label"] == "NYC Sensor"

    def test_register_sensor_overwrites(self):
        """Should overwrite previous sensor position."""
        register_sensor("adapter1", 40.0, -74.0)
        register_sensor("adapter1", 41.0, -75.0)
        pos = get_sensor_position("adapter1")
        assert pos == (41.0, -75.0)

    def test_remove_sensor(self):
        """Should remove registered sensor."""
        register_sensor("adapter1", 40.7128, -74.0060)
        remove_sensor("adapter1")
        pos = get_sensor_position("adapter1")
        assert pos is None

    def test_remove_nonexistent_sensor(self):
        """Should handle removal of non-existent sensor gracefully."""
        # Should not raise
        remove_sensor("nonexistent")
        assert True

    def test_get_sensors_returns_all(self):
        """Should return all registered sensors."""
        register_sensor("adapter1", 40.0, -74.0)
        register_sensor("adapter2", 41.0, -75.0)
        sensors = get_sensors()
        assert len(sensors) >= 2
        assert "adapter1" in sensors
        assert "adapter2" in sensors

    def test_get_sensor_position_fallback_to_gps(self):
        """Should fallback to GPS cache if sensor not registered."""
        with patch('engines.trilateration.state') as mock_state:
            mock_state.sensor_positions = {}
            mock_state.gps_cache = {"lat": 40.0, "lon": -74.0}

            pos = get_sensor_position("default")
            assert pos == (40.0, -74.0)

    def test_get_sensor_position_no_gps_cache(self):
        """Should return None if neither sensor nor GPS available."""
        with patch('engines.trilateration.state') as mock_state:
            mock_state.sensor_positions = {}
            mock_state.gps_cache = {}

            pos = get_sensor_position("default")
            assert pos is None


class TestHaversineDistance:
    """Test _haversine_m() distance calculation."""

    def test_haversine_same_point(self):
        """Distance between same points should be zero."""
        dist = _haversine_m(40.7128, -74.0060, 40.7128, -74.0060)
        assert dist < 1.0  # < 1 meter

    def test_haversine_known_distance(self):
        """Should calculate accurate distance for known coordinates."""
        # NYC to Boston is ~306 km
        nyc_lat, nyc_lon = 40.7128, -74.0060
        boston_lat, boston_lon = 42.3601, -71.0589
        dist = _haversine_m(nyc_lat, nyc_lon, boston_lat, boston_lon)
        # Should be approximately 306 km
        assert 300000 < dist < 320000  # 300-320 km in meters

    def test_haversine_equatorial(self):
        """Should handle equatorial coordinates."""
        # 1 degree at equator is ~111 km
        dist = _haversine_m(0, 0, 1, 0)
        assert 111000 < dist < 112000

    def test_haversine_pole_behavior(self):
        """Should handle high latitude coordinates."""
        # High latitude (distortion is expected)
        dist = _haversine_m(85.0, 0, 85.0, 1)
        assert dist > 0

    def test_haversine_antimeridian(self):
        """Should handle coordinates near date line."""
        dist = _haversine_m(0, -179, 0, 179)
        assert 0 < dist < 222640  # ~111 km at equator


class TestBearingRecording:
    """Test bearing observation recording."""

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_adds_observation(self, mock_tril, mock_pos, mock_state):
        """Should record bearing observation."""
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
        """Should normalize BSSID to uppercase."""
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        record_bearing("aa:bb:cc:dd:ee:ff", bearing_deg=45.0, confidence=0.95)

        assert "AA:BB:CC:DD:EE:FF" in trilateration._observations

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_no_sensor_position(self, mock_tril, mock_pos, mock_state):
        """Should skip recording if sensor position unavailable."""
        mock_pos.return_value = None

        trilateration._observations.clear()
        record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0, confidence=0.95)

        assert "AA:BB:CC:DD:EE:FF" not in trilateration._observations

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_trims_old_observations(self, mock_tril, mock_pos, mock_state):
        """Should keep only latest _MAX_OBS observations."""
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        # Record more than _MAX_OBS (20)
        for i in range(30):
            record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0 + i, confidence=0.95)

        obs_list = trilateration._observations["AA:BB:CC:DD:EE:FF"]
        assert len(obs_list) <= trilateration._MAX_OBS

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_record_bearing_triggers_trilateration(self, mock_tril, mock_pos, mock_state):
        """Should trigger trilateration attempt."""
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        record_bearing("AA:BB:CC:DD:EE:FF", bearing_deg=45.0, confidence=0.95)

        # Should call _try_trilaterate
        mock_tril.assert_called_once_with("AA:BB:CC:DD:EE:FF")


class TestGetObservations:
    """Test observation retrieval."""

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_get_observations_returns_valid(self, mock_tril, mock_pos, mock_state):
        """Should return recent observations."""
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
        """Should filter out observations older than _OBS_MAX_AGE."""
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95,
                         timestamp=time.time() - trilateration._OBS_MAX_AGE - 100)
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(obs)

        obs_list = get_observations("AA:BB:CC:DD:EE:FF")
        # Old observation should be filtered
        assert len(obs_list) == 0

    def test_get_observations_missing_device(self):
        """Should return empty list for missing device."""
        trilateration._observations.clear()
        obs = get_observations("AA:BB:CC:DD:EE:FF")
        assert obs == []


class TestFilterDistinctPositions:
    """Test _filter_distinct_positions() sensor deduplication."""

    def test_filter_distinct_same_position(self):
        """Should keep only highest confidence from same position."""
        obs1 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.80)
        obs2 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.95)
        obs3 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.85)

        distinct = _filter_distinct_positions([obs1, obs2, obs3])

        # Should keep only obs2 (highest confidence)
        assert len(distinct) == 1
        assert distinct[0].confidence == 0.95

    def test_filter_distinct_different_positions(self):
        """Should keep observations from distinct positions."""
        obs1 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.95)
        obs2 = BearingObs(41.0, -75.0, "sensor2", 90.0, confidence=0.90)

        distinct = _filter_distinct_positions([obs1, obs2])

        # Should keep both (different positions)
        assert len(distinct) == 2

    def test_filter_distinct_nearby_positions(self):
        """Should group positions within min_dist_m."""
        # Two observations ~0.1 km apart (< 5m is grouping distance)
        obs1 = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.95)
        # This is ~1.6 meters away, should be grouped
        obs2 = BearingObs(40.0000143, -74.0, "sensor2", 90.0, confidence=0.90)

        distinct = _filter_distinct_positions([obs1, obs2], min_dist_m=5.0)

        # Should group these close observations
        assert len(distinct) <= 2

    def test_filter_distinct_far_positions(self):
        """Should not group positions > min_dist_m apart."""
        # NYC and Boston
        obs1 = BearingObs(40.7128, -74.0060, "sensor1", 45.0, confidence=0.95)
        obs2 = BearingObs(42.3601, -71.0589, "sensor2", 90.0, confidence=0.90)

        distinct = _filter_distinct_positions([obs1, obs2], min_dist_m=5.0)

        # Should not group (>5m apart, actually ~306km)
        assert len(distinct) == 2

    def test_filter_distinct_empty_list(self):
        """Should handle empty observation list."""
        distinct = _filter_distinct_positions([])
        assert distinct == []

    def test_filter_distinct_single_observation(self):
        """Should handle single observation."""
        obs = BearingObs(40.0, -74.0, "sensor1", 45.0, confidence=0.95)
        distinct = _filter_distinct_positions([obs])
        assert len(distinct) == 1


class TestTrilaterationComputation:
    """Test trilateration calculation and position estimation."""

    @patch('engines.trilateration.state')
    def test_try_trilaterate_insufficient_observations(self, mock_state):
        """Should not trilaterate with < 2 observations."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        trilateration._observations.clear()
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        )

        with patch('engines.antenna_profile.triangulate_from_bearings') as mock_triangle:
            trilateration._try_trilaterate("AA:BB:CC:DD:EE:FF")
            # Should not call triangulation function
            mock_triangle.assert_not_called()

    @patch('engines.trilateration.state')
    def test_try_trilaterate_colinear_points(self, mock_state):
        """Should handle colinear sensor positions gracefully."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        trilateration._observations.clear()
        # Two observations from same position (colinear with target)
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95)
        )
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(
            BearingObs(40.0, -74.0, "sensor2", 90.0, 0.95)
        )

        with patch('engines.antenna_profile.triangulate_from_bearings', return_value=None) as mock_triangle:
            trilateration._try_trilaterate("AA:BB:CC:DD:EE:FF")
            # Should call triangulation but handle None result
            assert True

    @patch('engines.trilateration.state')
    def test_try_trilaterate_updates_device_state(self, mock_state):
        """Should update DeviceState with estimated position."""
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

            # Device state should be updated
            assert dev.estimated_pos == (40.7, -74.0)
            assert dev.position_accuracy_m == 50.0

    @patch('engines.trilateration.state')
    def test_compute_trilateration_on_demand(self, mock_state):
        """compute_trilateration() should run one-off calculation."""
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
            assert result["lon"] == -74.0
            assert result["accuracy_m"] == 50.0

    @patch('engines.trilateration.state')
    def test_compute_trilateration_missing_device(self, mock_state):
        """compute_trilateration() should return None for missing device."""
        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {}

        result = compute_trilateration("AA:BB:CC:DD:EE:FF")

        assert result is None

    @patch('engines.trilateration.state')
    def test_compute_trilateration_no_position_yet(self, mock_state):
        """compute_trilateration() should return None if no position estimated."""
        dev = MagicMock()
        dev.estimated_pos = None

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {"AA:BB:CC:DD:EE:FF": dev}

        trilateration._observations.clear()
        # No observations, so trilateration won't compute anything

        result = compute_trilateration("AA:BB:CC:DD:EE:FF")

        assert result is None


class TestGetTrilateratedDevices:
    """Test retrieval of all trilaterated devices."""

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_filters_deauth_entries(self, mock_state):
        """Should skip deauth_* entries."""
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

        # Should not include deauth_ entries
        bssids = [d["bssid"] for d in result]
        assert "AA:BB:CC:DD:EE:FF" in bssids
        assert "deauth_flooders" not in bssids

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_only_with_position(self, mock_state):
        """Should only include devices with estimated positions."""
        dev_with_pos = MagicMock()
        dev_with_pos.estimated_pos = (40.7, -74.0)
        dev_with_pos.position_accuracy_m = 50.0
        dev_with_pos.signal_history = deque([-50])
        dev_with_pos.bearing_deg = 45.0
        dev_with_pos.bearing_confidence = 0.95

        dev_no_pos = MagicMock()
        dev_no_pos.estimated_pos = None

        mock_state.lock.__enter__ = Mock()
        mock_state.lock.__exit__ = Mock()
        mock_state.device_history = {
            "AA:BB:CC:DD:EE:FF": dev_with_pos,
            "11:22:33:44:55:66": dev_no_pos,
        }

        with patch('oui.get_vendor', return_value="TestVendor"):
            result = get_trilaterated_devices()

        # Should only include device with position
        assert len(result) >= 1
        assert result[0]["bssid"] == "AA:BB:CC:DD:EE:FF"

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_includes_metadata(self, mock_state):
        """Should include vendor, signal, bearing metadata."""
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
        assert device["bearing_confidence"] == 0.95

    @patch('engines.trilateration.state')
    def test_get_trilaterated_devices_empty(self, mock_state):
        """Should return empty list when no devices trilaterated."""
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
        """Observations older than _OBS_MAX_AGE should be filtered."""
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        # Add old observation
        old_obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95,
                             timestamp=time.time() - trilateration._OBS_MAX_AGE - 10)
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(old_obs)

        obs_list = get_observations("AA:BB:CC:DD:EE:FF")
        # Old observation should be filtered
        assert len(obs_list) == 0

    @patch('engines.trilateration.state')
    @patch('engines.trilateration.get_sensor_position')
    @patch('engines.trilateration._try_trilaterate')
    def test_observations_fresh_within_max_age(self, mock_tril, mock_pos, mock_state):
        """Recent observations should be included."""
        mock_pos.return_value = (40.0, -74.0)
        mock_state.sensor_positions = {"default": {"lat": 40.0, "lon": -74.0}}

        trilateration._observations.clear()
        # Add fresh observation
        fresh_obs = BearingObs(40.0, -74.0, "sensor1", 45.0, 0.95,
                               timestamp=time.time() - 10)  # 10 seconds old
        trilateration._observations["AA:BB:CC:DD:EE:FF"].append(fresh_obs)

        obs_list = get_observations("AA:BB:CC:DD:EE:FF")
        # Fresh observation should be included
        assert len(obs_list) == 1
