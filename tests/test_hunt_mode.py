import time
import pytest
from unittest.mock import patch, MagicMock


from engines.hunt_mode import (
    SimpleKalman2D, HuntModeEngine, HuntTarget, HuntState,
    ProximityZone, classify_proximity,
    BearingScan, HeatmapTrail, AudioClicker,
)

CONF = {"hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1, "hunt_kalman_r": 4.0,
         "hunt_hysteresis_db_per_sec": 0.5, "hunt_convergence_rssi": -40,
         "hunt_convergence_stable_sec": 5.0, "hunt_lost_timeout_sec": 10.0}

@pytest.fixture
def config_patch():
    with patch("engines.hunt_mode.CONFIG", CONF):
        yield

@pytest.fixture
def state_patch():
    st = MagicMock()
    st.gps_cache = {}
    with patch.dict("sys.modules", {"state": MagicMock(state=st)}):
        yield

@pytest.fixture
def engine(config_patch):
    return HuntModeEngine()
@pytest.fixture
def hunting_engine(config_patch, state_patch):
    e = HuntModeEngine()
    e.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6), enable_audio=False)
    return e

class TestClassifyProximity:
    @pytest.mark.parametrize("rssi,zone", [
        (-30, ProximityZone.VERY_CLOSE), (-50, ProximityZone.CLOSE), (-65, ProximityZone.MEDIUM),
        (-80, ProximityZone.FAR), (-95, ProximityZone.VERY_FAR), (-40, ProximityZone.CLOSE),
        (-55, ProximityZone.MEDIUM), (-70, ProximityZone.FAR), (-85, ProximityZone.VERY_FAR),
    ])
    def test_classify(self, rssi, zone):
        assert classify_proximity(rssi) == zone

class TestSimpleKalman2D:
    def test_initial_state(self):
        kf = SimpleKalman2D(initial_rssi=-70.0)
        assert kf.x[0] == -70.0 and kf.x[1] == 0.0

    def test_process_returns_tuple(self):
        kf = SimpleKalman2D(initial_rssi=-70.0)
        f, v = kf.process(-65.0)
        assert isinstance(f, float) and isinstance(v, float)

    def test_converges_to_stable(self):
        kf = SimpleKalman2D(initial_rssi=-90.0)
        for _ in range(100):
            f, v = kf.process(-50.0)
        assert abs(f - (-50.0)) < 1.0 and abs(v) < 0.5

    @pytest.mark.parametrize("start,delta", [(-80.0, 0.5), (-40.0, -0.5)])
    def test_tracks_direction(self, start, delta):
        kf = SimpleKalman2D(initial_rssi=start)
        for i in range(50):
            _, v = kf.process(start + i * delta)
        assert (v > 0) if delta > 0 else (v < 0)

    def test_predict_extrapolates(self):
        kf = SimpleKalman2D(initial_rssi=-60.0, dt=1.0)
        kf.x = [-60.0, 2.0]
        kf.predict()
        assert abs(kf.x[0] - (-58.0)) < 0.5

    def test_noise_effect(self):
        kf_low = SimpleKalman2D(initial_rssi=-70.0, r_meas=1.0)
        kf_high = SimpleKalman2D(initial_rssi=-70.0, r_meas=20.0)
        f_low, _ = kf_low.process(-50.0)
        f_high, _ = kf_high.process(-50.0)
        assert f_low > f_high

class TestAudioClicker:
    @pytest.mark.parametrize("rssi,min_ms,max_ms", [
        (-90.0, 2000, 2000), (-20.0, 50, 50), (-55.0, 51, 1999),
        (-120.0, 2000, 2000), (0.0, 50, 50),
    ])
    def test_interval(self, rssi, min_ms, max_ms):
        ac = AudioClicker()
        ac.update_interval(rssi)
        assert min_ms <= ac.interval_ms <= max_ms

    def test_stop(self):
        ac = AudioClicker()
        ac.enabled = True
        ac.stop()
        assert not ac.enabled

class TestHuntModeLifecycle:
    def test_initial(self, engine):
        assert not engine.active and engine.target_mac is None

    def test_start(self, engine):
        result = engine.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6), enable_audio=False)
        assert result["status"] == "started" and engine.active

    def test_antenna_mode(self, engine):
        engine.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, antenna_mode="directional"), enable_audio=False)
        assert engine.get_telemetry_dict()["antenna_mode"] == "directional"

    def test_double_start_error(self, engine):
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6)
        engine.start_hunt(target, enable_audio=False)
        assert "error" in engine.start_hunt(target, enable_audio=False)

    def test_stop(self, engine):
        engine.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6), enable_audio=False)
        result = engine.stop_hunt()
        assert result["status"] == "stopped" and not engine.active

    def test_stop_idle(self, engine):
        assert engine.stop_hunt()["status"] == "already_idle"

    def test_stop_reset(self, config_patch, state_patch):
        e = HuntModeEngine()
        e.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, antenna_mode="directional"), enable_audio=False)
        e.feed_rssi("AA:BB:CC:DD:EE:FF", -45)
        e.start_bearing_scan("directional")
        for angle, rssi in ((0, -60), (45, -56), (90, -40), (135, -54), (180, -58), (225, -62), (270, -64), (315, -59)):
            e._filtered_rssi = rssi
            e.feed_bearing_sample(angle)
        e.stop_bearing_scan()
        e.start_bearing_lock()
        e.stop_hunt()
        t = e.get_telemetry_dict()
        assert t["state"] == "idle" and t["target"] is None and not t["bearing_lock"]["active"]

class TestHuntModeRSSI:
    def test_transitions_tracking(self, hunting_engine, state_patch):
        hunting_engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60)
        assert hunting_engine._state == HuntState.TRACKING

    def test_wrong_mac_ignored(self, hunting_engine, state_patch):
        hunting_engine.feed_rssi("11:22:33:44:55:66", -60)
        assert hunting_engine._state == HuntState.ACQUIRING

    def test_case_insensitive(self, config_patch, state_patch):
        e = HuntModeEngine()
        e.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6), enable_audio=False)
        e.feed_rssi("aa:bb:cc:dd:ee:ff", -60)
        assert e._state == HuntState.TRACKING

    def test_idle_ignored(self, state_patch):
        with patch("engines.hunt_mode.CONFIG", CONF):
            e = HuntModeEngine()
        e.feed_rssi("AA:BB:CC:DD:EE:FF", -60)
        assert e._state == HuntState.IDLE

    def test_peak_tracked(self, hunting_engine, state_patch):
        for _ in range(20):
            hunting_engine.feed_rssi("AA:BB:CC:DD:EE:FF", -30)
        assert hunting_engine._peak_rssi > -100.0

    def test_sample_count(self, hunting_engine, state_patch):
        for _ in range(5):
            hunting_engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60)
        assert hunting_engine._sample_count == 5

class TestHuntModeConvergence:
    @pytest.fixture
    def short_engine(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1, "hunt_kalman_r": 4.0,
            "hunt_hysteresis_db_per_sec": 0.5, "hunt_convergence_rssi": -40,
            "hunt_convergence_stable_sec": 0.1, "hunt_lost_timeout_sec": 0.5,
        }):
            e = HuntModeEngine()
            e.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6), enable_audio=False)
            yield e

    def test_convergence(self, short_engine, state_patch):
        now = time.time()
        for i in range(50):
            short_engine.feed_rssi("AA:BB:CC:DD:EE:FF", -30, timestamp=now + i * 0.1)
        assert short_engine._state == HuntState.CONVERGING

    def test_lost(self, short_engine, state_patch):
        now = time.time()
        short_engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60, timestamp=now - 5)
        with patch("time.time", return_value=now + 10):
            short_engine.check_lost()
        assert short_engine._state == HuntState.LOST

    def test_check_lost_idle(self, engine):
        engine.check_lost()
        assert engine._state == HuntState.IDLE

class TestHuntModeTelemetry:
    def test_idle(self, engine):
        t = engine.get_telemetry()
        assert t.state == "idle" and t.target is None

    def test_active(self, engine):
        engine.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, ssid="Test"), enable_audio=False)
        t = engine.get_telemetry()
        assert t.state == "acquiring" and t.target["mac"] == "AA:BB:CC:DD:EE:FF"

    def test_dict_keys(self, engine):
        d = engine.get_telemetry_dict()
        assert all(k in d for k in ["state", "bearing", "heatmap_trail", "antenna_guidance"])

class TestBearingScan:
    def test_insufficient_samples(self):
        bs = BearingScan()
        bs.start_scan("directional")
        for i in range(5):
            bs.feed_sample(i * 60, -60)
        assert "error" in bs.stop_scan()

    def test_directional(self):
        bs = BearingScan()
        bs.start_scan("directional")
        for angle in range(0, 360, 30):
            rssi = -70 + (10 if 80 <= angle <= 100 else 0)
            bs.feed_sample(float(angle), rssi)
        result = bs.stop_scan()
        assert "error" not in result and abs(result["bearing_deg"] - 90.0) < 30.0

    def test_omni_shielding(self):
        bs = BearingScan()
        bs.start_scan("omni")
        for angle in range(0, 360, 30):
            rssi = -70 - (10 if angle <= 30 or angle >= 330 else 0)
            bs.feed_sample(float(angle), rssi)
        result = bs.stop_scan()
        assert "error" not in result and abs(result["bearing_deg"] - 180.0) < 45.0

    def test_history(self):
        bs = BearingScan()
        bs.start_scan("directional")
        for i in range(12):
            bs.feed_sample(i * 30.0, -60)
        bs.stop_scan()
        assert len(bs.scan_history) == 1

    def test_feed_when_idle(self):
        bs = BearingScan()
        bs.feed_sample(90.0, -50)
        assert len(bs.samples) == 0

    def test_to_dict(self):
        bs = BearingScan()
        assert all(k in bs.to_dict() for k in ["scanning", "antenna_mode", "sample_count"])

class TestBearingLock:
    def test_lock_uses_scan(self, config_patch):
        e = HuntModeEngine()
        e.start_hunt(HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, antenna_mode="directional"), enable_audio=False)
        e.start_bearing_scan("directional")
        for angle, rssi in ((0, -65), (45, -57), (90, -40), (135, -58), (180, -63), (225, -66), (270, -68), (315, -61)):
            e._filtered_rssi = rssi
            e.feed_bearing_sample(angle)
        scan = e.stop_bearing_scan()
        assert scan["bearing_deg"] == 90.0
        lock = e.start_bearing_lock()
        assert lock["status"] == "locked" and lock["bearing_deg"] == 90.0

class TestHeatmapTrail:
    def test_record(self):
        hm = HeatmapTrail(max_points=100)
        hm.record(40.0, -105.0, -60.0)
        assert len(hm.get_trail()) == 1

    def test_skip_zero(self):
        hm = HeatmapTrail()
        hm.record(0, 0, -60.0)
        assert len(hm.get_trail()) == 0

    def test_max_points(self):
        hm = HeatmapTrail(max_points=5)
        for i in range(10):
            hm.record(40.0 + i * 0.001, -105.0, -60.0)
        assert len(hm.get_trail()) == 5

    def test_clear(self):
        hm = HeatmapTrail()
        hm.record(40.0, -105.0, -60.0)
        hm.clear()
        assert len(hm.get_trail()) == 0

    def test_precision(self):
        hm = HeatmapTrail()
        hm.record(40.12345678, -105.98765432, -55.555)
        t = hm.get_trail()
        assert t[0]["lat"] == 40.1234568 and t[0]["rssi"] == -55.6
