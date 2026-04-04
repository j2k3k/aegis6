"""
Aegis-6 Hunt Mode Tests

Tests cover:
  - SimpleKalman2D: predict, update, process, convergence behavior
  - ProximityZone classification boundaries
  - HuntModeEngine: start/stop lifecycle, feed_rssi pipeline, state transitions,
    convergence detection, lost signal detection, telemetry output
  - BearingScan: directional and omni bearing estimation, min sample guard
  - HeatmapTrail: record, get_trail, GPS 0/0 filtering, max points
  - AudioClicker: interval mapping, enable/disable
"""

import sys
import os
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from engines.hunt_mode import (
    SimpleKalman2D, HuntModeEngine, HuntTarget, HuntState,
    ProximityZone, classify_proximity,
    BearingScan, HeatmapTrail, AudioClicker,
)


# ═══════════════════════════════════════════════════════════════════
#  classify_proximity
# ═══════════════════════════════════════════════════════════════════

class TestClassifyProximity(unittest.TestCase):

    def test_very_close(self):
        self.assertEqual(classify_proximity(-30), ProximityZone.VERY_CLOSE)

    def test_close(self):
        self.assertEqual(classify_proximity(-50), ProximityZone.CLOSE)

    def test_medium(self):
        self.assertEqual(classify_proximity(-65), ProximityZone.MEDIUM)

    def test_far(self):
        self.assertEqual(classify_proximity(-80), ProximityZone.FAR)

    def test_very_far(self):
        self.assertEqual(classify_proximity(-95), ProximityZone.VERY_FAR)

    def test_boundary_minus_40(self):
        """Exactly -40 is CLOSE (not VERY_CLOSE: requires > -40)."""
        self.assertEqual(classify_proximity(-40), ProximityZone.CLOSE)

    def test_boundary_minus_55(self):
        self.assertEqual(classify_proximity(-55), ProximityZone.MEDIUM)

    def test_boundary_minus_70(self):
        self.assertEqual(classify_proximity(-70), ProximityZone.FAR)

    def test_boundary_minus_85(self):
        self.assertEqual(classify_proximity(-85), ProximityZone.VERY_FAR)


# ═══════════════════════════════════════════════════════════════════
#  SimpleKalman2D
# ═══════════════════════════════════════════════════════════════════

class TestSimpleKalman2D(unittest.TestCase):

    def test_initial_state(self):
        kf = SimpleKalman2D(initial_rssi=-70.0)
        self.assertEqual(kf.x[0], -70.0)
        self.assertEqual(kf.x[1], 0.0)

    def test_process_returns_tuple(self):
        kf = SimpleKalman2D(initial_rssi=-70.0)
        filtered, velocity = kf.process(-65.0)
        self.assertIsInstance(filtered, float)
        self.assertIsInstance(velocity, float)

    def test_converges_to_stable_measurement(self):
        """After many identical measurements, filter should converge."""
        kf = SimpleKalman2D(initial_rssi=-90.0)
        for _ in range(100):
            filtered, vel = kf.process(-50.0)
        self.assertAlmostEqual(filtered, -50.0, delta=1.0)
        self.assertAlmostEqual(vel, 0.0, delta=0.5)

    def test_tracks_rising_signal(self):
        """Rising measurements should produce positive velocity."""
        kf = SimpleKalman2D(initial_rssi=-80.0)
        for i in range(50):
            filtered, vel = kf.process(-80.0 + i * 0.5)
        self.assertGreater(vel, 0)

    def test_tracks_falling_signal(self):
        kf = SimpleKalman2D(initial_rssi=-40.0)
        for i in range(50):
            filtered, vel = kf.process(-40.0 - i * 0.5)
        self.assertLess(vel, 0)

    def test_predict_extrapolates_state(self):
        kf = SimpleKalman2D(initial_rssi=-60.0, dt=1.0)
        kf.x = [-60.0, 2.0]  # velocity = +2 dB/step
        kf.predict()
        # Should extrapolate: -60 + 1.0 * 2.0 = -58
        self.assertAlmostEqual(kf.x[0], -58.0, delta=0.5)

    def test_measurement_noise_parameter(self):
        """Higher R (measurement noise) → slower response to changes."""
        kf_low_r = SimpleKalman2D(initial_rssi=-70.0, r_meas=1.0)
        kf_high_r = SimpleKalman2D(initial_rssi=-70.0, r_meas=20.0)

        f_low, _ = kf_low_r.process(-50.0)
        f_high, _ = kf_high_r.process(-50.0)

        # Low R should jump more toward measurement
        self.assertGreater(f_low, f_high)


# ═══════════════════════════════════════════════════════════════════
#  AudioClicker
# ═══════════════════════════════════════════════════════════════════

class TestAudioClicker(unittest.TestCase):

    def test_interval_mapping_far(self):
        ac = AudioClicker()
        ac.update_interval(-90.0)
        self.assertEqual(ac.interval_ms, 2000)

    def test_interval_mapping_close(self):
        ac = AudioClicker()
        ac.update_interval(-20.0)
        self.assertEqual(ac.interval_ms, 50)

    def test_interval_mapping_mid(self):
        ac = AudioClicker()
        ac.update_interval(-55.0)
        self.assertGreater(ac.interval_ms, 50)
        self.assertLess(ac.interval_ms, 2000)

    def test_interval_clamped_below_minus_90(self):
        ac = AudioClicker()
        ac.update_interval(-120.0)
        self.assertEqual(ac.interval_ms, 2000)

    def test_interval_clamped_above_minus_20(self):
        ac = AudioClicker()
        ac.update_interval(0.0)
        self.assertEqual(ac.interval_ms, 50)

    def test_stop_disables(self):
        ac = AudioClicker()
        ac.enabled = True
        ac.stop()
        self.assertFalse(ac.enabled)


# ═══════════════════════════════════════════════════════════════════
#  HuntModeEngine — Lifecycle
# ═══════════════════════════════════════════════════════════════════

class TestHuntModeLifecycle(unittest.TestCase):

    def _make_engine(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01,
            "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0,
            "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40,
            "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        return engine

    def _patch_state_for_feed(self):
        mock_st = MagicMock()
        mock_st.gps_cache = {}
        return patch.dict("sys.modules", {"state": MagicMock(state=mock_st)})

    def test_initial_state_idle(self):
        engine = self._make_engine()
        self.assertFalse(engine.active)
        self.assertIsNone(engine.target_mac)

    def test_start_hunt(self):
        engine = self._make_engine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6)
        result = engine.start_hunt(target, enable_audio=False)
        self.assertEqual(result["status"], "started")
        self.assertTrue(engine.active)
        self.assertEqual(engine.target_mac, "AA:BB:CC:DD:EE:FF")

    def test_start_hunt_preserves_selected_antenna_mode(self):
        engine = self._make_engine()
        target = HuntTarget(
            mac="AA:BB:CC:DD:EE:FF",
            channel=6,
            antenna_mode="directional",
        )
        engine.start_hunt(target, enable_audio=False)
        self.assertEqual(engine.get_telemetry_dict()["antenna_mode"], "directional")

    def test_double_start_returns_error(self):
        engine = self._make_engine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6)
        engine.start_hunt(target, enable_audio=False)
        result = engine.start_hunt(target, enable_audio=False)
        self.assertIn("error", result)

    def test_stop_hunt(self):
        engine = self._make_engine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6)
        engine.start_hunt(target, enable_audio=False)
        result = engine.stop_hunt()
        self.assertEqual(result["status"], "stopped")
        self.assertFalse(engine.active)

    def test_stop_idle_returns_already_idle(self):
        engine = self._make_engine()
        result = engine.stop_hunt()
        self.assertEqual(result["status"], "already_idle")

    def test_stop_hunt_resets_runtime_telemetry(self):
        engine = self._make_engine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, antenna_mode="directional")
        engine.start_hunt(target, enable_audio=False)
        with self._patch_state_for_feed():
            engine.feed_rssi("AA:BB:CC:DD:EE:FF", -45)
        engine.start_bearing_scan("directional")
        for angle, rssi in ((0, -60), (45, -56), (90, -40), (135, -54), (180, -58), (225, -62), (270, -64), (315, -59)):
            engine._filtered_rssi = rssi
            engine.feed_bearing_sample(angle)
        engine.stop_bearing_scan()
        lock = engine.start_bearing_lock()
        self.assertEqual(lock["status"], "locked")

        engine.stop_hunt()
        telemetry = engine.get_telemetry_dict()
        self.assertEqual(telemetry["state"], "idle")
        self.assertIsNone(telemetry["target"])
        self.assertEqual(telemetry["samples_total"], 0)
        self.assertEqual(telemetry["duration_sec"], 0)
        self.assertEqual(telemetry["antenna_mode"], "omni")
        self.assertEqual(telemetry["bearing"]["estimated_bearing"], None)
        self.assertEqual(telemetry["heatmap_trail"], [])
        self.assertFalse(telemetry["bearing_lock"]["active"])


# ═══════════════════════════════════════════════════════════════════
#  HuntModeEngine — RSSI Pipeline
# ═══════════════════════════════════════════════════════════════════

class TestHuntModeRSSIPipeline(unittest.TestCase):

    def _make_hunting_engine(self, mac="AA:BB:CC:DD:EE:FF"):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01,
            "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0,
            "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40,
            "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        target = HuntTarget(mac=mac, channel=6)
        engine.start_hunt(target, enable_audio=False)
        return engine

    def _patch_state_for_feed(self):
        """Patch state import inside feed_rssi (it does 'from state import state as _st')."""
        mock_st = MagicMock()
        mock_st.gps_cache = {}
        return patch.dict("sys.modules", {"state": MagicMock(state=mock_st)})

    def test_feed_rssi_transitions_to_tracking(self):
        engine = self._make_hunting_engine()
        with self._patch_state_for_feed():
            engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60)
        self.assertEqual(engine._state, HuntState.TRACKING)

    def test_feed_rssi_wrong_mac_ignored(self):
        engine = self._make_hunting_engine()
        with self._patch_state_for_feed():
            engine.feed_rssi("11:22:33:44:55:66", -60)
        # Should still be ACQUIRING (no transition)
        self.assertEqual(engine._state, HuntState.ACQUIRING)

    def test_feed_rssi_case_insensitive(self):
        engine = self._make_hunting_engine(mac="AA:BB:CC:DD:EE:FF")
        with self._patch_state_for_feed():
            engine.feed_rssi("aa:bb:cc:dd:ee:ff", -60)
        self.assertEqual(engine._state, HuntState.TRACKING)

    def test_feed_rssi_idle_ignored(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0, "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40, "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        with self._patch_state_for_feed():
            engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60)
        self.assertEqual(engine._state, HuntState.IDLE)

    def test_peak_rssi_tracked(self):
        engine = self._make_hunting_engine()
        with self._patch_state_for_feed():
            for _ in range(20):
                engine.feed_rssi("AA:BB:CC:DD:EE:FF", -30)
        self.assertGreater(engine._peak_rssi, -100.0)

    def test_sample_count_increments(self):
        engine = self._make_hunting_engine()
        with self._patch_state_for_feed():
            for _ in range(5):
                engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60)
        self.assertEqual(engine._sample_count, 5)


# ═══════════════════════════════════════════════════════════════════
#  HuntModeEngine — Convergence & Lost
# ═══════════════════════════════════════════════════════════════════

class TestHuntModeConvergence(unittest.TestCase):

    def _make_hunting_engine(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01,
            "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0,
            "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40,
            "hunt_convergence_stable_sec": 0.1,  # Very short for testing
            "hunt_lost_timeout_sec": 0.5,
        }):
            engine = HuntModeEngine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6)
        engine.start_hunt(target, enable_audio=False)
        return engine

    def _patch_state_for_feed(self):
        mock_st = MagicMock()
        mock_st.gps_cache = {}
        return patch.dict("sys.modules", {"state": MagicMock(state=mock_st)})

    def test_convergence_detection(self):
        """Stable strong RSSI should trigger CONVERGING state."""
        engine = self._make_hunting_engine()
        now = time.time()
        with self._patch_state_for_feed():
            # Feed strong stable signal with advancing timestamps
            for i in range(50):
                engine.feed_rssi("AA:BB:CC:DD:EE:FF", -30, timestamp=now + i * 0.1)
        self.assertEqual(engine._state, HuntState.CONVERGING)

    def test_lost_signal_detection(self):
        engine = self._make_hunting_engine()
        now = time.time()
        with self._patch_state_for_feed():
            engine.feed_rssi("AA:BB:CC:DD:EE:FF", -60, timestamp=now - 5)
        # Simulate time passing beyond lost timeout
        with patch("time.time", return_value=now + 10):
            engine.check_lost()
        self.assertEqual(engine._state, HuntState.LOST)

    def test_check_lost_idle_noop(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0, "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40, "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        engine.check_lost()  # Should not raise
        self.assertEqual(engine._state, HuntState.IDLE)


# ═══════════════════════════════════════════════════════════════════
#  HuntModeEngine — Telemetry
# ═══════════════════════════════════════════════════════════════════

class TestHuntModeTelemetry(unittest.TestCase):

    def test_telemetry_idle(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0, "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40, "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        t = engine.get_telemetry()
        self.assertEqual(t.state, "idle")
        self.assertIsNone(t.target)

    def test_telemetry_active(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0, "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40, "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, ssid="EvilTwin")
        engine.start_hunt(target, enable_audio=False)
        t = engine.get_telemetry()
        self.assertEqual(t.state, "acquiring")
        self.assertIsNotNone(t.target)
        self.assertEqual(t.target["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(t.target["ssid"], "EvilTwin")

    def test_telemetry_dict(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01, "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0, "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40, "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        d = engine.get_telemetry_dict()
        self.assertIn("state", d)
        self.assertIn("bearing", d)
        self.assertIn("heatmap_trail", d)
        self.assertIn("antenna_guidance", d)


# ═══════════════════════════════════════════════════════════════════
#  BearingScan
# ═══════════════════════════════════════════════════════════════════

class TestBearingScan(unittest.TestCase):

    def test_not_enough_samples(self):
        bs = BearingScan()
        bs.start_scan("directional")
        for i in range(5):
            bs.feed_sample(i * 60, -60)
        result = bs.stop_scan()
        self.assertIn("error", result)

    def test_directional_peak_bearing(self):
        """Peak RSSI at 90° should give bearing ≈ 90°."""
        bs = BearingScan()
        bs.start_scan("directional")
        for angle in range(0, 360, 30):
            rssi = -70 + (10 if 80 <= angle <= 100 else 0)
            bs.feed_sample(float(angle), rssi)
        result = bs.stop_scan()
        self.assertNotIn("error", result)
        self.assertAlmostEqual(result["bearing_deg"], 90.0, delta=30.0)
        self.assertGreater(result["confidence"], 0)

    def test_omni_body_shielding_bearing(self):
        """RSSI minimum at 0° → target at ~180° (opposite of body block)."""
        bs = BearingScan()
        bs.start_scan("omni")
        for angle in range(0, 360, 30):
            rssi = -70 - (10 if angle <= 30 or angle >= 330 else 0)
            bs.feed_sample(float(angle), rssi)
        result = bs.stop_scan()
        self.assertNotIn("error", result)
        # Target should be roughly opposite the minimum
        self.assertAlmostEqual(result["bearing_deg"], 180.0, delta=45.0)

    def test_scan_history_kept(self):
        bs = BearingScan()
        bs.start_scan("directional")
        for i in range(12):
            bs.feed_sample(i * 30.0, -60)
        bs.stop_scan()
        self.assertEqual(len(bs.scan_history), 1)

    def test_feed_sample_when_not_scanning_ignored(self):
        bs = BearingScan()
        bs.feed_sample(90.0, -50)
        self.assertEqual(len(bs.samples), 0)

    def test_to_dict(self):
        bs = BearingScan()
        d = bs.to_dict()
        self.assertIn("scanning", d)
        self.assertIn("antenna_mode", d)
        self.assertIn("sample_count", d)


class TestBearingLock(unittest.TestCase):

    def _make_hunting_engine(self):
        with patch("engines.hunt_mode.CONFIG", {
            "hunt_kalman_q_rssi": 0.01,
            "hunt_kalman_q_vel": 0.1,
            "hunt_kalman_r": 4.0,
            "hunt_hysteresis_db_per_sec": 0.5,
            "hunt_convergence_rssi": -40,
            "hunt_convergence_stable_sec": 5.0,
            "hunt_lost_timeout_sec": 10.0,
        }):
            engine = HuntModeEngine()
        target = HuntTarget(mac="AA:BB:CC:DD:EE:FF", channel=6, antenna_mode="directional")
        engine.start_hunt(target, enable_audio=False)
        return engine

    def test_start_bearing_lock_uses_completed_scan(self):
        engine = self._make_hunting_engine()
        engine.start_bearing_scan("directional")
        for angle, rssi in ((0, -65), (45, -57), (90, -40), (135, -58), (180, -63), (225, -66), (270, -68), (315, -61)):
            engine._filtered_rssi = rssi
            engine.feed_bearing_sample(angle)
        scan = engine.stop_bearing_scan()
        self.assertEqual(scan["bearing_deg"], 90.0)

        lock = engine.start_bearing_lock()
        self.assertEqual(lock["status"], "locked")
        self.assertEqual(lock["bearing_deg"], 90.0)


# ═══════════════════════════════════════════════════════════════════
#  HeatmapTrail
# ═══════════════════════════════════════════════════════════════════

class TestHeatmapTrail(unittest.TestCase):

    def test_record_and_get_trail(self):
        hm = HeatmapTrail(max_points=100)
        hm.record(40.0, -105.0, -60.0)
        trail = hm.get_trail()
        self.assertEqual(len(trail), 1)
        self.assertAlmostEqual(trail[0]["lat"], 40.0)
        self.assertAlmostEqual(trail[0]["rssi"], -60.0)

    def test_skip_zero_gps(self):
        hm = HeatmapTrail()
        hm.record(0, 0, -60.0)
        self.assertEqual(len(hm.get_trail()), 0)

    def test_max_points(self):
        hm = HeatmapTrail(max_points=5)
        for i in range(10):
            hm.record(40.0 + i * 0.001, -105.0, -60.0)
        self.assertEqual(len(hm.get_trail()), 5)

    def test_clear(self):
        hm = HeatmapTrail()
        hm.record(40.0, -105.0, -60.0)
        hm.clear()
        self.assertEqual(len(hm.get_trail()), 0)

    def test_precision_rounding(self):
        hm = HeatmapTrail()
        hm.record(40.12345678, -105.98765432, -55.555)
        trail = hm.get_trail()
        self.assertEqual(trail[0]["lat"], 40.1234568)  # 7 decimal places
        self.assertEqual(trail[0]["rssi"], -55.6)       # 1 decimal place


if __name__ == "__main__":
    unittest.main()
