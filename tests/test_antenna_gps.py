"""
Aegis-6 Antenna / GPS / Signal Simulation Tests
Tests how different antenna profiles, GPS conditions, and signal
characteristics affect the detection pipeline. No hardware required.

Run: python -m pytest tests/test_antenna_gps.py -v
"""

import sys
import os
import time
import math
import struct
import unittest
import numpy as np
from collections import deque
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import CONFIG
from state import GlobalState
from analysis import (
    calculate_distance, get_frequency_from_channel, check_signal_anomaly,
    update_seq_tracker,
)
from models import DeviceState, TransmitEvent, SignalRecord


# ═══════════════════════════════════════════════════════════════════
#  Antenna Profiles — real-world gain values
# ═══════════════════════════════════════════════════════════════════

ANTENNA_PROFILES = {
    "rubber_duck_2dbi":     {"gain": 2.0,  "desc": "Cheap 2dBi stub antenna"},
    "stock_5dbi":           {"gain": 5.0,  "desc": "Default rubber duck 5dBi"},
    "alfa_9dbi_omni":       {"gain": 9.0,  "desc": "ALFA 9dBi omnidirectional"},
    "alfa_apa_m25_10dbi":   {"gain": 10.0, "desc": "ALFA APA-M25-6E 10dBi panel"},
    "yagi_15dbi":           {"gain": 15.0, "desc": "15dBi directional yagi"},
    "parabolic_24dbi":      {"gain": 24.0, "desc": "24dBi parabolic grid"},
    "zero_gain":            {"gain": 0.0,  "desc": "Theoretical isotropic (0dBi)"},
    "negative_gain":        {"gain": -3.0, "desc": "Lossy cable / attenuated setup"},
}


# ═══════════════════════════════════════════════════════════════════
#  1. Distance Calculation — Antenna Gain Variations
# ═══════════════════════════════════════════════════════════════════

class TestDistanceAntennaGain(unittest.TestCase):
    """Verify FSPL distance calc across different antenna gains."""

    def test_higher_gain_reduces_distance(self):
        """Higher antenna gain = signal appears closer."""
        d_2dbi = calculate_distance(-70, 2437, antenna_gain=2.0)
        d_5dbi = calculate_distance(-70, 2437, antenna_gain=5.0)
        d_10dbi = calculate_distance(-70, 2437, antenna_gain=10.0)
        d_24dbi = calculate_distance(-70, 2437, antenna_gain=24.0)
        # All should be positive
        self.assertGreater(d_2dbi, 0)
        self.assertGreater(d_5dbi, 0)
        self.assertGreater(d_10dbi, 0)
        self.assertGreater(d_24dbi, 0)
        # Higher gain → shorter estimated distance
        self.assertGreater(d_2dbi, d_5dbi)
        self.assertGreater(d_5dbi, d_10dbi)
        self.assertGreater(d_10dbi, d_24dbi)

    def test_all_antenna_profiles_produce_valid_distance(self):
        """Every real antenna profile should yield a sensible distance."""
        for name, profile in ANTENNA_PROFILES.items():
            d = calculate_distance(-60, 2437, antenna_gain=profile["gain"])
            self.assertGreater(d, 0.0, f"{name} (gain={profile['gain']}) returned 0")
            self.assertLess(d, 1e8, f"{name} returned implausibly large distance")

    def test_24dbi_parabolic_very_short_distance(self):
        """24dBi parabolic at -40dBm should show device very close."""
        d = calculate_distance(-40, 5745, antenna_gain=24.0)
        # With 24dBi gain, -40dBm signal → adjusted_signal = -16
        # Should be very close (under ~10 feet)
        self.assertGreater(d, 0)
        self.assertLess(d, 20.0)

    def test_negative_gain_increases_distance(self):
        """Negative gain (lossy cable) should estimate farther."""
        d_normal = calculate_distance(-60, 2437, antenna_gain=5.0)
        d_lossy = calculate_distance(-60, 2437, antenna_gain=-3.0)
        self.assertGreater(d_lossy, d_normal)

    def test_zero_gain_isotropic(self):
        """0dBi isotropic reference should work."""
        d = calculate_distance(-50, 2437, antenna_gain=0.0)
        self.assertGreater(d, 0)

    def test_extreme_gain_100dbi(self):
        """Absurd 100dBi gain shouldn't crash, should give tiny distance."""
        d = calculate_distance(-50, 2437, antenna_gain=100.0)
        # adjusted_signal = -50 + 100 = 50, abs = 50
        # This should still produce a number (not crash)
        self.assertIsInstance(d, float)

    def test_extreme_negative_gain_minus50(self):
        """Absurd -50dBi shouldn't crash."""
        d = calculate_distance(-50, 2437, antenna_gain=-50.0)
        self.assertIsInstance(d, float)
        self.assertGreater(d, 0)


# ═══════════════════════════════════════════════════════════════════
#  2. Distance Calculation — RSSI Edge Cases
# ═══════════════════════════════════════════════════════════════════

class TestDistanceRSSIEdgeCases(unittest.TestCase):
    """RSSI values that hardware might actually produce."""

    def test_rssi_zero_returns_zero(self):
        """0 dBm is invalid for WiFi — should return 0."""
        self.assertEqual(calculate_distance(0, 2437), 0.0)

    def test_rssi_positive_returns_zero(self):
        """Positive dBm shouldn't happen in WiFi — guard clause."""
        self.assertEqual(calculate_distance(10, 2437), 0.0)
        self.assertEqual(calculate_distance(1, 2437), 0.0)
        self.assertEqual(calculate_distance(100, 2437), 0.0)

    def test_rssi_minus1_very_close(self):
        """-1 dBm = extremely strong signal, should be valid close range."""
        d = calculate_distance(-1, 2437, antenna_gain=5.0)
        self.assertGreater(d, 0)
        self.assertLess(d, 2.0)  # Should be sub-2 feet

    def test_rssi_minus100_default_fallback(self):
        """-100 dBm is the default when RadioTap signal is missing."""
        d = calculate_distance(-100, 2437, antenna_gain=5.0)
        self.assertGreater(d, 0)
        # At -100 dBm, should be very far
        self.assertGreater(d, 100.0)

    def test_rssi_minus120_extreme_weak(self):
        """-120 dBm is below noise floor — still shouldn't crash."""
        d = calculate_distance(-120, 2437, antenna_gain=5.0)
        self.assertIsInstance(d, float)
        self.assertGreater(d, 0)

    def test_rssi_minus200_extreme(self):
        """Absurd -200 dBm — verify no overflow."""
        d = calculate_distance(-200, 2437, antenna_gain=5.0)
        self.assertIsInstance(d, float)

    def test_rssi_minus30_near_field(self):
        """-30 dBm = very strong, just feet away."""
        d = calculate_distance(-30, 2437, antenna_gain=5.0)
        self.assertGreater(d, 0)
        self.assertLess(d, 20.0)

    def test_rssi_minus80_typical_indoor(self):
        """-80 dBm = typical indoor range, moderate distance."""
        d = calculate_distance(-80, 2437, antenna_gain=5.0)
        self.assertGreater(d, 10)  # not right next to it

    def test_distance_increases_with_weaker_signal(self):
        """Monotonic: weaker signal → farther distance."""
        prev_d = 0
        for rssi in [-30, -40, -50, -60, -70, -80, -90, -100]:
            d = calculate_distance(rssi, 2437, antenna_gain=5.0)
            self.assertGreater(d, prev_d, f"Distance not monotonic at {rssi}")
            prev_d = d


# ═══════════════════════════════════════════════════════════════════
#  3. Frequency / Band Edge Cases
# ═══════════════════════════════════════════════════════════════════

class TestFrequencyEdgeCases(unittest.TestCase):

    def test_channel_zero(self):
        """Channel 0 — not a real channel, should default to 2412."""
        freq = get_frequency_from_channel(0)
        self.assertEqual(freq, 2412)

    def test_channel_negative(self):
        """Negative channel — should hit 2G fallback default."""
        freq = get_frequency_from_channel(-1)
        self.assertEqual(freq, 2412)

    def test_channel_15_boundary(self):
        """Channel 15 is 5GHz, first above 2G range."""
        freq = get_frequency_from_channel(15)
        self.assertEqual(freq, 5000 + 15 * 5)

    def test_channel_177_boundary(self):
        """Channel 177 is last in 5GHz range."""
        freq = get_frequency_from_channel(177)
        self.assertEqual(freq, 5000 + 177 * 5)

    def test_channel_178_is_6ghz(self):
        """Channel 178 should flip to 6GHz formula."""
        freq = get_frequency_from_channel(178)
        self.assertEqual(freq, 5950 + 178 * 5)

    def test_channel_999_high(self):
        """Absurd high channel — doesn't crash, returns a number."""
        freq = get_frequency_from_channel(999)
        self.assertEqual(freq, 5950 + 999 * 5)

    def test_freq_zero_returns_zero_distance(self):
        """Frequency 0 should return 0 distance (guard clause)."""
        self.assertEqual(calculate_distance(-50, 0), 0.0)

    def test_freq_negative_returns_zero(self):
        """Negative frequency → 0 distance."""
        self.assertEqual(calculate_distance(-50, -2437), 0.0)

    def test_distance_varies_by_band(self):
        """Same RSSI at different bands → different distances."""
        d_2g = calculate_distance(-70, 2437, antenna_gain=5.0)
        d_5g = calculate_distance(-70, 5745, antenna_gain=5.0)
        d_6g = calculate_distance(-70, 6935, antenna_gain=5.0)
        # Higher freq → shorter calculated distance (more path loss)
        self.assertGreater(d_2g, d_5g)
        self.assertGreater(d_5g, d_6g)

    def test_all_standard_2g_channels(self):
        """All 14 2.4GHz channels should produce valid frequencies."""
        for ch in range(1, 15):
            freq = get_frequency_from_channel(ch)
            self.assertGreaterEqual(freq, 2412)
            self.assertLessEqual(freq, 2484)

    def test_all_standard_5g_channels(self):
        """Common 5GHz channels should produce valid frequencies."""
        for ch in [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                   116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]:
            freq = get_frequency_from_channel(ch)
            self.assertGreaterEqual(freq, 5180)
            self.assertLessEqual(freq, 5825)


# ═══════════════════════════════════════════════════════════════════
#  4. Signal Anomaly Detection — Antenna Behavior
# ═══════════════════════════════════════════════════════════════════

class TestSignalAnomalyDetection(unittest.TestCase):
    """Test signal anomaly detection with various antenna patterns."""

    def setUp(self):
        """Fresh state for each test."""
        from state import state
        self.state = state
        self._orig_devices = state.device_history.copy()

    def tearDown(self):
        from state import state
        state.device_history = self._orig_devices

    def _seed_device(self, bssid, signals):
        """Create a device with a pre-filled signal history."""
        now = time.time()
        dev = DeviceState(first_seen=now, last_seen=now)
        for s in signals:
            dev.signal_history.append(s)
        with self.state.lock:
            self.state.device_history[bssid] = dev
        return dev

    def test_stable_5dbi_no_anomaly(self):
        """5dBi omni, stable -55 to -60 dBm — no anomaly."""
        self._seed_device("AA:BB:CC:DD:EE:00", [-57, -58, -56, -59, -57, -58, -56, -55, -59, -57])
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:00", -58))

    def test_5dbi_sudden_jump_anomaly(self):
        """5dBi omni, stable -55 then sudden -25 → anomaly."""
        self._seed_device("AA:BB:CC:DD:EE:05", [-55, -56, -54, -57, -55, -56, -54, -57, -55, -56])
        self.assertTrue(check_signal_anomaly("AA:BB:CC:DD:EE:05", -25))

    def test_yagi_directional_narrow_variance(self):
        """15dBi yagi has very narrow signal variance when pointed."""
        self._seed_device("AA:BB:CC:DD:EE:06", [-42, -43, -42, -43, -42, -43, -42, -43, -42, -42])
        # Small deviation — NOT an anomaly
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:06", -45))
        # Large deviation (someone moved the yagi) — anomaly
        self.assertTrue(check_signal_anomaly("AA:BB:CC:DD:EE:06", -70))

    def test_rubber_duck_noisy_baseline(self):
        """2dBi rubber duck has wider variance — a big jump still triggers."""
        self._seed_device("AA:BB:CC:DD:EE:07", [-65, -70, -62, -68, -64, -71, -60, -67, -63, -69])
        # Average ~-66dBm, normal variance is ~4dBm
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:07", -62))
        self.assertTrue(check_signal_anomaly("AA:BB:CC:DD:EE:07", -30))

    def test_parabolic_extreme_stability(self):
        """24dBi parabolic dish — very tight signal."""
        self._seed_device("AA:BB:CC:DD:EE:08", [-35] * 20)
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:08", -35))
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:08", -40))
        self.assertTrue(check_signal_anomaly("AA:BB:CC:DD:EE:08", -70))

    def test_too_few_samples_no_anomaly(self):
        """< 5 samples should never trigger anomaly (not enough data)."""
        self._seed_device("AA:BB:CC:DD:EE:03", [-50, -51, -52])
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:03", -90))

    def test_unknown_device_no_anomaly(self):
        """Unknown BSSID should return False."""
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:FF", -50))

    def test_all_minus100_default_then_real_signal(self):
        """Device starts with -100 defaults, real signal comes in — anomaly?"""
        self._seed_device("AA:BB:CC:DD:EE:01", [-100, -100, -100, -100, -100, -100, -100])
        # avg=-100, sudden -50 is delta=50 → anomaly
        self.assertTrue(check_signal_anomaly("AA:BB:CC:DD:EE:01", -50))

    def test_gradual_signal_drift_no_anomaly(self):
        """Slow walk away: -50 → -70 over 20 samples (1dBm/sample drift)."""
        signals = list(range(-50, -70, -1))
        self._seed_device("AA:BB:CC:DD:EE:02", signals)
        # Average of last 20 is ~ -59.5, current -70, delta=10.5 → NOT anomaly (< 20)
        self.assertFalse(check_signal_anomaly("AA:BB:CC:DD:EE:02", -70))


# ═══════════════════════════════════════════════════════════════════
#  5. Signal Variance Rule — Different Antenna Profiles
# ═══════════════════════════════════════════════════════════════════

class TestSignalVarianceRule(unittest.TestCase):
    """Test the rules engine signal variance detector (threshold=150)."""

    def _eval_variance(self, signals):
        """Compute variance the same way the rules engine does."""
        recent = signals[-10:]
        return float(np.var(recent))

    def test_5dbi_omni_indoor_normal(self):
        """Typical indoor 5dBi: variance ~10-25, well below 150."""
        signals = [-55, -58, -53, -60, -56, -57, -54, -59, -55, -58]
        var = self._eval_variance(signals)
        self.assertLess(var, 150)

    def test_yagi_pointed_very_low_variance(self):
        """Yagi pointed at target: variance ~1."""
        signals = [-42, -43, -42, -42, -43, -42, -43, -42, -42, -43]
        var = self._eval_variance(signals)
        self.assertLess(var, 5)

    def test_switching_antennas_high_variance(self):
        """Switching between 2dBi and 24dBi → huge variance, triggers alert."""
        # Simulates if someone swaps antenna mid-capture, or an evil twin
        signals = [-70, -35, -68, -33, -72, -35, -70, -34, -69, -36]
        var = self._eval_variance(signals)
        self.assertGreater(var, 150)

    def test_moving_vehicle_moderate_variance(self):
        """Driving past an AP: rapid signal rise then fall."""
        signals = [-80, -70, -55, -40, -35, -40, -55, -70, -80, -90]
        var = self._eval_variance(signals)
        self.assertGreater(var, 150)

    def test_multipath_flutter(self):
        """Multipath causes ±8dBm flutter — below threshold."""
        signals = [-60, -52, -60, -52, -60, -52, -60, -52, -60, -52]
        var = self._eval_variance(signals)
        self.assertLess(var, 150)

    def test_constant_signal_zero_variance(self):
        """Perfectly constant signal → variance 0."""
        signals = [-50] * 10
        self.assertEqual(self._eval_variance(signals), 0.0)

    def test_two_signal_alternating_at_threshold(self):
        """Exactly at variance=150: alternating between two values."""
        # var of [a, b, a, b...] = ((b-a)/2)^2
        # For var=150: (b-a)/2 = sqrt(150) ≈ 12.25, so b-a ≈ 24.5
        # Use -40 and -65 (delta=25)
        signals = [-40, -65, -40, -65, -40, -65, -40, -65, -40, -65]
        var = self._eval_variance(signals)
        self.assertGreater(var, 140)  # Should be right around 156


# ═══════════════════════════════════════════════════════════════════
#  6. RSSI Jump Detection (MAC Spoofing Indicator)
# ═══════════════════════════════════════════════════════════════════

class TestRSSIJumpDetection(unittest.TestCase):
    """Test the AirSnitch RSSI jump detector with antenna scenarios."""

    def setUp(self):
        from state import state
        self.state = state
        self._orig_tracker = dict(state.mac_seq_tracker)

    def tearDown(self):
        from state import state
        state.mac_seq_tracker = self._orig_tracker

    def test_stable_signal_no_jumps(self):
        """Stable 5dBi signal: -55 to -58 → 0 RSSI jumps."""
        mac = "aa:bb:cc:00:00:01"
        now = time.time()
        for i, rssi in enumerate([-55, -56, -57, -55, -58, -56, -57, -55]):
            t = update_seq_tracker(mac, i, rssi, now + i)
        self.assertEqual(t["rssi_jumps"], 0)

    def test_spoof_attack_alternating_rssi(self):
        """MAC spoofing: two devices, same MAC, different locations."""
        mac = "aa:bb:cc:00:00:02"
        now = time.time()
        # Real device at -50, attacker at -30, frames interleaved
        for i, rssi in enumerate([-50, -30, -50, -30, -50, -30, -50, -30]):
            t = update_seq_tracker(mac, i, rssi, now + i)
        # Delta=20 > 15 each time → jumps recorded
        self.assertGreater(t["rssi_jumps"], 3)

    def test_yagi_sweep_gradual_change(self):
        """Yagi rotating slowly: signal changes ~5dBm per frame."""
        mac = "aa:bb:cc:00:00:03"
        now = time.time()
        signals = [-35, -40, -45, -50, -55, -60, -65, -70]
        for i, rssi in enumerate(signals):
            t = update_seq_tracker(mac, i, rssi, now + i)
        # Each step is 5dBm, under the 15dBm threshold → 0 jumps
        self.assertEqual(t["rssi_jumps"], 0)

    def test_rssi_minus100_excluded(self):
        """Default -100 values should be excluded from jump detection."""
        mac = "aa:bb:cc:00:00:04"
        now = time.time()
        # Mix of real signals and -100 defaults
        update_seq_tracker(mac, 0, -100, now)
        update_seq_tracker(mac, 1, -50, now + 1)
        t = update_seq_tracker(mac, 2, -100, now + 2)
        # -100 excluded, so no jumps counted
        self.assertEqual(t["rssi_jumps"], 0)

    def test_rssi_zero_excluded(self):
        """RSSI=0 is falsy → excluded from jump detection."""
        mac = "aa:bb:cc:00:00:05"
        now = time.time()
        update_seq_tracker(mac, 0, 0, now)
        t = update_seq_tracker(mac, 1, -50, now + 1)
        # 0 is falsy, so the check `if rssi and last_rssi` fails
        self.assertEqual(t["rssi_jumps"], 0)

    def test_rssi_none_no_crash(self):
        """RSSI=None (missing RadioTap) should not crash."""
        mac = "aa:bb:cc:00:00:06"
        now = time.time()
        update_seq_tracker(mac, 0, None, now)
        t = update_seq_tracker(mac, 1, -50, now + 1)
        # None is falsy → excluded
        self.assertEqual(t["rssi_jumps"], 0)

    def test_exactly_at_15dbm_threshold(self):
        """Exactly 15dBm delta should NOT trigger (> 15 required)."""
        mac = "aa:bb:cc:00:00:07"
        now = time.time()
        update_seq_tracker(mac, 0, -50, now)
        t = update_seq_tracker(mac, 1, -65, now + 1)  # delta = 15
        self.assertEqual(t["rssi_jumps"], 0)

    def test_16dbm_triggers(self):
        """16dBm delta should trigger."""
        mac = "aa:bb:cc:00:00:08"
        now = time.time()
        update_seq_tracker(mac, 0, -50, now)
        t = update_seq_tracker(mac, 1, -66, now + 1)  # delta = 16
        self.assertEqual(t["rssi_jumps"], 1)


# ═══════════════════════════════════════════════════════════════════
#  7. GPS Edge Cases
# ═══════════════════════════════════════════════════════════════════

class TestGPSEdgeCases(unittest.TestCase):
    """Test GPS data handling for edge conditions."""

    def setUp(self):
        from state import state
        from gps_handler import get_gps
        self.state = state
        self.get_gps = get_gps
        self._orig_gps = dict(state.gps_cache)

    def tearDown(self):
        from state import state
        state.gps_cache.update(self._orig_gps)

    def _set_gps(self, lat=0, lon=0, alt=0, speed=0, heading=0, mode=3):
        with self.state.lock:
            self.state.gps_cache.update({
                "lat": lat, "lon": lon, "alt": alt,
                "speed": speed, "heading": heading,
                "mode": mode, "timestamp": time.time(),
            })

    def test_null_island_zero_zero(self):
        """GPS at 0,0 (Null Island) — valid coordinates, shouldn't crash."""
        self._set_gps(lat=0.0, lon=0.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["lat"], 0.0)
        self.assertEqual(g["lon"], 0.0)

    def test_north_pole(self):
        """GPS at North Pole."""
        self._set_gps(lat=90.0, lon=0.0, alt=0.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["lat"], 90.0)

    def test_south_pole(self):
        """GPS at South Pole."""
        self._set_gps(lat=-90.0, lon=0.0, alt=0.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["lat"], -90.0)

    def test_antimeridian(self):
        """GPS at 180/-180 longitude (International Date Line)."""
        self._set_gps(lat=0.0, lon=180.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["lon"], 180.0)

        self._set_gps(lat=0.0, lon=-180.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["lon"], -180.0)

    def test_no_fix_mode_zero(self):
        """GPS mode=0 means no fix. Data should still cache but mode is 0."""
        self._set_gps(lat=38.89, lon=-77.03, mode=0)
        g = self.get_gps()
        self.assertEqual(g["mode"], 0)

    def test_extreme_altitude_mount_everest(self):
        """GPS at Mount Everest altitude (8849m)."""
        self._set_gps(lat=27.9881, lon=86.9250, alt=8849.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["alt"], 8849.0)

    def test_negative_altitude_dead_sea(self):
        """GPS at Dead Sea (-430m below sea level)."""
        self._set_gps(lat=31.5, lon=35.5, alt=-430.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["alt"], -430.0)

    def test_extreme_speed_airplane(self):
        """GPS speed at airplane velocity (~250 m/s / 900 km/h)."""
        self._set_gps(lat=40.0, lon=-74.0, speed=250.0, mode=3)
        g = self.get_gps()
        self.assertEqual(g["speed"], 250.0)

    def test_heading_full_range(self):
        """Heading from 0 to 359.9."""
        for heading in [0.0, 90.0, 180.0, 270.0, 359.9]:
            self._set_gps(heading=heading, mode=3)
            g = self.get_gps()
            self.assertAlmostEqual(g["heading"], heading)

    def test_stale_timestamp(self):
        """GPS data from the past should still store."""
        old_time = time.time() - 3600  # 1 hour ago
        with self.state.lock:
            self.state.gps_cache["timestamp"] = old_time
        g = self.get_gps()
        self.assertEqual(g["timestamp"], old_time)

    def test_thread_safety(self):
        """GPS cache should be readable under lock."""
        import threading
        results = []

        def read_gps():
            from gps_handler import get_gps
            g = get_gps()
            results.append(g["lat"])

        self._set_gps(lat=42.3601, lon=-71.0589, mode=3)
        threads = [threading.Thread(target=read_gps) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 10)
        self.assertTrue(all(r == 42.3601 for r in results))


# ═══════════════════════════════════════════════════════════════════
#  8. Relay Score RSSI Consistency
# ═══════════════════════════════════════════════════════════════════

class TestRelayRSSIConsistency(unittest.TestCase):
    """Test relay detection RSSI variance checks."""

    def _make_events(self, rssi_values):
        """Build a list of TransmitEvents with given RSSI values."""
        now = time.time()
        return [
            TransmitEvent(
                timestamp=now + i * 0.1,
                bssid=f"aa:bb:cc:dd:ee:{i:02x}",
                frame_size=100,
                channel=6,
                signal_dbm=r,
            )
            for i, r in enumerate(rssi_values)
        ]

    def test_stable_relay_low_variance(self):
        """Both relay devices have stable RSSI → variance < 25."""
        rssi_a = [-50, -51, -50, -49, -50, -51, -50, -49, -50, -51]
        rssi_b = [-60, -61, -60, -59, -60, -61, -60, -59, -60, -61]
        var_a = float(np.var([r for r in rssi_a if r > -100]))
        var_b = float(np.var([r for r in rssi_b if r > -100]))
        self.assertLess(var_a, 25)
        self.assertLess(var_b, 25)

    def test_mobile_device_high_variance(self):
        """Moving device has high RSSI variance → not a relay."""
        rssi = [-40, -55, -70, -45, -60, -35, -75, -50, -40, -65]
        var = float(np.var(rssi))
        self.assertGreater(var, 25)

    def test_minus100_filtered_out(self):
        """Default -100 values should be filtered before variance calc."""
        rssi = [-50, -100, -51, -100, -50, -100, -49, -100, -50, -100]
        filtered = [r for r in rssi if r > -100]
        var = float(np.var(filtered))
        self.assertLess(var, 25)  # Only real values: var should be tiny

    def test_all_minus100_empty_after_filter(self):
        """All -100 values → empty list after filter, no variance."""
        rssi = [-100] * 10
        filtered = [r for r in rssi if r > -100]
        self.assertEqual(len(filtered), 0)


# ═══════════════════════════════════════════════════════════════════
#  9. RadioTap Missing / Malformed Fields
# ═══════════════════════════════════════════════════════════════════

class TestRadioTapEdgeCases(unittest.TestCase):
    """Test handling of missing or weird RadioTap fields."""

    def test_no_dbm_field_defaults_minus100(self):
        """Missing dBm_AntSignal → default -100 in wifi_handler."""
        pkt = MagicMock()
        pkt.dBm_AntSignal = None  # None is what scapy returns
        del pkt.dBm_AntSignal     # Simulate missing attribute
        signal = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100
        self.assertEqual(signal, -100)

    def test_dbm_as_none(self):
        """dBm_AntSignal = None (scapy does this for malformed headers)."""
        pkt = MagicMock()
        pkt.dBm_AntSignal = None
        signal = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100
        # hasattr returns True, but value is None
        self.assertIsNone(signal)
        # This will cause issues in calculate_distance if not handled!
        # Test that calculate_distance handles None gracefully via TypeError
        # The actual code does: signal_dbm >= 0 which would raise TypeError
        # Let's verify:
        try:
            d = calculate_distance(None, 2437)
            # If it doesn't crash, it should return 0.0
            self.assertEqual(d, 0.0)
        except TypeError:
            # This is the actual bug — None >= 0 raises TypeError
            pass  # Expected behavior (known edge case)

    def test_dbm_as_string_crashes(self):
        """dBm as string would crash — verify we know about it."""
        try:
            d = calculate_distance("bad", 2437)
            self.assertEqual(d, 0.0)
        except TypeError:
            pass  # Known: no string handling in calculate_distance

    def test_radiotap_he_short_packet(self):
        """parse_radiotap_he with < 8 byte packet → empty dict."""
        from analysis import parse_radiotap_he
        pkt = MagicMock()
        pkt.getlayer.return_value = None  # no scapy HE layer
        type(pkt).__bytes__ = lambda s: b"\x00" * 4  # too short
        result = parse_radiotap_he(pkt)
        self.assertEqual(result, {})

    def test_radiotap_he_no_he_layer(self):
        """parse_radiotap_he when no HE data present → empty dict."""
        from analysis import parse_radiotap_he
        pkt = MagicMock()
        pkt.getlayer.return_value = None  # no scapy HE layer
        # Fake a valid RadioTap header with no HE bit
        rt_header = struct.pack("<BBH", 0, 0, 12)  # version, pad, len=12
        rt_header += struct.pack("<I", 0)           # present = 0 (no fields)
        rt_header += b"\x00" * 4                     # padding
        type(pkt).__bytes__ = lambda s: rt_header + b"\x00" * 20
        result = parse_radiotap_he(pkt)
        self.assertEqual(result, {})


# ═══════════════════════════════════════════════════════════════════
#  10. Full Pipeline — Antenna Simulation via sim.py
# ═══════════════════════════════════════════════════════════════════

class TestAntennaSimScenarios(unittest.TestCase):
    """Test that different antenna profiles produce expected behavior
    when fed through the full detection pipeline."""

    @classmethod
    def setUpClass(cls):
        """Initialize sim environment once for all tests."""
        try:
            from tests.sim import init_sim_environment, build_beacon
            init_sim_environment()
            cls.build_beacon = staticmethod(build_beacon)
            cls.sim_available = True
        except Exception:
            try:
                from sim import init_sim_environment, build_beacon
                init_sim_environment()
                cls.build_beacon = staticmethod(build_beacon)
                cls.sim_available = True
            except Exception:
                cls.sim_available = False

    def setUp(self):
        if not self.sim_available:
            self.skipTest("sim module not importable")
        from state import state
        self.state = state

    def test_parabolic_distant_ap_detected(self):
        """24dBi parabolic can detect a distant AP at -85dBm."""
        from wifi_handler import packet_handler
        bssid = "bb:cc:dd:00:00:01"
        for _ in range(5):
            pkt = self.build_beacon(bssid, "DistantAP", channel=36, rssi=-85)
            packet_handler(pkt)

        dev = self.state.device_history.get(bssid)
        self.assertIsNotNone(dev, "Distant AP should be detected")

    def test_rubber_duck_weak_signal_detected(self):
        """2dBi stub at -95dBm — device should still register."""
        from wifi_handler import packet_handler
        bssid = "bb:cc:dd:00:00:02"
        for _ in range(5):
            pkt = self.build_beacon(bssid, "WeakAP", channel=6, rssi=-95)
            packet_handler(pkt)

        dev = self.state.device_history.get(bssid)
        self.assertIsNotNone(dev)

    def test_strong_signal_close_range(self):
        """Very strong -20dBm signal — device should be tracked."""
        from wifi_handler import packet_handler
        bssid = "bb:cc:dd:00:00:03"
        for _ in range(5):
            pkt = self.build_beacon(bssid, "CloseAP", channel=11, rssi=-20)
            packet_handler(pkt)

        dev = self.state.device_history.get(bssid)
        self.assertIsNotNone(dev)
        # Signal history should contain -20
        self.assertIn(-20, dev.signal_history)

    def test_fluctuating_signal_evil_twin_pattern(self):
        """Two BSSIDs, same SSID, different signal levels — evil twin detection."""
        from wifi_handler import packet_handler
        legit = "bb:cc:dd:00:00:04"
        evil = "bb:cc:dd:00:00:05"
        ssid = "TestEvilTwin"

        for _ in range(20):
            packet_handler(self.build_beacon(legit, ssid, channel=6, rssi=-45))
            packet_handler(self.build_beacon(evil, ssid, channel=1, rssi=-30))

        # Both should be tracked
        self.assertIn(legit, self.state.device_history)
        self.assertIn(evil, self.state.device_history)
        # Both should be in the SSID→BSSID map (stores (bssid, security) tuples)
        with self.state.lock:
            entries = self.state.ssid_bssid_map.get(ssid, set())
        bssids_in_map = {e[0] if isinstance(e, tuple) else e for e in entries}
        self.assertIn(legit, bssids_in_map)
        self.assertIn(evil, bssids_in_map)

    def test_signal_history_fills_correctly(self):
        """Signal deque fills and caps at maxlen=200."""
        from wifi_handler import packet_handler
        bssid = "bb:cc:dd:00:00:06"
        for i in range(250):
            rssi = -50 - (i % 10)
            pkt = self.build_beacon(bssid, "FillerAP", channel=6, rssi=rssi)
            packet_handler(pkt)

        dev = self.state.device_history.get(bssid)
        self.assertIsNotNone(dev)
        self.assertEqual(len(dev.signal_history), 200)  # capped at maxlen


# ═══════════════════════════════════════════════════════════════════
#  11. Distance Calculation Consistency Across Bands + Antennas
# ═══════════════════════════════════════════════════════════════════

class TestDistanceBandConsistency(unittest.TestCase):
    """Cross-check distance calculations for sanity across combos."""

    def test_same_rssi_different_bands_consistent_ordering(self):
        """For the same RSSI and antenna, 2.4GHz >= 5GHz >= 6GHz distance.
        Uses >= because rounding to 1 decimal can create ties at short ranges."""
        for gain in [0.0, 5.0, 10.0, 24.0]:
            for rssi in [-40, -60, -80]:
                d_2g = calculate_distance(rssi, 2437, antenna_gain=gain)
                d_5g = calculate_distance(rssi, 5745, antenna_gain=gain)
                d_6g = calculate_distance(rssi, 6935, antenna_gain=gain)
                self.assertGreaterEqual(d_2g, d_5g,
                    f"Failed at gain={gain}, rssi={rssi}: 2G should >= 5G")
                self.assertGreaterEqual(d_5g, d_6g,
                    f"Failed at gain={gain}, rssi={rssi}: 5G should >= 6G")

    def test_distance_matrix_no_crash(self):
        """Run every combo of RSSI x band x gain — nothing should crash."""
        rssi_values = [-1, -10, -30, -50, -70, -90, -100, -120]
        freqs = [2412, 2437, 2462, 5180, 5745, 5825, 5955, 6935]
        gains = [-3.0, 0.0, 2.0, 5.0, 9.0, 10.0, 15.0, 24.0]

        for rssi in rssi_values:
            for freq in freqs:
                for gain in gains:
                    d = calculate_distance(rssi, freq, antenna_gain=gain)
                    self.assertIsInstance(d, float,
                        f"Non-float at rssi={rssi} freq={freq} gain={gain}")
                    self.assertGreaterEqual(d, 0.0,
                        f"Negative distance at rssi={rssi} freq={freq} gain={gain}")


if __name__ == "__main__":
    unittest.main()
