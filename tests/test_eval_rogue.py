"""Tests for rules/eval_rogue.py — Rogue AP and evil twin detection rules."""

import time
import pytest
from collections import deque
from unittest.mock import patch


from models import DeviceState
from state import state


@pytest.fixture
def make_dev():
    """Factory to create DeviceState mocks."""
    def _make(first_seen=None, last_seen=None, signal_history=None, ssids_probed=None, times=None):
        now = time.time()
        dev = DeviceState(
            first_seen=first_seen or (now - 60),
            last_seen=last_seen or now,
        )
        dev.signal_history = deque(signal_history or [-60] * 20, maxlen=200)
        dev.ssids_probed = ssids_probed or set()
        if times:
            dev.times = times
        return dev
    return _make


class TestHelperFunctions:
    """Test internal helper functions."""

    @pytest.mark.parametrize("mac1,mac2,distance,expected", [
        ("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:01", 4, True),    # Within distance
        ("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:0A", 4, False),   # Outside distance
        ("AA:BB:CC:DD:EE:00", "BB:BB:CC:DD:EE:01", 4, True),    # Different OUI
        ("invalid", "AA:BB:CC:DD:EE:00", 4, False),              # Invalid format
        ("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:08", 10, True),   # Custom distance
    ])
    def test_is_sequential_mac(self, mac1, mac2, distance, expected):
        from rules.eval_rogue import _is_sequential_mac
        result = _is_sequential_mac(mac1, mac2, max_distance=distance)
        assert result == expected

    @pytest.mark.parametrize("sec,rank", [
        ("OPEN", 0),
        ("WEP", 1),
        ("WPA", 2),
        ("WPA2", 3),
        ("WPA3", 4),
        ("WPA2/WPA3", 4),
        ("WPA2+PSK", 3),
        ("UNKNOWN", 2),
    ])
    def test_sec_level(self, sec, rank):
        from rules.eval_rogue import _sec_level
        assert _sec_level(sec) == rank


class TestSignalScoringFunctions:
    """Test individual signal scoring functions."""

    @patch('rules.eval_rogue.compare_clock_skew')
    @patch('rules.eval_rogue.compute_clock_skew')
    @pytest.mark.parametrize("similarity,points,expected_text", [
        (0.2, 40, "clock_skew"),    # High dissimilarity
        (0.45, 15, "marginal"),      # Marginal
        (0.8, 0, ""),                # High similarity (no points)
    ])
    def test_sig_clock_skew(self, mock_skew, mock_compare, similarity, points, expected_text):
        from rules.eval_rogue import _sig_clock_skew
        mock_compare.return_value = similarity
        if similarity < 0.8:
            mock_skew.side_effect = [{"skew_ppm": 10}, {"skew_ppm": 50}]
        else:
            mock_skew.return_value = None

        pts, reason = _sig_clock_skew("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")
        assert pts == points
        if expected_text:
            assert expected_text in reason

    @patch('rules.eval_rogue.compare_clock_skew')
    def test_sig_clock_skew_no_data(self, mock_compare):
        from rules.eval_rogue import _sig_clock_skew
        mock_compare.return_value = 0.0
        pts, reason = _sig_clock_skew("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")
        assert pts == 0 and reason == ""

    def test_sig_beacon_ie_structure(self):
        from rules.eval_rogue import _sig_beacon_ie_structure
        bssid1, bssid2 = "AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00"

        # Mismatch
        with state.lock:
            state.beacon_hash_baseline[bssid1] = "ie_set_1"
            state.beacon_hash_baseline[bssid2] = "ie_set_2"
        pts, reason = _sig_beacon_ie_structure(bssid1, bssid2)
        assert pts == 35 and "structure mismatch" in reason

        # Match
        with state.lock:
            state.beacon_hash_baseline[bssid2] = "ie_set_1"
        pts, reason = _sig_beacon_ie_structure(bssid1, bssid2)
        assert pts == 0 and reason == ""

    @patch('detection.airsnitch.check_sn_monotonicity')
    @pytest.mark.parametrize("violations,total,points", [
        (20, 100, 25),   # 20% high (research: strong indicator)
        (11, 200, 15),   # 5.5% medium
        (1, 5, 0),       # Insufficient data
    ])
    def test_sig_sn_anomaly(self, mock_sn, violations, total, points):
        from rules.eval_rogue import _sig_sn_anomaly
        mock_sn.return_value = (violations, total)
        pts, reason = _sig_sn_anomaly("AA:BB:CC:DD:EE:FF")
        assert pts == points

    @pytest.mark.parametrize("sec1,sec2,points,text", [
        ("OPEN", "WPA2", 20, "DOWNGRADE"),
        ("WPA2", "OPEN", 8, "mismatch"),
        ("WPA2", "WPA2", 0, ""),
    ])
    def test_sig_security_mismatch(self, sec1, sec2, points, text):
        from rules.eval_rogue import _sig_security_mismatch
        pts, reason = _sig_security_mismatch(sec1, sec2)
        assert pts == points
        if text:
            assert text in reason

    @pytest.mark.parametrize("mac1,mac2,points,text", [
        ("AA:BB:CC:DD:EE:FF", "DD:EE:FF:00:11:22", 15, "different OUI"),
        ("AA:BB:CC:DD:EE:FF", "AA:BB:CC:00:11:22", 0, ""),
    ])
    def test_sig_vendor_mismatch(self, mac1, mac2, points, text):
        from rules.eval_rogue import _sig_vendor_mismatch
        pts, reason = _sig_vendor_mismatch(mac1, mac2)
        assert pts == points
        if text:
            assert text in reason

    def test_sig_rssi_bimodal(self, make_dev):
        from rules.eval_rogue import _sig_rssi_bimodal
        bssid1, bssid2 = "AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00"

        # Large gap
        with state.lock:
            state.device_history[bssid1] = make_dev(signal_history=[-40] * 25)
            state.device_history[bssid2] = make_dev(signal_history=[-75] * 25)
        pts, reason = _sig_rssi_bimodal(bssid1, bssid2)
        assert pts == 10 and "rssi" in reason

        # Small gap
        state.device_history.clear()
        with state.lock:
            state.device_history[bssid1] = make_dev(signal_history=[-55] * 25)
            state.device_history[bssid2] = make_dev(signal_history=[-58] * 25)
        pts, reason = _sig_rssi_bimodal(bssid1, bssid2)
        assert pts == 0

    @patch('rules.eval_rogue.compute_clock_skew')
    @pytest.mark.parametrize("jitter,samples,points", [
        (600, 50, 3),    # High jitter (reduced: correlates with congestion, not rogue APs)
        (300, 50, 2),    # Medium (minor supporting signal only)
        (30, 50, 0),     # Low
        (600, 10, 0),    # Insufficient samples
    ])
    def test_sig_beacon_jitter(self, mock_skew, jitter, samples, points):
        from rules.eval_rogue import _sig_beacon_jitter
        mock_skew.return_value = {"jitter_us": jitter, "sample_count": samples}
        pts, reason = _sig_beacon_jitter("AA:BB:CC:DD:EE:FF")
        assert pts == points


class TestDampenerFunctions:
    """Test dampener functions."""

    @pytest.mark.parametrize("mac1,mac2,points", [
        ("AA:BB:CC:DD:EE:FF", "AA:BB:CC:00:11:22", -15),  # Same vendor
        ("AA:BB:CC:DD:EE:FF", "DD:EE:FF:00:11:22", 0),    # Different vendor
    ])
    def test_dampener_same_vendor(self, mac1, mac2, points):
        from rules.eval_rogue import _dampener_same_vendor
        pts, reason = _dampener_same_vendor(mac1, mac2)
        assert pts == points

    @pytest.mark.parametrize("mac1,mac2,points", [
        ("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:01", -15),   # Sequential
        ("AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:0A", 0),     # Not sequential
    ])
    def test_dampener_sequential_mac(self, mac1, mac2, points):
        from rules.eval_rogue import _dampener_sequential_mac
        pts, reason = _dampener_sequential_mac(mac1, mac2)
        assert pts == points

    def test_dampener_both_established(self, make_dev):
        from rules.eval_rogue import _dampener_both_established
        now = time.time()

        # Established (600s+ old)
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:FF"] = make_dev(first_seen=now - 700)
            state.device_history["BB:CC:DD:EE:FF:00"] = make_dev(first_seen=now - 700)
        pts, reason = _dampener_both_established("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")
        assert pts == -15

        # Recent
        state.device_history.clear()
        with state.lock:
            state.device_history["AA:BB:CC:DD:EE:FF"] = make_dev(first_seen=now - 30)
            state.device_history["BB:CC:DD:EE:FF:00"] = make_dev(first_seen=now - 30)
        pts, reason = _dampener_both_established("AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00")
        assert pts == 0

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    @pytest.mark.parametrize("authorized,expected_points", [(True, -10), (False, 0)])
    def test_dampener_authorized_sibling(self, mock_auth, authorized, expected_points):
        from rules.eval_rogue import _dampener_authorized_sibling
        mock_auth.return_value = authorized
        pts, reason = _dampener_authorized_sibling("BB:CC:DD:EE:FF:00")
        assert pts == expected_points


class TestEvilTwinDetection:
    """Test evil twin detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_evil_twin_authorized_suppressed(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_evil_twin
        mock_auth.return_value = True
        bssid = "AA:BB:CC:DD:EE:FF"

        with state.lock:
            state.authorized_devices.add(bssid)

        triggered, msg = _eval_evil_twin(bssid, make_dev(), {"ssid": "Test", "security": "WPA2"})
        assert not triggered and msg == ""

    def test_eval_evil_twin_hidden_ssid_suppressed(self, make_dev):
        from rules.eval_rogue import _eval_evil_twin
        for ssid in ("", "<hidden>", "<HIDDEN>"):
            triggered, msg = _eval_evil_twin("AA:BB:CC:DD:EE:FF", make_dev(), {"ssid": ssid, "security": "WPA2"})
            assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_evil_twin_no_peers(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_evil_twin
        mock_auth.return_value = False
        with state.lock:
            state.ssid_bssid_map["Solo"] = {("AA:BB:CC:DD:EE:FF", "WPA2")}
        triggered, msg = _eval_evil_twin("AA:BB:CC:DD:EE:FF", make_dev(), {"ssid": "Solo", "security": "WPA2"})
        assert not triggered


class TestKarmaAttackDetection:
    """Test Karma/MANA attack detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    @pytest.mark.parametrize("num_ssids,authorized,should_trigger", [
        (10, False, False),   # Below threshold
        (25, False, True),    # Above threshold (>20)
        (25, True, False),    # Authorized suppression
    ])
    def test_eval_karma_attack(self, mock_auth, num_ssids, authorized, should_trigger, make_dev):
        from rules.eval_rogue import _eval_karma_attack
        mock_auth.return_value = authorized

        dev = make_dev(ssids_probed={f"SSID{i}" for i in range(num_ssids)})
        triggered, msg = _eval_karma_attack("AA:BB:CC:DD:EE:FF", dev, {})

        assert triggered == should_trigger
        if should_trigger:
            assert "responding" in msg.lower()

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_karma_attack_no_device(self, mock_auth):
        from rules.eval_rogue import _eval_karma_attack
        mock_auth.return_value = False
        triggered, msg = _eval_karma_attack("AA:BB:CC:DD:EE:FF", None, {})
        assert not triggered


class TestHiddenSSIDDetection:
    """Test hidden SSID cluster detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_authorized_suppressed(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_hidden_ssid
        mock_auth.return_value = True
        triggered, msg = _eval_hidden_ssid("AA:BB:CC:DD:EE:FF", make_dev(), {"ssid": "<hidden>"})
        assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_visible_suppressed(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_hidden_ssid
        mock_auth.return_value = False
        triggered, msg = _eval_hidden_ssid("AA:BB:CC:DD:EE:FF", make_dev(), {"ssid": "Visible"})
        assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_insufficient_history(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_hidden_ssid
        mock_auth.return_value = False
        dev = make_dev(signal_history=[-50, -55])
        triggered, msg = _eval_hidden_ssid("AA:BB:CC:DD:EE:FF", dev, {"ssid": "<hidden>"})
        assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_cluster_mesh_vendor_suppressed(self, mock_auth, make_dev):
        """Known mesh vendor OUI (eero) cluster should NOT alert — legitimate mesh backhaul."""
        from rules.eval_rogue import _eval_hidden_ssid
        mock_auth.return_value = False

        now = time.time()
        bssid1 = "00:18:01:DD:EE:00"  # eero OUI
        with state.lock:
            state.hidden_ssid_map[bssid1] = "<hidden>"
            for i in range(1, 10):
                bssid = f"00:18:01:DD:EE:{i:02X}"  # All eero OUI
                state.hidden_ssid_map[bssid] = "<hidden>"
                state.device_history[bssid] = make_dev(first_seen=now - 5 - i, signal_history=[-50 - i] * 5)

        triggered, msg = _eval_hidden_ssid(bssid1, make_dev(), {"ssid": "<hidden>"})
        assert not triggered  # Mesh vendor cluster = no alert

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_hidden_ssid_cluster_multi_vendor(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_hidden_ssid
        mock_auth.return_value = False

        now = time.time()
        bssid1 = "AA:BB:CC:DD:EE:00"
        with state.lock:
            state.hidden_ssid_map[bssid1] = "<hidden>"
            # Need 12+ neighbors to exceed cluster_min threshold
            for v_idx, vendor in enumerate(["DD:EE:FF", "11:22:33", "44:55:66"]):
                for i in range(5):
                    bssid = f"{vendor}:{v_idx:02X}{i:02X}:{i:02X}"
                    state.hidden_ssid_map[bssid] = "<hidden>"
                    state.device_history[bssid] = make_dev(first_seen=now - 30 + i)

        triggered, msg = _eval_hidden_ssid(bssid1, make_dev(), {"ssid": "<hidden>"})
        assert triggered and "proximity" in msg


class TestSharedProbeSSIDDetection:
    """Test shared probe SSID detection."""

    def test_eval_shared_probe_ssid_no_probes(self, make_dev):
        from rules.eval_rogue import _eval_shared_probe_ssid
        triggered, msg = _eval_shared_probe_ssid("AA:BB:CC:DD:EE:FF", make_dev(), {})
        assert not triggered

    def test_eval_shared_probe_ssid_below_threshold(self, make_dev):
        from rules.eval_rogue import _eval_shared_probe_ssid
        with state.lock:
            state.probe_tracker["AA:BB:CC:DD:EE:FF"] = {"MeshNet"}
            state.shared_probe_ssids["MeshNet"] = {"DEV1", "DEV2"}
            state.ssid_bssid_map["MeshNet"] = set()

        triggered, msg = _eval_shared_probe_ssid("AA:BB:CC:DD:EE:FF", make_dev(), {})
        assert not triggered

    def test_eval_shared_probe_ssid_already_broadcast(self, make_dev):
        from rules.eval_rogue import _eval_shared_probe_ssid
        with state.lock:
            state.probe_tracker["AA:BB:CC:DD:EE:FF"] = {"KnownSSID"}
            state.shared_probe_ssids["KnownSSID"] = {"DEV1", "DEV2", "DEV3"}
            state.ssid_bssid_map["KnownSSID"] = {("AP1", "WPA2")}

        triggered, msg = _eval_shared_probe_ssid("AA:BB:CC:DD:EE:FF", make_dev(), {})
        assert not triggered

    def test_eval_shared_probe_ssid_triggers(self, make_dev):
        from rules.eval_rogue import _eval_shared_probe_ssid
        with state.lock:
            state.probe_tracker["AA:BB:CC:DD:EE:FF"] = {"MeshBackhaul"}
            state.shared_probe_ssids["MeshBackhaul"] = {f"DEV{i}" for i in range(5)}
            state.ssid_bssid_map["MeshBackhaul"] = set()

        triggered, msg = _eval_shared_probe_ssid("AA:BB:CC:DD:EE:FF", make_dev(), {})
        assert triggered and "mesh" in msg.lower()


class TestBeaconHashChangeDetection:
    """Test beacon IE structure change detection."""

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_authorized_suppressed(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_beacon_hash_change
        mock_auth.return_value = True
        triggered, msg = _eval_beacon_hash_change("AA:BB:CC:DD:EE:FF", make_dev(), {"beacon_ie_ids": "ie_set_1"})
        assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_no_ie_data(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_beacon_hash_change
        mock_auth.return_value = False
        triggered, msg = _eval_beacon_hash_change("AA:BB:CC:DD:EE:FF", make_dev(), {"beacon_ie_ids": ""})
        assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_baseline_init(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_beacon_hash_change
        mock_auth.return_value = False
        bssid = "AA:BB:CC:DD:EE:FF"

        triggered, msg = _eval_beacon_hash_change(bssid, make_dev(), {"beacon_ie_ids": "ie_set_1"})
        assert not triggered

        with state.lock:
            assert state.beacon_hash_baseline.get(bssid) == "ie_set_1"

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_stable(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_beacon_hash_change
        mock_auth.return_value = False
        bssid = "AA:BB:CC:DD:EE:FF"

        with state.lock:
            state.beacon_hash_baseline[bssid] = "ie_set_1"

        triggered, msg = _eval_beacon_hash_change(bssid, make_dev(), {"beacon_ie_ids": "ie_set_1"})
        assert not triggered

    @patch('rules.eval_rogue.is_authorized_or_mesh_sibling')
    def test_eval_beacon_hash_change_multiple_changes_trigger(self, mock_auth, make_dev):
        from rules.eval_rogue import _eval_beacon_hash_change
        mock_auth.return_value = False
        bssid = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        with state.lock:
            state.beacon_hash_baseline[bssid] = "ie_set_1"
            from collections import deque
            history = deque(maxlen=50)
            history.extend([
                (now - 10, "ie_set_1"),
                (now - 5, "ie_set_2"),
                (now - 2, "ie_set_3"),
            ])
            state._beacon_hash_history[bssid] = history

        triggered, msg = _eval_beacon_hash_change(bssid, make_dev(), {"beacon_ie_ids": "ie_set_4"})
        assert triggered and "unstable" in msg


class TestEdgeCases:
    """Test edge cases and integration."""

    def test_empty_state(self, make_dev):
        from rules.eval_rogue import _eval_evil_twin
        triggered, msg = _eval_evil_twin("AA:BB:CC:DD:EE:FF", make_dev(), {"ssid": "Test", "security": "WPA2"})
        assert not triggered

    def test_malformed_mac_addresses(self):
        from rules.eval_rogue import _is_sequential_mac
        for mac in ["", "12:34", "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ", "AA-BB-CC-DD-EE-FF"]:
            assert not _is_sequential_mac(mac, "AA:BB:CC:DD:EE:FF")

    def test_missing_ctx_fields(self, make_dev):
        from rules.eval_rogue import _eval_evil_twin
        triggered, msg = _eval_evil_twin("AA:BB:CC:DD:EE:FF", make_dev(), {})
        assert not triggered

    def test_concurrent_state_access(self):
        from rules.eval_rogue import _sig_beacon_ie_structure
        bssid1, bssid2 = "AA:BB:CC:DD:EE:FF", "BB:CC:DD:EE:FF:00"

        with state.lock:
            state.beacon_hash_baseline[bssid1] = "ie_1"
            state.beacon_hash_baseline[bssid2] = "ie_2"

        pts, reason = _sig_beacon_ie_structure(bssid1, bssid2)
        assert pts == 35


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
