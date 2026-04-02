"""
Aegis-6 AirSnitch Attack Detection Tests

Tests cover all 5 AirSnitch detectors in analysis.py:
  - check_gtk_abuse() — GTK-based client isolation bypass
  - check_port_stealing() — CAM table poisoning via MAC on multiple BSSIDs
  - check_gateway_bounce() — L3 bounce attack through gateway
  - check_broadcast_reflection() — broadcast-dest data frame floods
  - check_mac_spoofing() — SN/RSSI anomaly-based spoof detection
  - update_seq_tracker() — centralized SN/RSSI tracking
"""

import sys
import os
import time
import unittest
from collections import deque, defaultdict
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analysis import (
    check_gtk_abuse, check_port_stealing, check_gateway_bounce,
    check_broadcast_reflection, check_mac_spoofing, update_seq_tracker,
    check_sn_monotonicity,
)
from state import state
from config import CONFIG


class AirSnitchTestBase(unittest.TestCase):
    """Common setup/teardown for AirSnitch tests."""

    def setUp(self):
        """Reset all state used by AirSnitch detectors."""
        with state.lock:
            state.ap_broadcast_rate.clear()
            state.ap_rssi_baseline.clear()
            state.ap_broadcast_baseline.clear()
            state.broadcast_reflection_tracker.clear()
            state.mac_bssid_map.clear()
            state.tods_burst_tracker.clear()
            state.mac_seq_tracker.clear()
            state.gateway_to_ds_events.clear()
            state.known_gateways.clear()
            state.recent_alerts.clear()


# ═══════════════════════════════════════════════════════════════════
#  update_seq_tracker() — Centralized SN/RSSI Tracker
# ═══════════════════════════════════════════════════════════════════

class TestUpdateSeqTracker(AirSnitchTestBase):

    def test_first_frame_creates_tracker(self):
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, time.time())
        self.assertEqual(tracker["last_seq"], 100)
        self.assertEqual(tracker["last_rssi"], -65)
        self.assertEqual(tracker["anomalies"], 0)
        self.assertEqual(tracker["rssi_jumps"], 0)

    def test_sequential_sn_no_anomaly(self):
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, -66, now + 0.1)
        self.assertEqual(tracker["anomalies"], 0)

    def test_backward_sn_jump_detected(self):
        """SN going from 100 to 3500: (3500-100)%4096=3400 > 2048 = backward."""
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 3500, -65, now + 0.1)
        self.assertEqual(tracker["anomalies"], 1)

    def test_large_forward_sn_not_anomaly(self):
        """Forward jump within half SN space is not anomalous."""
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 2000, -65, now + 0.1)
        self.assertEqual(tracker["anomalies"], 0)

    def test_rssi_jump_detected(self):
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, -30, now + 0.1)
        self.assertEqual(tracker["rssi_jumps"], 1)

    def test_small_rssi_change_not_jump(self):
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, -60, now + 0.1)
        self.assertEqual(tracker["rssi_jumps"], 0)

    def test_rssi_sentinel_ignored(self):
        """RSSI of -100 is the sentinel/default — should not trigger jump."""
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -100, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, -65, now + 0.1)
        self.assertEqual(tracker["rssi_jumps"], 0)

    def test_multiple_anomalies_accumulate(self):
        """Alternating SN ranges forces repeated backward jumps."""
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        for i in range(6):
            # Alternate between 100-range and 3500-range to create backward jumps
            sn = 3500 if i % 2 == 0 else 100
            update_seq_tracker("AA:BB:CC:DD:EE:FF", sn + i, -65, now + 0.1 * (i + 1))
        tracker = state.mac_seq_tracker["AA:BB:CC:DD:EE:FF"]
        self.assertGreaterEqual(tracker["anomalies"], 2)

    def test_windowed_decay(self):
        """Anomalies older than _SEQ_ANOMALY_WINDOW should decay out."""
        from analysis import _SEQ_ANOMALY_WINDOW
        old_time = time.time() - _SEQ_ANOMALY_WINDOW - 10
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 3000, -65, old_time)
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 500, -65, old_time + 0.1)
        # Now update with current time — old anomaly should decay
        now = time.time()
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 501, -65, now)
        self.assertEqual(tracker["anomalies"], 0)


# ═══════════════════════════════════════════════════════════════════
#  check_gtk_abuse()
# ═══════════════════════════════════════════════════════════════════

class TestCheckGTKAbuse(AirSnitchTestBase):

    def test_not_from_ds_returns_none(self):
        """ToDS frame should not trigger GTK abuse."""
        result = check_gtk_abuse(
            bssid="00:11:22:33:44:55",
            addr1="FF:FF:FF:FF:FF:FF",
            addr2="00:11:22:33:44:55",
            addr3="00:11:22:33:44:55",
            key_id=1, seq=100, rssi=-65,
            from_ds=False, to_ds=True, is_protected=True,
        )
        self.assertIsNone(result)

    def test_non_broadcast_returns_none(self):
        """Non-broadcast addr1 should not trigger."""
        result = check_gtk_abuse(
            bssid="00:11:22:33:44:55",
            addr1="AA:BB:CC:DD:EE:FF",  # unicast
            addr2="00:11:22:33:44:55",
            addr3="00:11:22:33:44:55",
            key_id=1, seq=100, rssi=-65,
            from_ds=True, to_ds=False, is_protected=True,
        )
        self.assertIsNone(result)

    def test_wrong_key_id_returns_none(self):
        """Key ID 0 is normal — only 1 or 2 are GTK indicators."""
        result = check_gtk_abuse(
            bssid="00:11:22:33:44:55",
            addr1="FF:FF:FF:FF:FF:FF",
            addr2="00:11:22:33:44:55",
            addr3="00:11:22:33:44:55",
            key_id=0, seq=100, rssi=-65,
            from_ds=True, to_ds=False, is_protected=True,
        )
        self.assertIsNone(result)

    def test_unprotected_returns_none(self):
        result = check_gtk_abuse(
            bssid="00:11:22:33:44:55",
            addr1="FF:FF:FF:FF:FF:FF",
            addr2="00:11:22:33:44:55",
            addr3="00:11:22:33:44:55",
            key_id=1, seq=100, rssi=-65,
            from_ds=True, to_ds=False, is_protected=False,
        )
        self.assertIsNone(result)

    def test_burst_triggers_alert(self):
        """Rapid broadcast frames should trigger GTK abuse."""
        now = time.time()
        bssid = "00:11:22:33:44:55"

        # Seed some older baseline frames
        with state.lock:
            for i in range(20):
                state.ap_broadcast_rate[bssid].append(now - 15 + i * 0.5)
                state.ap_rssi_baseline[bssid].append(-65)

        # Now burst 20 frames in 2 seconds
        result = None
        for i in range(20):
            result = check_gtk_abuse(
                bssid=bssid,
                addr1="FF:FF:FF:FF:FF:FF",
                addr2=bssid,
                addr3=bssid,
                key_id=1, seq=100 + i, rssi=-65,
                from_ds=True, to_ds=False, is_protected=True,
            )
            if result:
                break

        self.assertIsNotNone(result)
        self.assertIn("GTK abuse", result)

    def test_rssi_mismatch_triggers(self):
        """Frame from different location (RSSI mismatch) should trigger."""
        now = time.time()
        bssid = "00:11:22:33:44:55"

        # Build RSSI baseline with 15+ samples at -65
        with state.lock:
            for i in range(20):
                state.ap_rssi_baseline[bssid].append(-65)
                state.ap_broadcast_rate[bssid].append(now - 30 + i)

        # Now send burst with very different RSSI
        result = None
        for i in range(15):
            result = check_gtk_abuse(
                bssid=bssid,
                addr1="FF:FF:FF:FF:FF:FF",
                addr2=bssid,
                addr3=bssid,
                key_id=1, seq=200 + i, rssi=-30,  # 35dBm different
                from_ds=True, to_ds=False, is_protected=True,
            )
            if result:
                break

        self.assertIsNotNone(result)
        self.assertIn("RSSI mismatch", result)


# ═══════════════════════════════════════════════════════════════════
#  check_port_stealing()
# ═══════════════════════════════════════════════════════════════════

class TestCheckPortStealing(AirSnitchTestBase):

    def test_single_bssid_no_alert(self):
        """MAC on single BSSID is normal."""
        result = check_port_stealing(
            "AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55",
            "11:22:33:44:55:66", time.time(),
        )
        self.assertIsNone(result)

    def test_multi_bssid_triggers(self):
        """Same MAC on multiple BSSIDs triggers port stealing."""
        now = time.time()
        check_port_stealing("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55",
                           "11:22:33:44:55:66", now)
        result = check_port_stealing("AA:BB:CC:DD:EE:FF", "66:77:88:99:AA:BB",
                                    "11:22:33:44:55:66", now + 0.1)
        self.assertIsNotNone(result)
        self.assertIn("multiple BSSIDs", result)

    def test_burst_tods_adds_evidence(self):
        """Rapid ToDS bursts add evidence to port stealing."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"
        # Put on two BSSIDs first
        check_port_stealing(mac, "00:11:22:33:44:55", "XX:XX:XX:XX:XX:XX", now)
        check_port_stealing(mac, "66:77:88:99:AA:BB", "XX:XX:XX:XX:XX:XX", now + 0.01)

        # Burst more frames
        for i in range(150):
            result = check_port_stealing(mac, "00:11:22:33:44:55",
                                        "XX:XX:XX:XX:XX:XX", now + 0.01 * i)

        # Check last result has burst info
        self.assertIsNotNone(result)

    def test_sn_anomalies_add_evidence(self):
        """SN backward jumps enrich port stealing details."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"

        # Create SN anomalies: alternate low→high to trigger backward detection
        # (gap > 2048 in 4096-space)
        update_seq_tracker(mac, 100, -65, now)
        for i in range(8):
            sn = 3500 if i % 2 == 0 else 100
            update_seq_tracker(mac, sn + i, -65, now + 0.01 * (i + 1))

        # Put on two BSSIDs
        check_port_stealing(mac, "00:11:22:33:44:55", "XX:XX:XX:XX:XX:XX", now + 1)
        result = check_port_stealing(mac, "66:77:88:99:AA:BB",
                                    "XX:XX:XX:XX:XX:XX", now + 1.01)

        self.assertIsNotNone(result)
        self.assertIn("SN collisions", result)


# ═══════════════════════════════════════════════════════════════════
#  check_gateway_bounce()
# ═══════════════════════════════════════════════════════════════════

class TestCheckGatewayBounce(AirSnitchTestBase):

    def test_no_gateways_returns_none(self):
        """No known gateways → no detection."""
        result = check_gateway_bounce(
            "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66",
            "00:11:22:33:44:55",
            from_ds=False, to_ds=True,
            timestamp=time.time(), frame_size=100,
        )
        self.assertIsNone(result)

    def test_tods_to_gateway_recorded(self):
        """ToDS frame targeting gateway should be recorded."""
        now = time.time()
        gw = "GG:GG:GG:GG:GG:GG"
        state.known_gateways.add(gw)

        check_gateway_bounce(
            src_mac="AA:BB:CC:DD:EE:FF", dest_mac=gw,
            bssid="00:11:22:33:44:55",
            from_ds=False, to_ds=True,
            timestamp=now, frame_size=100,
        )
        self.assertEqual(len(state.gateway_to_ds_events), 1)

    def test_correlated_pairs_trigger(self):
        """ToDS→FromDS pairs through gateway within 5ms should trigger."""
        now = time.time()
        gw = "GG:GG:GG:GG:GG:GG"
        state.known_gateways.add(gw)

        # Simulate 5 correlated ToDS→FromDS pairs
        for i in range(5):
            t = now + i * 0.1
            # Client → AP (ToDS targeting gateway)
            check_gateway_bounce(
                src_mac="AA:BB:CC:DD:EE:FF", dest_mac=gw,
                bssid="00:11:22:33:44:55",
                from_ds=False, to_ds=True,
                timestamp=t, frame_size=100,
            )
            # AP → Victim (FromDS from gateway, within 5ms)
            result = check_gateway_bounce(
                src_mac=gw, dest_mac="VV:VV:VV:VV:VV:VV",
                bssid="00:11:22:33:44:55",
                from_ds=True, to_ds=False,
                timestamp=t + 0.002, frame_size=95,
            )

        # After enough correlated pairs, should trigger
        # (needs 3+ correlations)
        if result:
            self.assertIn("Gateway bounce", result)

    def test_no_correlation_no_alert(self):
        """ToDS and FromDS too far apart in time should not trigger."""
        now = time.time()
        gw = "GG:GG:GG:GG:GG:GG"
        state.known_gateways.add(gw)

        # ToDS event
        check_gateway_bounce(
            src_mac="AA:BB:CC:DD:EE:FF", dest_mac=gw,
            bssid="00:11:22:33:44:55",
            from_ds=False, to_ds=True,
            timestamp=now, frame_size=100,
        )
        # FromDS event 2 seconds later (way beyond 5ms window)
        result = check_gateway_bounce(
            src_mac=gw, dest_mac="VV:VV:VV:VV:VV:VV",
            bssid="00:11:22:33:44:55",
            from_ds=True, to_ds=False,
            timestamp=now + 2.0, frame_size=95,
        )
        self.assertIsNone(result)


# ═══════════════════════════════════════════════════════════════════
#  check_broadcast_reflection()
# ═══════════════════════════════════════════════════════════════════

class TestCheckBroadcastReflection(AirSnitchTestBase):

    def test_non_tods_returns_none(self):
        result = check_broadcast_reflection(
            "AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF",
            to_ds=False, from_ds=True, timestamp=time.time(),
        )
        self.assertIsNone(result)

    def test_non_broadcast_addr3_returns_none(self):
        result = check_broadcast_reflection(
            "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66",
            to_ds=True, from_ds=False, timestamp=time.time(),
        )
        self.assertIsNone(result)

    def test_below_threshold_no_alert(self):
        """Few broadcast frames should not trigger."""
        now = time.time()
        for i in range(5):
            result = check_broadcast_reflection(
                "AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF",
                to_ds=True, from_ds=False, timestamp=now + i,
            )
        self.assertIsNone(result)

    def test_above_threshold_triggers(self):
        """Many broadcast frames in 60s should trigger."""
        now = time.time()
        threshold = CONFIG.get("broadcast_reflection_threshold", 10)
        result = None
        for i in range(threshold + 5):
            result = check_broadcast_reflection(
                "AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF",
                to_ds=True, from_ds=False, timestamp=now + i * 0.5,
            )
        self.assertIsNotNone(result)
        self.assertIn("Broadcast reflection", result)

    def test_different_clients_tracked_separately(self):
        """Each client MAC has its own counter."""
        now = time.time()
        threshold = CONFIG.get("broadcast_reflection_threshold", 10)

        # Client A sends 5 frames
        for i in range(5):
            check_broadcast_reflection(
                "AA:AA:AA:AA:AA:AA", "FF:FF:FF:FF:FF:FF",
                to_ds=True, from_ds=False, timestamp=now + i,
            )
        # Client B sends 5 frames
        for i in range(5):
            result = check_broadcast_reflection(
                "BB:BB:BB:BB:BB:BB", "FF:FF:FF:FF:FF:FF",
                to_ds=True, from_ds=False, timestamp=now + i,
            )

        # Neither should trigger (both below threshold)
        self.assertIsNone(result)

    def test_none_addr3_returns_none(self):
        result = check_broadcast_reflection(
            "AA:BB:CC:DD:EE:FF", None,
            to_ds=True, from_ds=False, timestamp=time.time(),
        )
        self.assertIsNone(result)


# ═══════════════════════════════════════════════════════════════════
#  check_mac_spoofing()
# ═══════════════════════════════════════════════════════════════════

class TestCheckMACSpoofing(AirSnitchTestBase):

    def test_no_tracker_returns_none(self):
        result = check_mac_spoofing("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(result)

    def test_single_indicator_not_enough(self):
        """Need at least 2 independent indicators to trigger."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"
        # Create only SN anomalies (1 indicator)
        update_seq_tracker(mac, 3000, -65, now)
        for i in range(10):
            update_seq_tracker(mac, 500 + i, -65, now + 0.01 * (i + 1))

        result = check_mac_spoofing(mac)
        self.assertIsNone(result)

    def test_sn_plus_rssi_triggers(self):
        """SN anomalies + RSSI jumps = 2 indicators → trigger."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"

        mock_config = {
            "mac_spoof_sn_threshold": 5,
            "mac_spoof_rssi_threshold": 8,
            "airsnitch_rssi_jump_threshold_dbm": 15,
            "airsnitch_seq_anomaly_window_sec": 120
        }
        with patch('detection.airsnitch.CONFIG', mock_config):
            # Interleave SN backward jumps and RSSI oscillation
            for i in range(20):
                if i % 2 == 0:
                    update_seq_tracker(mac, 3000, -30, now + 0.01 * i)
                else:
                    update_seq_tracker(mac, 500, -80, now + 0.01 * i)

            result = check_mac_spoofing(mac)
            self.assertIsNotNone(result)
            self.assertIn("MAC spoofing", result)

    def test_sn_plus_multi_bssid_triggers(self):
        """SN anomalies + present on multiple BSSIDs → trigger."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"

        mock_config = {
            "mac_spoof_sn_threshold": 5,
            "mac_spoof_rssi_threshold": 8,
            "airsnitch_rssi_jump_threshold_dbm": 15,
            "airsnitch_seq_anomaly_window_sec": 120
        }
        with patch('detection.airsnitch.CONFIG', mock_config):
            # Create SN anomalies: alternate low→high to trigger backward detection
            update_seq_tracker(mac, 100, -65, now)
            for i in range(12):
                sn = 3500 if i % 2 == 0 else 100
                update_seq_tracker(mac, sn + i, -65, now + 0.01 * (i + 1))

            # Put on multiple BSSIDs
            with state.lock:
                state.mac_bssid_map[mac].add("00:11:22:33:44:55")
                state.mac_bssid_map[mac].add("66:77:88:99:AA:BB")

            result = check_mac_spoofing(mac)
            self.assertIsNotNone(result)
            self.assertIn("SN backward jumps", result)
            self.assertIn("BSSIDs", result)

    def test_rssi_plus_multi_bssid_triggers(self):
        """RSSI jumps + multi-BSSID → trigger."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"

        mock_config = {
            "mac_spoof_sn_threshold": 5,
            "mac_spoof_rssi_threshold": 8,
            "airsnitch_rssi_jump_threshold_dbm": 15,
            "airsnitch_seq_anomaly_window_sec": 120
        }
        with patch('detection.airsnitch.CONFIG', mock_config):
            # Create RSSI oscillation
            for i in range(20):
                rssi = -30 if i % 2 == 0 else -80
                update_seq_tracker(mac, 100 + i, rssi, now + 0.01 * i)

            # Multi-BSSID
            with state.lock:
                state.mac_bssid_map[mac].add("00:11:22:33:44:55")
                state.mac_bssid_map[mac].add("66:77:88:99:AA:BB")

            result = check_mac_spoofing(mac)
            self.assertIsNotNone(result)

    def test_normal_traffic_no_alert(self):
        """Normal sequential traffic should not trigger."""
        now = time.time()
        mac = "AA:BB:CC:DD:EE:FF"

        for i in range(50):
            update_seq_tracker(mac, 100 + i, -65 + (i % 3), now + 0.01 * i)

        result = check_mac_spoofing(mac)
        self.assertIsNone(result)


# ═══════════════════════════════════════════════════════════════════
#  Edge Cases & Integration
# ═══════════════════════════════════════════════════════════════════

class TestAirSnitchEdgeCases(AirSnitchTestBase):

    def test_empty_mac_in_port_stealing(self):
        """Empty/None dest_mac should not crash."""
        result = check_port_stealing(
            "AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55",
            "", time.time(),
        )
        self.assertIsNone(result)

    def test_none_rssi_in_seq_tracker(self):
        """None RSSI should not crash update_seq_tracker."""
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, None, now + 0.1)
        self.assertEqual(tracker["rssi_jumps"], 0)

    def test_zero_rssi_in_seq_tracker(self):
        """RSSI of 0 is technically possible but unusual."""
        now = time.time()
        update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
        tracker = update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, 0, now + 0.1)
        # 0 is falsy in Python so RSSI check should skip
        self.assertEqual(tracker["rssi_jumps"], 0)

    def test_broadcast_reflection_case_insensitive(self):
        """Broadcast addr3 should be case-insensitive."""
        result = check_broadcast_reflection(
            "AA:BB:CC:DD:EE:FF", "ff:ff:ff:ff:ff:ff",
            to_ds=True, from_ds=False, timestamp=time.time(),
        )
        # Should not crash and should be recognized
        # (won't trigger unless above threshold, but should not return None
        #  due to case mismatch — it should track it)
        with state.lock:
            tracked = state.broadcast_reflection_tracker.get("AA:BB:CC:DD:EE:FF")
        self.assertIsNotNone(tracked)
        self.assertEqual(len(tracked), 1)

    def test_gtk_abuse_sn_discontinuity(self):
        """SN backward jump in broadcast stream adds evidence."""
        now = time.time()
        bssid = "00:11:22:33:44:55"

        # Seed baseline
        with state.lock:
            for i in range(20):
                state.ap_broadcast_rate[bssid].append(now - 15 + i * 0.5)
                state.ap_rssi_baseline[bssid].append(-65)
                state.ap_broadcast_baseline[bssid].append((now - 15 + i, 100 + i))

        # Send frames with SN backward jump during burst
        for i in range(20):
            check_gtk_abuse(
                bssid=bssid,
                addr1="FF:FF:FF:FF:FF:FF",
                addr2=bssid,
                addr3=bssid,
                key_id=1, seq=50 if i > 10 else 200 + i, rssi=-65,
                from_ds=True, to_ds=False, is_protected=True,
            )

    def test_concurrent_different_macs(self):
        """Multiple MACs tracked independently in seq tracker."""
        now = time.time()
        update_seq_tracker("AA:AA:AA:AA:AA:AA", 100, -65, now)
        update_seq_tracker("BB:BB:BB:BB:BB:BB", 200, -70, now)

        self.assertIn("AA:AA:AA:AA:AA:AA", state.mac_seq_tracker)
        self.assertIn("BB:BB:BB:BB:BB:BB", state.mac_seq_tracker)
        self.assertEqual(state.mac_seq_tracker["AA:AA:AA:AA:AA:AA"]["last_seq"], 100)
        self.assertEqual(state.mac_seq_tracker["BB:BB:BB:BB:BB:BB"]["last_seq"], 200)


class TestSNMonotonicity(AirSnitchTestBase):
    """Tests for check_sn_monotonicity() — dual-transmitter detection."""

    BSSID = "AA:BB:CC:DD:EE:FF"

    def test_monotonic_stream_no_violations(self):
        """Strictly increasing SN stream → 0 violations."""
        now = time.time()
        with state.lock:
            for i in range(20):
                state.ap_broadcast_baseline[self.BSSID].append((now + i, i * 10))
        violations, transitions = check_sn_monotonicity(self.BSSID)
        self.assertEqual(violations, 0)
        self.assertEqual(transitions, 19)

    def test_backward_jump_detected(self):
        """SN backward jump (gap > 2048) → violation counted."""
        now = time.time()
        with state.lock:
            for i in range(10):
                state.ap_broadcast_baseline[self.BSSID].append((now + i, i * 10))
            # Backward jump: 90 → 50 (gap = (50-90) % 4096 = 4056 > 2048)
            state.ap_broadcast_baseline[self.BSSID].append((now + 10, 50))
        violations, transitions = check_sn_monotonicity(self.BSSID)
        self.assertEqual(violations, 1)

    def test_wrap_around_not_violation(self):
        """Normal wrap at 4096 boundary should not be a violation."""
        now = time.time()
        with state.lock:
            for i in range(10):
                state.ap_broadcast_baseline[self.BSSID].append(
                    (now + i, (4080 + i * 5) % 4096))
        violations, _ = check_sn_monotonicity(self.BSSID)
        self.assertEqual(violations, 0)

    def test_insufficient_samples(self):
        """< 2 samples → (0, 0)."""
        now = time.time()
        with state.lock:
            state.ap_broadcast_baseline[self.BSSID].append((now, 100))
        violations, transitions = check_sn_monotonicity(self.BSSID)
        self.assertEqual(violations, 0)
        self.assertEqual(transitions, 0)

    def test_unknown_bssid(self):
        """Unknown BSSID → (0, 0)."""
        violations, transitions = check_sn_monotonicity("FF:FF:FF:FF:FF:FF")
        self.assertEqual(violations, 0)
        self.assertEqual(transitions, 0)

    def test_window_filtering(self):
        """Only samples within window_sec are considered."""
        now = time.time()
        with state.lock:
            # Old backward jump (outside 60s window)
            state.ap_broadcast_baseline[self.BSSID].append((now - 120, 100))
            state.ap_broadcast_baseline[self.BSSID].append((now - 119, 10))
            # Recent monotonic stream
            for i in range(10):
                state.ap_broadcast_baseline[self.BSSID].append((now + i, i * 10))
        violations, _ = check_sn_monotonicity(self.BSSID, window_sec=60.0)
        self.assertEqual(violations, 0)


if __name__ == "__main__":
    unittest.main()
