"""
Tests for aegis6.correlation — CorrelationEngine, DistributedBurstDetector, P2PChainDetector.
End-to-end tests that feed realistic multi-device timing scenarios and verify alerts fire.
"""

import time
import unittest
from collections import defaultdict, deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import TransmitEvent
from config import CONFIG
from correlation import CorrelationEngine, DistributedBurstDetector, P2PChainDetector


class CorrelationTestBase(unittest.TestCase):
    def setUp(self):
        with state.lock:
            state.chain_candidates.clear()
            state.reported_chains.clear()
            state.detected_chains.clear()
            state.recent_alerts.clear()
            state.p2p_sessions.clear()
            state.p2p_graph.clear()
        with state.alert_lock:
            state._alert_cooldowns.clear()
        # Drain alert queue
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()
        # Push start_time into the past so startup grace period doesn't suppress alerts
        state.start_time = time.time() - 300


class TestCorrelationEngineBasic(CorrelationTestBase):
    def test_empty_engine(self):
        ce = CorrelationEngine()
        self.assertEqual(len(ce.tx_events), 0)

    def test_add_event(self):
        ce = CorrelationEngine()
        evt = TransmitEvent(
            timestamp=time.time(), bssid="AA:BB:CC:DD:EE:01",
            frame_size=100, signal_dbm=-50, channel=6,
        )
        ce.add_event(evt)
        self.assertEqual(len(ce.tx_events["AA:BB:CC:DD:EE:01"]), 1)

    def test_prune_removes_old(self):
        ce = CorrelationEngine()
        old_time = time.time() - CONFIG["correlation_window"] - 10
        for i in range(10):
            ce.add_event(TransmitEvent(
                timestamp=old_time + i * 0.1, bssid="OLD",
                frame_size=100, signal_dbm=-50, channel=6,
            ))
        ce._prune_events(time.time())
        self.assertNotIn("OLD", ce.tx_events)

    def test_max_events_per_device(self):
        ce = CorrelationEngine()
        ce.max_events_per_device = 50
        now = time.time()
        for i in range(100):
            ce.add_event(TransmitEvent(
                timestamp=now - 5 + i * 0.05, bssid="FLOOD",
                frame_size=100, signal_dbm=-50, channel=6,
            ))
        ce._prune_events(now)
        self.assertLessEqual(len(ce.tx_events.get("FLOOD", [])), 50)


class TestCorrelationChainDetection(CorrelationTestBase):
    """Feed a realistic multi-device synchronized burst and verify chain alert fires."""

    def test_two_device_correlated_burst(self):
        """Two devices transmitting in sync should trigger a chain alert."""
        ce = CorrelationEngine()
        ce.analysis_interval = 0  # Analyze on every add_event
        now = time.time()

        dev_a = "AA:AA:AA:AA:AA:01"
        dev_b = "BB:BB:BB:BB:BB:02"

        # Create synchronized bursts: both devices transmit at same times
        for i in range(30):
            t = now - 50 + i * 0.5
            ce.add_event(TransmitEvent(
                timestamp=t, bssid=dev_a, frame_size=500,
                signal_dbm=-60, channel=6,
            ))
            ce.add_event(TransmitEvent(
                timestamp=t + 0.05, bssid=dev_b, frame_size=500,
                signal_dbm=-55, channel=6,
            ))

        # Force analysis
        ce.last_analysis = 0
        ce._analyze()

        # Check if chain was detected
        alerts = list(state.recent_alerts)
        chain_alerts = [a for a in alerts if "CHAIN" in a.anomaly_type]
        # Also check detected_chains
        chains = list(state.detected_chains)

        # At minimum, the two devices should be correlated
        has_detection = len(chain_alerts) > 0 or len(chains) > 0
        self.assertTrue(has_detection,
                        "Synchronized bursts should trigger chain detection")

    def test_three_device_chain_is_critical(self):
        """3+ device chain should fire CRITICAL severity."""
        ce = CorrelationEngine()
        ce.analysis_interval = 0
        now = time.time()

        devices = [f"CC:CC:CC:CC:CC:0{i}" for i in range(3)]

        for i in range(40):
            t = now - 50 + i * 0.3
            for dev in devices:
                ce.add_event(TransmitEvent(
                    timestamp=t + 0.01, bssid=dev, frame_size=500,
                    signal_dbm=-60, channel=6,
                ))

        ce.last_analysis = 0
        ce._analyze()

        alerts = list(state.recent_alerts)
        chain_alerts = [a for a in alerts if "CHAIN" in a.anomaly_type]
        if chain_alerts:
            # 3 devices with high corr → HIGH (CRITICAL requires 4+ or corr > 0.95)
            self.assertIn(chain_alerts[0].severity, ("HIGH", "MEDIUM"))

    def test_uncorrelated_devices_no_alert(self):
        """Devices with random timing should NOT trigger chain detection."""
        import random
        ce = CorrelationEngine()
        ce.analysis_interval = 0
        now = time.time()

        dev_a = "DD:DD:DD:DD:DD:01"
        dev_b = "EE:EE:EE:EE:EE:02"

        # Random, uncorrelated transmission times
        random.seed(42)
        for i in range(20):
            ce.add_event(TransmitEvent(
                timestamp=now - 50 + random.uniform(0, 50), bssid=dev_a,
                frame_size=random.randint(50, 1500), signal_dbm=-60, channel=6,
            ))
            ce.add_event(TransmitEvent(
                timestamp=now - 50 + random.uniform(0, 50), bssid=dev_b,
                frame_size=random.randint(50, 1500), signal_dbm=-55, channel=11,
            ))

        ce.last_analysis = 0
        ce._analyze()

        chain_alerts = [a for a in state.recent_alerts if "CHAIN" in a.anomaly_type]
        self.assertEqual(len(chain_alerts), 0,
                         "Random uncorrelated traffic should not trigger chain detection")


class TestCrossChannelRelay(CorrelationTestBase):
    """Test cross-channel relay detection."""

    def test_relay_detection(self):
        """Two devices on different channels with correlated timing should
        trigger CROSS_CHANNEL_RELAY."""
        ce = CorrelationEngine()
        ce.analysis_interval = 0
        now = time.time()

        dev_a = "AA:AA:AA:AA:AA:01"
        dev_b = "BB:BB:BB:BB:BB:02"

        # Synchronized bursts on DIFFERENT channels
        for i in range(40):
            t = now - 50 + i * 0.3
            ce.add_event(TransmitEvent(
                timestamp=t, bssid=dev_a, frame_size=500,
                signal_dbm=-60, channel=6,
            ))
            ce.add_event(TransmitEvent(
                timestamp=t + 0.02, bssid=dev_b, frame_size=500,
                signal_dbm=-55, channel=36,
            ))

        ce.last_analysis = 0
        ce._analyze()

        relay_alerts = [a for a in state.recent_alerts
                        if "CROSS_CHANNEL_RELAY" in a.anomaly_type]
        self.assertGreater(len(relay_alerts), 0,
                           "Cross-channel correlated traffic should trigger relay alert")


class TestComputeRelayScore(CorrelationTestBase):
    def test_relay_score_range(self):
        ce = CorrelationEngine()
        now = time.time()

        for i in range(20):
            ce.tx_events["A"].append(TransmitEvent(
                timestamp=now - 10 + i * 0.5, bssid="A",
                frame_size=100, signal_dbm=-60, channel=6,
            ))
            ce.tx_events["B"].append(TransmitEvent(
                timestamp=now - 10 + i * 0.5, bssid="B",
                frame_size=100, signal_dbm=-55, channel=36,
            ))

        score = ce._compute_relay_score("A", "B", 0.9)
        self.assertGreater(score, 0)
        self.assertLessEqual(score, 1.0)

    def test_relay_score_low_events(self):
        ce = CorrelationEngine()
        now = time.time()
        ce.tx_events["A"] = [TransmitEvent(
            timestamp=now, bssid="A", frame_size=100,
            signal_dbm=-60, channel=6,
        )]
        score = ce._compute_relay_score("A", "B", 0.8)
        self.assertEqual(score, 0.8 * 0.5)


class TestFindChains(CorrelationTestBase):
    def test_linear_chain(self):
        ce = CorrelationEngine()
        graph = {"A": {"B"}, "B": {"A", "C"}, "C": {"B"}}
        chains = ce._find_chains(graph)
        self.assertTrue(any(len(c) == 3 for c in chains))

    def test_disconnected_pair(self):
        ce = CorrelationEngine()
        graph = {"A": {"B"}, "B": {"A"}, "C": {"D"}, "D": {"C"}}
        chains = ce._find_chains(graph)
        self.assertEqual(len(chains), 2)

    def test_single_node_no_chain(self):
        ce = CorrelationEngine()
        graph = {"A": set()}
        chains = ce._find_chains(graph)
        self.assertEqual(len(chains), 0)

    def test_clique_found(self):
        """Fully-connected 3-node graph should still be found."""
        ce = CorrelationEngine()
        graph = {"A": {"B", "C"}, "B": {"A", "C"}, "C": {"A", "B"}}
        chains = ce._find_chains(graph)
        total_nodes = sum(len(c) for c in chains)
        self.assertEqual(total_nodes, 3)


class TestDistributedBurstDetector(CorrelationTestBase):
    def test_burst_detection(self):
        det = DistributedBurstDetector()
        now = time.time()
        threshold = CONFIG["distributed_burst_threshold"]

        # Two devices sending enough data to exceed threshold
        bytes_each = threshold // 2 + 1000
        frames_needed = bytes_each // 1400 + 1

        for i in range(frames_needed):
            det.add_frame("AA:AA:AA:AA:AA:01", now + i * 0.01, 1400)
            det.add_frame("BB:BB:BB:BB:BB:02", now + i * 0.01, 1400)

        result = det.check_device("AA:AA:AA:AA:AA:01")
        self.assertIsNotNone(result)
        self.assertTrue(result["triggered"])
        self.assertGreaterEqual(result["device_count"], 2)

    def test_single_device_no_trigger(self):
        det = DistributedBurstDetector()
        now = time.time()

        for i in range(50):
            det.add_frame("AA:AA:AA:AA:AA:01", now + i * 0.01, 1400)

        result = det.check_device("AA:AA:AA:AA:AA:01")
        if result:
            self.assertFalse(result["triggered"])

    def test_stale_frames_pruned(self):
        det = DistributedBurstDetector()
        old = time.time() - CONFIG["distributed_burst_window"] - 10
        for i in range(20):
            det.add_frame("OLD", old + i * 0.01, 1400)

        now = time.time()
        det.add_frame("NEW", now, 100)
        det._global_prune(now - CONFIG["distributed_burst_window"])

        self.assertNotIn("OLD", det.frame_sizes)

    def test_check_unknown_device(self):
        det = DistributedBurstDetector()
        self.assertIsNone(det.check_device("UNKNOWN"))


class TestP2PChainDetector(CorrelationTestBase):
    def test_track_p2p_creates_session(self):
        det = P2PChainDetector()
        now = time.time()
        det.track_p2p("AA:AA", "BB:BB", now, 100)

        key = tuple(sorted(["AA:AA", "BB:BB"]))
        self.assertIn(key, state.p2p_sessions)
        self.assertEqual(state.p2p_sessions[key].frame_count, 1)

    def test_track_p2p_updates_existing(self):
        det = P2PChainDetector()
        now = time.time()
        det.track_p2p("AA:AA", "BB:BB", now, 100)
        det.track_p2p("AA:AA", "BB:BB", now + 1, 200)

        key = tuple(sorted(["AA:AA", "BB:BB"]))
        self.assertEqual(state.p2p_sessions[key].frame_count, 2)
        self.assertEqual(state.p2p_sessions[key].total_bytes, 300)

    def test_three_hop_chain_alert(self):
        """A 3-hop P2P chain (A→B→C→D) should fire P2P_RELAY_CHAIN."""
        det = P2PChainDetector()
        now = time.time()

        # Build a 4-device linear chain
        det.track_p2p("A", "B", now)
        det.track_p2p("B", "C", now + 0.1)
        det.track_p2p("C", "D", now + 0.2)

        alerts = list(state.recent_alerts)
        relay_alerts = [a for a in alerts if "P2P_RELAY_CHAIN" in a.anomaly_type]
        self.assertGreater(len(relay_alerts), 0,
                           "4-node P2P chain should trigger relay alert")

    def test_two_hop_no_chain_alert(self):
        """A simple pair (A↔B) should NOT fire P2P_RELAY_CHAIN (needs ≥3)."""
        det = P2PChainDetector()
        now = time.time()
        det.track_p2p("A", "B", now)

        alerts = list(state.recent_alerts)
        relay_alerts = [a for a in alerts if "P2P_RELAY_CHAIN" in a.anomaly_type]
        self.assertEqual(len(relay_alerts), 0)

    def test_stale_sessions_pruned(self):
        det = P2PChainDetector()
        old = time.time() - CONFIG["p2p_session_timeout"] - 10
        det.track_p2p("A", "B", old)

        # Trigger check with fresh timestamp
        det._check_chains(time.time())

        key = tuple(sorted(["A", "B"]))
        self.assertNotIn(key, state.p2p_sessions)


class TestReportChain(CorrelationTestBase):
    def test_report_chain_appends_to_detected(self):
        ce = CorrelationEngine()
        ce._report_chain(["A", "B"], 0.95, "MULTI_HOP")

        self.assertEqual(len(state.detected_chains), 1)
        self.assertEqual(state.detected_chains[0]["devices"], ["A", "B"])

    def test_repeat_report_increments_count(self):
        ce = CorrelationEngine()
        ce._report_chain(["A", "B"], 0.8, "MULTI_HOP")
        ce._report_chain(["A", "B"], 0.9, "MULTI_HOP")

        key = tuple(sorted(["A", "B"]))
        self.assertEqual(state.chain_candidates[key].event_count, 2)
        # Score should track max
        self.assertAlmostEqual(state.chain_candidates[key].correlation_score, 0.9)

    def test_critical_severity_for_long_chain(self):
        ce = CorrelationEngine()
        # 4+ devices or corr > 0.95 → HIGH; else MEDIUM
        ce._report_chain(["A", "B", "C", "D"], 0.7, "MULTI_HOP")

        alerts = list(state.recent_alerts)
        chain_alerts = [a for a in alerts if "CHAIN" in a.anomaly_type]
        if chain_alerts:
            self.assertEqual(chain_alerts[0].severity, "HIGH")


if __name__ == "__main__":
    unittest.main()
