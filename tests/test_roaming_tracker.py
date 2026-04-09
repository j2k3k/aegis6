"""Tests for per-client roaming FSM (Technique 10)."""

import time
import pytest

from analysis.roaming_tracker import RoamingTracker, IDLE, SCANNING, AUTHENTICATING, ASSOCIATED, ROAMING


class TestRoamingFSMTransitions:
    def setup_method(self):
        self.tracker = RoamingTracker()
        self.now = time.time()

    def test_initial_state_is_idle(self):
        assert not self.tracker.is_roaming("CLIENT1")

    def test_probe_transitions_to_scanning(self):
        self.tracker.observe_probe("CLIENT1", self.now)
        with self.tracker._lock:
            assert self.tracker._clients["CLIENT1"].state == SCANNING

    def test_auth_transitions_to_authenticating(self):
        self.tracker.observe_probe("CLIENT1", self.now)
        self.tracker.observe_auth("CLIENT1", "AP1", self.now + 0.1)
        with self.tracker._lock:
            assert self.tracker._clients["CLIENT1"].state == AUTHENTICATING

    def test_assoc_transitions_to_associated(self):
        self.tracker.observe_probe("CLIENT1", self.now)
        self.tracker.observe_auth("CLIENT1", "AP1", self.now + 0.1)
        self.tracker.observe_assoc("CLIENT1", "AP1", self.now + 0.2)
        with self.tracker._lock:
            cs = self.tracker._clients["CLIENT1"]
            assert cs.state == ASSOCIATED
            assert cs.current_ap == "AP1"

    def test_full_roaming_sequence(self):
        """Probe -> auth -> assoc AP1 -> deauth from AP1 -> assoc AP2."""
        t = self.now
        self.tracker.observe_probe("C1", t)
        self.tracker.observe_auth("C1", "AP1", t + 0.1)
        self.tracker.observe_assoc("C1", "AP1", t + 0.2)

        # AP1 sends deauth to client (AP-initiated roam kick)
        is_roam = self.tracker.observe_deauth("AP1", "C1", t + 1.0)
        assert is_roam
        assert self.tracker.is_roaming("C1")

        # Client associates to AP2 (roam complete)
        self.tracker.observe_assoc("C1", "AP2", t + 1.5)
        assert not self.tracker.is_roaming("C1")
        with self.tracker._lock:
            cs = self.tracker._clients["C1"]
            assert cs.current_ap == "AP2"
            assert cs.roam_count == 1

    def test_client_initiated_deauth_roam(self):
        """Client sends deauth to its AP (client-initiated roam)."""
        t = self.now
        self.tracker.observe_assoc("C1", "AP1", t)

        # Client deauths from AP1 (src=client, target=AP)
        is_roam = self.tracker.observe_deauth("C1", "AP1", t + 1.0)
        assert is_roam
        assert self.tracker.is_roaming("C1")

    def test_attack_deauth_not_classified_as_roaming(self):
        """Deauth from unknown source is not classified as roaming."""
        t = self.now
        self.tracker.observe_assoc("C1", "AP1", t)

        # Deauth from attacker MAC (not the client's AP)
        is_roam = self.tracker.observe_deauth("ATTACKER", "C1", t + 1.0)
        assert not is_roam
        assert not self.tracker.is_roaming("C1")

    def test_deauth_for_unknown_client(self):
        """Deauth involving unknown MACs returns False."""
        is_roam = self.tracker.observe_deauth("X", "Y", self.now)
        assert not is_roam


class TestRoamingTimeouts:
    def setup_method(self):
        self.tracker = RoamingTracker()

    def test_roaming_timeout_expires(self):
        """ROAMING state expires after 5 seconds."""
        t = time.time()
        self.tracker.observe_assoc("C1", "AP1", t - 10)
        self.tracker.observe_deauth("AP1", "C1", t - 8)
        # 8 seconds ago > 5s timeout
        assert not self.tracker.is_roaming("C1")

    def test_scanning_timeout_expires(self):
        """SCANNING state expires after 10 seconds."""
        t = time.time()
        self.tracker.observe_probe("C1", t - 15)
        # 15 seconds > 10s scanning timeout → state resets to IDLE
        with self.tracker._lock:
            cs = self.tracker._get("C1", t)
            assert cs.state == IDLE


class TestRoamingTrackerCapacity:
    def test_lru_eviction(self):
        """Tracker enforces max client limit."""
        tracker = RoamingTracker()
        t = time.time()
        for i in range(2100):
            tracker.observe_probe(f"CLIENT_{i}", t + i * 0.001)
        with tracker._lock:
            assert len(tracker._clients) <= 2000

    def test_prune_removes_stale_idle(self):
        """Idle clients older than 300s are pruned."""
        tracker = RoamingTracker()
        old_time = time.time() - 400
        tracker.observe_probe("OLD_CLIENT", old_time)
        # Force state back to IDLE (timeout would do this)
        with tracker._lock:
            tracker._clients["OLD_CLIENT"].state = IDLE
            tracker._clients["OLD_CLIENT"].last_transition = old_time
        # Trigger prune
        tracker._last_prune = 0
        tracker.observe_probe("NEW_CLIENT", time.time())
        with tracker._lock:
            assert "OLD_CLIENT" not in tracker._clients

    def test_get_stats(self):
        """Stats returns tracked client count and state breakdown."""
        tracker = RoamingTracker()
        t = time.time()
        tracker.observe_assoc("C1", "AP1", t)
        tracker.observe_probe("C2", t)
        stats = tracker.get_stats()
        assert stats["tracked_clients"] == 2
        assert ASSOCIATED in stats["state_counts"]
        assert SCANNING in stats["state_counts"]
