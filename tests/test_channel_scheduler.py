"""
Tests for channel_scheduler.py — UCB1 Multi-Armed Bandit Channel Scheduler
Run: python -m pytest tests/test_channel_scheduler.py -v
"""

import pytest
from channel_scheduler import ChannelScheduler


@pytest.fixture
def scheduler():
    return ChannelScheduler([1, 6, 11, 36, 40, 149], exploration_weight=2.0)


class TestExploration:
    def test_initial_exploration(self, scheduler):
        """All channels get at least 1 pull during forced exploration."""
        visited = set()
        for _ in range(6):
            ch, dwell = scheduler.select_next_channel()
            visited.add(ch)
            scheduler.record_reward(ch, dwell_ms=dwell)
        assert visited == {1, 6, 11, 36, 40, 149}

    def test_unpulled_prioritized(self, scheduler):
        """Channels with 0 pulls are selected first."""
        ch1, _ = scheduler.select_next_channel()
        scheduler.record_reward(ch1)
        ch2, _ = scheduler.select_next_channel()
        assert ch2 != ch1  # should pick a different unpulled channel


class TestExploitation:
    def test_high_reward_gets_more_pulls(self, scheduler):
        """High-reward channel gets selected more often after exploration."""
        # Complete forced exploration
        for _ in range(6):
            ch, d = scheduler.select_next_channel()
            scheduler.record_reward(ch, dwell_ms=d)

        # Give channel 6 big rewards
        for _ in range(5):
            scheduler.record_reward(6, new_devices=10, alerts=5, frames_captured=100)

        # Now count selections over 30 rounds
        picks = {}
        for _ in range(30):
            ch, d = scheduler.select_next_channel()
            picks[ch] = picks.get(ch, 0) + 1
            scheduler.record_reward(ch, new_devices=1 if ch == 6 else 0)
        assert picks.get(6, 0) >= 5  # ch6 should be picked frequently

    def test_exploration_weight_affects_balance(self):
        """Higher exploration_weight → more even distribution."""
        high_explore = ChannelScheduler([1, 6], exploration_weight=10.0)
        low_explore = ChannelScheduler([1, 6], exploration_weight=0.1)

        # Explore both
        for sched in [high_explore, low_explore]:
            for _ in range(2):
                ch, d = sched.select_next_channel()
                sched.record_reward(ch, dwell_ms=d)
            # Bias channel 1
            for _ in range(10):
                sched.record_reward(1, new_devices=10, alerts=5)

        # With low exploration, ch1 dominates
        picks_low = {}
        for _ in range(20):
            ch, d = low_explore.select_next_channel()
            picks_low[ch] = picks_low.get(ch, 0) + 1
            low_explore.record_reward(ch)

        picks_high = {}
        for _ in range(20):
            ch, d = high_explore.select_next_channel()
            picks_high[ch] = picks_high.get(ch, 0) + 1
            high_explore.record_reward(ch)

        # High explore should give more pulls to ch6 than low explore
        assert picks_high.get(6, 0) >= picks_low.get(6, 0)


class TestReward:
    def test_reward_recording(self, scheduler):
        """Rewards update channel stats correctly."""
        scheduler.record_reward(1, new_devices=5, alerts=2, frames_captured=50, dwell_ms=150)
        stats = scheduler.get_stats()
        assert stats[1]["total_pulls"] == 1
        expected_reward = 5 * 10 + 2 * 5 + 50 * 0.01  # 60.5
        assert abs(stats[1]["total_reward"] - expected_reward) < 0.01

    def test_dwell_scaling(self, scheduler):
        """High-reward channels get longer dwell recommendations."""
        # Explore all first
        for _ in range(6):
            ch, d = scheduler.select_next_channel()
            scheduler.record_reward(ch, dwell_ms=d)

        # Give channel 149 big rewards
        for _ in range(10):
            scheduler.record_reward(149, new_devices=10, alerts=5, frames_captured=100)

        ch, dwell = scheduler.select_next_channel()
        if ch == 149:
            assert dwell >= 100  # should be at or above base


class TestNumericalStability:
    def test_zero_pulls_no_crash(self):
        """Zero pulls → no division by zero."""
        sched = ChannelScheduler([1, 6, 11])
        # First call should work fine (forced exploration)
        ch, dwell = sched.select_next_channel()
        assert ch in [1, 6, 11]
        assert dwell > 0


class TestPersistence:
    def test_save_load(self, scheduler):
        """Save → load → verify stats match."""
        for _ in range(6):
            ch, d = scheduler.select_next_channel()
            scheduler.record_reward(ch, new_devices=2, dwell_ms=d)

        saved = scheduler.save_state()
        new_sched = ChannelScheduler([1, 6, 11, 36, 40, 149])
        new_sched.load_state(saved)

        stats_old = scheduler.get_stats()
        stats_new = new_sched.get_stats()
        for ch in [1, 6, 11, 36, 40, 149]:
            assert stats_old[ch]["total_pulls"] == stats_new[ch]["total_pulls"]


class TestReset:
    def test_reset(self, scheduler):
        """Reset clears all statistics."""
        scheduler.record_reward(1, new_devices=5)
        scheduler.reset()
        stats = scheduler.get_stats()
        assert all(s["total_pulls"] == 0 for s in stats.values())


class TestPriorityChannels:
    def test_priority_channels(self, scheduler):
        """Top channels by reward rate returned."""
        # Explore all
        for _ in range(6):
            ch, d = scheduler.select_next_channel()
            scheduler.record_reward(ch, dwell_ms=d)

        scheduler.record_reward(11, new_devices=20, alerts=10)
        priority = scheduler.get_priority_channels(3)
        assert 11 in priority
        assert len(priority) == 3
