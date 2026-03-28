"""
Aegis-6 Multi-Armed Bandit Channel Scheduler

UCB1-based adaptive channel scanning that allocates dwell time based on
detection yield per channel. Replaces static PSC-first heuristic when enabled.

btrpa pattern: if state.channel_scheduler is None, wifi_handler falls back
to the existing 3-phase heuristic.
"""

import math
import logging
import threading
from typing import Dict, List, Tuple, Optional

from config import CONFIG

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Per-Channel State
# ═══════════════════════════════════════════════════════════════════

def _make_channel_state() -> dict:
    return {
        "total_pulls": 0,
        "total_reward": 0.0,
        "last_reward": 0.0,
        "new_device_count": 0,
        "alert_count": 0,
        "avg_dwell_ms": 0.0,
    }


# ═══════════════════════════════════════════════════════════════════
#  UCB1 Channel Scheduler
# ═══════════════════════════════════════════════════════════════════

class ChannelScheduler:
    """
    Multi-Armed Bandit (UCB1) channel scheduler.

    Each WiFi channel is an "arm". Reward is based on new devices detected,
    alerts triggered, and frames captured per dwell period. UCB1 balances
    exploration of less-visited channels with exploitation of high-yield ones.

    Thread-safe via internal lock.
    """

    def __init__(
        self,
        channels: List[int],
        exploration_weight: float = 2.0,
    ):
        self._channels = list(channels)
        self._exploration_weight = exploration_weight
        # Base dwell must exceed beacon interval (102.4ms) to reliably
        # capture beacons — 250ms gives ~2 beacon opportunities per dwell.
        self._base_dwell_ms = CONFIG.get("mab_base_dwell_ms", 250)
        self._min_dwell_ms = CONFIG.get("mab_min_dwell_ms", 150)
        self._max_dwell_ms = CONFIG.get("mab_max_dwell_ms", 800)
        self._state: Dict[int, dict] = {
            ch: _make_channel_state() for ch in channels
        }
        self._total_pulls = 0
        self._cycle_index = 0  # for forced exploration
        self._lock = threading.Lock()

    # ── Core API ──────────────────────────────────────────────────

    def select_next_channel(self) -> Tuple[int, int]:
        """
        Select the next channel to dwell on and a recommended dwell time.
        Returns (channel, recommended_dwell_ms).

        Phase 1: Forced exploration — every channel gets at least 1 pull.
        Phase 2: UCB1 selection — balance exploration vs exploitation.
        """
        with self._lock:
            # Phase 1: Forced exploration (round-robin until all pulled)
            unpulled = [
                ch for ch in self._channels
                if self._state[ch]["total_pulls"] == 0
            ]
            if unpulled:
                ch = unpulled[0]
                return ch, self._base_dwell_ms

            # Phase 2: UCB1 selection
            best_ch = self._channels[0]
            best_score = -1.0
            ln_total = math.log(max(self._total_pulls, 1))

            for ch in self._channels:
                s = self._state[ch]
                pulls = s["total_pulls"]
                if pulls == 0:
                    # Shouldn't happen after phase 1, but handle it
                    return ch, self._base_dwell_ms

                avg_reward = s["total_reward"] / pulls
                exploration = self._exploration_weight * math.sqrt(
                    ln_total / pulls
                )
                score = avg_reward + exploration

                if score > best_score:
                    best_score = score
                    best_ch = ch

            # Compute recommended dwell
            s = self._state[best_ch]
            reward_rate = s["total_reward"] / max(s["total_pulls"], 1)
            dwell_ms = int(self._base_dwell_ms * (1.0 + reward_rate))
            dwell_ms = max(self._min_dwell_ms, min(dwell_ms, self._max_dwell_ms))

            return best_ch, dwell_ms

    def record_reward(
        self,
        channel: int,
        new_devices: int = 0,
        alerts: int = 0,
        frames_captured: int = 0,
        dwell_ms: int = 100,
    ):
        """
        Record the reward from a completed dwell on a channel.
        Reward formula: r = new_devices*10 + alerts*5 + min(frames, 100)*0.01
        """
        reward = (
            new_devices * 10.0
            + alerts * 5.0
            + min(frames_captured, 100) * 0.01
        )

        with self._lock:
            if channel not in self._state:
                self._state[channel] = _make_channel_state()

            s = self._state[channel]
            s["total_pulls"] += 1
            s["total_reward"] += reward
            s["last_reward"] = reward
            s["new_device_count"] += new_devices
            s["alert_count"] += alerts

            # Running average dwell
            if s["avg_dwell_ms"] == 0:
                s["avg_dwell_ms"] = float(dwell_ms)
            else:
                alpha = 0.2
                s["avg_dwell_ms"] = (
                    alpha * dwell_ms + (1 - alpha) * s["avg_dwell_ms"]
                )

            self._total_pulls += 1

    # ── Queries ───────────────────────────────────────────────────

    def get_stats(self) -> Dict[int, dict]:
        """Return per-channel statistics for dashboard display."""
        with self._lock:
            result = {}
            for ch in self._channels:
                s = self._state[ch]
                pulls = s["total_pulls"]
                result[ch] = {
                    "total_pulls": pulls,
                    "total_reward": round(s["total_reward"], 2),
                    "avg_reward": round(s["total_reward"] / pulls, 4) if pulls > 0 else 0,
                    "last_reward": round(s["last_reward"], 2),
                    "new_device_count": s["new_device_count"],
                    "alert_count": s["alert_count"],
                    "avg_dwell_ms": round(s["avg_dwell_ms"], 1),
                }
            return result

    def get_priority_channels(self, n: int = 10) -> List[int]:
        """Return top N channels by reward rate (for quick scan mode)."""
        with self._lock:
            scored = []
            for ch in self._channels:
                s = self._state[ch]
                if s["total_pulls"] > 0:
                    rate = s["total_reward"] / s["total_pulls"]
                    scored.append((ch, rate))
                else:
                    scored.append((ch, 0.0))
            scored.sort(key=lambda x: x[1], reverse=True)
            return [ch for ch, _ in scored[:n]]

    # ── Reset ─────────────────────────────────────────────────────

    def reset(self):
        """Reset all statistics (e.g., after baseline capture)."""
        with self._lock:
            for ch in self._channels:
                self._state[ch] = _make_channel_state()
            self._total_pulls = 0
            self._cycle_index = 0
            logger.info("Channel scheduler reset")

    # ── Persistence ───────────────────────────────────────────────

    def save_state(self) -> dict:
        """Serialize scheduler state for persistence."""
        with self._lock:
            return {
                "channels": self._channels,
                "exploration_weight": self._exploration_weight,
                "total_pulls": self._total_pulls,
                "channel_state": {
                    str(ch): dict(s)
                    for ch, s in self._state.items()
                },
            }

    def load_state(self, data: dict):
        """Restore scheduler state from persistence."""
        with self._lock:
            self._total_pulls = data.get("total_pulls", 0)
            self._exploration_weight = data.get(
                "exploration_weight", self._exploration_weight
            )
            channel_state = data.get("channel_state", {})
            for ch_str, s in channel_state.items():
                try:
                    ch = int(ch_str)
                    if ch in self._state:
                        self._state[ch].update(s)
                except (ValueError, TypeError):
                    pass
            logger.info(
                f"Channel scheduler restored: {self._total_pulls} total pulls "
                f"across {len(self._channels)} channels"
            )
