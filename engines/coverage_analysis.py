"""
Coverage analysis — compute overall monitoring coverage and identify gaps.

Tracks:
  - Channel coverage: which channels have been scanned and when
  - Time coverage: percentage of time each channel is monitored
  - Gap detection: channels or time periods with no monitoring
  - Coverage score: 0-100 aggregate metric
"""

from __future__ import annotations

import bisect
import time
import logging
from collections import defaultdict
from datetime import datetime
from typing import cast

from config import CONFIG
from analysis import CHANNELS_2G, CHANNELS_5GHZ, CHANNELS_6GHZ
from engines.base import ThreadSafeEngine

logger = logging.getLogger(__name__)


class CoverageAnalyzer(ThreadSafeEngine):
    """Analyze WiFi monitoring coverage.

    LOCK INVARIANT: self._lock protects channel visit/packet tracking data.
    """

    def __init__(self) -> None:
        super().__init__()
        # channel -> [timestamps of observations]
        self._channel_visits: dict[int, list[float]] = defaultdict(list)
        # channel -> total packet count
        self._channel_packets: dict[int, int] = defaultdict(int)
        # channel -> last visit timestamp
        self._channel_last_seen: dict[int, float] = {}
        self._start_time = time.time()
        # Track configured channels
        self._configured_2g = set(CONFIG.get("channels_2g", CHANNELS_2G))
        self._configured_5g = set(CONFIG.get("channels_5g", CHANNELS_5GHZ))
        self._configured_6g = set(CONFIG.get("channels_6g", CHANNELS_6GHZ)) if CONFIG.get("enable_6g") else set()

    def record_channel_visit(self, channel: int, packet_count: int = 1) -> None:
        """Record that we observed traffic on a channel."""
        now = time.time()
        with self._lock:
            self._channel_visits[channel].append(now)
            self._channel_packets[channel] += packet_count
            self._channel_last_seen[channel] = now

            # Prune old visits (keep last hour)
            cutoff = now - 3600
            if len(self._channel_visits[channel]) > 1000:
                self._channel_visits[channel] = [
                    t for t in self._channel_visits[channel] if t > cutoff
                ]

    def get_channel_confidence(self, channel: int) -> float:
        """Coverage confidence for a single channel: 0.0–1.0.

        Based on coverage_pct (what % of recent 10s windows had visits).
        Channels with >=80% coverage get 1.0. Channels never visited get 0.0.
        Channels visited at least once get a floor of 0.25 (we saw *something*).
        """
        now = time.time()
        uptime = now - self._start_time
        window_size = 10
        total_windows = min(int(uptime / window_size), 30)
        if total_windows == 0:
            return 0.5  # Just started, no data yet

        with self._lock:
            ch_visits = list(self._channel_visits.get(channel, []))

        covered = 0
        for w in range(total_windows):
            w_start = now - (w + 1) * window_size
            w_end = now - w * window_size
            lo = bisect.bisect_left(ch_visits, w_start)
            if lo < len(ch_visits) and ch_visits[lo] <= w_end:
                covered += 1

        pct = covered / total_windows
        if pct >= 0.8:
            return 1.0
        if covered == 0:
            return 0.0
        # Linear scale from 0.25 to 1.0 over 0–80% range
        return round(0.25 + 0.75 * (pct / 0.8), 3)

    def get_coverage_report(self) -> dict[str, int | float | dict]:
        """Generate comprehensive coverage report."""
        now = time.time()
        uptime = now - self._start_time

        with self._lock:
            visits = dict(self._channel_visits)
            packets = dict(self._channel_packets)
            last_seen = dict(self._channel_last_seen)

        all_configured = self._configured_2g | self._configured_5g | self._configured_6g

        # Per-channel analysis
        channel_details = {}
        for ch in sorted(all_configured):
            ch_visits = visits.get(ch, [])
            recent_visits = [t for t in ch_visits if now - t < 300]  # Last 5 min

            # Determine band
            if ch in self._configured_2g:
                band = "2.4GHz"
            elif ch in self._configured_5g:
                band = "5GHz"
            else:
                band = "6GHz"

            # Coverage: what % of 5-minute windows had at least one visit
            window_size = 10  # 10-second windows
            total_windows = min(int(uptime / window_size), 30)  # Last 5 min in 10s windows
            covered_windows = 0
            if total_windows > 0:
                # ch_visits is kept sorted by insertion order (append-only timestamps)
                sorted_visits = ch_visits  # already in chronological order
                for w in range(total_windows):
                    w_start = now - (w + 1) * window_size
                    w_end = now - w * window_size
                    lo = bisect.bisect_left(sorted_visits, w_start)
                    if lo < len(sorted_visits) and sorted_visits[lo] <= w_end:
                        covered_windows += 1

            coverage_pct = (covered_windows / total_windows * 100) if total_windows > 0 else 0

            last = last_seen.get(ch)
            stale = (now - last > 60) if last else True

            channel_details[ch] = {
                "band": band,
                "packets": packets.get(ch, 0),
                "visits_5min": len(recent_visits),
                "coverage_pct": round(coverage_pct, 1),
                "last_seen_ago": round(now - last, 1) if last else None,
                "stale": stale,
            }

        # Band-level coverage
        def band_coverage(channels):
            if not channels:
                return {"coverage_pct": 0, "active": 0, "total": 0, "gaps": []}
            active = sum(1 for ch in channels if not channel_details.get(ch, {}).get("stale", True))
            gaps = [ch for ch in sorted(channels) if channel_details.get(ch, {}).get("stale", True)]
            pcts = [float(cast(float, channel_details.get(ch, {}).get("coverage_pct", 0) or 0)) for ch in channels]
            avg = sum(pcts) / len(pcts) if pcts else 0
            return {
                "coverage_pct": round(avg, 1),
                "active": active,
                "total": len(channels),
                "gaps": gaps,
            }

        band_2g = band_coverage(self._configured_2g)
        band_5g = band_coverage(self._configured_5g)
        band_6g = band_coverage(self._configured_6g)

        # Overall coverage score (0-100)
        all_pcts: list[float] = [float(cast(float, d["coverage_pct"] or 0)) for d in channel_details.values()]
        overall = sum(all_pcts) / len(all_pcts) if all_pcts else 0

        # Active channels (seen in last 60s)
        active_channels = sum(1 for d in channel_details.values() if not d["stale"])

        return {
            "overall_coverage_pct": round(overall, 1),
            "active_channels": active_channels,
            "configured_channels": len(all_configured),
            "uptime_sec": round(uptime, 0),
            "bands": {
                "2.4GHz": band_2g,
                "5GHz": band_5g,
                "6GHz": band_6g,
            },
            "channels": channel_details,
        }


# Module-level singleton
coverage_analyzer = CoverageAnalyzer()
