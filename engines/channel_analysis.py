"""
Aegis-6 Channel State Analysis — Sprint 2

Per-channel utilization metrics, congestion scoring, noise floor estimation,
DFS channel monitoring, and expected-vs-observed channel tracking.

Consumes data from state.device_history and channel_scheduler to produce
a rich channel state picture for the dashboard.
"""

from __future__ import annotations

import time
import logging
import threading
import numpy as np
from typing import Any, Dict, List, Set, Optional
from collections import defaultdict

from state import state

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  WiFi Channel Definitions
# ═══════════════════════════════════════════════════════════════════

# Channel → center frequency (MHz)
CHANNEL_FREQ = {}
# 2.4 GHz (1-14)
for ch in range(1, 14):
    CHANNEL_FREQ[ch] = 2412 + (ch - 1) * 5
CHANNEL_FREQ[14] = 2484
# 5 GHz UNII bands
_5G_CHANNELS = [
    36, 40, 44, 48,       # UNII-1
    52, 56, 60, 64,       # UNII-2 (DFS)
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,  # UNII-2C (DFS)
    149, 153, 157, 161, 165,  # UNII-3
]
for ch in _5G_CHANNELS:
    CHANNEL_FREQ[ch] = 5000 + ch * 5
# 6 GHz (simplified — PSC channels)
_6G_PSC = [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229]
for ch in _6G_PSC:
    CHANNEL_FREQ[ch] = 5950 + ch * 5

# DFS channels (require radar avoidance)
DFS_CHANNELS = set(range(52, 69)) | set(range(100, 145))

# Band classification
def channel_band(ch: int) -> str:  # type: ignore
    if ch <= 14:
        return "2.4GHz"
    if ch <= 177:
        return "5GHz"
    return "6GHz"


def is_dfs(ch: int) -> bool:  # type: ignore
    return ch in DFS_CHANNELS


# ═══════════════════════════════════════════════════════════════════
#  Channel State Analyzer
# ═══════════════════════════════════════════════════════════════════

class ChannelAnalyzer:
    """
    Computes per-channel utilization, congestion, noise floor, and
    expected-vs-observed state. Thread-safe.

    Updated periodically by the main loop or called on demand.
    """

    def __init__(self):
        self._lock = threading.Lock()
        # Expected channels per SSID (learned from baseline or manually set)
        self._expected_channels: Dict[str, Set[int]] = {}
        # Channel event log: (timestamp, channel, event_type)
        self._dfs_events: List[dict] = []
        # Per-channel RSSI samples for noise floor estimation
        self._channel_rssi: Dict[int, list] = defaultdict(list)
        self._last_compute = 0.0
        self._cached_state: Optional[dict] = None

    # ── Expected Channel Management ───────────────────────────────

    def set_expected_channels(self, ssid: str, channels: Set[int]) -> None:
        """Set expected channels for a monitored SSID."""
        with self._lock:
            self._expected_channels[ssid] = set(channels)

    def learn_expected_from_baseline(self) -> None:
        """Auto-learn expected channels from the active baseline."""
        if not state.active_baseline:
            return
        baseline_devs = state.active_baseline.get("devices", {})
        ssid_channels: Dict[str, Set[int]] = defaultdict(set)
        for _bssid, info in baseline_devs.items():
            ssid = info.get("ssid", "")
            if ssid:
                for ch in info.get("channels", []):
                    ssid_channels[ssid].add(ch)
        with self._lock:
            self._expected_channels = dict(ssid_channels)
            logger.info(f"Learned expected channels for {len(ssid_channels)} SSIDs from baseline")

    def get_expected_channels(self) -> Dict[str, List[int]]:  # type: ignore
        with self._lock:
            return {ssid: sorted(chs) for ssid, chs in self._expected_channels.items()}

    # ── RSSI Collection (called from wifi_handler hot path) ───────

    def record_rssi(self, channel: int, rssi: int) -> None:
        """Record an RSSI sample for noise floor estimation. Lock-free append."""
        samples = self._channel_rssi[channel]
        if len(samples) >= 500:
            # Keep recent 250
            self._channel_rssi[channel] = samples[-250:]
        self._channel_rssi[channel].append(rssi)

    # ── DFS Event Tracking ────────────────────────────────────────

    def record_dfs_event(self, channel: int, event_type: str, details: str = "") -> None:
        """Record a DFS channel event (radar detected, channel switch, etc.)."""
        with self._lock:
            self._dfs_events.append({
                "timestamp": time.time(),
                "channel": channel,
                "event_type": event_type,
                "details": details,
            })
            # Keep last 100 events
            if len(self._dfs_events) > 100:
                self._dfs_events = self._dfs_events[-100:]

    # ── Check Unexpected Channel ──────────────────────────────────

    def check_unexpected_channel(self, ssid: str, channel: int) -> Optional[dict]:  # type: ignore
        """
        Check if an SSID is seen on an unexpected channel.
        Returns anomaly dict if unexpected, None if OK.
        """
        with self._lock:
            expected = self._expected_channels.get(ssid)
        if not expected:
            return None  # No expectation defined
        if channel in expected:
            return None  # Expected
        return {
            "ssid": ssid,
            "observed_channel": channel,
            "expected_channels": sorted(expected),
        }

    # ── Full Channel State Computation ────────────────────────────

    def compute_state(self, force: bool = False) -> dict[str, Any]:  # type: ignore
        """
        Compute comprehensive channel state from all tracked devices.
        Cached for 5 seconds to avoid repeated computation.

        Returns:
          channels: [{channel, band, is_dfs, device_count, ap_count, client_count,
                      beacon_density, avg_rssi, noise_floor, congestion_score,
                      alert_count, mab_pulls, mab_reward}]
          band_summary: {band: {channels_active, total_devices, avg_congestion}}
          unexpected_channels: [{ssid, bssid, observed_channel, expected_channels}]
          dfs_events: [{timestamp, channel, event_type, details}]
          congestion_heatmap: {channel: score}
          total_channels_active: int
        """
        now = time.time()
        if not force and self._cached_state and now - self._last_compute < 5:
            return self._cached_state

        channel_devices: Dict[int, list] = defaultdict(list)
        channel_aps: Dict[int, int] = defaultdict(int)
        channel_clients: Dict[int, int] = defaultdict(int)
        channel_rssi_live: Dict[int, list] = defaultdict(list)
        channel_beacons: Dict[int, int] = defaultdict(int)
        unexpected: List[dict] = []

        with state.lock:
            for bssid, dev in state.device_history.items():
                if bssid.startswith("deauth_"):
                    continue
                # Current channel
                chs = list(dev.channels_seen) if dev.channels_seen else []
                # Use most recent channel from history if available
                if dev.channel_history:
                    recent_ch = dev.channel_history[-1][1] if dev.channel_history[-1] else None
                    if recent_ch:
                        chs = [recent_ch]
                elif chs:
                    chs = [chs[-1]]

                for ch in chs:
                    channel_devices[ch].append(bssid)
                    if getattr(dev, 'beacon_seen', False):
                        channel_aps[ch] += 1
                        channel_beacons[ch] += getattr(dev, 'frame_count', 0)
                    else:
                        channel_clients[ch] += 1

                    # Collect RSSI
                    sigs = list(dev.signal_history) if dev.signal_history else []
                    if sigs:
                        channel_rssi_live[ch].append(sigs[-1])

                # Check unexpected channel
                ssid = getattr(dev, 'last_ssid', '') or ''
                if ssid and chs:
                    anomaly = self.check_unexpected_channel(ssid, chs[0])
                    if anomaly:
                        anomaly["bssid"] = bssid
                        unexpected.append(anomaly)

        # Get MAB stats
        mab_stats = {}
        sched = getattr(state, 'channel_scheduler', None)
        if sched:
            mab_stats = sched.get_stats()

        # Get alert counts per channel
        channel_alerts: Dict[int, int] = defaultdict(int)
        with state.lock:
            for alert in state.recent_alerts:
                dev = state.device_history.get(alert.bssid)
                if dev and dev.channels_seen:
                    ch_list = list(dev.channels_seen)
                    if ch_list:
                        channel_alerts[ch_list[-1]] += 1

        # Build per-channel records
        all_channels = set(channel_devices.keys()) | set(mab_stats.keys())
        channels = []
        congestion_map = {}

        for ch in sorted(all_channels):
            dev_count = len(channel_devices.get(ch, []))
            ap_count = channel_aps.get(ch, 0)
            client_count = channel_clients.get(ch, 0)
            beacon_dens = channel_beacons.get(ch, 0)

            # RSSI stats
            rssi_samples = channel_rssi_live.get(ch, []) + self._channel_rssi.get(ch, [])[-100:]
            avg_rssi = round(float(np.mean(rssi_samples)), 1) if rssi_samples else -100
            # Noise floor: 10th percentile of RSSI (weakest signals = ambient noise)
            noise_floor = round(float(np.percentile(rssi_samples, 10)), 1) if len(rssi_samples) >= 5 else -95

            # Congestion score (0-100)
            # Factors: device count, AP density, beacon density, noise floor
            congestion = self._compute_congestion(dev_count, ap_count, beacon_dens, noise_floor, ch)
            congestion_map[ch] = congestion

            # MAB data
            mab = mab_stats.get(ch, mab_stats.get(str(ch), {}))

            channels.append({
                "channel": ch,
                "band": channel_band(ch),
                "is_dfs": is_dfs(ch),
                "frequency_mhz": CHANNEL_FREQ.get(ch, 0),
                "device_count": dev_count,
                "ap_count": ap_count,
                "client_count": client_count,
                "beacon_density": beacon_dens,
                "avg_rssi": avg_rssi,
                "noise_floor": noise_floor,
                "congestion_score": congestion,
                "alert_count": channel_alerts.get(ch, 0),
                "mab_pulls": mab.get("total_pulls", 0),
                "mab_avg_reward": mab.get("avg_reward", 0),
                "mab_dwell_ms": mab.get("avg_dwell_ms", 0),
            })

        # Band summary
        band_summary = {}
        for ch_info in channels:
            band = ch_info["band"]
            if band not in band_summary:
                band_summary[band] = {"channels_active": 0, "total_devices": 0, "congestion_sum": 0}
            band_summary[band]["channels_active"] += 1
            band_summary[band]["total_devices"] += ch_info["device_count"]
            band_summary[band]["congestion_sum"] += ch_info["congestion_score"]
        for _band, info in band_summary.items():
            info["avg_congestion"] = round(info["congestion_sum"] / max(info["channels_active"], 1), 1)
            del info["congestion_sum"]

        with self._lock:
            dfs_recent = [e for e in self._dfs_events if now - e["timestamp"] < 3600]

        result = {
            "channels": channels,
            "band_summary": band_summary,
            "unexpected_channels": unexpected[:20],
            "dfs_events": dfs_recent,
            "congestion_heatmap": congestion_map,
            "total_channels_active": len([c for c in channels if c["device_count"] > 0]),
        }

        self._cached_state = result
        self._last_compute = now
        return result

    def _compute_congestion(self, dev_count: int, ap_count: int,
                            beacon_dens: int, noise_floor: float, ch: int) -> int:  # type: ignore
        """
        Compute congestion score (0-100) for a channel.
        Higher = more congested.
        """
        score = 0.0

        # Device density factor (0-40 points)
        # 2.4GHz channels are narrower, so more devices = more congestion
        band = channel_band(ch)
        if band == "2.4GHz":
            score += min(40, dev_count * 4)  # 10 devices = maxed
        else:
            score += min(40, dev_count * 2)  # 5GHz has more capacity

        # AP density factor (0-25 points)
        # Too many APs on one channel = co-channel interference
        score += min(25, ap_count * 5)

        # Noise floor factor (0-20 points)
        # -90 dBm = clean, -70 dBm = noisy, -50 dBm = very noisy
        if noise_floor > -60:
            score += 20
        elif noise_floor > -70:
            score += 15
        elif noise_floor > -80:
            score += 8
        elif noise_floor > -85:
            score += 3

        # Overlapping channel penalty (2.4GHz only, channels not 1/6/11)
        if band == "2.4GHz" and ch not in (1, 6, 11):
            score += 15  # Non-standard channel selection = likely interference

        return min(100, int(score))

    # ── Channel Hopping Timeline ──────────────────────────────────

    def get_device_channel_timeline(self, bssid: str, max_entries: int = 50) -> list[dict[str, Any]]:  # type: ignore
        """
        Get channel hopping timeline for a specific device.
        Returns: [{timestamp, channel, band}]
        """
        with state.lock:
            dev = state.device_history.get(bssid)
            if not dev or not dev.channel_history:
                return []
            entries = dev.channel_history[-max_entries:]

        return [
            {
                "timestamp": ts,
                "channel": ch,
                "band": channel_band(ch),
            }
            for ts, ch in entries
        ]
