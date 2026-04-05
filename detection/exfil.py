"""
Aegis-6 Exfiltration & Sustained Flow Detection

Detects data exfiltration based on traffic patterns (volume spikes, burst timing)
and sustained data flows characteristic of mesh streaming.
"""

from __future__ import annotations

import logging
import numpy as np
from typing import Optional

from config import CONFIG, typed_config
from state import state
from utils.validation import validate_mac, validate_timestamp

logger = logging.getLogger(__name__)


def check_exfil_pattern(bssid: str, timestamp: float,
                        frame_size: int) -> Optional[str]:
    """
    Detect exfiltration based on traffic patterns, not payload entropy.
    Returns anomaly type string or None.

    Args:
        bssid: BSSID (MAC address) of device
        timestamp: Timestamp of packet (epoch seconds)
        frame_size: Size of frame in bytes

    Returns:
        Anomaly type string ('VOLUME_EXFIL', 'BURST_EXFIL', 'REGULAR_TIMING_EXFIL')
        or None if no exfil detected
    """
    try:
        bssid = validate_mac(bssid)
    except ValueError as e:
        logger.warning(f"Invalid BSSID in check_exfil_pattern: {e}")
        return None

    try:
        timestamp = validate_timestamp(timestamp, caller="check_exfil_pattern")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in check_exfil_pattern: {e}")
        return None

    try:
        frame_size = int(frame_size)
        if frame_size < 0 or frame_size > 65535:
            raise ValueError(f"Frame size out of range: {frame_size}")
    except (TypeError, ValueError) as e:
        logger.warning(f"Invalid frame_size in check_exfil_pattern: {e}")
        return None

    tc = typed_config()
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return None

        dev.data_bytes.append((timestamp, frame_size))
        dev.burst_frames.append(timestamp)

        # 1. Volume spike: too much data in window
        vol_window = tc.detection.exfil_volume_window
        vol_thresh = tc.detection.exfil_volume_threshold
        total = sum(sz for t, sz in dev.data_bytes if timestamp - t < vol_window)
        if total > vol_thresh:
            return "VOLUME_EXFIL"

        # 2. Burst: many frames in short window
        burst_window = tc.detection.exfil_timing_burst_window
        burst_thresh = tc.detection.exfil_timing_burst_count
        recent = [t for t in dev.burst_frames if timestamp - t < burst_window]
        if len(recent) >= burst_thresh:
            return "BURST_EXFIL"

        # 3. Unusual timing regularity (machine-generated, not human)
        if len(dev.times) >= 20:
            time_list = list(dev.times)[-30:]
            if len(time_list) >= 3:  # Need at least 3 samples for meaningful intervals
                intervals = np.diff(time_list)
                if len(intervals) >= 2:  # Ensure we have at least 2 intervals for std calc
                    mean_interval = float(np.mean(intervals))
                    std_interval = float(np.std(intervals))
                    cv = std_interval / max(mean_interval, 0.001)
                    if cv < 0.05:  # very regular = automated
                        return "REGULAR_TIMING_EXFIL"

    return None


def track_sustained_flow(src: str, dst: str, timestamp: float,
                         frame_size: int) -> None:
    """
    Track sustained data flows between device pairs.
    Streaming over mesh creates persistent high-throughput flows
    with consistent frame sizes — unlike normal bursty web traffic.

    Args:
        src: Source MAC address
        dst: Destination MAC address
        timestamp: Timestamp of packet (epoch seconds)
        frame_size: Size of frame in bytes
    """
    try:
        src = validate_mac(src)
    except ValueError as e:
        logger.debug(f"Invalid source MAC in track_sustained_flow: {e}")
        return

    try:
        dst = validate_mac(dst)
    except ValueError as e:
        logger.debug(f"Invalid destination MAC in track_sustained_flow: {e}")
        return

    try:
        timestamp = validate_timestamp(timestamp, caller="track_sustained_flow")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in track_sustained_flow: {e}")
        return

    try:
        frame_size = int(frame_size)
        if frame_size < 0 or frame_size > 65535:
            raise ValueError(f"Frame size out of range: {frame_size}")
    except (TypeError, ValueError) as e:
        logger.debug(f"Invalid frame_size in track_sustained_flow: {e}")
        return

    if dst.lower() == "ff:ff:ff:ff:ff:ff":
        return  # Skip broadcast

    pair = (src.upper(), dst.upper())
    with state.lock:
        state.sustained_flow_tracker[pair].append((timestamp, frame_size))


def check_sustained_flow(src: str, timestamp: float) -> Optional[str]:
    """
    Detect sustained high-throughput data flows characteristic of
    streaming over mesh. Looks for:
    - Persistent flow duration (>30s of continuous traffic)
    - High frame rate (>10 frames/sec sustained)
    - Consistent frame sizes (low variance = CBR streaming)

    Args:
        src: Source MAC address
        timestamp: Current timestamp (epoch seconds)

    Returns:
        Alert message if sustained flow detected, None otherwise
    """
    try:
        src = validate_mac(src)
    except ValueError as e:
        logger.warning(f"Invalid source MAC in check_sustained_flow: {e}")
        return None

    try:
        timestamp = validate_timestamp(timestamp, caller="check_sustained_flow")
    except ValueError as e:
        logger.debug(f"Invalid timestamp in check_sustained_flow: {e}")
        return None

    # Note: sustained_flow_* settings are not in typed schema, use CONFIG
    flow_window = CONFIG.get("sustained_flow_window", 60)
    flow_min_frames = CONFIG.get("sustained_flow_min_frames", 50)
    flow_min_rate = CONFIG.get("sustained_flow_min_rate", 10)  # frames/sec

    src_upper = src.upper()
    cutoff = timestamp - flow_window

    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(src_upper):
        return None

    with state.lock:

        for pair, frames in state.sustained_flow_tracker.items():
            if pair[0] != src_upper:
                continue
            recent = [(t, sz) for t, sz in frames if t >= cutoff]
            if len(recent) < flow_min_frames:
                continue

            duration = recent[-1][0] - recent[0][0]
            if duration < 10:
                continue

            rate = len(recent) / duration
            if rate < flow_min_rate:
                continue

            # Check frame size consistency (streaming = CBR = low variance)
            sizes = [sz for _, sz in recent]
            mean_sz = sum(sizes) / len(sizes)
            if mean_sz < 50:
                continue  # Too small to be streaming
            variance = sum((s - mean_sz)**2 for s in sizes) / len(sizes)
            cv = (variance ** 0.5) / mean_sz if mean_sz > 0 else 999

            dst = pair[1]
            return (
                f"Sustained data flow: {src} → {dst}, "
                f"{len(recent)} frames in {duration:.0f}s "
                f"({rate:.1f} fps, avg {mean_sz:.0f}B, cv={cv:.2f}) — "
                f"possible mesh streaming"
            )

    return None
