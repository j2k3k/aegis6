"""Exfiltration & sustained flow detection via traffic patterns."""

from __future__ import annotations

import logging
import numpy as np
from typing import Optional

from config import CONFIG, typed_config
from state import state
from utils.validation import validate_mac, validate_timestamp

logger = logging.getLogger(__name__)


def check_exfil_pattern(bssid: str, timestamp: float, frame_size: int) -> Optional[str]:
    """Detect exfil: volume spike, burst, or regular timing anomaly."""
    try:
        bssid = validate_mac(bssid)
        timestamp = validate_timestamp(timestamp, caller="check_exfil_pattern")
        frame_size = int(frame_size)
        if frame_size < 0 or frame_size > 65535:
            raise ValueError(f"Frame size out of range: {frame_size}")
    except (ValueError, TypeError) as e:
        logger.warning(f"Invalid input in check_exfil_pattern: {e}")
        return None

    tc = typed_config()
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return None

        dev.data_bytes.append((timestamp, frame_size))
        dev.burst_frames.append(timestamp)

        vol_window = tc.detection.exfil_volume_window
        vol_thresh = tc.detection.exfil_volume_threshold
        total = sum(sz for t, sz in dev.data_bytes if timestamp - t < vol_window)
        if total > vol_thresh:
            return "VOLUME_EXFIL"

        burst_window = tc.detection.exfil_timing_burst_window
        burst_thresh = tc.detection.exfil_timing_burst_count
        recent = [t for t in dev.burst_frames if timestamp - t < burst_window]
        if len(recent) >= burst_thresh:
            return "BURST_EXFIL"

        if len(dev.times) >= 20:
            time_list = list(dev.times)[-30:]
            if len(time_list) >= 3:
                intervals = np.diff(time_list)
                if len(intervals) >= 2:
                    cv = float(np.std(intervals)) / max(float(np.mean(intervals)), 0.001)
                    if cv < 0.05:
                        return "REGULAR_TIMING_EXFIL"

    return None


def track_sustained_flow(src: str, dst: str, timestamp: float, frame_size: int) -> None:
    """Track data flows between device pairs."""
    try:
        src = validate_mac(src)
        dst = validate_mac(dst)
        timestamp = validate_timestamp(timestamp, caller="track_sustained_flow")
        frame_size = int(frame_size)
        if frame_size < 0 or frame_size > 65535:
            raise ValueError(f"Frame size out of range: {frame_size}")
    except (ValueError, TypeError) as e:
        logger.debug(f"Invalid input in track_sustained_flow: {e}")
        return

    if dst.lower() == "ff:ff:ff:ff:ff:ff":
        return

    pair = (src.upper(), dst.upper())
    with state.lock:
        state.sustained_flow_tracker[pair].append((timestamp, frame_size))


def check_sustained_flow(src: str, timestamp: float) -> Optional[str]:
    """Detect sustained high-throughput flows (>30s, >10 fps, consistent sizes)."""
    try:
        src = validate_mac(src)
        timestamp = validate_timestamp(timestamp, caller="check_sustained_flow")
    except (ValueError, TypeError) as e:
        logger.warning(f"Invalid input in check_sustained_flow: {e}")
        return None

    flow_window = CONFIG.get("sustained_flow_window", 60)
    flow_min_frames = CONFIG.get("sustained_flow_min_frames", 50)
    flow_min_rate = CONFIG.get("sustained_flow_min_rate", 10)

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

            sizes = [sz for _, sz in recent]
            mean_sz = sum(sizes) / len(sizes)
            if mean_sz < 50:
                continue

            variance = sum((s - mean_sz)**2 for s in sizes) / len(sizes)
            cv = (variance ** 0.5) / mean_sz if mean_sz > 0 else 999

            dst = pair[1]
            return (f"Sustained flow: {src} → {dst}, {len(recent)} frames "
                    f"in {duration:.0f}s ({rate:.1f} fps, avg {mean_sz:.0f}B, cv={cv:.2f})")

    return None
