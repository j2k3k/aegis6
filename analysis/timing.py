"""Inter-frame timing analysis."""
from __future__ import annotations
from typing import Tuple

import numpy as np

from config import CONFIG
from state import state


def analyze_timing(bssid: str, timestamp: float) -> Tuple[float, str]:
    """Analyze inter-frame timing for anomalies."""
    with state.lock:
        dev = state.device_history.get(bssid)
        if not dev:
            return 0.0, "NORMAL"

        dev.times.append(timestamp)

        if len(dev.times) < 3:
            return 0.0, "NORMAL"

        intervals = np.diff(list(dev.times)[-50:])
        if len(intervals) == 0:
            return 0.0, "NORMAL"

        jitter = float(np.std(intervals) * 1000)

        # Burst detection: many frames in short window
        burst_window = CONFIG["exfil_timing_burst_window"]
        burst_threshold = CONFIG["exfil_timing_burst_count"]
        recent = [t for t in dev.burst_frames if timestamp - t < burst_window]
        if len(recent) >= burst_threshold:
            return jitter, "BURST_EXFIL"

        if jitter > CONFIG["jitter_threshold"]:
            return jitter, "HIGH_JITTER"

        return jitter, "NORMAL"
