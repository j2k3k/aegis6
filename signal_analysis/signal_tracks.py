"""
Aegis-6 Multi-Signal Track Detection — Sprint 4

DBSCAN-based clustering on per-BSSID RSSI history to detect when a single
BSSID has multiple distinct signal sources (strong evil twin indicator).

Two legitimate transmitters at different distances produce bimodal RSSI
distributions — this is extremely hard for an attacker to mask.

Algorithm:
1. Collect RSSI samples (from DeviceState.signal_history, up to 200 pts)
2. Run 1D DBSCAN with eps=5dBm, min_samples=5
3. If 2+ clusters found with >10dBm separation → MULTI_SIGNAL_TRACK alert
4. Return cluster metadata for visualization (centers, sizes, spreads)
"""

import logging
import time
from typing import List, Dict, Optional, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)

# ── Configuration ─────────────────────────────────────────────────────────

DBSCAN_EPS = 5.0         # dBm — max distance between samples in same cluster
DBSCAN_MIN_SAMPLES = 5   # minimum samples to form a cluster
SEPARATION_THRESHOLD = 10.0  # dBm — min separation between clusters to alert
MIN_HISTORY_LEN = 15     # need at least this many RSSI samples to analyze


# ── 1D DBSCAN (no sklearn dependency) ─────────────────────────────────────

def _dbscan_1d(values: List[float], eps: float, min_samples: int) -> List[int]:
    """Minimal 1D DBSCAN. Returns cluster labels (-1 = noise).

    O(n²) but n ≤ 200 so this is fine.
    """
    n = len(values)
    labels = [-1] * n
    cluster_id = 0

    visited = [False] * n
    sorted_indices = sorted(range(n), key=lambda i: values[i])

    for idx in sorted_indices:
        if visited[idx]:
            continue
        visited[idx] = True

        # Find neighbors
        neighbors = [j for j in range(n) if abs(values[j] - values[idx]) <= eps]

        if len(neighbors) < min_samples:
            continue  # noise point (for now)

        # Expand cluster
        labels[idx] = cluster_id
        seed_set = list(neighbors)
        i = 0
        while i < len(seed_set):
            q = seed_set[i]
            if not visited[q]:
                visited[q] = True
                q_neighbors = [j for j in range(n) if abs(values[j] - values[q]) <= eps]
                if len(q_neighbors) >= min_samples:
                    seed_set.extend([j for j in q_neighbors if j not in seed_set])
            if labels[q] == -1:
                labels[q] = cluster_id
            i += 1

        cluster_id += 1

    return labels


# ── Signal Track Analysis ─────────────────────────────────────────────────

def analyze_signal_tracks(rssi_history: list) -> dict:
    """Analyze RSSI history for multi-track (bimodal+) signal patterns.

    Args:
        rssi_history: List of RSSI values (dBm), most recent last.

    Returns:
        {
            "track_count": int,          # number of distinct signal clusters
            "clusters": [                # sorted by center (strongest first)
                {
                    "center": float,     # cluster centroid (dBm)
                    "size": int,         # number of samples
                    "std": float,        # standard deviation
                    "min": float,
                    "max": float,
                    "pct": float,        # percentage of total samples
                },
                ...
            ],
            "max_separation": float,     # max distance between any two clusters
            "is_multi_track": bool,      # True if 2+ clusters with sufficient separation
            "noise_count": int,          # samples not assigned to any cluster
            "sample_count": int,         # total samples analyzed
            "histogram": list,           # [{bin_center, count}, ...] for visualization
        }
    """
    if len(rssi_history) < MIN_HISTORY_LEN:
        return {
            "track_count": 0,
            "clusters": [],
            "max_separation": 0,
            "is_multi_track": False,
            "noise_count": 0,
            "sample_count": len(rssi_history),
            "histogram": [],
        }

    values = [float(v) for v in rssi_history]
    labels = _dbscan_1d(values, eps=DBSCAN_EPS, min_samples=DBSCAN_MIN_SAMPLES)

    # Group by cluster
    cluster_map = defaultdict(list)
    noise_count = 0
    for val, lbl in zip(values, labels):
        if lbl == -1:
            noise_count += 1
        else:
            cluster_map[lbl].append(val)

    # Build cluster info
    clusters = []
    for cid in sorted(cluster_map.keys()):
        samples = cluster_map[cid]
        n = len(samples)
        center = sum(samples) / n
        variance = sum((s - center) ** 2 for s in samples) / n
        std = variance ** 0.5
        clusters.append({
            "center": round(center, 1),
            "size": n,
            "std": round(std, 1),
            "min": round(min(samples), 1),
            "max": round(max(samples), 1),
            "pct": round(100 * n / len(values), 1),
        })

    # Sort by center descending (strongest signal first)
    clusters.sort(key=lambda c: c["center"], reverse=True)

    # Max separation between any two cluster centers
    max_sep = 0
    for i in range(len(clusters)):
        for j in range(i + 1, len(clusters)):
            sep = abs(clusters[i]["center"] - clusters[j]["center"])
            if sep > max_sep:
                max_sep = sep

    is_multi = len(clusters) >= 2 and max_sep >= SEPARATION_THRESHOLD

    # Build histogram for visualization (2dBm bins)
    hist = _build_histogram(values, bin_width=2)

    return {
        "track_count": len(clusters),
        "clusters": clusters,
        "max_separation": round(max_sep, 1),
        "is_multi_track": is_multi,
        "noise_count": noise_count,
        "sample_count": len(values),
        "histogram": hist,
    }


def _build_histogram(values: List[float], bin_width: float = 2.0) -> list:
    """Build histogram bins for RSSI visualization."""
    if not values:
        return []
    lo = int(min(values) // bin_width) * bin_width
    hi = int(max(values) // bin_width + 1) * bin_width
    bins = {}
    for v in values:
        b = int(v // bin_width) * bin_width + bin_width / 2
        bins[b] = bins.get(b, 0) + 1
    result = []
    b = lo + bin_width / 2
    while b <= hi + bin_width / 2:
        result.append({"bin_center": round(b, 1), "count": bins.get(round(b, 1), 0)})
        b += bin_width
    return result


# ── Batch analysis for all devices ────────────────────────────────────────

def get_multi_track_devices() -> List[dict]:
    """Scan all devices for multi-signal-track anomalies.

    Returns list of devices with is_multi_track=True.
    """
    from state import state

    results = []
    for bssid, dev in state.device_history.items():
        if len(dev.signal_history) < MIN_HISTORY_LEN:
            continue
        analysis = analyze_signal_tracks(list(dev.signal_history))
        if analysis["is_multi_track"]:
            results.append({
                "bssid": bssid,
                "vendor": getattr(dev, "vendor", "Unknown"),
                "ssid": getattr(dev, "last_ssid", ""),
                **analysis,
            })

    results.sort(key=lambda x: x["max_separation"], reverse=True)
    return results
