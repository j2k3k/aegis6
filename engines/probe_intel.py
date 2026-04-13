"""Probe request intelligence: network history, device clustering, MAC rotation, anomalies."""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

_SSID_CATEGORIES = {
    "marriott": "hotel", "hilton": "hotel", "hyatt": "hotel", "sheraton": "hotel", "westin": "hotel",
    "holiday_inn": "hotel", "best_western": "hotel", "radisson": "hotel", "ihg": "hotel",
    "delta": "airline", "united": "airline", "american": "airline", "southwest": "airline", "jetblue": "airline",
    "boingo": "airport", "airport": "airport", "terminal": "airport",
    "starbucks": "coffee", "google_starbucks": "coffee",
    "attwifi": "carrier", "xfinity": "carrier", "optimum": "carrier", "tmobile": "carrier", "verizon": "carrier",
    "corp": "corporate", "enterprise": "corporate", "internal": "corporate", "vpn": "corporate",
    "eduroam": "education", "university": "education", "campus": "education",
    ".gov": "government", "govwifi": "government",
}


def _categorize_ssid(ssid: str) -> Optional[str]:
    """Categorize SSID by known patterns."""
    lower = ssid.lower().replace(" ", "_").replace("-", "_")
    for pattern, category in _SSID_CATEGORIES.items():
        if pattern in lower:
            return category
    return None


@dataclass
class ProbeProfile:
    """Probe request profile for a single device MAC."""
    mac: str
    ssids: Set[str] = field(default_factory=set)
    ssid_timestamps: Dict[str, float] = field(default_factory=dict)
    first_seen: float = 0.0
    last_seen: float = 0.0
    probe_count: int = 0
    categories: Set[str] = field(default_factory=set)
    probe_sequence: deque = field(default_factory=lambda: deque(maxlen=500))
    # Burst profiling: timestamps of all recent probes (not just directed)
    probe_timestamps: deque = field(default_factory=lambda: deque(maxlen=1000))
    burst_flags: int = 0  # how many times this MAC has been flagged for bursts
    last_burst_time: float = 0.0  # timestamp of last burst flag


@dataclass
class DeviceCluster:
    """Group of MACs with similar probe profiles (likely same owner)."""
    macs: Set[str]
    shared_ssids: Set[str]
    similarity: float
    first_linked: float
    last_updated: float


class ProbeIntelEngine:
    """Probe request intelligence engine. Thread-safe: all public methods acquire _lock."""

    MIN_SHARED_SSIDS = 3
    CLUSTER_THRESHOLD = 0.5
    MAX_PROFILES = 2000
    ANALYSIS_INTERVAL = 30.0

    def __init__(self):
        self._lock = threading.Lock()
        self.profiles: Dict[str, ProbeProfile] = {}
        self.clusters: List[DeviceCluster] = []
        self._ssid_index: Dict[str, Set[str]] = defaultdict(set)
        self.rotation_links: Dict[Tuple[str, str], float] = {}
        self._last_analysis: float = 0.0

    def record_probe(self, mac: str, ssid: str, timestamp: float) -> None:
        """Record a directed probe request."""
        if not ssid or ssid == "<hidden>":
            return

        with self._lock:
            profile = self.profiles.get(mac)
            if profile is None:
                if len(self.profiles) >= self.MAX_PROFILES:
                    self._evict_oldest()
                profile = ProbeProfile(mac=mac, first_seen=timestamp, last_seen=timestamp)
                self.profiles[mac] = profile

            profile.last_seen = timestamp
            profile.probe_count += 1
            profile.ssids.add(ssid)
            profile.ssid_timestamps[ssid] = timestamp
            profile.probe_sequence.append((timestamp, ssid))
            profile.probe_timestamps.append(timestamp)

            cat = _categorize_ssid(ssid)
            if cat:
                profile.categories.add(cat)

            self._ssid_index[ssid].add(mac)

    def analyze(self, now: Optional[float] = None) -> List[dict[str, Any]]:
        """Run periodic analysis. Returns list of new intelligence findings."""
        now = now or time.time()
        with self._lock:
            if now - self._last_analysis < self.ANALYSIS_INTERVAL:
                return []
            self._last_analysis = now
            return (
                self._detect_mac_rotation(now)
                + self._cluster_devices(now)
                + self._detect_probe_anomalies(now)
            )

    def _detect_mac_rotation(self, now: float) -> List[dict[str, Any]]:
        """Detect MAC rotation from similar probe sets with timing patterns."""
        findings = []
        recent_cutoff, stale_cutoff = now - 120, now - 300

        recent = [
            (mac, p) for mac, p in self.profiles.items()
            if p.first_seen > recent_cutoff and len(p.ssids) >= 2
        ]
        stale = [
            (mac, p) for mac, p in self.profiles.items()
            if stale_cutoff < p.last_seen < recent_cutoff and len(p.ssids) >= 2
        ]

        for new_mac, new_p in recent:
            for old_mac, old_p in stale:
                if new_mac == old_mac:
                    continue
                sim = self._jaccard(new_p.ssids, old_p.ssids)
                if sim >= 0.6:
                    key = (old_mac, new_mac)
                    if key not in self.rotation_links:
                        self.rotation_links[key] = sim
                        shared = new_p.ssids & old_p.ssids
                        findings.append({
                            "type": "MAC_ROTATION_DETECTED",
                            "old_mac": old_mac,
                            "new_mac": new_mac,
                            "similarity": round(sim, 3),
                            "shared_ssids": sorted(shared),
                            "details": f"MAC rotation: {old_mac} → {new_mac} (Jaccard={sim:.2f}, shared={len(shared)} SSIDs)",
                        })
                        logger.info("[ProbeIntel] MAC rotation: %s → %s (sim=%.2f)", old_mac, new_mac, sim)

        return findings

    def _cluster_devices(self, now: float) -> List[dict[str, Any]]:
        """Cluster devices by probe set similarity (Jaccard > threshold)."""
        findings = []
        active = [
            (mac, p) for mac, p in self.profiles.items()
            if len(p.ssids) >= self.MIN_SHARED_SSIDS
        ]

        new_clusters, clustered = [], set()

        for i, (mac_a, pa) in enumerate(active):
            if mac_a in clustered:
                continue
            cluster_macs, cluster_ssids = {mac_a}, set(pa.ssids)

            for j in range(i + 1, len(active)):
                mac_b, pb = active[j]
                if mac_b in clustered:
                    continue
                shared = pa.ssids & pb.ssids
                if len(shared) < self.MIN_SHARED_SSIDS:
                    continue
                sim = self._jaccard(pa.ssids, pb.ssids)
                if sim >= self.CLUSTER_THRESHOLD:
                    cluster_macs.add(mac_b)
                    cluster_ssids &= pb.ssids
                    clustered.add(mac_b)

            if len(cluster_macs) >= 2:
                clustered.add(mac_a)
                cluster = DeviceCluster(macs=cluster_macs, shared_ssids=cluster_ssids, similarity=sim, first_linked=now, last_updated=now)
                new_clusters.append(cluster)

        existing_keys = {frozenset(c.macs) for c in self.clusters}
        for cluster in new_clusters:
            key = frozenset(cluster.macs)
            if key not in existing_keys:
                findings.append({
                    "type": "DEVICE_CLUSTER",
                    "macs": sorted(cluster.macs),
                    "shared_ssids": sorted(cluster.shared_ssids),
                    "similarity": round(cluster.similarity, 3),
                    "details": f"Device cluster: {len(cluster.macs)} devices share {len(cluster.shared_ssids)} SSIDs — likely same owner/organization",
                })

        self.clusters = new_clusters
        return findings

    def _detect_probe_anomalies(self, now: float) -> List[dict[str, Any]]:
        """Detect anomalous probe behavior changes (new SSIDs, rate spike)."""
        findings = []
        recent_cutoff = now - 60

        for mac, profile in self.profiles.items():
            if profile.probe_count < 10:
                continue

            recent_probes = [ssid for ts, ssid in profile.probe_sequence if ts > recent_cutoff]
            if len(recent_probes) < 3:
                continue

            recent_unique = set(recent_probes)
            old_ssids = {ssid for ts, ssid in profile.probe_sequence if ts <= recent_cutoff}
            new_ssids = recent_unique - old_ssids

            if old_ssids and len(new_ssids) > len(old_ssids) * 0.5:
                findings.append({
                    "type": "PROBE_BEHAVIOR_CHANGE",
                    "mac": mac,
                    "new_ssids": sorted(new_ssids),
                    "severity": "MEDIUM",
                    "details": f"{mac} suddenly probing {len(new_ssids)} new SSIDs (had {len(old_ssids)} before) — possible compromise or device swap",
                })

        return findings

    # --- Probe burst profiling ---

    # Burst detection thresholds
    BURST_WINDOW = 10.0       # seconds — window to measure probe density
    BURST_MIN_PROBES = 15     # minimum probes in window to be considered a burst
    BURST_MIN_SSIDS = 5       # minimum distinct SSIDs in window to flag recon
    BURST_COOLDOWN = 120.0    # seconds before re-flagging same MAC

    def check_probe_burst(self, mac: str) -> Optional[Dict[str, Any]]:
        """Check if a MAC is exhibiting probe burst behavior.

        A probe burst is a rapid sequence of probe requests targeting many SSIDs
        in a short window — characteristic of recon tools (airodump-ng, WiFi
        Pineapple, wifite, kismet active scan).

        Normal devices probe 1-3 known SSIDs at low frequency. Recon tools send
        10-50+ probes across many SSIDs within seconds.

        Returns:
            Dict with burst details if detected, None otherwise.
        """
        with self._lock:
            profile = self.profiles.get(mac)
            if not profile or len(profile.probe_timestamps) < self.BURST_MIN_PROBES:
                return None

            now = profile.probe_timestamps[-1]
            cutoff = now - self.BURST_WINDOW

            # Count probes in window
            recent_ts = [t for t in profile.probe_timestamps if t > cutoff]
            if len(recent_ts) < self.BURST_MIN_PROBES:
                return None

            # Count distinct SSIDs in window
            recent_ssids = {
                ssid for ts, ssid in profile.probe_sequence
                if ts > cutoff
            }

            if len(recent_ssids) < self.BURST_MIN_SSIDS:
                return None

            # Cooldown: don't re-flag within BURST_COOLDOWN of last flag
            if profile.burst_flags > 0:
                if now - profile.last_burst_time < self.BURST_COOLDOWN:
                    return None

            profile.burst_flags += 1
            profile.last_burst_time = now

            # Compute inter-probe interval stats
            intervals = [
                recent_ts[i] - recent_ts[i - 1]
                for i in range(1, len(recent_ts))
            ]
            avg_interval = sum(intervals) / len(intervals) if intervals else 0
            burst_rate = len(recent_ts) / self.BURST_WINDOW

            return {
                "mac": mac,
                "probe_count": len(recent_ts),
                "unique_ssids": len(recent_ssids),
                "ssids": sorted(recent_ssids),
                "window_sec": self.BURST_WINDOW,
                "avg_interval_ms": round(avg_interval * 1000, 1),
                "burst_rate": round(burst_rate, 1),
                "burst_flags": profile.burst_flags,
            }

    def get_burst_statistics(self) -> Dict[str, Any]:
        """Return burst detection stats across all tracked MACs."""
        with self._lock:
            flagged = [
                (mac, p.burst_flags)
                for mac, p in self.profiles.items()
                if p.burst_flags > 0
            ]
        return {
            "total_burst_flagged": len(flagged),
            "repeat_offenders": sum(1 for _, f in flagged if f > 1),
            "flagged_macs": [{"mac": m, "flags": f} for m, f in flagged[:20]],
        }

    def _jaccard(self, a: Set[str], b: Set[str]) -> float:
        """Jaccard similarity index."""
        if not a and not b:
            return 0.0
        intersection, union = len(a & b), len(a | b)
        return intersection / union if union > 0 else 0.0

    def _evict_oldest(self) -> None:
        """Remove oldest 10% of profiles when at capacity."""
        if not self.profiles:
            return
        by_age = sorted(self.profiles.items(), key=lambda x: x[1].last_seen)
        evict_count = max(1, len(by_age) // 10)
        for mac, _ in by_age[:evict_count]:
            profile = self.profiles.pop(mac)
            for ssid in profile.ssids:
                self._ssid_index[ssid].discard(mac)

    def get_profile(self, mac: str) -> Optional[dict[str, Any]]:
        """Get probe profile for a MAC."""
        with self._lock:
            p = self.profiles.get(mac)
            if not p:
                return None
            return {
                "mac": p.mac, "ssids": sorted(p.ssids), "categories": sorted(p.categories),
                "probe_count": p.probe_count, "first_seen": p.first_seen, "last_seen": p.last_seen,
            }

    def get_ssid_devices(self, ssid: str) -> List[str]:
        """Get all MACs that have probed for a given SSID."""
        with self._lock:
            return sorted(self._ssid_index.get(ssid, set()))

    def get_clusters(self) -> List[dict[str, Any]]:
        """Return all device clusters."""
        with self._lock:
            return [
                {"macs": sorted(c.macs), "shared_ssids": sorted(c.shared_ssids), "similarity": round(c.similarity, 3)}
                for c in self.clusters
            ]

    def get_rotation_links(self) -> List[dict[str, Any]]:
        """Return detected MAC rotation links."""
        with self._lock:
            return [{"old_mac": old, "new_mac": new, "similarity": round(sim, 3)} for (old, new), sim in self.rotation_links.items()]

    def get_rotations(self, limit: int = 20) -> List[dict[str, Any]]:
        """Return detected MAC rotation links (alias for SSE emitter)."""
        return self.get_rotation_links()[:limit]

    def get_statistics(self) -> dict[str, Any]:
        """Engine statistics for SSE emission."""
        with self._lock:
            return {
                "total_clients": len(self.profiles),
                "rotations_detected": len(self.rotation_links),
                "clusters": len(self.clusters),
                "ssids_tracked": len(self._ssid_index),
            }

    def get_network_intel(self, ssid: str) -> dict[str, Any]:
        """Get intelligence about a specific network SSID."""
        with self._lock:
            macs = self._ssid_index.get(ssid, set())
            return {
                "ssid": ssid, "category": _categorize_ssid(ssid),
                "device_count": len(macs), "devices": sorted(macs)[:50],
            }
