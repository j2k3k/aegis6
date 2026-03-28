"""
Probe Request Intelligence
==========================

Extracts intelligence from directed probe requests:

1. **Network history** — SSIDs a device has probed reveal previously connected networks
2. **Device clustering** — Devices probing for the same set of SSIDs may be
   owned by the same person or belong to the same organization
3. **MAC rotation tracking** — Probe set similarity links randomized MACs
4. **Anomaly detection** — Sudden changes in probe behavior signal compromise

Directed probes are a passive intelligence goldmine.  A device probing for
"Marriott_WiFi" and "Delta_SkyClub" reveals travel patterns.  A device probing
for "CorpNet-WPA3" reveals organizational affiliation.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# Categories of well-known SSIDs for classification
_SSID_CATEGORIES = {
    # Hotels
    "marriott": "hotel", "hilton": "hotel", "hyatt": "hotel",
    "sheraton": "hotel", "westin": "hotel", "holiday_inn": "hotel",
    "best_western": "hotel", "radisson": "hotel", "ihg": "hotel",
    # Airlines / airports
    "delta": "airline", "united": "airline", "american": "airline",
    "southwest": "airline", "jetblue": "airline",
    "boingo": "airport", "airport": "airport", "terminal": "airport",
    # Coffee / retail
    "starbucks": "coffee", "google_starbucks": "coffee",
    "attwifi": "carrier", "xfinity": "carrier", "optimum": "carrier",
    "tmobile": "carrier", "verizon": "carrier",
    # Corporate indicators
    "corp": "corporate", "enterprise": "corporate", "internal": "corporate",
    "vpn": "corporate",
    # Education
    "eduroam": "education", "university": "education", "campus": "education",
    # Government
    ".gov": "government", "govwifi": "government",
}


def _categorize_ssid(ssid: str) -> Optional[str]:
    """Attempt to categorize an SSID by known patterns."""
    lower = ssid.lower().replace(" ", "_").replace("-", "_")
    for pattern, category in _SSID_CATEGORIES.items():
        if pattern in lower:
            return category
    return None


@dataclass
class ProbeProfile:
    """Probe request profile for a single device (MAC)."""
    mac: str
    ssids: Set[str] = field(default_factory=set)
    ssid_timestamps: Dict[str, float] = field(default_factory=dict)
    first_seen: float = 0.0
    last_seen: float = 0.0
    probe_count: int = 0
    categories: Set[str] = field(default_factory=set)
    # For MAC rotation detection: ordered list of (timestamp, ssid)
    probe_sequence: deque = field(
        default_factory=lambda: deque(maxlen=500))


@dataclass
class DeviceCluster:
    """A group of MACs with similar probe profiles (likely same owner)."""
    macs: Set[str]
    shared_ssids: Set[str]
    similarity: float
    first_linked: float
    last_updated: float


class ProbeIntelEngine:
    """
    Probe request intelligence engine.

    Thread-safe: all public methods acquire ``_lock``.
    """

    # Minimum shared SSIDs for clustering
    MIN_SHARED_SSIDS = 3
    # Similarity threshold for clustering (Jaccard index)
    CLUSTER_THRESHOLD = 0.5
    # Max profiles to track
    MAX_PROFILES = 2000
    # Analysis interval
    ANALYSIS_INTERVAL = 30.0

    def __init__(self):
        self._lock = threading.Lock()
        self.profiles: Dict[str, ProbeProfile] = {}
        self.clusters: List[DeviceCluster] = []
        # SSID → set of MACs that probe for it
        self._ssid_index: Dict[str, Set[str]] = defaultdict(set)
        # MAC rotation candidates: (old_mac, new_mac) → similarity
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
                profile = ProbeProfile(
                    mac=mac, first_seen=timestamp, last_seen=timestamp)
                self.profiles[mac] = profile

            profile.last_seen = timestamp
            profile.probe_count += 1
            profile.ssids.add(ssid)
            profile.ssid_timestamps[ssid] = timestamp
            profile.probe_sequence.append((timestamp, ssid))

            cat = _categorize_ssid(ssid)
            if cat:
                profile.categories.add(cat)

            self._ssid_index[ssid].add(mac)

    def analyze(self, now: Optional[float] = None) -> List[dict]:
        """
        Run periodic analysis.

        Returns list of new intelligence findings.
        """
        now = now or time.time()
        with self._lock:
            if now - self._last_analysis < self.ANALYSIS_INTERVAL:
                return []
            self._last_analysis = now
            findings = []
            findings.extend(self._detect_mac_rotation(now))
            findings.extend(self._cluster_devices(now))
            findings.extend(self._detect_probe_anomalies(now))
            return findings

    def _detect_mac_rotation(self, now: float) -> List[dict]:
        """
        Detect MAC rotation by finding MACs with similar probe sets
        where one recently disappeared and another recently appeared.
        """
        findings = []
        recent_cutoff = now - 120  # appeared in last 2 minutes
        stale_cutoff = now - 300   # disappeared 1-5 minutes ago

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
                        findings.append({
                            "type": "MAC_ROTATION_DETECTED",
                            "old_mac": old_mac,
                            "new_mac": new_mac,
                            "similarity": round(sim, 3),
                            "shared_ssids": sorted(new_p.ssids & old_p.ssids),
                            "details": (
                                f"MAC rotation: {old_mac} → {new_mac} "
                                f"(Jaccard={sim:.2f}, "
                                f"shared={len(new_p.ssids & old_p.ssids)} SSIDs)"
                            ),
                        })
                        logger.info(
                            "[ProbeIntel] MAC rotation: %s → %s (sim=%.2f)",
                            old_mac, new_mac, sim)

        return findings

    def _cluster_devices(self, now: float) -> List[dict]:
        """
        Cluster devices by probe set similarity.

        Devices probing for 3+ shared SSIDs with Jaccard > threshold
        are likely owned by the same person/org.
        """
        findings = []
        active = [
            (mac, p) for mac, p in self.profiles.items()
            if len(p.ssids) >= self.MIN_SHARED_SSIDS
        ]

        # Build new clusters
        new_clusters = []
        clustered = set()

        for i, (mac_a, pa) in enumerate(active):
            if mac_a in clustered:
                continue
            cluster_macs = {mac_a}
            cluster_ssids = set(pa.ssids)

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
                cluster = DeviceCluster(
                    macs=cluster_macs,
                    shared_ssids=cluster_ssids,
                    similarity=sim,
                    first_linked=now,
                    last_updated=now,
                )
                new_clusters.append(cluster)

        # Report new clusters (not previously seen)
        existing_keys = {frozenset(c.macs) for c in self.clusters}
        for cluster in new_clusters:
            key = frozenset(cluster.macs)
            if key not in existing_keys:
                findings.append({
                    "type": "DEVICE_CLUSTER",
                    "macs": sorted(cluster.macs),
                    "shared_ssids": sorted(cluster.shared_ssids),
                    "similarity": round(cluster.similarity, 3),
                    "details": (
                        f"Device cluster: {len(cluster.macs)} devices share "
                        f"{len(cluster.shared_ssids)} SSIDs — likely same "
                        f"owner/organization"
                    ),
                })

        self.clusters = new_clusters
        return findings

    def _detect_probe_anomalies(self, now: float) -> List[dict]:
        """
        Detect anomalous probe behavior changes.

        - Device suddenly probing for networks it's never probed before
        - Significant increase in probe rate
        """
        findings = []
        recent_cutoff = now - 60

        for mac, profile in self.profiles.items():
            if profile.probe_count < 10:
                continue

            # Check for sudden new SSIDs (>50% of probe set is new in last 60s)
            recent_probes = [
                ssid for ts, ssid in profile.probe_sequence
                if ts > recent_cutoff
            ]
            if len(recent_probes) < 3:
                continue

            recent_unique = set(recent_probes)
            # SSIDs from before this window
            old_ssids = {
                ssid for ts, ssid in profile.probe_sequence
                if ts <= recent_cutoff
            }
            new_ssids = recent_unique - old_ssids

            if old_ssids and len(new_ssids) > len(old_ssids) * 0.5:
                findings.append({
                    "type": "PROBE_BEHAVIOR_CHANGE",
                    "mac": mac,
                    "new_ssids": sorted(new_ssids),
                    "severity": "MEDIUM",
                    "details": (
                        f"{mac} suddenly probing {len(new_ssids)} new SSIDs "
                        f"(had {len(old_ssids)} before) — possible compromise "
                        f"or device swap"
                    ),
                })

        return findings

    def _jaccard(self, a: Set, b: Set) -> float:
        """Jaccard similarity index."""
        if not a and not b:
            return 0.0
        intersection = len(a & b)
        union = len(a | b)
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

    # ----- query interface -----

    def get_profile(self, mac: str) -> Optional[dict]:
        """Get probe profile for a MAC."""
        with self._lock:
            p = self.profiles.get(mac)
            if not p:
                return None
            return {
                "mac": p.mac,
                "ssids": sorted(p.ssids),
                "categories": sorted(p.categories),
                "probe_count": p.probe_count,
                "first_seen": p.first_seen,
                "last_seen": p.last_seen,
            }

    def get_ssid_devices(self, ssid: str) -> List[str]:
        """Get all MACs that have probed for a given SSID."""
        with self._lock:
            return sorted(self._ssid_index.get(ssid, set()))

    def get_clusters(self) -> List[dict]:
        """Return all device clusters."""
        with self._lock:
            return [
                {
                    "macs": sorted(c.macs),
                    "shared_ssids": sorted(c.shared_ssids),
                    "similarity": round(c.similarity, 3),
                }
                for c in self.clusters
            ]

    def get_rotation_links(self) -> List[dict]:
        """Return detected MAC rotation links."""
        with self._lock:
            return [
                {"old_mac": old, "new_mac": new, "similarity": round(sim, 3)}
                for (old, new), sim in self.rotation_links.items()
            ]

    def get_rotations(self, limit: int = 20) -> List[dict]:
        """Return detected MAC rotation links (alias for SSE emitter)."""
        return self.get_rotation_links()[:limit]

    def get_statistics(self) -> dict:
        """Engine statistics for SSE emission."""
        with self._lock:
            return {
                "total_clients": len(self.profiles),
                "rotations_detected": len(self.rotation_links),
                "clusters": len(self.clusters),
                "ssids_tracked": len(self._ssid_index),
            }

    def get_network_intel(self, ssid: str) -> dict:
        """Get intelligence about a specific network SSID."""
        with self._lock:
            macs = self._ssid_index.get(ssid, set())
            category = _categorize_ssid(ssid)
            return {
                "ssid": ssid,
                "category": category,
                "device_count": len(macs),
                "devices": sorted(macs)[:50],  # cap for API response size
            }
