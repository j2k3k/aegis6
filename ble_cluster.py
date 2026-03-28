"""
BLE Identity Clustering Engine
==============================

Groups BLE advertisements by feature vector to track devices through
MAC address randomization. Unlike WiFi MAC de-randomization (which uses
IE fingerprints and SN continuity), BLE clustering relies on:

1. **Advertising payload fingerprint** — manufacturer-specific data, service
   UUIDs, TX power, and advertising interval patterns persist across MAC
   rotations.
2. **Temporal correlation** — old MAC disappears and new MAC appears within
   a few seconds from the same physical location (similar RSSI).
3. **Address-carryover detection** — BLE stacks rotate MAC on a timer
   (typically 15 min) but payload updates are asynchronous, creating a
   brief window where old payload appears on new MAC.

References:
- "Tracking Anonymized Bluetooth Devices" (PoPETS 2019)
- "Breaking BLE MAC Address Randomization with Allowlist-Based Side Channels"
  (ACM TOPS 2025)
"""

from __future__ import annotations

import logging
import threading
import time
import hashlib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class BLEFingerprint:
    """Feature vector for a BLE advertisement."""
    mac: str
    first_seen: float
    last_seen: float
    rssi_samples: list = field(default_factory=list)  # last N RSSI values
    service_uuids: set = field(default_factory=set)
    mfr_data_hash: str = ""  # SHA-256 of manufacturer-specific data
    tx_power: Optional[int] = None
    adv_interval_ms: float = 0.0  # estimated advertising interval
    name: str = ""
    scan_count: int = 0

    @property
    def avg_rssi(self) -> float:
        if not self.rssi_samples:
            return -100
        return sum(self.rssi_samples) / len(self.rssi_samples)

    def payload_hash(self) -> str:
        """Stable hash of the advertising payload features."""
        parts = [
            ",".join(sorted(self.service_uuids)),
            self.mfr_data_hash,
            str(self.tx_power) if self.tx_power is not None else "",
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


@dataclass
class BLECluster:
    """A group of BLE MACs believed to be the same physical device."""
    cluster_id: str
    macs: set = field(default_factory=set)
    payload_hash: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    confidence: float = 0.0
    rotation_count: int = 0  # number of MAC rotations detected


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class BLEClusterEngine:
    """
    Clusters BLE devices by advertising payload similarity and temporal
    correlation to defeat MAC address randomization.
    """

    # Thresholds
    RSSI_MATCH_TOLERANCE = 15     # dBm — max RSSI diff for same-device guess
    TEMPORAL_WINDOW = 30.0         # seconds — max gap between old/new MAC
    MIN_PAYLOAD_MATCH = 0.6        # Jaccard similarity threshold for service UUIDs
    MAX_CLUSTER_SIZE = 20          # safety cap
    ANALYSIS_INTERVAL = 10.0       # seconds between analysis passes

    def __init__(self):
        self._lock = threading.Lock()
        self._fingerprints: Dict[str, BLEFingerprint] = {}  # mac → fingerprint
        self._clusters: Dict[str, BLECluster] = {}  # cluster_id → cluster
        self._mac_to_cluster: Dict[str, str] = {}  # mac → cluster_id
        self._disappeared: deque = deque(maxlen=500)  # (mac, timestamp, fingerprint)
        self._last_analysis: float = 0.0

    def record(self, mac: str, timestamp: float, rssi: int,
               name: str = "", services: Optional[List[str]] = None,
               mfr_data: Optional[dict] = None, tx_power: Optional[int] = None) -> None:
        """Record a BLE advertisement observation."""
        mac = mac.upper()
        mfr_hash = ""
        if mfr_data:
            # Hash manufacturer data for stable comparison
            raw = str(sorted(mfr_data.items())).encode()
            mfr_hash = hashlib.sha256(raw).hexdigest()[:16]

        with self._lock:
            if mac in self._fingerprints:
                fp = self._fingerprints[mac]
                fp.last_seen = timestamp
                fp.scan_count += 1
                fp.rssi_samples.append(rssi)
                if len(fp.rssi_samples) > 50:
                    fp.rssi_samples = fp.rssi_samples[-50:]
                if services:
                    fp.service_uuids.update(services)
                if mfr_hash:
                    fp.mfr_data_hash = mfr_hash
                if tx_power is not None:
                    fp.tx_power = tx_power
                if name and name != "Unknown":
                    fp.name = name
            else:
                fp = BLEFingerprint(
                    mac=mac, first_seen=timestamp, last_seen=timestamp,
                    rssi_samples=[rssi], name=name or "",
                    service_uuids=set(services) if services else set(),
                    mfr_data_hash=mfr_hash, tx_power=tx_power,
                    scan_count=1,
                )
                self._fingerprints[mac] = fp

    def analyze(self, now: Optional[float] = None) -> List[dict]:
        """
        Periodic analysis: detect MAC rotations and cluster devices.

        Returns list of newly detected rotation events.
        """
        now = now or time.time()
        if now - self._last_analysis < self.ANALYSIS_INTERVAL:
            return []
        self._last_analysis = now

        events = []

        with self._lock:
            # 1. Move stale fingerprints to disappeared list
            stale_macs = []
            for mac, fp in self._fingerprints.items():
                if now - fp.last_seen > self.TEMPORAL_WINDOW:
                    self._disappeared.append((mac, fp.last_seen, fp))
                    stale_macs.append(mac)

            for mac in stale_macs:
                del self._fingerprints[mac]

            # 2. For each active fingerprint, check against recently disappeared
            for mac, fp in self._fingerprints.items():
                if mac in self._mac_to_cluster:
                    continue  # already clustered

                # Only try to match if this device is relatively new
                if fp.scan_count > 20:
                    continue  # not a freshly-appeared device

                best_match = None
                best_score = 0.0

                for d_mac, d_time, d_fp in self._disappeared:
                    if d_mac == mac:
                        continue

                    # Temporal check: old device disappeared recently
                    time_gap = fp.first_seen - d_time
                    if time_gap < 0 or time_gap > self.TEMPORAL_WINDOW:
                        continue

                    score = self._similarity(fp, d_fp)
                    if score > best_score:
                        best_score = score
                        best_match = (d_mac, d_fp)

                if best_match and best_score > 0.5:
                    old_mac, old_fp = best_match
                    cluster_id = self._mac_to_cluster.get(old_mac)

                    if cluster_id and cluster_id in self._clusters:
                        cluster = self._clusters[cluster_id]
                        if len(cluster.macs) < self.MAX_CLUSTER_SIZE:
                            cluster.macs.add(mac)
                            cluster.last_seen = now
                            cluster.rotation_count += 1
                            cluster.confidence = min(1.0,
                                cluster.confidence * 0.9 + best_score * 0.1)
                            self._mac_to_cluster[mac] = cluster_id
                    else:
                        # Create new cluster
                        cluster_id = f"ble_{fp.payload_hash()[:8]}_{int(now)}"
                        cluster = BLECluster(
                            cluster_id=cluster_id,
                            macs={old_mac, mac},
                            payload_hash=fp.payload_hash(),
                            first_seen=old_fp.first_seen,
                            last_seen=now,
                            confidence=best_score,
                            rotation_count=1,
                        )
                        self._clusters[cluster_id] = cluster
                        self._mac_to_cluster[old_mac] = cluster_id
                        self._mac_to_cluster[mac] = cluster_id

                    events.append({
                        "type": "BLE_MAC_ROTATION",
                        "old_mac": old_mac,
                        "new_mac": mac,
                        "cluster_id": cluster_id,
                        "confidence": best_score,
                        "details": (
                            f"BLE MAC rotation: {old_mac} → {mac} "
                            f"(conf={best_score:.2f})"
                        ),
                    })
                    logger.info(
                        f"[BLE Cluster] MAC rotation: {old_mac} → {mac} "
                        f"(conf={best_score:.2f}, cluster={cluster_id})"
                    )

        return events

    def _similarity(self, fp1: BLEFingerprint, fp2: BLEFingerprint) -> float:
        """
        Compute similarity score between two BLE fingerprints.

        Components:
        - Manufacturer data hash match (40%)
        - Service UUID Jaccard similarity (30%)
        - RSSI proximity (20%)
        - TX power match (10%)
        """
        score = 0.0

        # Manufacturer data hash (40%)
        if fp1.mfr_data_hash and fp2.mfr_data_hash:
            if fp1.mfr_data_hash == fp2.mfr_data_hash:
                score += 0.40
        elif not fp1.mfr_data_hash and not fp2.mfr_data_hash:
            score += 0.10  # both empty — slight match

        # Service UUID Jaccard (30%)
        if fp1.service_uuids or fp2.service_uuids:
            intersection = fp1.service_uuids & fp2.service_uuids
            union = fp1.service_uuids | fp2.service_uuids
            if union:
                jaccard = len(intersection) / len(union)
                score += 0.30 * jaccard
        else:
            score += 0.05  # both empty

        # RSSI proximity (20%)
        rssi_diff = abs(fp1.avg_rssi - fp2.avg_rssi)
        if rssi_diff <= self.RSSI_MATCH_TOLERANCE:
            rssi_score = 1.0 - (rssi_diff / self.RSSI_MATCH_TOLERANCE)
            score += 0.20 * rssi_score

        # TX power match (10%)
        if fp1.tx_power is not None and fp2.tx_power is not None:
            if fp1.tx_power == fp2.tx_power:
                score += 0.10

        return score

    def get_clusters(self) -> List[dict]:
        """Return all clusters with confidence above threshold."""
        with self._lock:
            return [
                {
                    "cluster_id": c.cluster_id,
                    "macs": list(c.macs),
                    "payload_hash": c.payload_hash,
                    "first_seen": c.first_seen,
                    "last_seen": c.last_seen,
                    "confidence": c.confidence,
                    "rotation_count": c.rotation_count,
                    "mac_count": len(c.macs),
                }
                for c in self._clusters.values()
                if c.confidence > 0.3
            ]

    def get_cluster_for_mac(self, mac: str) -> Optional[dict]:
        """Get cluster info for a specific MAC."""
        mac = mac.upper()
        with self._lock:
            cid = self._mac_to_cluster.get(mac)
            if not cid or cid not in self._clusters:
                return None
            c = self._clusters[cid]
            return {
                "cluster_id": c.cluster_id,
                "macs": list(c.macs),
                "confidence": c.confidence,
                "rotation_count": c.rotation_count,
            }

    def get_statistics(self) -> dict:
        """Engine statistics."""
        with self._lock:
            return {
                "active_fingerprints": len(self._fingerprints),
                "clusters": len(self._clusters),
                "total_macs_clustered": len(self._mac_to_cluster),
                "disappeared_buffer": len(self._disappeared),
            }
