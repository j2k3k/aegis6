"""Aegis-6 Device Identity Engine: persistent identity across MAC rotation via multi-axis matching."""

from __future__ import annotations

import json
import time
import uuid
import logging
import hashlib
import threading
import numpy as np
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Set, Any, Tuple

from models import MACFingerprint

logger = logging.getLogger(__name__)

_AXIS_CONFIDENCE = {
    "fingerprint": 0.3, "clock_skew": 0.4, "ie_order": 0.2, "wps_uuid": 0.7,
    "probe_fingerprint": 0.5, "timing_fingerprint": 0.45, "ie_correlation": 0.55,
}
_FP_SIMILARITY_THRESHOLD = 0.75
_CLOCK_SKEW_TOLERANCE = 0.5
_PROBE_IE_SIMILARITY_THRESHOLD = 0.8
_TIMING_FINGERPRINT_CV_THRESHOLD = 0.15
_IE_CORRELATION_THRESHOLD = 0.7


@dataclass
class DeviceIdentity:
    """Persistent identity for a physical device across MAC rotations."""
    identity_id: str
    primary_mac: str
    known_macs: Set[str] = field(default_factory=set)
    confidence: float = 0.0
    fingerprint_hash: Optional[int] = None
    clock_skew_ppm: Optional[float] = None
    wps_uuid: Optional[bytes] = None
    probe_cadence_ms: Optional[float] = None
    ie_order_hash: Optional[str] = None
    vendor: str = "Unknown"
    device_type: str = "UNKNOWN"
    authorization: str = "unknown"
    first_seen: float = 0.0
    last_seen: float = 0.0
    observation_count: int = 0
    alert_history: List[str] = field(default_factory=list)
    risk_score: int = 0
    tags: Set[str] = field(default_factory=set)
    notes: str = ""
    beacon_interval_stats: Optional[dict] = None
    # MAC de-randomization fields
    probe_ie_sequences: List[Tuple[int, ...]] = field(default_factory=list)
    inter_probe_intervals_ms: List[float] = field(default_factory=list)
    ie_set_hash: Optional[str] = None
    _last_obs_time: float = field(default=0.0, repr=False)


def _gen_identity_id() -> str:
    """Generate short identity ID like 'p-a1b2c3d4'."""
    return f"p-{uuid.uuid4().hex[:8]}"


def hash_ie_order(ie_types: List[int]) -> str:
    """SHA256 hash of comma-joined IE type IDs, truncated to 16 chars."""
    if not ie_types:
        return ""
    return hashlib.sha256(",".join(str(t) for t in ie_types).encode()).hexdigest()[:16]


def extract_ie_type_order(pkt: Any) -> Optional[List[int]]:
    """Extract ordered list of IE type IDs from a management frame."""
    try:
        from scapy.all import Dot11Elt  # type: ignore[attr-defined]
    except ImportError:
        return None

    ie_types = []
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        ie_types.append(elt.ID)
        elt = elt.payload.getlayer(Dot11Elt)
    return ie_types if ie_types else None


def _compute_fp_hash(fingerprint: MACFingerprint) -> int:
    """Compute hash of fingerprint components."""
    return hash((fingerprint.supported_rates, fingerprint.ht_capabilities, fingerprint.he_capabilities))


class IdentityEngine:
    """Maps observed MACs to persistent DeviceIdentity objects via fast lookup and slow matching."""

    def __init__(self):
        self._identities: Dict[str, DeviceIdentity] = {}
        self._mac_to_id: Dict[str, str] = {}
        self._fp_hash_to_id: Dict[int, str] = {}
        self._ie_hash_to_id: Dict[str, str] = {}
        self._uuid_to_id: Dict[bytes, str] = {}
        self._lock = threading.Lock()

    def observe(
        self, mac: str, fingerprint: Optional[MACFingerprint] = None,
        clock_skew: Optional[dict] = None, ie_types: Optional[List[int]] = None,
        wps_uuid: Optional[bytes] = None, rssi: int = -100, channel: int = 0,
        timestamp: float = 0.0, inter_probe_ms: Optional[float] = None,
    ) -> DeviceIdentity:
        """Record MAC observation; assign/merge into persistent DeviceIdentity.

        Fast path (MAC known): O(1) dict lookup + metadata update.
        Slow path (novel MAC): O(n) scan for fingerprint/clock-skew/IE/timing matches, merge or create.

        Args:
            inter_probe_ms: Interval in ms since last probe from this device (used for timing fingerprinting).
        """
        if not timestamp:
            timestamp = time.time()

        mac = mac.lower()
        ie_hash = hash_ie_order(ie_types) if ie_types else None
        skew_ppm = clock_skew.get("skew_ppm") if clock_skew else None
        ie_tuple = tuple(ie_types) if ie_types else None

        with self._lock:
            existing_id = self._mac_to_id.get(mac)
            if existing_id and existing_id in self._identities:
                identity = self._identities[existing_id]
                self._update_identity(identity, mac, timestamp, rssi, fingerprint, skew_ppm, ie_hash, wps_uuid, ie_tuple, inter_probe_ms)
                return identity

            matched_id, match_axis = self._find_match(fingerprint, skew_ppm, wps_uuid, ie_hash, ie_tuple, inter_probe_ms)

            if matched_id:
                identity = self._identities[matched_id]
                identity.known_macs.add(mac)
                self._mac_to_id[mac] = matched_id
                identity.confidence = 1.0 - (1.0 - identity.confidence) * (1.0 - _AXIS_CONFIDENCE.get(match_axis, 0.1))
                self._update_identity(identity, mac, timestamp, rssi, fingerprint, skew_ppm, ie_hash, wps_uuid, ie_tuple, inter_probe_ms)
                return identity
            else:
                return self._create_identity(mac, timestamp, rssi, fingerprint, skew_ppm, ie_hash, wps_uuid, ie_tuple, inter_probe_ms)

    def _find_match(self, fingerprint, skew_ppm, wps_uuid, ie_hash, ie_tuple=None, inter_probe_ms=None):
        """Find best matching identity across all axes. Returns (matched_id, match_axis).

        Matching axes (in order of confidence):
        1. WPS UUID (highest confidence)
        2. Probe IE sequence fingerprinting (detects randomized MACs via IE patterns)
        3. Timing fingerprint (inter-probe intervals are device-specific)
        4. IE correlation (same IE set across multiple MACs suggests same device)
        5. Exact fingerprint hash
        6. Fingerprint similarity
        7. Clock skew
        8. IE order hash
        """
        matched_id = None
        match_axis = None

        # WPS UUID: highest confidence
        if wps_uuid and wps_uuid in self._uuid_to_id:
            candidate = self._uuid_to_id[wps_uuid]
            if candidate in self._identities:
                return candidate, "wps_uuid"

        # Probe IE fingerprinting: Devices with randomized MACs still have unique IE orderings
        if ie_tuple:
            ie_set_score, best_iid = self._match_probe_ie_sequence(ie_tuple)
            if ie_set_score >= _PROBE_IE_SIMILARITY_THRESHOLD and best_iid:
                return best_iid, "probe_fingerprint"

        # Timing fingerprint: Inter-probe intervals are device-specific even with random MACs
        if inter_probe_ms and inter_probe_ms > 0:
            timing_match_iid = self._match_timing_fingerprint(inter_probe_ms)
            if timing_match_iid:
                return timing_match_iid, "timing_fingerprint"

        # IE correlation: Same IE set across multiple random MACs suggests same device
        if ie_tuple:
            ie_corr_iid = self._match_ie_correlation(ie_tuple)
            if ie_corr_iid:
                return ie_corr_iid, "ie_correlation"

        # Standard fingerprint matching
        if fingerprint:
            fp_hash = _compute_fp_hash(fingerprint)
            for iid, ident in self._identities.items():
                if ident.fingerprint_hash == fp_hash:
                    return iid, "fingerprint"

            best_score = 0.0
            for iid, _ in list(self._identities.items())[:200]:
                stored_fp = self._get_stored_fingerprint(iid)
                if stored_fp:
                    score = fingerprint.similarity(stored_fp)
                    if score >= _FP_SIMILARITY_THRESHOLD and score > best_score:
                        best_score = score
                        matched_id, match_axis = iid, "fingerprint"

            if matched_id:
                return matched_id, match_axis

        # Clock skew fallback
        if skew_ppm is not None:
            for iid, ident in self._identities.items():
                if ident.clock_skew_ppm is not None and abs(ident.clock_skew_ppm - skew_ppm) <= _CLOCK_SKEW_TOLERANCE:
                    return iid, "clock_skew"

        # IE order hash fallback
        if ie_hash and ie_hash in self._ie_hash_to_id:
            candidate = self._ie_hash_to_id[ie_hash]
            if candidate in self._identities:
                return candidate, "ie_order"

        return None, None

    def _create_identity(
        self, mac: str, timestamp: float, rssi: int,
        fingerprint: Optional[MACFingerprint], skew_ppm: Optional[float],
        ie_hash: Optional[str], wps_uuid: Optional[bytes] = None,
        ie_tuple: Optional[Tuple[int, ...]] = None, inter_probe_ms: Optional[float] = None,
    ) -> DeviceIdentity:
        """Create new identity for previously unseen device. Must hold _lock."""
        from oui import get_vendor

        iid = _gen_identity_id()
        fp_hash = _compute_fp_hash(fingerprint) if fingerprint else None
        ie_set_hash = self._compute_ie_set_hash(ie_tuple) if ie_tuple else None

        identity = DeviceIdentity(
            identity_id=iid, primary_mac=mac, known_macs={mac}, confidence=0.1,
            fingerprint_hash=fp_hash, clock_skew_ppm=skew_ppm, wps_uuid=wps_uuid,
            ie_order_hash=ie_hash, vendor=get_vendor(mac),
            first_seen=timestamp, last_seen=timestamp, observation_count=1,
            ie_set_hash=ie_set_hash,
            _last_obs_time=timestamp,
        )

        if ie_tuple:
            identity.probe_ie_sequences.append(ie_tuple)
        if inter_probe_ms and inter_probe_ms > 0:
            identity.inter_probe_intervals_ms.append(inter_probe_ms)

        self._identities[iid] = identity
        self._mac_to_id[mac] = iid
        if fp_hash is not None:
            self._fp_hash_to_id[fp_hash] = iid
        if ie_hash:
            self._ie_hash_to_id[ie_hash] = iid
        if wps_uuid:
            self._uuid_to_id[wps_uuid] = iid

        return identity

    def _update_identity(
        self, identity: DeviceIdentity, mac: str, timestamp: float, rssi: int,
        fingerprint: Optional[MACFingerprint], skew_ppm: Optional[float],
        ie_hash: Optional[str], wps_uuid: Optional[bytes] = None,
        ie_tuple: Optional[Tuple[int, ...]] = None, inter_probe_ms: Optional[float] = None,
    ):
        """Update existing identity with new observation data. Must hold _lock."""
        identity.last_seen = timestamp
        identity.observation_count += 1
        identity.known_macs.add(mac)

        if identity.observation_count > 5:
            identity.primary_mac = mac

        if identity._last_obs_time > 0:
            interval_ms = (timestamp - identity._last_obs_time) * 1000.0
            if 0 < interval_ms < 60000:
                if identity.probe_cadence_ms is None:
                    identity.probe_cadence_ms = interval_ms
                else:
                    alpha = 0.2
                    identity.probe_cadence_ms = alpha * interval_ms + (1 - alpha) * identity.probe_cadence_ms
        identity._last_obs_time = timestamp

        if fingerprint and identity.fingerprint_hash is None:
            fp_hash = _compute_fp_hash(fingerprint)
            identity.fingerprint_hash = fp_hash
            self._fp_hash_to_id[fp_hash] = identity.identity_id

        if skew_ppm is not None and identity.clock_skew_ppm is None:
            identity.clock_skew_ppm = skew_ppm

        if ie_hash and identity.ie_order_hash is None:
            identity.ie_order_hash = ie_hash
            self._ie_hash_to_id[ie_hash] = identity.identity_id

        if wps_uuid and identity.wps_uuid is None:
            identity.wps_uuid = wps_uuid
            self._uuid_to_id[wps_uuid] = identity.identity_id

        # MAC de-randomization: track probe IE sequences and timing for correlation
        if ie_tuple:
            identity.probe_ie_sequences.append(ie_tuple)
            if len(identity.probe_ie_sequences) > 100:
                identity.probe_ie_sequences.pop(0)
            if identity.ie_set_hash is None:
                identity.ie_set_hash = self._compute_ie_set_hash(ie_tuple)

        if inter_probe_ms and inter_probe_ms > 0:
            identity.inter_probe_intervals_ms.append(inter_probe_ms)
            if len(identity.inter_probe_intervals_ms) > 100:
                identity.inter_probe_intervals_ms.pop(0)

        if identity.observation_count % 50 == 0:
            try:
                from detection.anomaly import compute_beacon_interval_stats
                stats = compute_beacon_interval_stats(mac)
                if stats:
                    identity.beacon_interval_stats = stats
            except Exception as e:
                logger.debug(f"Failed to compute beacon interval stats for {mac}: {e}")

    def _compute_ie_set_hash(self, ie_tuple: Tuple[int, ...]) -> str:
        """Hash the set of IE types (ignoring order) for IE correlation."""
        if not ie_tuple:
            return ""
        ie_set = frozenset(ie_tuple)
        return hashlib.sha256(str(sorted(ie_set)).encode()).hexdigest()[:16]

    def _match_probe_ie_sequence(self, ie_tuple: Tuple[int, ...]) -> Tuple[float, Optional[str]]:
        """Match device by probe request IE ordering.

        Devices with randomized MACs still have consistent IE ordering patterns.
        Computes similarity as ratio of matching IEs to total IEs.
        """
        if not ie_tuple or len(ie_tuple) < 2:
            return 0.0, None

        best_score = 0.0
        best_iid = None

        for iid, ident in self._identities.items():
            if not ident.probe_ie_sequences:
                continue

            for stored_seq in ident.probe_ie_sequences[-10:]:
                match_count = sum(1 for ie in ie_tuple if ie in stored_seq)
                total = max(len(ie_tuple), len(stored_seq))
                score = match_count / total if total > 0 else 0.0

                if score > best_score:
                    best_score = score
                    best_iid = iid

        return best_score, best_iid

    def _match_timing_fingerprint(self, inter_probe_ms: float) -> Optional[str]:
        """Match device by inter-probe timing distribution.

        Devices have characteristic probe intervals (even with random MACs).
        Uses coefficient of variation to match timing profiles.
        """
        if inter_probe_ms <= 0:
            return None

        target_cv = None
        best_iid = None
        best_distance = float('inf')

        for iid, ident in self._identities.items():
            if len(ident.inter_probe_intervals_ms) < 3:
                continue

            intervals = np.array(ident.inter_probe_intervals_ms[-20:])
            mean_interval = float(np.mean(intervals))
            std_interval = float(np.std(intervals))
            cv = std_interval / max(mean_interval, 1.0)

            target_mean = inter_probe_ms
            target_std = target_mean * cv
            new_cv = target_std / max(target_mean, 1.0)

            if cv < 0.01:
                cv = 0.01

            distance = abs(cv - new_cv)

            if distance < best_distance and distance < _TIMING_FINGERPRINT_CV_THRESHOLD:
                best_distance = distance
                best_iid = iid

        return best_iid

    def _match_ie_correlation(self, ie_tuple: Tuple[int, ...]) -> Optional[str]:
        """Match device by IE set correlation.

        Same IE set across multiple random MACs suggests the same device.
        """
        if not ie_tuple or len(ie_tuple) < 2:
            return None

        ie_set_hash = self._compute_ie_set_hash(ie_tuple)

        for iid, ident in self._identities.items():
            if ident.ie_set_hash == ie_set_hash:
                return iid

        best_score = 0.0
        best_iid = None

        for iid, ident in self._identities.items():
            if not ident.probe_ie_sequences:
                continue

            stored_set = frozenset(ident.probe_ie_sequences[0])
            target_set = frozenset(ie_tuple)
            if not stored_set or not target_set:
                continue

            intersection = len(stored_set & target_set)
            union = len(stored_set | target_set)
            jaccard = intersection / union if union > 0 else 0.0

            if jaccard > best_score:
                best_score = jaccard
                best_iid = iid

        if best_score >= _IE_CORRELATION_THRESHOLD and best_iid:
            return best_iid

        return None

    def _get_stored_fingerprint(self, identity_id: str) -> Optional[MACFingerprint]:
        """Retrieve stored fingerprint for comparison. Must hold _lock."""
        try:
            from state import state
            ident = self._identities.get(identity_id)
            if ident:
                return state.mac_fingerprints.get(ident.primary_mac)
        except Exception as e:
            logger.error(f"Failed to get fingerprint for identity {identity_id}: {e}")
        return None

    def get_identity(self, mac: str) -> Optional[DeviceIdentity]:
        """Look up identity by any known MAC. O(1)."""
        mac = mac.lower()
        with self._lock:
            iid = self._mac_to_id.get(mac)
            return self._identities.get(iid) if iid else None

    def get_all_identities(self) -> List[DeviceIdentity]:
        """Return all tracked identities."""
        with self._lock:
            return list(self._identities.values())

    def get_identity_by_id(self, identity_id: str) -> Optional[DeviceIdentity]:
        """Look up identity by identity_id."""
        with self._lock:
            return self._identities.get(identity_id)

    def merge_identities(self, a_id: str, b_id: str) -> Optional[DeviceIdentity]:
        """Manually merge two identities. Returns merged identity or None."""
        with self._lock:
            a = self._identities.get(a_id)
            b = self._identities.get(b_id)
            if not a or not b:
                return None

            a.known_macs.update(b.known_macs)
            a.observation_count += b.observation_count
            a.alert_history.extend(b.alert_history)
            a.tags.update(b.tags)
            a.confidence = max(a.confidence, b.confidence)
            if b.first_seen < a.first_seen:
                a.first_seen = b.first_seen
            if b.last_seen > a.last_seen:
                a.last_seen = b.last_seen

            for mac in b.known_macs:
                self._mac_to_id[mac] = a_id

            del self._identities[b_id]
            for k_int, v in list(self._fp_hash_to_id.items()):
                if v == b_id:
                    self._fp_hash_to_id[k_int] = a_id
            for k_str, v in list(self._ie_hash_to_id.items()):
                if v == b_id:
                    self._ie_hash_to_id[k_str] = a_id
            for k_bytes, v in list(self._uuid_to_id.items()):
                if v == b_id:
                    self._uuid_to_id[k_bytes] = a_id

            if b.wps_uuid and not a.wps_uuid:
                a.wps_uuid = b.wps_uuid

            return a

    def set_authorization(self, identity_id: str, status: str) -> None:
        """Set authorization status for an identity."""
        valid = ("authorized", "unknown", "threat", "watch", "pending-review", "rogue", "retired")
        if status not in valid:
            raise ValueError(f"Invalid status: {status}. Must be one of {valid}")
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.authorization = status

    def add_tag(self, identity_id: str, tag: str) -> None:
        """Add a tag to an identity."""
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.tags.add(tag)

    def remove_tag(self, identity_id: str, tag: str) -> None:
        """Remove a tag from an identity."""
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.tags.discard(tag)

    def set_notes(self, identity_id: str, notes: str) -> None:
        """Set operator notes for an identity."""
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.notes = notes[:2000]

    def get_asset_inventory(self) -> List[dict[str, Any]]:
        """Export all identities as asset inventory records."""
        now = time.time()
        with self._lock:
            return [
                {
                    "identity_id": i.identity_id, "primary_mac": i.primary_mac,
                    "known_macs": sorted(i.known_macs), "vendor": i.vendor,
                    "device_type": i.device_type, "authorization": i.authorization,
                    "confidence": round(i.confidence, 2), "first_seen": i.first_seen,
                    "last_seen": i.last_seen,
                    "age_hours": round((now - i.first_seen) / 3600, 1) if i.first_seen else 0,
                    "idle_minutes": round((now - i.last_seen) / 60, 1) if i.last_seen else 0,
                    "observation_count": i.observation_count, "risk_score": i.risk_score,
                    "tags": sorted(i.tags), "notes": i.notes,
                    "alert_count": len(i.alert_history),
                }
                for i in self._identities.values()
            ]

    def prune(self, max_age: float = 86400) -> None:
        """Remove identities not seen in max_age seconds (default 24h)."""
        now = time.time()
        with self._lock:
            stale = [iid for iid, ident in self._identities.items() if now - ident.last_seen > max_age]
            for iid in stale:
                ident = self._identities.pop(iid)
                for mac in ident.known_macs:
                    self._mac_to_id.pop(mac, None)
                if ident.fingerprint_hash is not None:
                    self._fp_hash_to_id.pop(ident.fingerprint_hash, None)
                if ident.ie_order_hash:
                    self._ie_hash_to_id.pop(ident.ie_order_hash, None)
                if ident.wps_uuid:
                    self._uuid_to_id.pop(ident.wps_uuid, None)
            if stale:
                logger.debug(f"Pruned {len(stale)} stale identities")

    def to_dict(self, identity: DeviceIdentity) -> dict[str, Any]:
        """Convert DeviceIdentity to JSON-serializable dict."""
        return {
            "identity_id": identity.identity_id, "primary_mac": identity.primary_mac,
            "known_macs": sorted(identity.known_macs), "confidence": round(identity.confidence, 4),
            "fingerprint_hash": identity.fingerprint_hash, "clock_skew_ppm": identity.clock_skew_ppm,
            "wps_uuid": identity.wps_uuid.hex() if identity.wps_uuid else None,
            "probe_cadence_ms": identity.probe_cadence_ms, "ie_order_hash": identity.ie_order_hash,
            "vendor": identity.vendor, "device_type": identity.device_type,
            "authorization": identity.authorization, "first_seen": identity.first_seen,
            "last_seen": identity.last_seen, "observation_count": identity.observation_count,
            "alert_history": identity.alert_history[-20:], "risk_score": identity.risk_score,
            "tags": sorted(identity.tags), "notes": identity.notes,
        }

    def load_from_store(self, identities: Dict[str, DeviceIdentity]) -> None:
        """Load identities from persistence store (called at startup)."""
        with self._lock:
            for iid, ident in identities.items():
                self._identities[iid] = ident
                for mac in ident.known_macs:
                    self._mac_to_id[mac] = iid
                if ident.fingerprint_hash is not None:
                    self._fp_hash_to_id[ident.fingerprint_hash] = iid
                if ident.ie_order_hash:
                    self._ie_hash_to_id[ident.ie_order_hash] = iid
                if ident.wps_uuid:
                    self._uuid_to_id[ident.wps_uuid] = iid
            logger.info(f"Loaded {len(identities)} identities from store")


class IdentityStore:
    """Persists DeviceIdentity objects to DuckDB."""

    def save_identity(self, identity: DeviceIdentity) -> None:
        """Upsert a single identity to the device_identities table."""
        from state import state
        state.write_queue.put(("identity_save", {
            "identity_id": identity.identity_id, "primary_mac": identity.primary_mac,
            "known_macs": json.dumps(sorted(identity.known_macs)), "confidence": identity.confidence,
            "fingerprint_hash": identity.fingerprint_hash, "clock_skew_ppm": identity.clock_skew_ppm,
            "wps_uuid": identity.wps_uuid.hex() if identity.wps_uuid else "",
            "probe_cadence_ms": identity.probe_cadence_ms, "ie_order_hash": identity.ie_order_hash or "",
            "vendor": identity.vendor, "device_type": identity.device_type,
            "authorization": identity.authorization, "first_seen": identity.first_seen,
            "last_seen": identity.last_seen, "observation_count": identity.observation_count,
            "alert_history": json.dumps(identity.alert_history[-50:]), "risk_score": identity.risk_score,
            "tags": json.dumps(sorted(identity.tags)), "notes": identity.notes,
        }))

    def save_all(self, engine: IdentityEngine) -> None:
        """Save all identities from the engine."""
        for ident in engine.get_all_identities():
            self.save_identity(ident)

    def load_all(self) -> Dict[str, DeviceIdentity]:
        """Load all identities from DB. Returns dict of identity_id → DeviceIdentity."""
        from database import db_read
        identities = {}
        try:
            rows = db_read(
                "SELECT identity_id, primary_mac, known_macs, confidence, "
                "fingerprint_hash, clock_skew_ppm, probe_cadence_ms, ie_order_hash, "
                "vendor, device_type, \"authorization\", first_seen, last_seen, "
                "observation_count, alert_history, risk_score, tags, notes "
                "FROM device_identities"
            )
            for row in rows:
                try:
                    ident = DeviceIdentity(
                        identity_id=row[0], primary_mac=row[1],
                        known_macs=set(json.loads(row[2])) if row[2] else {row[1]},
                        confidence=float(row[3]) if row[3] else 0.0,
                        fingerprint_hash=int(row[4]) if row[4] is not None else None,
                        clock_skew_ppm=float(row[5]) if row[5] is not None else None,
                        probe_cadence_ms=float(row[6]) if row[6] is not None else None,
                        ie_order_hash=row[7] if row[7] else None,
                        vendor=row[8] or "Unknown", device_type=row[9] or "UNKNOWN",
                        authorization=row[10] or "unknown",
                        first_seen=float(row[11].timestamp()) if hasattr(row[11], 'timestamp') else float(row[11] or 0),
                        last_seen=float(row[12].timestamp()) if hasattr(row[12], 'timestamp') else float(row[12] or 0),
                        observation_count=int(row[13]) if row[13] else 0,
                        alert_history=json.loads(row[14]) if row[14] else [],
                        risk_score=int(row[15]) if row[15] else 0,
                        tags=set(json.loads(row[16])) if row[16] else set(),
                        notes=row[17] or "",
                    )
                    identities[ident.identity_id] = ident
                except Exception as e:
                    logger.warning(f"Failed to load identity {row[0]}: {e}")
        except Exception as e:
            logger.warning(f"Failed to load identities from DB: {e}")
        return identities

    def delete_identity(self, identity_id: str) -> None:
        """Delete an identity from the DB."""
        from state import state
        state.write_queue.put(("identity_delete", {"identity_id": identity_id}))


identity_engine = IdentityEngine()
identity_store = IdentityStore()
