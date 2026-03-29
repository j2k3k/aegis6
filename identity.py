"""
Aegis-6 Device Identity Engine

Groups multiple observations of the same physical device into a persistent
identity that survives MAC rotation.

Three matching axes:
  1. Fingerprint similarity (supported_rates + HE caps)
  2. Clock skew match (within 0.5 ppm)
  3. IE order hash match

btrpa pattern: if state.identity_engine is None, all callers degrade gracefully.
"""

import json
import time
import uuid
import logging
import hashlib
import threading
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Set, Tuple
from datetime import datetime

from models import MACFingerprint

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Data Model
# ═══════════════════════════════════════════════════════════════════

@dataclass
class DeviceIdentity:
    """Persistent identity for a physical device across MAC rotations."""
    identity_id: str                          # e.g. "p-a1b2c3d4"
    primary_mac: str                          # most commonly observed MAC
    known_macs: Set[str] = field(default_factory=set)
    confidence: float = 0.0                   # 0.0-1.0 Bayesian confidence
    fingerprint_hash: Optional[int] = None    # IE fingerprint hash
    clock_skew_ppm: Optional[float] = None    # from compute_clock_skew
    wps_uuid: Optional[bytes] = None          # WPS UUID-E (hardware-bound)
    probe_cadence_ms: Optional[float] = None  # mean inter-probe interval (EMA)
    ie_order_hash: Optional[str] = None       # SHA256 of ordered IE type sequence
    vendor: str = "Unknown"
    device_type: str = "UNKNOWN"              # AP / CLIENT / UNKNOWN
    authorization: str = "unknown"            # authorized / unknown / threat / watch
    first_seen: float = 0.0
    last_seen: float = 0.0
    observation_count: int = 0
    alert_history: List[str] = field(default_factory=list)
    risk_score: int = 0
    tags: Set[str] = field(default_factory=set)
    notes: str = ""
    beacon_interval_stats: Optional[dict] = None  # {mean_ms, std_ms, cv, n_samples}

    # Internal: last observation timestamp per MAC for cadence calc
    _last_obs_time: float = field(default=0.0, repr=False)


def _gen_identity_id() -> str:
    """Generate a short identity ID like 'p-a1b2c3d4'."""
    return f"p-{uuid.uuid4().hex[:8]}"


# ═══════════════════════════════════════════════════════════════════
#  Identity Engine
# ═══════════════════════════════════════════════════════════════════

# Axis confidence weights for Bayesian merge
_AXIS_CONFIDENCE = {
    "fingerprint": 0.3,
    "clock_skew": 0.4,
    "ie_order": 0.2,
    "wps_uuid": 0.7,  # hardware-bound, strongest de-randomization signal
}

# Fingerprint similarity threshold for merge (overridden by CONFIG)
_FP_SIMILARITY_THRESHOLD = 0.75  # default; see identity_fp_similarity_threshold

# Clock skew match tolerance (ppm)
_CLOCK_SKEW_TOLERANCE = 0.5


class IdentityEngine:
    """
    Maps observed MACs to persistent DeviceIdentity objects.

    Fast path: O(1) dict lookup for known MACs.
    Slow path: linear scan over identities for fingerprint/clock-skew/IE matching.
    """

    def __init__(self):
        self._identities: Dict[str, DeviceIdentity] = {}   # identity_id → DeviceIdentity
        self._mac_to_id: Dict[str, str] = {}                # mac → identity_id
        self._fp_hash_to_id: Dict[int, str] = {}            # fingerprint_hash → identity_id
        self._ie_hash_to_id: Dict[str, str] = {}            # ie_order_hash → identity_id
        self._uuid_to_id: Dict[bytes, str] = {}             # wps_uuid → identity_id
        self._lock = threading.Lock()

    # ── Core observe method ───────────────────────────────────────

    def observe(
        self,
        mac: str,
        fingerprint: Optional[MACFingerprint] = None,
        clock_skew: Optional[dict] = None,
        ie_types: Optional[List[int]] = None,
        wps_uuid: Optional[bytes] = None,
        rssi: int = -100,
        channel: int = 0,
        timestamp: float = 0.0,
    ) -> DeviceIdentity:
        """
        Record a MAC observation and assign/merge into a persistent DeviceIdentity,
        handling MAC randomization via multi-axis matching.

        Fast path (< 1ms): MAC already tracked → O(1) dict lookup, update metadata.
        Slow path: novel MAC → O(n) scan across identities for fingerprint/clock-skew/IE matches,
        merge with best-scoring identity or create new one.

        Matching axes (in order of priority):
        1. Fingerprint hash match (exact): supported_rates + HT/VHT/HE capabilities, capped at 200 identity scans.
          Similarity fallback if no exact match: score >= 0.75 (_FP_SIMILARITY_THRESHOLD).
        2. Clock skew match: |ident.clock_skew_ppm - observation_ppm| <= 0.5 ppm tolerance
          (measures oscillator frequency stability across time, persists across MAC rotations).
        3. IE order hash match: SHA256(comma-joined IE type IDs) — stable across frames, O(1) lookup.

        Confidence update (Bayesian merging):
        - On first match: confidence = 0.1 (new identity).
        - On subsequent matches via axis X: confidence = 1.0 - (1.0 - old_conf) * (1.0 - axis_weight[X]).
          Axis weights: fingerprint=0.3, clock_skew=0.5, ie_order=0.2 → converges toward 1.0 with evidence.

        Metadata updated: last_seen, observation_count, known_macs, probe_cadence (EMA), primary_mac.

        Returns: DeviceIdentity object (newly created or merged); identity_id field uniquely identifies
        the physical device across MAC rotations.
        """
        if not timestamp:
            timestamp = time.time()

        mac = mac.lower()
        ie_hash = hash_ie_order(ie_types) if ie_types else None
        skew_ppm = clock_skew.get("skew_ppm") if clock_skew else None

        with self._lock:
            # ── Fast path: MAC already known ──────────────────────
            existing_id = self._mac_to_id.get(mac)
            if existing_id:
                identity = self._identities.get(existing_id)
                if identity:
                    self._update_identity(identity, mac, timestamp, rssi,
                                          fingerprint, skew_ppm, ie_hash, wps_uuid)
                    return identity
                # Stale mapping — clean it up
                del self._mac_to_id[mac]

            # ── Slow path: try to match on fingerprint ────────────
            matched_id = None
            match_axis = None

            if fingerprint:
                for iid, ident in self._identities.items():
                    if ident.fingerprint_hash is not None:
                        # Quick hash check first
                        fp_hash = hash(
                            (fingerprint.supported_rates,
                             fingerprint.ht_capabilities,
                             fingerprint.he_capabilities)
                        )
                        if ident.fingerprint_hash == fp_hash:
                            matched_id = iid
                            match_axis = "fingerprint"
                            break

                # If no hash match, try similarity scan (capped at 200)
                if not matched_id:
                    best_score = 0.0
                    checked = 0
                    for iid, ident in self._identities.items():
                        if checked >= 200:
                            break
                        # Need a stored fingerprint to compare
                        stored_fp = self._get_stored_fingerprint(iid)
                        if stored_fp:
                            score = fingerprint.similarity(stored_fp)
                            if score >= _FP_SIMILARITY_THRESHOLD and score > best_score:
                                best_score = score
                                matched_id = iid
                                match_axis = "fingerprint"
                        checked += 1

            # ── Try clock skew match ──────────────────────────────
            if not matched_id and skew_ppm is not None:
                for iid, ident in self._identities.items():
                    if ident.clock_skew_ppm is not None:
                        if abs(ident.clock_skew_ppm - skew_ppm) <= _CLOCK_SKEW_TOLERANCE:
                            matched_id = iid
                            match_axis = "clock_skew"
                            break

            # ── Try WPS UUID-E match (strongest signal) ────────────
            if not matched_id and wps_uuid:
                candidate = self._uuid_to_id.get(wps_uuid)
                if candidate and candidate in self._identities:
                    matched_id = candidate
                    match_axis = "wps_uuid"

            # ── Try IE order hash match ───────────────────────────
            if not matched_id and ie_hash:
                candidate = self._ie_hash_to_id.get(ie_hash)
                if candidate and candidate in self._identities:
                    matched_id = candidate
                    match_axis = "ie_order"

            # ── Merge or create ───────────────────────────────────
            if matched_id:
                identity = self._identities[matched_id]
                # Merge this MAC into the existing identity
                identity.known_macs.add(mac)
                self._mac_to_id[mac] = matched_id
                # Bayesian confidence update
                axis_conf = _AXIS_CONFIDENCE.get(match_axis, 0.1)
                identity.confidence = 1.0 - (1.0 - identity.confidence) * (1.0 - axis_conf)
                self._update_identity(identity, mac, timestamp, rssi,
                                      fingerprint, skew_ppm, ie_hash, wps_uuid)
                return identity
            else:
                # Create new identity
                identity = self._create_identity(
                    mac, timestamp, rssi, fingerprint, skew_ppm, ie_hash, wps_uuid)
                return identity

    # ── Lookup methods ────────────────────────────────────────────

    def get_identity(self, mac: str) -> Optional[DeviceIdentity]:
        """Look up identity by any known MAC. O(1)."""
        mac = mac.lower()
        with self._lock:
            iid = self._mac_to_id.get(mac)
            if iid:
                return self._identities.get(iid)
        return None

    def get_all_identities(self) -> List[DeviceIdentity]:
        """Return all tracked identities."""
        with self._lock:
            return list(self._identities.values())

    def get_identity_by_id(self, identity_id: str) -> Optional[DeviceIdentity]:
        """Look up identity by identity_id."""
        with self._lock:
            return self._identities.get(identity_id)

    # ── Mutation methods ──────────────────────────────────────────

    def merge_identities(self, a_id: str, b_id: str) -> Optional[DeviceIdentity]:
        """Manually merge two identities. Returns merged identity or None."""
        with self._lock:
            a = self._identities.get(a_id)
            b = self._identities.get(b_id)
            if not a or not b:
                return None

            # Merge b into a
            a.known_macs.update(b.known_macs)
            a.observation_count += b.observation_count
            a.alert_history.extend(b.alert_history)
            a.tags.update(b.tags)
            a.confidence = max(a.confidence, b.confidence)
            if b.first_seen < a.first_seen:
                a.first_seen = b.first_seen
            if b.last_seen > a.last_seen:
                a.last_seen = b.last_seen

            # Update MAC→ID index
            for mac in b.known_macs:
                self._mac_to_id[mac] = a_id

            # Remove b
            del self._identities[b_id]
            # Clean up secondary indices
            for k, v in list(self._fp_hash_to_id.items()):
                if v == b_id:
                    self._fp_hash_to_id[k] = a_id
            for k, v in list(self._ie_hash_to_id.items()):
                if v == b_id:
                    self._ie_hash_to_id[k] = a_id
            for k, v in list(self._uuid_to_id.items()):
                if v == b_id:
                    self._uuid_to_id[k] = a_id
            # Merge UUID if b has one and a doesn't
            if b.wps_uuid and not a.wps_uuid:
                a.wps_uuid = b.wps_uuid

            return a

    def set_authorization(self, identity_id: str, status: str):
        """Set authorization status for an identity."""
        valid = ("authorized", "unknown", "threat", "watch",
                 "pending-review", "rogue", "retired")
        if status not in valid:
            raise ValueError(f"Invalid status: {status}. Must be one of {valid}")
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.authorization = status

    def add_tag(self, identity_id: str, tag: str):
        """Add a tag to an identity."""
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.tags.add(tag)

    def remove_tag(self, identity_id: str, tag: str):
        """Remove a tag from an identity."""
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.tags.discard(tag)

    def set_notes(self, identity_id: str, notes: str):
        """Set operator notes for an identity."""
        with self._lock:
            ident = self._identities.get(identity_id)
            if ident:
                ident.notes = notes[:2000]  # cap at 2K chars

    def get_asset_inventory(self) -> List[dict]:
        """Export all identities as asset inventory records."""
        now = time.time()
        with self._lock:
            return [
                {
                    "identity_id": i.identity_id,
                    "primary_mac": i.primary_mac,
                    "known_macs": sorted(i.known_macs),
                    "vendor": i.vendor,
                    "device_type": i.device_type,
                    "authorization": i.authorization,
                    "confidence": round(i.confidence, 2),
                    "first_seen": i.first_seen,
                    "last_seen": i.last_seen,
                    "age_hours": round((now - i.first_seen) / 3600, 1) if i.first_seen else 0,
                    "idle_minutes": round((now - i.last_seen) / 60, 1) if i.last_seen else 0,
                    "observation_count": i.observation_count,
                    "risk_score": i.risk_score,
                    "tags": sorted(i.tags),
                    "notes": i.notes,
                    "alert_count": len(i.alert_history),
                }
                for i in self._identities.values()
            ]

    def prune(self, max_age: float = 86400):
        """Remove identities not seen in max_age seconds (default 24h)."""
        now = time.time()
        with self._lock:
            stale = [
                iid for iid, ident in self._identities.items()
                if now - ident.last_seen > max_age
            ]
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

    # ── Serialization ─────────────────────────────────────────────

    def to_dict(self, identity: DeviceIdentity) -> dict:
        """Convert a DeviceIdentity to a JSON-serializable dict."""
        return {
            "identity_id": identity.identity_id,
            "primary_mac": identity.primary_mac,
            "known_macs": sorted(identity.known_macs),
            "confidence": round(identity.confidence, 4),
            "fingerprint_hash": identity.fingerprint_hash,
            "clock_skew_ppm": identity.clock_skew_ppm,
            "wps_uuid": identity.wps_uuid.hex() if identity.wps_uuid else None,
            "probe_cadence_ms": identity.probe_cadence_ms,
            "ie_order_hash": identity.ie_order_hash,
            "vendor": identity.vendor,
            "device_type": identity.device_type,
            "authorization": identity.authorization,
            "first_seen": identity.first_seen,
            "last_seen": identity.last_seen,
            "observation_count": identity.observation_count,
            "alert_history": identity.alert_history[-20:],
            "risk_score": identity.risk_score,
            "tags": sorted(identity.tags),
            "notes": identity.notes,
        }

    # ── Internal helpers ──────────────────────────────────────────

    def _create_identity(
        self, mac: str, timestamp: float, rssi: int,
        fingerprint: Optional[MACFingerprint],
        skew_ppm: Optional[float],
        ie_hash: Optional[str],
        wps_uuid: Optional[bytes] = None,
    ) -> DeviceIdentity:
        """Create a new identity for a previously unseen device. Must hold _lock."""
        from oui import get_vendor

        iid = _gen_identity_id()
        fp_hash = None
        if fingerprint:
            fp_hash = hash(
                (fingerprint.supported_rates,
                 fingerprint.ht_capabilities,
                 fingerprint.he_capabilities)
            )

        identity = DeviceIdentity(
            identity_id=iid,
            primary_mac=mac,
            known_macs={mac},
            confidence=0.1,
            fingerprint_hash=fp_hash,
            clock_skew_ppm=skew_ppm,
            wps_uuid=wps_uuid,
            ie_order_hash=ie_hash,
            vendor=get_vendor(mac),
            first_seen=timestamp,
            last_seen=timestamp,
            observation_count=1,
            _last_obs_time=timestamp,
        )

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
        self, identity: DeviceIdentity, mac: str, timestamp: float,
        rssi: int, fingerprint: Optional[MACFingerprint],
        skew_ppm: Optional[float], ie_hash: Optional[str],
        wps_uuid: Optional[bytes] = None,
    ):
        """Update an existing identity with new observation data. Must hold _lock."""
        identity.last_seen = timestamp
        identity.observation_count += 1
        identity.known_macs.add(mac)

        # Update primary MAC to most-frequently-seen
        # (simple heuristic: most recent is primary if count > threshold)
        if identity.observation_count > 5:
            identity.primary_mac = mac

        # Probe cadence: exponential moving average of inter-observation intervals
        if identity._last_obs_time > 0:
            interval_ms = (timestamp - identity._last_obs_time) * 1000.0
            if 0 < interval_ms < 60000:  # ignore gaps > 60s
                if identity.probe_cadence_ms is None:
                    identity.probe_cadence_ms = interval_ms
                else:
                    alpha = 0.2
                    identity.probe_cadence_ms = (
                        alpha * interval_ms +
                        (1 - alpha) * identity.probe_cadence_ms
                    )
        identity._last_obs_time = timestamp

        # Update fingerprint hash if we have a better one
        if fingerprint and identity.fingerprint_hash is None:
            fp_hash = hash(
                (fingerprint.supported_rates,
                 fingerprint.ht_capabilities,
                 fingerprint.he_capabilities)
            )
            identity.fingerprint_hash = fp_hash
            self._fp_hash_to_id[fp_hash] = identity.identity_id

        # Update clock skew if we have one
        if skew_ppm is not None and identity.clock_skew_ppm is None:
            identity.clock_skew_ppm = skew_ppm

        # Update IE order hash if we have one
        if ie_hash and identity.ie_order_hash is None:
            identity.ie_order_hash = ie_hash
            self._ie_hash_to_id[ie_hash] = identity.identity_id

        # Update WPS UUID-E if we have one
        if wps_uuid and identity.wps_uuid is None:
            identity.wps_uuid = wps_uuid
            self._uuid_to_id[wps_uuid] = identity.identity_id

        # Update beacon interval stats every 50 observations
        if identity.observation_count % 50 == 0:
            try:
                from detection.anomaly import compute_beacon_interval_stats
                stats = compute_beacon_interval_stats(mac)
                if stats:
                    identity.beacon_interval_stats = stats
            except Exception:
                pass

    def _get_stored_fingerprint(self, identity_id: str) -> Optional[MACFingerprint]:
        """Try to retrieve a stored fingerprint for comparison. Must hold _lock."""
        # We use the fingerprint stored in state.mac_fingerprints for the primary MAC
        try:
            from state import state
            ident = self._identities.get(identity_id)
            if ident:
                return state.mac_fingerprints.get(ident.primary_mac)
        except Exception as e:
            logger.error(f"Failed to get fingerprint for identity {identity_id}: {e}")
        return None

    def load_from_store(self, identities: Dict[str, DeviceIdentity]):
        """Load identities from a persistence store (called at startup)."""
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


# ═══════════════════════════════════════════════════════════════════
#  IE Order Hashing (Sprint 1C)
# ═══════════════════════════════════════════════════════════════════

def extract_ie_type_order(pkt) -> Optional[List[int]]:
    """
    Extract ordered list of IE type IDs from a management frame.

    Different device models include IEs in different orders. This ordering
    is a stable fingerprint that persists across MAC randomization.
    Returns None if no IEs found.
    """
    try:
        from scapy.all import Dot11Elt
    except ImportError:
        return None

    ie_types = []
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        ie_types.append(elt.ID)
        elt = elt.payload.getlayer(Dot11Elt)
    return ie_types if ie_types else None


def hash_ie_order(ie_types: List[int]) -> str:
    """
    SHA256 hash of the comma-joined IE type IDs, truncated to 16 chars.
    This is stored in DeviceIdentity.ie_order_hash.
    """
    if not ie_types:
        return ""
    raw = ",".join(str(t) for t in ie_types)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ═══════════════════════════════════════════════════════════════════
#  DB Persistence (IdentityStore)
# ═══════════════════════════════════════════════════════════════════

class IdentityStore:
    """Persists DeviceIdentity objects to DuckDB."""

    def save_identity(self, identity: DeviceIdentity):
        """Upsert a single identity to the device_identities table."""
        from state import state
        state.write_queue.put(("identity_save", {
            "identity_id": identity.identity_id,
            "primary_mac": identity.primary_mac,
            "known_macs": json.dumps(sorted(identity.known_macs)),
            "confidence": identity.confidence,
            "fingerprint_hash": identity.fingerprint_hash,
            "clock_skew_ppm": identity.clock_skew_ppm,
            "wps_uuid": identity.wps_uuid.hex() if identity.wps_uuid else "",
            "probe_cadence_ms": identity.probe_cadence_ms,
            "ie_order_hash": identity.ie_order_hash or "",
            "vendor": identity.vendor,
            "device_type": identity.device_type,
            "authorization": identity.authorization,
            "first_seen": identity.first_seen,
            "last_seen": identity.last_seen,
            "observation_count": identity.observation_count,
            "alert_history": json.dumps(identity.alert_history[-50:]),
            "risk_score": identity.risk_score,
            "tags": json.dumps(sorted(identity.tags)),
            "notes": identity.notes,
        }))

    def save_all(self, engine: IdentityEngine):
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
                        identity_id=row[0],
                        primary_mac=row[1],
                        known_macs=set(json.loads(row[2])) if row[2] else {row[1]},
                        confidence=float(row[3]) if row[3] else 0.0,
                        fingerprint_hash=int(row[4]) if row[4] is not None else None,
                        clock_skew_ppm=float(row[5]) if row[5] is not None else None,
                        probe_cadence_ms=float(row[6]) if row[6] is not None else None,
                        ie_order_hash=row[7] if row[7] else None,
                        vendor=row[8] or "Unknown",
                        device_type=row[9] or "UNKNOWN",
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

    def delete_identity(self, identity_id: str):
        """Delete an identity from the DB."""
        from state import state
        state.write_queue.put(("identity_delete", {"identity_id": identity_id}))


# Module-level instance
identity_engine = IdentityEngine()
identity_store = IdentityStore()
