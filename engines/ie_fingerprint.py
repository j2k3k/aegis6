"""
Aegis-6 IE Fingerprinting Engine

Device model identification, clone detection, and mutation detection based on
Information Element (IE) ordering and structure in beacon frames.

Hardware APs produce stable, vendor-specific IE orderings and capability sets.
Software APs (hostapd, wpa_supplicant) and clones produce different patterns:
- Different IE ordering
- Missing vendor-specific IEs
- Capability changes between beacons

This engine:
1. Builds per-BSSID IE profiles from beacon_hash history
2. Groups devices by IE fingerprint (same model = same fingerprint)
3. Detects clones: same fingerprint + different clock skew = different hardware
4. Detects mutations: IE fingerprint changes = software AP or attack
"""

from __future__ import annotations

import logging
import time
import threading
from typing import Dict, Optional, Set, Tuple
from collections import defaultdict

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)


class IEProfile:
    """Profile of a BSSID's IE fingerprints, IE ordering, and mutations."""

    def __init__(self, bssid: str):
        self.bssid = bssid
        self.first_seen = time.time()
        self.last_seen = time.time()
        self.beacon_count = 0
        self.ie_fingerprints: Dict[str, int] = {}  # fingerprint_hash -> count
        self.baseline_ie_fingerprint: Optional[str] = None
        self.mutation_count = 0
        self.last_mutation_time: Optional[float] = None
        # IE order tracking: ordered tuple of IE type IDs per beacon
        self.ie_orders: Dict[Tuple[int, ...], int] = {}  # order_tuple -> count
        self.baseline_ie_order: Optional[Tuple[int, ...]] = None

    def update(self, ie_fingerprint: str) -> bool:
        """Update profile with new IE fingerprint. Returns True if mutation detected."""
        self.last_seen = time.time()
        self.beacon_count += 1

        # Track fingerprint occurrences
        if ie_fingerprint not in self.ie_fingerprints:
            self.ie_fingerprints[ie_fingerprint] = 0
        self.ie_fingerprints[ie_fingerprint] += 1

        # Set baseline on first sighting
        if self.baseline_ie_fingerprint is None:
            self.baseline_ie_fingerprint = ie_fingerprint
            return False

        # Detect mutation: fingerprint differs from baseline
        if ie_fingerprint != self.baseline_ie_fingerprint:
            self.mutation_count += 1
            self.last_mutation_time = time.time()
            return True

        return False

    def update_ie_order(self, ie_order: Tuple[int, ...]) -> None:
        """Record an IE ordering observation. Sets baseline on first call."""
        if not ie_order:
            return
        if ie_order not in self.ie_orders:
            self.ie_orders[ie_order] = 0
        self.ie_orders[ie_order] += 1
        if self.baseline_ie_order is None:
            self.baseline_ie_order = ie_order

    def get_dominant_ie_order(self) -> Optional[Tuple[int, ...]]:
        """Return the most frequently observed IE ordering."""
        if not self.ie_orders:
            return None
        return max(self.ie_orders, key=lambda k: self.ie_orders[k])

    def get_dominant_fingerprint(self) -> Optional[str]:
        """Return the most common IE fingerprint."""
        if not self.ie_fingerprints:
            return None
        return max(self.ie_fingerprints, key=lambda k: self.ie_fingerprints[k])

    def stability_ratio(self) -> float:
        """Ratio of beacons with dominant fingerprint (0.0-1.0)."""
        if not self.ie_fingerprints or self.beacon_count == 0:
            return 0.0
        dominant = self.get_dominant_fingerprint()
        if not dominant:
            return 0.0
        return self.ie_fingerprints[dominant] / self.beacon_count


class IEFingerprintEngine:
    """IE-based device fingerprinting for clone and mutation detection.

    Uses its own lock (self._lock) for internal data structures.
    Only acquires state.lock when reading shared state (device_history, clock_skew).
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._profiles: Dict[str, IEProfile] = {}
        self._fingerprint_groups: Dict[str, Set[str]] = defaultdict(set)
        self._order_groups: Dict[Tuple[int, ...], Set[str]] = defaultdict(set)
        self._mutation_history: Dict[str, list] = defaultdict(list)
        self._clone_suspects: Dict[str, Set[str]] = defaultdict(set)
        self._last_analysis_time = 0.0

        # Configuration
        self._mutation_threshold = CONFIG.get("ie_fingerprint_mutation_threshold", 5)
        self._stability_threshold = CONFIG.get("ie_fingerprint_stability_threshold", 0.85)
        self._analysis_interval = CONFIG.get("ie_fingerprint_analysis_interval", 30)
        self._mutation_window = CONFIG.get("ie_fingerprint_mutation_window", 120)

    def update(self, bssid: str, ie_fingerprint: str,
               ie_order: Optional[Tuple[int, ...]] = None,
               timestamp: Optional[float] = None) -> None:
        """
        Record IE fingerprint and order for a BSSID. Called on each beacon.

        Args:
            bssid: MAC address of the AP
            ie_fingerprint: IE structure hash from parsers.ie.ie_fingerprint_hash()
            ie_order: Ordered tuple of IE type IDs from parsers.ie.ie_order_signature()
            timestamp: Optional timestamp (defaults to current time)
        """
        if not bssid or not ie_fingerprint:
            return

        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            if bssid not in self._profiles:
                self._profiles[bssid] = IEProfile(bssid)

            profile = self._profiles[bssid]
            is_mutation = profile.update(ie_fingerprint)

            if ie_order:
                profile.update_ie_order(ie_order)
                # Track ie_order -> BSSID mapping for cross-BSSID comparison
                self._order_groups[ie_order].add(bssid)

            # Track mutations
            if is_mutation:
                self._mutation_history[bssid].append((timestamp, ie_fingerprint))
                # Keep only recent mutations for this window
                cutoff = timestamp - self._mutation_window
                self._mutation_history[bssid] = [
                    (t, fp) for t, fp in self._mutation_history[bssid]
                    if t >= cutoff
                ]

            # Update fingerprint -> BSSID mapping (used for clone detection)
            if profile.baseline_ie_fingerprint:
                self._fingerprint_groups[profile.baseline_ie_fingerprint].add(bssid)

    def check_mutation(self, bssid: str) -> Optional[Tuple[int, str]]:
        """
        Check if this BSSID's IE fingerprint has changed from baseline.

        Returns:
            (mutation_count, reason) if mutation detected, None otherwise.
        """
        with self._lock:
            profile = self._profiles.get(bssid)
            if not profile or not profile.baseline_ie_fingerprint:
                return None

            mutations = len(self._mutation_history.get(bssid, []))
            if mutations >= self._mutation_threshold:
                return mutations, f"IE structure changed {mutations} times"

            if mutations > 0 and profile.stability_ratio() < self._stability_threshold:
                return mutations, (
                    f"IE fingerprint unstable: {mutations} mutations, "
                    f"stability={profile.stability_ratio():.1%}"
                )

        return None

    def check_clone(self, bssid: str) -> Optional[Tuple[str, str]]:
        """
        Check if this BSSID shares IE fingerprint with another BSSID.

        A clone has identical IE fingerprint but different clock skew from the
        legitimate AP. Returns the suspected legitimate AP if clone detected.

        Returns:
            (legitimate_bssid, reason) if clone detected, None otherwise.
        """
        with self._lock:
            profile = self._profiles.get(bssid)
            if not profile or not profile.baseline_ie_fingerprint:
                return None

            fp_hash = profile.baseline_ie_fingerprint
            candidates = set(self._fingerprint_groups.get(fp_hash, set()))

        if len(candidates) < 2:
            return None

        # Found multiple BSSIDs with same IE fingerprint
        # Check clock skew to distinguish clone from legitimate multi-AP setup
        for candidate_bssid in candidates:
            if candidate_bssid == bssid:
                continue

            # Get clock skew similarity
            try:
                from analysis import compare_clock_skew
                similarity = compare_clock_skew(bssid, candidate_bssid)

                # Low similarity + same IE fingerprint = likely clone
                if similarity is not None and similarity < 0.3:
                    with state.lock:
                        dev_a = state.device_history.get(bssid)
                        dev_b = state.device_history.get(candidate_bssid)
                        ssid_a = dev_a.last_ssid if dev_a else "?"
                        ssid_b = dev_b.last_ssid if dev_b else "?"

                    return candidate_bssid, (
                        f"Clone detected: {bssid} (SSID '{ssid_a}') "
                        f"has identical IE fingerprint to {candidate_bssid} (SSID '{ssid_b}') "
                        f"but clock skew similarity only {similarity:.2f}"
                    )
            except Exception as e:
                logger.debug(f"Clock skew check failed for {bssid} vs {candidate_bssid}: {e}")

        return None

    def check_order_mismatch(self, bssid: str, ssid: str) -> Optional[Tuple[str, str]]:
        """
        Check if this BSSID has a different IE ordering than other BSSIDs
        broadcasting the same SSID.

        Two APs with the same model and firmware produce identical IE orderings.
        An evil twin cloning SSID/BSSID from different software (hostapd, etc.)
        will typically have divergent IE ordering even if individual IEs match.

        Returns:
            (peer_bssid, reason) if order mismatch found, None otherwise.
        """
        if not ssid or ssid in ("", "<HIDDEN>"):
            return None

        with self._lock:
            profile = self._profiles.get(bssid)
            if not profile or not profile.baseline_ie_order:
                return None
            my_order = profile.baseline_ie_order

        # Find other BSSIDs with the same SSID
        with state.lock.read():
            ssid_peers = state.ssid_bssid_map.get(ssid, set())

        for peer_bssid, _peer_sec in ssid_peers:
            if peer_bssid == bssid:
                continue

            with self._lock:
                peer_profile = self._profiles.get(peer_bssid)
                if not peer_profile or not peer_profile.baseline_ie_order:
                    continue
                peer_order = peer_profile.baseline_ie_order

            if my_order == peer_order:
                continue

            # Orders differ — compute how different they are
            # Use set symmetric difference of (position, eid) pairs for granularity
            my_positioned = set(enumerate(my_order))
            peer_positioned = set(enumerate(peer_order))
            diff_count = len(my_positioned ^ peer_positioned)
            total = max(len(my_order), len(peer_order), 1)
            divergence = diff_count / (2 * total)  # 0.0 = identical, 1.0 = completely different

            # Only flag significant divergence (> 20% difference)
            if divergence > 0.2:
                return peer_bssid, (
                    f"IE order mismatch: {bssid} and {peer_bssid} share SSID '{ssid}' "
                    f"but IE ordering diverges {divergence:.0%} "
                    f"({len(my_order)} vs {len(peer_order)} IEs)"
                )

        return None

    def _build_profile_dict(self, profile: IEProfile) -> Dict:
        """Build profile dict from IEProfile. Caller must hold self._lock."""
        return {
            "bssid": profile.bssid,
            "baseline_ie_fingerprint": profile.baseline_ie_fingerprint,
            "baseline_ie_order": profile.baseline_ie_order,
            "dominant_ie_order": profile.get_dominant_ie_order(),
            "ie_order_count": len(profile.ie_orders),
            "beacon_count": profile.beacon_count,
            "ie_fingerprints": dict(profile.ie_fingerprints),
            "dominant_fingerprint": profile.get_dominant_fingerprint(),
            "stability_ratio": profile.stability_ratio(),
            "mutation_count": profile.mutation_count,
            "last_mutation_time": profile.last_mutation_time,
            "first_seen": profile.first_seen,
            "last_seen": profile.last_seen,
        }

    def get_profile(self, bssid: str) -> Optional[Dict]:
        """
        Get IE profile for API/frontend display.

        Returns:
            Dict with profile data, or None if no profile exists.
        """
        with self._lock:
            profile = self._profiles.get(bssid)
            if not profile:
                return None
            return self._build_profile_dict(profile)

    def get_all_profiles(self) -> Dict[str, Dict]:
        """Get profiles for all tracked BSSIDs."""
        result = {}
        with self._lock:
            for bssid, profile in self._profiles.items():
                result[bssid] = self._build_profile_dict(profile)
        return result

    def get_statistics(self) -> Dict:
        """Return engine statistics for monitoring."""
        with self._lock:
            total_bssids = len(self._profiles)
            total_beacons = sum(p.beacon_count for p in self._profiles.values())
            unstable = sum(
                1 for p in self._profiles.values()
                if p.stability_ratio() < self._stability_threshold
            )
            clones = len(self._clone_suspects)
            mutations = len(self._mutation_history)

        return {
            "total_bssids": total_bssids,
            "total_beacons": total_beacons,
            "unstable_ie_fingerprints": unstable,
            "detected_clones": clones,
            "mutation_history_entries": mutations,
        }

    def prune_stale(self, active_bssids: Set[str], max_age: float = 3600) -> int:
        """
        Remove tracking for inactive BSSIDs.

        Args:
            active_bssids: Set of BSSID strings currently being tracked
            max_age: Maximum age in seconds (default 1 hour)

        Returns:
            Number of entries pruned
        """
        cutoff = time.time() - max_age
        removed = 0

        with self._lock:
            stale = [
                bssid for bssid, profile in self._profiles.items()
                if bssid not in active_bssids or profile.last_seen < cutoff
            ]
            for bssid in stale:
                del self._profiles[bssid]
                self._mutation_history.pop(bssid, None)
                self._clone_suspects.pop(bssid, None)

                # Clean up fingerprint and order groups
                for fp_group in self._fingerprint_groups.values():
                    fp_group.discard(bssid)
                for order_group in self._order_groups.values():
                    order_group.discard(bssid)

                removed += 1

        return removed


# Module-level singleton
_ie_fingerprint_engine: Optional[IEFingerprintEngine] = None


def get_ie_fingerprint_engine() -> IEFingerprintEngine:
    """Get or create the IE fingerprint engine singleton."""
    global _ie_fingerprint_engine
    if _ie_fingerprint_engine is None:
        _ie_fingerprint_engine = IEFingerprintEngine()
    return _ie_fingerprint_engine


def initialize() -> IEFingerprintEngine:
    """Initialize the IE fingerprint engine."""
    global _ie_fingerprint_engine
    _ie_fingerprint_engine = IEFingerprintEngine()
    logger.debug("IE Fingerprint engine initialized")
    return _ie_fingerprint_engine
