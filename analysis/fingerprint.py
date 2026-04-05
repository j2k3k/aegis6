"""MAC fingerprinting and randomized-MAC clustering."""
from __future__ import annotations

from scapy.layers.dot11 import Dot11Elt

from models import MACFingerprint
from state import state


def extract_mac_fingerprint(pkt) -> MACFingerprint:
    """
    Build a fingerprint from IEs in a probe request/response.
    Used to cluster randomized MACs to physical devices.
    """
    rates = ()
    ht = None
    vht = None
    he = None
    vendor_ies = []

    elt = pkt.getlayer(Dot11Elt)
    max_iter = 100
    i = 0
    while elt and i < max_iter:
        i += 1
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""

        if eid == 1:  # Supported rates
            rates = tuple(info)
        elif eid == 50:  # Extended supported rates
            rates = rates + tuple(info)
        elif eid == 45:  # HT Capabilities
            ht = bytes(info[:26]) if len(info) >= 26 else bytes(info)
        elif eid == 191:  # VHT Capabilities
            vht = bytes(info[:12]) if len(info) >= 12 else bytes(info)
        elif eid == 255 and len(info) > 0 and info[0] == 35:  # HE Capabilities
            he = bytes(info)
        elif eid == 221:  # Vendor-specific
            if len(info) >= 3:
                oui = bytes(info[:3])
                vendor_ies.append((oui, bytes(info[3:])))

        elt = elt.payload.getlayer(Dot11Elt)

    return MACFingerprint(
        supported_rates=rates,
        ht_capabilities=ht,
        vht_capabilities=vht,
        he_capabilities=he,
        vendor_ies=tuple(vendor_ies),
    )


def cluster_mac(mac: str, fp: MACFingerprint, threshold: float = 0.8):
    """
    Try to cluster a randomized MAC with known fingerprints.
    If a match is found, both MACs are added to the same cluster.

    Two-phase lookup:
    1. O(1) hash index check for exact fingerprint matches (common case)
    2. O(N) similarity scan fallback for partial matches (rare)

    Uses snapshot-read-release pattern to minimize lock hold time.
    """
    fp_hash = fp.composite_hash

    # Phase 1: store fingerprint + check hash index under lock
    with state.lock:
        state.mac_fingerprints[mac] = fp
        state.fp_hash_index[fp_hash].add(mac)

        # O(1) exact-match: other MACs with identical composite hash
        hash_candidates = state.fp_hash_index[fp_hash] - {mac}
        if hash_candidates:
            best_match = next(iter(hash_candidates))
            # Exact hash match → skip O(N) scan, go straight to clustering
            existing_cluster = None
            for cid, members in state.mac_clusters.items():
                if best_match in members:
                    existing_cluster = cid
                    break
            if existing_cluster:
                state.mac_clusters[existing_cluster].add(mac)
            else:
                state.mac_clusters[best_match].update({best_match, mac})
            return

        # Snapshot for O(N) partial-match fallback
        fp_snapshot = dict(state.mac_fingerprints)

    # Phase 2: O(N) similarity computation — no lock held (partial matches only)
    best_match = None
    best_score = 0.0
    for known_mac, known_fp in fp_snapshot.items():
        if known_mac == mac:
            continue
        score = fp.similarity(known_fp)
        if score > best_score and score >= threshold:
            best_score = score
            best_match = known_mac

    # Phase 3: update clusters under lock
    if best_match:
        with state.lock:
            existing_cluster = None
            for cid, members in state.mac_clusters.items():
                if best_match in members:
                    existing_cluster = cid
                    break

            if existing_cluster:
                state.mac_clusters[existing_cluster].add(mac)
            else:
                state.mac_clusters[best_match].update({best_match, mac})
