"""Aegis-6 RSN IE Deep Comparison — Evil Twin Fingerprinting (byte-level RSN analysis and σ-based deauth baseline tracking)."""

from __future__ import annotations

import time
import logging
import hashlib
import struct
import threading
import numpy as np
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)

CIPHER_SUITES = {
    0: "Use Group Cipher", 1: "WEP-40", 2: "TKIP", 3: "Reserved", 4: "CCMP-128",
    5: "WEP-104", 6: "BIP-CMAC-128", 7: "Group Addressed not allowed", 8: "GCMP-128",
    9: "GCMP-256", 10: "CCMP-256", 11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256",
}

AKM_SUITES = {
    0: "Reserved", 1: "802.1X/PMK caching", 2: "PSK", 3: "FT over 802.1X", 4: "FT over PSK",
    5: "802.1X SHA-256", 6: "PSK SHA-256", 7: "TDLS TPK", 8: "SAE (WPA3)", 9: "FT over SAE",
    10: "AP Peer Key", 11: "Suite B 802.1X", 12: "Suite B 192-bit", 13: "FT Suite B 192-bit",
    14: "FILS SHA-256", 15: "FILS SHA-384", 16: "FT FILS SHA-256", 17: "FT FILS SHA-384", 18: "OWE",
}


class RSNFingerprint:
    """Parsed RSN IE with byte-level fields for deep comparison."""
    __slots__ = (
        'version', 'group_cipher_oui', 'group_cipher_type',
        'pairwise_count', 'pairwise_ciphers',
        'akm_count', 'akm_suites',
        'rsn_capabilities', 'pmkid_count', 'pmkids',
        'group_mgmt_cipher', 'raw_bytes', 'raw_hash',
    )

    def __init__(self):
        self.version = 0
        self.group_cipher_oui = b''
        self.group_cipher_type = 0
        self.pairwise_count = 0
        self.pairwise_ciphers = []
        self.akm_count = 0
        self.akm_suites = []
        self.rsn_capabilities = 0
        self.pmkid_count = 0
        self.pmkids = []
        self.group_mgmt_cipher = None
        self.raw_bytes = b''
        self.raw_hash = ''

    @classmethod
    def from_bytes(cls, data: bytes) -> Optional[RSNFingerprint]:
        """Parse RSN IE body (element ID 48, after ID and length bytes)."""
        if not data or len(data) < 10:
            return None
        try:
            fp = cls()
            fp.raw_bytes = data
            fp.raw_hash = hashlib.sha256(data).hexdigest()[:16]
            offset = 0

            fp.version = struct.unpack_from('<H', data, offset)[0]
            offset += 2

            fp.group_cipher_oui = data[offset:offset+3]
            fp.group_cipher_type = data[offset+3]
            offset += 4

            fp.pairwise_count = struct.unpack_from('<H', data, offset)[0]
            offset += 2

            if fp.pairwise_count > 32:
                logger.warning(f"RSN pairwise_count {fp.pairwise_count} exceeds max 32, clamping")
                fp.pairwise_count = 32

            for _ in range(fp.pairwise_count):
                if offset + 4 > len(data):
                    break
                fp.pairwise_ciphers.append((data[offset:offset+3], data[offset+3]))
                offset += 4

            if offset + 2 <= len(data):
                fp.akm_count = struct.unpack_from('<H', data, offset)[0]
                offset += 2

                if fp.akm_count > 32:
                    logger.warning(f"RSN akm_count {fp.akm_count} exceeds max 32, clamping")
                    fp.akm_count = 32

                for _ in range(fp.akm_count):
                    if offset + 4 > len(data):
                        break
                    fp.akm_suites.append((data[offset:offset+3], data[offset+3]))
                    offset += 4

            if offset + 2 <= len(data):
                fp.rsn_capabilities = struct.unpack_from('<H', data, offset)[0]
                offset += 2

            if offset + 2 <= len(data):
                fp.pmkid_count = struct.unpack_from('<H', data, offset)[0]
                offset += 2

                if fp.pmkid_count > 32:
                    logger.warning(f"RSN pmkid_count {fp.pmkid_count} exceeds max 32, clamping")
                    fp.pmkid_count = 32

                for _ in range(fp.pmkid_count):
                    if offset + 16 > len(data):
                        break
                    fp.pmkids.append(data[offset:offset+16])
                    offset += 16

            if offset + 4 <= len(data):
                fp.group_mgmt_cipher = (data[offset:offset+3], data[offset+3])

            return fp
        except Exception as e:
            logger.debug(f"RSN parse error: {e}")
            return None

    def to_dict(self) -> dict[str, Any]:
        """Serialize for API output."""
        return {
            "version": self.version,
            "group_cipher": CIPHER_SUITES.get(self.group_cipher_type, f"Unknown({self.group_cipher_type})"),
            "pairwise_ciphers": [CIPHER_SUITES.get(c[1], f"Unknown({c[1]})") for c in self.pairwise_ciphers],
            "akm_suites": [AKM_SUITES.get(a[1], f"Unknown({a[1]})") for a in self.akm_suites],
            "rsn_capabilities": self.rsn_capabilities,
            "mfp_capable": bool(self.rsn_capabilities & 0x80),
            "mfp_required": bool(self.rsn_capabilities & 0x40),
            "pre_auth": bool(self.rsn_capabilities & 0x01),
            "pmkid_count": self.pmkid_count,
            "has_group_mgmt_cipher": self.group_mgmt_cipher is not None,
            "raw_hash": self.raw_hash,
        }


def _get_suite_sets(fp: RSNFingerprint) -> tuple[set, set]:
    """Extract pairwise and AKM suite types."""
    return set(c[1] for c in fp.pairwise_ciphers), set(a[1] for a in fp.akm_suites)


def compare_rsn(fp_a: RSNFingerprint, fp_b: RSNFingerprint) -> dict[str, Any]:
    """Deep comparison of two RSN fingerprints (similarity score 0-1 and differences list)."""
    if not fp_a or not fp_b:
        return {"similarity": 0.0, "differences": ["Missing RSN data"]}

    if fp_a.raw_hash == fp_b.raw_hash:
        return {"similarity": 1.0, "differences": []}

    diffs = []
    score = 1.0

    if fp_a.group_cipher_type != fp_b.group_cipher_type:
        diffs.append(f"Group cipher: {CIPHER_SUITES.get(fp_a.group_cipher_type, '?')} vs {CIPHER_SUITES.get(fp_b.group_cipher_type, '?')}")
        score -= 0.3

    pw_a, akm_a = _get_suite_sets(fp_a)
    pw_b, akm_b = _get_suite_sets(fp_b)

    if pw_a != pw_b:
        removed, added = pw_a - pw_b, pw_b - pw_a
        if removed:
            diffs.append(f"Pairwise ciphers removed: {[CIPHER_SUITES.get(c, '?') for c in removed]}")
            score -= 0.2
        if added:
            diffs.append(f"Pairwise ciphers added: {[CIPHER_SUITES.get(c, '?') for c in added]}")
            score -= 0.1

    if akm_a != akm_b:
        removed, added = akm_a - akm_b, akm_b - akm_a
        if removed:
            diffs.append(f"AKM suites removed: {[AKM_SUITES.get(a, '?') for a in removed]}")
            score -= 0.3
        if added:
            diffs.append(f"AKM suites added: {[AKM_SUITES.get(a, '?') for a in added]}")
            score -= 0.1

    if fp_a.rsn_capabilities != fp_b.rsn_capabilities:
        mfp_a, mfp_b = (fp_a.rsn_capabilities >> 6) & 0x03, (fp_b.rsn_capabilities >> 6) & 0x03
        if mfp_a != mfp_b:
            diffs.append(f"MFP changed: {mfp_a:#04x} → {mfp_b:#04x}")
            score -= 0.2
        else:
            diffs.append(f"RSN capabilities changed: {fp_a.rsn_capabilities:#06x} → {fp_b.rsn_capabilities:#06x}")
            score -= 0.1

    if fp_a.pmkids != fp_b.pmkids:
        diffs.append(f"PMKID list changed: {fp_a.pmkid_count} → {fp_b.pmkid_count}")
        score -= 0.05

    if fp_a.group_mgmt_cipher != fp_b.group_mgmt_cipher:
        diffs.append("Group management cipher changed")
        score -= 0.1

    return {
        "similarity": max(0.0, round(score, 3)),
        "differences": diffs,
        "is_downgrade": _is_security_downgrade(fp_a, fp_b),
    }


def _is_security_downgrade(fp_a: RSNFingerprint, fp_b: RSNFingerprint) -> bool:
    """Check if fp_b is a security downgrade from fp_a."""
    _pw_a, akm_a = _get_suite_sets(fp_a)
    _pw_b, akm_b = _get_suite_sets(fp_b)

    if 8 in akm_a and 8 not in akm_b:  # SAE (WPA3) removed
        return True
    if (fp_a.rsn_capabilities & 0x40) and not (fp_b.rsn_capabilities & 0x40):  # MFP required removed
        return True

    pw_a, pw_b = _get_suite_sets(fp_a)[0], _get_suite_sets(fp_b)[0]
    if 10 in pw_a and 10 not in pw_b:  # CCMP-256 removed
        return True
    return False


class RSNCompareEngine:
    """Tracks RSN fingerprints per BSSID and detects evil twin substitution or downgrade attacks."""

    def __init__(self):
        self._lock = threading.RLock()
        self._baseline: Dict[str, RSNFingerprint] = {}
        self._current: Dict[str, RSNFingerprint] = {}
        self._changes: Dict[str, deque] = defaultdict(lambda: deque(maxlen=20))
        self._last_alert: Dict[str, float] = {}

    def record_rsn(self, bssid: str, rsn_bytes: bytes) -> None:
        """Record an RSN IE observation for a BSSID."""
        fp = RSNFingerprint.from_bytes(rsn_bytes)
        if not fp:
            return

        bssid = bssid.upper()
        with self._lock:
            if bssid not in self._baseline:
                self._baseline[bssid] = fp
                self._current[bssid] = fp
                return

            prev = self._current[bssid]
            self._current[bssid] = fp

            if fp.raw_hash == prev.raw_hash:
                return

            result = compare_rsn(prev, fp)
            if result["differences"]:
                self._changes[bssid].append({
                    "timestamp": time.time(),
                    "old_hash": prev.raw_hash,
                    "new_hash": fp.raw_hash,
                    "similarity": result["similarity"],
                    "differences": result["differences"],
                    "is_downgrade": result.get("is_downgrade", False),
                })
                self._emit_alert(bssid, result)

    def _emit_alert(self, bssid: str, result: dict[str, Any]) -> None:
        """Emit alert for RSN changes."""
        now = time.time()
        with self._lock:
            if now - self._last_alert.get(bssid, 0) < 60:
                return
            self._last_alert[bssid] = now

        if result.get("is_downgrade"):
            state.emit_alert(
                "RSN_SECURITY_DOWNGRADE", bssid, "CRITICAL",
                f"Security downgrade detected: {'; '.join(result['differences'][:3])}",
                cooldown=120,
            )
        elif result["similarity"] < 0.7:
            state.emit_alert(
                "RSN_FINGERPRINT_CHANGE", bssid, "HIGH",
                f"RSN IE changed significantly (similarity={result['similarity']:.2f}): {result['differences'][0]}",
                cooldown=60,
            )

    def get_fingerprint(self, bssid: str) -> Optional[dict[str, Any]]:
        """Get current RSN fingerprint for a BSSID."""
        with self._lock:
            fp = self._current.get(bssid.upper())
            return fp.to_dict() if fp else None

    def get_changes(self, bssid: str) -> List[dict[str, Any]]:
        """Get RSN change history for a BSSID."""
        with self._lock:
            return list(self._changes.get(bssid.upper(), []))

    def get_all_changes(self) -> Dict[str, List[dict[str, Any]]]:
        """Get all RSN changes across all BSSIDs."""
        with self._lock:
            return {b: list(c) for b, c in self._changes.items() if c}

    def record_rsn_probe_resp(self, bssid: str, rsn_bytes: bytes) -> None:
        """Record RSN from probe response; detect divergence from beacon baseline."""
        fp = RSNFingerprint.from_bytes(rsn_bytes)
        if not fp:
            return

        bssid = bssid.upper()
        with self._lock:
            beacon_fp = self._current.get(bssid)
            if not beacon_fp or fp.raw_hash == beacon_fp.raw_hash:
                return

            result = compare_rsn(beacon_fp, fp)
            if result["differences"]:
                severity = "CRITICAL" if result.get("is_downgrade") else "HIGH"
                state.emit_alert(
                    "RSN_BEACON_PROBE_DIVERGENCE", bssid, severity,
                    f"Probe response RSN differs from beacon (similarity={result['similarity']:.2f}): {'; '.join(result['differences'][:2])}",
                    cooldown=120,
                )

    def correlate_deauth_rsn_change(self, bssid: str) -> Optional[dict[str, Any]]:
        """Correlate RSN change with recent deauth spike (evil twin attack sequence)."""
        now = time.time()
        bssid = bssid.upper()

        with self._lock:
            changes = self._changes.get(bssid, deque())
            if not changes:
                return None
            last_change = changes[-1]
            change_time = last_change.get("timestamp", 0)
            if now - change_time > 300:
                return None

        try:
            with state.lock:
                deauth_times = state.deauth_source_tracker.get(bssid, deque())
                recent_deauths = sum(1 for t in deauth_times if change_time - 60 < t < change_time)
        except Exception:
            return None

        if recent_deauths < 3:
            return None

        correlation = {
            "bssid": bssid,
            "rsn_change_time": change_time,
            "deauths_before_change": recent_deauths,
            "pattern": "DEAUTH_THEN_RSN_CHANGE",
            "confidence": min(1.0, recent_deauths / 10.0),
        }
        state.emit_alert(
            "EVIL_TWIN_SEQUENCE", bssid, "CRITICAL",
            f"Evil twin attack sequence detected: {recent_deauths} deauths followed by RSN change (similarity={last_change.get('similarity', '?')})",
            cooldown=120,
        )
        return correlation

    def get_statistics(self) -> dict[str, Any]:
        """Return engine stats."""
        with self._lock:
            total_changes = sum(len(c) for c in self._changes.values())
            downgrades = sum(1 for changes in self._changes.values() for c in changes if c.get("is_downgrade"))
        return {
            "tracked_bssids": len(self._baseline),
            "total_rsn_changes": total_changes,
            "security_downgrades": downgrades,
        }


class DeauthBaseline:
    """Tracks deauth frame rates per BSSID and detects outliers using rolling baseline + σ model."""

    ATTACK_REASON_CODES = {
        1: "Unspecified", 2: "Auth no longer valid", 4: "Disassoc due to inactivity",
        6: "Class 2 frame from non-auth STA", 7: "Class 3 frame from non-assoc STA",
        8: "Disassoc STA has left BSS",
    }
    SUSPICIOUS_REASON_CODES = {6, 7}

    def __init__(self):
        self._lock = threading.Lock()
        self._samples: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._baselines: Dict[str, dict] = {}
        self._targeted: Dict[str, Dict[str, deque]] = defaultdict(lambda: defaultdict(lambda: deque(maxlen=200)))
        self._reason_codes: Dict[str, Dict[int, deque]] = defaultdict(lambda: defaultdict(lambda: deque(maxlen=200)))
        self._reason_totals: Dict[int, int] = defaultdict(int)
        self._last_compute: float = 0
        self._compute_interval: float = CONFIG.get("deauth_baseline_interval", 60)

    def record_deauth(self, source: str, target: str, is_broadcast: bool,
                      timestamp: float | None = None, reason_code: int = 0) -> None:
        """Record a deauth/disassoc frame with optional reason code."""
        ts = timestamp or time.time()
        source, target = source.upper(), target.upper()

        with self._lock:
            self._samples[source].append((ts, 1, is_broadcast))
            if not is_broadcast:
                self._targeted[source][target].append(ts)
            if reason_code:
                self._reason_codes[source][reason_code].append(ts)
                self._reason_totals[reason_code] += 1

    def _prune_reason_codes(self, max_age: float = 600) -> None:
        """Remove stale entries from _reason_codes to bound memory."""
        now = time.time()
        for src in list(self._reason_codes.keys()):
            for code in list(self._reason_codes[src].keys()):
                dq = self._reason_codes[src][code]
                while dq and now - dq[0] > max_age:
                    dq.popleft()
                if not dq:
                    del self._reason_codes[src][code]
            if not self._reason_codes[src]:
                del self._reason_codes[src]

    def compute_baselines(self) -> None:
        """Recompute baselines from accumulated samples."""
        now = time.time()
        with self._lock:
            if now - self._last_compute < self._compute_interval:
                return
            self._last_compute = now
            sources = list(self._samples.keys())
            self._prune_reason_codes()

        for source in sources:
            with self._lock:
                samples = list(self._samples.get(source, []))

            if len(samples) < 10:
                continue

            training_window = CONFIG.get("deauth_training_window", 600)
            cutoff = now - training_window
            relevant = [(t, c, b) for t, c, b in samples if t > cutoff]

            if len(relevant) < 5:
                continue

            bins: dict[int, int] = defaultdict(int)
            for t, c, _b in relevant:
                bins[int(t / 60)] += c

            rates = list(bins.values())
            if not rates:
                continue

            rates_arr = np.array(rates, dtype=np.float64)
            mean, std = float(np.mean(rates_arr)), float(np.std(rates_arr))

            with self._lock:
                self._baselines[source] = {
                    "mean": mean, "std": max(std, 0.5), "sample_count": len(rates), "last_computed": now,
                }

    def check_anomaly(self, source: str) -> Optional[dict[str, Any]]:
        """Check if current deauth rate from source is anomalous (> baseline + 3σ)."""
        source = source.upper()
        now = time.time()
        window = 60

        with self._lock:
            baseline = self._baselines.get(source)
            if not baseline:
                return None
            samples = list(self._samples.get(source, []))
            targeted = {target: list(ts) for target, ts in self._targeted.get(source, {}).items()}

        cutoff = now - window
        current_count = sum(1 for t, c, b in samples if t > cutoff)
        broadcast_count = sum(1 for t, c, b in samples if t > cutoff and b)
        targeted_count = current_count - broadcast_count

        unique_targets = {target for target, ts in targeted.items() if any(t > cutoff for t in ts)}

        mean, std = baseline["mean"], baseline["std"]
        sigma_threshold = CONFIG.get("deauth_sigma_threshold", 3)
        threshold = mean + sigma_threshold * std

        if current_count <= threshold:
            return None

        sigma_deviation = (current_count - mean) / max(std, 0.1)

        result = {
            "source": source,
            "current_rate": current_count,
            "baseline_mean": round(mean, 1),
            "baseline_std": round(std, 2),
            "sigma_deviation": round(sigma_deviation, 1),
            "threshold": round(threshold, 1),
            "broadcast_count": broadcast_count,
            "targeted_count": targeted_count,
            "unique_targets": len(unique_targets),
            "timestamp": now,
        }

        severity = "CRITICAL" if targeted_count > 5 and len(unique_targets) == 1 else "HIGH" if sigma_deviation > 5 else "MEDIUM"
        attack_type = "targeted" if targeted_count > broadcast_count else "broadcast"
        state.emit_alert(
            "DEAUTH_STATISTICAL_ANOMALY", source, severity,
            f"Deauth rate {current_count}/min ({sigma_deviation:.1f}σ above baseline {mean:.0f}±{std:.1f}). Type: {attack_type}, targets: {len(unique_targets)}",
            cooldown=60,
        )

        return result

    def check_reason_code_anomaly(self, source: str) -> Optional[dict[str, Any]]:
        """Check if source is using suspicious reason codes (6/7 — common in attack tools)."""
        source = source.upper()
        now = time.time()
        window = 60

        with self._lock:
            codes = self._reason_codes.get(source, {})
            if not codes:
                return None
            suspicious_count, total_count, code_dist = 0, 0, {}
            for code, timestamps in codes.items():
                recent = sum(1 for t in timestamps if now - t < window)
                if recent:
                    code_dist[code] = recent
                    total_count += recent
                    if code in self.SUSPICIOUS_REASON_CODES:
                        suspicious_count += recent

        if suspicious_count < 3:
            return None

        ratio = suspicious_count / max(total_count, 1)
        if ratio < 0.6:
            return None

        return {
            "source": source,
            "suspicious_count": suspicious_count,
            "total_count": total_count,
            "ratio": round(ratio, 2),
            "code_distribution": code_dist,
            "timestamp": now,
        }

    def get_reason_code_stats(self) -> dict[str, Any]:
        """Return reason code distribution for dashboard."""
        now = time.time()
        window = 300

        with self._lock:
            per_source = {}
            for source, codes in self._reason_codes.items():
                src_dist = {code: sum(1 for t in ts if now - t < window) for code, ts in codes.items()}
                src_dist = {k: v for k, v in src_dist.items() if v}
                if src_dist:
                    per_source[source] = src_dist

            global_dist = dict(self._reason_totals)

        return {
            "per_source": per_source,
            "global_distribution": global_dist,
            "suspicious_codes": list(self.SUSPICIOUS_REASON_CODES),
            "code_names": self.ATTACK_REASON_CODES,
        }

    def get_statistics(self) -> dict[str, Any]:
        """Return deauth baseline stats with reason codes."""
        with self._lock:
            baselines = {
                source: {"mean": round(b["mean"], 2), "std": round(b["std"], 2), "samples": b["sample_count"]}
                for source, b in self._baselines.items()
            }
        reason_stats = self.get_reason_code_stats()
        return {
            "tracked_sources": len(baselines),
            "baselines": baselines,
            "reason_codes": reason_stats,
        }
