"""
Aegis-6 RSN IE Deep Comparison — Evil Twin Fingerprinting

Byte-level comparison of RSN (Robust Security Network) Information Elements
between suspected rogue and known legitimate APs. Differences in cipher
suites, AKM suites, RSN capabilities, and PMKID lists are strong
indicators of evil twin attacks.

Also implements statistical deauth baseline tracking with σ-based outlier
detection, replacing simple threshold-based alerting.

References:
- IEEE 802.11-2020 §9.4.2.25 (RSN Element)
- RESEARCH.md §2.2 (RSN IE / capability fingerprinting)
- RESEARCH.md §2.1 (Enhanced deauth statistics)
"""

import time
import math
import logging
import hashlib
import struct
import threading
import numpy as np
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple

from state import state
from config import CONFIG

logger = logging.getLogger(__name__)


# ════════════════════════════════════════════════════════════════════
#  RSN IE Deep Comparison
# ════════════════════════════════════════════════════════════════════

# Standard cipher suite OUIs (IEEE 00-0F-AC)
CIPHER_SUITES = {
    0: "Use Group Cipher",
    1: "WEP-40",
    2: "TKIP",
    3: "Reserved",
    4: "CCMP-128",
    5: "WEP-104",
    6: "BIP-CMAC-128",
    7: "Group Addressed not allowed",
    8: "GCMP-128",
    9: "GCMP-256",
    10: "CCMP-256",
    11: "BIP-GMAC-128",
    12: "BIP-GMAC-256",
    13: "BIP-CMAC-256",
}

AKM_SUITES = {
    0: "Reserved",
    1: "802.1X/PMK caching",
    2: "PSK",
    3: "FT over 802.1X",
    4: "FT over PSK",
    5: "802.1X SHA-256",
    6: "PSK SHA-256",
    7: "TDLS TPK",
    8: "SAE (WPA3)",
    9: "FT over SAE",
    10: "AP Peer Key",
    11: "Suite B 802.1X",
    12: "Suite B 192-bit",
    13: "FT Suite B 192-bit",
    14: "FILS SHA-256",
    15: "FILS SHA-384",
    16: "FT FILS SHA-256",
    17: "FT FILS SHA-384",
    18: "OWE",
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
    def from_bytes(cls, data: bytes) -> Optional['RSNFingerprint']:
        """Parse RSN IE body (element ID 48, after ID and length bytes)."""
        if not data or len(data) < 10:
            return None
        try:
            fp = cls()
            fp.raw_bytes = data
            fp.raw_hash = hashlib.sha256(data).hexdigest()[:16]
            offset = 0

            # Version (2 bytes, always 1)
            fp.version = struct.unpack_from('<H', data, offset)[0]
            offset += 2

            # Group Data Cipher Suite (4 bytes: 3 OUI + 1 type)
            fp.group_cipher_oui = data[offset:offset+3]
            fp.group_cipher_type = data[offset+3]
            offset += 4

            # Pairwise Cipher Suite Count (2 bytes)
            fp.pairwise_count = struct.unpack_from('<H', data, offset)[0]
            offset += 2

            # Clamp pairwise_count to maximum of 32 to prevent malformed IE attacks
            if fp.pairwise_count > 32:
                logger.warning(f"RSN pairwise_count {fp.pairwise_count} exceeds max 32, clamping")
                fp.pairwise_count = 32

            # Pairwise Cipher Suites (4 bytes each)
            for _ in range(fp.pairwise_count):
                if offset + 4 > len(data):
                    break
                oui = data[offset:offset+3]
                ctype = data[offset+3]
                fp.pairwise_ciphers.append((oui, ctype))
                offset += 4

            # AKM Suite Count (2 bytes)
            if offset + 2 <= len(data):
                fp.akm_count = struct.unpack_from('<H', data, offset)[0]
                offset += 2

                if fp.akm_count > 32:
                    logger.warning(f"RSN akm_count {fp.akm_count} exceeds max 32, clamping")
                    fp.akm_count = 32

                # AKM Suites (4 bytes each)
                for _ in range(fp.akm_count):
                    if offset + 4 > len(data):
                        break
                    oui = data[offset:offset+3]
                    atype = data[offset+3]
                    fp.akm_suites.append((oui, atype))
                    offset += 4

            # RSN Capabilities (2 bytes)
            if offset + 2 <= len(data):
                fp.rsn_capabilities = struct.unpack_from('<H', data, offset)[0]
                offset += 2

            # PMKID Count + PMKIDs (optional)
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

            # Group Management Cipher (optional, 4 bytes)
            if offset + 4 <= len(data):
                fp.group_mgmt_cipher = (data[offset:offset+3], data[offset+3])

            return fp
        except Exception as e:
            logger.debug(f"RSN parse error: {e}")
            return None

    def to_dict(self) -> dict:
        """Serialize for API output."""
        return {
            "version": self.version,
            "group_cipher": CIPHER_SUITES.get(self.group_cipher_type,
                                               f"Unknown({self.group_cipher_type})"),
            "pairwise_ciphers": [
                CIPHER_SUITES.get(c[1], f"Unknown({c[1]})")
                for c in self.pairwise_ciphers
            ],
            "akm_suites": [
                AKM_SUITES.get(a[1], f"Unknown({a[1]})")
                for a in self.akm_suites
            ],
            "rsn_capabilities": self.rsn_capabilities,
            "mfp_capable": bool(self.rsn_capabilities & 0x80),
            "mfp_required": bool(self.rsn_capabilities & 0x40),
            "pre_auth": bool(self.rsn_capabilities & 0x01),
            "pmkid_count": self.pmkid_count,
            "has_group_mgmt_cipher": self.group_mgmt_cipher is not None,
            "raw_hash": self.raw_hash,
        }


def compare_rsn(fp_a: RSNFingerprint, fp_b: RSNFingerprint) -> dict:
    """
    Deep comparison of two RSN fingerprints.
    Returns dict with similarity score (0-1) and list of differences.
    """
    if not fp_a or not fp_b:
        return {"similarity": 0.0, "differences": ["Missing RSN data"]}

    diffs = []
    score = 1.0

    # Byte-level raw comparison (strongest signal)
    if fp_a.raw_hash == fp_b.raw_hash:
        return {"similarity": 1.0, "differences": []}

    # Group cipher
    if fp_a.group_cipher_type != fp_b.group_cipher_type:
        diffs.append(f"Group cipher: {CIPHER_SUITES.get(fp_a.group_cipher_type, '?')} "
                     f"vs {CIPHER_SUITES.get(fp_b.group_cipher_type, '?')}")
        score -= 0.3

    # Pairwise ciphers
    pw_a = set(c[1] for c in fp_a.pairwise_ciphers)
    pw_b = set(c[1] for c in fp_b.pairwise_ciphers)
    if pw_a != pw_b:
        added = pw_b - pw_a
        removed = pw_a - pw_b
        if removed:
            diffs.append(f"Pairwise ciphers removed: "
                         f"{[CIPHER_SUITES.get(c, '?') for c in removed]}")
            score -= 0.2
        if added:
            diffs.append(f"Pairwise ciphers added: "
                         f"{[CIPHER_SUITES.get(c, '?') for c in added]}")
            score -= 0.1

    # AKM suites (most critical — WPA3→WPA2 downgrade)
    akm_a = set(a[1] for a in fp_a.akm_suites)
    akm_b = set(a[1] for a in fp_b.akm_suites)
    if akm_a != akm_b:
        added = akm_b - akm_a
        removed = akm_a - akm_b
        if removed:
            diffs.append(f"AKM suites removed: "
                         f"{[AKM_SUITES.get(a, '?') for a in removed]}")
            score -= 0.3  # AKM removal is very suspicious
        if added:
            diffs.append(f"AKM suites added: "
                         f"{[AKM_SUITES.get(a, '?') for a in added]}")
            score -= 0.1

    # RSN capabilities
    if fp_a.rsn_capabilities != fp_b.rsn_capabilities:
        # Check specific capability bits
        mfp_a = (fp_a.rsn_capabilities >> 6) & 0x03
        mfp_b = (fp_b.rsn_capabilities >> 6) & 0x03
        if mfp_a != mfp_b:
            diffs.append(f"MFP changed: {mfp_a:#04x} → {mfp_b:#04x}")
            score -= 0.2
        else:
            diffs.append(f"RSN capabilities changed: "
                         f"{fp_a.rsn_capabilities:#06x} → {fp_b.rsn_capabilities:#06x}")
            score -= 0.1

    # PMKID list
    if fp_a.pmkids != fp_b.pmkids:
        diffs.append(f"PMKID list changed: {fp_a.pmkid_count} → {fp_b.pmkid_count}")
        score -= 0.05

    # Group management cipher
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
    # WPA3 (SAE=8) → WPA2 (PSK=2)
    akm_a = set(a[1] for a in fp_a.akm_suites)
    akm_b = set(a[1] for a in fp_b.akm_suites)

    # SAE present in A but not in B = downgrade
    if 8 in akm_a and 8 not in akm_b:
        return True
    # MFP required in A but not in B = downgrade
    if (fp_a.rsn_capabilities & 0x40) and not (fp_b.rsn_capabilities & 0x40):
        return True
    # CCMP-256 → CCMP-128 downgrade
    pw_a = set(c[1] for c in fp_a.pairwise_ciphers)
    pw_b = set(c[1] for c in fp_b.pairwise_ciphers)
    if 10 in pw_a and 10 not in pw_b:  # CCMP-256 removed
        return True
    return False


# ════════════════════════════════════════════════════════════════════
#  RSN Tracking Engine
# ════════════════════════════════════════════════════════════════════

class RSNCompareEngine:
    """
    Tracks RSN fingerprints per BSSID over time and detects changes
    that indicate evil twin substitution or downgrade attacks.
    """

    def __init__(self):
        self._lock = threading.RLock()  # Reentrant — record_rsn holds lock when calling _emit_alert
        # BSSID → RSNFingerprint (baseline, first seen)
        self._baseline: Dict[str, RSNFingerprint] = {}
        # BSSID → RSNFingerprint (most recent)
        self._current: Dict[str, RSNFingerprint] = {}
        # BSSID → list of change events
        self._changes: Dict[str, deque] = defaultdict(lambda: deque(maxlen=20))
        # Alert dedup
        self._last_alert: Dict[str, float] = {}

    def record_rsn(self, bssid: str, rsn_bytes: bytes):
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

            # Compare with both baseline and previous
            if fp.raw_hash == prev.raw_hash:
                return  # No change

            result = compare_rsn(prev, fp)
            if result["differences"]:
                change = {
                    "timestamp": time.time(),
                    "old_hash": prev.raw_hash,
                    "new_hash": fp.raw_hash,
                    "similarity": result["similarity"],
                    "differences": result["differences"],
                    "is_downgrade": result.get("is_downgrade", False),
                }
                self._changes[bssid].append(change)
                self._emit_alert(bssid, result)

    def _emit_alert(self, bssid: str, result: dict):
        """Emit alert for RSN changes."""
        now = time.time()
        with self._lock:
            last = self._last_alert.get(bssid, 0)
            if now - last < 60:
                return
            self._last_alert[bssid] = now

        if result.get("is_downgrade"):
            state.emit_alert(
                "RSN_SECURITY_DOWNGRADE",
                bssid,
                "CRITICAL",
                f"Security downgrade detected: {'; '.join(result['differences'][:3])}",
                cooldown=120,
            )
        elif result["similarity"] < 0.7:
            state.emit_alert(
                "RSN_FINGERPRINT_CHANGE",
                bssid,
                "HIGH",
                f"RSN IE changed significantly (similarity={result['similarity']:.2f}): "
                f"{result['differences'][0]}",
                cooldown=60,
            )

    def get_fingerprint(self, bssid: str) -> Optional[dict]:
        """Get current RSN fingerprint for a BSSID."""
        with self._lock:
            fp = self._current.get(bssid.upper())
            if fp:
                return fp.to_dict()
        return None

    def get_changes(self, bssid: str) -> List[dict]:
        """Get RSN change history for a BSSID."""
        with self._lock:
            return list(self._changes.get(bssid.upper(), []))

    def get_all_changes(self) -> Dict[str, List[dict]]:
        """Get all RSN changes across all BSSIDs."""
        with self._lock:
            return {b: list(c) for b, c in self._changes.items() if c}

    # ── Beacon vs Probe Response RSN Divergence Detection ──────────
    # An evil twin may respond to probes with different security than its
    # beacons — e.g. beacon shows WPA3 but probe response shows WPA2 to
    # lure clients that prefer the weaker protocol.

    def record_rsn_probe_resp(self, bssid: str, rsn_bytes: bytes):
        """Record RSN from a probe response (vs. beacon baseline)."""
        fp = RSNFingerprint.from_bytes(rsn_bytes)
        if not fp:
            return

        bssid = bssid.upper()
        with self._lock:
            beacon_fp = self._current.get(bssid)
            if not beacon_fp:
                return  # No beacon baseline yet

            if fp.raw_hash == beacon_fp.raw_hash:
                return  # Matches beacon — normal

            result = compare_rsn(beacon_fp, fp)
            if result["differences"]:
                severity = "CRITICAL" if result.get("is_downgrade") else "HIGH"
                state.emit_alert(
                    "RSN_BEACON_PROBE_DIVERGENCE",
                    bssid,
                    severity,
                    f"Probe response RSN differs from beacon RSN "
                    f"(similarity={result['similarity']:.2f}): "
                    f"{'; '.join(result['differences'][:2])}",
                    cooldown=120,
                )

    def correlate_deauth_rsn_change(self, bssid: str) -> Optional[dict]:
        """
        Check if an RSN change on a BSSID correlates with a recent deauth spike.
        A deauth flood followed by RSN change is the classic evil twin sequence:
        1. Attacker deauths clients from legitimate AP
        2. Attacker brings up evil twin with different RSN
        3. Clients reconnect to evil twin

        Returns correlation info if pattern detected, None otherwise.
        """
        now = time.time()
        bssid = bssid.upper()

        with self._lock:
            changes = self._changes.get(bssid, deque())
            if not changes:
                return None
            # Look at most recent RSN change
            last_change = changes[-1]
            change_time = last_change.get("timestamp", 0)
            # Only correlate recent changes (within last 5 minutes)
            if now - change_time > 300:
                return None

        # Check for deauth spike in the 60s window before the RSN change
        try:
            with state.lock:
                deauth_times = state.deauth_source_tracker.get(bssid, deque())
                recent_deauths = sum(
                    1 for t in deauth_times
                    if change_time - 60 < t < change_time
                )
        except Exception:
            return None

        if recent_deauths >= 3:
            correlation = {
                "bssid": bssid,
                "rsn_change_time": change_time,
                "deauths_before_change": recent_deauths,
                "pattern": "DEAUTH_THEN_RSN_CHANGE",
                "confidence": min(1.0, recent_deauths / 10.0),
            }
            state.emit_alert(
                "EVIL_TWIN_SEQUENCE",
                bssid,
                "CRITICAL",
                f"Evil twin attack sequence detected: {recent_deauths} deauths "
                f"followed by RSN change (similarity="
                f"{last_change.get('similarity', '?')})",
                cooldown=120,
            )
            return correlation
        return None

    def get_statistics(self) -> dict:
        """Return engine stats."""
        with self._lock:
            total_changes = sum(len(c) for c in self._changes.values())
            downgrades = sum(
                1 for changes in self._changes.values()
                for c in changes if c.get("is_downgrade")
            )
        return {
            "tracked_bssids": len(self._baseline),
            "total_rsn_changes": total_changes,
            "security_downgrades": downgrades,
        }


# ════════════════════════════════════════════════════════════════════
#  Statistical Deauth Baseline (σ-based outlier detection)
# ════════════════════════════════════════════════════════════════════

class DeauthBaseline:
    """
    Tracks deauth frame rates per BSSID and detects outliers using
    a rolling baseline + standard deviation model.

    Normal: within baseline ± 3σ
    Alert:  > baseline + 3σ over a sustained window

    Distinguishes broadcast (indiscriminate) vs targeted (specific client)
    deauths — targeted deauths are far more suspicious.
    """

    # 802.11 reason codes commonly seen in attacks
    ATTACK_REASON_CODES = {
        1: "Unspecified",
        2: "Auth no longer valid",
        4: "Disassoc due to inactivity",
        6: "Class 2 frame from non-auth STA",
        7: "Class 3 frame from non-assoc STA",
        8: "Disassoc STA has left BSS",
    }
    # Reason codes 6 and 7 are most commonly injected by deauth tools
    SUSPICIOUS_REASON_CODES = {6, 7}

    def __init__(self):
        self._lock = threading.Lock()
        # BSSID -> deque of (timestamp, count, is_broadcast)
        self._samples: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        # BSSID -> {mean, std, sample_count, last_computed}
        self._baselines: Dict[str, dict] = {}
        # Source MAC -> target MAC -> deque of timestamps (targeted tracking)
        self._targeted: Dict[str, Dict[str, deque]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=200)))
        # Source MAC -> reason_code -> deque of timestamps
        self._reason_codes: Dict[str, Dict[int, deque]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=200)))
        # Global reason code counters for dashboard
        self._reason_totals: Dict[int, int] = defaultdict(int)
        self._last_compute: float = 0
        self._compute_interval: float = CONFIG.get(
            "deauth_baseline_interval", 60)

    def record_deauth(self, source: str, target: str, is_broadcast: bool,
                      timestamp: float = None, reason_code: int = 0):
        """Record a deauth/disassoc frame with optional reason code."""
        ts = timestamp or time.time()
        source = source.upper()
        target = target.upper()

        with self._lock:
            self._samples[source].append((ts, 1, is_broadcast))
            if not is_broadcast:
                self._targeted[source][target].append(ts)
            if reason_code:
                self._reason_codes[source][reason_code].append(ts)
                self._reason_totals[reason_code] += 1

    def _prune_reason_codes(self, max_age: float = 600):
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

    def compute_baselines(self):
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

            # Compute per-minute rates over training window
            training_window = CONFIG.get("deauth_training_window", 600)
            cutoff = now - training_window
            relevant = [(t, c, b) for t, c, b in samples if t > cutoff]

            if len(relevant) < 5:
                continue

            # Bin into 1-minute windows
            bins = defaultdict(int)
            for t, c, b in relevant:
                minute_bin = int(t / 60)
                bins[minute_bin] += c

            rates = list(bins.values())
            if not rates:
                continue

            rates_arr = np.array(rates, dtype=np.float64)
            mean = float(np.mean(rates_arr))
            std = float(np.std(rates_arr))

            with self._lock:
                self._baselines[source] = {
                    "mean": mean,
                    "std": max(std, 0.5),  # Floor at 0.5 to avoid false alerts
                    "sample_count": len(rates),
                    "last_computed": now,
                }

    def check_anomaly(self, source: str) -> Optional[dict]:
        """
        Check if current deauth rate from source is anomalous.
        Returns anomaly dict if detected, else None.
        """
        source = source.upper()
        now = time.time()
        window = 60  # 1-minute check window

        with self._lock:
            baseline = self._baselines.get(source)
            if not baseline:
                return None

            samples = list(self._samples.get(source, []))
            targeted = {
                target: list(ts)
                for target, ts in self._targeted.get(source, {}).items()
            }

        # Current rate
        cutoff = now - window
        current_count = sum(1 for t, c, b in samples if t > cutoff)
        broadcast_count = sum(1 for t, c, b in samples if t > cutoff and b)
        targeted_count = current_count - broadcast_count

        # Unique targets in window
        unique_targets = set()
        for target, timestamps in targeted.items():
            if any(t > cutoff for t in timestamps):
                unique_targets.add(target)

        mean = baseline["mean"]
        std = baseline["std"]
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

        # Targeted deauths are more suspicious than broadcast
        severity = "CRITICAL" if targeted_count > 5 and len(unique_targets) == 1 \
            else "HIGH" if sigma_deviation > 5 \
            else "MEDIUM"

        attack_type = "targeted" if targeted_count > broadcast_count else "broadcast"
        state.emit_alert(
            "DEAUTH_STATISTICAL_ANOMALY",
            source,
            severity,
            f"Deauth rate {current_count}/min ({sigma_deviation:.1f}σ above baseline "
            f"{mean:.0f}±{std:.1f}). Type: {attack_type}, "
            f"targets: {len(unique_targets)}",
            cooldown=60,
        )

        return result

    def check_reason_code_anomaly(self, source: str) -> Optional[dict]:
        """
        Check if a source is using suspicious reason codes (6/7).
        These are class 2/3 frame codes commonly injected by attack tools.
        Returns anomaly dict if detected, else None.
        """
        source = source.upper()
        now = time.time()
        window = 60

        with self._lock:
            codes = self._reason_codes.get(source, {})
            if not codes:
                return None
            # Count suspicious codes in last minute
            suspicious_count = 0
            total_count = 0
            code_dist = {}
            for code, timestamps in codes.items():
                recent = sum(1 for t in timestamps if now - t < window)
                if recent:
                    code_dist[code] = recent
                    total_count += recent
                    if code in self.SUSPICIOUS_REASON_CODES:
                        suspicious_count += recent

        if suspicious_count < 3:
            return None

        # If >60% of reason codes are suspicious, flag it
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

    def get_reason_code_stats(self) -> dict:
        """Return reason code distribution for dashboard."""
        now = time.time()
        window = 300  # 5 minutes

        with self._lock:
            per_source = {}
            for source, codes in self._reason_codes.items():
                src_dist = {}
                for code, timestamps in codes.items():
                    recent = sum(1 for t in timestamps if now - t < window)
                    if recent:
                        src_dist[code] = recent
                if src_dist:
                    per_source[source] = src_dist

            # Global totals (all-time)
            global_dist = dict(self._reason_totals)

        return {
            "per_source": per_source,
            "global_distribution": global_dist,
            "suspicious_codes": list(self.SUSPICIOUS_REASON_CODES),
            "code_names": self.ATTACK_REASON_CODES,
        }

    def get_statistics(self) -> dict:
        """Return deauth baseline stats with reason codes."""
        with self._lock:
            baselines = {
                source: {
                    "mean": round(b["mean"], 2),
                    "std": round(b["std"], 2),
                    "samples": b["sample_count"],
                }
                for source, b in self._baselines.items()
            }
        reason_stats = self.get_reason_code_stats()
        return {
            "tracked_sources": len(baselines),
            "baselines": baselines,
            "reason_codes": reason_stats,
        }
