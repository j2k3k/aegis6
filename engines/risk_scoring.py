"""Aegis-6 Risk Scoring Engine: assigns composite risk scores (0-100) to devices."""

from __future__ import annotations

import math
import re
import time
import threading
import logging
import numpy as np
from typing import Any, Callable, Dict, List, Tuple
from collections import defaultdict

from state import state
from config import CONFIG
from analysis.ess_grouping import ESSGroupManager
from engines.bayesian_scorer import BayesianScorer

logger = logging.getLogger(__name__)

# ── ESS Grouping for roaming suppression ────────────────────────────────
# Suppress roaming false positives by grouping APs into Extended Service Sets
_ess_manager = ESSGroupManager()

# ── Bayesian scorer for base-rate adjustment ─────────────────────────────
# Corrects raw scores using environment-specific rule accuracy
_bayesian_scorer = BayesianScorer()

# ── Configurable scoring knobs ──────────────────────────────────────────
# Alert types excluded from risk scoring.
# BSS_COLOR_COLLISION is disabled by default: the BSS Color field is only 6 bits
# (64 possible values), so collisions are *mathematically guaranteed* in any dense
# WiFi 6 environment.  Treating collisions as a threat indicator produces high
# false-positive rates with zero security signal.  Re-enable only if you are
# monitoring a sparse, controlled environment where a collision genuinely implies
# an attacker reusing your color.
EXCLUDED_ALERT_TYPES = set(CONFIG.get("excluded_alert_types", ["BSS_COLOR_COLLISION"]))

# Beacon-jitter scoring is disabled by default.
# Timing-based rogue-AP detection works in single-channel, low-traffic lab
# conditions but is unreliable when the monitor hops channels — missed beacons
# during hops artificially inflate jitter, causing false positives on legitimate
# hardware APs.  Enable only with a dedicated single-channel monitor in a
# controlled environment.
SCORE_BEACON_JITTER_ENABLED = CONFIG.get("score_beacon_jitter", False)

# Known consumer AP / home-router vendor substrings (case-insensitive).
# NOTE: OUI spoofing is trivial — an APT *will* clone a NETGEAR OUI.  This
# list is only one input to _ap_legitimacy_score(), which cross-checks
# behavioral consistency (sequence numbers, signal stability, IE fingerprint,
# beacon regularity) to catch clones that *claim* a consumer vendor but
# don't *behave* like one.
CONSUMER_AP_VENDORS = frozenset({
    "netgear", "tp-link", "asus", "linksys", "belkin", "d-link",
    "eero", "google", "arris", "motorola", "actiontec", "technicolor",
    "comcast", "xfinity", "verizon", "spectrum", "cox", "centurylink",
    "apple", "cisco", "meraki", "ruckus", "aruba", "huawei", "zyxel",
    "buffalo", "synology", "mikrotik", "peplink", "draytek",
    "tenda", "cudy", "mercusys", "wavlink", "totolink",
})

# Precompiled pattern for word-boundary vendor matching.
# Avoids substring false positives (e.g. "apple" in "pineapple").
_CONSUMER_VENDOR_RE = re.compile(
    r'(?:^|[\s,._/-])(?:' +
    '|'.join(re.escape(v) for v in sorted(CONSUMER_AP_VENDORS, key=len, reverse=True)) +
    r')(?:$|[\s,._/-])',
    re.IGNORECASE,
)


def _ap_legitimacy_score(bssid: str, dev=None) -> float:
    """Behavioral consistency check: how likely is this a legitimate AP?

    Returns 0.0 (unknown / suspicious) to 1.0 (very likely legitimate).

    IMPORTANT: Must be called with state.lock held (reads mac_seq_tracker,
    device_history). Do NOT call outside a locked context.

    Unlike a pure vendor-string check, this examines hard-to-fake behavioral
    signals that a software AP or SDR clone would struggle to reproduce:

    1. Vendor match (+0.15) — easy to spoof, low weight
    2. Sequence number continuity (+0.20) — hardware APs maintain monotonic
       seq# counters; a rogue starting fresh shows discontinuities
    3. Signal stability (+0.15) — real APs are stationary with <6dB std dev;
       rogue laptops/SDRs move or have noisy TX chains
    4. Beacon regularity (+0.15) — hardware APs hit their beacon interval
       precisely; hostapd on commodity hardware shows >5ms jitter even
       on a single channel (distinct from the monitor-hop artifact)
    5. Uptime / longevity (+0.15) — real APs stay for hours; attack devices
       appear and disappear
    6. HE/capability fingerprint consistency (+0.10) — hardware caps don't
       change between beacons; software APs may vary
    7. Named SSID with WPA2+ (+0.10) — most consumer APs have a named SSID
       with real security; attack APs are often OPEN or hidden
    """
    if not dev:
        dev = state.device_history.get(bssid)
    if not dev:
        return 0.0

    score = 0.0

    # 1. Vendor string (easy to spoof — low weight)
    # Uses precompiled _CONSUMER_VENDOR_RE with word boundaries to avoid
    # substring false positives (e.g. "apple" must not match "pineapple").
    vendor = (getattr(dev, 'vendor', '') or '').lower()
    if _CONSUMER_VENDOR_RE.search(vendor):
        score += 0.15

    # 2. Sequence number continuity (hard to fake)
    # NOTE: caller must hold state.lock
    sn_tracker = state.mac_seq_tracker.get(bssid)
    if sn_tracker:
        anomalies = sn_tracker.get("anomalies", 0)
        total = sn_tracker.get("total", 1)
        if total > 50 and anomalies == 0:
            score += 0.20  # Clean seq# history — very likely real hardware
        elif total > 50 and anomalies / max(total, 1) < 0.02:
            score += 0.12  # Minor glitches ok (monitor can miss frames)
        # High anomaly rate → don't add anything (suspicious)
    elif getattr(dev, 'frame_count', 0) > 100:
        # Many frames seen but no SN tracking = we can't check, partial credit
        score += 0.05

    # 3. Signal stability (hard to fake from a moving device)
    sigs = list(getattr(dev, 'signal_history', []))
    if len(sigs) >= 20:
        sig_std = float(np.std(sigs[-40:]))
        if sig_std < 3.0:
            score += 0.15  # Rock-stable signal = stationary hardware AP
        elif sig_std < 6.0:
            score += 0.08  # Somewhat stable
        # High variance → suspicious (moving device, SDR gain drift)

    # 4. Beacon timing regularity (hard to fake from software)
    times = list(getattr(dev, 'times', []))
    if len(times) >= 40:
        # Only consider intervals on the same channel — filter out >200ms gaps
        # from channel hops.  Bounds are configurable for non-standard beacon
        # intervals (default 102.4ms → expect 50-200ms range).
        beacon_lo = CONFIG.get("beacon_interval_lo_ms", 50)
        beacon_hi = CONFIG.get("beacon_interval_hi_ms", 200)
        intervals_ms = [(times[i] - times[i-1]) * 1000
                        for i in range(1, len(times))
                        if beacon_lo < (times[i] - times[i-1]) * 1000 < beacon_hi]
        if len(intervals_ms) >= 20:
            arr = np.array(intervals_ms)
            std_ms = float(np.std(arr))
            if std_ms < 1.5:
                score += 0.15  # Hardware-precision timing
            elif std_ms < 3.0:
                score += 0.08  # Decent timing

    # 5. Longevity (hard to fake in a transient attack)
    age = time.time() - dev.first_seen
    if age > 3600:
        score += 0.15  # 1+ hour = almost certainly not a transient attack
    elif age > 600:
        score += 0.10
    elif age > 300:
        score += 0.05

    # 6. HE/capability fingerprint consistency
    he_fp = getattr(dev, 'he_fingerprint', None)
    if he_fp and isinstance(he_fp, dict) and len(he_fp) > 0:
        # Having a stable HE fingerprint = real WiFi 6 hardware
        score += 0.10

    # 7. Named SSID with real security
    ssid = getattr(dev, 'last_ssid', '') or ''
    security = (getattr(dev, 'security', '') or '').upper()
    if ssid and ssid != '<HIDDEN>' and ssid != 'Hidden':
        if security in ('WPA2', 'WPA3', 'WPA2/WPA3', 'WPA3-SAE'):
            score += 0.10
        elif security not in ('OPEN', 'WEP', ''):
            score += 0.05

    # 8. Clock-skew quality penalty (spoof resistance)
    # Healthy AP: MAD < 50us, drift < 20us, discs < 3
    # Spoofed AP: MAD > 200us, drift > 100us, discs > 10
    skew_data = state.clock_skew_cache.get(bssid) or {}
    if isinstance(skew_data, dict) and skew_data.get("r_squared", 0) > 0.9:
        if skew_data.get("residual_mad_us", 0) > 200:
            score -= 0.10
        if skew_data.get("intercept_drift_us", 0) > 100:
            score -= 0.10
        if skew_data.get("discontinuity_count", 0) > 10:
            score -= 0.10

    return max(0.0, min(1.0, score))


def _is_likely_consumer_ap(bssid: str, dev=None) -> bool:
    """Quick check: does this device pass the legitimacy threshold?

    Uses _ap_legitimacy_score() which checks behavioral consistency,
    not just the vendor string.  Threshold of 0.45 requires at least
    2-3 independent behavioral signals beyond just the OUI.
    """
    return _ap_legitimacy_score(bssid, dev) >= 0.45


def _score_newness(bssid: str, dev: Any) -> Tuple[int, str]:
    """New devices are inherently suspicious."""
    age = time.time() - dev.first_seen
    if age < 60:
        return 15, "Appeared less than 1 minute ago"
    if age < 300:
        return 10, "Appeared less than 5 minutes ago"
    if age < 900:
        return 5, "Appeared less than 15 minutes ago"
    return 0, ""


def _score_baseline(bssid: str, dev: Any) -> Tuple[int, str]:
    """Not in baseline = suspicious."""
    if not state.active_baseline:
        return 0, ""
    baseline_devs = state.active_baseline.get("devices", {})
    if bssid not in baseline_devs:
        return 20, "Not in baseline — new since last known-good scan"
    old = baseline_devs[bssid]
    if old.get("security") != dev.security:
        return 25, f"Security changed: {old.get('security')} → {dev.security}"
    return 0, ""


def _score_security(bssid: str, dev: Any) -> Tuple[int, str]:
    """Weak or open security increases risk."""
    if dev.security == "OPEN":
        return 15, "Open (unsecured) network"
    if dev.security == "WEP":
        return 20, "WEP encryption — trivially broken"
    if dev.security == "WPA":
        return 10, "WPA (legacy) — upgrade to WPA2/3"
    if not dev.mfp_capable and dev.security not in ("OPEN", "WEP", "N/A"):
        return 3, "No Management Frame Protection (802.11w) — vulnerable to deauth attacks but increasingly common on consumer APs"
    return 0, ""


def _score_alerts(bssid: str, alerts_by_device: Dict[str, list] | None = None) -> Tuple[int, str]:
    """Recent alerts against this device.

    Alert types listed in EXCLUDED_ALERT_TYPES are filtered out before scoring.
    See module-level comments for rationale on each exclusion.

    LOCKS: Acquires state.lock (reads recent_alerts) if alerts_by_device is None; snapshot-release pattern.
    """
    points = 0
    reasons = []

    if alerts_by_device is not None:
        alerts = alerts_by_device.get(bssid, [])
    else:
        with state.lock:
            alerts = [alert for alert in state.recent_alerts if alert.bssid == bssid]

    severity_map = {"CRITICAL": 15, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
    for alert in alerts:
        if alert.anomaly_type in EXCLUDED_ALERT_TYPES:
            continue
        pts = severity_map.get(alert.severity, 0)
        if pts:
            points += pts
            reasons.append(f"{alert.severity}: {alert.anomaly_type}")

    points = min(points, 25)
    return points, "; ".join(reasons[:3]) if reasons else ""


def _score_signal_anomaly(bssid: str, dev: Any) -> Tuple[int, str]:
    """Sudden signal jumps indicate movement or spoofing."""
    sigs = list(getattr(dev, 'signals', []))
    if len(sigs) < 10:
        return 0, ""
    recent = sigs[-5:]
    older = sigs[-20:-5]
    if not older:
        return 0, ""
    diff = abs(np.mean(recent) - np.mean(older))
    if diff > 25:
        return 15, f"Signal jumped {diff:.0f}dBm — possible device swap or relocation"
    if diff > 15:
        return 8, f"Signal shifted {diff:.0f}dBm"
    return 0, ""


def _score_ssid_count(bssid: str, dev: Any) -> Tuple[int, str]:
    """Multiple SSIDs from one BSSID = Karma/MANA attack."""
    ssids: set[str] = getattr(dev, 'ssids', set())
    count = len(ssids) if ssids else 0
    if count > 5:
        return 25, f"Responding to {count} different SSIDs — likely Karma/MANA"
    if count > 2:
        return 10, f"Seen with {count} SSIDs"
    return 0, ""


def _score_chain_involvement(bssid: str) -> Tuple[int, str]:
    """Score chain involvement with confidence decay, density scaling, and Granger causality validation.

    Devices at chain endpoints (likely relay ingress/egress) get full weight.
    Interior devices get decayed score: base_confidence * (0.85 ** hop_distance).
    Final score: 0-20 points scaled by confidence.

    Density scaling: in environments with many visible APs, coincidental
    correlation patterns are common.  The minimum confidence threshold
    increases logarithmically with AP count:
      - <20 APs: min_conf 0.50 (default)
      - 50 APs:  min_conf ~0.69
      - 100 APs: min_conf ~0.80
      - 200 APs: min_conf ~0.88
    This dramatically reduces false chains at conferences/hotels while
    preserving sensitivity in sparse environments.

    Granger causality test: validates that timing correlations represent
    genuine causality, not just coincidence. In dense environments, this
    filter is essential for distinguishing real relay chains from noise.

    LOCKS: Acquires state.lock (reads device_history, chain_candidates).
    """
    from analysis.granger_causality import granger_test_chain

    DECAY_FACTOR = CONFIG.get("chain_confidence_decay", 0.85)
    MAX_POINTS = 20
    BASE_MIN_CONF = CONFIG.get("chain_min_confidence", 0.50)
    ENABLE_GRANGER = CONFIG.get("chain_granger_validation", True)
    GRANGER_MAX_LAG = CONFIG.get("chain_granger_max_lag", 5.0)
    GRANGER_MIN_SAMPLES = CONFIG.get("chain_granger_min_samples", 20)

    with state.lock:
        # Density-aware confidence threshold — count only APs (beacon_seen),
        # not clients or BLE devices, to avoid inflating the threshold.
        num_aps = sum(1 for d in state.device_history.values()
                      if getattr(d, 'beacon_seen', False))
        if num_aps > 20:
            # Logarithmic scaling: raises threshold as density grows
            density_factor = math.log2(num_aps / 20)
            min_confidence = min(0.95, BASE_MIN_CONF + density_factor * 0.12)
        else:
            min_confidence = BASE_MIN_CONF

        for _key, cand in state.chain_candidates.items():
            if bssid not in cand.devices:
                continue
            devices = list(cand.devices)
            n = len(devices)
            if n < 2:
                continue

            base_confidence = cand.correlation_score
            if base_confidence < min_confidence:
                continue

            # Optional: validate chain with Granger causality test
            granger_valid = True
            granger_reason = ""
            if ENABLE_GRANGER and num_aps >= 50:  # Only validate in dense environments
                try:
                    device_times = {}
                    for dev_bssid in devices:
                        dev = state.device_history.get(dev_bssid)
                        if dev and hasattr(dev, 'times'):
                            device_times[dev_bssid] = list(dev.times)

                    # Check consecutive device pairs for causality
                    all_hops_valid = True
                    for i in range(len(devices) - 1):
                        src = devices[i]
                        relay = devices[i + 1]
                        src_times = device_times.get(src, [])
                        relay_times = device_times.get(relay, [])

                        if src_times and relay_times:
                            is_causal, p_value, reason = granger_test_chain(
                                src_times, relay_times,
                                max_lag=GRANGER_MAX_LAG,
                                min_samples=GRANGER_MIN_SAMPLES
                            )
                            if not is_causal and p_value < 0.5:  # Very weak evidence
                                all_hops_valid = False
                                granger_reason = f"Granger test failed (p={p_value:.3f})"
                                break

                    granger_valid = all_hops_valid
                except Exception as e:
                    logger.debug(f"Granger causality test error for chain {devices}: {e}")
                    granger_valid = True  # Fail open on error

            if not granger_valid:
                continue  # Skip chains that fail causality validation

            idx = devices.index(bssid)
            hop_distance = min(idx, n - 1 - idx)
            decayed = base_confidence * (DECAY_FACTOR ** hop_distance)
            points = round(MAX_POINTS * decayed)
            points = max(0, min(MAX_POINTS, points))

            if points > 0:
                detail = f"Part of {n}-hop relay chain (corr={base_confidence:.2f}, hop={hop_distance}, decayed={decayed:.2f})"
                if granger_reason:
                    detail += f"; {granger_reason}"
                return points, detail
    return 0, ""


def _score_p2p(bssid: str) -> Tuple[int, str]:
    """Active P2P/WiFi Direct connections.

    LOCKS: Acquires state.lock (reads p2p_graph); snapshot-release pattern.
    """
    with state.lock:
        peers = state.p2p_graph.get(bssid, set())
    if len(peers) >= 3:
        return 15, f"P2P connections to {len(peers)} devices"
    if len(peers) >= 1:
        return 5, f"P2P connection to {len(peers)} device(s)"
    return 0, ""


def _score_unauthorized(bssid: str) -> Tuple[int, str]:
    """Authorized devices get a reduction."""
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return -15, "Authorized device"
    return 0, ""


def _score_longevity(bssid: str, dev: Any) -> Tuple[int, str]:
    """Long-lived stable devices are less suspicious."""
    age = time.time() - dev.first_seen
    sigs = list(getattr(dev, 'signals', []))

    if age < 60 or len(sigs) < 5:
        return 0, ""

    sig_std = float(np.std(sigs[-20:])) if len(sigs) >= 20 else float(np.std(sigs))
    stable = sig_std < 6.0

    if age > 1800 and stable:
        return -20, "Stable device (30+ min, low signal variance)"
    if age > 600 and stable:
        return -15, "Established device (10+ min, stable signal)"
    if age > 300:
        return -10, "Seen for 5+ minutes"
    if age > 120:
        return -5, "Seen for 2+ minutes"
    return 0, ""


def _score_mac_spoofing(bssid: str) -> Tuple[int, str]:
    """Score based on SN/RSSI anomalies indicating MAC spoofing.

    Suppresses false positives from roaming: if MAC appears on multiple BSSIDs
    in the same ESS, sequence number resets are legitimate (roaming re-association),
    not spoofing attacks.

    LOCKS: Acquires state.lock twice (reads mac_seq_tracker, mac_bssid_map); snapshot-release pattern.
    """
    with state.lock:
        tracker = state.mac_seq_tracker.get(bssid)
        if not tracker:
            for mac, bssids in state.mac_bssid_map.items():
                if bssid in bssids:
                    tracker = state.mac_seq_tracker.get(mac)
                    if tracker:
                        break
        if not tracker:
            return 0, ""
        sn_count = tracker.get("anomalies", 0)
        rssi_count = tracker.get("rssi_jumps", 0)

    # Check if this MAC is roaming across ESS members (suppress false positive)
    with state.lock:
        bssid_set = state.mac_bssid_map.get(bssid, set())
    if bssid_set and all(_ess_manager.same_ess(bssid, b) for b in bssid_set if b != bssid):
        # All BSSIDs are in same ESS → roaming, not spoofing
        return 0, ""

    # Check if client is actively roaming (FSM state)
    try:
        from analysis.roaming_tracker import roaming_tracker
        if roaming_tracker.is_roaming(bssid):
            return 0, ""
    except Exception:
        pass

    if sn_count >= 10 or rssi_count >= 10:
        return 25, f"MAC spoofing: {sn_count} SN anomalies, {rssi_count} RSSI jumps"
    if sn_count >= 5 or rssi_count >= 5:
        return 15, f"Possible MAC spoofing: {sn_count} SN anomalies, {rssi_count} RSSI jumps"
    return 0, ""


def _score_port_stealing(bssid: str) -> Tuple[int, str]:
    """Score based on MAC appearing on multiple BSSIDs.

    Suppresses false positives from:
    1. Dual/tri-band routers (same OUI + SSID)
    2. Roaming infrastructure (802.11r/k/v via ESS grouping)

    If all BSSIDs sharing a client MAC are in the same ESS (roaming group),
    or have same OUI + SSID, this is legitimate roaming, not port-stealing.

    LOCKS: Acquires state.lock (reads mac_bssid_map, device_history); snapshot-release pattern.
    """
    def _same_oui_and_ssid(bssid_group: set) -> bool:
        """Check if all BSSIDs in group share OUI prefix and SSID."""
        if len(bssid_group) < 2:
            return True
        ouis = set()
        ssids = set()
        for b in bssid_group:
            # Normalize MAC to colon-separated uppercase, then take OUI (first 3 octets)
            normalized = b.upper().replace('-', ':').replace('.', ':')
            ouis.add(normalized[:8])
            dev = state.device_history.get(b)
            if dev:
                ssid = getattr(dev, 'last_ssid', '') or ''
                if ssid and ssid != 'Hidden':
                    ssids.add(ssid)
        # Same OUI and same SSID (or all hidden) → likely multi-band AP
        return len(ouis) == 1 and len(ssids) <= 1

    with state.lock:
        bssid_set = state.mac_bssid_map.get(bssid, set())
        if len(bssid_set) > 1:
            # Check ESS grouping first (roaming)
            if all(_ess_manager.same_ess(bssid, b) for b in bssid_set if b != bssid):
                return 0, ""
            # Then check OUI/SSID match (multi-band AP)
            if _same_oui_and_ssid(bssid_set):
                return 0, ""
            return 20, f"Port stealing: MAC on {len(bssid_set)} BSSIDs"
        for mac, bssids in state.mac_bssid_map.items():
            if bssid in bssids and len(bssids) > 1:
                # Check ESS grouping first (roaming)
                if all(_ess_manager.same_ess(bssid, b) for b in bssids if b != bssid):
                    return 0, ""
                # Then check OUI/SSID match
                if _same_oui_and_ssid(bssids):
                    return 0, ""
                return 15, f"Port stealing: {mac} seen on {len(bssids)} BSSIDs including this one"
    return 0, ""


def _score_isolation_bypass(bssid: str) -> Tuple[int, str]:
    """Score GTK abuse, broadcast reflection, gateway bounce indicators.

    LOCKS: Acquires state.lock (reads ap_broadcast_rate); snapshot-release pattern.
    """
    points = 0
    reasons = []

    with state.lock:
        rate_history = state.ap_broadcast_rate.get(bssid)
        if rate_history:
            now = time.time()
            recent = sum(1 for t in rate_history if now - t < 10)
            if recent > 30:
                points += 20
                reasons.append(f"GTK abuse: {recent} broadcast frames in 10s")

        refl = state.broadcast_reflection_tracker.get(bssid)
        if refl:
            now = time.time()
            recent = sum(1 for t in refl if now - t < 60)
            if recent >= CONFIG.get("broadcast_reflection_threshold", 10):
                points += 15
                reasons.append(f"Broadcast reflection: {recent} ToDS→broadcast in 60s")

    points = min(points, 30)
    return points, "; ".join(reasons) if reasons else ""


def _score_mesh_detection(bssid: str) -> Tuple[int, str]:
    """Score mesh/WDS indicators (rogue mesh network).

    Consumer mesh systems (Google Nest, eero, Orbi, etc.) legitimately emit
    mesh beacons and vendor IEs.  No published signature set can reliably
    distinguish them from rogue mesh networks.  Instead we use a behavioral
    heuristic: if the device looks like a consumer AP (known vendor, stable
    signal, named SSID, >5 min uptime) the mesh score is reduced to a low
    informational level rather than a threat indicator.

    LOCKS: Acquires state.lock (reads mesh_beacons, mesh_action_sources, device_history); snapshot-release pattern.
    """
    with state.lock:
        mesh = state.mesh_beacons.get(bssid)
        dev = state.device_history.get(bssid)
        if mesh:
            # Consumer AP with mesh beacons = likely legitimate mesh system
            # _is_likely_consumer_ap already requires longevity + behavioral signals,
            # so no separate age guard is needed here.
            if _is_likely_consumer_ap(bssid, dev):
                return 2, f"Mesh beacon (likely consumer mesh): ID={mesh.get('mesh_id', 'unknown')}"
            return 10, f"Mesh beacon: ID={mesh.get('mesh_id', 'unknown')}"
        actions = state.mesh_action_sources.get(bssid, set())
        if actions:
            if _is_likely_consumer_ap(bssid, dev):
                return 2, f"Mesh action frames (likely consumer mesh): categories {actions}"
            return 8, f"Mesh action frames: categories {actions}"
    return 0, ""


def _score_temporal_entropy(bssid: str) -> Tuple[int, str]:
    """Temporal entropy scoring — legitimate devices are predictable, attack devices erratic.

    LOCKS: Acquires state.lock (reads device_history); snapshot-release pattern.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
    if not dev:
        return 0, ""

    now = time.time()
    if now - dev.first_seen < 60 or not dev.times or len(dev.times) < 10:
        return 0, ""

    times = sorted(dev.times)
    if len(times) < 5:
        return 0, ""

    intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
    if not intervals:
        return 0, ""

    bins = [0, 0, 0, 0, 0]
    for iv in intervals:
        if iv < 0.5:
            bins[0] += 1
        elif iv < 2.0:
            bins[1] += 1
        elif iv < 10.0:
            bins[2] += 1
        elif iv < 60.0:
            bins[3] += 1
        else:
            bins[4] += 1

    total = sum(bins)
    if total == 0:
        return 0, ""

    entropy = sum(-b/total * math.log2(b/total) for b in bins if b > 0)

    if entropy < 1.5:
        return 0, ""

    channel_count = len(getattr(dev, 'channels_seen', set()) or set())
    channel_bonus = min(5, channel_count - 1) if channel_count > 1 else 0

    if entropy > 2.0:
        pts = 15 + channel_bonus
        return pts, f"High temporal entropy ({entropy:.2f}) — erratic behavior"
    else:
        pts = 8 + channel_bonus
        return pts, f"Elevated temporal entropy ({entropy:.2f})"


def _score_cross_protocol(bssid: str) -> Tuple[int, str]:
    """Cross-protocol anomaly scoring."""
    if not hasattr(state, 'cross_protocol_engine') or not state.cross_protocol_engine:
        return 0, ""

    engine = state.cross_protocol_engine
    try:
        cluster = engine.get_device_cluster(bssid)
        if cluster and isinstance(cluster, dict) and cluster.get("confidence", 0) > 0.6:
            return -5, "Cross-protocol link confirmed (WiFi+BLE)"

        if hasattr(engine, '_lock') and hasattr(engine, '_wifi'):
            with engine._lock:
                if bssid in engine._wifi:
                    if engine._is_expected_ble_emitter(bssid):
                        w = engine._wifi[bssid]
                        if time.time() - w.first_seen > 120:
                            if not engine._has_ble_link(bssid):
                                return 10, "Expected BLE signature missing — possible spoofed vendor"
    except Exception as e:
        logger.debug(f"Error checking cross-protocol BLE link for {bssid}: {e}")

    return 0, ""


def _score_beacon_jitter(bssid: str, dev: Any = None) -> Tuple[int, str]:
    """Beacon interval jitter scoring — detects software-based APs.

    DISABLED BY DEFAULT (score_beacon_jitter config flag).
    Channel-hopping monitors miss beacons during hops, inflating measured
    jitter on perfectly legitimate hardware APs.  Academic papers that
    achieved high accuracy with this technique used single-channel
    monitoring in low-traffic conditions — neither of which applies to
    a typical field deployment.  Enable only with a dedicated
    single-channel monitor.
    """
    if not SCORE_BEACON_JITTER_ENABLED:
        return 0, ""
    if not dev or len(dev.times) < 40:
        return 0, ""
    timestamps = list(dev.times)[-80:]

    if len(timestamps) < 30:
        return 0, ""

    try:
        intervals = [dt for dt in [(timestamps[i] - timestamps[i - 1]) * 1000 for i in range(1, len(timestamps))]
                     if 50 < dt < 500]

        if len(intervals) < 20:
            return 0, ""

        arr = np.array(intervals)
        std_ms = float(np.std(arr))

        if std_ms > 5.0:
            return 15, f"High beacon jitter ({std_ms:.1f}ms σ) — likely software AP"
        elif std_ms > 2.0:
            return 8, f"Elevated beacon jitter ({std_ms:.1f}ms σ) — possible software AP"
    except Exception as e:
        logger.debug(f"Error computing beacon jitter for {bssid}: {e}")

    return 0, ""


def _score_bandit_device(bssid: str, dev=None) -> Tuple[int, str]:
    """Detect known attack tool signatures (Pwnagotchi, WiFi Pineapple, Flipper Zero).

    LOCKS: Acquires state.lock (reads probe_response_tracker, association_map, probe_tracker); snapshot-release pattern.
    """
    if not dev:
        return 0, ""

    ssids = set(dev.ssids) if dev.ssids else set()
    he = dev.he_capable
    security = (dev.security or "").upper()
    frame_count = dev.frame_count
    mac_upper = bssid.upper()
    oui = mac_upper[:8]

    for s in ssids:
        sl = s.lower()
        if "pwn" in sl or "pwnagotchi" in sl:
            return 25, f"Pwnagotchi detected: SSID='{s}'"

    if oui in {"DE:AD:BE", "DA:D0:0D"}:
        return 20, f"Pwnagotchi OUI ({oui})"

    if oui in {"00:0C:43", "00:17:7C", "1C:BF:CE"}:
        return 25, f"WiFi Pineapple OUI ({oui})"

    with state.lock:
        probe_resps = state.probe_response_tracker.get(bssid, set())
    if len(probe_resps) > 5:
        return 20, f"KARMA behavior: responding to {len(probe_resps)} SSIDs"

    espressif_ouis = {"24:0A:C4", "30:AE:A4", "24:62:AB", "A4:CF:12", "AC:67:B2", "CC:50:E3",
                      "84:CC:A8", "10:52:1C", "7C:DF:A1", "D8:BF:C0", "F0:08:D1", "94:B9:7E",
                      "E8:DB:84", "DC:54:75", "34:86:5D", "B4:E6:2D", "08:3A:F2", "3C:71:BF",
                      "48:3F:DA", "EC:94:CB"}
    if oui in espressif_ouis:
        suspicious = 0
        if len(ssids) > 3:
            suspicious += 5
        if security == "OPEN":
            suspicious += 3
        if not he:
            suspicious += 2
        if frame_count and frame_count < 20:
            suspicious += 2
        if suspicious >= 8:
            return suspicious, f"Possible Flipper/ESP32 attack device (OUI={oui})"
        elif suspicious >= 5:
            return suspicious, f"Suspicious ESP32 device ({oui})"

    if oui in {"00:C0:CA", "F8:E4:3B"}:
        suspicious = 5
        if not he:
            suspicious += 3
        if security == "OPEN":
            suspicious += 3
        if suspicious >= 8:
            return suspicious, f"Alfa Network adapter detected ({oui}) — common pentest hardware"

    if oui in {"EC:08:6B", "F8:1A:67"} and not obs_has_assoc(dev):
        return 8, f"Atheros adapter in likely monitor mode ({oui})"

    first_octet = 0
    try:
        first_octet = int(mac_upper.split(":")[0], 16)
    except (ValueError, IndexError) as e:
        logger.debug(f"Failed to parse MAC address {mac_upper}: {e}")
    if first_octet & 0x02 and not he:
        with state.lock:
            no_probes = bssid not in state.probe_tracker or len(state.probe_tracker[bssid]) == 0
        if no_probes and len(ssids) <= 1:
            return 5, "Locally-administered MAC with no probes — possible SDR injection"

    return 0, ""


def obs_has_assoc(dev) -> bool:
    """Check if device has any association activity.

    LOCKS: Acquires state.lock (reads association_map); snapshot-release pattern.
    """
    with state.lock:
        return dev.bssid in state.association_map.values() if hasattr(dev, 'bssid') else False


def _score_adversarial(bssid: str, dev=None) -> Tuple[int, str]:
    """Score based on adversarial presence detection engine."""
    if not state.adversarial_detector:
        return 0, ""
    detections = state.adversarial_detector.get_detections()
    for d in detections:
        if d.get("mac") == bssid:
            score = min(20, d.get("score", 0) // 4)
            top_ind = d.get("indicators", [{}])[0].get("name", "unknown")
            return score, f"Adversarial monitoring indicators (top: {top_ind})"
    return 0, ""


def _score_rsn_changes(bssid: str, dev=None) -> Tuple[int, str]:
    """Score based on RSN IE changes (evil twin / downgrade detection)."""
    if not state.rsn_compare_engine:
        return 0, ""
    changes = state.rsn_compare_engine.get_changes(bssid)
    if not changes:
        return 0, ""
    latest = changes[-1]
    if latest.get("is_downgrade"):
        return 20, "RSN security downgrade detected — possible evil twin"
    if latest.get("similarity", 1.0) < 0.7:
        return 12, f"RSN fingerprint changed significantly (sim={latest['similarity']:.2f})"
    if latest.get("similarity", 1.0) < 0.9:
        return 5, "Minor RSN fingerprint change detected"
    return 0, ""


def _score_pmkid_sweep(bssid: str) -> Tuple[int, str]:
    """Score if this BSSID is targeted in a PMKID harvesting sweep.

    LOCKS: Acquires state.lock (reads pmkid_sweep_tracker); snapshot-release pattern.
    """
    with state.lock:
        for src_mac, targets in state.pmkid_sweep_tracker.items():
            bssid_upper = bssid.upper()
            if bssid_upper not in targets:
                continue
            target_list = targets.get(bssid_upper)
            if not target_list:
                continue
            recent = [t for t in target_list if time.time() - t < 120]
            if len(recent) >= 2:
                total_targets = sum(1 for t_bssid, ts in targets.items()
                                   if ts and any(time.time() - t < 120 for t in ts))
                if total_targets >= 3:
                    return 15, f"Target of PMKID sweep ({src_mac[:8]}… hitting {total_targets} BSSIDs)"
    return 0, ""


def _score_vendor_risk(bssid: str, dev=None) -> Tuple[int, str]:
    """Score based on OUI vendor classification and risk baseline."""
    from oui import classify_device
    vendor = getattr(dev, 'vendor', 'Unknown') if dev else 'Unknown'
    cls_info = classify_device(bssid, vendor, dev)
    risk = cls_info.get("vendor_risk", 0)
    if risk <= 0:
        tag = cls_info.get("oui_tag", {}).get("tag")
        if tag == "trusted":
            return -5, "Trusted vendor (operator-tagged)"
        return 0, ""
    dc = cls_info.get("device_class", "unknown")
    label = cls_info.get("device_class_label", "Unknown")
    tag = cls_info.get("oui_tag", {}).get("tag")
    if tag == "banned":
        return risk, f"Banned OUI (operator-tagged) — {label}"
    if tag == "suspicious":
        return risk, f"Suspicious OUI (operator-tagged) — {label}"
    if dc == "attack-tool":
        return risk, "Attack tool vendor — elevated baseline risk"
    return risk, f"Vendor risk baseline ({label})"


def _score_ml_anomaly(bssid: str, dev: Any) -> Tuple[int, str]:
    """ML-based anomaly scoring from profiling pipeline.

    Reads pre-computed scores from state.ml_profiles (populated by
    MLProfilerEngine background thread). No inference happens here.

    Three independent signals, each contributing 0-10 points (capped at 25 total):
    - GMM RSSI mismatch: device RSSI distribution diverged from trained profile
    - Isolation Forest: device feature vector is anomalous vs environment baseline
    - SN anomaly rate: high sequence number anomaly rate suggests MAC spoofing

    LOCKS: Acquires state.lock (reads ml_profiles); snapshot-release pattern.
    """
    if not hasattr(state, "ml_profiles"):
        return 0, ""
    with state.lock:
        profile = state.ml_profiles.get(bssid)
        if profile:
            profile = dict(profile)  # snapshot under lock
    if not profile:
        return 0, ""

    points = 0
    reasons = []

    # GMM RSSI mismatch — different physical location than profiled
    gmm_status = profile.get("gmm_status")
    if gmm_status == "alert":
        gmm_score = profile.get("gmm_score", 1.0)
        pts = max(0, min(10, round(10 * (1.0 - gmm_score))))
        if pts >= 3:
            points += pts
            reasons.append(f"RSSI profile mismatch (fit={gmm_score:.2f})")

    # Isolation Forest — device feature vector is anomalous
    if profile.get("if_status") == "ready":
        if_score = profile.get("if_score", 0.0)
        if if_score > 0.3:
            pts = min(10, round(if_score * 12))
            points += pts
            reasons.append(f"Anomalous device profile (IF={if_score:.2f})")

    # SN anomaly rate — proxy for bimodal SN distribution (spoofing)
    if profile.get("sn_status") == "ready":
        sn_rate = profile.get("sn_anomaly_rate", 0.0)
        if sn_rate > 0.05:
            pts = min(10, round(sn_rate * 50))
            points += pts
            reasons.append(f"SN anomaly rate {sn_rate:.1%}")

    points = min(points, 25)  # cap ML contribution
    return points, "; ".join(reasons) if reasons else ""


def _score_clock_skew(bssid: str, dev: Any) -> Tuple[int, str]:
    """Clock skew anomaly scoring.

    Checks:
    1. Clock skew instability — jitter_us high or r_squared low = unreliable device (software AP?)
    2. Clock skew mismatch — BSSID shares SSID with another AP but has wildly different skew
    3. Clock skew sudden change — device was swapped (even if DEVICE_SWAP didn't fire)

    Points: 0-15

    LOCKS: Acquires state.lock (reads clock_skew_cache, device_history, _clock_skew_history); snapshot-release pattern.
    """
    # Only score APs
    if not dev or not getattr(dev, 'beacon_seen', False):
        return 0, ""

    # Check if we have clock skew data for this device
    with state.lock:
        skew_data = state.clock_skew_cache.get(bssid)

    if not skew_data or not isinstance(skew_data, dict):
        return 0, ""

    points = 0
    reasons = []

    # 1. Clock skew instability — unreliable timing (software AP?)
    try:
        r_squared = float(skew_data.get("r_squared", 0.0))
        jitter_us = float(skew_data.get("jitter_us", 0.0))
    except (TypeError, ValueError):
        return 0, ""

    confidence_threshold = CONFIG.get("clock_skew_confidence_threshold", 0.95)
    jitter_threshold = CONFIG.get("clock_skew_jitter_threshold_us", 5.0)

    if r_squared < confidence_threshold:
        # Poor fit to linear model — clock is unstable or drifting unpredictably
        pts = min(10, round(10 * (1.0 - r_squared)))
        points += pts
        reasons.append(f"Clock timing unstable (fit={r_squared:.3f})")

    if jitter_us > jitter_threshold:
        # High jitter between samples — software AP or high-noise environment
        jitter_penalty = min(8, round((jitter_us - jitter_threshold) / jitter_threshold * 4))
        points += jitter_penalty
        reasons.append(f"High clock jitter {jitter_us:.1f}us (threshold {jitter_threshold}us)")

    # 2. Clock skew mismatch — same SSID but different skew = evil twin
    ssid = getattr(dev, 'last_ssid', '')
    if ssid and ssid not in ('<HIDDEN>', 'Hidden', ''):
        with state.lock:
            # Find other APs with same SSID
            same_ssid_bssids = []
            for other_bssid, other_dev in state.device_history.items():
                if other_bssid == bssid:
                    continue
                if not getattr(other_dev, 'beacon_seen', False):
                    continue
                if getattr(other_dev, 'last_ssid', '') == ssid:
                    same_ssid_bssids.append(other_bssid)

            # Check skew difference with other APs on same SSID
            if same_ssid_bssids:
                for other_bssid in same_ssid_bssids:
                    other_skew = state.clock_skew_cache.get(other_bssid)
                    if not other_skew:
                        continue

                    other_r2 = other_skew.get("r_squared", 0.0)
                    # Only compare if both are confident
                    if other_r2 < confidence_threshold:
                        continue

                    my_skew_ppm = skew_data.get("skew_ppm", 0.0)
                    other_skew_ppm = other_skew.get("skew_ppm", 0.0)
                    delta_ppm = abs(my_skew_ppm - other_skew_ppm)

                    swap_threshold = CONFIG.get("clock_skew_swap_threshold_ppm", 2.0)
                    if delta_ppm > swap_threshold * 3:
                        # Dramatically different skew = likely different hardware (evil twin)
                        pts = 8
                        points += pts
                        reasons.append(f"Skew mismatch vs {other_bssid[:8]}… ({delta_ppm:.1f}ppm delta)")
                        break  # Only count once per device

    # 3. Clock skew sudden change — device swap detection
    # Check if skew changed significantly from prior observation
    with state.lock:
        swap_data = getattr(state, '_clock_skew_history', {}).get(bssid)

    if swap_data:
        prior_skew_ppm = swap_data.get("prior_skew_ppm")
        if prior_skew_ppm is not None:
            my_skew_ppm = skew_data.get("skew_ppm", 0.0)
            delta_change = abs(my_skew_ppm - prior_skew_ppm)
            swap_threshold = CONFIG.get("clock_skew_swap_threshold_ppm", 2.0)

            if delta_change > swap_threshold:
                # Skew changed significantly — device was replaced
                pts = 10
                points += pts
                reasons.append(f"Clock skew jumped {delta_change:.1f}ppm — possible device swap")

    points = min(points, 15)  # Cap at 15 points
    return points, "; ".join(reasons) if reasons else ""


def _score_beacon_hash(bssid: str, dev: Any) -> Tuple[int, str]:
    """Beacon IE structure stability scoring.

    Hardware APs have rock-stable IE structures. Frequent changes indicate:
    - Software AP (hostapd) being reconfigured
    - Active evil twin swapping configs
    - Attack tool cycling through profiles

    Points: 0-10

    LOCKS: Acquires state.lock (reads beacon_hash_baseline, _beacon_hash_history); snapshot-release pattern.
    """
    # Only score APs
    if not dev or not getattr(dev, 'beacon_seen', False):
        return 0, ""

    try:
        with state.lock:
            baseline_hash = state.beacon_hash_baseline.get(bssid)
            hash_history: list = list(state._beacon_hash_history.get(bssid) or [])
    except (TypeError, AttributeError):
        return 0, ""

    if not baseline_hash or not hash_history or not isinstance(hash_history, (list, tuple)):
        return 0, ""

    # Count how many different hashes we've seen
    unique_hashes = set(hash_history[-50:])  # Use recent 50-beacon window

    # Threshold for "too many changes"
    change_threshold = CONFIG.get("beacon_hash_change_threshold", 4)

    if len(unique_hashes) >= change_threshold:
        # Calculate how stable the IE structure is
        hash_changes = sum(1 for i in range(1, len(hash_history[-20:]))
                          if hash_history[-(i-1)] != hash_history[-i])
        change_rate = hash_changes / max(1, len(hash_history[-20:]) - 1)

        if change_rate > 0.3:
            # More than 30% of beacons changed IE structure = suspicious
            pts = min(10, round(change_rate * 15))
            return pts, f"Unstable beacon IE structure ({len(unique_hashes)} variants in {len(hash_history[-50:])} beacons)"
        elif len(unique_hashes) > change_threshold:
            # Multiple different configurations, but less frequent
            pts = min(8, 3 + len(unique_hashes) - change_threshold)
            return pts, f"Multiple beacon IE variants ({len(unique_hashes)} detected)"

    return 0, ""


def _score_ie_fingerprint(bssid: str, dev: Any) -> Tuple[int, str]:
    """IE fingerprint mutation and clone detection scoring.

    Hardware APs maintain stable IE ordering and structure. Mutations indicate
    a software AP or an active reconfiguration. Clones (same IE fingerprint but
    different clock skew) indicate hardware cloning.

    Points: 0-10
    """
    # Only score APs
    if not dev or not getattr(dev, 'beacon_seen', False):
        return 0, ""

    engine = state.ie_fingerprint_engine
    if not engine or not hasattr(engine, 'check_mutation'):
        return 0, ""

    total_pts = 0
    reasons = []

    try:
        # Check for mutations
        mutation_result = engine.check_mutation(bssid)
        if mutation_result and isinstance(mutation_result, tuple) and len(mutation_result) == 2:
            mutation_count, reason = mutation_result
            pts = min(8, max(3, int(mutation_count)))
            total_pts += pts
            reasons.append(f"IE mutation ({reason})")

        # Check for clones (more serious)
        clone_result = engine.check_clone(bssid)
        if clone_result and isinstance(clone_result, tuple) and len(clone_result) == 2:
            legitimate_bssid, reason = clone_result
            pts = 10
            total_pts = min(10, total_pts + pts)
            reasons.append(f"IE clone detected ({legitimate_bssid})")
    except (TypeError, ValueError, AttributeError):
        return 0, ""

    if not reasons:
        return 0, ""

    reason_str = "; ".join(reasons)
    return total_pts, f"IE fingerprint anomaly: {reason_str}"


def _score_ie_order(bssid: str, dev: Any) -> Tuple[int, str]:
    """IE order divergence scoring for same-SSID BSSIDs.

    Same vendor/model/firmware produces identical IE ordering. A BSSID sharing
    SSID with another AP but having significantly different IE ordering is
    likely running different software — a strong evil twin indicator.

    Points: 0-12
    """
    if not dev or not getattr(dev, 'beacon_seen', False):
        return 0, ""

    engine = state.ie_fingerprint_engine
    if not engine or not hasattr(engine, 'check_order_mismatch'):
        return 0, ""

    ssid = getattr(dev, 'last_ssid', '') or ''
    if not ssid or ssid in ('<HIDDEN>', 'Hidden', ''):
        return 0, ""

    try:
        result = engine.check_order_mismatch(bssid, ssid)
        if result:
            peer_bssid, reason = result
            return 12, f"IE order divergence vs {peer_bssid[:8]}…"
    except Exception as e:
        logger.debug(f"IE order scoring error for {bssid}: {e}")

    return 0, ""


def _score_probe_burst(bssid: str, dev: Any) -> Tuple[int, str]:
    """Score probe burst reconnaissance behavior.

    High-frequency probing across many SSIDs indicates reconnaissance tools.
    Points: 0-10
    """
    if not state.probe_intel_engine:
        return 0, ""

    try:
        result = state.probe_intel_engine.check_probe_burst(bssid)
        if result:
            rate = result.get('burst_rate', 0)
            ssids = result.get('unique_ssids', 0)
            pts = min(10, 5 + ssids // 3)
            return pts, f"Probe burst: {ssids} SSIDs at {rate}/s"
    except Exception as e:
        logger.debug(f"Probe burst scoring error for {bssid}: {e}")

    return 0, ""


SCORE_FUNCTIONS = [
    _score_newness,
    _score_baseline,
    _score_security,
    _score_signal_anomaly,
    _score_ssid_count,
    _score_beacon_jitter,
    _score_bandit_device,
    _score_adversarial,
    _score_rsn_changes,
    _score_vendor_risk,
    _score_ml_anomaly,
    _score_clock_skew,
    _score_beacon_hash,
    _score_ie_fingerprint,
    _score_ie_order,
    _score_probe_burst,
    _score_longevity,
]

SCORE_FUNCTIONS_NO_DEV: list[Callable[..., tuple[int, str]]] = [
    _score_alerts,
    _score_chain_involvement,
    _score_p2p,
    _score_unauthorized,
    _score_mac_spoofing,
    _score_port_stealing,
    _score_isolation_bypass,
    _score_mesh_detection,
    _score_temporal_entropy,
    _score_cross_protocol,
    _score_pmkid_sweep,
]


def score_device(bssid: str, alerts_by_device: Dict[str, list] | None = None) -> Dict[str, Any]:
    """Calculate composite risk score for a device with Bayesian base-rate adjustment.

    LOCKS: Acquires state.lock (reads device_history); snapshot-release pattern.
    """
    with state.lock:
        dev = state.device_history.get(bssid)
    if not dev:
        return {"score": 0, "level": "unknown", "factors": [], "confidence": 0.5}

    total = 0
    factors = []
    contributing_rules = []  # Track which rules contributed for Bayesian adjustment

    for fn in SCORE_FUNCTIONS:
        pts, reason = fn(bssid, dev)
        if pts != 0 and reason:
            total += pts
            factors.append({"points": pts, "reason": reason})
            # Extract rule name from function (e.g., _score_security → "SECURITY")
            rule_name = fn.__name__[7:].upper()  # Remove "_score_" prefix
            if pts > 0:
                contributing_rules.append(rule_name)

    for fn in SCORE_FUNCTIONS_NO_DEV:
        if fn.__name__ == "_score_alerts":
            pts, reason = fn(bssid, alerts_by_device)
        else:
            pts, reason = fn(bssid)
        if pts != 0 and reason:
            total += pts
            factors.append({"points": pts, "reason": reason})
            rule_name = fn.__name__[7:].upper()
            if pts > 0:
                contributing_rules.append(rule_name)

    total = max(0, min(100, total))

    # Apply Bayesian adjustment to account for base rates
    # Reduces false positives in dense environments
    adjusted_score, confidence = _bayesian_scorer.adjust_score(
        total, bssid, contributing_rules
    )

    if adjusted_score >= 80:
        level = "critical"
    elif adjusted_score >= 60:
        level = "high"
    elif adjusted_score >= 40:
        level = "elevated"
    elif adjusted_score >= 20:
        level = "watch"
    else:
        level = "normal"

    factors.sort(key=lambda f: abs(float(f["points"])), reverse=True)  # type: ignore[arg-type]

    return {
        "bssid": bssid,
        "score": adjusted_score,
        "raw_score": total,  # Include raw score for debugging
        "level": level,
        "confidence": confidence,
        "factors": factors
    }


_score_cache: List[Dict] = []
_score_cache_ts: float = 0.0
_score_cache_lock = threading.Lock()
_SCORE_CACHE_TTL: float = 5.0  # seconds — avoids redundant full-device scoring


def invalidate_score_cache() -> None:
    """Clear the score cache (useful for tests or after major state changes)."""
    global _score_cache, _score_cache_ts
    with _score_cache_lock:
        _score_cache = []
        _score_cache_ts = 0.0


def score_all_devices() -> List[Dict]:
    """Score every tracked device and return sorted by risk.

    Results are cached for 5 seconds to avoid redundant work when the SSE
    emitter (every 10s) and device-detail clicks overlap.

    LOCKS: Acquires state.lock (reads device_history, recent_alerts); snapshot-release pattern.
    """
    global _score_cache, _score_cache_ts
    now = time.time()
    with _score_cache_lock:
        if _score_cache and now - _score_cache_ts < _SCORE_CACHE_TTL:
            return list(_score_cache)  # return copy to prevent mutation

    with state.lock:
        bssids = [b for b in state.device_history.keys() if not b.startswith("deauth_")]
        alerts_by_device: Dict[str, list] = defaultdict(list)
        for alert in state.recent_alerts:
            alerts_by_device[alert.bssid].append(alert)

    results = [score_device(b, alerts_by_device) for b in bssids]
    results.sort(key=lambda r: r["score"], reverse=True)
    with _score_cache_lock:
        _score_cache = results
        _score_cache_ts = now
    return results


def get_top_risks(n: int = 10) -> List[Dict]:
    """Get the top N riskiest devices."""
    return score_all_devices()[:n]


def get_bayesian_scorer() -> BayesianScorer:
    """Get the Bayesian scorer instance for API access."""
    return _bayesian_scorer


def init_risk_scoring():
    """Initialize risk scoring engine and register with state."""
    # Wire Bayesian scorer to state for API access
    state.bayesian_scorer = _bayesian_scorer
    logger.info("Risk scoring engine initialized (with Bayesian base-rate adjustment)")
