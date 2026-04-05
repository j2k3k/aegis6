"""
AirSnitch attack detection — Layer 2 anomaly detectors.

Extracts specific L2 attack patterns:
- GTK abuse (group temporal key misuse)
- Port stealing (MAC spoofing across BSSIDs)
- Gateway bouncing (correlated ToDS→FromDS pairs)
- Broadcast reflection (malicious broadcast amplification)
- MAC spoofing (SN/RSSI interleaving)
- SN continuity (device tracking across MAC rotation)
- SN gap patterns (covert data encoding)
"""

from __future__ import annotations

import time
import logging
import numpy as np
from typing import Optional, Any
from collections import deque

from state import state
from config import CONFIG, typed_config

logger = logging.getLogger(__name__)

# ── AirSnitch Attack Detection ────────────────────────────────────

_SEQ_ANOMALY_WINDOW = 120  # default; overridden by CONFIG["airsnitch_seq_anomaly_window_sec"]


def update_seq_tracker(src_mac: str, seq: int, rssi: int,
                       timestamp: float) -> dict[str, Any]:
    """
    Centralized SN/RSSI tracker update. Called ONCE per frame before
    any detector that reads the tracker. Returns the tracker dict
    with updated anomaly counts.

    Uses time-windowed deques so anomaly counts naturally decay:
    only events within the last _SEQ_ANOMALY_WINDOW seconds are counted.
    This prevents legitimate roaming events from permanently flagging
    a device.
    """
    tc = typed_config()
    with state.lock:
        tracker = state.mac_seq_tracker.get(src_mac)
        if not tracker:
            state.mac_seq_tracker[src_mac] = {
                "last_seq": seq, "last_rssi": rssi,
                "last_time": timestamp,
                "anomalies": 0, "rssi_jumps": 0,
                # Time-windowed event logs for decay
                "sn_anomaly_times": deque(maxlen=200),
                "rssi_jump_times": deque(maxlen=200),
            }
            return state.mac_seq_tracker[src_mac]

        last_seq = tracker["last_seq"]
        last_rssi = tracker["last_rssi"]

        # Ensure deques exist (backward compat with old tracker entries)
        if "sn_anomaly_times" not in tracker:
            tracker["sn_anomaly_times"] = deque(maxlen=200)
        if "rssi_jump_times" not in tracker:
            tracker["rssi_jump_times"] = deque(maxlen=200)

        # Sequence number backward jump detection
        if last_seq >= 0:
            gap = (seq - last_seq) % 4096
            if gap > 2048:  # backward jump (more than half SN space)
                tracker["sn_anomaly_times"].append(timestamp)

        # RSSI jump detection (>15 dBm between consecutive frames)
        if rssi and last_rssi and last_rssi != -100 and rssi != -100:
            rssi_delta = abs(rssi - last_rssi)
            if rssi_delta > CONFIG.get("airsnitch_rssi_jump_threshold_dbm", 15):
                tracker["rssi_jump_times"].append(timestamp)

        # Recompute windowed counts (only events in last N seconds)
        # Note: airsnitch_seq_anomaly_window_sec is not in typed schema, use CONFIG
        cutoff = timestamp - CONFIG.get("airsnitch_seq_anomaly_window_sec", _SEQ_ANOMALY_WINDOW)
        tracker["anomalies"] = sum(
            1 for t in tracker["sn_anomaly_times"] if t > cutoff
        )
        tracker["rssi_jumps"] = sum(
            1 for t in tracker["rssi_jump_times"] if t > cutoff
        )

        # Update state for next frame
        tracker["last_seq"] = seq
        tracker["last_rssi"] = rssi
        tracker["last_time"] = timestamp

        return tracker


def check_gtk_abuse(bssid: str, addr1: str, addr2: str, addr3: str,
                    key_id: int, seq: int, rssi: int,
                    from_ds: bool, to_ds: bool, is_protected: bool) -> Optional[str]:
    """
    Detect GTK abuse: attacker uses GTK to send broadcast frames that
    mimic AP-originated traffic but come from a different physical location.

    Indicators: FromDS=1, ToDS=0, addr1=broadcast, CCMP key_id=1|2,
    with RSSI mismatch from AP baseline or SN discontinuity.

    Mesh-aware: authorized APs legitimately forward broadcast frames from
    clients on other APs in the mesh. The addr3 (SA) in these forwarded
    frames will be the original client's MAC, not the AP's own MAC. This
    is normal 802.11s mesh behavior, not GTK reinjection.
    """
    tc = typed_config()
    if not (from_ds and not to_ds and is_protected):
        return None
    if not addr1 or addr1.lower() != "ff:ff:ff:ff:ff:ff":
        return None
    if key_id not in (1, 2):
        return None

    ap_bssid = addr2  # claimed BSSID
    now = time.time()

    # Authorized APs: still track rate/SN baselines (useful for monitoring)
    # but don't flag addr3 anomalies — mesh forwarding is expected.
    from analysis import is_authorized_or_mesh_sibling
    is_authorized = is_authorized_or_mesh_sibling(ap_bssid)

    reasons = []

    with state.lock:
        # Track broadcast rate per AP BSSID
        state.ap_broadcast_rate[ap_bssid].append(now)

        # Rate anomaly: check if broadcast rate exceeds 3x rolling average
        rate_history = state.ap_broadcast_rate[ap_bssid]
        recent_count = sum(1 for t in rate_history if now - t < 5)
        older_count = sum(1 for t in rate_history if 5 <= now - t < 30)
        avg_rate_per_5s = older_count / 5.0 if older_count > 0 else 2.0
        if recent_count > max(avg_rate_per_5s * 3, 10):
            reasons.append(f"broadcast burst: {recent_count} frames in 5s (baseline ~{avg_rate_per_5s:.1f}/5s)")

        # RSSI mismatch from AP baseline
        rssi_history = list(state.ap_rssi_baseline[ap_bssid])
        if len(rssi_history) >= 10:
            avg_rssi = float(np.mean(rssi_history))
            if abs(rssi - avg_rssi) > CONFIG.get("airsnitch_rssi_mismatch_threshold_dbm", 15):
                reasons.append(f"RSSI mismatch: frame={rssi}dBm, AP baseline={avg_rssi:.0f}dBm")
            else:
                state.ap_rssi_baseline[ap_bssid].append(rssi)
        else:
            state.ap_rssi_baseline[ap_bssid].append(rssi)

        # Sequence number discontinuity in AP broadcast stream
        sn_history = state.ap_broadcast_baseline[ap_bssid]
        if sn_history:
            last_sn = sn_history[-1][1]
            gap = (seq - last_sn) % 4096
            if gap > 2048:  # backward jump
                reasons.append(f"SN discontinuity: seq={seq}, last={last_sn}, gap={gap}")
        sn_history.append((now, seq))

        # Address 3 anomaly: unfamiliar SA in broadcast frame.
        # Skip for authorized APs — mesh forwarding produces addr3 values
        # from clients on other mesh nodes, which is expected behavior.
        if not is_authorized and addr3 and addr3.lower() != ap_bssid.lower():
            dev = state.device_history.get(ap_bssid)
            if dev:
                known_sas = {ap_bssid.lower()}
                for gw in state.known_gateways:
                    known_sas.add(gw.lower())
                if addr3.lower() not in known_sas:
                    reasons.append(f"unexpected SA in broadcast: addr3={addr3}")

    if reasons:
        return f"GTK abuse indicators on {ap_bssid}: {'; '.join(reasons)}"
    return None


def check_port_stealing(src_mac: str, bssid: str, dest_mac: str,
                        timestamp: float) -> Optional[str]:
    """
    Detect port stealing: attacker spoofs victim/gateway MAC on a different BSSID.

    Indicators: same MAC on multiple BSSIDs, rapid ToDS bursts,
    sequence number collisions from two physical transmitters.

    NOTE: SN/RSSI tracking is handled by update_seq_tracker() — this
    function only reads the tracker, never writes to it.
    """
    tc = typed_config()
    reasons = []

    with state.lock:
        # Track MAC → BSSID associations
        state.mac_bssid_map[src_mac].add(bssid)
        if len(state.mac_bssid_map[src_mac]) > 1:
            bssids = set(state.mac_bssid_map[src_mac])  # snapshot for string formatting
            # Mesh-aware: if ALL BSSIDs for this client are authorized,
            # this is just a client roaming between mesh APs — not port stealing.
            all_authorized = all(b in state.authorized_devices or b.upper() in state.authorized_devices for b in bssids)
            if not all_authorized:
                reasons.append(
                    f"MAC {src_mac} on multiple BSSIDs: {bssids}"
                )

        # Rapid ToDS burst detection
        state.tods_burst_tracker[src_mac].append(timestamp)
        burst_window = state.tods_burst_tracker[src_mac]
        recent_frames = sum(1 for t in burst_window if timestamp - t < 2.0)
        if recent_frames > tc.airsnitch.port_steal_burst_threshold:
            reasons.append(f"rapid ToDS burst: {recent_frames} frames in 2s")

        # Read-only check on SN tracker (updated by update_seq_tracker)
        tracker = state.mac_seq_tracker.get(src_mac, {})
        anomalies = tracker.get("anomalies", 0)
        if anomalies >= 3:
            reasons.append(f"SN collisions: {anomalies} backward jumps")
        rssi_jumps = tracker.get("rssi_jumps", 0)
        if rssi_jumps >= 3:
            reasons.append(f"RSSI oscillation: {rssi_jumps} jumps >15dBm")

    if reasons:
        return f"Port stealing indicators: {'; '.join(reasons)}"
    return None


def check_gateway_bounce(src_mac: str, dest_mac: str, bssid: str,
                         from_ds: bool, to_ds: bool,
                         timestamp: float, frame_size: int) -> Optional[str]:
    """
    Detect gateway bouncing: attacker sends ToDS frames to gateway MAC,
    gateway routes to victim at L3, producing correlated ToDS↔FromDS pairs.

    Indicators: time-correlated frame pairs through gateway with <5ms RTT.
    """
    with state.lock:
        gateways = state.known_gateways
        if not gateways:
            return None

        # Build lowered gateway set once per call instead of per-branch
        gw_set = {g.lower() for g in gateways}

        if to_ds and not from_ds:
            # Client → AP: check if targeting gateway
            if dest_mac and dest_mac.lower() in gw_set:
                state.gateway_to_ds_events.append({
                    "client": src_mac,
                    "timestamp": timestamp,
                    "frame_size": frame_size,
                    "bssid": bssid,
                })

        elif from_ds and not to_ds:
            # AP → Client: check if sourced from gateway
            if dest_mac and src_mac:
                # In FromDS: addr3=SA, addr1=DA(victim)
                # We need to check if this correlates with a recent ToDS event
                victim_mac = dest_mac  # addr1 in FromDS
                gateway_sa = src_mac   # addr3 in FromDS (reusing param name)

                if gateway_sa.lower() in gw_set:
                    # Look for correlated ToDS events within 5ms
                    # Scan in reverse (newest first) and break early when
                    # events are too old — avoids scanning the full 1000-entry deque.
                    correlations = 0
                    # Note: gateway_bounce_correlation_window is not in typed schema, use CONFIG
                    correlation_window = CONFIG.get("gateway_bounce_correlation_window", 0.005)
                    for evt in reversed(state.gateway_to_ds_events):
                        time_delta = timestamp - evt["timestamp"]
                        if time_delta > 1.0:
                            break  # everything older is irrelevant
                        if abs(time_delta) < correlation_window and evt["client"] != victim_mac:
                            size_ratio = min(frame_size, evt["frame_size"]) / max(frame_size, evt["frame_size"], 1)
                            if size_ratio > 0.8:
                                correlations += 1

                    if correlations >= 3:
                        return (
                            f"Gateway bounce pattern: {correlations} correlated "
                            f"ToDS→FromDS pairs through gateway to {victim_mac}"
                        )
    return None


def check_broadcast_reflection(src_mac: str, addr3: str,
                               to_ds: bool, from_ds: bool,
                               timestamp: float) -> Optional[str]:
    """
    Detect broadcast reflection: client sends ToDS=1 frame with
    addr3=FF:FF:FF:FF:FF:FF, AP re-broadcasts to all clients.

    This is the cleanest detection — almost never legitimate at high rates.
    """
    tc = typed_config()
    if not (to_ds and not from_ds):
        return None
    if not addr3 or addr3.lower() != "ff:ff:ff:ff:ff:ff":
        return None

    with state.lock:
        state.broadcast_reflection_tracker[src_mac].append(timestamp)
        recent = state.broadcast_reflection_tracker[src_mac]
        # Count broadcasts in last 60 seconds
        count = sum(1 for t in recent if timestamp - t < 60)

    # Threshold: >10 per minute is highly anomalous
    threshold = tc.airsnitch.broadcast_reflection_threshold
    if count > threshold:
        return (
            f"Broadcast reflection attack: {src_mac} sent {count} "
            f"broadcast-dest data frames in 60s (threshold: {threshold})"
        )
    return None


def check_mac_spoofing(src_mac: str) -> Optional[str]:
    """
    Detect MAC spoofing via sequence number analysis and RSSI fingerprinting.
    Two physical devices sharing one MAC produce interleaved SN counters
    with backward jumps and RSSI oscillation.

    NOTE: SN/RSSI tracking is handled by update_seq_tracker() — this
    function only reads the tracker, never writes to it.
    """
    tc = typed_config()
    with state.lock:
        tracker = state.mac_seq_tracker.get(src_mac)
        if not tracker:
            return None

        reasons = []

        # Need sustained anomalies to trigger (avoid false positives)
        sn_threshold = tc.airsnitch.mac_spoof_sn_threshold
        rssi_threshold = tc.airsnitch.mac_spoof_rssi_threshold

        sn_anomalies = tracker.get("anomalies", 0)
        rssi_jumps = tracker.get("rssi_jumps", 0)

        if sn_anomalies >= sn_threshold:
            reasons.append(f"SN backward jumps: {sn_anomalies}")
        if rssi_jumps >= rssi_threshold:
            reasons.append(f"RSSI jumps >15dBm: {rssi_jumps}")

        # Check cross-BSSID presence
        bssid_count = len(state.mac_bssid_map.get(src_mac, set()))
        if bssid_count > 1:
            reasons.append(f"present on {bssid_count} BSSIDs simultaneously")

    if len(reasons) >= 2:  # Need at least 2 independent indicators
        return f"MAC spoofing detected ({src_mac}): {'; '.join(reasons)}"
    return None


def check_sn_continuity(mac: str, seq: int, timestamp: float,
                         fp_hash: int) -> Optional[str]:
    """
    Check if a new MAC with a matching IE fingerprint hash shows SN continuity
    with a previously seen MAC — indicating same physical device after MAC rotation.
    Returns the previous MAC if continuity is detected, else None.
    """
    with state.lock:
        state.ie_fingerprint_to_macs[fp_hash].add(mac)

        cand = state.sn_continuity_candidates.get(fp_hash)
        if cand and cand["last_mac"] != mac:
            # Different MAC with same fingerprint — check SN continuity
            # Handle 12-bit SN wraparound (0-4095)
            raw_delta = (seq - cand["last_seq"]) & 0xFFF
            seq_delta = raw_delta if raw_delta <= 2048 else 4096 - raw_delta
            time_delta = timestamp - cand["last_time"]
            # SN within 64 and time within 500s = same physical device
            if seq_delta <= 64 and time_delta <= 500:
                prev_mac = cand["last_mac"]
                # Update candidate to track new MAC going forward
                cand["last_mac"] = mac
                cand["last_seq"] = seq
                cand["last_time"] = timestamp
                return prev_mac

        # Update or create candidate entry
        state.sn_continuity_candidates[fp_hash] = {
            "last_mac": mac,
            "last_seq": seq,
            "last_time": timestamp,
        }
    return None


def check_sn_gap_pattern(bssid: str) -> Optional[str]:
    """
    Check for data encoded in sequence number gaps.
    Normal: sequential SNs with occasional small gaps (retransmits).
    Covert: structured non-random gap patterns.
    """
    # Note: covert_sn_gap_min_pattern and covert_sn_gap_cv_threshold are not in typed schema, use CONFIG
    with state.lock:
        tracker = state.mac_seq_tracker.get(bssid)
        if not tracker:
            return None
        sn_times = tracker.get("sn_anomaly_times")
        if not sn_times or len(sn_times) < CONFIG.get("covert_sn_gap_min_pattern", 5):
            return None
        times = list(sn_times)

    if len(times) < 5:
        return None

    # Check if gaps are regularly spaced (structured encoding)
    intervals = np.diff(times)
    if len(intervals) < 4:
        return None

    cv = float(np.std(intervals) / max(np.mean(intervals), 0.001))
    mean_interval = float(np.mean(intervals))
    # Note: covert_sn_gap_cv_threshold is not in typed schema, use CONFIG
    cv_threshold = CONFIG.get("covert_sn_gap_cv_threshold", 0.15)

    # Very regular gap pattern = likely encoded data.
    # Power-save beacons typically have intervals >60s with CV 0.2-0.4.
    # True covert channels have tighter timing (CV < 0.15) and usually
    # shorter intervals. Require more samples for long intervals to
    # distinguish from power-save cycles.
    min_gaps = 5 if mean_interval < 60 else 8
    if cv < cv_threshold and len(intervals) >= min_gaps:
        return (
            f"Structured SN gap pattern on {bssid}: {len(times)} gaps, "
            f"CV={cv:.2f} (regular interval ~{mean_interval:.2f}s)"
        )
    return None


def check_sn_monotonicity(bssid: str, window_sec: float = 60.0) -> tuple[int, int]:
    """
    Check SN monotonicity for an AP's broadcast stream.

    A real single-transmitter AP increments SN monotonically (mod 4096).
    Backward jumps (gap > 2048) indicate two physical transmitters sharing
    the same BSSID — strong evil twin / rogue mesh evidence.

    Returns (violations, total_transitions) within the time window.
    Caller decides scoring; typical: violations > 0 with enough samples is suspicious.
    """
    with state.lock:
        history = state.ap_broadcast_baseline.get(bssid)
        if not history or len(history) < 2:
            return 0, 0
        entries = list(history)

    # Filter to recent window
    cutoff = entries[-1][0] - window_sec
    recent = [(t, sn) for t, sn in entries if t >= cutoff]
    if len(recent) < 2:
        return 0, 0

    violations = 0
    for i in range(1, len(recent)):
        gap = (recent[i][1] - recent[i - 1][1]) % 4096
        if gap > 2048:
            violations += 1

    return violations, len(recent) - 1
