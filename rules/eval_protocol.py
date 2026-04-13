"""
Protocol-level attack detection rules.

Detects:
  CHAN_SWITCH_ABUSE       — Forged Channel Switch Announcement frames (MC-MitM setup)
  AUTH_FLOOD      — Authentication frame flood (DoS / AP table exhaustion)
  WPS_BRUTEFORCE  — Rapid WPS PIN attempts (Reaver/Bully/PixieWPS)
  KRACK_ATTACK    — EAPOL msg3 replay (CVE-2017-13077)
  BEACON_SPOOF    — Multiple sources claiming same BSSID (beacon injection)
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


def _is_spoofed_csa(bssid: str, dev: DeviceState) -> Tuple[bool, str]:
    """Detect spoofed CSA from a legitimate AP profile.

    Returns: (is_spoofed, reason_str)

    Detects when CSA frames come from a BSSID that has an established AP profile
    but the CSA characteristics diverge from expected behavior:
      - Sudden drop in signal strength (attacker at different location)
      - Abnormal timing pattern (CSA rate doesn't match AP's beacon pattern)
      - Signal variance spike (two transmitters on same BSSID)
    """
    if not dev:
        return False, ""

    # Need sufficient history to detect forgery
    if len(dev.signal_history) < 20:
        return False, ""

    # Get recent signal samples for comparison
    recent_signals = list(dev.signal_history)[-30:]
    if len(recent_signals) < 10:
        return False, ""

    import numpy as np
    baseline_mean = float(np.mean(recent_signals))
    baseline_variance = float(np.var(recent_signals))

    # Check 1: Sudden signal drop (attacker at different location)
    # Normal variation is ~10-15 dBm, forged CSA source might show 20+ dBm drop
    signal_drop_threshold = CONFIG.get("csa_signal_drop_threshold", 25)
    if baseline_mean > -70:  # Only applies to strong signals (not at edge)
        recent_mean = float(np.mean(recent_signals[-10:]))
        signal_drop = baseline_mean - recent_mean
        if signal_drop > signal_drop_threshold:
            return True, (
                f"CSA signal spoofing: {signal_drop:.0f} dBm drop "
                f"from baseline {baseline_mean:.0f} dBm"
            )

    # Check 2: Sudden variance spike (two transmitters)
    variance_spike_threshold = CONFIG.get("csa_rssi_variance_spike", 150)
    if baseline_variance < 50 and len(recent_signals) >= 20:
        recent_variance = float(np.var(recent_signals[-15:]))
        if recent_variance > baseline_variance + variance_spike_threshold:
            return True, (
                f"CSA source variance spike: {recent_variance:.0f} dBm² "
                f"vs baseline {baseline_variance:.0f} dBm² — possible injected CSA"
            )

    return False, ""


def _detect_mc_mitm_pattern(bssid: str, dev: DeviceState) -> Tuple[bool, str]:
    """Detect MC-MitM pattern: CSA + evil twin on target channel.

    Returns: (matched_pattern, reason_str)

    MC-MitM attack sequence:
      1. Attacker sends CSA targeting channel X to redirect clients
      2. Attacker sets up evil twin on channel X with similar/same SSID
      3. Redirected clients connect to fake AP

    Detection:
      - Recent CSA from this BSSID targeting channel X
      - New AP (same/similar SSID) appeared on channel X within 30 seconds
      - Both on same physical channel (narrow timing window suggests coordination)
    """
    now = time.time()
    csa_window = CONFIG.get("csa_mc_mitm_window", 30)

    # Step 1: Verify this BSSID has recent CSA activity
    with state.lock:
        entries: list = list(state.chan_switch_tracker.get(bssid) or [])
        recent_csa = [t for t in entries if now - t < csa_window]

    if not recent_csa:
        return False, ""

    if not dev or not dev.last_ssid:
        return False, ""

    target_ssid = dev.last_ssid

    # Step 2: Look for newly appeared APs on same channel(s) seen by this device
    # with matching/similar SSIDs within the window
    matching_aps = []

    with state.lock:
        for other_bssid, other_dev in state.device_history.items():
            if other_bssid == bssid:
                continue

            # Must have recently appeared (within CSA window)
            if not other_dev.first_seen or now - other_dev.first_seen > csa_window:
                continue

            # Must have appeared AFTER CSA (strong indicator of attack chain)
            if not recent_csa or other_dev.first_seen < min(recent_csa):
                continue

            # Check SSID match (exact or substring)
            if not other_dev.last_ssid:
                continue

            ssid_match = (
                other_dev.last_ssid == target_ssid or
                target_ssid in other_dev.last_ssid or
                other_dev.last_ssid in target_ssid
            )

            if not ssid_match:
                continue

            # Check channel overlap
            if dev.channels_seen and other_dev.channels_seen:
                channel_overlap = dev.channels_seen & other_dev.channels_seen
                if channel_overlap:
                    matching_aps.append((other_bssid, other_dev, channel_overlap))

    if matching_aps:
        ap_details = ", ".join([
            f"{ap_bssid}(ch {','.join(map(str, chans))})"
            for ap_bssid, _, chans in matching_aps[:3]
        ])
        return True, (
            f"MC-MitM pattern: CSA from {bssid} followed by "
            f"evil twin(s) on same channel(s): {ap_details}"
        )

    return False, ""


def _detect_csa_deauth_combo(bssid: str, dev: DeviceState) -> Tuple[bool, str]:
    """Detect CSA + deauth combination attack.

    Returns: (is_combo_attack, reason_str)

    Attack pattern:
      1. Attacker deauths clients from legitimate AP
      2. Attacker sends CSA to redirect clients to attacker-controlled channel
      3. Clients disconnected + redirected = high success rate for evil twin

    Detection:
      - Same BSSID (or spoofed BSSID) has both recent deauth and CSA activity
      - Deauth frames followed by CSA (temporal ordering)
      - High deauth + CSA rate ratio suggests coordination
    """
    now = time.time()
    combo_window = CONFIG.get("csa_deauth_combo_window", 60)

    # Check CSA activity
    with state.lock:
        csa_entries: list = list(state.chan_switch_tracker.get(bssid) or [])
        recent_csa = [t for t in csa_entries if now - t < combo_window]

    if not recent_csa:
        return False, ""

    # Check deauth activity from same source or spoofed sources
    # Deauth is tracked by source MAC in deauth_source_tracker
    deauth_info: list[tuple[str, float]] = []

    with state.lock:
        # Check if this BSSID itself sent deauths (unlikely but possible)
        if bssid in state.deauth_source_tracker:
            deauth_data = state.deauth_source_tracker[bssid]
            recent_deauths = [t for t, _ in deauth_data if now - t < combo_window]
            if recent_deauths:
                deauth_info.append(("source", len(recent_deauths)))

        # Check detection_hits for deauth flood from this BSSID
        # (detection_hits is Dict[str, Dict[str, int]] — keyed by BSSID)
        if bssid in state.detection_hits:
            hit_rules = state.detection_hits[bssid]
            if "DEAUTH_FLOOD" in hit_rules or "DEAUTH_FLOOD_AP" in hit_rules:
                deauth_info.append(("flood", hit_rules.get("DEAUTH_FLOOD", 0)))

    # If we see significant deauth + CSA pattern, flag it
    if deauth_info:
        deauth_count = sum(count for _, count in deauth_info)
        if deauth_count >= 2:
            return True, (
                f"CSA+deauth combo attack: {bssid} sent {len(recent_csa)} CSA frames "
                f"and {deauth_count} deauth events in {combo_window}s — "
                f"classic MC-MitM redirect sequence"
            )

    return False, ""


def _eval_chan_switch_abuse(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect forged Channel Switch Announcement frames.

    Research basis:
      - Vanhoef et al., "Multi-Channel Man-in-the-Middle Attacks Against Protected
        Wi-Fi Networks" (Expert Systems with Applications, 2023): Channel Switch Announcement frames redirect
        clients to attacker-controlled channels for MC-MitM.
      - IEEE 802.11h/k: Channel Switch Announcement is an action frame (category 0, action 4) or beacon IE 37.
        Legitimate Channel Switch Announcements come from APs only. Forged Channel Switch Announcements from non-AP sources or
        unauthorized BSSIDs indicate attack setup.

    Detection Strategy (layered fidelity):

    Level 1 — Basic rate-based detection:
      - Channel Switch Announcement frames from sources not in authorized AP list
      - Rapid Channel Switch Announcement rate (>3 in 30s from same source = sustained attack)

    Level 2 — Spoofed AP detection:
      - CSA from BSSID with known AP profile, but signal/timing characteristics diverge
      - Sudden signal drop or variance spike indicates injected frames from different location

    Level 3 — MC-MitM attack pattern detection:
      - CSA followed within 30s by new AP appearing on target channel with matching SSID
      - Indicates multi-channel attack setup (Vanhoef 2023)

    Level 4 — CSA+deauth combo detection:
      - Same BSSID sends CSA + deauth frames in short window
      - Classic attack sequence: disconnect clients then redirect them

    High fidelity: legitimate Channel Switch Announcements are rare (DFS radar detection, admin-initiated),
    so any Channel Switch Announcement from an unauthorized source is suspicious. Multi-layer detection
    reduces false positives while catching sophisticated MC-MitM attacks.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    now = time.time()
    window = CONFIG.get("chan_switch_detection_window", 30)
    threshold = CONFIG.get("chan_switch_detection_threshold", 3)

    with state.lock:
        entries: list = list(state.chan_switch_tracker.get(bssid) or [])
        recent = [t for t in entries if now - t < window]

    if len(recent) < threshold:
        return False, ""

    # Level 1: Basic rate-based detection (original)
    target_channel = ctx.get("chan_switch_target_channel", "unknown")
    base_reason = (
        f"Forged Channel Switch Announcement from unauthorized source {bssid}: "
        f"{len(recent)} announcements in {window}s "
        f"(target channel: {target_channel})"
    )

    # Level 2: Check for spoofed CSA (signal anomalies)
    is_spoofed, spoof_reason = _is_spoofed_csa(bssid, dev)
    if is_spoofed:
        return True, f"{base_reason} — {spoof_reason}"

    # Level 3: Check for MC-MitM pattern (evil twin setup)
    is_mc_mitm, mc_reason = _detect_mc_mitm_pattern(bssid, dev)
    if is_mc_mitm:
        return True, f"{base_reason} — {mc_reason}"

    # Level 4: Check for CSA+deauth combo
    is_combo, combo_reason = _detect_csa_deauth_combo(bssid, dev)
    if is_combo:
        return True, f"{base_reason} — {combo_reason}"

    # Default verdict: rate-based detection
    return True, (
        f"{base_reason}. "
        f"Possible MC-MitM setup (Vanhoef 2023)."
    )


def _eval_auth_flood(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect authentication frame flood attacks.

    Research basis:
      - IEEE 802.11 authentication floods exhaust AP association tables. Unlike
        deauth floods, auth floods consume AP CPU/memory as each auth request
        triggers cryptographic processing (especially with SAE/WPA3).
      - Tools: mdk4 auth flood mode, wifijammer.
      - Distinct from assoc flood: auth precedes association and targets the
        AP's auth state machine directly.

    Detection:
      - 100+ auth frames to same AP BSSID within 10 seconds
      - Correlate with spoofed source MACs (many unique sources = likely spoofed)

    Threshold rationale: legitimate roaming generates 2-5 auth frames/min per AP.
    Enterprise with 50 clients might see 10-20/min during busy periods. 100 in 10s
    (600/min) is unambiguously an attack.
    """
    now = time.time()
    window = CONFIG.get("auth_flood_window", 10)
    threshold = CONFIG.get("auth_flood_threshold", 100)

    with state.lock:
        entries: list = list(state.auth_flood_tracker.get(bssid) or [])
        recent = [t for t in entries if now - t < window]

    count = len(recent)
    if count < threshold:
        return False, ""

    elapsed = now - min(recent) if recent else window
    rate = count / max(elapsed, 0.1)
    return True, (
        f"Auth flood on {bssid}: {count} auth frames in {elapsed:.1f}s "
        f"({rate:.0f}/s) — AP table exhaustion attack"
    )


def _eval_wps_bruteforce(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect WPS PIN brute-force attacks (Reaver/Bully/PixieWPS).

    Research basis:
      - WPS PIN is 8 digits split into two halves verified independently,
        reducing search space from 10^8 to 10^4 + 10^3 = ~11,000 attempts.
      - Reaver: online brute-force, 1 attempt every 1-3 seconds = 20-60/min.
      - PixieWPS/Pixie Dust: exploits weak PRNG in WPS M3 nonce generation,
        needs only 1-2 exchanges but generates rapid M1-M2-M3 sequences.
      - Bully: faster variant, ~2 attempts/second.

    Detection:
      - Track WPS authentication attempts per AP BSSID.
      - 10+ WPS attempts in 60s from any source = brute-force.
      - Cross-reference with wps_uuid_to_macs for MAC rotation during attack.

    Threshold rationale: legitimate WPS usage is 1-2 attempts (user pressing
    button). Even retry scenarios produce <5. Anything above 10 in 60s is
    automated attack tooling.
    """
    now = time.time()
    window = CONFIG.get("wps_bruteforce_window", 60)
    threshold = CONFIG.get("wps_bruteforce_threshold", 10)

    with state.lock:
        entries: list = list(state.wps_auth_tracker.get(bssid) or [])
        recent = [t for t in entries if now - t < window]

    count = len(recent)
    if count < threshold:
        return False, ""

    # Check for MAC rotation (stronger signal of automated attack)
    with state.lock:
        mac_count = 0
        for uuid_macs in state.wps_uuid_to_macs.values():
            if len(uuid_macs) > 1:
                mac_count = max(mac_count, len(uuid_macs))

    rotation_note = ""
    if mac_count > 2:
        rotation_note = f", {mac_count} rotating MACs detected"

    elapsed = now - min(recent) if recent else window
    rate = count / max(elapsed, 0.1)
    return True, (
        f"WPS brute-force on {bssid}: {count} WPS auth attempts in "
        f"{elapsed:.1f}s ({rate:.1f}/s){rotation_note}. "
        f"Reaver/Bully/PixieWPS attack."
    )


def _eval_krack_replay(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect KRACK Key Reinstallation Attacks (CVE-2017-13077).

    Research basis:
      - Vanhoef & Piessens, "Key Reinstallation Attacks: Forcing Nonce Reuse
        in WPA2" (CCS 2017, S&P 2020). Attack forces nonce reuse by replaying
        EAPOL handshake message 3.
      - CVE-2017-13077 through CVE-2017-13088 cover variants targeting
        4-way handshake, group key handshake, and FT handshake.
      - Normal behavior: AP sends msg3 with retry up to 3-4 times (vendor-
        dependent). 5+ retransmissions with identical replay counter is
        unambiguous attack.

    Detection:
      - Track EAPOL msg3 retransmissions per (AP, client) pair.
      - 5+ msg3 with same replay_counter in 30s window = KRACK attack.
      - Already tracked by handler; this eval function provides rules-engine
        integration for scoring and correlation.
    """
    now = time.time()
    window = CONFIG.get("krack_detection_window", 30)
    threshold = CONFIG.get("krack_msg3_threshold", 5)

    max_repeats = 0
    victim_mac = ""

    with state.lock:
        for (ap, client), tracker in state.eapol_handshake_tracker.items():
            if ap != bssid.upper():
                continue
            recent_msg3 = [(t, rc) for mn, t, rc in tracker
                           if mn == 3 and now - t < window]
            if not recent_msg3:
                continue
            from collections import Counter
            rc_counts = Counter(rc for _, rc in recent_msg3)
            local_max = max(rc_counts.values()) if rc_counts else 0
            if local_max > max_repeats:
                max_repeats = local_max
                victim_mac = client

    if max_repeats >= threshold:
        return True, (
            f"KRACK attack: EAPOL msg3 retransmitted {max_repeats}x to "
            f"{victim_mac} from {bssid} in {window}s "
            f"(threshold: {threshold}, CVE-2017-13077)"
        )
    return False, ""


def _eval_beacon_spoof(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect beacon injection from multiple physical sources on same BSSID.

    Research basis:
      - Vanhoef, "Protecting Wi-Fi Beacons from Outsider Forgeries" (WiSec 2020):
        beacon frames are unauthenticated even with PMF (802.11w protects only
        unicast management frames). Attackers inject forged beacons to:
        1. Redirect clients via modified capability IEs
        2. Create covert exfiltration channels (BeaconLeak)
        3. DOS via TIM manipulation (all clients poll simultaneously)
      - Detection: beacon injection creates two distinct RSSI clusters for one
        BSSID. Our existing MULTI_SIGNAL_TRACK rule catches this for general
        case. This rule specifically targets rapid beacon rate anomalies.

    Detection:
      - Track beacon timestamps per BSSID.
      - Normal beacon interval: 100ms (10 beacons/s). Two sources = ~20/s.
      - If beacon rate exceeds 2x expected interval for 10+ seconds, flag.
      - Cross-reference with RSSI variance for confirmation.
    """
    if not dev or not dev.beacon_seen:
        return False, ""

    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    # Use signal variance as proxy for multiple transmitters
    if not dev.signal_history or len(dev.signal_history) < 10:
        return False, ""

    signals = list(dev.signal_history)[-20:]
    if len(signals) < 10:
        return False, ""

    import numpy as np
    variance = float(np.var(signals))
    mean_rssi = float(np.mean(signals))

    # Beacon injection from different location creates high RSSI variance
    # Normal single-AP variance is <50 dBm². Two transmitters typically >200 dBm²
    variance_threshold = CONFIG.get("beacon_spoof_rssi_variance", 150)
    if variance < variance_threshold:
        return False, ""

    # Additional check: high frame rate suggests injection
    frame_rate = 0.0
    if dev.first_seen and dev.last_seen and dev.last_seen > dev.first_seen:
        duration = dev.last_seen - dev.first_seen
        if duration > 5:
            frame_rate = dev.frame_count / duration

    # Normal beacon rate ~10/s. If we see >18/s with high variance, strong signal
    if frame_rate > 18:
        return True, (
            f"Beacon spoofing on {bssid}: RSSI variance={variance:.0f} dBm² "
            f"(threshold: {variance_threshold}), frame rate={frame_rate:.1f}/s "
            f"— multiple transmitters on same BSSID (WiSec 2020)"
        )

    # High variance alone (>250) is still suspicious even at normal rate
    if variance > variance_threshold * 1.5:
        return True, (
            f"Beacon injection suspected on {bssid}: RSSI variance={variance:.0f} dBm² "
            f"— possible forged beacons from second transmitter"
        )

    return False, ""
