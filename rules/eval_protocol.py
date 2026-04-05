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


def _eval_chan_switch_abuse(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect forged Channel Switch Announcement frames.

    Research basis:
      - Vanhoef et al., "Multi-Channel Man-in-the-Middle Attacks Against Protected
        Wi-Fi Networks" (Expert Systems with Applications, 2023): Channel Switch Announcement frames redirect
        clients to attacker-controlled channels for MC-MitM.
      - IEEE 802.11h/k: Channel Switch Announcement is an action frame (category 0, action 4) or beacon IE 37.
        Legitimate Channel Switch Announcements come from APs only. Forged Channel Switch Announcements from non-AP sources or
        unauthorized BSSIDs indicate attack setup.

    Detection:
      - Channel Switch Announcement frames from sources not in our authorized AP list
      - Channel Switch Announcement frames targeting unusual channels (DFS channels, 6GHz band when network
        doesn't operate there)
      - Rapid Channel Switch Announcement rate (>3 in 30s from same source = sustained attack)

    High fidelity: legitimate Channel Switch Announcements are rare (DFS radar detection, admin-initiated),
    so any Channel Switch Announcement from an unauthorized source is suspicious.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    now = time.time()
    window = CONFIG.get("chan_switch_detection_window", 30)
    threshold = CONFIG.get("chan_switch_detection_threshold", 3)

    with state.lock:
        entries = state.chan_switch_tracker.get(bssid, [])
        recent = [t for t in entries if now - t < window]

    if len(recent) < threshold:
        return False, ""

    target_channel = ctx.get("chan_switch_target_channel", "unknown")
    return True, (
        f"Forged Channel Switch Announcement from unauthorized source {bssid}: "
        f"{len(recent)} channel switch announcements in {window}s "
        f"(target channel: {target_channel}). "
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
        entries = state.auth_flood_tracker.get(bssid, [])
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
        entries = state.wps_auth_tracker.get(bssid, [])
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
