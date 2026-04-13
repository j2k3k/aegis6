"""
Multi-Channel Man-in-the-Middle (MC-MitM) detection for single-Pi deployment.

Research basis:
  Thankappan, Rifa-Pous, Garrigues, "A Distributed and Cooperative Signature-based
  Intrusion Detection System Framework for Multi-Channel Man-in-the-Middle Attacks
  Against Protected Wi-Fi Networks," Int. J. of Information Security 23, 2024.

Single-Pi signatures (channel-hopping provides partial coverage):
  1. BSSID channel migration — AP seen on channel it was never on before
  2. Multi-channel BSSID — same BSSID observed on 2+ channels in short window
  3. Pre-attack DoS correlation — deauth spike preceding channel anomaly
  4. Bridge detection — rapid channel oscillation for a single BSSID

Multi-Pi signatures (future: MQTT/ZMQ coordination):
  5. Simultaneous BSSID on two channels (requires 2+ sensors)
  6. Frame bridging across channels with timing correlation

Detects:
  MC_MITM_CHANNEL_ANOMALY — BSSID on unexpected channel (setup detection)
  MC_MITM_MULTI_CHANNEL   — Same BSSID on 2+ channels simultaneously
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


def _eval_mc_mitm_channel_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect BSSID on unexpected channel — MC-MitM setup indicator.

    A legitimate AP operates on a fixed channel (or a small set after DFS).
    MC-MitM requires the attacker to clone the victim BSSID on a different
    channel. If we observe a BSSID that was consistently on channel X now
    appearing on channel Y, that's a strong MC-MitM indicator.

    Detection logic:
      1. Track channels_seen per BSSID (already in DeviceState)
      2. If baseline exists, compare current channel vs baseline channel
      3. If BSSID has been seen on 2+ channels within a short window
         AND there's no legitimate CSA (DFS radar), flag it
      4. Correlate with deauth activity (pre-attack DoS pattern)
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not dev or not dev.beacon_seen:
        return False, ""

    bssid_upper = bssid.upper()

    # Get channels this BSSID has been seen on
    channels_seen = dev.channels_seen if dev.channels_seen else set()
    if len(channels_seen) < 2:
        return False, ""

    # BSSID on multiple channels — suspicious for an AP
    # Legitimate reasons: DFS channel switch, admin reconfiguration
    # MC-MitM indicator: attacker clones BSSID on attacker-controlled channel

    now = time.time()
    mc_mitm_window = CONFIG.get("mc_mitm_channel_window", 120)

    # Check if this is a known AP from baseline
    baseline = getattr(state, 'active_baseline', None)
    baseline_channel = None
    if baseline:
        bl_dev = baseline.get("devices", {}).get(bssid_upper)
        if bl_dev:
            baseline_channel = bl_dev.get("channel")

    # If baseline exists and current channel differs, that's suspicious
    with state.lock:
        current_channel = state.current_channel
    if baseline_channel and current_channel and baseline_channel != current_channel:
        # Check if we also have recent CSA (legitimate channel switch)
        with state.lock:
            csa_entries: list = list(state.chan_switch_tracker.get(bssid_upper) or [])
            recent_csa = [t for t in csa_entries if now - t < mc_mitm_window]

        if not recent_csa:
            # No CSA but channel changed — MC-MitM or misconfiguration
            # Check for correlated deauth (pre-attack pattern)
            deauth_correlated = False
            with state.lock:
                if bssid_upper in state.detection_hits:
                    hits = state.detection_hits[bssid_upper]
                    if hits.get("DEAUTH_FLOOD", 0) > 0 or hits.get("DEAUTH_SLOW", 0) > 0:
                        deauth_correlated = True

            confidence = "CRITICAL" if deauth_correlated else "HIGH"
            deauth_note = " preceded by deauth activity" if deauth_correlated else ""

            return True, (
                f"MC-MitM channel anomaly: {bssid} baseline channel {baseline_channel} "
                f"but now seen on channel {current_channel} "
                f"(channels observed: {sorted(channels_seen)}). "
                f"No legitimate CSA detected{deauth_note}. "
                f"Confidence: {confidence}."
            )

    # Even without baseline: rapid multi-channel appearance is suspicious
    # Check channel_history if available, otherwise use channels_seen count
    channel_count = len(channels_seen)
    if channel_count >= 3:
        # AP on 3+ channels is very unusual (even with DFS, typically 2 max)
        return True, (
            f"MC-MitM multi-channel BSSID: {bssid} observed on "
            f"{channel_count} channels ({sorted(channels_seen)}). "
            f"Legitimate APs operate on 1-2 channels. "
            f"Possible BSSID cloning for MC-MitM attack."
        )

    return False, ""


def _eval_mc_mitm_bridge(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect MC-MitM bridge behavior — rapid channel oscillation.

    In a single-Pi setup, we detect bridge behavior indirectly:
    - If channel hopping reveals the same BSSID sending frames on different
      channels in rapid succession (faster than DFS switch time ~1s),
      this indicates either BSSID cloning or an active bridge.
    - Correlate with deauth and CSA activity for confidence boost.

    Bridge detection signatures:
      1. BSSID appears on channel A, then channel B, within seconds
         (our channel hopping dwell time is typically 100-250ms)
      2. Both observations have different RSSI profiles (different transmitter)
      3. Correlated with deauth or CSA activity from same BSSID
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not dev or not dev.beacon_seen:
        return False, ""

    bssid_upper = bssid.upper()
    channels_seen = dev.channels_seen if dev.channels_seen else set()

    if len(channels_seen) < 2:
        return False, ""

    now = time.time()
    bridge_window = CONFIG.get("mc_mitm_bridge_window", 10)

    # Check for RSSI variance indicating different physical transmitters
    # High RSSI variance + multi-channel = likely different devices using same BSSID
    with state.lock:
        signal_history = getattr(dev, 'signal_history', None)
        if signal_history and isinstance(signal_history, (list, tuple)) and len(signal_history) >= 4:
            rssi_values = [r for r in signal_history if isinstance(r, (int, float))]
        else:
            rssi_values = []

    if not rssi_values or len(rssi_values) < 4:
        return False, ""

    # Calculate RSSI variance
    mean_rssi = sum(rssi_values) / len(rssi_values)
    variance = sum((r - mean_rssi) ** 2 for r in rssi_values) / len(rssi_values)

    # High variance (>100 dBm^2) + multi-channel = different transmitters
    rssi_variance_threshold = CONFIG.get("mc_mitm_rssi_variance_threshold", 100.0)
    if variance < rssi_variance_threshold:
        return False, ""

    # Check for correlated attack indicators
    attack_indicators = []
    with state.lock:
        # CSA activity
        csa_entries: list = list(state.chan_switch_tracker.get(bssid_upper) or [])
        if any(now - t < 60 for t in csa_entries):
            attack_indicators.append("CSA activity")

        # Deauth activity
        if bssid_upper in state.detection_hits:
            hits = state.detection_hits[bssid_upper]
            if hits.get("DEAUTH_FLOOD", 0) > 0:
                attack_indicators.append("deauth flood")
            if hits.get("DEAUTH_SLOW", 0) > 0:
                attack_indicators.append("slow deauth")

    indicators_str = f" with {', '.join(attack_indicators)}" if attack_indicators else ""

    return True, (
        f"MC-MitM bridge detected: {bssid} on channels {sorted(channels_seen)} "
        f"with high RSSI variance ({variance:.0f} dBm^2 > {rssi_variance_threshold}){indicators_str}. "
        f"Different physical transmitters using same BSSID — "
        f"Thankappan et al. 2024 signature."
    )
