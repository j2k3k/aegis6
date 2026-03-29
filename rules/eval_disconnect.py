"""
Enhanced disconnect anomaly detection rules (Sprint 6).

DISCONNECT_ANOMALY — fires when current deauth rate exceeds 3x baseline
                     (adaptive, not fixed threshold like DEAUTH_FLOOD)
UNUSUAL_REASON_CODE — fires when >60% of reason codes are class 2/3 frame
                      codes (6/7), commonly injected by deauth attack tools
"""

import time
import logging
from typing import Tuple

from state import state
from models import DeviceState

logger = logging.getLogger(__name__)


def _eval_disconnect_anomaly(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Adaptive disconnect rate anomaly detection using DeauthBaseline engine.

    Unlike DEAUTH_FLOOD (fixed threshold: 50 frames/10s), this rule uses a
    rolling per-BSSID baseline and fires when the current rate exceeds 3σ.
    This catches low-and-slow deauth attacks that stay below the flood threshold.
    """
    engine = getattr(state, 'deauth_baseline', None)
    if not engine:
        return False, ""

    result = engine.check_anomaly(bssid)
    if not result:
        return False, ""

    sigma = result["sigma_deviation"]
    rate = result["current_rate"]
    mean = result["baseline_mean"]
    targeted = result["targeted_count"]
    unique = result["unique_targets"]

    attack_type = "targeted" if targeted > result.get("broadcast_count", 0) else "broadcast"
    details = (
        f"Disconnect anomaly: {rate}/min ({sigma:.1f}\u03c3 above baseline "
        f"{mean:.0f}/min). Type: {attack_type}"
    )
    if unique:
        details += f", {unique} unique target(s)"

    return True, details


def _eval_unusual_reason_code(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Detect deauth/disassoc frames with suspicious reason codes.

    Reason codes 6 (Class 2 frame from non-authenticated STA) and 7
    (Class 3 frame from non-associated STA) are the most commonly
    injected by attack tools (aireplay-ng, mdk3/4, ESP deauthers).
    Legitimate APs rarely use these codes in high volume.
    """
    engine = getattr(state, 'deauth_baseline', None)
    if not engine:
        return False, ""

    result = engine.check_reason_code_anomaly(bssid)
    if not result:
        return False, ""

    suspicious = result["suspicious_count"]
    total = result["total_count"]
    ratio = result["ratio"]
    dist = result["code_distribution"]

    code_desc = ", ".join(
        f"reason {c}: {n}" for c, n in sorted(dist.items()) if n > 0
    )
    return True, (
        f"{suspicious}/{total} disconnect frames use suspicious reason codes "
        f"({ratio:.0%} class 2/3). Distribution: {code_desc}"
    )
