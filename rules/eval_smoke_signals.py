"""Smoke Signals rule — detect covert ESP-Mesh-Lite deployments using LAA MACs.

Targets self-forming mesh networks that evade OUI-based detection by
deriving locally-administered MACs, keyed SSID transforms, and
split AP/STA addresses.
"""

from __future__ import annotations

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling, record_detection_hit
from detection.smoke_signals import score_smoke_signals

logger = logging.getLogger(__name__)


def _set_smoke_signals_severity(level: str) -> None:
    """Dynamically set SMOKE_SIGNALS severity based on score."""
    try:
        from engines.rules_engine import Severity
        if hasattr(state, 'rules_engine') and state.rules_engine:
            rule = state.rules_engine.rules.get("SMOKE_SIGNALS")
            if rule:
                rule.severity = Severity(level)
    except Exception as e:
        logger.debug(f"Smoke Signals severity update failed: {e}")


def _eval_smoke_signals(bssid: str, dev: DeviceState,
                         ctx: dict) -> Tuple[bool, str]:
    """Composite rule: detect covert mesh-lite nodes hiding behind LAA MACs."""
    if not dev or is_authorized_or_mesh_sibling(bssid):
        return False, ""

    # Only evaluate if this BSSID is being tracked as a candidate
    with state.lock:
        if bssid.upper() not in state.smoke_signals_tracker:
            return False, ""

    score, evidence = score_smoke_signals(bssid, time.time())
    threshold = CONFIG.get("smoke_signals_threshold", 50)

    if score >= threshold:
        from analysis import flag_suspicion
        flag_suspicion(bssid, "smoke_signals_trigger", score, time.time())
        record_detection_hit(bssid, "smoke_signals", time.time())

        # Dynamic severity escalation
        has_cohort = any("cohort" in e.lower() for e in evidence)
        has_pair = any("pair" in e.lower() for e in evidence)
        if score > 100 and (has_cohort or has_pair):
            _set_smoke_signals_severity("CRITICAL")
        elif score > 75:
            _set_smoke_signals_severity("HIGH")
        else:
            _set_smoke_signals_severity("MEDIUM")

        return True, (
            f"Covert mesh node (score={score}): {', '.join(evidence)}"
        )

    # Near-miss tracking
    if score >= threshold * 0.5:
        from analysis import record_near_miss, flag_suspicion
        record_near_miss(bssid, score, threshold, time.time())
        if score >= threshold * 0.7:
            flag_suspicion(bssid, "smoke_signals_near_miss", score, time.time())

    return False, ""
