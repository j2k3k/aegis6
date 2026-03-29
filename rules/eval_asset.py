"""
Asset classification detection rules (Sprint 8).

NEW_OUI_PREFIX — fires when a previously unseen OUI prefix appears,
                 indicating a new device vendor entering the environment.
"""

import time
import logging
import threading
from typing import Tuple

from state import state
from models import DeviceState
from analysis import normalize_oui_prefix as _normalize_oui

logger = logging.getLogger(__name__)

# Module-level set of OUI prefixes seen since engine start.
# Populated lazily on first rule evaluation from device_history.
_oui_lock = threading.Lock()
_seen_oui_prefixes = set()
_initialized = False


def _init_seen_ouis():
    """Bootstrap seen OUIs from current device_history to avoid false alerts on startup."""
    global _initialized
    with _oui_lock:
        if _initialized:
            return
        with state.lock:
            for bssid in state.device_history:
                if not bssid.startswith("deauth_"):
                    oui = _normalize_oui(bssid)
                    if len(oui) == 6:
                        _seen_oui_prefixes.add(oui)
        _initialized = True


def _eval_new_oui_prefix(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """
    Alert when a previously unseen OUI prefix appears.

    This catches new device vendors entering the monitored space — useful
    for detecting new attack tools, rogue infrastructure, or unauthorized
    IoT devices being introduced.

    Bootstraps from device_history on first call to avoid false positives
    from devices already present at startup.
    """
    _init_seen_ouis()

    oui = _normalize_oui(bssid)
    if len(oui) < 6:
        return False, ""

    with _oui_lock:
        if oui in _seen_oui_prefixes:
            return False, ""
        # New OUI — record it and fire
        _seen_oui_prefixes.add(oui)

    from oui import get_vendor
    vendor = get_vendor(bssid) or "Unknown"
    device_class = getattr(dev, 'device_class', '') or ''
    device_class_label = getattr(dev, 'device_class_label', '') or ''

    details = f"New vendor OUI {oui[:2]}:{oui[2:4]}:{oui[4:6]} ({vendor})"
    if device_class and device_class != 'unknown':
        details += f" [{device_class_label or device_class}]"

    return True, details
