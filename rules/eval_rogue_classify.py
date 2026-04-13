"""Rogue AP classification: neighbor, on-wire, evil-twin, misconfigured."""

import logging
import time
from typing import Tuple, Any

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)

ROGUE_NEIGHBOR = "NEIGHBOR"
ROGUE_ON_WIRE = "ON_WIRE"
ROGUE_EVIL_TWIN = "EVIL_TWIN"
ROGUE_MISCONFIGURED = "MISCONFIG"


def classify_rogue_ap(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[str, str, int]:
    """Classify rogue AP. Returns (category, explanation, confidence_0_100)."""
    ssid = ctx.get("ssid", "")
    security = ctx.get("security", "OPEN")
    vendor = ctx.get("vendor", "Unknown")

    our_ssids: set[Any] = set()
    with state.lock:
        for auth_bssid in state.authorized_devices:
            auth_dev = state.device_history.get(auth_bssid)
            if auth_dev:
                our_ssids.update(auth_dev.ssids_probed if hasattr(auth_dev, 'ssids_probed') else set())

    monitored_ssids: set = set()
    try:
        from monitored_networks import get_all_networks
        monitored_ssids = {n.get("ssid") for n in get_all_networks() if n.get("ssid")}
    except (ImportError, AttributeError):
        pass

    all_our_ssids = our_ssids | monitored_ssids
    ssid_is_ours = ssid in all_our_ssids if ssid else False

    if is_authorized_or_mesh_sibling(bssid):
        expected_security = _get_expected_security(bssid, ssid)
        expected_channels = _get_expected_channels(ssid)
        current_channel = ctx.get("channel", 0)

        issues = []
        if expected_security and security != expected_security:
            issues.append(f"security {security} != expected {expected_security}")
        if expected_channels and current_channel and current_channel not in expected_channels:
            issues.append(f"channel {current_channel} not in {expected_channels}")

        return (ROGUE_MISCONFIGURED, f"Misconfigured: {'; '.join(issues)}", 85) if issues else ("", "", 0)

    if ssid_is_ours:
        our_ouis = set()
        with state.lock:
            for auth_bssid in state.authorized_devices:
                auth_dev = state.device_history.get(auth_bssid)
                if auth_dev and ssid in (auth_dev.ssids_probed if hasattr(auth_dev, 'ssids_probed') else set()):
                    our_ouis.add(auth_bssid[:8].upper())
        rogue_oui = bssid[:8].upper()
        conf = 90 if rogue_oui not in our_ouis else 70
        msg = f"Uses our SSID '{ssid}' with {'different' if conf == 90 else 'same'} vendor ({vendor})"
        return ROGUE_EVIL_TWIN, msg, conf

    if ssid and not ssid_is_ours:
        with state.lock:
            peer_count = len(state.ssid_bssid_map.get(ssid, set()))
        return (ROGUE_NEIGHBOR, f"Network '{ssid}' ({vendor}, {peer_count} APs)", 75) if peer_count >= 2 else (ROGUE_NEIGHBOR, f"AP '{ssid}' ({vendor})", 60)

    if not ssid or ssid in ("<hidden>", "<HIDDEN>"):
        return ROGUE_ON_WIRE, f"Hidden SSID ({vendor}) — check wired link", 50

    return ROGUE_NEIGHBOR, f"Unclassified '{ssid}' ({vendor})", 40


def _get_expected_security(bssid: str, ssid: str) -> str:
    """Get expected security for monitored network."""
    try:
        from monitored_networks import get_network
        cfg = get_network(ssid)
        return cfg.get("expected_security", "") if cfg else ""
    except (ImportError, AttributeError):
        return ""


def _get_expected_channels(ssid: str) -> set:
    """Get expected channels for monitored network."""
    try:
        from monitored_networks import get_network
        cfg = get_network(ssid)
        return set(cfg.get("expected_channels", [])) if cfg else set()
    except (ImportError, AttributeError):
        return set()


def _eval_rogue_classification(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Classify unauthorized APs into rogue categories after >30s observation."""
    if is_authorized_or_mesh_sibling(bssid) or not dev:
        return False, ""

    now = time.time()
    age = now - getattr(dev, 'first_seen', now)
    if age < 30:
        return False, ""

    category, explanation, confidence = classify_rogue_ap(bssid, dev, ctx)
    if not category:
        return False, ""

    # Suppress NEIGHBOR classification for known ISP/commercial mesh vendors.
    # These are legitimate infrastructure from neighbors, not attack APs.
    if category == ROGUE_NEIGHBOR:
        from analysis.mesh_utils import COMMERCIAL_MESH_VENDORS, get_oui_prefix
        oui = get_oui_prefix(bssid)
        if oui in COMMERCIAL_MESH_VENDORS:
            return False, ""

    with state.lock:
        state.rogue_classifications[bssid] = {
            "category": category,
            "explanation": explanation,
            "confidence": confidence,
            "timestamp": now,
        }

    min_confidence = CONFIG.get("rogue_classify_min_confidence", 60)
    if confidence < min_confidence:
        return False, ""

    return True, f"[{category}] {explanation} (confidence: {confidence}%)"
