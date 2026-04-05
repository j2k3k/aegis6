"""
Rogue AP classification — categorize detected rogue APs into
actionable types: neighbor, on-wire, evil-twin, misconfigured.

Based on WIDS best practices (Cisco Adaptive wIPS, Aruba RFProtect):
  - Neighbor: legitimate AP from adjacent organization (different OUI, no SSID overlap)
  - On-wire: rogue AP connected to our wired network (same subnet indicators)
  - Evil Twin: impersonating our SSID with different hardware
  - Misconfigured: authorized AP with wrong security/channel settings
"""

import logging
import time
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)


# Classification categories
ROGUE_NEIGHBOR = "NEIGHBOR"        # Adjacent org's AP bleeding into our airspace
ROGUE_ON_WIRE = "ON_WIRE"          # Connected to our LAN (most dangerous)
ROGUE_EVIL_TWIN = "EVIL_TWIN"     # Impersonating our SSID
ROGUE_MISCONFIGURED = "MISCONFIG"  # Our AP, wrong settings


def classify_rogue_ap(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[str, str, int]:
    """Classify a rogue AP into a category.

    Returns (category, explanation, confidence_0_100).
    """
    ssid = ctx.get("ssid", "")
    security = ctx.get("security", "OPEN")
    vendor = ctx.get("vendor", "Unknown")

    # Check if this SSID matches any of our monitored/authorized SSIDs
    our_ssids = set()
    with state.lock:
        for auth_bssid in state.authorized_devices:
            auth_dev = state.device_history.get(auth_bssid)
            if auth_dev:
                our_ssids.update(auth_dev.ssids_probed if hasattr(auth_dev, 'ssids_probed') else set())

    # Check monitored networks
    monitored_ssids = set()
    try:
        from monitored_networks import get_monitored_ssids
        monitored_ssids = get_monitored_ssids()
    except (ImportError, AttributeError) as e:
        logger.debug(f"Device classifier import failed: {e}")

    all_our_ssids = our_ssids | monitored_ssids
    ssid_is_ours = ssid in all_our_ssids if ssid else False

    # Check if authorized (misconfigured case)
    if is_authorized_or_mesh_sibling(bssid):
        # Authorized AP — check for misconfiguration
        expected_security = _get_expected_security(bssid, ssid)
        expected_channels = _get_expected_channels(ssid)
        current_channel = ctx.get("channel", 0)

        issues = []
        if expected_security and security != expected_security:
            issues.append(f"security {security} != expected {expected_security}")
        if expected_channels and current_channel and current_channel not in expected_channels:
            issues.append(f"channel {current_channel} not in expected {expected_channels}")

        if issues:
            return ROGUE_MISCONFIGURED, f"Authorized AP misconfigured: {'; '.join(issues)}", 85
        return "", "", 0  # Authorized and properly configured

    # Not authorized — classify the threat

    # Evil Twin: uses our SSID but isn't authorized
    if ssid_is_ours:
        # Check OUI against our authorized devices for this SSID
        our_ouis = set()
        with state.lock:
            for auth_bssid in state.authorized_devices:
                auth_dev = state.device_history.get(auth_bssid)
                if auth_dev and ssid in (auth_dev.ssids_probed if hasattr(auth_dev, 'ssids_probed') else set()):
                    our_ouis.add(auth_bssid[:8].upper())

        rogue_oui = bssid[:8].upper()
        if rogue_oui not in our_ouis:
            return ROGUE_EVIL_TWIN, f"Uses our SSID '{ssid}' with different vendor ({vendor})", 90
        else:
            return ROGUE_EVIL_TWIN, f"Uses our SSID '{ssid}' from same vendor — possible AP clone", 70

    # Neighbor: different SSID, different OUI, no overlap with our networks
    if ssid and not ssid_is_ours:
        # Check if this SSID appears on multiple BSSIDs (enterprise deployment)
        with state.lock:
            peer_count = len(state.ssid_bssid_map.get(ssid, set()))

        if peer_count >= 2:
            return ROGUE_NEIGHBOR, f"Adjacent network '{ssid}' ({vendor}, {peer_count} APs)", 75
        else:
            return ROGUE_NEIGHBOR, f"Neighboring AP '{ssid}' ({vendor})", 60

    # Unknown/hidden SSID, not authorized — potential on-wire rogue
    if not ssid or ssid in ("<hidden>", "<HIDDEN>"):
        return ROGUE_ON_WIRE, f"Hidden SSID unauthorized AP ({vendor}) — investigate wired connection", 50

    return ROGUE_NEIGHBOR, f"Unclassified rogue AP '{ssid}' ({vendor})", 40


def _get_expected_security(bssid: str, ssid: str) -> str:
    """Get expected security for a monitored network."""
    try:
        from monitored_networks import get_network_config
        cfg = get_network_config(ssid)
        if cfg:
            return cfg.get("expected_security", "")
    except (ImportError, AttributeError) as e:
        logger.debug(f"Device classifier import failed: {e}")
    return ""


def _get_expected_channels(ssid: str) -> set:
    """Get expected channels for a monitored network."""
    try:
        from monitored_networks import get_network_config
        cfg = get_network_config(ssid)
        if cfg:
            return set(cfg.get("expected_channels", []))
    except (ImportError, AttributeError) as e:
        logger.debug(f"Device classifier import failed: {e}")
    return set()


def _eval_rogue_classification(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Classify unauthorized APs into rogue categories.

    Runs on all non-authorized devices that have been seen for >30s
    to allow enough data collection for accurate classification.

    Note: This evaluator has automatic error handling via @rule_evaluator decorator
    applied in rules_engine.py to catch KeyError/AttributeError gracefully.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not dev:
        return False, ""

    # Need some observation time
    now = time.time()
    age = now - getattr(dev, 'first_seen', now)
    if age < 30:
        return False, ""

    category, explanation, confidence = classify_rogue_ap(bssid, dev, ctx)
    if not category:
        return False, ""

    # Store classification in state for API access
    with state.lock:
        state.rogue_classifications[bssid] = {
            "category": category,
            "explanation": explanation,
            "confidence": confidence,
            "timestamp": now,
        }

    # Only alert on high-confidence classifications
    min_confidence = CONFIG.get("rogue_classify_min_confidence", 60)
    if confidence < min_confidence:
        return False, ""

    return True, f"[{category}] {explanation} (confidence: {confidence}%)"
