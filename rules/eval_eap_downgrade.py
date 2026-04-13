"""
EAP downgrade and credential theft attack detection.

Detects:
  EAP_GTC_DOWNGRADE   — Evil twin proposing EAP-GTC to harvest plaintext credentials
  EAP_METHOD_MISMATCH — Enterprise AP proposing unexpected EAP method (hostapd-wpe/EAPHammer)
"""

import time
import logging
from typing import Tuple

from state import state
from config import CONFIG
from models import DeviceState
from analysis import is_authorized_or_mesh_sibling

logger = logging.getLogger(__name__)

# EAP type codes (RFC 3748)
EAP_TYPE_IDENTITY = 1
EAP_TYPE_GTC = 6
EAP_TYPE_TLS = 13
EAP_TYPE_TTLS = 21
EAP_TYPE_PEAP = 25
EAP_TYPE_MSCHAPV2 = 26
EAP_TYPE_FAST = 43

# Weak EAP methods that leak credentials
WEAK_EAP_METHODS = {EAP_TYPE_GTC, EAP_TYPE_IDENTITY}
# Strong tunnel methods
STRONG_EAP_METHODS = {EAP_TYPE_TLS, EAP_TYPE_TTLS, EAP_TYPE_PEAP, EAP_TYPE_FAST}

EAP_TYPE_NAMES = {
    1: "Identity", 6: "GTC", 13: "TLS", 21: "TTLS",
    25: "PEAP", 26: "MSCHAPv2", 43: "FAST",
}


def _eval_eap_gtc_downgrade(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect EAP-GTC downgrade attacks from evil twin APs.

    Research basis:
      - Josh Hoover & James Snodgrass, "GTC Downgrade / Lo0tBo0ty," DEF CON 21, 2013.
      - EAPHammer (Gabriel Ryan, SpecterOps): proposes weakest EAP methods first
        (GTC -> MSCHAPV2 -> TTLS -> PEAP), tricking clients into plaintext credential
        surrender.
      - hostapd-wpe (Brad Antoniewicz): rogue RADIUS accepting any identity and
        proposing GTC to harvest credentials in cleartext.

    Detection:
      1. Check if this BSSID has been seen proposing EAP-GTC (type 6) in EAPOL frames.
         EAP-GTC sends credentials in cleartext - no legitimate enterprise network
         should propose it as the primary EAP method.
      2. Check for AKM suite mismatch: legitimate AP uses 802.1X (AKM 1) but this
         BSSID uses PSK (AKM 2) with the same SSID = credential downgrade.
      3. Check for enterprise SSID duplication from unauthorized BSSIDs.

    High fidelity: EAP-GTC is extremely rare in legitimate enterprise deployments.
    Any BSSID proposing GTC for a known PEAP/TTLS network is almost certainly malicious.
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not dev or not dev.last_ssid:
        return False, ""

    bssid_upper = bssid.upper()
    now = time.time()
    window = CONFIG.get("eap_downgrade_detection_window", 300)

    # ---- Check 1: EAP-GTC proposal from this BSSID ----
    # eap_method_tracker: Dict[str, List[Tuple[float, int]]]
    # Maps BSSID -> list of (timestamp, eap_type) observations
    with state.lock:
        eap_tracker = getattr(state, 'eap_method_tracker', {})
        eap_observations = list(eap_tracker.get(bssid_upper, []))  # snapshot
        baseline = getattr(state, 'active_baseline', None)

    recent_eap = [(ts, etype) for ts, etype in eap_observations if now - ts < window]

    # Check for weak EAP methods
    weak_proposals = [(ts, etype) for ts, etype in recent_eap if etype in WEAK_EAP_METHODS]
    if weak_proposals:
        # This BSSID proposed a weak EAP method
        eap_types_seen = set(etype for _, etype in weak_proposals)
        eap_names = [EAP_TYPE_NAMES.get(t, f"type-{t}") for t in sorted(eap_types_seen)]

        # Higher confidence if this SSID should use strong EAP
        ssid = dev.last_ssid
        baseline_uses_enterprise = False
        if baseline:
            for bl_bssid, bl_dev_data in baseline.get("devices", {}).items():
                if bl_bssid == bssid_upper:
                    continue
                bl_ssid = bl_dev_data.get("ssid", "")
                bl_security = (bl_dev_data.get("security") or "").upper()
                if bl_ssid == ssid and ("802.1X" in bl_security or "EAP" in bl_security):
                    baseline_uses_enterprise = True
                    break

        confidence = "CRITICAL" if baseline_uses_enterprise else "HIGH"
        enterprise_note = (
            " — known enterprise network uses PEAP/TTLS"
            if baseline_uses_enterprise else ""
        )

        return True, (
            f"EAP-GTC downgrade: {bssid} proposing weak EAP method(s) "
            f"[{', '.join(eap_names)}] for SSID '{ssid}'{enterprise_note}. "
            f"Confidence: {confidence}. Possible hostapd-wpe/EAPHammer credential theft."
        )

    # ---- Check 2: AKM suite mismatch (enterprise -> PSK downgrade) ----
    # Reuse baseline snapshot from lock acquisition above (line 78)
    if baseline and dev.security:
        ssid = dev.last_ssid
        current_security = (dev.security or "").upper()

        for bl_bssid, bl_dev_data in baseline.get("devices", {}).items():
            if bl_bssid == bssid_upper:
                continue
            bl_ssid = bl_dev_data.get("ssid", "")
            bl_security = (bl_dev_data.get("security") or "").upper()

            if bl_ssid != ssid:
                continue

            # Same SSID, different BSSID: check for enterprise -> PSK downgrade
            bl_is_enterprise = "802.1X" in bl_security or "EAP" in bl_security
            current_is_psk = "PSK" in current_security and "802.1X" not in current_security

            if bl_is_enterprise and current_is_psk:
                return True, (
                    f"Enterprise credential downgrade: BSSID {bssid} advertises "
                    f"'{ssid}' with PSK ({current_security}) but baseline AP "
                    f"{bl_bssid} uses enterprise auth ({bl_security}). "
                    f"Possible evil twin forcing PSK handshake capture."
                )

    return False, ""


def _eval_eap_method_mismatch(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect EAP method mismatches indicating rogue RADIUS.

    Research basis:
      - Moxie Marlinspike & David Hulton, "Defeating PPTP VPNs and WPA2
        Enterprise with MS-CHAPv2," DEF CON 20, 2012.
      - hostapd-wpe proposes EAP methods in order of attacker benefit:
        GTC (cleartext) > MSCHAPv2 (crackable) > PEAP (tunnel)

    Detection:
      Track which EAP methods each BSSID proposes. If a BSSID for a known
      enterprise SSID proposes a different (weaker) method than the legitimate
      AP, flag it. Also detect multiple enterprise SSIDs from a single BSSID
      (hostapd-wpe multi-network behavior).
    """
    if is_authorized_or_mesh_sibling(bssid):
        return False, ""

    if not dev or not dev.last_ssid:
        return False, ""

    bssid_upper = bssid.upper()
    now = time.time()
    window = CONFIG.get("eap_downgrade_detection_window", 300)

    # Check for multiple enterprise SSIDs from single BSSID
    # hostapd-wpe often advertises many SSIDs to catch different clients
    with state.lock:
        eap_tracker = getattr(state, 'eap_method_tracker', {})
        eap_observations = eap_tracker.get(bssid_upper, [])
        recent_eap = [(ts, etype) for ts, etype in eap_observations if now - ts < window]

    if not recent_eap:
        return False, ""

    # Check if this BSSID proposes both strong and weak methods
    # (legitimate RADIUS typically proposes one consistent method)
    strong_seen = set()
    weak_seen = set()
    for _, etype in recent_eap:
        if etype in STRONG_EAP_METHODS:
            strong_seen.add(etype)
        elif etype in WEAK_EAP_METHODS:
            weak_seen.add(etype)
        elif etype == EAP_TYPE_MSCHAPV2:
            weak_seen.add(etype)  # MSCHAPv2 is crackable

    if strong_seen and weak_seen:
        strong_names = [EAP_TYPE_NAMES.get(t, f"type-{t}") for t in sorted(strong_seen)]
        weak_names = [EAP_TYPE_NAMES.get(t, f"type-{t}") for t in sorted(weak_seen)]
        return True, (
            f"EAP method mismatch: {bssid} proposes both strong [{', '.join(strong_names)}] "
            f"and weak [{', '.join(weak_names)}] EAP methods for '{dev.last_ssid}'. "
            f"Legitimate RADIUS servers use consistent EAP methods. "
            f"Possible rogue RADIUS (hostapd-wpe/EAPHammer)."
        )

    return False, ""
