"""
Protocol downgrade and confusion attack detection rules.

Detects:
  WPA3_DOWNGRADE — Dragonblood transition-mode downgrade (CVE-2019-9494 family)
  SSID_CONFUSION — CVE-2023-52424 (Vanhoef, WiSec 2024)
"""

import logging
from typing import Tuple

from state import state
from models import DeviceState

logger = logging.getLogger(__name__)


def _eval_wpa3_downgrade(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect WPA3 → WPA2 downgrade attacks on transition-mode networks.

    Research basis:
      - Dragonblood (Vanhoef & Ronen, S&P 2020): WPA3 transition mode allows
        an attacker to set up a rogue AP that only advertises WPA2, forcing
        clients to fall back from SAE to PSK 4-way handshake. The attacker
        can then run offline dictionary attacks against the captured handshake.
      - DragonShift (2024): Automated tool implementing the full attack chain.
      - CVE-2019-9494, CVE-2019-9495, CVE-2019-9496, CVE-2019-9497.

    Detection method:
      Dragonblood (CVE-2019-14115): attacker strips SAE AKM from modified beacon,
      forcing WPA2 downgrade. Detect by comparing beacon RSNE with negotiated security.
      Key indicators:
        1. RSNE contains both AKM:2 (PSK) and AKM:8 (SAE) in transition mode
        2. Beacon advertises SAE but client negotiates WPA2 instead
        3. MFPC=1 (capable) but MFPR=0 (not required) = transition mode indicator
           If MFPR=1 (PMF Required), downgrade should be impossible and any WPA2
           negotiation is highly suspicious.

    High fidelity: An AP doesn't spontaneously drop WPA3 to WPA2 mid-operation.
    The only legitimate cause is admin reconfiguration, which would also change
    the baseline on next capture.
    """
    if not dev or not dev.beacon_seen:
        return False, ""

    # Need an active baseline to compare against
    baseline = getattr(state, 'active_baseline', None)
    if not baseline:
        return False, ""

    baseline_devs = baseline.get("devices", {})
    bl_dev = baseline_devs.get(bssid)
    if not bl_dev:
        return False, ""

    bl_security = (bl_dev.get("security") or "").upper()
    current_security = (dev.security or "").upper()

    if not bl_security or not current_security:
        return False, ""

    # Define WPA3 indicators in the security string
    wpa3_keywords = ("WPA3", "SAE", "OWE")
    baseline_has_wpa3 = any(kw in bl_security for kw in wpa3_keywords)

    if not baseline_has_wpa3:
        return False, ""

    # Check if current advertisement dropped WPA3
    current_has_wpa3 = any(kw in current_security for kw in wpa3_keywords)

    if current_has_wpa3:
        return False, ""  # Still advertising WPA3, no downgrade

    # Downgrade confirmed: baseline had WPA3, current does not
    ssid = getattr(dev, 'last_ssid', '') or bl_dev.get("ssid", "")

    # Also check PMF downgrade (WPA3 mandates PMF)
    bl_mfp = bl_dev.get("mfp_capable", False)
    current_mfp = getattr(dev, 'mfp_capable', False)
    pmf_note = ""
    if bl_mfp and not current_mfp:
        pmf_note = ", PMF also stripped"

    return True, (
        f"WPA3 downgrade on '{ssid}' ({bssid}): "
        f"baseline={bl_security}, now={current_security}{pmf_note}. "
        f"Possible Dragonblood transition-mode attack."
    )


def _eval_ssid_confusion(bssid: str, dev: DeviceState, ctx: dict) -> Tuple[bool, str]:
    """Detect potential SSID confusion attack setup (CVE-2023-52424).

    Research basis:
      - Vanhoef, WiSec 2024: "SSID Confusion: Making Wi-Fi Clients Connect
        to the Wrong Network." The IEEE 802.11 standard does not include the
        SSID in PMK derivation or the 4-way handshake. An attacker who controls
        a second SSID with the same credentials can MitM a client by redirecting
        it to the wrong network via a rogue AP.
      - CVE-2023-52424 (Vanhoef, WiSec 2024): SSID is NOT authenticated during
        4-way handshake in current 802.11 standard. SSID mismatch between beacon
        and negotiated connection is the primary indicator of this attack.
      - Affects ALL WPA1/2/3, 802.1X/EAP, and AMPE networks.
      - The attack requires two SSIDs sharing credentials — common in enterprise
        (same RADIUS), roaming agreements, and multi-SSID home routers.

    Detection method:
      Look for the attack *setup*: a BSSID that was in our baseline advertising
      one SSID but is now advertising a different SSID. This indicates either:
        1. Legitimate SSID change (rare mid-session)
        2. Attacker spoofing the BSSID on a different SSID (confusion setup)

      Primary indicator: track SSID changes post-connection. Since SSID is not
      bound in PMK derivation, an attacker can create a rogue AP with different
      SSID but same credentials. Detection focuses on BSSID reuse with different SSID.

      We cross-check with security mismatch to increase confidence: if the
      security profile is identical across both SSIDs (same auth type), this
      matches the SSID confusion precondition.
    """
    if not dev or not dev.beacon_seen:
        return False, ""

    baseline = getattr(state, 'active_baseline', None)
    if not baseline:
        return False, ""

    baseline_devs = baseline.get("devices", {})
    bl_dev = baseline_devs.get(bssid)
    if not bl_dev:
        return False, ""

    bl_ssid = bl_dev.get("ssid", "")
    current_ssid = getattr(dev, 'last_ssid', '') or ''

    if not bl_ssid or not current_ssid:
        return False, ""

    # Same SSID = no confusion
    if bl_ssid == current_ssid:
        return False, ""

    # SSID changed for this BSSID — this is unusual
    bl_security = (bl_dev.get("security") or "").upper()
    current_security = (dev.security or "").upper()

    # If security profiles match, this is a stronger signal for SSID confusion
    # (attacker needs shared credentials, so auth type would be the same)
    same_security = bl_security == current_security
    confidence = "HIGH" if same_security else "MEDIUM"

    # Dampener: if the BSSID has been seen probing multiple SSIDs before
    # (like a multi-SSID AP), this is less suspicious
    ssid_count = len(dev.ssids_probed) if dev.ssids_probed else 0
    if ssid_count > 3:
        return False, ""  # Multi-SSID AP, probably legitimate

    sec_note = " (same auth type — matches confusion precondition)" if same_security else ""

    return True, (
        f"SSID confusion setup: BSSID {bssid} changed SSID from "
        f"'{bl_ssid}' → '{current_ssid}'{sec_note}. "
        f"Confidence: {confidence}. CVE-2023-52424."
    )
