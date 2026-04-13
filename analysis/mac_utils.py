"""MAC randomization detection and authorized/mesh sibling helpers."""
from __future__ import annotations
import logging
from state import state

logger = logging.getLogger(__name__)


def is_mac_randomized(mac: str) -> bool:
    """Check if a MAC is locally administered (randomized).

    Delegates to oui.is_randomized_mac — single source of truth for LAA detection.
    """
    from oui import is_randomized_mac
    return is_randomized_mac(mac)


def _la_bit_variant(mac: str) -> str:
    """Return the MAC with the locally-administered bit toggled (bit 1 of byte 0).

    Ubiquiti (and others) create mesh-backhaul virtual BSSIDs by flipping
    or changing the first byte while keeping bytes 1-5 identical.
    E.g. 8C:30:66:80:7F:49 (global) ↔ 92:30:66:80:7F:49 (local).
    """
    parts = mac.upper().replace("-", ":").split(":")
    if len(parts) != 6:
        return ""
    try:
        byte0 = int(parts[0], 16)
    except ValueError:
        return ""
    byte0 ^= 0x02  # toggle LA bit
    parts[0] = f"{byte0:02X}"
    return ":".join(parts)


def is_authorized_or_mesh_sibling(bssid: str) -> bool:
    """Check if a BSSID is authorized OR a sibling of an authorized device.

    Sibling recognition:
      1. Direct authorization check
      2. LA-bit variant (same suffix, toggled locally-administered bit)
      3. Sequential MAC within ±16 of any authorized same-OUI device
    """
    bssid_upper = bssid.upper()
    with state.lock.read():
        authorized = set(state.authorized_devices)

    # Direct check
    if bssid_upper in authorized:
        return True

    # LA-bit variant
    la_variant = _la_bit_variant(bssid_upper)
    if la_variant and la_variant in authorized:
        return True

    # Sequential MAC: same OUI (bytes 1-2 match after ignoring LA bit),
    # suffix within ±16
    try:
        b = bytes.fromhex(bssid_upper.replace(":", ""))
        # Use bytes 1-2 as OUI core (byte 0 may differ by LA bit)
        core = b[1:3]
        suffix = int.from_bytes(b[3:], "big")
        for auth_mac in authorized:
            ab = bytes.fromhex(auth_mac.replace(":", ""))
            if ab[1:3] == core:
                auth_suffix = int.from_bytes(ab[3:], "big")
                if abs(suffix - auth_suffix) <= 16:
                    return True
    except (ValueError, IndexError) as e:
        logger.debug(f"MAC address parsing failed: {e}")

    return False
