"""Shared mesh detection utilities.

Extracted from detection/mesh.py and detection/esp_mesh.py to
eliminate duplication. Both modules import these constants and
helpers instead of defining their own copies.
"""

from __future__ import annotations

import logging
from typing import Any, List, Tuple

from scapy.layers.dot11 import Dot11Elt

logger = logging.getLogger(__name__)


# ── OUI Databases ──────────────────────────────────────

ESPRESSIF_OUIS = {
    "18:FE:34", "24:0A:C4", "24:6F:28", "24:B2:DE",
    "30:AE:A4", "3C:61:05", "3C:71:BF", "40:22:D8",
    "48:3F:DA", "4C:11:AE", "54:32:04", "58:BF:25",
    "68:67:25", "70:04:1D", "7C:9E:BD", "7C:DF:A1",
    "84:0D:8E", "84:CC:A8", "84:F3:EB", "8C:AA:B5",
    "90:38:0C", "94:B5:55", "94:B9:7E", "98:A3:16",
    "98:CD:AC", "A0:20:A6", "A4:CF:12", "AC:67:B2",
    "B4:E6:2D", "BC:DD:C2", "BC:FF:4D", "C4:4F:33",
    "C4:DD:57", "C8:2B:96", "CC:50:E3", "D8:A0:1D",
    "D8:BF:C0", "DC:4F:22", "E0:98:06", "E8:68:E7",
    "EC:94:CB", "F0:08:D1", "F4:CF:A2", "FC:F5:C4",
}

MESH_PLATFORM_OUIS = {
    **{oui: "Espressif" for oui in ESPRESSIF_OUIS},
    "E7:B0:1A": "Nordic", "F8:F0:05": "Nordic",
    "04:A3:16": "TI", "98:07:2D": "TI",
    "00:0B:57": "SiLabs", "58:8E:81": "SiLabs",
}

COMMERCIAL_MESH_VENDORS = {
    # Consumer mesh systems
    "F0:72:EA": "eero", "34:D2:70": "eero", "50:DC:E7": "eero",
    "18:90:88": "eero", "74:B6:B6": "eero",
    "20:A6:CD": "Orbi", "A0:40:A0": "Orbi", "B0:B9:8A": "Orbi",
    "54:AF:97": "Deco", "30:DE:4B": "Deco", "60:32:B1": "Deco",
    "74:AC:B9": "UniFi", "FC:EC:DA": "UniFi", "78:8A:20": "UniFi",
    "68:D7:9A": "Nest WiFi", "48:D6:D5": "Nest WiFi", "F4:F5:D8": "Nest WiFi",
    "58:CB:52": "Velop", "C0:56:27": "Velop",
    "18:3A:2D": "SmartThings",
    # ISP gateways (multi-AP infrastructure that legitimately clusters)
    "70:03:7E": "Vantiva/Cox", "08:A7:C0": "Vantiva/Cox", "F8:5E:42": "Vantiva/Cox",
    "1C:93:7C": "Commscope", "8C:76:3F": "Commscope", "84:BB:69": "Commscope",
    "EC:A9:40": "Commscope",
    "4C:43:41": "Calix", "B8:94:70": "Calix", "10:74:C5": "Calix",
    "E4:6C:D1": "Calix",
    "64:7B:1E": "Sagemcom", "B8:66:85": "Sagemcom",
    "C8:99:B2": "Arcadyan", "E4:3E:D7": "Arcadyan",
    # NETGEAR (consumer routers, often multi-AP)
    "34:98:B5": "NETGEAR", "80:CC:9C": "NETGEAR", "38:94:ED": "NETGEAR",
    "28:80:88": "NETGEAR", "B0:39:56": "NETGEAR", "54:07:7D": "NETGEAR",
    "A0:63:91": "NETGEAR",
}

EASYMESH_OUI = b'\x50\x6f\x9a'
EASYMESH_MULTIAP_TYPE = 0x1B

KNOWN_MESH_IE_OUIS = {b'\x18\xfe\x34', b'\xe0\x98\x06', b'\xcc\x50\xe3'}

STANDARD_VENDOR_IE_OUIS = {
    b'\x00\x50\xf2', b'\x00\x10\x18', b'\x00\x90\x4c', b'\x50\x6f\x9a',
    b'\x00\x17\xf2', b'\x00\x03\x7f', b'\x00\x40\x96', b'\x8c\xfd\xf0',
}

ESPRESSIF_IE_OUI_BYTES = [
    b'\x18\xfe\x34', b'\xe0\x98\x06', b'\xcc\x50\xe3',
    b'\x24\x0a\xc4', b'\x30\xae\xa4',
]

MESH_LITE_IE_SUBTYPES = {0x04, 0x05, 0x06}


# ── Shared Helpers ─────────────────────────────────────

def get_oui_prefix(mac: str) -> str:
    """Extract OUI prefix (XX:XX:XX) from MAC address."""
    return mac.upper().replace("-", ":").rsplit(":", 3)[0] if mac else ""


def is_authorized(mac: str) -> bool:
    """Check if MAC (or its LAA sibling) is in authorized_devices.

    Handles locally-administered addresses by toggling bit 1 of the
    first octet to check the canonical form.
    """
    from state import state
    m = mac.upper()
    if m in state.authorized_devices:
        return True
    parts = m.split(":")
    if len(parts) == 6:
        try:
            first_byte = int(parts[0], 16) ^ 0x02
            sibling = f"{first_byte:02X}:{':'.join(parts[1:])}"
            if sibling in state.authorized_devices:
                return True
        except ValueError as e:
            logger.debug(f"Failed to parse MAC address parts for sibling lookup: {e}")
    return False


def is_espressif_oui(mac: str) -> bool:
    """Check if MAC address has Espressif OUI."""
    return get_oui_prefix(mac) in ESPRESSIF_OUIS


def is_known_mesh_oui(oui: str) -> bool:
    """Check if OUI belongs to a known mesh/IoT platform."""
    return oui in MESH_PLATFORM_OUIS


def extract_information_elements(pkt: Any, max_iter: int = 100) -> List[Tuple[int, bytes]]:
    """Extract all Information Elements from a Dot11 packet.

    Args:
        pkt: Scapy packet with Dot11Elt layer.
        max_iter: Safety cap to prevent infinite loops on malformed packets.

    Returns:
        List of (element_id, info_bytes) tuples.
    """
    ies: List[Tuple[int, bytes]] = []
    try:
        elt = pkt.getlayer(Dot11Elt)
    except Exception:
        return ies

    count = 0
    while elt and count < max_iter:
        count += 1
        try:
            eid = elt.ID if hasattr(elt, "ID") else -1
            info = elt.info if hasattr(elt, "info") else b""
            if not isinstance(eid, int) or not isinstance(info, (bytes, bytearray)):
                break
            ies.append((eid, bytes(info)))
            next_elt = elt.payload
            elt = next_elt.getlayer(Dot11Elt) if hasattr(next_elt, 'getlayer') else None
        except Exception:
            break

    return ies
