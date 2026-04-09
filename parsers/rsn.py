import struct
import logging
from scapy.layers.dot11 import Dot11Elt

logger = logging.getLogger(__name__)


# ── 802.11w MFP Detection ────────────────────────────────────────

def parse_mfp(pkt) -> bool:
    """
    Check RSN IE for Management Frame Protection (802.11w).
    RSN IE is Element ID 48. MFP Required is bit 6, MFP Capable is bit 7
    of the RSN Capabilities field.
    """
    elt = pkt.getlayer(Dot11Elt, ID=48)
    if not elt or not hasattr(elt, "info") or len(elt.info) < 12:
        return False
    try:
        # RSN Capabilities is at the end, after version(2), group cipher(4),
        # pairwise count(2), pairwise cipher(4*n), akm count(2), akm suite(4*n)
        info = elt.info
        idx = 2  # skip version
        idx += 4  # skip group cipher
        if idx + 2 > len(info):
            return False
        pw_count = struct.unpack("<H", info[idx:idx+2])[0]
        idx += 2 + pw_count * 4
        if idx + 2 > len(info):
            return False
        akm_count = struct.unpack("<H", info[idx:idx+2])[0]
        idx += 2 + akm_count * 4
        if idx + 2 > len(info):
            return False
        rsn_caps = struct.unpack("<H", info[idx:idx+2])[0]
        mfp_capable = bool(rsn_caps & 0x0080)
        return mfp_capable
    except Exception as e:
        logger.debug(f"MFP parsing failed: {e}")
        return False


# ── Security Parsing ──────────────────────────────────────────────

def parse_security(pkt) -> str:
    """Determine security type from beacon/probe response IEs."""
    rsn = pkt.getlayer(Dot11Elt, ID=48)
    wpa = None
    elt = pkt.getlayer(Dot11Elt, ID=221)
    while elt:
        if hasattr(elt, "info") and elt.info[:4] == b"\x00\x50\xf2\x01":
            wpa = elt
            break
        elt = elt.payload.getlayer(Dot11Elt, ID=221)

    if rsn:
        info = rsn.info if hasattr(rsn, "info") else b""
        # Check for SAE (WPA3)
        if b"\x00\x0f\xac\x08" in info:
            return "WPA3-SAE"
        if b"\x00\x0f\xac\x04" in info:
            return "WPA2"
        return "WPA2"
    if wpa:
        return "WPA"
    # Check for WEP via capability field
    cap = pkt.cap if hasattr(pkt, "cap") else 0
    if isinstance(cap, int) and (cap & 0x0010):
        return "WEP"
    return "OPEN"


def parse_rsn_details(pkt) -> dict:
    """
    Full RSN IE extraction: group cipher, pairwise ciphers, AKM suites,
    RSN capabilities (MFP, pre-auth, replay counters), PMKID count.
    Used for precise rogue AP downgrade detection (SAE→PSK, CCMP→TKIP).
    """
    elt = pkt.getlayer(Dot11Elt, ID=48)
    if not elt or not hasattr(elt, "info"):
        return {}

    info = elt.info
    if len(info) < 8:
        return {}

    result = {}
    cipher_map = {
        b"\x00\x0f\xac\x00": "USE_GROUP",
        b"\x00\x0f\xac\x01": "WEP-40",
        b"\x00\x0f\xac\x02": "TKIP",
        b"\x00\x0f\xac\x04": "CCMP-128",
        b"\x00\x0f\xac\x05": "WEP-104",
        b"\x00\x0f\xac\x06": "BIP-CMAC-128",
        b"\x00\x0f\xac\x08": "GCMP-128",
        b"\x00\x0f\xac\x09": "GCMP-256",
        b"\x00\x0f\xac\x0a": "CCMP-256",
    }
    akm_map = {
        b"\x00\x0f\xac\x01": "802.1X",
        b"\x00\x0f\xac\x02": "PSK",
        b"\x00\x0f\xac\x03": "FT-802.1X",
        b"\x00\x0f\xac\x04": "FT-PSK",
        b"\x00\x0f\xac\x06": "802.1X-SHA256",
        b"\x00\x0f\xac\x08": "SAE",
        b"\x00\x0f\xac\x09": "FT-SAE",
        b"\x00\x0f\xac\x12": "OWE",
    }

    try:
        idx = 0
        # Version (2 bytes)
        result["version"] = struct.unpack("<H", info[idx:idx+2])[0]
        idx += 2

        # Group Cipher Suite (4 bytes)
        if idx + 4 <= len(info):
            gc = info[idx:idx+4]
            result["group_cipher"] = cipher_map.get(bytes(gc), gc.hex())
            idx += 4

        # Pairwise Cipher Suite Count + Suites
        if idx + 2 <= len(info):
            pw_count = struct.unpack("<H", info[idx:idx+2])[0]
            idx += 2
            result["pairwise_ciphers"] = []
            for _ in range(pw_count):
                if idx + 4 <= len(info):
                    pc = info[idx:idx+4]
                    result["pairwise_ciphers"].append(
                        cipher_map.get(bytes(pc), pc.hex()))
                    idx += 4

        # AKM Suite Count + Suites
        if idx + 2 <= len(info):
            akm_count = struct.unpack("<H", info[idx:idx+2])[0]
            idx += 2
            result["akm_suites"] = []
            for _ in range(akm_count):
                if idx + 4 <= len(info):
                    akm = info[idx:idx+4]
                    result["akm_suites"].append(
                        akm_map.get(bytes(akm), akm.hex()))
                    idx += 4

        # RSN Capabilities (2 bytes)
        if idx + 2 <= len(info):
            caps = struct.unpack("<H", info[idx:idx+2])[0]
            result["rsn_capabilities"] = {
                "pre_auth": bool(caps & 0x0001),
                "no_pairwise": bool(caps & 0x0002),
                "ptksa_replay_counters": (caps >> 2) & 0x03,
                "gtksa_replay_counters": (caps >> 4) & 0x03,
                "mfp_required": bool(caps & 0x0040),
                "mfp_capable": bool(caps & 0x0080),
                "joint_multi_band_rsna": bool(caps & 0x0100),
                "peerkey_enabled": bool(caps & 0x0200),
            }
            idx += 2

        # PMKID Count
        if idx + 2 <= len(info):
            result["pmkid_count"] = struct.unpack("<H", info[idx:idx+2])[0]

    except Exception as e:
        logger.debug(f"RSN IE parse error: {e}")

    return result
