import hashlib
import logging
import struct
from typing import Optional
from scapy.layers.dot11 import Dot11Elt

logger = logging.getLogger(__name__)


def get_ssid(pkt) -> str:
    elt = pkt.getlayer(Dot11Elt, ID=0)
    if elt and hasattr(elt, "info"):
        try:
            ssid = elt.info.decode("utf-8", errors="replace")
            return ssid if ssid else "<HIDDEN>"
        except Exception as e:
            logger.debug(f"SSID decode failed: {e}")
            return "<HIDDEN>"
    return "<HIDDEN>"


def ie_fingerprint_hash(pkt) -> int:
    """
    Compute a hash of all IEs in a probe request for de-randomization.
    More granular than MACFingerprint.similarity() — exact IE ordering/content.
    """
    ie_tuples = []
    elt = pkt.getlayer(Dot11Elt)
    max_iter = 100
    i = 0
    while elt and i < max_iter:
        i += 1
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""
        ie_tuples.append((eid, len(info), hashlib.md5(info).digest()[:8]))
        elt = elt.payload.getlayer(Dot11Elt)
    return hash(tuple(ie_tuples))


def extract_wps_uuid(pkt) -> Optional[bytes]:
    """
    Extract WPS UUID-E from Vendor Specific IE (221) with WPS OUI.
    UUID-E persists across MAC changes — strong de-randomization signal.
    """
    elt = pkt.getlayer(Dot11Elt, ID=221)
    max_iter = 100
    i = 0
    while elt and i < max_iter:
        i += 1
        info = elt.info if hasattr(elt, "info") else b""
        # WPS OUI = 00:50:F2:04
        if len(info) >= 4 and info[:4] == b"\x00\x50\xf2\x04":
            wps_data = info[4:]
            # Scan TLV attributes for UUID-E (type 0x1047)
            idx = 0
            while idx + 4 <= len(wps_data):
                attr_type = struct.unpack(">H", wps_data[idx:idx+2])[0]
                attr_len = struct.unpack(">H", wps_data[idx+2:idx+4])[0]
                if attr_type == 0x1047 and attr_len == 16 and idx + 4 + 16 <= len(wps_data):
                    return wps_data[idx+4:idx+4+16]
                # Validate attr_len doesn't exceed remaining buffer
                if idx + 4 + attr_len > len(wps_data):
                    break  # Malformed TLV — stop parsing
                idx += 4 + attr_len
        elt = elt.payload.getlayer(Dot11Elt, ID=221)
    return None


def beacon_element_hash(pkt) -> str:
    """
    SHA256 hash of ordered (IE_id, IE_length, IE_content) for all elements.
    Detects beacon content changes (firmware update, AP replacement, evil twin).
    """
    ie_data = []
    elt = pkt.getlayer(Dot11Elt)
    max_iter = 100
    i = 0
    while elt and i < max_iter:
        i += 1
        eid = elt.ID if hasattr(elt, "ID") else -1
        info = elt.info if hasattr(elt, "info") else b""
        ie_data.append(struct.pack("<BH", eid, len(info)) + info)
        elt = elt.payload.getlayer(Dot11Elt)

    if not ie_data:
        return ""
    combined = b"".join(ie_data)
    return hashlib.sha256(combined).hexdigest()
