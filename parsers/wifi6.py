"""WiFi 6 (802.11ax / HE) parsing functions extracted from analysis.py."""

import struct
import logging
import time
import hashlib
from typing import Optional, Dict, Generator

from scapy.layers.dot11 import Dot11Elt

from state import state

logger = logging.getLogger(__name__)


# ── Radiotap field tables (module-level constants, not rebuilt per call) ──

# Field sizes in bytes per radiotap bit index
# See https://www.radiotap.org/fields/defined
_RT_FIELD_SIZES = {
    0: 8,   # TSFT (u64)
    1: 1,   # Flags (u8)
    2: 1,   # Rate (u8)
    3: 4,   # Channel (u16 freq + u16 flags)
    4: 2,   # FHSS (u8 + u8)
    5: 1,   # Antenna signal (s8)
    6: 1,   # Antenna noise (s8)
    7: 2,   # Lock quality (u16)
    8: 2,   # TX attenuation (u16)
    9: 2,   # dB TX attenuation (u16)
    10: 1,  # dBm TX power (s8)
    11: 1,  # Antenna (u8)
    12: 1,  # dB antenna signal (u8)
    13: 1,  # dB antenna noise (u8)
    14: 2,  # RX flags (u16)
    18: 3,  # MCS (u8 known + u8 flags + u8 mcs)
    19: 8,  # A-MPDU status (u32 ref + u16 flags + u8 CRC + u8 reserved)
    20: 12, # VHT
    21: 12, # Timestamp (u64 + u16 accuracy + u8 unit + u8 flags)
    23: 12, # HE information (6 x u16)
    24: 6,  # HE-MU information
    25: 12, # HE-MU per-user
}

# Alignment requirements per field (omitted = 1-byte aligned)
_RT_FIELD_ALIGN = {
    0: 8, 3: 2, 7: 2, 8: 2, 9: 2, 14: 2,
    19: 4, 20: 2, 21: 8, 23: 2, 24: 2,
}


# ── Shared IE extension iterator ─────────────────────────────────────────

def _iter_ext_ies(pkt) -> Generator:
    """Yield (extension_id, info_bytes) for each Element ID 255 IE in pkt.

    Eliminates the duplicated getlayer/while/payload walk across all HE parsers.
    """
    elt = pkt.getlayer(Dot11Elt, ID=255)
    max_iter = 100
    i = 0
    while elt and i < max_iter:
        i += 1
        if hasattr(elt, "info") and len(elt.info) > 0:
            yield elt.info[0], elt.info
        elt = elt.payload.getlayer(Dot11Elt, ID=255)


# ── HE Capability / Operation / TWT parsers ──────────────────────────────

def parse_he_capabilities(pkt) -> bool:
    """Check for HE Capabilities IE (Extension 35)."""
    for ext_id, _ in _iter_ext_ies(pkt):
        if ext_id == 35:
            return True
    return False


def parse_he_operation(pkt) -> Dict[str, any]:
    """Parse HE Operation IE (Extension 36). Returns empty dict if not found."""
    for ext_id, info in _iter_ext_ies(pkt):
        if ext_id == 36 and len(info) >= 7:
            params = info[1]
            return {
                "default_pe_duration": params & 0x07,
                "twt_required": bool(params & 0x08),
                "bss_color": (info[4] & 0x3F) if len(info) > 4 else 0,
            }
    return {}


def parse_twt_info(pkt) -> Optional[dict]:
    """Parse TWT (Target Wake Time) element if present."""
    for ext_id, info in _iter_ext_ies(pkt):
        if ext_id == 39 and len(info) >= 3:
            ctrl = info[1]
            return {
                "ndp_paging": bool(ctrl & 0x01),
                "responder_pm": bool(ctrl & 0x02),
                "negotiation_type": (ctrl >> 2) & 0x03,
                "info_length": len(info) - 2,
            }
    return None


def check_twt_anomaly(twt_info: Optional[dict]) -> bool:
    """Flag suspicious TWT configurations."""
    if not twt_info:
        return False
    return twt_info.get("negotiation_type", 0) == 3


def track_bss_color(bssid: str, color: int):
    """Track BSS color assignments; collisions may indicate spoofing."""
    if color == 0:
        return
    collision_bssids = None
    with state.lock:
        state.bss_colors[color].add(bssid)
        if len(state.bss_colors[color]) > 1:
            collision_bssids = set(state.bss_colors[color])

    # Emit alerts OUTSIDE the lock to avoid deadlock (emit_alert acquires state.lock)
    if collision_bssids:
        # Skip if all colliding BSSIDs are authorized infrastructure or siblings
        from analysis import is_authorized_or_mesh_sibling
        if all(is_authorized_or_mesh_sibling(b) for b in collision_bssids):
            return
        for b in collision_bssids:
            state.emit_alert(
                "BSS_COLOR_COLLISION", b, "MEDIUM",
                f"Color {color} shared by {collision_bssids}",
                cooldown=120.0,
            )


def parse_he_capabilities_full(pkt) -> dict:
    """
    Parse HE Capabilities IE (Extension 35) into full MAC capability bits
    (6 bytes) + PHY capability bits (11 bytes) + MCS/NSS set.
    Returns empty dict if HE IE not found.
    """
    for ext_id, info in _iter_ext_ies(pkt):
        if ext_id != 35:
            continue
        info = info[1:]  # skip extension ID byte
        result = {}

        # HE MAC Capabilities (6 bytes = 48 bits)
        if len(info) >= 6:
            mac_bytes = info[:6]
            mac_val = int.from_bytes(mac_bytes, 'little')
            result["mac_cap_raw"] = mac_bytes.hex()
            result["twt_req"] = bool(mac_val & (1 << 1))
            result["twt_resp"] = bool(mac_val & (1 << 2))
            result["fragmentation_level"] = (mac_val >> 3) & 0x03
            result["max_msdu_fragments"] = (mac_val >> 5) & 0x07
            result["trigger_frame_mac_padding"] = (mac_val >> 8) & 0x03
            result["multi_tid_agg_rx"] = (mac_val >> 10) & 0x07
            result["broadcast_twt"] = bool(mac_val & (1 << 16))
            result["ofdma_ra"] = bool(mac_val & (1 << 18))
            result["amsdu_frag"] = bool(mac_val & (1 << 19))
            result["bsr_support"] = bool(mac_val & (1 << 22))
            result["om_control"] = bool(mac_val & (1 << 28))
            result["mac_cap_hash"] = hashlib.sha256(mac_bytes).hexdigest()[:16]

        # HE PHY Capabilities (11 bytes = 88 bits)
        if len(info) >= 17:
            phy_bytes = info[6:17]
            phy_val = int.from_bytes(phy_bytes, 'little')
            result["phy_cap_raw"] = phy_bytes.hex()
            result["chan_width_set"] = phy_val & 0x7F
            result["preamble_puncturing"] = (phy_val >> 7) & 0x0F
            result["device_class"] = (phy_val >> 11) & 0x01
            result["ldpc_coding"] = bool(phy_val & (1 << 12))
            result["stbc_tx_leq_80"] = bool(phy_val & (1 << 14))
            result["stbc_rx_leq_80"] = bool(phy_val & (1 << 15))
            result["doppler_tx"] = bool(phy_val & (1 << 16))
            result["doppler_rx"] = bool(phy_val & (1 << 17))
            result["su_beamformer"] = bool(phy_val & (1 << 22))
            result["su_beamformee"] = bool(phy_val & (1 << 23))
            result["mu_beamformer"] = bool(phy_val & (1 << 24))
            result["max_nsts"] = (phy_val >> 30) & 0x07
            result["phy_cap_hash"] = hashlib.sha256(phy_bytes).hexdigest()[:16]

        # MCS/NSS Set (variable length, after PHY caps)
        if len(info) >= 21:
            mcs_bytes = info[17:]
            result["mcs_nss_raw"] = mcs_bytes[:4].hex()
            if len(mcs_bytes) >= 4:
                rx_mcs = struct.unpack("<H", mcs_bytes[0:2])[0]
                tx_mcs = struct.unpack("<H", mcs_bytes[2:4])[0]
                result["rx_mcs_map"] = rx_mcs
                result["tx_mcs_map"] = tx_mcs

        return result

    return {}


# ── Radiotap HE parser ───────────────────────────────────────────────────

def parse_radiotap_he(pkt) -> dict:
    """
    Extract per-frame WiFi 6 PHY metadata from radiotap HE headers.
    Uses proper radiotap field walking (IEEE 802.11 radiotap standard).
    """
    result = {}

    # Prefer scapy's parsed layer if available
    try:
        he_layer = pkt.getlayer('RadioTapExtHE')
        if he_layer:
            result["bss_color"] = getattr(he_layer, 'BSS_Color', 0)
            result["mcs_index"] = getattr(he_layer, 'data_MCS', -1)
            result["bandwidth"] = getattr(he_layer, 'data_BW_RU', -1)
            result["gi"] = getattr(he_layer, 'GI', -1)
            result["nsts"] = getattr(he_layer, 'NSTS', 0)
            result["coding"] = getattr(he_layer, 'coding', -1)
            return result
    except Exception as e:
        logger.debug(f"HE layer parsing failed: {e}")

    # Fallback: walk raw radiotap fields to find HE information (field 23)
    try:
        raw = bytes(pkt)
        if len(raw) < 8:
            return result

        rt_len = struct.unpack("<H", raw[2:4])[0]
        if rt_len < 8 or rt_len > len(raw):
            return result

        # Walk present bitmask chain
        offset = 4
        present_words = []
        while offset + 4 <= rt_len:
            word = struct.unpack("<I", raw[offset:offset + 4])[0]
            present_words.append(word)
            offset += 4
            if not (word & (1 << 31)):
                break

        if not present_words or not (present_words[0] & (1 << 23)):
            return result  # HE field (bit 23) not present

        # Walk bits 0-22 of first present word to reach HE offset
        present = present_words[0]
        for bit in range(23):
            if not (present & (1 << bit)):
                continue
            align = _RT_FIELD_ALIGN.get(bit, 1)
            if align > 1:
                offset = (offset + align - 1) & ~(align - 1)
            size = _RT_FIELD_SIZES.get(bit, 0)
            if size == 0:
                return result  # unknown field — can't walk past it
            offset += size

        # Apply HE alignment (2-byte)
        offset = (offset + 1) & ~1

        if offset + 12 > rt_len:
            return result

        # Parse HE information field: 6 x u16 (data1..data6)
        _, _, data3, _, data5, data6 = struct.unpack("<6H", raw[offset:offset + 12])

        bss_color = data3 & 0x3F
        if bss_color:
            result["bss_color"] = bss_color
        result["mcs_index"] = (data3 >> 8) & 0x0F
        result["bandwidth"] = data5 & 0x0F
        result["gi"] = (data5 >> 4) & 0x03
        result["coding"] = (data5 >> 6) & 0x01
        result["nsts"] = data6 & 0x0F

    except Exception as e:
        logger.debug(f"Radiotap HE field walk failed: {e}")

    return result


# ── Trigger frame parser ─────────────────────────────────────────────────

def parse_trigger_frame(pkt) -> dict:
    """
    Parse WiFi 6 Trigger frames (Control frame, subtype 2).
    Extracts trigger type, per-user RU allocations, and client count.
    """
    result = {}
    try:
        raw = bytes(pkt)
        if len(raw) < 24:
            return result

        # Common Info field starts at byte 16
        common_start = 16
        if len(raw) > common_start:
            trigger_type = raw[common_start] & 0x0F
            trigger_names = {
                0: "Basic", 1: "BFRP", 2: "MU-BAR",
                3: "MU-RTS", 4: "BSRP", 5: "GCR-MU-BAR",
                6: "BQRP", 7: "NFRP",
            }
            result["trigger_type"] = trigger_type
            result["trigger_name"] = trigger_names.get(trigger_type, f"Unknown({trigger_type})")

            if len(raw) > common_start + 1:
                ul_length = ((raw[common_start] >> 4) | (raw[common_start + 1] << 4)) & 0xFFF
                result["ul_length"] = ul_length

        # User Info fields (5 bytes each) after Common Info (8 bytes)
        users = []
        idx = common_start + 8
        while idx + 5 <= len(raw) and len(users) < 64:
            user_word = int.from_bytes(raw[idx:idx + 5], 'little')
            aid12 = user_word & 0xFFF
            if aid12 == 0xFFF:
                break
            users.append({
                "aid12": aid12,
                "ru_allocation": (user_word >> 12) & 0xFF,
                "coding": "LDPC" if (user_word >> 20) & 0x01 else "BCC",
                "mcs": (user_word >> 21) & 0x0F,
                "target_rssi": (user_word >> 25) & 0x7F,
            })
            idx += 5

        result["user_count"] = len(users)
        result["users"] = users[:16]

    except Exception as e:
        logger.debug(f"Trigger frame parse error: {e}")

    return result


def track_trigger_patterns(bssid: str, trigger_info: dict):
    """Store trigger frame scheduling patterns per AP for vendor fingerprinting."""
    if not trigger_info:
        return
    with state.lock:
        stats = state.trigger_frame_stats[bssid]
        stats.append({
            "timestamp": time.time(),
            "trigger_type": trigger_info.get("trigger_type", -1),
            "user_count": trigger_info.get("user_count", 0),
        })
        # Cap at 200 entries
        if len(stats) > 200:
            state.trigger_frame_stats[bssid] = stats[-200:]
