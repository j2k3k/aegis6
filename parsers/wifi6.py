"""WiFi 6 (802.11ax / HE) parsing functions extracted from analysis.py."""

import struct
import logging
import time
import hashlib
from typing import Optional, Dict
from collections import deque

from scapy.layers.dot11 import Dot11Elt

from state import state
from config import CONFIG

logger = logging.getLogger("aegis6.parsers.wifi6")


def parse_he_capabilities(pkt) -> bool:
    """Check for HE Capabilities IE (Element ID 255, Extension 35)."""
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 0:
            if elt.info[0] == 35:
                return True
        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return False


def parse_he_operation(pkt) -> Dict[str, any]:
    """Parse HE Operation IE (Extension 36). Returns empty dict if not found."""
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 1:
            if elt.info[0] == 36 and len(elt.info) >= 7:
                params = elt.info[1]
                return {
                    "default_pe_duration": params & 0x07,
                    "twt_required": bool(params & 0x08),
                    "bss_color": (elt.info[4] & 0x3F) if len(elt.info) > 4 else 0,
                }
        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return {}


def parse_twt_info(pkt) -> Optional[dict]:
    """Parse TWT (Target Wake Time) element if present."""
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 0:
            if elt.info[0] == 39 and len(elt.info) >= 3:  # TWT extension
                ctrl = elt.info[1]
                return {
                    "ndp_paging": bool(ctrl & 0x01),
                    "responder_pm": bool(ctrl & 0x02),
                    "negotiation_type": (ctrl >> 2) & 0x03,
                    "info_length": len(elt.info) - 2,
                }
        elt = elt.payload.getlayer(Dot11Elt, ID=255)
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
            collision_bssids = set(state.bss_colors[color])  # snapshot

    # Emit alerts OUTSIDE the lock to avoid deadlock (emit_alert acquires state.lock)
    if collision_bssids:
        for b in collision_bssids:
            state.emit_alert(
                "BSS_COLOR_COLLISION", b, "MEDIUM",
                f"Color {color} shared by {collision_bssids}",
                cooldown=120.0,
            )


def parse_he_capabilities_full(pkt) -> dict:
    """
    Parse HE Capabilities IE (Element ID 255, Extension 35) into full
    MAC capability bits (6 bytes) + PHY capability bits (11 bytes) +
    MCS/NSS set. Returns empty dict if HE IE not found.
    """
    elt = pkt.getlayer(Dot11Elt, ID=255)
    while elt:
        if hasattr(elt, "info") and len(elt.info) > 0 and elt.info[0] == 35:
            info = elt.info[1:]  # skip extension ID byte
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
                # Decode Rx/Tx MCS map for spatial streams
                if len(mcs_bytes) >= 4:
                    rx_mcs = struct.unpack("<H", mcs_bytes[0:2])[0]
                    tx_mcs = struct.unpack("<H", mcs_bytes[2:4])[0]
                    result["rx_mcs_map"] = rx_mcs
                    result["tx_mcs_map"] = tx_mcs

            return result

        elt = elt.payload.getlayer(Dot11Elt, ID=255)
    return {}


def parse_radiotap_he(pkt) -> dict:
    """
    Extract per-frame WiFi 6 PHY metadata from radiotap HE headers.
    Works on data frames (not just beacons) for per-frame device profiling.
    """
    result = {}

    # Try scapy's parsed radiotap HE fields
    try:
        if hasattr(pkt, 'RadiotapHE') or pkt.haslayer('RadioTapExtHE'):
            he_layer = pkt['RadioTapExtHE'] if pkt.haslayer('RadioTapExtHE') else None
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

    # Fallback: parse raw radiotap bytes for HE information field
    # Radiotap HE field ID = 23 in the present flags
    try:
        raw = bytes(pkt)
        if len(raw) < 8:
            return result

        # Radiotap header length
        rt_len = struct.unpack("<H", raw[2:4])[0]
        if rt_len < 12 or rt_len > len(raw):
            return result

        # Scan radiotap fields for HE data (field ID 23)
        # Look for data3 which contains BSS color at bits 0-5
        # This is a simplified parser — full radiotap HE parsing is complex
        # We try to find the HE info field by looking for known patterns
        # after the standard radiotap header fields
        present = struct.unpack("<I", raw[4:8])[0]
        he_present = bool(present & (1 << 23))  # bit 23 = HE information

        if he_present and rt_len >= 24:
            # Attempt to extract BSS color from HE data3 field
            # data3 bits 0-5 = BSS color
            # This offset varies based on which fields are present before it
            # so we scan for a reasonable range
            for offset in range(8, min(rt_len - 2, 64), 2):
                potential_color = raw[offset] & 0x3F
                if 1 <= potential_color <= 63:
                    result["bss_color"] = potential_color
                    break
    except Exception as e:
        logger.debug(f"Radiotap HE parsing failed: {e}")

    return result


def parse_trigger_frame(pkt) -> dict:
    """
    Parse WiFi 6 Trigger frames (Control frame, subtype 2).
    Extracts trigger type, per-user RU allocations, and client count.
    Trigger frames are broadcast, unencrypted — rich source of AP intel.
    """
    result = {}
    try:
        raw = bytes(pkt)
        # Trigger frame: FC (2) + Duration (2) + RA (6) + TA (6) = 16 byte header
        # Then: Common Info (variable) + User Info List
        if len(raw) < 24:
            return result

        # Common Info field starts at byte 16
        # Trigger Type is bits 0-3 of the first byte of Common Info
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

            # UL Length (bits 4-15 of common info bytes 0-1)
            if len(raw) > common_start + 1:
                ul_length = ((raw[common_start] >> 4) | (raw[common_start + 1] << 4)) & 0xFFF
                result["ul_length"] = ul_length

        # User Info fields start after Common Info (typically byte 24+)
        # Each User Info field is 5 bytes:
        #   AID12 (bits 0-11), RU Allocation (bits 12-19),
        #   Coding Type (bit 20), MCS (bits 21-24), etc.
        user_info_start = common_start + 8  # Common Info is typically 8 bytes
        users = []
        idx = user_info_start
        while idx + 5 <= len(raw):
            # User Info field is 5 bytes (40 bits). Read all 5 bytes.
            user_bytes = raw[idx:idx+5]
            user_word = int.from_bytes(user_bytes, 'little')
            aid12 = user_word & 0xFFF
            if aid12 == 0xFFF:  # Padding/end marker
                break
            ru_alloc = (user_word >> 12) & 0xFF
            coding = (user_word >> 20) & 0x01
            mcs = (user_word >> 21) & 0x0F
            target_rssi = (user_word >> 25) & 0x7F  # 7-bit target RSSI (byte 5)
            users.append({
                "aid12": aid12,
                "ru_allocation": ru_alloc,
                "coding": "LDPC" if coding else "BCC",
                "mcs": mcs,
                "target_rssi": target_rssi,
            })
            idx += 5
            if len(users) >= 64:  # safety cap
                break

        result["user_count"] = len(users)
        result["users"] = users[:16]  # cap stored detail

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
