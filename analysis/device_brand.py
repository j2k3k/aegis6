"""
Device Brand Fingerprinting for Aegis-6

This module classifies WiFi devices by brand/manufacturer using capability
fingerprints extracted from probe requests, even when MAC addresses are
randomized.

IMPORTANT: Brand association is best-effort and may be incorrect, especially
for devices using randomized MACs (which may not obey public OUIs) and rogue
devices that deliberately spoof vendor IEs or capability fields. Confidence
scores reflect statistical likelihood, not certainty. Always treat brand
classifications as advisory, not authoritative.

The classification uses a multi-signal Bayesian approach:
  1. Vendor-Specific IE OUI matching (highest confidence 0.8-0.95)
     - Extracts OUI from Tag 221 Vendor-Specific IEs
     - Maps to known manufacturers (Apple, Qualcomm, Samsung, Intel, etc.)
  2. HT/VHT/HE capability pattern matching (confidence 0.5-0.7)
     - Distinctive capability byte patterns identify chipsets
  3. OUI-based vendor name matching (confidence 0.4-0.6)
     - Uses MAC OUI to infer broad vendor categories
  4. Supported rates pattern matching (confidence 0.2-0.3)
     - Different chipsets advertise different rate sets

Confidence is updated using Bayesian product: 1.0 - prod(1 - ci for ci in signals).

Thread-safe: uses state.lock for all state updates.
"""

from __future__ import annotations

import logging
from typing import Optional, Tuple, Dict, Any
import threading

from models import MACFingerprint
from state import state
import config

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════
#  Vendor IE OUI → Brand Mappings
# ═══════════════════════════════════════════════════════════════════

VENDOR_IE_BRANDS = {
    # Apple Inc.
    b'\x00\x17\xf2': 'Apple',
    b'\x00\x0a\xf5': 'Apple',

    # Microsoft
    b'\x00\x50\xf2': 'Microsoft',

    # Samsung
    b'\x00\x0c\x43': 'Samsung',

    # Qualcomm Atheros
    b'\x00\x03\x7f': 'Qualcomm',

    # Broadcom
    b'\x00\x10\x18': 'Broadcom',

    # Intel
    b'\x00\x03\x47': 'Intel',
    b'\x8c\xfd\xf0': 'Intel',

    # Realtek
    b'\x00\xe0\x4c': 'Realtek',

    # MediaTek
    b'\x00\x0c\xe7': 'MediaTek',

    # Ralink (note: 00:0C:43 overlaps Samsung, handled carefully)
    # b'\x00\x0c\x43': 'Ralink',  # Skip to avoid collision

    # Wi-Fi Alliance / WFA
    b'\x50\x6f\x9a': 'WFA',

    # Epigram (Broadcom legacy)
    b'\x00\x90\x4c': 'Broadcom',
}


# ═══════════════════════════════════════════════════════════════════
#  HT/VHT/HE Capability Signatures → Chipsets
# ═══════════════════════════════════════════════════════════════════

CAPABILITY_SIGNATURES = {
    # HT Capabilities (first 2 bytes: HT Cap Info)
    # Format: (bytes_start:bytes_end) -> chipset
    'ht_caps': {
        # Apple M-series (iPhone, iPad, Mac)
        # Characteristic: LDPC, 40MHz channels, short GI, RxSTBC, etc.
        b'\x19\x6f': 'Apple Silicon',
        b'\x19\x63': 'Apple Silicon',

        # Qualcomm (Snapdragon)
        # Characteristic: selective capability support
        b'\x01\xef': 'Qualcomm',
        b'\x01\x6e': 'Qualcomm',

        # Intel AX200/AX210
        b'\x09\xef': 'Intel',

        # Broadcom
        b'\x00\x6e': 'Broadcom',
        b'\x00\x6f': 'Broadcom',
    },

    # VHT Capabilities (first 4 bytes: VHT Cap Info)
    'vht_caps': {
        # Characteristic VHT patterns will be added as needed
        # For now, use as tiebreaker only
    },

    # HE capability hash patterns (SHA256 of capability bits)
    'he_caps': {
        # Will match against precomputed he_mac_cap_hash and he_phy_cap_hash
        # These are high-confidence indicators of device family
    },
}


# ═══════════════════════════════════════════════════════════════════
#  Chipset → Consumer Brand Families
# ═══════════════════════════════════════════════════════════════════

BRAND_FAMILIES = {
    'Apple Silicon': ['Apple'],
    'Qualcomm': ['Samsung', 'OnePlus', 'Xiaomi', 'Google Pixel', 'Amazon'],
    'MediaTek': ['Budget Android', 'Smart TV', 'IoT Device'],
    'Intel': ['Windows Laptop', 'Linux Laptop'],
    'Broadcom': ['Apple', 'Samsung', 'Raspberry Pi', 'IoT Device'],
    'Realtek': ['IoT Device', 'USB Adapter', 'Budget Android'],
}


# ═══════════════════════════════════════════════════════════════════
#  Supported Rates Pattern Signatures (optional refinement)
# ═══════════════════════════════════════════════════════════════════

RATES_SIGNATURES: dict[tuple[int, ...], str] = {
    # Common 802.11b/g rate sets vary by chipset
    # Format: (rates_tuple) -> chipset_hint
    # Note: rates are in units of 500 kbps, with MSB set for BSS Basic Rate Set
    # This is a lower-confidence signal, mainly for tiebreaking
}


# ═══════════════════════════════════════════════════════════════════
#  Classification Logic
# ═══════════════════════════════════════════════════════════════════

def classify_brand(
    fingerprint: MACFingerprint,
    vendor_name: str = "",
    ie_types: list | None = None,
) -> Dict[str, Any]:
    """
    Classify WiFi device brand/manufacturer using capability fingerprints.

    Args:
        fingerprint: MACFingerprint object with extracted capabilities
        vendor_name: OUI vendor name (from OUI lookup), optional
        ie_types: List of IE type IDs present in frame, optional

    Returns:
        {
            "brand": str or None,              # "Apple", "Samsung", etc.
            "brand_confidence": float,         # 0.0 to 1.0
            "chipset": str or None,            # "Qualcomm", "Intel", etc.
            "signals": list[str],              # Contributing signals for debug
        }
    """
    if ie_types is None:
        ie_types = []

    signals = []
    signal_confidences = []

    # ─────────────────────────────────────────────────────────────
    # Signal 1: Vendor-Specific IE OUI (highest confidence)
    # ─────────────────────────────────────────────────────────────
    brand_from_ie = None
    chipset_from_ie = None

    if fingerprint.vendor_ies:
        for oui_bytes, data_bytes in fingerprint.vendor_ies:
            if oui_bytes in VENDOR_IE_BRANDS:
                brand_from_ie = VENDOR_IE_BRANDS[oui_bytes]
                confidence = 0.95  # Very high: vendor IE is definitive
                signals.append(f"Vendor IE OUI {oui_bytes.hex()}: {brand_from_ie}")
                signal_confidences.append(confidence)
                break  # Use first match

    # ─────────────────────────────────────────────────────────────
    # Signal 2: HT Capabilities pattern match
    # ─────────────────────────────────────────────────────────────
    chipset_from_ht = None

    if fingerprint.ht_capabilities and len(fingerprint.ht_capabilities) >= 2:
        ht_info = fingerprint.ht_capabilities[:2]
        if ht_info in CAPABILITY_SIGNATURES['ht_caps']:
            chipset_from_ht = CAPABILITY_SIGNATURES['ht_caps'][ht_info]
            confidence = 0.65
            signals.append(f"HT Caps {ht_info.hex()}: {chipset_from_ht}")
            signal_confidences.append(confidence)

    # ─────────────────────────────────────────────────────────────
    # Signal 3: VHT Capabilities pattern match
    # ─────────────────────────────────────────────────────────────
    chipset_from_vht = None

    if fingerprint.vht_capabilities and len(fingerprint.vht_capabilities) >= 4:
        vht_info = fingerprint.vht_capabilities[:4]
        if vht_info in CAPABILITY_SIGNATURES.get('vht_caps', {}):
            chipset_from_vht = CAPABILITY_SIGNATURES['vht_caps'][vht_info]
            confidence = 0.55
            signals.append(f"VHT Caps {vht_info.hex()}: {chipset_from_vht}")
            signal_confidences.append(confidence)

    # ─────────────────────────────────────────────────────────────
    # Signal 4: HE Capability hashes (high confidence)
    # ─────────────────────────────────────────────────────────────
    chipset_from_he = None

    if fingerprint.he_mac_cap_hash or fingerprint.he_phy_cap_hash:
        # HE hashes are used as a refinement signal.
        # Future: build a pre-computed HE signature database.
        # For now, if both hashes are present, it's a high-confidence device.
        if fingerprint.he_mac_cap_hash and fingerprint.he_phy_cap_hash:
            signals.append(
                f"HE Caps hash: MAC {fingerprint.he_mac_cap_hash[:8]}... "
                f"PHY {fingerprint.he_phy_cap_hash[:8]}..."
            )
            # HE presence alone doesn't determine brand, but indicates WiFi 6+
            # Add low-confidence signal just for completeness
            signal_confidences.append(0.3)

    # ─────────────────────────────────────────────────────────────
    # Signal 5: Vendor name keyword matching (OUI lookup)
    # ─────────────────────────────────────────────────────────────
    brand_from_vendor_name = None

    if vendor_name:
        vendor_lower = vendor_name.lower()
        for keyword in ['apple', 'samsung', 'qualcomm', 'intel', 'broadcom', 'realtek', 'mediatek']:
            if keyword in vendor_lower:
                # Map keyword to brand
                brand_map = {
                    'apple': 'Apple',
                    'samsung': 'Samsung',
                    'qualcomm': 'Qualcomm',
                    'intel': 'Intel',
                    'broadcom': 'Broadcom',
                    'realtek': 'Realtek',
                    'mediatek': 'MediaTek',
                }
                brand_from_vendor_name = brand_map.get(keyword)
                if brand_from_vendor_name:
                    confidence = 0.5  # Medium confidence: OUI lookup is fallback
                    signals.append(f"Vendor name contains '{keyword}'")
                    signal_confidences.append(confidence)
                break

    # ─────────────────────────────────────────────────────────────
    # Signal 6: Supported rates pattern (lowest confidence, tiebreaker)
    # ─────────────────────────────────────────────────────────────

    if fingerprint.supported_rates:
        # Different chipsets advertise different rate sets
        # For now, this is a placeholder for future refinement
        # (varies by device implementation, less reliable)
        pass

    # ─────────────────────────────────────────────────────────────
    # Aggregate signals using Bayesian confidence update
    # ─────────────────────────────────────────────────────────────

    final_brand = brand_from_ie or brand_from_vendor_name
    final_chipset = chipset_from_ht or chipset_from_vht or chipset_from_he

    # Bayesian confidence: 1.0 - prod(1.0 - ci)
    if signal_confidences:
        final_confidence = 1.0 - _product(1.0 - c for c in signal_confidences)
    else:
        final_confidence = 0.0

    return {
        "brand": final_brand,
        "brand_confidence": final_confidence,
        "chipset": final_chipset,
        "signals": signals,
    }


def classify_and_store(
    mac: str,
    fingerprint: MACFingerprint,
    vendor_name: str = "",
    ie_types: list | None = None,
) -> Dict[str, Any]:
    """
    Classify device brand and store result in state cache (thread-safe).

    Args:
        mac: MAC address (key in cache)
        fingerprint: MACFingerprint object
        vendor_name: OUI vendor name, optional
        ie_types: List of IE type IDs, optional

    Returns:
        Classification result dict (same as classify_brand)
    """
    if not config.CONFIG.get("brand_classification_enabled", True):
        return {
            "brand": None,
            "brand_confidence": 0.0,
            "chipset": None,
            "signals": ["Brand classification disabled in config"],
        }

    result = classify_brand(fingerprint, vendor_name, ie_types)

    # Store result in state under lock
    with state.lock:
        state.device_brands[mac] = result

    if result["brand"] or result["chipset"]:
        logger.debug(
            f"Device {mac}: brand={result['brand']}, "
            f"chipset={result['chipset']}, "
            f"confidence={result['brand_confidence']:.2f}"
        )

    return result


def get_device_brand(mac: str) -> Dict[str, Any] | None:
    """
    Retrieve cached brand classification for a MAC address.

    Returns None if no cached result.  Dict reads are atomic in CPython so
    no lock is needed for the lookup (writers hold state.lock).
    """
    return state.device_brands.get(mac)


# ═══════════════════════════════════════════════════════════════════
#  Utilities
# ═══════════════════════════════════════════════════════════════════

def _product(iterable):
    """Compute product of an iterable (for Bayesian confidence)."""
    result = 1.0
    for x in iterable:
        result *= x
    return result


def init_device_brands_cache():
    """Initialize device_brands dict in state (call once at startup).
    Must be called before any classify_and_store or get_device_brand calls."""
    if not hasattr(state, 'device_brands'):
        state.device_brands = {}
        logger.info("Initialized device_brands cache")
