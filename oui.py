"""
Aegis-6 OUI / Vendor Lookup + Custom Tags + Statistics

Device classification logic lives in device_classifier.py.
All classification symbols are re-exported here for backward compatibility
so existing `from oui import classify_device` still works.
"""

import os
import json
import logging
from typing import Any
from config import CONFIG
from state import state

# Re-export classification API (backward compat)
from device_classifier import (  # noqa: F401
    DEVICE_CLASSES,
    VENDOR_CLASS_RULES,
    OUI_CLASS_OVERRIDES,
    VENDOR_RISK_SCORES,
    DEVICE_SUBTYPES,
    NAME_SUBTYPE_RULES,
    classify_by_name,
    is_randomized_mac,
    classify_device as _classify_device_raw,
)

logger = logging.getLogger(__name__)



# ═══════════════════════════════════════════════════════════════════
#  Custom OUI Tags (operator-defined, persisted to JSON)
# ═══════════════════════════════════════════════════════════════════

_CUSTOM_TAGS_PATH = None  # Set on init
_custom_oui_tags = {}     # OUI prefix → {"tag": "trusted"|"suspicious"|"banned", "note": "..."}


def _get_tags_path():
    global _CUSTOM_TAGS_PATH
    if _CUSTOM_TAGS_PATH is None:
        data_dir = CONFIG.get("data_dir", "data")
        _CUSTOM_TAGS_PATH = os.path.join(data_dir, "oui_tags.json")
    return _CUSTOM_TAGS_PATH


def load_custom_oui_tags():
    """Load operator-defined OUI tags from disk."""
    global _custom_oui_tags
    path = _get_tags_path()
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                _custom_oui_tags = json.load(f)
            logger.debug(f"Loaded {len(_custom_oui_tags)} custom OUI tags")
        except Exception as e:
            logger.warning(f"Failed to load OUI tags: {e}")
            _custom_oui_tags = {}


def save_custom_oui_tags():
    """Persist custom OUI tags to disk."""
    path = _get_tags_path()
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            json.dump(_custom_oui_tags, f, indent=2)
    except Exception as e:
        logger.warning(f"Failed to save OUI tags: {e}")


def set_oui_tag(oui_prefix: str, tag: str, note: str = ""):
    """Tag an OUI prefix as trusted/suspicious/banned."""
    oui = oui_prefix.upper()[:8]
    if tag not in ("trusted", "suspicious", "banned"):
        raise ValueError(f"Invalid tag: {tag}. Must be trusted/suspicious/banned")
    _custom_oui_tags[oui] = {"tag": tag, "note": note}
    save_custom_oui_tags()


def remove_oui_tag(oui_prefix: str):
    """Remove a custom tag from an OUI prefix."""
    oui = oui_prefix.upper()[:8]
    if oui in _custom_oui_tags:
        del _custom_oui_tags[oui]
        save_custom_oui_tags()


def get_oui_tag(oui_prefix: str) -> dict:
    """Get custom tag for an OUI prefix. Returns {} if untagged."""
    result = _custom_oui_tags.get(oui_prefix.upper()[:8], {})
    return result if isinstance(result, dict) else {}


def get_all_oui_tags() -> dict:
    """Return all custom OUI tags."""
    return dict(_custom_oui_tags)


# ═══════════════════════════════════════════════════════════════════
#  Core OUI Functions
# ═══════════════════════════════════════════════════════════════════

def load_oui_database():
    """Load IEEE OUI database from oui.txt."""
    path = CONFIG.get("oui_path")
    if not path or not os.path.exists(path):
        logger.warning(f"OUI file not found: {path} — vendor lookup disabled")
        return

    count = 0
    parsed = {}
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                if "(hex)" in line:
                    parts = line.split("(hex)")
                    if len(parts) == 2:
                        oui = parts[0].strip().replace("-", ":").upper()
                        vendor = parts[1].strip()
                        parsed[oui] = vendor
                        count += 1
        # Batch-update under lock so concurrent readers see a consistent view
        with state.lock:
            state.oui_db.update(parsed)
        logger.debug(f"Loaded {count} OUI entries")

        # Load custom tags after OUI DB
        load_custom_oui_tags()
    except Exception as e:
        logger.error(f"Failed to load OUI database: {e}")


def get_vendor(mac: str) -> str:
    """Look up vendor from MAC address."""
    if not mac:
        return "Unknown"
    prefix = mac.upper()[:8]
    return state.oui_db.get(prefix, "Unknown")


def resolve_vendor(dev_vendor: str, bssid: str) -> str:
    """Resolve a display-ready vendor string.

    Falls back to OUI lookup when dev_vendor is empty or 'Unknown'.
    Returns '' if no vendor can be determined (never returns 'Unknown').
    """
    v = dev_vendor or ""
    if not v or v == "Unknown":
        v = get_vendor(bssid)
    return v if v != "Unknown" else ""


# ═══════════════════════════════════════════════════════════════════
#  Device Classification (delegates to device_classifier.py)
# ═══════════════════════════════════════════════════════════════════

def classify_device(mac: str, vendor: str | None = None, dev=None) -> dict:
    """Classify a device — delegates to device_classifier with OUI bindings."""
    return _classify_device_raw(
        mac, vendor, dev,
        get_vendor_fn=get_vendor,
        get_oui_tag_fn=get_oui_tag,
    )


def get_oui_stats() -> dict:
    """
    Compute OUI/vendor statistics from all tracked devices.

    Returns:
      - vendor_distribution: [{vendor, count, device_class, oui_prefixes}]
      - class_distribution: {class: count}
      - tagged_ouis: [{prefix, vendor, tag, note}]
      - new_vendors: [{prefix, vendor, first_seen}] (seen in last 5 min)
      - total_devices: int
      - randomized_count: int
    """
    import time

    vendor_counts = {}     # vendor_name → {count, oui_set, device_class}
    class_counts: dict[str, Any] = {}      # device_class → count
    subtype_counts: dict[str, Any] = {}    # device_subtype → count
    new_vendors = []       # OUIs first seen recently
    total = 0
    randomized = 0
    now = time.time()

    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue
            total += 1
            vendor = getattr(dev, 'vendor', 'Unknown') or 'Unknown'
            prefix = bssid.upper()[:8]

            cls_info = classify_device(bssid, vendor, dev)
            dc = cls_info["device_class"]

            # Vendor distribution
            if vendor not in vendor_counts:
                vendor_counts[vendor] = {"count": 0, "oui_set": set(), "device_class": dc}
            vendor_counts[vendor]["count"] += 1
            vendor_counts[vendor]["oui_set"].add(prefix)

            # Class distribution
            class_counts[dc] = class_counts.get(dc, 0) + 1

            # Subtype distribution
            st = cls_info.get("device_subtype")
            if st:
                subtype_counts[st] = subtype_counts.get(st, 0) + 1

            # Randomized count
            if cls_info["is_randomized"]:
                randomized += 1

            # New vendor detection (first seen within 5 min)
            if hasattr(dev, 'first_seen') and now - dev.first_seen < 300:
                if vendor != "Unknown":
                    new_vendors.append({
                        "prefix": prefix,
                        "vendor": vendor,
                        "device_class": dc,
                        "device_subtype": st,
                        "first_seen": dev.first_seen,
                        "mac": bssid,
                    })

        # Also count BLE devices
        for mac, ble_dev in state.ble_devices.items():
            total += 1
            vendor = getattr(ble_dev, 'vendor', 'Unknown') or 'Unknown'
            prefix = mac.upper()[:8]

            cls_info = classify_device(mac, vendor, ble_dev)
            dc = cls_info["device_class"]

            if vendor not in vendor_counts:
                vendor_counts[vendor] = {"count": 0, "oui_set": set(), "device_class": dc}
            vendor_counts[vendor]["count"] += 1
            vendor_counts[vendor]["oui_set"].add(prefix)

            class_counts[dc] = class_counts.get(dc, 0) + 1

            st = cls_info.get("device_subtype")
            if st:
                subtype_counts[st] = subtype_counts.get(st, 0) + 1

            if cls_info["is_randomized"]:
                randomized += 1

    # Build sorted vendor distribution
    vendor_dist = sorted([
        {
            "vendor": v,
            "count": info["count"],
            "device_class": info["device_class"],
            "oui_prefixes": sorted(info["oui_set"]),
        }
        for v, info in vendor_counts.items()
    ], key=lambda x: x["count"], reverse=True)

    # Build tagged OUIs list
    with state.lock:
        tagged = [
            {
                "prefix": prefix,
                "vendor": state.oui_db.get(prefix, "Unknown"),
                "tag": tag_info["tag"],
                "note": tag_info.get("note", ""),
            }
            for prefix, tag_info in _custom_oui_tags.items()
        ]

    return {
        "vendor_distribution": vendor_dist[:50],  # Top 50
        "class_distribution": class_counts,
        "subtype_distribution": subtype_counts,
        "tagged_ouis": tagged,
        "new_vendors": new_vendors[:20],
        "total_devices": total,
        "randomized_count": randomized,
    }
