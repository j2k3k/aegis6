"""
Aegis-6 OUI / Vendor Lookup + MAC Randomization Detection + Device Classification

Sprint 1: OUI Classification Enhancement
- Device class taxonomy (AP, client, IoT, mobile, infrastructure, attack-tool, unknown)
- Manufacturer risk scoring
- OUI-based device type inference
- Custom OUI tagging (trusted/suspicious/banned)
"""

import os
import json
import logging
from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Device Class Taxonomy
# ═══════════════════════════════════════════════════════════════════

DEVICE_CLASSES = {
    "ap":             "Access Point",
    "client":         "Client Device",
    "mobile":         "Mobile Device",
    "iot":            "IoT Device",
    "infrastructure": "Network Infrastructure",
    "attack-tool":    "Attack Tool",
    "unknown":        "Unknown",
}

# ── Vendor → Device Class Mapping ──────────────────────────────
# Maps vendor name substrings (lowercase) to device class.
# Checked in order; first match wins.

VENDOR_CLASS_RULES = [
    # Attack tools (highest priority)
    ("hak5",           "attack-tool"),
    ("pwnagotchi",     "attack-tool"),
    ("o.mg",           "attack-tool"),

    # Network infrastructure
    ("cisco",          "infrastructure"),
    ("juniper",        "infrastructure"),
    ("arista",         "infrastructure"),
    ("fortinet",       "infrastructure"),
    ("palo alto",      "infrastructure"),
    ("meraki",         "infrastructure"),
    ("ruckus",         "infrastructure"),
    ("aruba",          "infrastructure"),
    ("mikrotik",       "infrastructure"),
    ("brocade",        "infrastructure"),
    ("netgear",        "infrastructure"),
    ("sonicwall",      "infrastructure"),
    ("watchguard",     "infrastructure"),

    # AP manufacturers
    ("ubiquiti",       "ap"),
    ("unifi",          "ap"),
    ("tp-link",        "ap"),
    ("d-link",         "ap"),
    ("linksys",        "ap"),
    ("asus",           "ap"),
    ("belkin",         "ap"),
    ("zyxel",          "ap"),
    ("engenius",       "ap"),
    ("cambium",        "ap"),
    ("extreme",        "ap"),

    # Mobile devices
    ("apple",          "mobile"),
    ("samsung electr", "mobile"),
    ("google",         "mobile"),
    ("oneplus",        "mobile"),
    ("xiaomi commun",  "mobile"),
    ("huawei",         "mobile"),
    ("oppo",           "mobile"),
    ("vivo mobile",    "mobile"),
    ("motorola",       "mobile"),
    ("lg electr",      "mobile"),
    ("nokia",          "mobile"),

    # Client devices (laptops, desktops)
    ("intel",          "client"),
    ("dell",           "client"),
    ("lenovo",         "client"),
    ("hewlett",        "client"),
    ("microsoft",      "client"),
    ("acer",           "client"),
    ("asustek",        "client"),
    ("liteon",         "client"),
    ("hon hai",        "client"),
    ("foxconn",        "client"),
    ("quanta",         "client"),
    ("compal",         "client"),
    ("pegatron",       "client"),
    ("wistron",        "client"),
    ("realtek",        "client"),
    ("qualcomm",       "client"),
    ("mediatek",       "client"),
    ("broadcom",       "client"),
    ("ralink",         "client"),
    ("atheros",        "client"),

    # IoT devices
    ("espressif",      "iot"),
    ("tuya",           "iot"),
    ("shenzhen",       "iot"),
    ("hangzhou",       "iot"),
    ("sonoff",         "iot"),
    ("philips light",  "iot"),
    ("signify",        "iot"),
    ("ring",           "iot"),
    ("nest",           "iot"),
    ("ecobee",         "iot"),
    ("wyze",           "iot"),
    ("wemo",           "iot"),
    ("lifx",           "iot"),
    ("yeelight",       "iot"),
    ("meross",         "iot"),
    ("tplink smart",   "iot"),
    ("amazon tech",    "iot"),
    ("raspberry pi",   "iot"),
    ("nordic semi",    "iot"),
    ("texas instru",   "iot"),
    ("silicon labs",   "iot"),
    ("microchip",      "iot"),
    ("particle",       "iot"),
]

# ── OUI Prefix → Device Class (override by exact OUI) ─────────
# These take priority over vendor name matching.

OUI_CLASS_OVERRIDES = {
    # Hak5
    "00:C0:CA": "attack-tool",
    # Espressif (ESP32) — default to IoT but flagged suspicious
    "24:0A:C4": "iot", "24:6F:28": "iot", "24:62:AB": "iot",
    "30:AE:A4": "iot", "A4:CF:12": "iot", "AC:67:B2": "iot",
    "B4:E6:2D": "iot", "C8:C9:A3": "iot",
    # Espressif (ESP8266)
    "18:FE:34": "iot", "2C:3A:E8": "iot", "5C:CF:7F": "iot",
    "60:01:94": "iot", "84:F3:EB": "iot", "A0:20:A6": "iot",
    "DC:4F:22": "iot",
    # Pwnagotchi common MACs
    "DE:AD:BE": "attack-tool", "DA:D0:0D": "attack-tool",
    # Ubiquiti → AP
    "04:18:D6": "ap", "18:E8:29": "ap", "24:5A:4C": "ap",
    "44:D9:E7": "ap", "68:72:51": "ap", "74:83:C2": "ap",
    "78:8A:20": "ap", "80:2A:A8": "ap", "F0:9F:C2": "ap",
}


# ═══════════════════════════════════════════════════════════════════
#  Manufacturer Risk Scoring
# ═══════════════════════════════════════════════════════════════════

# OUI prefixes with elevated baseline risk (points added to risk score)
VENDOR_RISK_SCORES = {
    # Attack tool vendors — high baseline
    "00:C0:CA": 20,   # Hak5
    "DE:AD:BE": 15,   # Pwnagotchi
    "DA:D0:0D": 15,   # Pwnagotchi

    # Espressif — moderate baseline (commonly used in attack tools)
    "24:0A:C4": 5, "24:6F:28": 5, "24:62:AB": 5,
    "30:AE:A4": 5, "A4:CF:12": 5, "AC:67:B2": 5,
    "B4:E6:2D": 5, "C8:C9:A3": 5,
    "18:FE:34": 5, "2C:3A:E8": 5, "5C:CF:7F": 5,
    "60:01:94": 5, "84:F3:EB": 5, "A0:20:A6": 5,
    "DC:4F:22": 5,

    # Realtek — low baseline (common in USB implant adapters)
    "00:E0:4C": 3, "48:02:86": 3, "50:2B:73": 3, "80:26:89": 3,
}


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
            logger.info(f"Loaded {len(_custom_oui_tags)} custom OUI tags")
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
    return _custom_oui_tags.get(oui_prefix.upper()[:8], {})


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
        logger.info(f"Loaded {count} OUI entries")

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


def is_randomized_mac(mac: str) -> bool:
    """
    Detect if a MAC address is locally administered (randomized).
    Bit 1 of the first octet is the U/L bit:
      0 = universally administered (real)
      1 = locally administered (randomized)
    """
    if not mac or len(mac) < 2:
        return False
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x02)
    except (ValueError, IndexError):
        return False


# ═══════════════════════════════════════════════════════════════════
#  Device Classification Engine
# ═══════════════════════════════════════════════════════════════════

def classify_device(mac: str, vendor: str = None, dev=None) -> dict:
    """
    Classify a device by its OUI prefix and vendor name.

    Returns dict with:
      - device_class: str (ap, client, mobile, iot, infrastructure, attack-tool, unknown)
      - device_class_label: str (human-readable)
      - vendor_risk: int (baseline risk points from manufacturer)
      - oui_tag: dict (custom operator tag if set)
      - is_randomized: bool
    """
    if not mac:
        return {
            "device_class": "unknown",
            "device_class_label": "Unknown",
            "vendor_risk": 0,
            "oui_tag": {},
            "is_randomized": False,
        }

    prefix = mac.upper()[:8]
    randomized = is_randomized_mac(mac)

    # Resolve vendor if not provided
    if vendor is None or vendor == "Unknown":
        vendor = get_vendor(mac)
    vendor_lower = (vendor or "").lower()

    # 1. Check custom operator tags first (highest priority)
    oui_tag = get_oui_tag(prefix)
    if oui_tag.get("tag") == "banned":
        device_class = "attack-tool"
    # 2. Check OUI prefix overrides
    elif prefix in OUI_CLASS_OVERRIDES:
        device_class = OUI_CLASS_OVERRIDES[prefix]
    # 3. Infer from vendor name
    else:
        device_class = "unknown"
        for substr, cls in VENDOR_CLASS_RULES:
            if substr in vendor_lower:
                device_class = cls
                break

    # 4. Behavioral override: if dev has beacon_seen=True, it's acting as an AP
    if dev and getattr(dev, 'beacon_seen', False) and device_class not in ("attack-tool", "infrastructure"):
        device_class = "ap"

    # 5. Randomized MAC → likely mobile/client unless already classified
    if randomized and device_class == "unknown":
        device_class = "mobile"

    # Vendor risk score
    vendor_risk = VENDOR_RISK_SCORES.get(prefix, 0)
    # Custom tag risk adjustments
    if oui_tag.get("tag") == "suspicious":
        vendor_risk = max(vendor_risk, 8)
    elif oui_tag.get("tag") == "banned":
        vendor_risk = max(vendor_risk, 15)
    elif oui_tag.get("tag") == "trusted":
        vendor_risk = max(vendor_risk - 5, 0)

    return {
        "device_class": device_class,
        "device_class_label": DEVICE_CLASSES.get(device_class, "Unknown"),
        "vendor_risk": vendor_risk,
        "oui_tag": oui_tag,
        "is_randomized": randomized,
    }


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
    class_counts = {}      # device_class → count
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
                        "first_seen": dev.first_seen,
                        "mac": bssid,
                    })

        # Also count BLE devices
        for mac, ble_dev in state.ble_devices.items():
            total += 1
            vendor = getattr(ble_dev, 'vendor', 'Unknown') or 'Unknown'
            prefix = mac.upper()[:8]

            cls_info = classify_device(mac, vendor)
            dc = cls_info["device_class"]

            if vendor not in vendor_counts:
                vendor_counts[vendor] = {"count": 0, "oui_set": set(), "device_class": dc}
            vendor_counts[vendor]["count"] += 1
            vendor_counts[vendor]["oui_set"].add(prefix)

            class_counts[dc] = class_counts.get(dc, 0) + 1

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
        "tagged_ouis": tagged,
        "new_vendors": new_vendors[:20],
        "total_devices": total,
        "randomized_count": randomized,
    }
