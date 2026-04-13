"""
Aegis-6 Device Classification Engine

Classifies devices by OUI prefix, vendor name, behavioral signals, and
advertised name (SSID / BLE).  Extracted from oui.py for clarity.

Priority chain:
    1. Custom operator OUI tag (banned → attack-tool)
    2. OUI prefix override (exact MAC prefix → class)
    3. Vendor name substring match
    4. Behavioral override (beacon_seen → AP)
    5. Randomized MAC → mobile
    6. Name-based subtype inference (SSID / BLE name)

Public API:
    classify_device(mac, vendor, dev) → dict
    classify_by_name(name) → dict
    is_randomized_mac(mac) → bool

All data tables (DEVICE_CLASSES, VENDOR_CLASS_RULES, OUI_CLASS_OVERRIDES,
VENDOR_RISK_SCORES, DEVICE_SUBTYPES, NAME_SUBTYPE_RULES) are defined here
and re-exported by oui.py for backward compatibility.
"""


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
#  Name-Based Device Subtype Inference
# ═══════════════════════════════════════════════════════════════════

DEVICE_SUBTYPES = {
    "car":       "Vehicle",
    "tv":        "Smart TV",
    "headphone": "Headphones/Audio",
    "speaker":   "Smart Speaker",
    "dashcam":   "Dash Camera",
    "camera":    "Security Camera",
    "watch":     "Smartwatch/Wearable",
    "printer":   "Printer",
    "game":      "Gaming Console",
    "drone":     "Drone/UAV",
    "medical":   "Medical Device",
    "hvac":      "HVAC/Thermostat",
    "lock":      "Smart Lock",
    "tracker":   "Location Tracker",
}

# (keyword_tuple, subtype, device_class_override_or_None)
# Checked in priority order — first match wins.
NAME_SUBTYPE_RULES = [
    # Vehicles (high priority — often show up as BLE)
    (("SYNC", "UCONNECT", "MYLINK", "STARLINK_"),                "car",       None),
    (("FORD", "TOYOTA", "BMW", "TESLA", "MAZDA", "HONDA",
      "HYUNDAI", "LEXUS", "NISSAN", "SUBARU", "CHEVY",
      "DODGE", "JEEP", "AUDI", "VOLVO", "KIA", "VW"),            "car",       None),

    # Drones / UAVs
    (("DJI", "MAVIC", "PHANTOM", "SKYDIO", "AUTEL", "PARROT"),   "drone",     None),

    # Dash cameras
    (("DASHCAM", "DASH CAM", "DVR", "70MAI", "VIOFO",
      "GARMIN DASH", "NEXTBASE", "THINKWARE"),                    "dashcam",   None),

    # Security cameras
    (("HIKVISION", "DAHUA", "REOLINK", "AMCREST",
      "ANNKE", "SWANN", "LOGITECH CIRCLE", "EUFY CAM",
      "BLINK", "ARLO", "NEST CAM", "RING CAM",
      "WYZE CAM", "TAPO C"),                                      "camera",    "iot"),

    # TVs
    (("BRAVIA", "VIZIO", "ROKU", "FIRE TV", "CHROMECAST",
      "SMARTVIEW", "KDL-", "KD-", "WEBOS", "TIZEN",
      "LG TV", "SAMSUNG TV", "HISENSE", "TCL ROKU"),              "tv",        "iot"),

    # Audio — headphones, earbuds, speakers
    (("AIRPOD", "EARBUD", "BOSE", "BEATS", "JBL",
      "SENNHEISER", "SONY WH-", "SONY WF-", "JABRA",
      "GALAXY BUDS", "PIXEL BUDS", "QC35", "QC45",
      "WH-1000", "WF-1000", "MOMENTUM"),                          "headphone", None),
    (("ECHO", "HOMEPOD", "ALEXA", "SONOS", "GOOGLE HOME",
      "NEST MINI", "NEST AUDIO", "UE BOOM", "MEGABOOM",
      "MARSHALL", "HARMAN"),                                       "speaker",   "iot"),

    # Wearables / watches
    (("APPLE WATCH", "GALAXY WATCH", "GARMIN", "FITBIT",
      "WHOOP", "AMAZFIT", "MI BAND", "PIXEL WATCH",
      "OURA"),                                                     "watch",     None),

    # Printers
    (("HP OFFICEJET", "HP ENVY", "HP LASER", "EPSON",
      "BROTHER", "CANON PIX", "CANON TS", "DIRECT-"),             "printer",   "iot"),

    # Gaming
    (("PLAYSTATION", "PS5", "XBOX", "NINTENDO", "SWITCH",
      "STEAM DECK"),                                               "game",      "client"),

    # Smart home / HVAC
    (("NEST THERMOSTAT", "ECOBEE", "HONEYWELL HOME",
      "TADO", "SENSIBO"),                                          "hvac",      "iot"),
    (("AUGUST", "SCHLAGE", "YALE LOCK", "KWIKSET",
      "LEVEL LOCK", "NUKI"),                                       "lock",      "iot"),

    # Medical
    (("DEXCOM", "FREESTYLE", "OMNIPOD", "MEDTRONIC",
      "TANDEM", "PULSE OX", "WITHINGS"),                           "medical",   "iot"),

    # Location trackers
    (("AIRTAG", "SMARTTAG", "TILE", "CHIPOLO", "FINDMY"),         "tracker",   None),
]


# ═══════════════════════════════════════════════════════════════════
#  Classification Functions
# ═══════════════════════════════════════════════════════════════════

def classify_by_name(name: str) -> dict:
    """Infer device subtype from an SSID or BLE advertised name.

    Returns:
        {"subtype": str|None, "subtype_label": str, "class_hint": str|None}

    class_hint is non-None when the name strongly implies a device_class
    that should override the OUI-based classification.
    """
    if not name:
        return {"subtype": None, "subtype_label": "", "class_hint": None}

    upper = name.upper()
    for keywords, subtype, class_hint in NAME_SUBTYPE_RULES:
        if any(kw in upper for kw in keywords):
            return {
                "subtype": subtype,
                "subtype_label": DEVICE_SUBTYPES.get(subtype, subtype),
                "class_hint": class_hint,
            }

    return {"subtype": None, "subtype_label": "", "class_hint": None}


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


def quick_classify(mac: str, *, device_cache: dict | None = None,
                    get_vendor_fn=None) -> str:
    """Lightweight device classification for pipeline filtering.

    Returns the device_class string (e.g. "ap", "mobile", "iot", "unknown").
    Skips behavioral and name-based checks for speed.

    Priority:
        1. Device cache hit (already classified)
        2. OUI prefix override
        3. Vendor name substring match
        4. Randomized MAC → "mobile"
        5. Default → "unknown"
    """
    if not mac:
        return "unknown"

    # 1. Check device cache (already-classified devices)
    if device_cache is not None:
        dev = device_cache.get(mac.lower())
        if dev is not None:
            cached_class = getattr(dev, "device_class", None)
            if cached_class and cached_class in DEVICE_CLASSES:
                return str(cached_class)

    prefix = mac.upper()[:8]

    # 2. OUI prefix override
    if prefix in OUI_CLASS_OVERRIDES:
        return OUI_CLASS_OVERRIDES[prefix]

    # 3. Vendor name substring match
    vendor = "Unknown"
    if get_vendor_fn:
        try:
            vendor = get_vendor_fn(mac)
        except Exception:
            vendor = "Unknown"
    vendor_lower = (vendor or "").lower()
    for substr, cls in VENDOR_CLASS_RULES:
        if substr in vendor_lower:
            return cls

    # 4. Randomized MAC → mobile
    if is_randomized_mac(mac):
        return "mobile"

    return "unknown"


def classify_device(mac: str, vendor: str | None = None, dev=None,
                    *, get_vendor_fn=None, get_oui_tag_fn=None) -> dict:
    """
    Classify a device by its OUI prefix, vendor name, behavior, and name.

    Args:
        mac: MAC address (e.g. "AA:BB:CC:DD:EE:FF")
        vendor: Vendor string (resolved from OUI if None)
        dev: Device object with optional .beacon_seen, .last_ssid, .name
        get_vendor_fn: Callable(mac) → str. Injected by oui.py to avoid circular import.
        get_oui_tag_fn: Callable(prefix) → dict. Injected by oui.py.

    Returns dict with device_class, device_class_label, device_subtype,
    device_subtype_label, vendor_risk, oui_tag, is_randomized.
    """
    if not mac:
        return {
            "device_class": "unknown",
            "device_class_label": "Unknown",
            "device_subtype": None,
            "device_subtype_label": "",
            "vendor_risk": 0,
            "oui_tag": {},
            "is_randomized": False,
        }

    prefix = mac.upper()[:8]
    randomized = is_randomized_mac(mac)

    # Resolve vendor if not provided
    if vendor is None or vendor == "Unknown":
        if get_vendor_fn:
            vendor = get_vendor_fn(mac)
        else:
            vendor = "Unknown"
    vendor_lower = (vendor or "").lower()

    # Get custom tag
    oui_tag = get_oui_tag_fn(prefix) if get_oui_tag_fn else {}

    # 1. Check custom operator tags first (highest priority)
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

    # 6. Name-based subtype inference
    device_name = ""
    if dev:
        device_name = getattr(dev, "last_ssid", "") or getattr(dev, "name", "") or ""
    name_info = classify_by_name(device_name)
    device_subtype = name_info["subtype"]
    device_subtype_label = name_info["subtype_label"]

    # If name-based classification found a strong class hint, upgrade.
    if name_info["class_hint"] and device_class in ("unknown", "client", "mobile"):
        device_class = name_info["class_hint"]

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
        "device_subtype": device_subtype,
        "device_subtype_label": device_subtype_label,
        "vendor_risk": vendor_risk,
        "oui_tag": oui_tag,
        "is_randomized": randomized,
    }
