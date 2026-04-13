"""
OUI -> Country-of-Origin Mapping for Aegis-6.

Maps vendor names (from the IEEE OUI database) to the country where the
manufacturer is headquartered/registered.  This is NOT where the device was
physically manufactured -- Samsung registers from KR but builds in VN, CN, etc.

The mapping is intentionally conservative: only well-known vendors are included.
Unknown vendors return ("??", "Unknown").
"""

import logging
import threading
from collections import OrderedDict
from typing import Dict, Tuple

logger = logging.getLogger(__name__)

# Maximum entries in the OUI -> country cache.
# ~30k unique OUI prefixes exist in the wild; 8192 covers typical deployments.
_CACHE_MAX = 8192

# ISO 3166-1 alpha-2 -> country_name
_COUNTRY_NAMES: Dict[str, str] = {
    "US": "United States",
    "CN": "China",
    "KR": "South Korea",
    "JP": "Japan",
    "TW": "Taiwan",
    "DE": "Germany",
    "FI": "Finland",
    "SE": "Sweden",
    "NL": "Netherlands",
    "CA": "Canada",
    "GB": "United Kingdom",
    "FR": "France",
    "IL": "Israel",
    "IN": "India",
    "SG": "Singapore",
    "AU": "Australia",
    "IT": "Italy",
    "CH": "Switzerland",
    "DK": "Denmark",
    "IE": "Ireland",
    "VN": "Vietnam",
    "CZ": "Czech Republic",
    "LV": "Latvia",
    "NO": "Norway",
    "PL": "Poland",
    "HK": "Hong Kong",
    "ES": "Spain",
    "BE": "Belgium",
    "AT": "Austria",
    "RU": "Russia",
    "BR": "Brazil",
    "MY": "Malaysia",
    "TH": "Thailand",
    "PH": "Philippines",
    "??": "Unknown",
}

# Vendor name substring -> ISO country code
# Keys are LOWERCASE for case-insensitive matching.
# Order matters: first match wins, so more specific entries go first.
_VENDOR_COUNTRY: Dict[str, str] = {
    # US
    "apple": "US",
    "google": "US",
    "microsoft": "US",
    "intel": "US",
    "cisco": "US",
    "qualcomm": "US",
    "broadcom": "US",
    "motorola": "US",
    "hewlett": "US",
    "dell": "US",
    "ibm": "US",
    "juniper": "US",
    "oracle": "US",
    "amazon": "US",
    "netgear": "US",
    "linksys": "US",
    "belkin": "US",
    "eero": "US",
    "aruba": "US",
    "ubiquiti": "US",
    "ruckus": "US",
    "palo alto": "US",
    "fortinet": "US",
    "sonicwall": "US",
    "tesla": "US",
    "meta platforms": "US",
    "facebook": "US",
    "nvidia": "US",
    "amd": "US",
    "texas instrument": "US",
    "marvell": "US",
    "western digital": "US",
    "sonos": "US",
    "ring": "US",
    "nest": "US",
    "ecobee": "US",
    "roku": "US",
    "bose": "US",
    "harman": "US",
    "comcast": "US",
    "xfinity": "US",
    "spectrum": "US",
    "cox": "US",
    "centurylink": "US",
    "arris": "US",
    "actiontec": "US",
    "verizon": "US",
    "at&t": "US",
    "t-mobile": "US",
    "meraki": "US",
    "garmin": "US",
    "zebra tech": "US",
    "honeywell": "US",
    "lutron": "US",
    "crestron": "US",
    "polycom": "US",
    "netapp": "US",
    "vmware": "US",
    "palo-alto": "US",
    "wyze": "US",
    "wemo": "US",
    "chamberlain": "US",
    "liftmaster": "US",
    "schlage": "US",
    "kwikset": "US",
    "simplisafe": "US",
    "arlo": "US",
    "peloton": "US",
    "fitbit": "US",

    # China
    "huawei": "CN",
    "xiaomi": "CN",
    "oppo": "CN",
    "vivo": "CN",
    "oneplus": "CN",
    "lenovo": "CN",
    "zte": "CN",
    "hikvision": "CN",
    "dahua": "CN",
    "tp-link": "CN",
    "tenda": "CN",
    "mercury": "CN",
    "mercusys": "CN",
    "netis": "CN",
    "ruijie": "CN",
    "h3c": "CN",
    "tplink": "CN",
    "dji": "CN",
    "meizu": "CN",
    "realme": "CN",
    "honor": "CN",
    "tcl": "CN",
    "hisense": "CN",
    "haier": "CN",
    "byd": "CN",
    "tuya": "CN",
    "espressif": "CN",
    "shenzhen": "CN",
    "hangzhou": "CN",
    "guangzhou": "CN",
    "dongguan": "CN",
    "shanghai": "CN",
    "beijing": "CN",
    "jiangsu": "CN",
    "zhejiang": "CN",
    "chongqing": "CN",
    "foxconn": "CN",
    "roborock": "CN",
    "ecovacs": "CN",
    "yealink": "CN",
    "wavlink": "CN",
    "cudy": "CN",
    "totolink": "CN",

    # Taiwan
    "quanta": "TW",
    "pegatron": "TW",
    "compal": "TW",
    "wistron": "TW",
    "inventec": "TW",
    "asus": "TW",
    "acer": "TW",
    "htc": "TW",
    "d-link": "TW",
    "zyxel": "TW",
    "realtek": "TW",
    "mediatek": "TW",
    "micro-star": "TW",
    "msi": "TW",
    "gigabyte": "TW",
    "synology": "TW",
    "qnap": "TW",
    "edimax": "TW",
    "lite-on": "TW",
    "advantech": "TW",
    "benq": "TW",
    "askey": "TW",
    "arcadyan": "TW",
    "gemtek": "TW",
    "sercomm": "TW",
    "accton": "TW",
    "draytek": "TW",

    # South Korea
    "samsung": "KR",
    "lg electro": "KR",
    "lg innotek": "KR",
    "lg-": "KR",
    "hyundai": "KR",
    "kia": "KR",
    "sk hynix": "KR",
    "sk telecom": "KR",

    # Japan
    "sony": "JP",
    "panasonic": "JP",
    "toshiba": "JP",
    "hitachi": "JP",
    "sharp": "JP",
    "nec ": "JP",
    "fujitsu": "JP",
    "yamaha": "JP",
    "brother": "JP",
    "canon": "JP",
    "epson": "JP",
    "pioneer": "JP",
    "nintendo": "JP",
    "murata": "JP",
    "alps electric": "JP",
    "alps alpine": "JP",
    "buffalo": "JP",
    "elecom": "JP",
    "i-o data": "JP",
    "toyota": "JP",
    "honda": "JP",
    "nissan": "JP",
    "denso": "JP",

    # Europe
    "nokia": "FI",
    "ericsson": "SE",
    "siemens": "DE",
    "bosch": "DE",
    "fritzbox": "DE",
    "avm": "DE",
    "sennheiser": "DE",
    "philips": "NL",
    "signify": "NL",
    "nxp": "NL",
    "schneider": "FR",
    "sagemcom": "FR",
    "legrand": "FR",
    "stmicro": "CH",
    "logitech": "CH",
    "u-blox": "CH",
    "bang & olufsen": "DK",
    "technicolor": "FR",
    "orange": "FR",
    "british telecom": "GB",
    "vodafone": "GB",
    "arm": "GB",
    "raspberry": "GB",
    "dyson": "GB",
    "sophos": "GB",
    "mikrotik": "LV",
    "peplink": "HK",
    "check point": "IL",
    "mobileye": "IL",

    # Other
    "blackberry": "CA",
    "nortel": "CA",
    "research in motion": "CA",
    "cambium": "US",
    "ubnt": "US",
}

# Bounded LRU cache: OUI prefix -> (country_code, country_name)
_oui_country_cache: OrderedDict[str, Tuple[str, str]] = OrderedDict()
_cache_lock = threading.Lock()


def _vendor_to_country(vendor: str) -> str:
    """Map a vendor string to an ISO country code. Returns '??' if unknown."""
    if not vendor:
        return "??"
    v = vendor.lower()
    for pattern, code in _VENDOR_COUNTRY.items():
        if pattern in v:
            return code
    return "??"


def get_oui_country(oui_prefix: str, vendor: str = "") -> Tuple[str, str]:
    """Look up country for an OUI prefix.

    Args:
        oui_prefix: First 8 chars of MAC (e.g. "AA:BB:CC").
                    Accepts any format -- colons/hyphens are stripped.
        vendor: Vendor name string (optional, improves accuracy).

    Returns:
        (country_code, country_name)
        e.g. ("US", "United States") or ("??", "Unknown")
    """
    # Normalize: strip separators, uppercase, take first 6 hex chars
    key = oui_prefix.upper().replace(":", "").replace("-", "")[:6]

    with _cache_lock:
        cached = _oui_country_cache.get(key)
        if cached is not None:
            _oui_country_cache.move_to_end(key)
            return cached

    code = _vendor_to_country(vendor)
    name = _COUNTRY_NAMES.get(code, "Unknown")
    result = (code, name)

    with _cache_lock:
        _oui_country_cache[key] = result
        if len(_oui_country_cache) > _CACHE_MAX:
            _oui_country_cache.popitem(last=False)

    return result


def clear_country_cache():
    """Clear the OUI -> country cache (useful after OUI DB reload)."""
    with _cache_lock:
        _oui_country_cache.clear()
