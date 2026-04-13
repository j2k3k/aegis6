"""Device serialization for API/SSE output."""
from __future__ import annotations
from collections import OrderedDict
from typing import Dict, Any
import threading
import logging
from state import state
from utils.distance import estimate_distance_ft
from oui_country import get_oui_country

logger = logging.getLogger(__name__)

_CLASSIFY_CACHE_MAX = 2000
_CLASSIFY_CACHE_EVICT = 200  # evict oldest N when full
_classify_cache: "OrderedDict[tuple, dict]" = OrderedDict()
_classify_cache_lock = threading.Lock()


def _classify_cached(bssid: str, dev) -> dict:
    """Cached device classification — avoids re-walking rule tables every call.

    Cache key: (bssid, vendor, last_ssid/name).  Invalidated when any of
    those change.  TTL is effectively infinite per key since the inputs
    are deterministic; eviction via FIFO when cache exceeds size cap.
    """
    vendor = getattr(dev, "vendor", "") or ""
    name = getattr(dev, "last_ssid", "") or getattr(dev, "name", "") or ""
    key = (bssid, vendor, name)
    with _classify_cache_lock:
        cached = _classify_cache.get(key)
        if cached is not None:
            return dict(cached)
    from oui import classify_device
    result = classify_device(bssid, vendor, dev)
    # FIFO eviction: drop oldest entries instead of clearing entire cache
    with _classify_cache_lock:
        if len(_classify_cache) >= _CLASSIFY_CACHE_MAX:
            for _ in range(_CLASSIFY_CACHE_EVICT):
                try:
                    _classify_cache.popitem(last=False)
                except KeyError:
                    break
        _classify_cache[key] = dict(result)
    return dict(result)


def _get_device_brand(bssid: str) -> dict | None:
    """Retrieve cached brand classification, or None.

    NOTE: Brand association is best-effort and may be incorrect for
    randomized MACs and rogue devices.  The ``estimated`` flag is always
    True to signal that consumers should treat the result as advisory.
    """
    try:
        from analysis.device_brand import get_device_brand
        result = get_device_brand(bssid)
        if result and result.get("brand"):
            return {"brand": result["brand"], "confidence": round(result["brand_confidence"], 2),
                    "chipset": result.get("chipset"), "estimated": True}
    except Exception:
        pass
    return None


def serialize_device(bssid: str, dev, now: float, authorized_set: set) -> Dict[str, Any]:
    """Build a device dict from a DeviceState for API/SSE output.

    Provides a single source of truth so routes.py and events.py
    don't drift. Callers may add extra fields (custom_name, etc.).
    """
    ssid = ""
    if hasattr(dev, "last_ssid") and dev.last_ssid:
        ssid = dev.last_ssid
    elif dev.ssids_probed:
        try:
            ssid = next(iter(dev.ssids_probed))
        except StopIteration as e:
            logger.debug(f"Iterator exhausted: {e}")

    signal_dbm = list(dev.signal_history)[-1] if dev.signal_history else -100
    if signal_dbm is None:
        signal_dbm = -100

    # OUI classification (cached — see _classify_cached)
    cls_info = _classify_cached(bssid, dev)

    return {
        "bssid": bssid,
        "ssid": ssid,
        "vendor": dev.vendor if dev.vendor and dev.vendor != "Unknown" else "",
        "signal_dbm": signal_dbm,
        "dist_ft": estimate_distance_ft(signal_dbm),
        "channel": list(dev.channels_seen)[-1] if dev.channels_seen else 0,
        "first_seen": dev.first_seen,
        "last_seen": dev.last_seen,
        "security": getattr(dev, "security", "OPEN"),
        "he_capable": getattr(dev, "he_capable", False),
        "bss_color": getattr(dev, "bss_color", 0),
        "twt_info": getattr(dev, "twt_info", None) or {},
        "he_fingerprint": getattr(dev, "he_fingerprint", None) or {},
        "frame_count": getattr(dev, "frame_count", 0),
        "device_type": getattr(dev, "device_type", "WIFI"),
        "anomaly_type": getattr(dev, "last_anomaly", "") or "STABLE",
        "authorized": bssid.upper() in authorized_set,
        "beacon_seen": getattr(dev, "beacon_seen", False),
        "age_sec": round(now - dev.last_seen, 1),
        "device_class": cls_info["device_class"],
        "device_class_label": cls_info["device_class_label"],
        "device_subtype": cls_info.get("device_subtype"),
        "device_subtype_label": cls_info.get("device_subtype_label", ""),
        "vendor_risk": cls_info["vendor_risk"],
        "oui_tag": cls_info["oui_tag"].get("tag") if cls_info["oui_tag"] else None,
        # Direction finding
        "bearing_deg": getattr(dev, "bearing_deg", None),
        "bearing_confidence": getattr(dev, "bearing_confidence", 0.0),
        "bearing_method": getattr(dev, "bearing_method", ""),
        "bearing_timestamp": getattr(dev, "bearing_timestamp", 0.0),
        "estimated_pos": getattr(dev, "estimated_pos", None),
        # Signal track analysis — only if enough history
        "signal_tracks": _get_signal_tracks(dev) if len(dev.signal_history) >= 15 else None,
        # Credential leak detection
        "credential_leaked": _check_credential_leaked(bssid, ssid),
        # Brand fingerprinting
        "device_brand": _get_device_brand(bssid),
        # Country of origin (OUI vendor → registrant country)
        **_get_country_fields(bssid, dev),
    }


def _get_country_fields(bssid: str, dev) -> Dict[str, Any]:
    """Return country-of-origin fields for a device."""
    vendor = getattr(dev, 'vendor', '') or ''
    prefix = bssid.upper()[:8]
    code, name = get_oui_country(prefix, vendor)
    return {
        "country_code": code,
        "country_name": name,
    }


def _check_credential_leaked(bssid: str, ssid: str) -> bool:
    """Check if a network's credentials are known-compromised."""
    eng = state.credential_leak_engine  # guaranteed by _EngineRegistry.__slots__
    if eng and ssid:
        return bool(eng.is_leaked(bssid, ssid))
    return False


def _get_signal_tracks(dev) -> dict | None:
    """Lazy signal track analysis for device serialization."""
    try:
        from signal_analysis.signal_tracks import analyze_signal_tracks
        return analyze_signal_tracks(list(dev.signal_history))
    except Exception:
        return None


def normalize_oui_prefix(mac: str) -> str:
    """Normalize a MAC to its 6-char uppercase OUI prefix (no separators).

    Example: 'aa:bb:cc:dd:ee:ff' → 'AABBCC'
    """
    return mac.upper().replace(':', '').replace('-', '')[:6]
