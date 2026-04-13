"""
Aegis-6 Shared Validation Helpers

Consolidated validators and regex patterns for:
- MAC address validation
- Interface name validation
- Channel number validation
- Baseline name validation
- Integer clamping utility
- Live-mode gating decorator
"""
import re
from functools import wraps

# Single source of truth for the MAC address regex lives in utils.validation
# so that config.py (loaded before web) can validate MACs without pulling web
# into the import graph.
from utils.validation import _MAC_RE, is_valid_mac  # noqa: F401 — re-exported for web callers

# ── Regex Patterns ────────────────────────────────────────────────

# Single interface regex: alphanumeric/underscore/hyphen, 1-20 chars, optional 'mon' suffix
_IFACE_RE = re.compile(r'^[a-zA-Z0-9_-]{1,20}(mon)?$')
_INTERFACE_RE = _IFACE_RE  # Consolidated: same pattern used everywhere
_BASELINE_NAME_RE = re.compile(r'^[a-zA-Z0-9_\\-]{1,64}$')

# ── Validators ────────────────────────────────────────────────────


def _valid_mac(mac: str) -> bool:
    """Validate MAC address format (e.g., 'AA:BB:CC:DD:EE:FF').

    Delegates to the canonical is_valid_mac() in utils.validation.
    """
    return is_valid_mac(mac)


def _valid_iface(iface: str) -> bool:
    """Validate network interface name."""
    return bool(iface and _IFACE_RE.match(iface))


def _valid_baseline_name(name: str) -> bool:
    """Validate baseline name (alphanumeric, dash, underscore, 1-64 chars)."""
    return bool(name and _BASELINE_NAME_RE.match(name))


def _valid_ssid(ssid: str) -> bool:
    """
    Validate SSID.
    - Max 32 bytes (UTF-8 encoded)
    - No control characters (0x00-0x1F, 0x7F)
    - Allow spaces, unicode, and printable UTF-8
    """
    if not isinstance(ssid, str):
        return False
    if not ssid or len(ssid) == 0:
        return False

    # Check UTF-8 encoded length (max 32 bytes)
    try:
        ssid_bytes = ssid.encode('utf-8')
        if len(ssid_bytes) > 32:
            return False
    except (UnicodeEncodeError, AttributeError):
        return False

    # Reject control characters and null bytes
    for c in ssid:
        code = ord(c)
        # Control characters: 0x00-0x1F and 0x7F (DEL)
        if code < 0x20 or code == 0x7F:
            return False

    return True


def _clamp_int(val, lo, hi, default=0) -> int:
    """Clamp an integer value to the range [lo, hi]. Returns default on error.

    Handles float inputs by rounding to nearest int (avoids silent truncation
    where e.g. 2.9 would become 2 via int()).
    """
    try:
        numeric = float(val)
        if numeric != numeric or numeric == float('inf') or numeric == float('-inf'):
            return int(default)  # NaN / ±Inf
        rounded = round(numeric)
        return int(max(lo, min(hi, rounded)))
    except (TypeError, ValueError, OverflowError):
        return int(default)


def _safe_int(val, default=0) -> int:
    """Safely convert to int, returning default on failure."""
    try:
        return int(val)
    except (TypeError, ValueError):
        return int(default)


def _sanitize_error(e: Exception) -> str:
    """Return generic error message; never expose internals."""
    return "Internal server error"


def require_live_mode(fn):
    """Decorator that rejects requests when running in PCAP replay mode.
    Returns 409 Conflict with explanation."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        from config import CONFIG
        if CONFIG.get("ingest_mode") == "pcap":
            from web.responses import json_error
            return json_error("Not available in PCAP replay mode", 409)
        return fn(*args, **kwargs)
    return wrapper


# ── Command Injection Protection ──────────────────────────────────────

def validate_interface(name: str) -> str:
    """
    Validate WiFi interface name to prevent command injection.

    Args:
        name: Interface name to validate

    Returns:
        The validated interface name (stripped and validated)

    Raises:
        ValueError: If interface name fails validation
    """
    if not isinstance(name, str):
        raise ValueError("Interface name must be a string")

    name = name.strip()
    if not name:
        raise ValueError("Interface name cannot be empty")

    if len(name) > 20:
        raise ValueError("Interface name too long (max 20 characters)")

    if not _INTERFACE_RE.match(name):
        raise ValueError(
            "Interface name contains invalid characters. "
            "Only alphanumeric, underscore, and hyphen allowed."
        )

    return name


def _is_valid_channel(ch: int) -> bool:
    """
    Check if channel number is valid for any WiFi band.

    Valid ranges:
    - 2.4 GHz: 1-14
    - 5 GHz: 36, 40, 44, 48, 52, 56, 60, 64, 100-144, 149-165, 169-177
    - 6 GHz: 1-233

    Note: Channel 0 is reserved for "no specific channel" in some contexts.
    """
    if ch == 0:
        return True  # 0 = no specific channel

    # 2.4 GHz band
    if 1 <= ch <= 14:
        return True

    # 5 GHz band (simplified: accept any in standard range + 6GHz prep)
    if 32 <= ch <= 177:
        return True

    # 6 GHz band
    if 1 <= ch <= 233:
        return True

    return False


def validate_channel(channel: int) -> int:
    """
    Validate WiFi channel number to prevent command injection.

    Valid ranges:
    - 0: No specific channel (auto-select)
    - 2.4 GHz: 1-14
    - 5 GHz: 36-177 (most regions)
    - 6 GHz: 1-233

    Args:
        channel: Channel number to validate

    Returns:
        The validated channel number as integer

    Raises:
        ValueError: If channel number is invalid
    """
    try:
        ch = int(channel)
    except (TypeError, ValueError) as e:
        raise ValueError(f"Channel must be an integer, got {type(channel).__name__}") from e

    if not _is_valid_channel(ch):
        raise ValueError(
            f"Channel number {ch} out of valid range. "
            "Valid: 0 (auto), 1-14 (2.4GHz), 32-177 (5GHz), 1-233 (6GHz)"
        )

    return ch
