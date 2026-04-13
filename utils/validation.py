"""
Aegis-6 Input Validation Module

Provides comprehensive input validation for all detection entry points:
- MAC address validation and normalization
- RSSI bounds checking
- Timestamp validation
- SSID sanitization

All validation functions raise ValueError on invalid input and include
logging to track validation failures.
"""

import re
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# ── Regex Patterns ──────────────────────────────────────────────────

_MAC_RE = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')


def is_valid_mac(mac: str) -> bool:
    """Bool-returning MAC format check (no normalization, no exception)."""
    return bool(mac and _MAC_RE.match(mac))


# ── MAC Address Validation ──────────────────────────────────────────

def validate_mac(mac: str) -> str:
    """
    Validate and normalize a MAC address.

    Validates format XX:XX:XX:XX:XX:XX (case-insensitive).
    Returns uppercase normalized version.

    Args:
        mac: MAC address string to validate

    Returns:
        Normalized uppercase MAC address

    Raises:
        ValueError: If MAC format is invalid
    """
    if not isinstance(mac, str):
        raise ValueError(f"MAC must be string, got {type(mac).__name__}")

    mac = mac.strip()
    if not mac:
        raise ValueError("MAC address cannot be empty")

    if not _MAC_RE.match(mac):
        raise ValueError(
            f"Invalid MAC format: '{mac}'. Expected XX:XX:XX:XX:XX:XX"
        )

    return mac.upper()


# ── RSSI Validation ────────────────────────────────────────────────

def validate_rssi(rssi: int) -> int:
    """
    Validate and clamp RSSI (signal strength) to [-120, 0] dBm range.

    RSSI typical values:
    - -30 dBm: Very close, very strong
    - -50 dBm: Good signal
    - -70 dBm: Weak signal
    - -90 dBm: Very weak
    - -120 dBm: Noise floor

    Args:
        rssi: RSSI value (int or convertible to int)

    Returns:
        Clamped integer RSSI in [-120, 0]

    Raises:
        ValueError: If rssi cannot be converted to int
    """
    try:
        rssi_int = int(rssi)
    except (TypeError, ValueError) as e:
        raise ValueError(f"RSSI must be integer, got {type(rssi).__name__}: {rssi}") from e

    # Clamp to valid range
    if rssi_int < -120:
        logger.warning(f"RSSI {rssi_int} below noise floor (-120), clamping")
        return -120
    if rssi_int > 0:
        logger.warning(f"RSSI {rssi_int} above valid range (0), clamping to 0")
        return 0

    return rssi_int


# ── Timestamp Validation ────────────────────────────────────────────

_ts_warning_counts: dict[str, int] = {}
_TS_WARN_INTERVAL = 500  # log every Nth invalid timestamp per caller
_MAX_TRACKED_CALLERS = 100  # Prevent unbounded memory growth


def validate_timestamp(ts, caller: str = "") -> float:
    """
    Validate epoch timestamp is within reasonable range (2000-2030).

    This catches obvious mistakes like:
    - Timestamps in milliseconds (1000x too large)
    - Negative values
    - Far-future values

    Args:
        ts: Epoch timestamp (seconds since 1970-01-01 UTC)

    Returns:
        Validated timestamp as float

    Raises:
        ValueError: If timestamp is outside valid range
    """
    try:
        ts_float = float(ts)
    except (TypeError, ValueError) as e:
        raise ValueError(f"Timestamp must be numeric, got {type(ts).__name__}: {ts}") from e

    # Jan 1, 2000 00:00:00 UTC = 946684800  (accepts old PCAPs)
    min_ts = 946684800
    # Jan 1, 2030 00:00:00 UTC = 1893456000
    max_ts = 1893456000

    if ts_float < min_ts or ts_float > max_ts:
        key = caller or "unknown"
        # Prevent unbounded growth of the tracking dict
        if len(_ts_warning_counts) < _MAX_TRACKED_CALLERS:
            _ts_warning_counts[key] = _ts_warning_counts.get(key, 0) + 1
            count = _ts_warning_counts[key]
            if count == 1:
                logger.warning(f"Invalid timestamp in {key}: {ts_float} "
                               f"(outside 2000-2030 range) — further warnings suppressed")
            elif count % _TS_WARN_INTERVAL == 0:
                logger.warning(f"Invalid timestamp in {key}: {count} total invalid timestamps so far")
        raise ValueError(f"Timestamp {ts_float} outside valid range")

    return ts_float


# ── SSID Sanitization ────────────────────────────────────────────

def sanitize_ssid(ssid: str) -> str:
    """
    Sanitize SSID by removing control characters and enforcing size limits.

    SSID spec (802.11):
    - 0-32 octets
    - May contain any octet except 0x00 (but we strip control chars for safety)

    Args:
        ssid: SSID string to sanitize

    Returns:
        Sanitized SSID (control chars removed, max 32 bytes)

    Raises:
        ValueError: If SSID is invalid
    """
    if not isinstance(ssid, str):
        raise ValueError(f"SSID must be string, got {type(ssid).__name__}")

    # Remove control characters (ASCII 0-31, 127)
    sanitized = ''.join(c for c in ssid if ord(c) >= 32 and ord(c) < 127)

    # Check length (max 32 bytes per 802.11 spec)
    encoded = sanitized.encode('utf-8')
    if len(encoded) > 32:
        logger.warning(f"SSID too long ({len(encoded)} bytes), truncating")
        # Truncate to 32 bytes carefully (don't split UTF-8)
        encoded = encoded[:32]
        sanitized = encoded.decode('utf-8', errors='ignore')

    return sanitized


# ── Alert Details Sanitization ─────────────────────────────────────

def sanitize_alert_details(details: str, max_length: int = 512) -> str:
    """
    Sanitize alert details to prevent log injection.

    Removes or escapes newlines and control characters to prevent
    forged log entries. Limits length to prevent DoS via log bloat.

    Args:
        details: Raw alert details string
        max_length: Maximum allowed length (default 512)

    Returns:
        Sanitized details string safe for logging
    """
    if not isinstance(details, str):
        return ""

    # Replace newlines and control characters with spaces
    sanitized = ''.join(
        c if (ord(c) >= 32 and ord(c) != 127) else ' '
        for c in details
    )

    # Collapse multiple spaces
    sanitized = ' '.join(sanitized.split())

    # Limit length
    if len(sanitized) > max_length:
        sanitized = sanitized[:max_length-3] + "..."

    return sanitized


# ── Batch Validation Helper ────────────────────────────────────────

def validate_detection_entry(mac: str, rssi: int, timestamp: float,
                              ssid: Optional[str] = None) -> tuple:
    """
    Validate all entry-point parameters at once.

    Raises ValueError if any parameter fails validation.
    Returns tuple of (validated_mac, validated_rssi, validated_timestamp, validated_ssid).

    Args:
        mac: MAC address string
        rssi: Signal strength (dBm)
        timestamp: Epoch timestamp
        ssid: Optional SSID (will be sanitized if provided)

    Returns:
        Tuple of (mac, rssi, timestamp, ssid)

    Raises:
        ValueError: If any validation fails
    """
    try:
        v_mac = validate_mac(mac)
    except ValueError as e:
        logger.error(f"MAC validation failed: {e}")
        raise

    try:
        v_rssi = validate_rssi(rssi)
    except ValueError as e:
        logger.error(f"RSSI validation failed: {e}")
        raise

    try:
        v_ts = validate_timestamp(timestamp)
    except ValueError as e:
        logger.error(f"Timestamp validation failed: {e}")
        raise

    v_ssid = None
    if ssid:
        try:
            v_ssid = sanitize_ssid(ssid)
        except ValueError as e:
            logger.error(f"SSID validation failed: {e}")
            raise

    return v_mac, v_rssi, v_ts, v_ssid
