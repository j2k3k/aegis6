"""
Aegis-6 Shared Validation Helpers

Consolidated validators and regex patterns for:
- MAC address validation
- Interface name validation
- Baseline name validation
- Integer clamping utility
"""
import re

# ── Regex Patterns ────────────────────────────────────────────────

_MAC_RE = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
_IFACE_RE = re.compile(r'^[a-zA-Z0-9_-]{1,20}(mon)?$')
_BASELINE_NAME_RE = re.compile(r'^[a-zA-Z0-9_\\-]{1,64}$')

# ── Validators ────────────────────────────────────────────────────


def _valid_mac(mac: str) -> bool:
    """Validate MAC address format (e.g., 'AA:BB:CC:DD:EE:FF')."""
    return bool(mac and _MAC_RE.match(mac))


def _valid_iface(iface: str) -> bool:
    """Validate network interface name."""
    return bool(iface and _IFACE_RE.match(iface))


def _valid_baseline_name(name: str) -> bool:
    """Validate baseline name (alphanumeric, dash, underscore, 1-64 chars)."""
    return bool(name and _BASELINE_NAME_RE.match(name))


def _clamp_int(val, lo, hi, default=0) -> int:
    """Clamp an integer value to the range [lo, hi]. Returns default on error."""
    try:
        return max(lo, min(hi, int(val)))
    except (TypeError, ValueError):
        return default
