"""
Aegis-6 OUI / Vendor Lookup + MAC Randomization Detection
"""

import os
import logging
from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


def load_oui_database():
    """Load IEEE OUI database from oui.txt."""
    path = CONFIG["oui_path"]
    if not os.path.exists(path):
        logger.warning(f"OUI file not found: {path} — vendor lookup disabled")
        return

    count = 0
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if "(hex)" in line:
                parts = line.split("(hex)")
                if len(parts) == 2:
                    oui = parts[0].strip().replace("-", ":").upper()
                    vendor = parts[1].strip()
                    state.oui_db[oui] = vendor
                    count += 1
    logger.info(f"Loaded {count} OUI entries")


def get_vendor(mac: str) -> str:
    """Look up vendor from MAC address."""
    if not mac:
        return "Unknown"
    prefix = mac.upper()[:8]
    return state.oui_db.get(prefix, "Unknown")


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