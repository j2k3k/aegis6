"""
Aegis-6 Countermeasures
Defensive responses to detected attacks.
All DB writes go through state.write_queue (no direct DuckDB connections).

FIX #14: Added monitor_mode_active guard. scapy.sendp() requires the
interface to be in monitor mode — without this check, sendp fails silently
or throws OSError when countermeasures are enabled but monitor mode is off.
"""

from __future__ import annotations

import logging
import scapy.all as scapy
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Elt
from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


def _can_transmit() -> bool:
    """Check if we have an active monitor-mode interface to transmit on."""
    if not state.countermeasures_active:
        return False
    if not state.monitor_mode_active:
        logger.debug("Countermeasure skipped — monitor mode not active")
        return False
    return True


def execute_countermeasure(target_bssid: str, attack_type: str) -> None:
    """Execute defensive countermeasure against attacker."""
    if not _can_transmit():
        return

    logger.warning(f"COUNTERMEASURE: Responding to {attack_type} from {target_bssid}")

    try:
        for _ in range(CONFIG["deauth_response_count"]):
            pkt = (
                scapy.RadioTap()  # type: ignore[attr-defined]
                / Dot11(addr1="ff:ff:ff:ff:ff:ff", addr2=target_bssid, addr3=target_bssid)
                / Dot11Deauth(reason=7)
            )
            scapy.sendp(pkt, iface=CONFIG["wifi_interface"], verbose=False)

        # Queue the log write (handled by db_batch_writer)
        state.write_queue.put(("countermeasure", {
            "bssid": target_bssid,
            "action": attack_type,
            "packets": CONFIG["deauth_response_count"],
        }))

        state.attack_sources.add(target_bssid)

    except Exception as e:
        logger.error(f"Countermeasure failed: {e}")


def send_csa_announcement(bssid: str, target_channel: int = 1) -> None:
    """Send Channel Switch Announcement to disrupt rogue AP."""
    if not _can_transmit():
        return

    try:
        csa_ie = bytes([37, 3, 1, target_channel, 1])
        pkt = (
            scapy.RadioTap()  # type: ignore[attr-defined]
            / Dot11(addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
            / Dot11Beacon(cap=0x1111)
            / Dot11Elt(ID=0, info=b"")
            / scapy.Raw(load=csa_ie)
        )
        scapy.sendp(pkt, iface=CONFIG["wifi_interface"], count=10, inter=0.1, verbose=False)
        logger.info(f"Sent CSA to {bssid} -> channel {target_channel}")

        state.write_queue.put(("countermeasure", {
            "bssid": bssid,
            "action": f"CSA_CH{target_channel}",
            "packets": 10,
        }))

    except Exception as e:
        logger.error(f"CSA failed: {e}")
