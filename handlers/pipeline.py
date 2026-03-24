"""
Packet pipeline: main dispatcher and throttling controls.
Routes packets to handler modules and manages alert throttling.
"""

import time
import logging
import threading
import scapy.all as scapy
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth, Dot11Disas

from config import CONFIG
from state import state
from system_control import check_pcap_rotation

from handlers.beacon import handle_beacon
from handlers.probe import handle_probe_request, handle_probe_response
from handlers.mgmt import handle_deauth, handle_association, handle_auth, handle_action_frame, handle_eapol, handle_trigger_frame
from handlers.data import handle_data_frame

logger = logging.getLogger("aegis6.wifi")

# Module-level counter for throttling rotation checks
_pcap_pkt_count = 0

IGNORE_AUTHORIZED = False

# ── AirSnitch alert throttling ────────────────────────────────────
# Prevents alert flooding: one alert per (detector, MAC) per cooldown period.
_AIRSNITCH_ALERT_COOLDOWN = CONFIG.get("airsnitch_alert_cooldown", 30)
_AIRSNITCH_ALERT_MAX_SIZE = CONFIG.get("airsnitch_cache_max_size", 1000)
_airsnitch_last_alert: dict = {}  # (detector_name, mac) → timestamp
_airsnitch_lock = threading.Lock()


def _airsnitch_throttled(detector: str, mac: str, timestamp: float) -> bool:
    """Return True if this alert should be suppressed (too recent)."""
    key = (detector, mac)
    with _airsnitch_lock:
        last = _airsnitch_last_alert.get(key, 0)
        if timestamp - last < _AIRSNITCH_ALERT_COOLDOWN:
            return True
        _airsnitch_last_alert[key] = timestamp
        # Evict oldest entries if cache grows too large
        if len(_airsnitch_last_alert) > _AIRSNITCH_ALERT_MAX_SIZE:
            oldest = sorted(_airsnitch_last_alert, key=_airsnitch_last_alert.get)[:500]
            for k in oldest:
                del _airsnitch_last_alert[k]
    return False


def prune_airsnitch_throttle_cache(now: float = None):
    """Remove stale entries from _airsnitch_last_alert. Called by memory_pruner."""
    if now is None:
        now = time.time()
    with _airsnitch_lock:
        # Prune entries older than one cooldown period for more aggressive cleanup
        cutoff = now - _AIRSNITCH_ALERT_COOLDOWN
        stale = [k for k, ts in _airsnitch_last_alert.items() if ts < cutoff]
        for k in stale:
            del _airsnitch_last_alert[k]
        # If still above 500 entries, keep only the 500 most recent
        if len(_airsnitch_last_alert) > 500:
            sorted_entries = sorted(_airsnitch_last_alert.items(), key=lambda x: x[1])
            excess = sorted_entries[:-500]
            for k, _ in excess:
                del _airsnitch_last_alert[k]


# ── Main Packet Dispatcher ───────────────────────────────────────

def packet_handler(pkt):
    global _pcap_pkt_count
    try:
        if state.pcap_active:
            writer = state.pcap_writer  # snapshot ref
            if writer:
                try:
                    writer.write(pkt)
                except (ValueError, OSError):
                    pass  # writer closed between check and write
                _pcap_pkt_count += 1
                if _pcap_pkt_count >= 1000:
                    _pcap_pkt_count = 0
                    check_pcap_rotation()

        if pkt.haslayer(Dot11Beacon):
            handle_beacon(pkt)
        elif pkt.haslayer(Dot11ProbeReq):
            handle_probe_request(pkt)
        elif pkt.haslayer(Dot11ProbeResp):
            handle_probe_response(pkt)
        elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            handle_deauth(pkt)
        elif pkt.haslayer(Dot11):
            if pkt.type == 0:  # Management
                if pkt.subtype in (0, 1, 2, 3):
                    handle_association(pkt)
                elif pkt.subtype == 11:
                    handle_auth(pkt)
                elif pkt.subtype == 13:
                    handle_action_frame(pkt)
            elif pkt.type == 1:  # Control
                # Phase 3B: Trigger frame detection (subtype 2)
                if pkt.subtype == 2:
                    handle_trigger_frame(pkt)
            elif pkt.type == 2:  # Data
                handle_data_frame(pkt)
                if pkt.haslayer(scapy.EAPOL):
                    handle_eapol(pkt)
        # ── Hunt Mode: feed RSSI for any frame matching target ──────
        if state.hunt_mode and state.hunt_mode.active:
            try:
                rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else None
                if rssi is not None and pkt.haslayer(Dot11):
                    # Check all address fields for target MAC
                    d = pkt[Dot11]
                    for addr in (d.addr1, d.addr2, d.addr3):
                        if addr and addr.lower() == state.hunt_mode.target_mac:
                            state.hunt_mode.feed_rssi(addr, rssi, float(pkt.time))
                            break
            except Exception as e:
                logger.debug(f"Hunt mode address matching error: {e}")

    except Exception as e:
        logger.debug(f"Packet error: {e}")


# ── Auth Filter Controls ─────────────────────────────────────────

def set_ignore_authorized(value: bool):
    global IGNORE_AUTHORIZED
    IGNORE_AUTHORIZED = value


def get_ignore_authorized() -> bool:
    return IGNORE_AUTHORIZED
