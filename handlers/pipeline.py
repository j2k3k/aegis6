"""
Packet pipeline: main dispatcher and throttling controls.
Routes packets to handler modules and manages alert throttling.
"""

from __future__ import annotations

import logging
import threading
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth, Dot11Disas
from scapy.layers.eap import EAPOL

from constants import PCAP_ROTATION_PACKET_THRESHOLD
from state import state
from system_control import check_pcap_rotation

from handlers.beacon import handle_beacon
from handlers.probe import handle_probe_request, handle_probe_response
from handlers.mgmt import handle_deauth, handle_association, handle_auth, handle_action_frame, handle_eapol, handle_trigger_frame
from handlers.data import handle_data_frame
from handlers.shared import (  # noqa: F401
    airsnitch_throttled, prune_airsnitch_throttle_cache,
    _AIRSNITCH_ALERT_COOLDOWN, _airsnitch_last_alert,
)

# Backward-compat aliases (tests and wifi_handler import the underscore-prefixed names)
_airsnitch_throttled = airsnitch_throttled

logger = logging.getLogger(__name__)

# Module-level counter for throttling rotation checks (thread-safe)
_pcap_pkt_count = 0
_pcap_pkt_lock = threading.Lock()

IGNORE_AUTHORIZED = False

# Lightweight diagnostics surfaced by the learning troubleshooting endpoint.
_PACKET_DIAGNOSTICS = {
    "total": 0,
    "beacon": 0,
    "probe_req": 0,
    "probe_resp": 0,
    "deauth": 0,
    "data": 0,
    "other": 0,
    "no_dot11": 0,
    "last_non_dot11": "",
}


def get_packet_diagnostics() -> dict[str, int | str]:
    """Return a snapshot of packet dispatcher diagnostics."""
    return dict(_PACKET_DIAGNOSTICS)


# ── Main Packet Dispatcher ───────────────────────────────────────

def packet_handler(pkt: any) -> None:
    global _pcap_pkt_count
    _PACKET_DIAGNOSTICS["total"] += 1
    try:
        if state.pcap_active:
            writer = state.pcap_writer  # snapshot ref
            if writer:
                try:
                    writer.write(pkt)
                except (ValueError, OSError) as e:
                    # writer closed between check and write — legitimate race condition
                    logger.debug(f"PCAP writer error (expected if closed): {e}")
                with _pcap_pkt_lock:
                    _pcap_pkt_count += 1
                    should_rotate = _pcap_pkt_count >= PCAP_ROTATION_PACKET_THRESHOLD
                    if should_rotate:
                        _pcap_pkt_count = 0
                if should_rotate:
                    check_pcap_rotation()

        # ── Feed alert PCAP ring buffer ───────────────────────
        try:
            from engines.pcap_on_alert import alert_pcap
            alert_pcap.feed(pkt)
        except Exception as e:
            logger.debug(f"Alert PCAP feed error: {e}")

        # ── Spectrum analysis ─────────────────────────────────
        try:
            from engines.spectrum_anomaly import spectrum_analyzer
            if pkt.haslayer(Dot11):
                rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else 0
                noise = getattr(pkt, 'dBm_AntNoise', 0) or 0
                if state.current_channel:
                    spectrum_analyzer.feed_packet(state.current_channel, rssi, noise)
        except Exception as e:
            logger.debug(f"Spectrum feed error: {e}")

        # ── Coverage tracking ─────────────────────────────────
        try:
            from engines.coverage_analysis import coverage_analyzer
            if state.current_channel:
                coverage_analyzer.record_channel_visit(state.current_channel)
        except Exception as e:
            logger.debug(f"Coverage feed error: {e}")

        if pkt.haslayer(Dot11Beacon):
            _PACKET_DIAGNOSTICS["beacon"] += 1
            handle_beacon(pkt)
        elif pkt.haslayer(Dot11ProbeReq):
            _PACKET_DIAGNOSTICS["probe_req"] += 1
            handle_probe_request(pkt)
        elif pkt.haslayer(Dot11ProbeResp):
            _PACKET_DIAGNOSTICS["probe_resp"] += 1
            handle_probe_response(pkt)
        elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            _PACKET_DIAGNOSTICS["deauth"] += 1
            handle_deauth(pkt)
        elif pkt.haslayer(Dot11):
            if pkt.type == 0:  # Management
                if pkt.subtype == 8:
                    # Beacon without Dot11Beacon layer (driver/scapy compat)
                    _PACKET_DIAGNOSTICS["beacon"] += 1
                    handle_beacon(pkt)
                elif pkt.subtype in (0, 1, 2, 3):
                    handle_association(pkt)
                elif pkt.subtype == 5:
                    # Probe response without Dot11ProbeResp layer
                    handle_probe_response(pkt)
                elif pkt.subtype == 11:
                    handle_auth(pkt)
                elif pkt.subtype == 13:
                    handle_action_frame(pkt)
                else:
                    _PACKET_DIAGNOSTICS["other"] += 1
            elif pkt.type == 1:  # Control
                # Phase 3B: Trigger frame detection (subtype 2)
                if pkt.subtype == 2:
                    handle_trigger_frame(pkt)
                else:
                    _PACKET_DIAGNOSTICS["other"] += 1
            elif pkt.type == 2:  # Data
                _PACKET_DIAGNOSTICS["data"] += 1
                handle_data_frame(pkt)
                if pkt.haslayer(EAPOL):
                    handle_eapol(pkt)
            else:
                _PACKET_DIAGNOSTICS["other"] += 1
        else:
            _PACKET_DIAGNOSTICS["no_dot11"] += 1
            _PACKET_DIAGNOSTICS["last_non_dot11"] = (
                pkt.summary()[:100] if hasattr(pkt, 'summary') else str(type(pkt))
            )
        # ── Hunt Mode: feed RSSI for any frame matching target ──────
        target_device_type = getattr(state.hunt_mode, "target_device_type", None) if state.hunt_mode else None
        if not isinstance(target_device_type, str) or not target_device_type:
            target_device_type = "WIFI"
        if (
            state.hunt_mode
            and state.hunt_mode.active
            and target_device_type == "WIFI"
        ):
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
        logger.warning(f"Packet handler error: {type(e).__name__}: {e}")


# ── Auth Filter Controls ─────────────────────────────────────────

def set_ignore_authorized(value: bool):
    global IGNORE_AUTHORIZED
    IGNORE_AUTHORIZED = value


def get_ignore_authorized() -> bool:
    return IGNORE_AUTHORIZED
