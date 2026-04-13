"""Packet pipeline: dispatcher and throttling controls."""

from __future__ import annotations

import logging
import threading
from typing import Any, TypedDict, cast
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth, Dot11Disas
from scapy.layers.eap import EAPOL

from constants import PCAP_ROTATION_PACKET_THRESHOLD
from state import state
from system_control import check_pcap_rotation

from handlers.beacon import handle_beacon
from handlers.probe import handle_probe_request, handle_probe_response
from handlers.mgmt import handle_deauth, handle_association, handle_auth, handle_action_frame, handle_eapol, handle_trigger_frame
from handlers.data import handle_data_frame
from handlers.shared import airsnitch_throttled, prune_airsnitch_throttle_cache, _AIRSNITCH_ALERT_COOLDOWN, _airsnitch_last_alert
from utils.perf_metrics import perf
from config import CONFIG
from device_classifier import quick_classify
from oui import get_vendor

_airsnitch_throttled = airsnitch_throttled

logger = logging.getLogger(__name__)

_pcap_pkt_count = 0
_pcap_pkt_lock = threading.Lock()
IGNORE_AUTHORIZED = False


class _PacketDiagnostics(TypedDict):
    total: int
    beacon: int
    probe_req: int
    probe_resp: int
    deauth: int
    data: int
    other: int
    no_dot11: int
    filtered: int
    last_non_dot11: str


_PACKET_DIAGNOSTICS: _PacketDiagnostics = {
    "total": 0, "beacon": 0, "probe_req": 0, "probe_resp": 0,
    "deauth": 0, "data": 0, "other": 0, "no_dot11": 0, "filtered": 0,
    "last_non_dot11": "",
}


# ── Ingestion Filter Gate ──────────────────────────────────────────

def _get_filters() -> dict:
    """Read current ingestion filter config. Called per-packet but dict lookup is cheap."""
    val = CONFIG.get("ingestion_filters", {})
    return val if isinstance(val, dict) else {}


def _frame_type_allowed(pkt) -> bool:
    """Check frame-type filter. Returns False to drop the packet.

    Uses 802.11 type/subtype for consistent classification:
      - beacons: subtype 8 (beacon) — probe responses are under "probes"
      - probes: subtype 4 (probe req), subtype 5 (probe resp)
      - deauth: subtype 10 (disassoc), subtype 12 (deauth)
      - management: all other type-0 subtypes (assoc, auth, action)
      - control: type 1
      - data: type 2
    """
    if not pkt.haslayer(Dot11):
        return True
    filters = _get_filters().get("frame_types", {})
    d = pkt[Dot11]
    if d.type == 0:  # Management
        if d.subtype == 8 or pkt.haslayer(Dot11Beacon):
            return bool(filters.get("beacons", True))
        if d.subtype in (4, 5) or pkt.haslayer(Dot11ProbeReq) or pkt.haslayer(Dot11ProbeResp):
            return bool(filters.get("probes", True))
        if d.subtype in (10, 12) or pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            return bool(filters.get("deauth", True))
        return bool(filters.get("management", True))
    if d.type == 1:
        return bool(filters.get("control", True))
    if d.type == 2:
        return bool(filters.get("data", True))
    return True


def _device_class_allowed(pkt) -> bool:
    """Classify source MAC and check device-class filter. Returns False to drop."""
    filters = _get_filters().get("device_classes", {})
    if not filters or all(filters.values()):
        return True  # Fast path: nothing excluded
    if not pkt.haslayer(Dot11):
        return True
    d = pkt[Dot11]
    src_mac = d.addr2
    if not src_mac:
        return True
    dev_class = quick_classify(
        src_mac,
        device_cache=state.devices if hasattr(state, "devices") else None,
        get_vendor_fn=get_vendor,
    )
    return bool(filters.get(dev_class, True))


def get_packet_diagnostics() -> dict[str, int | str]:
    """Return snapshot of packet dispatcher diagnostics."""
    # TypedDict values are erased to object in .items() — cast through dict()
    return cast(dict[str, int | str], dict(_PACKET_DIAGNOSTICS))


def packet_handler(pkt: Any) -> None:
    global _pcap_pkt_count
    _PACKET_DIAGNOSTICS["total"] += 1
    try:
        if state.pcap_active:
            writer = state.pcap_writer
            if writer:
                try:
                    writer.write(pkt)
                except (ValueError, OSError) as e:
                    logger.debug(f"PCAP writer error (expected if closed): {e}")
                with _pcap_pkt_lock:
                    _pcap_pkt_count += 1
                    should_rotate = _pcap_pkt_count >= PCAP_ROTATION_PACKET_THRESHOLD
                    if should_rotate:
                        _pcap_pkt_count = 0
                if should_rotate:
                    check_pcap_rotation()

        try:
            from engines.pcap_on_alert import alert_pcap
            alert_pcap.feed(pkt)
        except Exception as e:
            logger.debug(f"Alert PCAP feed error: {e}")

        try:
            from engines.spectrum_anomaly import spectrum_analyzer
            if pkt.haslayer(Dot11):
                rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else 0
                noise = getattr(pkt, 'dBm_AntNoise', 0) or 0
                if state.current_channel:
                    spectrum_analyzer.feed_packet(state.current_channel, rssi, noise)
        except Exception as e:
            logger.debug(f"Spectrum feed error: {e}")

        try:
            from engines.coverage_analysis import coverage_analyzer
            if state.current_channel:
                coverage_analyzer.record_channel_visit(state.current_channel)
        except Exception as e:
            logger.debug(f"Coverage feed error: {e}")

        # ── Ingestion filter gate ──────────────────────────────────
        # Everything below touches handlers → emit_signal() → DB.
        # Dropping here means zero DB writes for filtered packets.
        # Bypass filters during learning mode (wizard scan) — the scan
        # relies on beacons to discover infrastructure regardless of focus.
        _learning = state.learning_mode  # cache once to avoid TOCTOU
        if not _frame_type_allowed(pkt):
            _PACKET_DIAGNOSTICS["filtered"] += 1
            if not _learning:
                return
        if not _device_class_allowed(pkt):
            _PACKET_DIAGNOSTICS["filtered"] += 1
            if not _learning:
                return

        if pkt.haslayer(Dot11Beacon):
            _PACKET_DIAGNOSTICS["beacon"] += 1
            with perf.timer("handler.beacon"):
                handle_beacon(pkt)
        elif pkt.haslayer(Dot11ProbeReq):
            _PACKET_DIAGNOSTICS["probe_req"] += 1
            with perf.timer("handler.probe_req"):
                handle_probe_request(pkt)
        elif pkt.haslayer(Dot11ProbeResp):
            _PACKET_DIAGNOSTICS["probe_resp"] += 1
            with perf.timer("handler.probe_resp"):
                handle_probe_response(pkt)
        elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            _PACKET_DIAGNOSTICS["deauth"] += 1
            with perf.timer("handler.deauth"):
                handle_deauth(pkt)
        elif pkt.haslayer(Dot11):
            if pkt.type == 0:
                if pkt.subtype == 8:
                    _PACKET_DIAGNOSTICS["beacon"] += 1
                    with perf.timer("handler.beacon"):
                        handle_beacon(pkt)
                elif pkt.subtype in (0, 1, 2, 3):
                    with perf.timer("handler.assoc"):
                        handle_association(pkt)
                elif pkt.subtype == 5:
                    with perf.timer("handler.probe_resp"):
                        handle_probe_response(pkt)
                elif pkt.subtype == 11:
                    with perf.timer("handler.auth"):
                        handle_auth(pkt)
                elif pkt.subtype == 13:
                    with perf.timer("handler.action"):
                        handle_action_frame(pkt)
                else:
                    _PACKET_DIAGNOSTICS["other"] += 1
            elif pkt.type == 1:
                if pkt.subtype == 2:
                    with perf.timer("handler.trigger"):
                        handle_trigger_frame(pkt)
                else:
                    _PACKET_DIAGNOSTICS["other"] += 1
            elif pkt.type == 2:
                _PACKET_DIAGNOSTICS["data"] += 1
                with perf.timer("handler.data"):
                    handle_data_frame(pkt)
                if pkt.haslayer(EAPOL):
                    with perf.timer("handler.eapol"):
                        handle_eapol(pkt)
            else:
                _PACKET_DIAGNOSTICS["other"] += 1
        else:
            _PACKET_DIAGNOSTICS["no_dot11"] += 1
            _PACKET_DIAGNOSTICS["last_non_dot11"] = (
                pkt.summary()[:100] if hasattr(pkt, 'summary') else str(type(pkt))
            )

        target_device_type = getattr(state.hunt_mode, "target_device_type", None) if state.hunt_mode else None
        if not isinstance(target_device_type, str) or not target_device_type:
            target_device_type = "WIFI"
        if state.hunt_mode and state.hunt_mode.active and target_device_type == "WIFI":
            try:
                rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else None
                if rssi is not None and pkt.haslayer(Dot11):
                    d = pkt[Dot11]
                    for addr in (d.addr1, d.addr2, d.addr3):
                        if addr and addr.lower() == state.hunt_mode.target_mac:
                            state.hunt_mode.feed_rssi(addr, rssi, float(pkt.time))
                            break
            except Exception as e:
                logger.debug(f"Hunt mode address matching error: {e}")

    except Exception as e:
        logger.warning(f"Packet handler error: {type(e).__name__}: {e}")


def set_ignore_authorized(value: bool):
    global IGNORE_AUTHORIZED
    IGNORE_AUTHORIZED = value


def get_ignore_authorized() -> bool:
    return IGNORE_AUTHORIZED
