"""Aegis-6 Data Frame Handler — 802.11 data frame processing with rules integration."""

from __future__ import annotations

import logging
import threading
from typing import Optional, Tuple, Any

from scapy.layers.dot11 import Dot11

try:
    from scapy.layers.dot11 import Dot11CCMP
except ImportError:
    Dot11CCMP = None
try:
    from scapy.layers.dot11 import Dot11WEP
except ImportError:
    Dot11WEP = None

from constants import DEFAULT_RSSI_DBM, MIN_RSSI_DBM, MAX_RSSI_DBM, ROGUE_MESH_ALERT_COOLDOWN_SECS, GATEWAY_CANDIDATES_MAX_SIZE
from state import state
from handlers.common import validate_mac
from detection.esp_mesh import track_mesh_association
from models import AlertRecord, DeviceState, TransmitEvent
from oui import get_vendor
from analysis import (
    check_gtk_abuse, check_port_stealing, check_gateway_bounce,
    check_broadcast_reflection, check_mac_spoofing,
    track_vendor_cluster, track_broadcast_relay, check_broadcast_relay_pattern,
    track_dual_role, track_sustained_flow, check_sustained_flow,
    check_exfil_pattern, update_seq_tracker, track_frame_size,
    parse_radiotap_he, is_mac_randomized, record_detection_hit,
    check_duration_nav_anomaly,
)
from engines.countermeasures import execute_countermeasure
from handlers.shared import airsnitch_throttled, enqueue_alert_nowait

logger = logging.getLogger(__name__)

_gateway_candidates: dict = {}
_gateway_candidate_lock = threading.Lock()
_GATEWAY_CANDIDATES_MAX = GATEWAY_CANDIDATES_MAX_SIZE


def _track_potential_gateway(sa_mac: str, dest_mac: str) -> None:
    """Auto-detect gateways from traffic patterns."""
    sa = sa_mac.lower()
    if sa in state.known_gateways:
        return

    with _gateway_candidate_lock:
        if sa not in _gateway_candidates and len(_gateway_candidates) >= _GATEWAY_CANDIDATES_MAX:
            min_key = min(_gateway_candidates, key=lambda k: len(_gateway_candidates[k]))
            _gateway_candidates.pop(min_key, None)

        if sa not in _gateway_candidates:
            _gateway_candidates[sa] = set()
        _gateway_candidates[sa].add(dest_mac.lower())

        if len(_gateway_candidates[sa]) >= 5:
            state.known_gateways.add(sa)
            logger.debug(f"Auto-detected gateway MAC: {sa} "
                        f"(seen delivering to {len(_gateway_candidates[sa])} clients)")
            _gateway_candidates.pop(sa, None)


def _resolve_data_frame_bssid(dot11: Any, fc: int) -> tuple[str | None, bool, bool, bool, int, str, str, str]:
    """Resolve BSSID from ToDS/FromDS bits; return (bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3)."""
    to_ds = bool(fc & 0x01)
    from_ds = bool(fc & 0x02)
    is_protected = bool(fc & 0x40)
    seq = (dot11.SC >> 4) & 0xFFF

    src = dot11.addr2
    dst = dot11.addr1
    addr3 = dot11.addr3

    if to_ds and not from_ds:
        bssid = dst
    elif from_ds and not to_ds:
        bssid = src
    else:
        bssid = addr3 or src or dst

    return (bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3)


def _extract_ccmp_key_id(pkt, dot11, is_protected: bool, to_ds: bool, from_ds: bool, src: str, dst: str) -> int:
    """Extract CCMP Key ID (returns -1 if not found)."""
    if not is_protected:
        return -1

    key_id = -1

    if Dot11CCMP is not None and pkt.haslayer(Dot11CCMP):
        try:
            key_id = pkt[Dot11CCMP].key_id
        except AttributeError as e:
            logger.debug(f"Dot11CCMP key_id attribute not found: {e}")

    if key_id == -1 and Dot11WEP is not None:
        try:
            if pkt.haslayer(Dot11WEP):
                wep = pkt[Dot11WEP]
                key_id = (wep.keyid >> 6) & 0x03
        except AttributeError as e:
            logger.debug(f"Dot11WEP keyid attribute not found: {e}")

    if key_id == -1:
        try:
            raw = bytes(pkt)
            hdr_len = 24
            if dot11.subtype >= 8:
                hdr_len += 2
            if to_ds and from_ds:
                hdr_len += 6
            if len(raw) > hdr_len + 3:
                key_id = (raw[hdr_len + 3] >> 6) & 0x03
        except Exception as e:
            logger.error(f"Failed to extract key_id from raw bytes for {src or dst}: {e}")

    return key_id


def _track_data_device(src: str, timestamp: float, signal_dbm: int):
    """Update device_history for data frame sources.

    LOCKS: Acquires state.lock (reads/writes device_history).
    """
    if not validate_mac(src):
        return

    with state.lock:
        if src in state.device_history:
            dev = state.device_history[src]
            dev.last_seen = timestamp
            dev.frame_count += 1
            dev.signal_history.append(signal_dbm)
            dev.times.append(timestamp)
        else:
            dev = DeviceState(first_seen=timestamp, last_seen=timestamp)
            dev.times = [timestamp]
            dev.signal_history = [signal_dbm]
            dev.frame_count = 1
            dev.vendor = get_vendor(src)
            dev.device_type = "WIFI"
            dev.last_ssid = ""
            state.device_history[src] = dev


def _run_airsnitch_data_detectors(bssid: str, src: str, dst: str, addr3: str, key_id: int,
                                   seq: int, signal_dbm: int, from_ds: bool, to_ds: bool,
                                   is_protected: bool, timestamp: float, frame_size: int):
    """Run AirSnitch checks: GTK abuse, broadcast reflection, port stealing, gateway bounce, MAC spoofing."""
    from analysis import is_authorized_or_mesh_sibling

    if key_id in (1, 2):
        gtk_result = check_gtk_abuse(bssid=bssid, addr1=dst, addr2=src, addr3=addr3,
                                     key_id=key_id, seq=seq, rssi=signal_dbm,
                                     from_ds=from_ds, to_ds=to_ds, is_protected=is_protected)
        if gtk_result and not airsnitch_throttled("GTK_ABUSE", src or bssid, timestamp):
            if not is_authorized_or_mesh_sibling(src or bssid):
                alert = AlertRecord(timestamp=timestamp, bssid=src or bssid,
                                  anomaly_type="GTK_ABUSE", severity="HIGH",
                                  details=gtk_result, channel=state.current_channel)
                enqueue_alert_nowait(alert, "GTK_ABUSE")

    if to_ds and not from_ds:
        bcast_result = check_broadcast_reflection(src_mac=src, addr3=addr3,
                                                 to_ds=to_ds, from_ds=from_ds, timestamp=timestamp)
        if bcast_result and not airsnitch_throttled("BROADCAST_REFLECTION", src, timestamp):
            alert = AlertRecord(timestamp=timestamp, bssid=src,
                              anomaly_type="BROADCAST_REFLECTION", severity="HIGH",
                              details=bcast_result, channel=state.current_channel)
            enqueue_alert_nowait(alert, "BROADCAST_REFLECTION")

    if to_ds and not from_ds and src:
        port_result = check_port_stealing(src_mac=src, bssid=dst, dest_mac=addr3, timestamp=timestamp)
        if port_result and not airsnitch_throttled("PORT_STEALING", src, timestamp):
            alert = AlertRecord(timestamp=timestamp, bssid=src,
                              anomaly_type="PORT_STEALING", severity="HIGH",
                              details=port_result, channel=state.current_channel)
            enqueue_alert_nowait(alert, "PORT_STEALING")

    if state.known_gateways:
        bounce_src = src if to_ds and not from_ds else (addr3 if from_ds and not to_ds else src)
        bounce_dst = addr3 if to_ds and not from_ds else (dst if from_ds and not to_ds else addr3)
        bounce_result = check_gateway_bounce(src_mac=bounce_src, dest_mac=bounce_dst, bssid=bssid,
                                            from_ds=from_ds, to_ds=to_ds, timestamp=timestamp,
                                            frame_size=frame_size)
        if bounce_result and not airsnitch_throttled("GATEWAY_BOUNCE", bounce_src, timestamp):
            alert = AlertRecord(timestamp=timestamp, bssid=bounce_src,
                              anomaly_type="GATEWAY_BOUNCE", severity="MEDIUM",
                              details=bounce_result, channel=state.current_channel)
            enqueue_alert_nowait(alert, "GATEWAY_BOUNCE")

    if src and src != "ff:ff:ff:ff:ff:ff":
        spoof_result = check_mac_spoofing(src_mac=src)
        if spoof_result and not airsnitch_throttled("MAC_SPOOFING", src, timestamp):
            alert = AlertRecord(timestamp=timestamp, bssid=src,
                              anomaly_type="MAC_SPOOFING", severity="HIGH",
                              details=spoof_result, channel=state.current_channel)
            enqueue_alert_nowait(alert, "MAC_SPOOFING")


def _run_mesh_data_detection(src: str, dst: str, addr3: str, bssid: str, to_ds: bool,
                              from_ds: bool, dot11, timestamp: float, frame_size: int):
    """Rogue mesh detection: broadcast relay, vendor cluster, frame size, dual-role, sustained flow, WDS.

    LOCKS: Acquires state.lock (reads/writes device_history for WDS peers).
    """
    if not validate_mac(src):
        return

    is_broadcast_frame = (
        (dst and dst.lower() == "ff:ff:ff:ff:ff:ff") or
        (addr3 and addr3.lower() == "ff:ff:ff:ff:ff:ff")
    )
    track_broadcast_relay(src, timestamp, is_broadcast_frame, frame_size)
    track_vendor_cluster(src, timestamp)
    track_frame_size(src, frame_size)

    if bssid and src.upper() != bssid.upper():
        track_dual_role(src, timestamp, "client")

    if dst and dst.lower() != "ff:ff:ff:ff:ff:ff":
        track_sustained_flow(src, dst, timestamp, frame_size)

    from analysis import is_authorized_or_mesh_sibling
    _src_authorized = is_authorized_or_mesh_sibling(src)

    relay_result = check_broadcast_relay_pattern(src, timestamp)
    if relay_result and not _src_authorized and not airsnitch_throttled("BROADCAST_RELAY", src, timestamp):
        state.emit_alert(anomaly_type="ROGUE_MESH", bssid=src, severity="HIGH",
                        details=relay_result, cooldown=ROGUE_MESH_ALERT_COOLDOWN_SECS)

    flow_result = check_sustained_flow(src, timestamp)
    if flow_result and not _src_authorized and not airsnitch_throttled("SUSTAINED_FLOW", src, timestamp):
        record_detection_hit(src, "sustained_flow", timestamp)
        state.emit_alert(anomaly_type="ROGUE_MESH", bssid=src, severity="HIGH",
                        details=flow_result, cooldown=ROGUE_MESH_ALERT_COOLDOWN_SECS)

    if relay_result:
        record_detection_hit(src, "broadcast_relay", timestamp)

    if to_ds and from_ds:
        wds_src = getattr(dot11, 'addr4', None)
        if wds_src:
            with state.lock:
                dev = state.device_history.get(src)
                if dev:
                    dev.wds_peers.add(wds_src)


def handle_data_frame(pkt: Any) -> None:
    """Process data frames — feeds rules engine, correlation, exfil, and AirSnitch detectors.

    LOCKS: Acquires state.lock (reads/writes nav_anomaly_hits, association_map, unassociated_data_devices, data_only_devices, device_history, burst_bytes, burst_log).
    """
    if not pkt.haslayer(Dot11):
        return

    dot11 = pkt[Dot11]
    fc = dot11.FCfield

    bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3 = _resolve_data_frame_bssid(dot11, fc)
    if not bssid:
        return

    timestamp = float(pkt.time)
    frame_size = len(pkt)
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM
    signal_dbm = max(MIN_RSSI_DBM, min(MAX_RSSI_DBM, signal_dbm))

    key_id = _extract_ccmp_key_id(pkt, dot11, is_protected, to_ds, from_ds, src, dst)

    parse_radiotap_he(pkt)

    if src and src != "ff:ff:ff:ff:ff:ff":
        _randomized = is_mac_randomized(src)

    if src and src != "ff:ff:ff:ff:ff:ff":
        update_seq_tracker(src, seq, signal_dbm, timestamp)

    nav_result = check_duration_nav_anomaly(pkt)
    if nav_result and bssid:
        with state.lock:
            if not isinstance(state.nav_anomaly_hits, dict) or bssid not in state.nav_anomaly_hits:
                state.nav_anomaly_hits.setdefault(bssid, [])
            state.nav_anomaly_hits[bssid].append(timestamp)

    if from_ds and not to_ds and addr3 and dst:
        if (addr3.lower() != "ff:ff:ff:ff:ff:ff" and dst.lower() != "ff:ff:ff:ff:ff:ff"):
            _track_potential_gateway(addr3, dst)

    _track_data_device(src, timestamp, signal_dbm)

    if src and src != "ff:ff:ff:ff:ff:ff":
        with state.lock:
            from detection.mesh import _is_authorized_inline
            if src not in state.association_map and not _is_authorized_inline(src):
                if src not in state.data_only_devices:
                    state.data_only_devices[src] = timestamp
                state.unassociated_data_devices.add(src)

    _run_mesh_data_detection(src, dst, addr3, bssid, to_ds, from_ds, dot11, timestamp, frame_size)
    _run_airsnitch_data_detectors(bssid, src, dst, addr3, key_id, seq, signal_dbm, from_ds, to_ds,
                                  is_protected, timestamp, frame_size)

    track_mesh_association(src, dst, bssid, to_ds, from_ds, timestamp)

    if state.identity_engine and src and src != "ff:ff:ff:ff:ff:ff":
        try:
            state.identity_engine.observe(mac=src, fingerprint=None, clock_skew=None,
                                         ie_types=None, rssi=signal_dbm,
                                         channel=state.current_channel, timestamp=timestamp)
        except Exception as e:
            logger.debug(f"Identity observe error (data): {e}")

    if state.behavioral_engine and state.identity_engine:
        try:
            ident = state.identity_engine.get_identity(src)
            if ident:
                state.behavioral_engine.record_appearance(ident.identity_id, timestamp, signal_dbm, "DATA")
        except Exception as e:
            logger.debug(f"Behavioral record error (data): {e}")

    if state.zone_engine and src and src != "ff:ff:ff:ff:ff:ff":
        try:
            state.zone_engine.update_zone(src, signal_dbm)
        except Exception as e:
            logger.error(f"Failed to update zone for source MAC {src}: {e}")

    if state.burst_detector:
        state.burst_detector.add_frame(bssid, timestamp, frame_size)

    if state.correlation_engine:
        event = TransmitEvent(timestamp=timestamp, bssid=bssid, signal_dbm=signal_dbm,
                            frame_size=frame_size, channel=state.current_channel)
        state.correlation_engine.add_event(event)

    exfil_type = check_exfil_pattern(bssid, timestamp, frame_size)
    if exfil_type:
        alert = AlertRecord(timestamp=timestamp, bssid=bssid, anomaly_type=exfil_type,
                          severity="HIGH", details=f"Traffic pattern: {exfil_type}, frame_size={frame_size}",
                          channel=state.current_channel)
        enqueue_alert_nowait(alert, exfil_type)

    with state.lock:
        dev = state.device_history.get(bssid)
        if dev:
            dev.burst_bytes += frame_size
            dev.burst_log.append((timestamp, frame_size))

    if state.rules_engine:
        with state.lock.read():
            dev = state.device_history.get(bssid)
            he = dev.he_capable if dev else False
            ssid = dev.last_ssid if dev else ""
            vendor = dev.vendor if dev else get_vendor(bssid)
        ctx = {
            "ssid": ssid, "security": "", "vendor": vendor, "device_type": "WIFI",
            "he_capable": he, "signal_dbm": signal_dbm, "channel": state.current_channel,
            "frame_type": "DATA",
        }
        triggered = state.rules_engine.evaluate_device(bssid, ctx)
        for t in triggered:
            if t["severity"] in ("CRITICAL", "HIGH"):
                rule_id = t.get("rule_id", "")
                if "MESH" in rule_id or "CHAIN" in rule_id:
                    execute_countermeasure(bssid, rule_id)
