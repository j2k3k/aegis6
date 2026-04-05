"""
Aegis-6 Data Frame Handler
Processes all 802.11 data frames with rules engine integration.
"""

from __future__ import annotations

import logging
import threading
from typing import Optional, Tuple, Any

from scapy.layers.dot11 import Dot11

# CCMP/WEP layer imports — needed for Key ID extraction in handle_data_frame.
# Imported at module level to avoid per-frame import overhead.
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
from detection.esp_mesh import track_mesh_association
from models import AlertRecord, DeviceState, TransmitEvent
from oui import get_vendor
from analysis import (
    check_gtk_abuse, check_port_stealing, check_gateway_bounce,
    check_broadcast_reflection, check_mac_spoofing,
    track_vendor_cluster, track_broadcast_relay, check_broadcast_relay_pattern,
    track_dual_role, track_sustained_flow, check_sustained_flow,
    check_exfil_pattern,
    update_seq_tracker, track_frame_size,
    parse_radiotap_he, is_mac_randomized,
    record_detection_hit, check_duration_nav_anomaly,
)
from engines.countermeasures import execute_countermeasure
from handlers.shared import airsnitch_throttled, enqueue_alert_nowait

logger = logging.getLogger(__name__)




# ── Data Frame Handler ───────────────────────────────────────────

# ── Gateway auto-detection helper ────────────────────────────────
# Tracks how many distinct destination MACs each source addr3 (SA) sends
# to in FromDS frames. A MAC that sources traffic to 5+ different clients
# is almost certainly the default gateway.
_gateway_candidates: dict = {}  # sa_mac → set of dest_macs
_gateway_candidate_lock = threading.Lock()
_GATEWAY_CANDIDATES_MAX = GATEWAY_CANDIDATES_MAX_SIZE


def _track_potential_gateway(sa_mac: str, dest_mac: str) -> None:
    """
    Called for every FromDS unicast frame with addr3 (SA) and addr1 (DA).
    If a source MAC delivers traffic to 5+ distinct client MACs,
    auto-promote it to known_gateways.
    """
    sa = sa_mac.lower()

    # Already known — skip
    if sa in state.known_gateways:
        return

    with _gateway_candidate_lock:
        # Cap dict size to prevent unbounded growth
        if sa not in _gateway_candidates and len(_gateway_candidates) >= _GATEWAY_CANDIDATES_MAX:
            # Evict the entry with the fewest dest MACs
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
    """
    Resolve BSSID from ToDS/FromDS bits and extract address info.

    Returns: (bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3)
    """
    to_ds = bool(fc & 0x01)
    from_ds = bool(fc & 0x02)
    is_protected = bool(fc & 0x40)
    seq = (dot11.SC >> 4) & 0xFFF

    src = dot11.addr2    # TA/SA
    dst = dot11.addr1    # RA/DA
    addr3 = dot11.addr3  # DA (ToDS) or SA (FromDS)

    # Resolve BSSID based on ToDS/FromDS
    # ToDS=1,FromDS=0: addr1=BSSID(AP), addr2=SA(client), addr3=DA
    # ToDS=0,FromDS=1: addr1=DA(client), addr2=BSSID(AP), addr3=SA
    # ToDS=1,FromDS=1: addr1=RA, addr2=TA, addr3=DA, addr4=SA (WDS)
    # ToDS=0,FromDS=0: IBSS — addr3=BSSID
    if to_ds and not from_ds:
        bssid = dst    # addr1 = AP BSSID
    elif from_ds and not to_ds:
        bssid = src    # addr2 = AP BSSID
    else:
        bssid = addr3 or src or dst  # WDS/IBSS fallback

    return (bssid, to_ds, from_ds, is_protected, seq, src, dst, addr3)


def _extract_ccmp_key_id(pkt, dot11, is_protected: bool, to_ds: bool, from_ds: bool, src: str, dst: str) -> int:
    """
    Extract CCMP Key ID through 3 methods: Dot11CCMP, Dot11WEP, raw bytes.
    Returns key_id int (-1 if not found or not protected).
    """
    if not is_protected:
        return -1

    key_id = -1

    # Method 1: Scapy Dot11CCMP layer (scapy >= 2.5)
    if Dot11CCMP is not None and pkt.haslayer(Dot11CCMP):
        try:
            key_id = pkt[Dot11CCMP].key_id
        except AttributeError as e:
            logger.debug(f"Dot11CCMP key_id attribute not found: {e}")

    # Method 2: Scapy Dot11WEP layer (older scapy, also matches CCMP)
    if key_id == -1 and Dot11WEP is not None:
        try:
            if pkt.haslayer(Dot11WEP):
                wep = pkt[Dot11WEP]
                key_id = (wep.keyid >> 6) & 0x03
        except AttributeError as e:
            logger.debug(f"Dot11WEP keyid attribute not found: {e}")

    # Method 3: Raw bytes fallback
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
    """
    Update device_history for data frame sources (creates DeviceState if new).
    Tracks last_seen, frame_count, signals, and times.
    """
    if not src or src == "ff:ff:ff:ff:ff:ff":
        return

    with state.lock:
        if src in state.device_history:
            dev = state.device_history[src]
            dev.last_seen = timestamp
            dev.frame_count += 1
            dev.signal_history.append(signal_dbm)
            dev.times.append(timestamp)
        else:
            dev = DeviceState(
                first_seen=timestamp, last_seen=timestamp,
            )
            dev.times.append(timestamp)
            dev.signal_history.append(signal_dbm)
            dev.frame_count = 1
            dev.vendor = get_vendor(src)
            dev.device_type = "WIFI"
            dev.last_ssid = ""
            state.device_history[src] = dev


def _run_airsnitch_data_detectors(bssid: str, src: str, dst: str, addr3: str, key_id: int,
                                   seq: int, signal_dbm: int, from_ds: bool, to_ds: bool,
                                   is_protected: bool, timestamp: float, frame_size: int):
    """
    Run all AirSnitch checks: GTK abuse, broadcast reflection, port stealing,
    gateway bounce, MAC spoofing. Each generates alerts if detected.
    """
    # GTK Abuse Detection
    if key_id in (1, 2):
        gtk_result = check_gtk_abuse(
            bssid=bssid, addr1=dst, addr2=src, addr3=addr3,
            key_id=key_id, seq=seq, rssi=signal_dbm,
            from_ds=from_ds, to_ds=to_ds, is_protected=is_protected,
        )
        if gtk_result and not airsnitch_throttled("GTK_ABUSE", src or bssid, timestamp):
            from analysis import is_authorized_or_mesh_sibling
            _gtk_bssid = src or bssid
            if not is_authorized_or_mesh_sibling(_gtk_bssid):
                alert = AlertRecord(
                    timestamp=timestamp, bssid=_gtk_bssid,
                    anomaly_type="GTK_ABUSE", severity="HIGH",
                    details=gtk_result,
                    channel=state.current_channel,
                )
                enqueue_alert_nowait(alert, "GTK_ABUSE")

    # Broadcast Reflection Detection
    if to_ds and not from_ds:
        bcast_result = check_broadcast_reflection(
            src_mac=src, addr3=addr3,
            to_ds=to_ds, from_ds=from_ds,
            timestamp=timestamp,
        )
        if bcast_result and not airsnitch_throttled("BROADCAST_REFLECTION", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="BROADCAST_REFLECTION", severity="HIGH",
                details=bcast_result,
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "BROADCAST_REFLECTION")

    # Port Stealing Detection
    if to_ds and not from_ds and src:
        port_result = check_port_stealing(
            src_mac=src, bssid=dst,  # In ToDS: addr1=RA(AP BSSID)
            dest_mac=addr3, timestamp=timestamp,
        )
        if port_result and not airsnitch_throttled("PORT_STEALING", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="PORT_STEALING", severity="HIGH",
                details=port_result,
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "PORT_STEALING")

    # Gateway Bounce Detection
    if state.known_gateways:
        if to_ds and not from_ds:
            bounce_src = src
            bounce_dst = addr3
        elif from_ds and not to_ds:
            bounce_src = addr3
            bounce_dst = dst
        else:
            bounce_src = src
            bounce_dst = addr3
        bounce_result = check_gateway_bounce(
            src_mac=bounce_src, dest_mac=bounce_dst,
            bssid=bssid, from_ds=from_ds, to_ds=to_ds,
            timestamp=timestamp, frame_size=frame_size,
        )
        if bounce_result and not airsnitch_throttled("GATEWAY_BOUNCE", bounce_src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=bounce_src,
                anomaly_type="GATEWAY_BOUNCE", severity="MEDIUM",
                details=bounce_result,
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "GATEWAY_BOUNCE")

    # MAC Spoofing Detection
    if src and src != "ff:ff:ff:ff:ff:ff":
        spoof_result = check_mac_spoofing(src_mac=src)
        if spoof_result and not airsnitch_throttled("MAC_SPOOFING", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="MAC_SPOOFING", severity="HIGH",
                details=spoof_result,
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "MAC_SPOOFING")


def _run_mesh_data_detection(src: str, dst: str, addr3: str, bssid: str, to_ds: bool,
                              from_ds: bool, dot11, timestamp: float, frame_size: int):
    """
    Rogue mesh detection: broadcast relay, vendor cluster, frame size,
    dual-role, sustained flow, and WDS detection.
    """
    if not src or src == "ff:ff:ff:ff:ff:ff":
        return

    # Broadcast relay + vendor cluster + frame size tracking
    is_broadcast_frame = (
        dst and dst.lower() == "ff:ff:ff:ff:ff:ff"
    ) or (
        addr3 and addr3.lower() == "ff:ff:ff:ff:ff:ff"
    )
    track_broadcast_relay(src, timestamp, is_broadcast_frame, frame_size)
    track_vendor_cluster(src, timestamp)
    track_frame_size(src, frame_size)

    # Dual-role detection
    if bssid and src.upper() != bssid.upper():
        track_dual_role(src, timestamp, "client")

    # Sustained flow tracking
    if dst and dst.lower() != "ff:ff:ff:ff:ff:ff":
        track_sustained_flow(src, dst, timestamp, frame_size)

    # Skip ROGUE_MESH checks for authorized devices and mesh siblings
    from analysis import is_authorized_or_mesh_sibling
    _src_authorized = is_authorized_or_mesh_sibling(src)

    # Check for broadcast relay pattern
    relay_result = check_broadcast_relay_pattern(src, timestamp)
    if relay_result and not _src_authorized and not airsnitch_throttled("BROADCAST_RELAY", src, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=src,
            severity="HIGH", details=relay_result,
            cooldown=ROGUE_MESH_ALERT_COOLDOWN_SECS,
        )

    # Check sustained data flow
    flow_result = check_sustained_flow(src, timestamp)
    if flow_result and not _src_authorized and not airsnitch_throttled("SUSTAINED_FLOW", src, timestamp):
        record_detection_hit(src, "sustained_flow", timestamp)
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=src,
            severity="HIGH", details=flow_result,
            cooldown=ROGUE_MESH_ALERT_COOLDOWN_SECS,
        )

    # Record detection hits
    if relay_result:
        record_detection_hit(src, "broadcast_relay", timestamp)

    # WDS/4-addr frame detection
    if to_ds and from_ds:
        wds_src = getattr(dot11, 'addr4', None)
        if wds_src:
            with state.lock:
                dev = state.device_history.get(src)
                if dev:
                    dev.wds_peers.add(wds_src)


def handle_data_frame(pkt: Any) -> None:
    """Process data frames — feeds rules engine, correlation, exfil, and AirSnitch detectors."""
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
    signal_dbm = max(MIN_RSSI_DBM, min(MAX_RSSI_DBM, signal_dbm))  # Clamp to valid dBm range

    key_id = _extract_ccmp_key_id(pkt, dot11, is_protected, to_ds, from_ds, src, dst)

    # Phase 1B: Radiotap HE per-frame metadata on data frames
    parse_radiotap_he(pkt)

    # Phase 2B: Flag randomized MAC on data frames
    if src and src != "ff:ff:ff:ff:ff:ff":
        _randomized = is_mac_randomized(src)
        # Set on signal record below if we had one

    # Centralized SN/RSSI tracking (once per frame)
    # Must run BEFORE check_port_stealing and check_mac_spoofing
    if src and src != "ff:ff:ff:ff:ff:ff":
        update_seq_tracker(src, seq, signal_dbm, timestamp)

    # Phase 3C: Duration/NAV covert channel — accumulate hits per-BSSID
    nav_result = check_duration_nav_anomaly(pkt)
    if nav_result and bssid:
        with state.lock:
            # Ensure nav_anomaly_hits is a defaultdict; if not, use setdefault()
            if not isinstance(state.nav_anomaly_hits, dict) or bssid not in state.nav_anomaly_hits:
                state.nav_anomaly_hits.setdefault(bssid, [])
            state.nav_anomaly_hits[bssid].append(timestamp)

    # Auto-detect gateways from traffic patterns
    if from_ds and not to_ds and addr3 and dst:
        if (addr3.lower() != "ff:ff:ff:ff:ff:ff" and
                dst.lower() != "ff:ff:ff:ff:ff:ff"):
            _track_potential_gateway(addr3, dst)

    _track_data_device(src, timestamp, signal_dbm)

    # Track unassociated data devices
    if src and src != "ff:ff:ff:ff:ff:ff":
        with state.lock:
            from detection.mesh import _is_authorized_inline
            if src not in state.association_map and not _is_authorized_inline(src):
                if src not in state.data_only_devices:
                    state.data_only_devices[src] = timestamp
                state.unassociated_data_devices.add(src)

    _run_mesh_data_detection(src, dst, addr3, bssid, to_ds, from_ds, dot11, timestamp, frame_size)
    _run_airsnitch_data_detectors(bssid, src, dst, addr3, key_id, seq, signal_dbm, from_ds, to_ds, is_protected, timestamp, frame_size)

    # ESP-Mesh-Lite: Track parent→child associations from data frame addressing
    track_mesh_association(src, dst, bssid, to_ds, from_ds, timestamp)

    # ── Identity Engine: lightweight observe on data frames ───────
    if state.identity_engine and src and src != "ff:ff:ff:ff:ff:ff":
        try:
            state.identity_engine.observe(
                mac=src,
                fingerprint=None,
                clock_skew=None,
                ie_types=None,
                rssi=signal_dbm,
                channel=state.current_channel,
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (data): {e}")

    # ── Behavioral Engine: record data frame appearance ───────────
    if state.behavioral_engine and state.identity_engine:
        try:
            ident = state.identity_engine.get_identity(src)
            if ident:
                state.behavioral_engine.record_appearance(
                    ident.identity_id, timestamp, signal_dbm, "DATA")
        except Exception as e:
            logger.debug(f"Behavioral record error (data): {e}")

    # ── Zone Engine: update source zone ───────────────────────────
    if state.zone_engine and src and src != "ff:ff:ff:ff:ff:ff":
        try:
            state.zone_engine.update_zone(src, signal_dbm)
        except Exception as e:
            logger.error(f"Failed to update zone for source MAC {src}: {e}")

    # Burst detector
    if state.burst_detector:
        state.burst_detector.add_frame(bssid, timestamp, frame_size)

    # Correlation engine
    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=bssid,
            signal_dbm=signal_dbm,
            frame_size=frame_size, channel=state.current_channel,
        )
        state.correlation_engine.add_event(event)

    exfil_type = check_exfil_pattern(bssid, timestamp, frame_size)
    if exfil_type:
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid,
            anomaly_type=exfil_type, severity="HIGH",
            details=f"Traffic pattern: {exfil_type}, frame_size={frame_size}",
            channel=state.current_channel,
        )
        enqueue_alert_nowait(alert, exfil_type)

    # Track burst data for rules engine burst_exfil detection
    with state.lock:
        dev = state.device_history.get(bssid)
        if dev:
            dev.burst_bytes += frame_size
            dev.burst_log.append((timestamp, frame_size))

    # #5: Feed rules engine from data frames
    if state.rules_engine:
        with state.lock:
            dev = state.device_history.get(bssid)
            he = dev.he_capable if dev else False
            ssid = dev.last_ssid if dev else ""
            vendor = dev.vendor if dev else get_vendor(bssid)
        ctx = {
            "ssid": ssid,
            "security": "",
            "vendor": vendor,
            "device_type": "WIFI",
            "he_capable": he,
            "signal_dbm": signal_dbm,
            "channel": state.current_channel,
            "frame_type": "DATA",
        }
        triggered = state.rules_engine.evaluate_device(bssid, ctx)
        for t in triggered:
            if t["severity"] in ("CRITICAL", "HIGH"):
                rule_id = t.get("rule_id", "")
                if "MESH" in rule_id or "CHAIN" in rule_id:
                    execute_countermeasure(bssid, rule_id)
