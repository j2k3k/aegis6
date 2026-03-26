"""
Management frame handlers: deauth, EAPOL, action frames, association, auth, trigger frames.
"""

import logging
import queue
import threading
import scapy.all as scapy
from scapy.layers.dot11 import Dot11, Dot11Disas

from config import CONFIG
from state import state
from models import AlertRecord, TransmitEvent
from oui import get_vendor
from gps_handler import get_gps
from analysis import (
    get_frequency_from_channel,
    check_deauth_flood,
    extract_mac_fingerprint,
    cluster_mac,
    check_mesh_action_frame,
    get_ssid,
    parse_trigger_frame,
    track_trigger_patterns,
)
from countermeasures import execute_countermeasure
from handlers.shared import airsnitch_throttled

logger = logging.getLogger("aegis6.wifi")


# ── Deauth Handler ───────────────────────────────────────────────
# NOTE: Keeping check_deauth_flood here because it needs real-time
# countermeasure response (can't wait for periodic rules eval).

def handle_deauth(pkt):
    bssid = pkt.addr3 or pkt.addr2
    if not bssid:
        return

    timestamp = float(pkt.time)

    # ── Track deauth source → target for tool detection ───────────
    src_mac = pkt.addr2  # transmitter address
    target_mac = pkt.addr1  # receiver (victim)
    is_broadcast = (target_mac or "").lower() in ("ff:ff:ff:ff:ff:ff", "")
    if src_mac:
        with state.lock:
            state.deauth_source_tracker[src_mac].append((timestamp, target_mac or ""))

    # ── Feed statistical deauth baseline engine ───────────────────
    if state.deauth_baseline and src_mac:
        try:
            state.deauth_baseline.record_deauth(
                src_mac, target_mac or "", is_broadcast, timestamp)
        except Exception as e:
            logger.debug(f"Deauth baseline error: {e}")

    # ── Feed adversarial detector (deauth sources may be monitoring) ──
    if state.adversarial_detector and src_mac:
        try:
            rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else 0
            state.adversarial_detector.record_frame(
                src_mac, state.current_channel, 'deauth',
                rssi=rssi, timestamp=timestamp)
        except Exception as e:
            logger.debug(f"Adversarial detector error: {e}")

    if check_deauth_flood(bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="DEAUTH_FLOOD",
            severity="CRITICAL",
            details=f">{CONFIG['deauth_threshold']} in {CONFIG['deauth_window']}s",
        )
        # ── FIX: Use put_nowait to prevent blocking packet handler thread ──
        try:
            state.alert_queue.put_nowait(alert)
        except queue.Full:
            logger.warning("Alert queue full (DEAUTH_FLOOD), dropping oldest alert")
            try:
                state.alert_queue.get_nowait()
                state.alert_queue.put_nowait(alert)
            except queue.Empty:
                logger.warning("Could not retry DEAUTH_FLOOD alert (queue empty)")
        execute_countermeasure(bssid, "DEAUTH_FLOOD")

    # ── Attack chain: deauth event ───────────────────────────────
    if state.attack_chain_engine:
        try:
            from attack_chains import ChainEvent, EventType
            is_flood = check_deauth_flood(bssid, timestamp) if False else False
            # Use DEAUTH_BURST if flood was detected, else DEAUTH_SINGLE
            with state.lock:
                tracker = state.deauth_tracker.get(bssid, (0, 0))
                count = tracker[0] if tracker else 0
            evt_type = EventType.DEAUTH_BURST if count > CONFIG.get("deauth_threshold", 10) else EventType.DEAUTH_SINGLE
            evt = ChainEvent(
                event_type=evt_type, timestamp=timestamp,
                mac=src_mac or bssid, bssid=bssid,
                details=f"Deauth: src={src_mac} target={target_mac}")
            results = state.attack_chain_engine.push_event(evt)
            for r in results:
                state.emit_alert(
                    f"CHAIN_{r['chain_id']}", r["match_key"],
                    r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain deauth error: {e}")

    # ── Attack chain: disassociation (shared handler) ─────────
    if state.attack_chain_engine and pkt.haslayer(Dot11Disas):
        try:
            from attack_chains import ChainEvent, EventType
            evt = ChainEvent(
                event_type=EventType.DISASSOC, timestamp=timestamp,
                mac=src_mac or bssid, bssid=bssid,
                details=f"Disassociation: {bssid}")
            results = state.attack_chain_engine.push_event(evt)
            for r in results:
                state.emit_alert(
                    f"CHAIN_{r['chain_id']}", r["match_key"],
                    r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain disassoc error: {e}")

    gps = get_gps()
    from models import SignalRecord
    record = SignalRecord(
        timestamp=timestamp, bssid=bssid, ssid="", vendor=get_vendor(bssid),
        signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
        dist_ft=0, jitter_ms=0, entropy=0, anomaly_type="DEAUTH",
        lat=gps.get('lat'), lon=gps.get('lon'), channel=state.current_channel,
        frequency=get_frequency_from_channel(state.current_channel),
        frame_type="DEAUTH", he_capable=False, security="", device_type="WIFI",
    )
    state.signal_queue.put(record)


# ── EAPOL Handler ────────────────────────────────────────────────

def handle_eapol(pkt):
    if not pkt.haslayer(scapy.EAPOL):
        return

    bssid = pkt.addr3 or pkt.addr2
    if not bssid:
        return

    timestamp = float(pkt.time)
    client_mac = (pkt.addr2 or pkt.addr1 or "").upper()

    with state.lock:
        state.pmkid_attempts[bssid] += 1
        attempts = state.pmkid_attempts[bssid]

        # Track sweep pattern: source MAC → {bssid: [timestamps]}
        if client_mac:
            state.pmkid_sweep_tracker[client_mac][bssid.upper()].append(timestamp)

    if attempts > 10:
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="PMKID_HARVEST",
            severity="HIGH", details=f"{attempts} incomplete EAPOL exchanges",
        )
        # ── FIX: Use put_nowait to prevent blocking packet handler thread ──
        try:
            state.alert_queue.put_nowait(alert)
        except queue.Full:
            logger.warning("Alert queue full (PMKID_HARVEST), dropping oldest alert")
            try:
                state.alert_queue.get_nowait()
                state.alert_queue.put_nowait(alert)
            except queue.Empty:
                logger.warning("Could not retry PMKID_HARVEST alert (queue empty)")


    # ── Attack chain: EAPOL event (PMKID sweep detection) ─────
    if state.attack_chain_engine:
        try:
            from attack_chains import ChainEvent, EventType
            # Single EAPOL msg1 with no completion = PMKID harvesting indicator
            client_mac = pkt.addr2 or pkt.addr1
            evt = ChainEvent(
                event_type=EventType.EAPOL_1_ONLY, timestamp=timestamp,
                mac=client_mac or bssid, bssid=bssid,
                details=f"EAPOL attempt on {bssid}")
            results = state.attack_chain_engine.push_event(evt)
            for r in results:
                state.emit_alert(
                    f"CHAIN_{r['chain_id']}", r["match_key"],
                    r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain EAPOL error: {e}")


# ── Action Frame Handler (P2P / WiFi Direct) ─────────────────────

def handle_action_frame(pkt):
    if not pkt.haslayer(Dot11):
        return
    if pkt.subtype != 13:
        return

    src = pkt.addr2
    dst = pkt.addr1
    timestamp = float(pkt.time)

    if not src or not dst:
        return

    # ── AirSnitch: Mesh Action Frame Detection ───────────────────
    # Try Dot11Action layer first (newer Scapy), fall back to raw load
    category = None
    try:
        from scapy.layers.dot11 import Dot11Action
        if pkt.haslayer(Dot11Action):
            category = pkt[Dot11Action].category
    except (ImportError, AttributeError):
        pass
    if category is None and hasattr(pkt, 'load') and len(pkt.load) >= 1:
        category = pkt.load[0]

    if category is not None and category in (13, 14, 15):
        mesh_action_result = check_mesh_action_frame(
            src_mac=src, dst_mac=dst,
            category=category, timestamp=timestamp,
        )
        if mesh_action_result and not airsnitch_throttled("MESH_ACTION", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="MESH_BEACON", severity="HIGH",
                details=mesh_action_result,
            )
            # ── FIX: Use put_nowait to prevent blocking packet handler thread ──
            try:
                state.alert_queue.put_nowait(alert)
            except queue.Full:
                logger.warning("Alert queue full (MESH_ACTION), dropping oldest alert")
                try:
                    state.alert_queue.get_nowait()
                    state.alert_queue.put_nowait(alert)
                except queue.Empty:
                    logger.warning("Could not retry MESH_ACTION alert (queue empty)")


    # WiFi Direct / P2P action frames
    if hasattr(pkt, 'load') and len(pkt.load) >= 5:
        if len(pkt.load) >= 4 and pkt.load[1:4] == b'\x50\x6f\x9a':
            action_type = pkt.load[4] if len(pkt.load) > 4 else 0
            from correlation import p2p_detector
            p2p_detector.handle_p2p_action(src, dst, action_type, timestamp)


# ── Association Frame Handler (#4) ────────────────────────────────

def handle_association(pkt):
    """Track client ↔ AP associations. Handles assoc req/resp and reassoc."""
    if not pkt.haslayer(Dot11):
        return

    subtype = pkt.subtype
    timestamp = float(pkt.time)

    if subtype in (0, 2):
        # Association/reassociation REQUEST: addr1=AP, addr2=client
        client_mac = pkt.addr2
        ap_bssid = pkt.addr1
    elif subtype in (1, 3):
        # Association/reassociation RESPONSE: addr1=client, addr2=AP
        client_mac = pkt.addr1
        ap_bssid = pkt.addr2
    else:
        return

    if not client_mac or not ap_bssid:
        return

    # #8: Extract SSID from association frames (de-cloaks hidden SSIDs)
    ssid = get_ssid(pkt)

    with state.lock:
        if subtype in (1, 3):
            # Successful association response — record the mapping
            state.association_map[client_mac] = ap_bssid
            # Remove from unassociated set if present
            state.unassociated_data_devices.discard(client_mac)
            state.data_only_devices.pop(client_mac, None)

        # #8: De-cloak hidden SSID from assoc/reassoc frames
        if ssid and ssid != "<HIDDEN>" and ap_bssid in state.hidden_ssid_map:
            old = state.hidden_ssid_map[ap_bssid]
            state.hidden_ssid_map[ap_bssid] = ssid
            if old != ssid:
                logger.info(f"Hidden SSID de-cloaked via assoc: {ap_bssid} → '{ssid}'")

    # #1: Fingerprint from association frames too (client capabilities)
    try:
        fp = extract_mac_fingerprint(pkt)
        if fp.supported_rates or fp.he_capabilities:
            mac_to_fp = client_mac if subtype in (0, 2) else ap_bssid
            cluster_mac(mac_to_fp, fp)
    except Exception as e:
        logger.error(f"Failed to extract fingerprint for association frame ({client_mac}): {e}")

    # ── Identity Engine: observe both client and AP ───────────────
    if state.identity_engine:
        try:
            _fp = fp if 'fp' in locals() else None
            state.identity_engine.observe(
                mac=client_mac,
                fingerprint=_fp if subtype in (0, 2) else None,
                clock_skew=None,
                ie_types=None,
                rssi=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
                channel=state.current_channel,
                timestamp=timestamp,
            )
            state.identity_engine.observe(
                mac=ap_bssid,
                fingerprint=_fp if subtype in (1, 3) else None,
                clock_skew=state.clock_skew_cache.get(ap_bssid),
                ie_types=None,
                rssi=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
                channel=state.current_channel,
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (assoc): {e}")

    # ── Attack chain: client association event ────────────────
    if state.attack_chain_engine and subtype in (0, 2):
        try:
            from attack_chains import ChainEvent, EventType
            # Check if client is associating to an open network (crypto downgrade)
            sec = ""
            with state.lock:
                dev = state.device_history.get(ap_bssid)
                if dev:
                    sec = getattr(dev, 'security', '')
            if sec == "OPEN":
                evt = ChainEvent(
                    event_type=EventType.OPEN_ASSOC, timestamp=timestamp,
                    mac=client_mac, bssid=ap_bssid,
                    details=f"Client {client_mac} associating to OPEN {ap_bssid}")
                results = state.attack_chain_engine.push_event(evt)
                for r in results:
                    state.emit_alert(
                        f"CHAIN_{r['chain_id']}", r["match_key"],
                        r["severity"], r["chain_name"])
            # General client association event
            evt = ChainEvent(
                event_type=EventType.CLIENT_ASSOC, timestamp=timestamp,
                mac=client_mac, bssid=ap_bssid,
                details=f"Association: {client_mac} → {ap_bssid}")
            results = state.attack_chain_engine.push_event(evt)
            for r in results:
                state.emit_alert(
                    f"CHAIN_{r['chain_id']}", r["match_key"],
                    r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain assoc error: {e}")


def handle_auth(pkt):
    """Track authentication frames for association awareness."""
    if not pkt.haslayer(Dot11):
        return

    src = pkt.addr2
    bssid = pkt.addr3
    if not src or not bssid:
        return

    timestamp = float(pkt.time)
    # Feed correlation engine — auth frames are meaningful timing events
    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=src,
            signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
            frame_size=len(pkt), channel=state.current_channel,
        )
        state.correlation_engine.add_event(event)


# ── Trigger Frame Handler (Phase 3B) ─────────────────────────

def handle_trigger_frame(pkt):
    """Process WiFi 6 Trigger frames — extract per-user RU allocations and AP profiling."""
    if not pkt.haslayer(Dot11):
        return
    dot11 = pkt[Dot11]
    bssid = dot11.addr2  # TA = transmitting AP
    if not bssid:
        return

    timestamp = float(pkt.time)
    trigger_info = parse_trigger_frame(pkt)
    if not trigger_info:
        return

    track_trigger_patterns(bssid, trigger_info)

    # Log client count estimation from trigger frames
    user_count = trigger_info.get("user_count", 0)
    if user_count > 0:
        logger.debug(
            f"Trigger frame from {bssid}: type={trigger_info.get('trigger_name', '?')}, "
            f"clients={user_count}"
        )
