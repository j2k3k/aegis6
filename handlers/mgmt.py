"""Management frame handlers: deauth, EAPOL, action frames, association, auth, trigger frames."""

from __future__ import annotations

import logging
import struct
from typing import Any
from scapy.layers.dot11 import Dot11, Dot11Deauth, Dot11Disas
from scapy.layers.eap import EAPOL

from config import CONFIG, typed_config
from constants import (
    DEFAULT_RSSI_DBM, FLOOD_DETECTION_WINDOW_SECS,
    KRACK_DETECTION_WINDOW_SECS, KROOK_TRACKER_MAX_SIZE, KROOK_TRACKER_TRIM_SIZE,
)
from state import state
from models import AlertRecord, TransmitEvent
from oui import get_vendor
from gps_handler import get_gps
from analysis import (
    get_frequency_from_channel, check_deauth_flood,
    extract_mac_fingerprint, cluster_mac,
    check_mesh_action_frame, get_ssid,
    parse_trigger_frame, track_trigger_patterns,
)
from engines.countermeasures import execute_countermeasure
from handlers.shared import airsnitch_throttled, enqueue_alert_nowait
from detection.pmkid_harvest import PMKIDHarvestDetector

logger = logging.getLogger(__name__)

# PMKID harvest detector (initialized once)
_pmkid_harvest_detector = PMKIDHarvestDetector()


def _emit_chain_alert(event):
    """Emit chain event and generate alerts."""
    if state.attack_chain_engine:
        results = state.attack_chain_engine.push_event(event)
        for r in results:
            state.emit_alert(f"CHAIN_{r['chain_id']}", r["match_key"],
                           r["severity"], r["chain_name"])


def handle_deauth(pkt: Any) -> None:
    """Process deauth/disassoc frames with flood detection and attack chains.

    LOCKS: Acquires state.lock (reads/writes deauth_source_tracker, disassoc_flood_tracker, kr00k_disassoc_tracker).
    """
    bssid = pkt.addr3 or pkt.addr2
    if not bssid:
        return

    timestamp = float(pkt.time)
    src_mac = pkt.addr2
    target_mac = pkt.addr1
    is_broadcast = (target_mac or "").lower() in ("ff:ff:ff:ff:ff:ff", "")

    if src_mac:
        with state.lock:
            state.deauth_source_tracker[src_mac].append((timestamp, target_mac or ""))

    reason_code = 0
    if pkt.haslayer(Dot11Deauth):
        reason_code = getattr(pkt[Dot11Deauth], 'reason', 0)
    elif pkt.haslayer(Dot11Disas):
        reason_code = getattr(pkt[Dot11Disas], 'reason', 0)

    try:
        from detection.esp_mesh import track_disassoc_event
        dot11 = pkt.getlayer(Dot11)
        frame_subtype = dot11.subtype if dot11 else 0
        track_disassoc_event(src_mac, target_mac, reason_code, timestamp, frame_subtype)
    except Exception as e:
        logger.warning(f"ESP-Mesh disassoc track error: {e}", exc_info=True)

    if state.deauth_baseline and src_mac:
        try:
            state.deauth_baseline.record_deauth(src_mac, target_mac or "", is_broadcast,
                                               timestamp, reason_code=reason_code)
        except Exception as e:
            logger.debug(f"Deauth baseline error: {e}")

    if state.adversarial_detector and src_mac:
        try:
            rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else 0
            state.adversarial_detector.record_frame(src_mac, state.current_channel,
                                                   'deauth', rssi=rssi, timestamp=timestamp)
        except Exception as e:
            logger.debug(f"Adversarial detector error: {e}")

    # Roaming FSM: classify deauth as roaming handoff or potential attack
    roaming_deauth = False
    try:
        from analysis.roaming_tracker import roaming_tracker
        roaming_deauth = roaming_tracker.observe_deauth(
            src_mac or "", target_mac or "", timestamp)
    except Exception as e:
        logger.debug(f"Roaming tracker error: {e}")

    flood_detected = check_deauth_flood(bssid, timestamp)

    if flood_detected:
        if roaming_deauth:
            logger.debug(f"Suppressed DEAUTH_FLOOD for {bssid}: roaming handoff")
        else:
            tc = typed_config()
            alert = AlertRecord(
                timestamp=timestamp, bssid=bssid, anomaly_type="DEAUTH_FLOOD",
                severity="CRITICAL",
                details=f">{tc.deauth.threshold} in {tc.deauth.window}s",
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "DEAUTH_FLOOD")
            execute_countermeasure(bssid, "DEAUTH_FLOOD")

    if state.attack_chain_engine:
        try:
            from engines.attack_chains import ChainEvent, EventType
            evt_type = EventType.DEAUTH_BURST if flood_detected else EventType.DEAUTH_SINGLE
            evt = ChainEvent(event_type=evt_type, timestamp=timestamp, mac=src_mac or bssid,
                           bssid=bssid, details=f"Deauth: src={src_mac} target={target_mac}")
            _emit_chain_alert(evt)
        except Exception as e:
            logger.debug(f"Attack chain deauth error: {e}")

    if pkt.haslayer(Dot11Disas):
        try:
            from engines.attack_chains import ChainEvent, EventType
            evt = ChainEvent(event_type=EventType.DISASSOC, timestamp=timestamp,
                           mac=src_mac or bssid, bssid=bssid,
                           details=f"Disassociation: {bssid}")
            _emit_chain_alert(evt)
        except Exception as e:
            logger.debug(f"Attack chain disassoc error: {e}")

        with state.lock:
            state.disassoc_flood_tracker[bssid].append(timestamp)

    if pkt.haslayer(Dot11Disas):
        reason = getattr(pkt[Dot11Disas], 'reason', 0)
        if reason == 7:
            victim = target_mac or ""
            with state.lock:
                # Bounded by deque(maxlen=20) — no manual pruning needed
                state.kr00k_disassoc_tracker[victim.upper()].append(
                    (timestamp, reason, bssid))

    gps = get_gps()
    from models import SignalRecord
    record = SignalRecord(
        timestamp=timestamp, bssid=bssid, ssid="", vendor=get_vendor(bssid),
        signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM,
        dist_ft=0, jitter_ms=0, entropy=0, anomaly_type="DEAUTH",
        lat=gps.get('lat'), lon=gps.get('lon'), channel=state.current_channel,
        frequency=get_frequency_from_channel(state.current_channel),
        frame_type="DEAUTH", he_capable=False, security="", device_type="WIFI",
    )
    state.signal_queue.put(record)


def _parse_eapol_key_info(pkt):
    """Parse EAPOL-Key descriptor; return (msg_num, replay_counter)."""
    eapol = pkt[EAPOL]
    if eapol.type != 3:
        return 0, 0

    raw = bytes(eapol.payload) if eapol.payload else b""
    if len(raw) < 9:
        return 0, 0

    key_info = struct.unpack("!H", raw[1:3])[0]
    replay_counter = struct.unpack("!Q", raw[5:13])[0] if len(raw) >= 13 else 0

    ack = bool(key_info & 0x0080)
    mic = bool(key_info & 0x0100)
    install = bool(key_info & 0x0040)

    if ack and not mic:
        return 1, replay_counter
    elif not ack and mic and not install:
        nonce = raw[13:45] if len(raw) >= 45 else b""
        return (4 if nonce == b"\x00" * 32 else 2), replay_counter
    elif ack and mic and (install or not install):
        return 3, replay_counter
    return 0, replay_counter


def handle_eapol(pkt: Any) -> None:
    """Process EAPOL frames for key exchange detection (KRACK, PMKID).

    LOCKS: Acquires state.lock (reads/writes pmkid_attempts, pmkid_sweep_tracker, eap_method_tracker, eapol_handshake_tracker).
    """
    if not pkt.haslayer(EAPOL):
        return

    bssid = pkt.addr3 or pkt.addr2
    if not bssid:
        return

    timestamp = float(pkt.time)
    client_mac = (pkt.addr2 or pkt.addr1 or "").upper()

    # Track EAP method types for T17 detection (EAP-GTC downgrade)
    eapol = pkt[EAPOL]
    if eapol.type == 0:  # EAP Packet (not EAPOL-Key)
        eap_raw = bytes(eapol.payload) if eapol.payload else b""
        if len(eap_raw) >= 5:
            eap_code = eap_raw[0]  # 1=Request, 2=Response, 3=Success, 4=Failure
            eap_type = eap_raw[4]  # EAP type code (RFC 3748 sec 5)
            if eap_code == 1:  # EAP-Request from AP/RADIUS
                ap_bssid = (pkt.addr3 or pkt.addr2 or "").upper()
                if ap_bssid:
                    with state.lock:
                        state.eap_method_tracker[ap_bssid].append((timestamp, eap_type))
                        # Bounded by deque(maxlen=100) — no manual pruning needed

    msg_num, replay_counter = _parse_eapol_key_info(pkt)

    with state.lock:
        state.pmkid_attempts[bssid] += 1
        attempts = state.pmkid_attempts[bssid]
        if client_mac:
            state.pmkid_sweep_tracker[client_mac][bssid.upper()].append(timestamp)

    if attempts > 10:
        alert = AlertRecord(timestamp=timestamp, bssid=bssid,
                          anomaly_type="PMKID_HARVEST", severity="HIGH",
                          details=f"{attempts} incomplete EAPOL exchanges",
                          channel=state.current_channel)
        enqueue_alert_nowait(alert, "PMKID_HARVEST")

    if msg_num == 3 and client_mac:
        key = (bssid.upper(), client_mac)
        with state.lock:
            tracker = state.eapol_handshake_tracker[key]
            tracker.append((msg_num, timestamp, replay_counter))
            recent_msg3 = [(t, rc) for mn, t, rc in tracker
                          if mn == 3 and timestamp - t < KRACK_DETECTION_WINDOW_SECS]
        from collections import Counter
        rc_counts = Counter(rc for _, rc in recent_msg3)
        max_repeats = max(rc_counts.values()) if rc_counts else 0
        if max_repeats >= 5:
            alert = AlertRecord(timestamp=timestamp, bssid=bssid,
                              anomaly_type="KRACK_ATTACK", severity="HIGH",
                              details=f"EAPOL msg3 retransmitted {max_repeats}x to {client_mac} "
                                      f"(replay_counter={replay_counter:#x})",
                              channel=state.current_channel)
            enqueue_alert_nowait(alert, "KRACK_ATTACK")
    elif msg_num > 0 and client_mac:
        key = (bssid.upper(), client_mac)
        with state.lock:
            state.eapol_handshake_tracker[key].append((msg_num, timestamp, replay_counter))

    if state.attack_chain_engine:
        try:
            from engines.attack_chains import ChainEvent, EventType
            chain_mac = pkt.addr2 or pkt.addr1
            evt = ChainEvent(event_type=EventType.EAPOL_1_ONLY, timestamp=timestamp,
                           mac=chain_mac or bssid, bssid=bssid,
                           details=f"EAPOL msg{msg_num or '?'} on {bssid}")
            results = state.attack_chain_engine.push_event(evt)
            for r in results:
                from analysis import is_authorized_or_mesh_sibling
                if not is_authorized_or_mesh_sibling(r["match_key"]):
                    state.emit_alert(f"CHAIN_{r['chain_id']}", r["match_key"],
                                   r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain EAPOL error: {e}")


def handle_action_frame(pkt: Any) -> None:
    """Process action frames (P2P/WiFi Direct/Mesh) including channel switches.

    LOCKS: Acquires state.lock (reads/writes chan_switch_tracker).
    """
    if not pkt.haslayer(Dot11):
        return
    if pkt.subtype != 13:
        return

    src = pkt.addr2
    dst = pkt.addr1
    timestamp = float(pkt.time)

    if not src or not dst:
        return

    category = None
    try:
        from scapy.layers.dot11 import Dot11Action
        if pkt.haslayer(Dot11Action):
            category = pkt[Dot11Action].category
    except (ImportError, AttributeError):
        pass

    if category is None and hasattr(pkt, 'load') and len(pkt.load) >= 1:
        category = pkt.load[0]

    # Track Channel Switch Announcement action frames (category 0, action 4)
    if category == 0 and hasattr(pkt, 'load') and len(pkt.load) >= 2:
        action_code = pkt.load[1] if len(pkt.load) > 1 else 0
        if action_code == 4:  # Channel Switch Announcement
            with state.lock:
                state.chan_switch_tracker[src].append(timestamp)

    if category is not None and category in (13, 14, 15):
        mesh_action_result = check_mesh_action_frame(src_mac=src, dst_mac=dst,
                                                     category=category, timestamp=timestamp)
        if mesh_action_result and not airsnitch_throttled("MESH_ACTION", src, timestamp):
            from analysis import is_authorized_or_mesh_sibling
            if not is_authorized_or_mesh_sibling(src):
                from analysis.mesh_utils import COMMERCIAL_MESH_VENDORS, get_oui_prefix
                if get_oui_prefix(src) not in COMMERCIAL_MESH_VENDORS:
                    alert = AlertRecord(timestamp=timestamp, bssid=src,
                                      anomaly_type="MESH_BEACON", severity="HIGH",
                                      details=mesh_action_result)
                    enqueue_alert_nowait(alert, "MESH_ACTION")

    if hasattr(pkt, 'load') and len(pkt.load) >= 5:
        if len(pkt.load) >= 4 and pkt.load[1:4] == b'\x50\x6f\x9a':
            action_type = pkt.load[4] if len(pkt.load) > 4 else 0
            from engines.correlation import p2p_detector
            p2p_detector.handle_p2p_action(src, dst, action_type, timestamp)


def handle_association(pkt: Any) -> None:
    """Track client ↔ AP associations with reassoc flood and attack chain detection.

    LOCKS: Acquires state.lock (reads/writes association_map, unassociated_data_devices, data_only_devices, hidden_ssid_map, assoc_flood_tracker, reassoc_tracker, device_history).
    """
    if not pkt.haslayer(Dot11):
        return

    subtype = pkt.subtype
    timestamp = float(pkt.time)

    if subtype in (0, 2):
        client_mac, ap_bssid = pkt.addr2, pkt.addr1
    elif subtype in (1, 3):
        client_mac, ap_bssid = pkt.addr1, pkt.addr2
    else:
        return

    if not client_mac or not ap_bssid:
        return

    ssid = get_ssid(pkt)
    fp = None
    try:
        fp = extract_mac_fingerprint(pkt)
        if fp.supported_rates or fp.he_capabilities:
            mac_to_fp = client_mac if subtype in (0, 2) else ap_bssid
            cluster_mac(mac_to_fp, fp)
    except Exception as e:
        logger.error(f"Failed to extract fingerprint for association frame ({client_mac}): {e}")

    with state.lock:
        if subtype in (1, 3):
            state.association_map[client_mac] = ap_bssid
            state.unassociated_data_devices.discard(client_mac)
            state.data_only_devices.pop(client_mac, None)

        if ssid and ssid != "<HIDDEN>" and ap_bssid in state.hidden_ssid_map:
            old = state.hidden_ssid_map[ap_bssid]
            state.hidden_ssid_map[ap_bssid] = ssid
            if old != ssid:
                logger.info(f"Hidden SSID de-cloaked via assoc: {ap_bssid} → '{ssid}'")

    # Roaming FSM: client associated/reassociated to AP
    if subtype in (1, 3):
        try:
            from analysis.roaming_tracker import roaming_tracker
            roaming_tracker.observe_assoc(client_mac, ap_bssid, timestamp)
        except Exception as e:
            logger.debug(f"Roaming tracker assoc error: {e}")

    if subtype in (0, 2) and ap_bssid:
        # Track for PMKID harvesting detection (association requests)
        _pmkid_harvest_detector.observe_assoc(client_mac, ap_bssid, timestamp)

        # Track client on AP for ESS roaming inference
        try:
            from engines.risk_scoring import _ess_manager
            _ess_manager.observe_client(client_mac, ap_bssid)
        except Exception as e:
            logger.debug(f"ESS client observation error: {e}")

        with state.lock:
            state.assoc_flood_tracker[ap_bssid].append(timestamp)

    if subtype == 2 and ap_bssid:
        tc = typed_config()
        reassoc_threshold = tc.airsnitch.reassoc_flood_threshold
        reassoc_window = CONFIG.get("reassoc_flood_window", 10)
        with state.lock:
            tracker = state.reassoc_tracker[ap_bssid.upper()]
            tracker.append(timestamp)
            cutoff = timestamp - reassoc_window
            recent = sum(1 for t in tracker if t > cutoff)
        if recent >= reassoc_threshold:
            alert = AlertRecord(timestamp=timestamp, bssid=ap_bssid,
                              anomaly_type="REASSOC_FLOOD", severity="HIGH",
                              details=f"{recent} reassociation requests in {reassoc_window}s "
                                      f"from {client_mac}",
                              channel=state.current_channel)
            enqueue_alert_nowait(alert, "REASSOC_FLOOD")

    if state.identity_engine:
        try:
            _fp = fp if 'fp' in locals() else None
            rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100
            state.identity_engine.observe(mac=client_mac, fingerprint=_fp if subtype in (0, 2) else None,
                                         clock_skew=None, ie_types=None, rssi=rssi,
                                         channel=state.current_channel, timestamp=timestamp)
            state.identity_engine.observe(mac=ap_bssid, fingerprint=_fp if subtype in (1, 3) else None,
                                         clock_skew=state.clock_skew_cache.get(ap_bssid),
                                         ie_types=None, rssi=rssi,
                                         channel=state.current_channel, timestamp=timestamp)
        except Exception as e:
            logger.debug(f"Identity observe error (assoc): {e}")

    if state.attack_chain_engine and subtype in (0, 2):
        try:
            from engines.attack_chains import ChainEvent, EventType
            sec = ""
            with state.lock.read():
                dev = state.device_history.get(ap_bssid)
                if dev:
                    sec = getattr(dev, 'security', '')

            if sec == "OPEN":
                evt = ChainEvent(event_type=EventType.OPEN_ASSOC, timestamp=timestamp,
                               mac=client_mac, bssid=ap_bssid,
                               details=f"Client {client_mac} associating to OPEN {ap_bssid}")
                _emit_chain_alert(evt)

            evt = ChainEvent(event_type=EventType.CLIENT_ASSOC, timestamp=timestamp,
                           mac=client_mac, bssid=ap_bssid,
                           details=f"Association: {client_mac} → {ap_bssid}")
            _emit_chain_alert(evt)
        except Exception as e:
            logger.debug(f"Attack chain assoc error: {e}")


def handle_auth(pkt: Any) -> None:
    """Track authentication frames for auth flood detection.

    LOCKS: Acquires state.lock (reads/writes auth_flood_tracker).
    """
    if not pkt.haslayer(Dot11):
        return

    src = pkt.addr2
    bssid = pkt.addr3
    if not src or not bssid:
        return

    timestamp = float(pkt.time)

    # Track auth frames per target AP for auth flood detection
    with state.lock:
        state.auth_flood_tracker[bssid].append(timestamp)

    # Roaming FSM: client authenticating to AP
    try:
        from analysis.roaming_tracker import roaming_tracker
        roaming_tracker.observe_auth(src, bssid, timestamp)
    except Exception as e:
        logger.debug(f"Roaming tracker auth error: {e}")

    # Track for PMKID harvesting detection
    _pmkid_harvest_detector.observe_auth(src, bssid, timestamp)

    if state.correlation_engine:
        event = TransmitEvent(timestamp=timestamp, bssid=src,
                            signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM,
                            frame_size=len(pkt), channel=state.current_channel)
        state.correlation_engine.add_event(event)


def handle_trigger_frame(pkt: Any) -> None:
    """Process WiFi 6 Trigger frames.

    LOCKS: None (caller must hold state.lock if mutation needed).
    """
    if not pkt.haslayer(Dot11):
        return

    dot11 = pkt[Dot11]
    bssid = dot11.addr2
    if not bssid:
        return

    trigger_info = parse_trigger_frame(pkt)
    if not trigger_info:
        return

    track_trigger_patterns(bssid, trigger_info)
    user_count = trigger_info.get("user_count", 0)
    if user_count > 0:
        logger.debug(f"Trigger frame from {bssid}: type={trigger_info.get('trigger_name', '?')}, clients={user_count}")
