"""
Management frame handlers: deauth, EAPOL, action frames, association, auth, trigger frames.
"""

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
    get_frequency_from_channel,
    check_deauth_flood,
    extract_mac_fingerprint,
    cluster_mac,
    check_mesh_action_frame,
    get_ssid,
    parse_trigger_frame,
    track_trigger_patterns,
)
from engines.countermeasures import execute_countermeasure
from handlers.shared import airsnitch_throttled, enqueue_alert_nowait

logger = logging.getLogger(__name__)


# ── Deauth Handler ───────────────────────────────────────────────
# NOTE: Keeping check_deauth_flood here because it needs real-time
# countermeasure response (can't wait for periodic rules eval).

def handle_deauth(pkt: Any) -> None:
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

    # ── Extract reason code ──────────────────────────────────────
    reason_code = 0
    if pkt.haslayer(Dot11Deauth):
        reason_code = getattr(pkt[Dot11Deauth], 'reason', 0)
    elif pkt.haslayer(Dot11Disas):
        reason_code = getattr(pkt[Dot11Disas], 'reason', 0)

    # ── ESP-Mesh-Lite: Track deauth/disassoc for re-parenting ─────
    try:
        from detection.esp_mesh import track_disassoc_event
        dot11 = pkt.getlayer(Dot11)
        frame_subtype = dot11.subtype if dot11 else 0
        track_disassoc_event(src_mac, target_mac, reason_code,
                             timestamp, frame_subtype)
    except Exception as e:
        logger.warning(f"ESP-Mesh disassoc track error: {e}", exc_info=True)

    # ── Feed statistical deauth baseline engine ───────────────────
    if state.deauth_baseline and src_mac:
        try:
            state.deauth_baseline.record_deauth(
                src_mac, target_mac or "", is_broadcast, timestamp,
                reason_code=reason_code)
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
        tc = typed_config()
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="DEAUTH_FLOOD",
            severity="CRITICAL",
            details=f">{tc.detection.deauth_threshold} in {tc.detection.deauth_window}s",
            channel=state.current_channel,
        )
        enqueue_alert_nowait(alert, "DEAUTH_FLOOD")
        execute_countermeasure(bssid, "DEAUTH_FLOOD")

    # ── Attack chain: deauth event ───────────────────────────────
    if state.attack_chain_engine:
        try:
            from engines.attack_chains import ChainEvent, EventType
            flood_detected = check_deauth_flood(bssid, timestamp)
            # Use DEAUTH_BURST if flood was detected, else DEAUTH_SINGLE
            with state.lock:
                tracker = state.deauth_tracker.get(bssid, (0, 0))
                count = tracker[0] if tracker else 0
            evt_type = EventType.DEAUTH_BURST if flood_detected else EventType.DEAUTH_SINGLE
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
            from engines.attack_chains import ChainEvent, EventType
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

    # ── Disassociation flood tracking ─────────────────────────────
    if pkt.haslayer(Dot11Disas):
        with state.lock:
            state.disassoc_flood_tracker[bssid].append(timestamp)
            cutoff = timestamp - FLOOD_DETECTION_WINDOW_SECS
            state.disassoc_flood_tracker[bssid] = [
                t for t in state.disassoc_flood_tracker[bssid] if t > cutoff
            ]

    # ── Kr00k tracking (CVE-2019-15126) — DISABLED ────────────────
    # Previous implementation counted reason-7 disassocs (≥3 in 30s) and
    # fired CRITICAL. This was security theater:
    #   1. Reason code 7 ("Class 3 frame from nonassociated STA") is the
    #      most common legitimate deauth reason — normal roaming generates it.
    #   2. The actual Kr00k vulnerability is about the Broadcom/Cypress chip
    #      transmitting buffered frames with an all-zero TK *after* disassoc.
    #      Detecting this requires capturing + analyzing data frames, not
    #      counting management frames.
    #   3. CVE-2019-15126 has been patched since early 2020 on all major
    #      platforms. Firing CRITICAL in 2026 is misleading.
    # We still track reason-7 disassocs for the UNUSUAL_REASON_CODE rule
    # (which uses statistical distribution, not raw count).
    if pkt.haslayer(Dot11Disas):
        reason = getattr(pkt[Dot11Disas], 'reason', 0)
        if reason == 7:
            victim = target_mac or ""
            with state.lock:
                state.kr00k_disassoc_tracker[victim.upper()].append(
                    (timestamp, reason, bssid))
                # Cap tracker to prevent unbounded growth
                if len(state.kr00k_disassoc_tracker[victim.upper()]) > KROOK_TRACKER_MAX_SIZE:
                    state.kr00k_disassoc_tracker[victim.upper()] = state.kr00k_disassoc_tracker[victim.upper()][-KROOK_TRACKER_TRIM_SIZE:]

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


# ── EAPOL Handler ────────────────────────────────────────────────

def _parse_eapol_key_info(pkt):
    """Parse EAPOL-Key descriptor to identify 4-way handshake message number.

    Returns (msg_num, replay_counter) or (0, 0) if not a key frame.

    Key Info bits (big-endian uint16 at EAPOL payload offset 1):
      bit 3 (0x0008) = Install
      bit 6 (0x0040) = ACK
      bit 8 (0x0100) = MIC

    Message identification:
      msg1: ACK=1, MIC=0  (AP → STA, supplies ANonce)
      msg2: ACK=0, MIC=1, Install=0  (STA → AP, supplies SNonce)
      msg3: ACK=1, MIC=1, Install=1  (AP → STA, key install — KRACK target)
      msg4: ACK=0, MIC=1, Install=0  (STA → AP, confirms install)
    """
    eapol = pkt[EAPOL]
    if eapol.type != 3:  # Not EAPOL-Key
        return 0, 0
    # Raw payload after EAPOL header (version, type, len)
    raw = bytes(eapol.payload) if eapol.payload else b""
    if len(raw) < 9:  # Need at least key_descriptor(1) + key_info(2) + key_len(2) + replay(8)
        return 0, 0
    # key_descriptor at offset 0, key_info at offset 1-2 (big-endian)
    key_info = struct.unpack("!H", raw[1:3])[0]
    # replay counter at offset 5-12
    replay_counter = struct.unpack("!Q", raw[5:13])[0] if len(raw) >= 13 else 0

    ack = bool(key_info & 0x0080)      # bit 7
    mic = bool(key_info & 0x0100)      # bit 8
    install = bool(key_info & 0x0040)  # bit 6

    if ack and not mic:
        return 1, replay_counter
    elif not ack and mic and not install:
        # msg2 or msg4 — differentiate by whether nonce is zeroed
        # Nonce at offset 13-45 (32 bytes)
        nonce = raw[13:45] if len(raw) >= 45 else b""
        if nonce == b"\x00" * 32:
            return 4, replay_counter
        return 2, replay_counter
    elif ack and mic and install:
        return 3, replay_counter
    elif ack and mic and not install:
        # Some implementations: msg3 without install bit (group key)
        return 3, replay_counter
    return 0, replay_counter


def handle_eapol(pkt: Any) -> None:
    if not pkt.haslayer(EAPOL):
        return

    bssid = pkt.addr3 or pkt.addr2
    if not bssid:
        return

    timestamp = float(pkt.time)
    client_mac = (pkt.addr2 or pkt.addr1 or "").upper()

    # ── Parse EAPOL-Key message type ───────────────────────────────
    msg_num, replay_counter = _parse_eapol_key_info(pkt)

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
            channel=state.current_channel,
        )
        enqueue_alert_nowait(alert, "PMKID_HARVEST")

    # ── KRACK detection: msg3 retransmission with same replay counter ──
    # CVE-2017-13077: AP retransmits msg3 → client reinstalls PTK with
    # same nonce, enabling decryption/replay. Detect repeated msg3 frames
    # with same replay counter to the same client within a short window.
    #
    # Threshold calibration (Cisco docs):
    #   - Default EAPOL-Key Max Retries = 2 (range 0-4 depending on vendor)
    #   - Aruba/HP default = 3 retries
    #   - So ≤4 msg3 with same replay counter is within normal AP retry behavior
    #   - Threshold: ≥5 retransmissions = clearly beyond any legitimate retry config
    #
    # Severity: HIGH not CRITICAL — CVE-2017-13077 patched since late 2017
    # on all modern supplicants (wpa_supplicant 2.6+, Windows 10 1709+,
    # iOS 11.1+, macOS 10.13.1+). Still worth detecting for unpatched IoT.
    if msg_num == 3 and client_mac:
        key = (bssid.upper(), client_mac)
        with state.lock:
            tracker = state.eapol_handshake_tracker[key]
            tracker.append((msg_num, timestamp, replay_counter))
            # Count msg3 frames with same replay counter in detection window
            recent_msg3 = [(t, rc) for mn, t, rc in tracker
                           if mn == 3 and timestamp - t < KRACK_DETECTION_WINDOW_SECS]
        # Group by replay counter
        from collections import Counter
        rc_counts = Counter(rc for _, rc in recent_msg3)
        max_repeats = max(rc_counts.values()) if rc_counts else 0
        if max_repeats >= 5:
            alert = AlertRecord(
                timestamp=timestamp, bssid=bssid, anomaly_type="KRACK_ATTACK",
                severity="HIGH",
                details=f"EAPOL msg3 retransmitted {max_repeats}x to {client_mac} "
                        f"(replay_counter={replay_counter:#x}) — exceeds max normal "
                        f"retry (vendor default 2-4). CVE-2017-13077 patched since 2017.",
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "KRACK_ATTACK")
    elif msg_num > 0 and client_mac:
        # Track other handshake messages for correlation
        key = (bssid.upper(), client_mac)
        with state.lock:
            state.eapol_handshake_tracker[key].append(
                (msg_num, timestamp, replay_counter))

    # ── Attack chain: EAPOL event (PMKID sweep detection) ─────
    if state.attack_chain_engine:
        try:
            from engines.attack_chains import ChainEvent, EventType
            # Single EAPOL msg1 with no completion = PMKID harvesting indicator
            chain_mac = pkt.addr2 or pkt.addr1
            evt = ChainEvent(
                event_type=EventType.EAPOL_1_ONLY, timestamp=timestamp,
                mac=chain_mac or bssid, bssid=bssid,
                details=f"EAPOL msg{msg_num or '?'} on {bssid}")
            results = state.attack_chain_engine.push_event(evt)
            for r in results:
                from analysis import is_authorized_or_mesh_sibling
                if is_authorized_or_mesh_sibling(r["match_key"]):
                    continue
                state.emit_alert(
                    f"CHAIN_{r['chain_id']}", r["match_key"],
                    r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain EAPOL error: {e}")


# ── Action Frame Handler (P2P / WiFi Direct) ─────────────────────

def handle_action_frame(pkt: Any) -> None:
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
    except (ImportError, AttributeError) as e:
        logger.debug(f"Dot11Action import or attribute not available: {e}")
    if category is None and hasattr(pkt, 'load') and len(pkt.load) >= 1:
        category = pkt.load[0]

    if category is not None and category in (13, 14, 15):
        mesh_action_result = check_mesh_action_frame(
            src_mac=src, dst_mac=dst,
            category=category, timestamp=timestamp,
        )
        if mesh_action_result and not airsnitch_throttled("MESH_ACTION", src, timestamp):
            from analysis import is_authorized_or_mesh_sibling
            if not is_authorized_or_mesh_sibling(src):
                alert = AlertRecord(
                    timestamp=timestamp, bssid=src,
                    anomaly_type="MESH_BEACON", severity="HIGH",
                    details=mesh_action_result,
                )
                enqueue_alert_nowait(alert, "MESH_ACTION")


    # WiFi Direct / P2P action frames
    if hasattr(pkt, 'load') and len(pkt.load) >= 5:
        if len(pkt.load) >= 4 and pkt.load[1:4] == b'\x50\x6f\x9a':
            action_type = pkt.load[4] if len(pkt.load) > 4 else 0
            from engines.correlation import p2p_detector
            p2p_detector.handle_p2p_action(src, dst, action_type, timestamp)


# ── Association Frame Handler (#4) ────────────────────────────────

def handle_association(pkt: Any) -> None:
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

    # ── Association flood tracking ────────────────────────────────
    if subtype in (0, 2) and ap_bssid:  # Association or reassociation REQUEST
        with state.lock:
            state.assoc_flood_tracker[ap_bssid].append(timestamp)
            # Prune old entries
            cutoff = timestamp - FLOOD_DETECTION_WINDOW_SECS
            state.assoc_flood_tracker[ap_bssid] = [
                t for t in state.assoc_flood_tracker[ap_bssid] if t > cutoff
            ]

    # ── Reassociation flood detection ──────────────────────────────
    # Subtype 2 = reassociation request. High volume of reassoc requests
    # to a single AP can indicate a DoS attack or forced roaming exploit.
    if subtype == 2 and ap_bssid:
        tc = typed_config()
        reassoc_threshold = tc.airsnitch.reassoc_flood_threshold
        # Note: reassoc_flood_window not in typed schema, use CONFIG
        reassoc_window = CONFIG.get("reassoc_flood_window", 10)
        with state.lock:
            tracker = state.reassoc_tracker[ap_bssid.upper()]
            tracker.append(timestamp)
            # Count reassocs in window
            cutoff = timestamp - reassoc_window
            recent = sum(1 for t in tracker if t > cutoff)
        if recent >= reassoc_threshold:
            alert = AlertRecord(
                timestamp=timestamp, bssid=ap_bssid,
                anomaly_type="REASSOC_FLOOD",
                severity="HIGH",
                details=f"{recent} reassociation requests in {reassoc_window}s "
                        f"from {client_mac}",
                channel=state.current_channel,
            )
            enqueue_alert_nowait(alert, "REASSOC_FLOOD")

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
            from engines.attack_chains import ChainEvent, EventType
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


def handle_auth(pkt: Any) -> None:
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
            signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM,
            frame_size=len(pkt), channel=state.current_channel,
        )
        state.correlation_engine.add_event(event)


# ── Trigger Frame Handler (Phase 3B) ─────────────────────────

def handle_trigger_frame(pkt: Any) -> None:
    """Process WiFi 6 Trigger frames — extract per-user RU allocations and AP profiling."""
    if not pkt.haslayer(Dot11):
        return
    dot11 = pkt[Dot11]
    bssid = dot11.addr2  # TA = transmitting AP
    if not bssid:
        return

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
