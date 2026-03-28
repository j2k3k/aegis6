"""
Aegis-6 Probe Request/Response Handlers
Processes 802.11 probe frames with MAC fingerprinting and detection engines.
"""

import logging
from scapy.layers.dot11 import Dot11

from config import CONFIG
from state import state
from models import SignalRecord, TransmitEvent, DeviceState
from oui import get_vendor
from gps_handler import get_gps
from analysis import (
    get_frequency_from_channel,
    get_ssid, is_mac_randomized, extract_mac_fingerprint, cluster_mac,
    parse_he_capabilities_full, ie_fingerprint_hash, check_sn_continuity,
    extract_wps_uuid,
)
from countermeasures import execute_countermeasure

logger = logging.getLogger(__name__)


def _extract_probe_metadata(pkt):
    """Extract metadata from probe request packet.

    Returns dict with: client_mac, ssid, timestamp, signal_dbm, randomized.
    """
    client_mac = pkt.addr2
    ssid = get_ssid(pkt)
    timestamp = float(pkt.time)
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100
    randomized = is_mac_randomized(client_mac)

    return {
        "client_mac": client_mac,
        "ssid": ssid,
        "timestamp": timestamp,
        "signal_dbm": signal_dbm,
        "randomized": randomized,
    }


def _track_probe_device(client_mac, meta, pkt):
    """Track probe source: MAC fingerprinting, de-randomization, WPS UUID.

    Returns extracted fingerprint (or None) so callers don't re-extract.
    """
    ssid = meta["ssid"]
    timestamp = meta["timestamp"]
    randomized = meta["randomized"]

    # Track SSID association
    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            state.probe_tracker[client_mac].add(ssid)
            state.shared_probe_ssids[ssid].add(client_mac)

    # MAC fingerprinting + HE cap enrichment
    fp = None
    try:
        fp = extract_mac_fingerprint(pkt)
        if fp.supported_rates or fp.he_capabilities:
            he_full = parse_he_capabilities_full(pkt)
            if he_full:
                fp.he_mac_cap_hash = he_full.get("mac_cap_hash", "")
                fp.he_phy_cap_hash = he_full.get("phy_cap_hash", "")
            cluster_mac(client_mac, fp)
    except Exception as e:
        logger.debug(f"Fingerprint extraction failed for {client_mac}: {e}")

    # WPS UUID-E extraction (persists across MAC rotations)
    uuid_e = None
    try:
        uuid_e = extract_wps_uuid(pkt)
        if uuid_e:
            merge_other = None
            with state.lock:
                prev_macs = state.wps_uuid_to_macs[uuid_e]
                prev_macs.add(client_mac)
                # UUID-E matches across different MACs = same physical device
                if len(prev_macs) > 1 and randomized:
                    merge_other = next((m for m in prev_macs if m != client_mac), None)

            # Identity merge OUTSIDE state.lock (consistent with SN continuity path)
            if merge_other:
                logger.info(f"MAC de-randomized: {client_mac} ← {merge_other} (WPS UUID-E)")
                state.emit_alert(
                    "MAC_DERANDOMIZED", client_mac, "MEDIUM",
                    f"WPS UUID-E links {client_mac} to {merge_other}",
                    cooldown=120,
                )
                if state.identity_engine:
                    try:
                        id_a = state.identity_engine.get_identity(merge_other)
                        id_b = state.identity_engine.get_identity(client_mac)
                        if id_a and id_b and id_a.identity_id != id_b.identity_id:
                            state.identity_engine.merge_identities(
                                id_a.identity_id, id_b.identity_id)
                    except Exception as e:
                        logger.debug(f"Identity merge after UUID-E link failed: {e}")
    except Exception as e:
        logger.debug(f"WPS UUID extraction failed for {client_mac}: {e}")

    # SN continuity for de-randomization (randomized MACs only)
    if randomized:
        try:
            fp_hash = ie_fingerprint_hash(pkt)
            dot11 = pkt[Dot11] if pkt.haslayer(Dot11) else None
            if dot11:
                seq = (dot11.SC >> 4) & 0xFFF
                prev_mac = check_sn_continuity(client_mac, seq, timestamp, fp_hash)
                if prev_mac:
                    logger.info(f"MAC de-randomized: {client_mac} ← {prev_mac} (SN continuity)")
                    state.emit_alert(
                        "MAC_DERANDOMIZED", client_mac, "MEDIUM",
                        f"SN continuity links {client_mac} to {prev_mac}",
                        cooldown=120,
                    )
                    # Link into existing cluster
                    with state.lock:
                        for cid, members in state.mac_clusters.items():
                            if prev_mac in members:
                                members.add(client_mac)
                                break
                    # Merge identities in identity engine
                    if state.identity_engine:
                        try:
                            id_a = state.identity_engine.get_identity(prev_mac)
                            id_b = state.identity_engine.get_identity(client_mac)
                            if id_a and id_b and id_a.identity_id != id_b.identity_id:
                                state.identity_engine.merge_identities(
                                    id_a.identity_id, id_b.identity_id)
                        except Exception as e:
                            logger.debug(f"Identity merge after SN continuity failed: {e}")
        except Exception as e:
            logger.debug(f"SN continuity check failed for {client_mac}: {e}")

    return fp, uuid_e


def _run_probe_detections(client_mac, meta, pkt, fp=None, uuid_e=None):
    """Run detection engines for probe request.

    Args:
        client_mac: MAC address of probe source
        meta: dict from _extract_probe_metadata
        pkt: packet object
        fp: MACFingerprint from _track_probe_device (avoids double extraction)
        uuid_e: WPS UUID-E bytes from _track_probe_device
    """
    ssid = meta["ssid"]
    timestamp = meta["timestamp"]
    signal_dbm = meta["signal_dbm"]

    # ── Identity Engine: observe client ───────────────────────────
    if state.identity_engine:
        try:
            from identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            state.identity_engine.observe(
                mac=client_mac,
                fingerprint=fp,
                clock_skew=None,
                ie_types=ie_types,
                wps_uuid=uuid_e,
                rssi=signal_dbm,
                channel=state.current_channel,
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (probe_req): {e}")

    # ── Behavioral Engine: record probe ───────────────────────────
    if state.behavioral_engine and state.identity_engine:
        try:
            ident = state.identity_engine.get_identity(client_mac)
            if ident:
                state.behavioral_engine.record_probe(
                    ident.identity_id, timestamp,
                    signal_dbm,
                    state.current_channel)
        except Exception as e:
            logger.debug(f"Behavioral record error (probe_req): {e}")

    # ── Probe Intel: record directed probe ────────────────────────
    if state.probe_intel_engine and ssid and ssid != "<HIDDEN>":
        try:
            state.probe_intel_engine.record_probe(client_mac, ssid, timestamp)
        except Exception as e:
            logger.debug(f"Probe intel record error: {e}")

    # ── Cross-protocol: record WiFi client observation ─────────
    if state.cross_protocol_engine:
        try:
            state.cross_protocol_engine.record_wifi(
                client_mac, timestamp,
                signal_dbm,
                get_vendor(client_mac) or "")
        except Exception as e:
            logger.debug(f"Cross-protocol record_wifi error (probe): {e}")

    # ── Zone Engine: update client zone ───────────────────────────
    if state.zone_engine:
        try:
            state.zone_engine.update_zone(client_mac, signal_dbm)
        except Exception as e:
            logger.error(f"Failed to update zone for client MAC {client_mac}: {e}")

    # Correlation engine
    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=client_mac,
            signal_dbm=signal_dbm,
            frame_size=len(pkt), channel=state.current_channel,
        )
        state.correlation_engine.add_event(event)


def handle_probe_request(pkt):
    client_mac = pkt.addr2
    if not client_mac:
        return

    # Extract metadata
    meta = _extract_probe_metadata(pkt)
    client_mac = meta["client_mac"]
    timestamp = meta["timestamp"]
    randomized = meta["randomized"]

    # Track device (fingerprinting, de-randomization, WPS UUID)
    fp, uuid_e = _track_probe_device(client_mac, meta, pkt)

    # Run detection engines (reuse fingerprint + UUID to avoid double extraction)
    _run_probe_detections(client_mac, meta, pkt, fp=fp, uuid_e=uuid_e)

    # Create and queue signal record
    gps = get_gps()
    record = SignalRecord(
        timestamp=timestamp, bssid=client_mac, ssid=meta["ssid"], vendor=get_vendor(client_mac),
        signal_dbm=meta["signal_dbm"],
        dist_ft=0, jitter_ms=0, entropy=0, anomaly_type="PROBE_REQ",
        lat=gps.get('lat'), lon=gps.get('lon'), channel=state.current_channel,
        frequency=get_frequency_from_channel(state.current_channel),
        frame_type="PROBE_REQ", he_capable=False, security="", device_type="WIFI",
        is_randomized_mac=randomized,  # Phase 2B
    )
    state.signal_queue.put(record)


def handle_probe_response(pkt):
    bssid = pkt.addr3
    if not bssid:
        return

    ssid = get_ssid(pkt)
    timestamp = float(pkt.time)

    with state.lock:
        # #8: De-cloak hidden SSIDs from probe responses
        if bssid in state.hidden_ssid_map and ssid and ssid != "<HIDDEN>" and len(ssid) <= 32:
            state.hidden_ssid_map[bssid] = ssid
            logger.info(f"Hidden SSID de-cloaked: {bssid} → '{ssid}'")

        # Track SSIDs on this BSSID for karma detection
        dev = state.device_history.get(bssid)
        if dev and ssid and ssid != "<HIDDEN>":
            dev.ssids.add(ssid)

        # Track probe response SSIDs per BSSID (for tool detection)
        if ssid and ssid != "<HIDDEN>":
            state.probe_response_tracker[bssid].add(ssid)

    # #1: MAC fingerprinting on probe responses (AP-side fingerprint)
    try:
        fp = extract_mac_fingerprint(pkt)
        if fp.supported_rates or fp.he_capabilities:
            cluster_mac(bssid, fp)
    except Exception as e:
        logger.debug(f"Fingerprint extraction failed for {bssid}: {e}")

    # ── Identity Engine: observe AP from probe response ───────────
    if state.identity_engine:
        try:
            from identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            _fp = fp if 'fp' in locals() else None
            state.identity_engine.observe(
                mac=bssid,
                fingerprint=_fp,
                clock_skew=state.clock_skew_cache.get(bssid),
                ie_types=ie_types,
                rssi=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
                channel=state.current_channel,
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (probe_resp): {e}")

    # ── Attack chain: multi-SSID probe response (KARMA indicator) ──
    if state.attack_chain_engine:
        try:
            with state.lock:
                resp_ssids = state.probe_response_tracker.get(bssid, set())
            if len(resp_ssids) > 2:
                from attack_chains import ChainEvent, EventType
                evt = ChainEvent(
                    event_type=EventType.PROBE_RESPONSE_MULTI,
                    timestamp=timestamp, mac=bssid, bssid=bssid,
                    details=f"Responding to {len(resp_ssids)} SSIDs")
                results = state.attack_chain_engine.push_event(evt)
                for r in results:
                    state.emit_alert(
                        f"CHAIN_{r['chain_id']}", r["match_key"],
                        r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain probe_resp error: {e}")

    # Rules engine evaluation
    if state.rules_engine:
        ctx = {"ssid": ssid, "security": "", "vendor": get_vendor(bssid), "device_type": "WIFI"}
        triggered = state.rules_engine.evaluate_device(bssid, ctx)
        for t in triggered:
            if "KARMA" in t.get("rule_id", ""):
                execute_countermeasure(bssid, t["rule_id"])
