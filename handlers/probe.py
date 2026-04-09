"""Aegis-6 probe request/response handlers with MAC fingerprinting and detection engines."""

from __future__ import annotations

import logging
from typing import Any
from scapy.layers.dot11 import Dot11

from constants import DEFAULT_RSSI_DBM
from state import state
from models import TransmitEvent
from oui import get_vendor
from handlers.common import validate_mac, emit_signal
from analysis import (
    get_ssid, is_mac_randomized, extract_mac_fingerprint, cluster_mac,
    parse_he_capabilities_full, ie_fingerprint_hash, check_sn_continuity, extract_wps_uuid,
)
from engines.countermeasures import execute_countermeasure

logger = logging.getLogger(__name__)

# Lazy-cached imports for hot-path brand classification
_classify_and_store = None
_extract_ie_type_order = None


def _extract_probe_metadata(pkt: Any) -> dict[str, Any]:
    """Extract metadata from probe request packet."""
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM
    return {
        "client_mac": pkt.addr2, "ssid": get_ssid(pkt), "timestamp": float(pkt.time),
        "signal_dbm": signal_dbm, "randomized": is_mac_randomized(pkt.addr2),
    }


def _track_probe_device(client_mac, meta, pkt):
    """Track probe source: MAC fingerprinting, de-randomization, WPS UUID.

    LOCKS: Acquires state.lock (reads/writes probe_tracker, shared_probe_ssids, wps_uuid_to_macs, wps_auth_tracker, mac_clusters).
    """
    ssid, timestamp, randomized = meta["ssid"], meta["timestamp"], meta["randomized"]

    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            state.probe_tracker[client_mac].add(ssid)
            state.shared_probe_ssids[ssid].add(client_mac)

    # Roaming FSM: client probing (scanning phase)
    try:
        from analysis.roaming_tracker import roaming_tracker
        roaming_tracker.observe_probe(client_mac, timestamp)
    except Exception as e:
        logger.debug(f"Roaming tracker probe error: {e}")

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

    uuid_e = None
    try:
        uuid_e = extract_wps_uuid(pkt)
        if uuid_e:
            with state.lock:
                prev_macs = state.wps_uuid_to_macs[uuid_e]
                prev_macs.add(client_mac)
                # Track WPS auth attempts per target AP for brute-force detection
                bssid_target = pkt.addr3 if hasattr(pkt, 'addr3') and pkt.addr3 else pkt.addr1
                if bssid_target:
                    state.wps_auth_tracker[bssid_target].append(timestamp)
                merge_other = next((m for m in prev_macs if m != client_mac), None) if len(prev_macs) > 1 and randomized else None

            if merge_other:
                logger.info(f"MAC de-randomized: {client_mac} ← {merge_other} (WPS UUID-E)")
                state.emit_alert("MAC_DERANDOMIZED", client_mac, "MEDIUM", f"WPS UUID-E links {client_mac} to {merge_other}", cooldown=120)
                if state.identity_engine:
                    try:
                        id_a, id_b = state.identity_engine.get_identity(merge_other), state.identity_engine.get_identity(client_mac)
                        if id_a and id_b and id_a.identity_id != id_b.identity_id:
                            state.identity_engine.merge_identities(id_a.identity_id, id_b.identity_id)
                    except Exception as e:
                        logger.debug(f"Identity merge after UUID-E link failed: {e}")
    except Exception as e:
        logger.debug(f"WPS UUID extraction failed for {client_mac}: {e}")

    if randomized:
        try:
            fp_hash = ie_fingerprint_hash(pkt)
            dot11 = pkt[Dot11] if pkt.haslayer(Dot11) else None
            if dot11:
                seq = (dot11.SC >> 4) & 0xFFF
                prev_mac = check_sn_continuity(client_mac, seq, timestamp, fp_hash)
                if prev_mac:
                    logger.info(f"MAC de-randomized: {client_mac} ← {prev_mac} (SN continuity)")
                    state.emit_alert("MAC_DERANDOMIZED", client_mac, "MEDIUM", f"SN continuity links {client_mac} to {prev_mac}", cooldown=120)
                    with state.lock:
                        for _cid, members in state.mac_clusters.items():
                            if prev_mac in members:
                                members.add(client_mac)
                                break
                    if state.identity_engine:
                        try:
                            id_a, id_b = state.identity_engine.get_identity(prev_mac), state.identity_engine.get_identity(client_mac)
                            if id_a and id_b and id_a.identity_id != id_b.identity_id:
                                state.identity_engine.merge_identities(id_a.identity_id, id_b.identity_id)
                        except Exception as e:
                            logger.debug(f"Identity merge after SN continuity failed: {e}")
        except Exception as e:
            logger.debug(f"SN continuity check failed for {client_mac}: {e}")

    return fp, uuid_e


def _run_probe_detections(client_mac, meta, pkt, fp=None, uuid_e=None):
    """Run detection engines for probe request."""
    ssid, timestamp, signal_dbm = meta["ssid"], meta["timestamp"], meta["signal_dbm"]

    if state.identity_engine:
        try:
            from engines.identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            state.identity_engine.observe(
                mac=client_mac, fingerprint=fp, clock_skew=None, ie_types=ie_types,
                wps_uuid=uuid_e, rssi=signal_dbm, channel=state.current_channel, timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (probe_req): {e}")

    if state.behavioral_engine and state.identity_engine:
        try:
            ident = state.identity_engine.get_identity(client_mac)
            if ident:
                state.behavioral_engine.record_probe(ident.identity_id, timestamp, signal_dbm, state.current_channel)
        except Exception as e:
            logger.debug(f"Behavioral record error (probe_req): {e}")

    if state.probe_intel_engine and ssid and ssid != "<HIDDEN>":
        try:
            state.probe_intel_engine.record_probe(client_mac, ssid, timestamp)
        except Exception as e:
            logger.debug(f"Probe intel record error: {e}")

    if state.cross_protocol_engine:
        try:
            state.cross_protocol_engine.record_wifi(client_mac, timestamp, signal_dbm, get_vendor(client_mac) or "")
        except Exception as e:
            logger.debug(f"Cross-protocol record_wifi error (probe): {e}")

    if state.zone_engine:
        try:
            state.zone_engine.update_zone(client_mac, signal_dbm)
        except Exception as e:
            logger.error(f"Failed to update zone for client MAC {client_mac}: {e}")

    if state.correlation_engine:
        event = TransmitEvent(timestamp=timestamp, bssid=client_mac, signal_dbm=signal_dbm, frame_size=len(pkt), channel=state.current_channel)
        state.correlation_engine.add_event(event)

    # Brand classification from probe fingerprint
    if fp:
        try:
            global _classify_and_store, _extract_ie_type_order
            if _classify_and_store is None:
                from analysis.device_brand import classify_and_store as _cas
                _classify_and_store = _cas
            vendor = get_vendor(client_mac) or ""
            ie_types_for_brand = None
            if state.identity_engine:
                if _extract_ie_type_order is None:
                    from engines.identity import extract_ie_type_order as _eito
                    _extract_ie_type_order = _eito
                ie_types_for_brand = _extract_ie_type_order(pkt)
            _classify_and_store(client_mac, fp, vendor_name=vendor, ie_types=ie_types_for_brand)
        except Exception as e:
            logger.debug(f"Brand classification error: {e}")


def handle_probe_request(pkt: Any) -> None:
    client_mac = pkt.addr2
    if not validate_mac(client_mac):
        return

    meta = _extract_probe_metadata(pkt)
    client_mac = meta["client_mac"]
    timestamp = meta["timestamp"]
    randomized = meta["randomized"]

    fp, uuid_e = _track_probe_device(client_mac, meta, pkt)
    _run_probe_detections(client_mac, meta, pkt, fp=fp, uuid_e=uuid_e)

    emit_signal(
        bssid=client_mac, ssid=meta["ssid"], signal_dbm=meta["signal_dbm"],
        channel=state.current_channel, frame_type="PROBE_REQ", timestamp=timestamp,
        vendor=get_vendor(client_mac), is_randomized_mac=randomized,
    )


def handle_probe_response(pkt: Any) -> None:
    """Process probe response frames for SSID de-cloaking and attack detection.

    LOCKS: Acquires state.lock (reads/writes hidden_ssid_map, device_history, probe_response_tracker).
    """
    bssid = pkt.addr3
    if not validate_mac(bssid):
        return

    ssid = get_ssid(pkt)
    timestamp = float(pkt.time)

    with state.lock:
        if bssid in state.hidden_ssid_map and ssid and ssid != "<HIDDEN>" and len(ssid) <= 32:
            state.hidden_ssid_map[bssid] = ssid
            logger.debug(f"Hidden SSID de-cloaked: {bssid} → '{ssid}'")

        dev = state.device_history.get(bssid)
        if dev and ssid and ssid != "<HIDDEN>":
            dev.ssids.add(ssid)

        if ssid and ssid != "<HIDDEN>":
            state.probe_response_tracker[bssid].add(ssid)

    fp = None
    try:
        fp = extract_mac_fingerprint(pkt)
        if fp.supported_rates or fp.he_capabilities:
            cluster_mac(bssid, fp)
    except Exception as e:
        logger.debug(f"Fingerprint extraction failed for {bssid}: {e}")

    if state.identity_engine:
        try:
            from engines.identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            state.identity_engine.observe(
                mac=bssid, fingerprint=fp, clock_skew=state.clock_skew_cache.get(bssid), ie_types=ie_types,
                rssi=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM,
                channel=state.current_channel, timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (probe_resp): {e}")

    if state.attack_chain_engine:
        try:
            with state.lock.read():
                resp_ssids = state.probe_response_tracker.get(bssid, set())
            if len(resp_ssids) > 2:
                from engines.attack_chains import ChainEvent, EventType
                evt = ChainEvent(
                    event_type=EventType.PROBE_RESPONSE_MULTI, timestamp=timestamp, mac=bssid, bssid=bssid,
                    details=f"Responding to {len(resp_ssids)} SSIDs"
                )
                results = state.attack_chain_engine.push_event(evt)
                for r in results:
                    state.emit_alert(f"CHAIN_{r['chain_id']}", r["match_key"], r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain probe_resp error: {e}")

    if state.rules_engine:
        ctx = {"ssid": ssid, "security": "", "vendor": get_vendor(bssid), "device_type": "WIFI"}
        triggered = state.rules_engine.evaluate_device(bssid, ctx)
        for t in triggered:
            if "KARMA" in t.get("rule_id", ""):
                execute_countermeasure(bssid, t["rule_id"])
