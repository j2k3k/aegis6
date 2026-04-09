"""Aegis-6 Beacon Frame Handler — 802.11 beacon extraction and AP detection."""

from __future__ import annotations

import logging
from scapy.layers.dot11 import Dot11Elt
from typing import Any

from config import CONFIG, typed_config
from constants import DEFAULT_RSSI_DBM
from state import state
from models import SignalRecord, DeviceState, TransmitEvent
from oui import get_vendor
from gps_handler import get_gps
from handlers.common import validate_mac
from utils.metrics import engine_timer
from analysis import (
    get_frequency_from_channel, calculate_distance,
    parse_security, parse_he_capabilities, parse_twt_info, parse_he_operation,
    get_ssid, analyze_timing, track_bss_color,
    parse_he_capabilities_full, parse_radiotap_he, record_tsf,
    beacon_element_hash, parse_rsn_details,
    track_vendor_cluster,
    track_periodic_frame,
    track_dual_role,
    track_new_ap,
    learn_device,
)
from parsers.ie import ie_fingerprint_hash, ie_order_signature
from detection.esp_mesh import (
    parse_phy_capabilities,
)
from detection.mesh_handler import (
    _maybe_rebuild_mesh_clusters, _run_mesh_detections, _queue_mesh_beacon_alert,
)
from detection.smoke_signals import track_smoke_signals_beacon
from engines.countermeasures import execute_countermeasure

logger = logging.getLogger(__name__)

IGNORE_AUTHORIZED = False


def _extract_beacon_metadata(pkt: Any) -> dict[str, Any]:
    """Extract metadata from beacon packet."""
    bssid = pkt.addr3
    timestamp = float(pkt.time)

    ssid = get_ssid(pkt)
    security = parse_security(pkt)
    he_capable = parse_he_capabilities(pkt)
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else DEFAULT_RSSI_DBM
    channel = state.current_channel
    frequency = get_frequency_from_channel(channel)
    dist_ft = calculate_distance(signal_dbm, frequency)
    twt_info = parse_twt_info(pkt)
    he_op = parse_he_operation(pkt)
    he_fp = parse_he_capabilities_full(pkt) if he_capable else {}
    rt_he = parse_radiotap_he(pkt)

    tsf_value = getattr(pkt, 'timestamp', None) or getattr(pkt, 'TS', None)
    if tsf_value is not None:
        record_tsf(bssid, timestamp, int(tsf_value))

    b_hash = beacon_element_hash(pkt)
    ie_fp = ie_fingerprint_hash(pkt)
    ie_order = ie_order_signature(pkt)
    rsn_details = parse_rsn_details(pkt)
    phy_caps = parse_phy_capabilities(pkt)

    if state.rsn_compare_engine:
        try:
            rsn_elt = pkt.getlayer(Dot11Elt, ID=48)
            if rsn_elt and hasattr(rsn_elt, 'info') and rsn_elt.info:
                state.rsn_compare_engine.record_rsn(bssid, bytes(rsn_elt.info))
        except Exception as e:
            logger.warning(f"RSN compare error for {bssid}: {e}")

    return {
        "bssid": bssid, "timestamp": timestamp, "ssid": ssid,
        "security": security, "he_capable": he_capable, "signal_dbm": signal_dbm,
        "channel": channel, "frequency": frequency, "dist_ft": dist_ft,
        "twt_info": twt_info, "he_op": he_op, "he_fp": he_fp,
        "rt_he": rt_he, "tsf": tsf_value if tsf_value is not None else 0,
        "b_hash": b_hash, "ie_fingerprint": ie_fp, "ie_order": ie_order,
        "rsn_details": rsn_details, "phy_caps": phy_caps,
    }


def _update_device_state(bssid, meta, timestamp, skip_authorized=False):
    """Update device state; return (is_new, vendor) or (None, None) if authorized.

    LOCKS: Acquires state.lock (reads/writes device_history, ap_rssi_baseline, ssid_bssid_map, hidden_ssid_map).
    """
    ssid = meta["ssid"]
    signal_dbm = meta["signal_dbm"]
    channel = meta["channel"]
    he_fp = meta["he_fp"]

    is_new = False
    with state.lock:
        from detection.mesh import _is_authorized_inline
        if skip_authorized and _is_authorized_inline(bssid):
            return None, None

        baseline = state.ap_rssi_baseline[bssid]
        if len(baseline) < 100:
            baseline.append(signal_dbm)

        if bssid in state.device_history:
            dev = state.device_history[bssid]
            dev.last_seen = timestamp
            dev.beacon_seen = True
            dev.times.append(timestamp)
            dev.signal_history.append(signal_dbm)
            dev.channels_seen.add(channel)
            dev.frame_count += 1
            if ssid and ssid != "<HIDDEN>":
                dev.ssids_probed.add(ssid)
            dev.security = meta["security"]
            if not dev.vendor:
                dev.vendor = get_vendor(bssid)
            dev.he_capable = meta["he_capable"]
            dev.last_ssid = ssid if ssid and ssid != "<HIDDEN>" else dev.last_ssid
            dev.channel_history.append((timestamp, channel))
            dev.device_type = "WIFI"
            if meta["twt_info"]:
                dev.twt_info = meta["twt_info"]
            if meta["he_op"] and meta["he_op"].get("bss_color") is not None:
                dev.bss_color = meta["he_op"]["bss_color"]
            if he_fp:
                dev.he_fingerprint = he_fp
        else:
            dev = DeviceState(first_seen=timestamp, last_seen=timestamp)
            dev.beacon_seen = True
            dev.times = [timestamp]
            dev.signal_history = [signal_dbm]
            dev.channels_seen = {channel}
            dev.frame_count = 1
            dev.ssids_probed = {ssid} if ssid and ssid != "<HIDDEN>" else set()
            dev.security = meta["security"]
            dev.vendor = get_vendor(bssid)
            dev.he_capable = meta["he_capable"]
            dev.last_ssid = ssid if ssid and ssid != "<HIDDEN>" else ""
            dev.channel_history = [(timestamp, channel)]
            dev.device_type = "WIFI"
            if meta["twt_info"]:
                dev.twt_info = meta["twt_info"]
            if meta["he_op"] and meta["he_op"].get("bss_color") is not None:
                dev.bss_color = meta["he_op"]["bss_color"]
            if he_fp:
                dev.he_fingerprint = he_fp
            state.device_history[bssid] = dev
            is_new = True

        if ssid and ssid != "<HIDDEN>":
            state.ssid_bssid_map[ssid].add((bssid, meta["security"]))
            if len(state.ssid_bssid_map) > 10000:
                oldest_key = next(iter(state.ssid_bssid_map))
                del state.ssid_bssid_map[oldest_key]

        if ssid == "<HIDDEN>":
            state.hidden_ssid_map[bssid] = ""

        vendor = dev.vendor or ""

    if ssid and ssid != "<HIDDEN>" and state.credential_leak_engine:
        state.credential_leak_engine.record_network(bssid, ssid)

    return is_new, vendor


def _evaluate_beacon_rules(bssid, meta, timestamp):
    """Evaluate rules engine and execute countermeasures.

    LOCKS: Acquires state.lock (reads device_history, writes last_anomaly).
    """
    vendor = None
    with state.lock.read():
        dev = state.device_history.get(bssid)
        if dev:
            vendor = dev.vendor or ""

    triggered = []
    if state.rules_engine:
        from engines.coverage_analysis import coverage_analyzer
        ctx = {
            "ssid": meta["ssid"], "security": meta["security"], "vendor": vendor,
            "device_type": "WIFI", "he_capable": meta["he_capable"],
            "signal_dbm": meta["signal_dbm"], "channel": meta["channel"],
            "beacon_hash": meta["b_hash"], "rsn_details": meta["rsn_details"],
            "he_fingerprint": meta["he_fp"],
            "coverage_confidence": coverage_analyzer.get_channel_confidence(meta["channel"]),
        }
        with engine_timer("rules_engine"):
            triggered = state.rules_engine.evaluate_device(bssid, ctx)

        for t in triggered:
            if t["severity"] in ("CRITICAL", "HIGH"):
                rule_id = t.get("rule_id", "")
                if "EVIL_TWIN" in rule_id or "KARMA" in rule_id:
                    execute_countermeasure(bssid, rule_id)

    if triggered:
        with state.lock:
            d = state.device_history.get(bssid)
            if d:
                d.last_anomaly = triggered[0]["rule_id"]

    return triggered


def _record_engines(bssid, meta, timestamp, signal_dbm, channel, pkt, is_new, vendor):
    """Record data to engines (identity, behavioral, zone, etc.).

    LOCKS: Acquires state.lock.read() (reads ssid_bssid_map for attack chain scoring).

    Note: lambdas below capture loop variables by closure. Each lambda is defined
    once (not in a loop), so closure-binding bugs do not apply here. They are
    evaluated immediately via fn() in the for-loop below.
    """
    engines = [
        ("identity", lambda: state.identity_engine.observe(
            mac=bssid, fingerprint=None,
            clock_skew=state.clock_skew_cache.get(bssid),
            ie_types=None, rssi=signal_dbm, channel=channel, timestamp=timestamp
        ) if state.identity_engine else None),
        ("behavioral", lambda: state.behavioral_engine.record_appearance(
            state.identity_engine.get_identity(bssid).identity_id, timestamp, signal_dbm, "BEACON"
        ) if state.behavioral_engine and state.identity_engine and state.identity_engine.get_identity(bssid) else None),
        ("zone", lambda: state.zone_engine.update_zone(bssid, signal_dbm) if state.zone_engine else None),
        ("cross_protocol", lambda: state.cross_protocol_engine.record_wifi(bssid, timestamp, signal_dbm, vendor or "") if state.cross_protocol_engine else None),
        ("adversarial", lambda: state.adversarial_detector.record_frame(bssid, channel, 'beacon', rssi=signal_dbm, has_association=True, timestamp=timestamp) if state.adversarial_detector else None),
    ]

    for engine_name, fn in engines:
        try:
            fn()
        except Exception as e:
            logger.debug(f"{engine_name} error (beacon): {e}")

    # IE fingerprinting engine
    if state.ie_fingerprint_engine and meta.get("ie_fingerprint"):
        try:
            state.ie_fingerprint_engine.update(
                bssid=bssid,
                ie_fingerprint=meta["ie_fingerprint"],
                ie_order=meta.get("ie_order"),
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"IE fingerprint error (beacon): {e}")

    if state.attack_chain_engine and is_new:
        try:
            from engines.attack_chains import ChainEvent, EventType
            evt = ChainEvent(event_type=EventType.NEW_AP, timestamp=timestamp,
                           mac=bssid, bssid=bssid, details=f"New AP: {meta['ssid']}")
            state.attack_chain_engine.push_event(evt)
            ssid = meta['ssid']
            if ssid and ssid != "<HIDDEN>":
                with state.lock.read():
                    existing_bssids = state.ssid_bssid_map.get(ssid, set())
                if len(existing_bssids) > 1:
                    evt2 = ChainEvent(event_type=EventType.AP_SSID_MATCH, timestamp=timestamp,
                                    mac=bssid, bssid=bssid,
                                    details=f"SSID '{ssid}' also on {len(existing_bssids)-1} other BSSIDs")
                    results = state.attack_chain_engine.push_event(evt2)
                    for r in results:
                        state.emit_alert(f"CHAIN_{r['chain_id']}", r["match_key"],
                                       r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain new AP error: {e}")


def _queue_signal_record(bssid, meta, timestamp, signal_dbm, channel, frequency, dist_ft, pkt, vendor):
    """Create and queue signal record for storage."""
    jitter, timing_anomaly = analyze_timing(bssid, timestamp)
    anomaly = timing_anomaly or "STABLE"
    gps = get_gps()

    if state.correlation_engine:
        event = TransmitEvent(timestamp=timestamp, bssid=bssid,
                            signal_dbm=signal_dbm, frame_size=len(pkt),
                            channel=channel)
        state.correlation_engine.add_event(event)

    if state.burst_detector:
        state.burst_detector.add_frame(bssid, timestamp, len(pkt))

    record = SignalRecord(
        timestamp=timestamp, bssid=bssid, ssid=meta["ssid"], vendor=vendor,
        signal_dbm=signal_dbm, dist_ft=dist_ft, jitter_ms=jitter, entropy=0.0,
        anomaly_type=anomaly, lat=gps.get('lat'), lon=gps.get('lon'),
        channel=channel, frequency=frequency, frame_type="BEACON",
        he_capable=meta["he_capable"], security=meta["security"], device_type="WIFI",
    )
    state.signal_queue.put(record)


def handle_beacon(pkt: Any) -> None:
    """Main beacon handler — orchestrates all sub-operations for beacon frame processing.

    LOCKS: None directly; calls sub-functions that acquire state.lock internally.
    """
    global IGNORE_AUTHORIZED

    bssid = pkt.addr3
    if not validate_mac(bssid):
        return

    try:
        meta = _extract_beacon_metadata(pkt)
    except Exception as e:
        raise

    timestamp = meta["timestamp"]
    bssid = meta["bssid"]
    ssid = meta["ssid"]
    signal_dbm = meta["signal_dbm"]
    channel = meta["channel"]

    try:
        from engines.spectrum_anomaly import spectrum_analyzer
        spectrum_analyzer.feed_beacon(channel, bssid)
    except Exception as e:
        logger.debug(f"Spectrum feed error for beacon {bssid}: {e}")

    is_new, vendor = _update_device_state(bssid, meta, timestamp,
                                          skip_authorized=IGNORE_AUTHORIZED)
    if is_new is None:
        return

    try:
        learn_device(bssid, ssid, vendor, meta["security"], meta["he_capable"],
                     channel, timestamp, signal_dbm=signal_dbm,
                     frequency=meta["frequency"])
    except Exception as e:
        logger.warning(f"learn_device error for {bssid}: {e}")

    # Update ESS grouping for roaming false-positive suppression
    try:
        from engines.risk_scoring import _ess_manager
        if ssid and ssid not in ("", "<HIDDEN>"):
            _ess_manager.update(bssid, ssid, meta["security"], vendor)
    except Exception as e:
        logger.debug(f"ESS grouping update error for {bssid}: {e}")

    try:
        if meta["he_op"] and meta["he_op"].get("bss_color") is not None:
            track_bss_color(bssid, meta["he_op"]["bss_color"])
        _queue_mesh_beacon_alert(bssid, pkt, timestamp)
        track_vendor_cluster(bssid, timestamp)
        track_periodic_frame(bssid, timestamp, len(pkt))
        track_dual_role(bssid, timestamp, "ap")
        is_hidden_ssid = ssid in ("", "<HIDDEN>")
        track_new_ap(bssid, channel, timestamp, is_hidden_ssid, meta["he_capable"])
        _phy_caps = meta.get("phy_caps")
        _run_mesh_detections(bssid, pkt, timestamp, _phy_caps)
        if _phy_caps:
            track_smoke_signals_beacon(bssid, ssid, channel, pkt, _phy_caps, timestamp)
    except Exception as e:
        logger.warning(f"Beacon analysis error for {bssid}: {e}")

    _record_engines(bssid, meta, timestamp, signal_dbm, channel, pkt, is_new, vendor)
    _queue_signal_record(bssid, meta, timestamp, signal_dbm, channel, meta["frequency"],
                        meta["dist_ft"], pkt, vendor)
    _evaluate_beacon_rules(bssid, meta, timestamp)
