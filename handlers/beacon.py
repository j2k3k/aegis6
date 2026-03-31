"""
Aegis-6 Beacon Frame Handler
Extracts and processes 802.11 beacon frames for AP detection and rogue network identification.
"""

import time
import logging
import threading
import queue
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt

from config import CONFIG
from state import state
from models import SignalRecord, AlertRecord, DeviceState, TransmitEvent
from oui import get_vendor
from gps_handler import get_gps
from analysis import (
    get_frequency_from_channel, calculate_distance,
    parse_security, parse_he_capabilities, parse_twt_info, parse_he_operation,
    get_ssid, analyze_timing, track_bss_color,
    parse_he_capabilities_full, parse_radiotap_he, record_tsf,
    beacon_element_hash, parse_rsn_details,
    check_mesh_beacon, check_mesh_vendor_ie,
    track_vendor_cluster, check_vendor_cluster,
    track_periodic_frame, check_coordinated_heartbeat,
    track_dual_role, check_dual_role_device,
    track_new_ap, check_multi_channel_mesh,
    check_slow_burn, record_detection_hit, check_cross_detection,
    learn_device, check_ie_fingerprint_mesh,
    detect_easymesh_ie, build_mesh_clusters,
)
from detection.esp_mesh import (
    parse_phy_capabilities, record_mesh_lite_beacon,
    reconstruct_mesh_topology, check_reparenting,
)
from countermeasures import execute_countermeasure
from handlers.shared import airsnitch_throttled, prune_airsnitch_throttle_cache, enqueue_alert_nowait

logger = logging.getLogger(__name__)

# Shared with wifi_handler — set via set_ignore_authorized()
IGNORE_AUTHORIZED = False

# [DIAG] counters for handle_beacon debugging
_beacon_call_count = 0
_beacon_early_return_count = 0

# Throttle mesh cluster rebuilds to once per 5s
_MESH_CLUSTER_INTERVAL = CONFIG.get("mesh_cluster_rebuild_interval", 5.0)
_mesh_cluster_last_build = 0.0


def _maybe_rebuild_mesh_clusters(timestamp: float):
    """Rebuild mesh clusters and ESP-Mesh-Lite topology at most once per interval."""
    global _mesh_cluster_last_build
    if timestamp - _mesh_cluster_last_build >= _MESH_CLUSTER_INTERVAL:
        build_mesh_clusters(timestamp)
        # Also rebuild ESP-Mesh-Lite topology if nodes detected
        with state.lock:
            has_ml_nodes = bool(state.mesh_lite_nodes)
        if has_ml_nodes:
            reconstruct_mesh_topology(timestamp)
        _mesh_cluster_last_build = timestamp


# ── Beacon Handler ────────────────────────────────────────────────

def _extract_beacon_metadata(pkt):
    """Extract metadata from beacon packet.

    Returns dict with: bssid, ssid, security, he_capable, signal_dbm, channel,
    frequency, dist_ft, twt_info, he_op, he_fp, rt_he, tsf, b_hash, rsn_details,
    timestamp.
    """
    bssid = pkt.addr3
    timestamp = float(pkt.time)
    ssid = get_ssid(pkt)
    security = parse_security(pkt)
    he_capable = parse_he_capabilities(pkt)
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100
    channel = state.current_channel
    frequency = get_frequency_from_channel(channel)
    dist_ft = calculate_distance(signal_dbm, frequency)

    twt_info = parse_twt_info(pkt)
    he_op = parse_he_operation(pkt)

    # Phase 1A: Full HE capability extraction
    he_fp = parse_he_capabilities_full(pkt) if he_capable else {}

    # Phase 1B: Radiotap HE per-frame metadata
    rt_he = parse_radiotap_he(pkt)

    # Phase 1C: Record TSF timestamp for clock skew computation
    tsf_value = getattr(pkt, 'timestamp', None)
    if tsf_value is None and hasattr(pkt, 'TS'):
        tsf_value = pkt.TS
    if tsf_value is not None:
        record_tsf(bssid, timestamp, int(tsf_value))

    # Phase 4A: Beacon element hash for content change detection
    b_hash = beacon_element_hash(pkt)

    # Phase 4B: RSN deep comparison
    rsn_details = parse_rsn_details(pkt)

    # ESP-Mesh-Lite: Parse PHY capabilities (HT/VHT/HE)
    phy_caps = parse_phy_capabilities(pkt)

    # Feed RSN IE bytes into deep comparison engine
    if state.rsn_compare_engine:
        try:
            rsn_elt = pkt.getlayer(Dot11Elt, ID=48)
            if rsn_elt and hasattr(rsn_elt, 'info') and rsn_elt.info:
                state.rsn_compare_engine.record_rsn(bssid, bytes(rsn_elt.info))
        except Exception as e:
            logger.debug(f"RSN compare error for {bssid}: {e}")

    return {
        "bssid": bssid,
        "timestamp": timestamp,
        "ssid": ssid,
        "security": security,
        "he_capable": he_capable,
        "signal_dbm": signal_dbm,
        "channel": channel,
        "frequency": frequency,
        "dist_ft": dist_ft,
        "twt_info": twt_info,
        "he_op": he_op,
        "he_fp": he_fp,
        "rt_he": rt_he,
        "tsf": tsf_value if tsf_value is not None else 0,
        "b_hash": b_hash,
        "rsn_details": rsn_details,
        "phy_caps": phy_caps,
    }


def _update_device_state(bssid, meta, timestamp, skip_authorized=False):
    """Update device state from beacon metadata.

    Consolidates authorized check + device history update + RSSI baseline
    into a single lock acquisition to reduce contention on the hot path.

    Args:
        bssid: MAC address
        meta: dict from _extract_beacon_metadata
        timestamp: float timestamp
        skip_authorized: if True, check state.authorized_devices and skip

    Returns:
        (is_new, vendor) tuple, or (None, None) if device is authorized
    """
    ssid = meta["ssid"]
    signal_dbm = meta["signal_dbm"]
    channel = meta["channel"]
    security = meta["security"]
    he_capable = meta["he_capable"]
    twt_info = meta["twt_info"]
    he_op = meta["he_op"]
    he_fp = meta["he_fp"]

    is_new = False
    with state.lock:
        # Early exit for authorized devices (was separate lock acquisition)
        from detection.mesh import _is_authorized_inline
        if skip_authorized and _is_authorized_inline(bssid):
            return None, None

        # Seed RSSI baseline (was separate lock acquisition after this call)
        baseline = state.ap_rssi_baseline[bssid]
        if len(baseline) < 100:
            baseline.append(signal_dbm)

        if bssid in state.device_history:
            dev = state.device_history[bssid]
            # Core tracking fields
            dev.last_seen = timestamp
            dev.beacon_seen = True
            dev.times.append(timestamp)
            dev.signal_history.append(signal_dbm)
            dev.channels_seen.add(channel)
            dev.frame_count += 1
            if ssid and ssid != "<HIDDEN>":
                dev.ssids_probed.add(ssid)
            # Metadata (may change over time, e.g. security downgrade)
            dev.security = security
            if not dev.vendor:
                dev.vendor = get_vendor(bssid)
            dev.he_capable = he_capable
            # Canonical fields — no hasattr guards needed
            dev.last_ssid = ssid if ssid and ssid != "<HIDDEN>" else dev.last_ssid
            dev.channel_history.append((timestamp, channel))
            dev.device_type = "WIFI"
            # WiFi 6 fields
            if twt_info:
                dev.twt_info = twt_info
            if he_op.get("bss_color") is not None:
                dev.bss_color = he_op["bss_color"]
            # Phase 1A: Store full HE fingerprint
            if he_fp:
                dev.he_fingerprint = he_fp
        else:
            dev = DeviceState(
                first_seen=timestamp, last_seen=timestamp,
            )
            dev.beacon_seen = True
            dev.times.append(timestamp)
            dev.signal_history.append(signal_dbm)
            dev.channels_seen.add(channel)
            dev.frame_count = 1
            if ssid and ssid != "<HIDDEN>":
                dev.ssids_probed.add(ssid)
            dev.security = security
            dev.vendor = get_vendor(bssid)
            dev.he_capable = he_capable
            dev.last_ssid = ssid if ssid and ssid != "<HIDDEN>" else ""
            dev.channel_history.append((timestamp, channel))
            dev.device_type = "WIFI"
            if twt_info:
                dev.twt_info = twt_info
            if he_op.get("bss_color") is not None:
                dev.bss_color = he_op["bss_color"]
            # Phase 1A: Store full HE fingerprint on new device
            if he_fp:
                dev.he_fingerprint = he_fp
            state.device_history[bssid] = dev
            is_new = True

        # Populate ssid_bssid_map for rules engine evil twin detection
        if ssid and ssid != "<HIDDEN>":
            state.ssid_bssid_map[ssid].add((bssid, security))

        # Track hidden SSIDs
        if ssid == "<HIDDEN>":
            state.hidden_ssid_map[bssid] = ""

        # Grab cached vendor for use outside lock
        vendor = dev.vendor or ""

    return is_new, vendor


def _evaluate_beacon_rules(bssid, meta, timestamp):
    """Evaluate rules engine and execute countermeasures.

    Returns list of triggered rules.
    """
    ssid = meta["ssid"]
    security = meta["security"]
    he_capable = meta["he_capable"]
    signal_dbm = meta["signal_dbm"]
    channel = meta["channel"]
    b_hash = meta["b_hash"]
    rsn_details = meta["rsn_details"]
    he_fp = meta["he_fp"]

    vendor = None
    with state.lock:
        dev = state.device_history.get(bssid)
        if dev:
            vendor = dev.vendor or ""

    # ── Rules engine evaluation (sole alert path now) ─────────────
    triggered = []
    if state.rules_engine:
        ctx = {
            "ssid": ssid,
            "security": security,
            "vendor": vendor,
            "device_type": "WIFI",
            "he_capable": he_capable,
            "signal_dbm": signal_dbm,
            "channel": channel,
            "beacon_hash": b_hash,         # Phase 4A
            "rsn_details": rsn_details,    # Phase 4B
            "he_fingerprint": he_fp,       # Phase 1A
        }
        triggered = state.rules_engine.evaluate_device(bssid, ctx)

        # Countermeasures for critical detections
        for t in triggered:
            if t["severity"] in ("CRITICAL", "HIGH"):
                rule_id = t.get("rule_id", "")
                if "EVIL_TWIN" in rule_id or "KARMA" in rule_id:
                    execute_countermeasure(bssid, rule_id)

    # Update last_anomaly if rules fired
    if triggered:
        with state.lock:
            d = state.device_history.get(bssid)
            if d:
                d.last_anomaly = triggered[0]["rule_id"]

    return triggered


def _run_mesh_detections(bssid, pkt, timestamp, phy_caps=None):
    """Run all mesh/rogue AP detection checks and emit alerts."""
    # ── ESP-Mesh-Lite detection (all 5 gaps) ────────────────────
    if phy_caps:
        ml_result = record_mesh_lite_beacon(bssid, pkt, timestamp, phy_caps)
        if ml_result and not airsnitch_throttled("MESH_LITE", bssid, timestamp):
            state.emit_alert(
                anomaly_type="ROGUE_MESH", bssid=bssid,
                severity="HIGH", details=ml_result, cooldown=120,
            )
            record_detection_hit(bssid, "esp_mesh_lite", timestamp)

        # Re-parenting check
        rp_result = check_reparenting(bssid, timestamp)
        if rp_result and not airsnitch_throttled("MESH_REPARENT", bssid, timestamp):
            state.emit_alert(
                anomaly_type="ROGUE_MESH", bssid=bssid,
                severity="HIGH", details=rp_result, cooldown=120,
            )
            record_detection_hit(bssid, "mesh_reparent", timestamp)

    # EasyMesh Multi-AP IE (OUI 50:6F:9A) — parse before vendor IE check
    em_result = detect_easymesh_ie(bssid, pkt)
    if em_result and not airsnitch_throttled("EASYMESH_IE", bssid, timestamp):
        state.emit_alert(
            anomaly_type="EXTERNAL_MESH", bssid=bssid,
            severity="MEDIUM", details=em_result, cooldown=300,
        )
        record_detection_hit(bssid, "easymesh_ie", timestamp)

    # Rebuild mesh clusters — throttled to once per 5s (not every beacon)
    _maybe_rebuild_mesh_clusters(timestamp)

    # Skip all ROGUE_MESH detection for authorized devices and their
    # mesh siblings (LA-bit variants, sequential MACs). This prevents
    # vendor cluster, dual-role, heartbeat, fingerprint, multi-channel,
    # slow-burn, and cross-detection alerts from firing on known infrastructure.
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return

    vie_result = check_mesh_vendor_ie(bssid, pkt)
    if vie_result and not airsnitch_throttled("MESH_VENDOR_IE", bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid,
            anomaly_type="MESH_BEACON", severity="HIGH",
            details=vie_result,
        )
        enqueue_alert_nowait(alert, "MESH_VENDOR_IE")

    vc_result = check_vendor_cluster(bssid, timestamp)
    if vc_result and not airsnitch_throttled("VENDOR_CLUSTER", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=vc_result, cooldown=120,
        )

    dr_result = check_dual_role_device(bssid, timestamp)
    if dr_result and not airsnitch_throttled("DUAL_ROLE", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=dr_result, cooldown=120,
        )

    hb_alerts = check_coordinated_heartbeat(timestamp)
    for hb_detail in hb_alerts:
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=hb_detail, cooldown=120,
        )

    fp_result = check_ie_fingerprint_mesh(bssid, timestamp)
    if fp_result and not airsnitch_throttled("FP_CLUSTER", bssid, timestamp):
        record_detection_hit(bssid, "ie_fingerprint_cluster", timestamp)
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=fp_result, cooldown=120,
        )

    mc_result = check_multi_channel_mesh(bssid, timestamp)
    if mc_result and not airsnitch_throttled("MULTI_CH_MESH", bssid, timestamp):
        record_detection_hit(bssid, "multi_channel", timestamp)
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=mc_result, cooldown=120,
        )

    sb_result = check_slow_burn(bssid, timestamp)
    if sb_result and not airsnitch_throttled("SLOW_BURN", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="MEDIUM", details=sb_result, cooldown=300,
        )

    cd_result = check_cross_detection(bssid, timestamp)
    if cd_result and not airsnitch_throttled("CROSS_DETECT", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="CRITICAL", details=cd_result, cooldown=120,
        )

    if vie_result:
        record_detection_hit(bssid, "vendor_ie", timestamp)
    if vc_result:
        record_detection_hit(bssid, "oui_cluster", timestamp)
    if dr_result:
        record_detection_hit(bssid, "dual_role", timestamp)
    if hb_alerts:
        record_detection_hit(bssid, "heartbeat", timestamp)

    return vie_result


def _queue_mesh_beacon_alert(bssid, pkt, timestamp):
    """Emit MESH_BEACON alert if detected."""
    from analysis import is_authorized_or_mesh_sibling
    if is_authorized_or_mesh_sibling(bssid):
        return
    mesh_result = check_mesh_beacon(bssid, pkt)
    if mesh_result and not airsnitch_throttled("MESH_BEACON", bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid,
            anomaly_type="MESH_BEACON", severity="HIGH",
            details=mesh_result,
        )
        enqueue_alert_nowait(alert, "MESH_BEACON")


def _record_engines(bssid, meta, timestamp, signal_dbm, channel, pkt, is_new, vendor):
    """Record data to identity, behavioral, zone, cross-protocol, adversarial, and attack-chain engines."""
    if state.identity_engine:
        try:
            from identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            state.identity_engine.observe(
                mac=bssid, fingerprint=None,
                clock_skew=state.clock_skew_cache.get(bssid),
                ie_types=ie_types, rssi=signal_dbm, channel=channel,
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (beacon): {e}")

    if state.behavioral_engine and state.identity_engine:
        try:
            ident = state.identity_engine.get_identity(bssid)
            if ident:
                state.behavioral_engine.record_appearance(
                    ident.identity_id, timestamp, signal_dbm, "BEACON")
        except Exception as e:
            logger.debug(f"Behavioral record error (beacon): {e}")

    if state.zone_engine:
        try:
            state.zone_engine.update_zone(bssid, signal_dbm)
        except Exception as e:
            logger.error(f"Failed to update zone for BSSID {bssid}: {e}")

    if state.cross_protocol_engine:
        try:
            state.cross_protocol_engine.record_wifi(
                bssid, timestamp, signal_dbm, vendor or "")
        except Exception as e:
            logger.debug(f"Cross-protocol record_wifi error: {e}")

    if state.adversarial_detector:
        try:
            state.adversarial_detector.record_frame(
                bssid, channel, 'beacon', rssi=signal_dbm,
                has_association=True, timestamp=timestamp)
        except Exception as e:
            logger.debug(f"Adversarial detector error for {bssid}: {e}")

    if state.attack_chain_engine and is_new:
        try:
            from attack_chains import ChainEvent, EventType
            evt = ChainEvent(
                event_type=EventType.NEW_AP, timestamp=timestamp,
                mac=bssid, bssid=bssid, details=f"New AP: {meta['ssid']}")
            state.attack_chain_engine.push_event(evt)
            ssid = meta['ssid']
            if ssid and ssid != "<HIDDEN>":
                with state.lock:
                    existing_bssids = state.ssid_bssid_map.get(ssid, set())
                if len(existing_bssids) > 1:
                    evt2 = ChainEvent(
                        event_type=EventType.AP_SSID_MATCH, timestamp=timestamp,
                        mac=bssid, bssid=bssid,
                        details=f"SSID '{ssid}' also on {len(existing_bssids)-1} other BSSIDs")
                    results = state.attack_chain_engine.push_event(evt2)
                    for r in results:
                        state.emit_alert(
                            f"CHAIN_{r['chain_id']}", r["match_key"],
                            r["severity"], r["chain_name"])
        except Exception as e:
            logger.debug(f"Attack chain new AP error: {e}")


def _queue_signal_record(bssid, meta, timestamp, signal_dbm, channel, frequency, dist_ft, pkt, vendor):
    """Create and queue the signal record for storage."""
    jitter, timing_anomaly = analyze_timing(bssid, timestamp)
    anomaly = timing_anomaly or "STABLE"
    gps = get_gps()

    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=bssid,
            signal_dbm=signal_dbm,
            frame_size=len(pkt), channel=channel,
        )
        state.correlation_engine.add_event(event)

    if state.burst_detector:
        state.burst_detector.add_frame(bssid, timestamp, len(pkt))

    record = SignalRecord(
        timestamp=timestamp, bssid=bssid, ssid=meta["ssid"], vendor=vendor,
        signal_dbm=signal_dbm, dist_ft=dist_ft, jitter_ms=jitter,
        entropy=0.0, anomaly_type=anomaly, lat=gps.get('lat'), lon=gps.get('lon'),
        channel=channel, frequency=frequency, frame_type="BEACON",
        he_capable=meta["he_capable"], security=meta["security"], device_type="WIFI",
    )
    state.signal_queue.put(record)


def handle_beacon(pkt):
    """Main beacon handler — orchestrates all sub-operations."""
    global IGNORE_AUTHORIZED, _beacon_call_count, _beacon_early_return_count

    _beacon_call_count += 1
    if _beacon_call_count <= 3:
        logger.warning(f"[DIAG] handle_beacon called #{_beacon_call_count}, addr3={pkt.addr3}")

    bssid = pkt.addr3
    if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
        return

    meta = _extract_beacon_metadata(pkt)
    timestamp = meta["timestamp"]
    bssid = meta["bssid"]
    ssid = meta["ssid"]
    signal_dbm = meta["signal_dbm"]
    channel = meta["channel"]
    frequency = meta["frequency"]
    dist_ft = meta["dist_ft"]
    he_op = meta["he_op"]

    is_new, vendor = _update_device_state(bssid, meta, timestamp,
                                          skip_authorized=IGNORE_AUTHORIZED)
    if is_new is None:
        _beacon_early_return_count += 1
        if _beacon_early_return_count <= 3:
            logger.warning(f"[DIAG] handle_beacon early return (is_new=None) for bssid={bssid}, IGNORE_AUTHORIZED={IGNORE_AUTHORIZED}")
        return

    # ── Infrastructure learning (moved FIRST to guarantee execution) ──
    try:
        learn_device(bssid, ssid, vendor, meta["security"], meta["he_capable"], channel, timestamp,
                     signal_dbm=signal_dbm, frequency=meta["frequency"])
    except Exception as e:
        logger.warning(f"[DIAG] learn_device crashed: {type(e).__name__}: {e}")
        import traceback; logger.warning(f"[DIAG] traceback: {traceback.format_exc()}")

    try:
        if he_op.get("bss_color") is not None:
            track_bss_color(bssid, he_op["bss_color"])
    except Exception as e:
        logger.warning(f"[DIAG] track_bss_color crashed: {e}")

    try:
        _queue_mesh_beacon_alert(bssid, pkt, timestamp)
    except Exception as e:
        logger.warning(f"[DIAG] _queue_mesh_beacon_alert crashed: {e}")

    try:
        track_vendor_cluster(bssid, timestamp)
        track_periodic_frame(bssid, timestamp, len(pkt))
        track_dual_role(bssid, timestamp, "ap")
    except Exception as e:
        logger.warning(f"[DIAG] tracking funcs crashed: {e}")

    try:
        is_hidden_ssid = ssid in ("", "<HIDDEN>")
        track_new_ap(bssid, channel, timestamp, is_hidden_ssid, meta["he_capable"])
    except Exception as e:
        logger.warning(f"[DIAG] track_new_ap crashed: {e}")

    try:
        _run_mesh_detections(bssid, pkt, timestamp, meta.get("phy_caps"))
    except Exception as e:
        logger.warning(f"[DIAG] _run_mesh_detections crashed: {e}")

    _record_engines(bssid, meta, timestamp, signal_dbm, channel, pkt, is_new, vendor)

    _queue_signal_record(bssid, meta, timestamp, signal_dbm, channel, frequency, dist_ft, pkt, vendor)

    _evaluate_beacon_rules(bssid, meta, timestamp)
