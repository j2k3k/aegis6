"""
Aegis-6 Beacon Frame Handler
Extracts and processes 802.11 beacon frames for AP detection and rogue network identification.
"""

import time
import logging
import threading
import scapy.all as scapy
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
)
from countermeasures import execute_countermeasure

logger = logging.getLogger("aegis6.handlers.beacon")

# Module-level AirSnitch alert throttling
_AIRSNITCH_ALERT_COOLDOWN = CONFIG.get("airsnitch_alert_cooldown", 30)
_AIRSNITCH_ALERT_MAX_SIZE = CONFIG.get("airsnitch_cache_max_size", 1000)
_airsnitch_last_alert: dict = {}  # (detector_name, mac) → timestamp
_airsnitch_lock = threading.Lock()

# Shared with wifi_handler — set via set_ignore_authorized()
IGNORE_AUTHORIZED = False


def _airsnitch_throttled(detector: str, mac: str, timestamp: float) -> bool:
    """Return True if this alert should be suppressed (too recent)."""
    key = (detector, mac)
    with _airsnitch_lock:
        last = _airsnitch_last_alert.get(key, 0)
        if timestamp - last < _AIRSNITCH_ALERT_COOLDOWN:
            return True
        _airsnitch_last_alert[key] = timestamp
        # Evict oldest entries if cache grows too large
        if len(_airsnitch_last_alert) > _AIRSNITCH_ALERT_MAX_SIZE:
            oldest = sorted(_airsnitch_last_alert, key=_airsnitch_last_alert.get)[:500]
            for k in oldest:
                del _airsnitch_last_alert[k]
    return False


def prune_airsnitch_throttle_cache(now: float = None):
    """Remove stale entries from _airsnitch_last_alert. Called by memory_pruner."""
    if now is None:
        now = time.time()
    with _airsnitch_lock:
        # Prune entries older than one cooldown period for more aggressive cleanup
        cutoff = now - _AIRSNITCH_ALERT_COOLDOWN
        stale = [k for k, ts in _airsnitch_last_alert.items() if ts < cutoff]
        for k in stale:
            del _airsnitch_last_alert[k]
        # If still above 500 entries, keep only the 500 most recent
        if len(_airsnitch_last_alert) > 500:
            sorted_entries = sorted(_airsnitch_last_alert.items(), key=lambda x: x[1])
            excess = sorted_entries[:-500]
            for k, _ in excess:
                del _airsnitch_last_alert[k]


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
        if skip_authorized and bssid in state.authorized_devices:
            return None, None

        # Seed RSSI baseline (was separate lock acquisition after this call)
        baseline = state.ap_rssi_baseline[bssid]
        if len(baseline) < 100:
            baseline.append(signal_dbm)

        if bssid in state.device_history:
            dev = state.device_history[bssid]
            # Core tracking fields
            dev.last_seen = timestamp
            dev.times.append(timestamp)
            dev.signals.append(signal_dbm)
            dev.channels.add(channel)
            dev.frame_count += 1
            if ssid and ssid != "<HIDDEN>":
                dev.ssids.add(ssid)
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
            dev.times.append(timestamp)
            dev.signals.append(signal_dbm)
            dev.channels.add(channel)
            dev.frame_count = 1
            if ssid and ssid != "<HIDDEN>":
                dev.ssids.add(ssid)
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


def handle_beacon(pkt):
    global IGNORE_AUTHORIZED

    bssid = pkt.addr3
    if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
        return

    # Extract all metadata from beacon (no lock needed — packet parsing only)
    meta = _extract_beacon_metadata(pkt)
    timestamp = meta["timestamp"]
    bssid = meta["bssid"]
    ssid = meta["ssid"]
    signal_dbm = meta["signal_dbm"]
    channel = meta["channel"]
    frequency = meta["frequency"]
    dist_ft = meta["dist_ft"]
    he_op = meta["he_op"]

    # Update device state, check authorized, seed RSSI baseline — single lock
    is_new, vendor = _update_device_state(bssid, meta, timestamp,
                                          skip_authorized=IGNORE_AUTHORIZED)
    if is_new is None:
        return  # authorized device, skip processing

    # Track BSS color
    if he_op.get("bss_color") is not None:
        track_bss_color(bssid, he_op["bss_color"])

    # ── AirSnitch: Mesh Beacon IE Detection (802.11s) ────────────
    mesh_result = check_mesh_beacon(bssid, pkt)
    if mesh_result and not _airsnitch_throttled("MESH_BEACON", bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid,
            anomaly_type="MESH_BEACON", severity="HIGH",
            details=mesh_result,
        )
        state.alert_queue.put(alert)

    # ── Rogue mesh detection (methodology-based) ────────────────
    track_vendor_cluster(bssid, timestamp)
    track_periodic_frame(bssid, timestamp, len(pkt))
    track_dual_role(bssid, timestamp, "ap")  # Beacon = AP role

    # Check for vendor IEs (proprietary mesh coordination)
    vie_result = check_mesh_vendor_ie(bssid, pkt)
    if vie_result and not _airsnitch_throttled("MESH_VENDOR_IE", bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid,
            anomaly_type="MESH_BEACON", severity="HIGH",
            details=vie_result,
        )
        state.alert_queue.put(alert)

    # Check OUI cluster (multiple same-vendor devices)
    vc_result = check_vendor_cluster(bssid, timestamp)
    if vc_result and not _airsnitch_throttled("VENDOR_CLUSTER", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=vc_result,
            cooldown=120,
        )

    # Check dual-role (device acting as both AP and client)
    dr_result = check_dual_role_device(bssid, timestamp)
    if dr_result and not _airsnitch_throttled("DUAL_ROLE", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=dr_result,
            cooldown=120,
        )

    # Check coordinated heartbeat patterns
    hb_alerts = check_coordinated_heartbeat(timestamp)
    for hb_detail in hb_alerts:
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=hb_detail,
            cooldown=120,
        )

    # ── Advanced mesh detection layers ────────────────────────────

    # Track for multi-channel detection
    is_hidden_ssid = ssid in ("", "<HIDDEN>")
    track_new_ap(bssid, channel, timestamp, is_hidden_ssid, meta["he_capable"])

    # IE fingerprint mesh cluster
    fp_result = check_ie_fingerprint_mesh(bssid, timestamp)
    if fp_result and not _airsnitch_throttled("FP_CLUSTER", bssid, timestamp):
        record_detection_hit(bssid, "ie_fingerprint_cluster", timestamp)
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=fp_result, cooldown=120,
        )

    # Multi-channel mesh deployment
    mc_result = check_multi_channel_mesh(bssid, timestamp)
    if mc_result and not _airsnitch_throttled("MULTI_CH_MESH", bssid, timestamp):
        record_detection_hit(bssid, "multi_channel", timestamp)
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="HIGH", details=mc_result, cooldown=120,
        )

    # Slow-burn threshold evasion check
    sb_result = check_slow_burn(bssid, timestamp)
    if sb_result and not _airsnitch_throttled("SLOW_BURN", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="MEDIUM", details=sb_result, cooldown=300,
        )

    # Cross-detection compound alert
    cd_result = check_cross_detection(bssid, timestamp)
    if cd_result and not _airsnitch_throttled("CROSS_DETECT", bssid, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=bssid,
            severity="CRITICAL", details=cd_result, cooldown=120,
        )

    # Record detection hits for correlation tracking
    if vie_result:
        record_detection_hit(bssid, "vendor_ie", timestamp)
    if vc_result:
        record_detection_hit(bssid, "oui_cluster", timestamp)
    if dr_result:
        record_detection_hit(bssid, "dual_role", timestamp)
    if hb_alerts:
        record_detection_hit(bssid, "heartbeat", timestamp)

    # ── Identity Engine: observe AP ──────────────────────────────
    if state.identity_engine:
        try:
            from identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            state.identity_engine.observe(
                mac=bssid,
                fingerprint=None,  # beacon FP extracted separately
                clock_skew=state.clock_skew_cache.get(bssid),
                ie_types=ie_types,
                rssi=signal_dbm,
                channel=channel,
                timestamp=timestamp,
            )
        except Exception as e:
            logger.debug(f"Identity observe error (beacon): {e}")

    # ── Behavioral Engine: record AP appearance ───────────────────
    if state.behavioral_engine and state.identity_engine:
        try:
            ident = state.identity_engine.get_identity(bssid)
            if ident:
                state.behavioral_engine.record_appearance(
                    ident.identity_id, timestamp, signal_dbm, "BEACON")
        except Exception as e:
            logger.debug(f"Behavioral record error (beacon): {e}")

    # ── Zone Engine: update device zone ───────────────────────────
    if state.zone_engine:
        try:
            state.zone_engine.update_zone(bssid, signal_dbm)
        except Exception as e:
            logger.error(f"Failed to update zone for BSSID {bssid}: {e}")

    # Baseline learning mode: record device during learning phase
    learn_device(bssid, ssid, vendor, meta["security"], meta["he_capable"], channel, timestamp,
                 signal_dbm=signal_dbm, frequency=meta["frequency"])

    # Timing analysis (needed for jitter value in SignalRecord)
    jitter, timing_anomaly = analyze_timing(bssid, timestamp)

    # Rules engine handles all detection now.
    # Only timing_anomaly remains for the SignalRecord anomaly field.
    anomaly = timing_anomaly or "STABLE"

    gps = get_gps()

    # Correlation engine
    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=bssid,
            signal_dbm=signal_dbm,
            frame_size=len(pkt), channel=channel,
        )
        state.correlation_engine.add_event(event)

    # Burst detector
    if state.burst_detector:
        state.burst_detector.add_frame(bssid, timestamp, len(pkt))

    # Queue signal record
    record = SignalRecord(
        timestamp=timestamp, bssid=bssid, ssid=ssid, vendor=vendor,
        signal_dbm=signal_dbm, dist_ft=dist_ft, jitter_ms=jitter,
        entropy=0.0, anomaly_type=anomaly, lat=gps.get('lat'), lon=gps.get('lon'),
        channel=channel, frequency=frequency, frame_type="BEACON",
        he_capable=meta["he_capable"], security=meta["security"], device_type="WIFI",
    )
    state.signal_queue.put(record)

    # ── Cross-protocol: record WiFi observation ─────────────────
    if state.cross_protocol_engine:
        try:
            state.cross_protocol_engine.record_wifi(
                bssid, timestamp, signal_dbm, vendor or "")
        except Exception as e:
            logger.debug(f"Cross-protocol record_wifi error: {e}")

    # ── Adversarial detection: record beacon ──────────────────────
    if state.adversarial_detector:
        try:
            state.adversarial_detector.record_frame(
                bssid, channel, 'beacon', rssi=signal_dbm,
                has_association=True, timestamp=timestamp)
        except Exception as e:
            logger.debug(f"Adversarial detector error for {bssid}: {e}")

    # ── Attack chain: new AP event ────────────────────────────
    if state.attack_chain_engine and is_new:
        try:
            from attack_chains import ChainEvent, EventType
            evt = ChainEvent(
                event_type=EventType.NEW_AP, timestamp=timestamp,
                mac=bssid, bssid=bssid, details=f"New AP: {ssid}")
            state.attack_chain_engine.push_event(evt)
            # If AP appeared with a known SSID (evil twin indicator)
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

    # Evaluate rules and execute countermeasures
    _evaluate_beacon_rules(bssid, meta, timestamp)
