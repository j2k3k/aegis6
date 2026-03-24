"""
Aegis-6 WiFi Packet Handler
Processes all 802.11 frame types with rules engine integration.
"""

import os
import time
import logging
import threading
import subprocess
import scapy.all as scapy
from scapy.layers.dot11 import (
    Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Deauth, Dot11Disas, Dot11Elt
)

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
from typing import Optional, Tuple

from config import CONFIG
from state import state
from models import SignalRecord, AlertRecord, DeviceState, TransmitEvent
from oui import get_vendor
from gps_handler import get_gps
from analysis import (
    get_frequency_from_channel, calculate_distance,
    parse_security, parse_he_capabilities, parse_twt_info, parse_he_operation,
    get_ssid, analyze_timing, check_deauth_flood, track_bss_color,
    extract_mac_fingerprint, cluster_mac, check_exfil_pattern,
    get_discovery_channels,
    # AirSnitch attack detectors
    update_seq_tracker,
    check_gtk_abuse, check_port_stealing, check_gateway_bounce,
    check_broadcast_reflection, check_mac_spoofing,
    check_mesh_beacon, check_mesh_action_frame,
    # Rogue mesh / ESP-MESH-LITE detection
    track_vendor_cluster, check_vendor_cluster,
    track_broadcast_relay, check_broadcast_relay_pattern,
    check_mesh_vendor_ie,
    track_periodic_frame, check_coordinated_heartbeat,
    track_dual_role, check_dual_role_device,
    track_sustained_flow, check_sustained_flow,
    # Advanced mesh detection features
    check_ie_fingerprint_mesh, track_new_ap, check_multi_channel_mesh,
    track_frame_size,
    check_slow_burn, record_detection_hit, check_cross_detection,
    learn_device,
    # Phase 1: WiFi 6 fingerprinting + clock skew
    parse_he_capabilities_full, parse_radiotap_he,
    record_tsf,
    # Phase 2: MAC de-randomization
    ie_fingerprint_hash, check_sn_continuity, is_mac_randomized, extract_wps_uuid,
    # Phase 3: Trigger frames + covert channels
    parse_trigger_frame, track_trigger_patterns,
    # Phase 4: Beacon hash + RSN deep parse
    beacon_element_hash, parse_rsn_details,
    # Channel tables for PSC scanning
    CHANNELS_6GHZ, CHANNELS_5GHZ, CHANNELS_2G,
)
from countermeasures import execute_countermeasure
from correlation import p2p_detector
from system_control import check_pcap_rotation

# Module-level counter for throttling rotation checks
_pcap_pkt_count = 0

logger = logging.getLogger("aegis6.wifi")

IGNORE_AUTHORIZED = False

# ── AirSnitch alert throttling ────────────────────────────────────
# Prevents alert flooding: one alert per (detector, MAC) per cooldown period.
_AIRSNITCH_ALERT_COOLDOWN = CONFIG.get("airsnitch_alert_cooldown", 30)
_AIRSNITCH_ALERT_MAX_SIZE = CONFIG.get("airsnitch_cache_max_size", 1000)
_airsnitch_last_alert: dict = {}  # (detector_name, mac) → timestamp
_airsnitch_lock = threading.Lock()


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
        except Exception:
            pass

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
    learn_device(bssid, ssid, vendor, meta["security"], meta["he_capable"], channel, timestamp)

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
        except Exception:
            pass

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


# ── Probe Request Handler ────────────────────────────────────────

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

    Args:
        client_mac: MAC address of probe source
        meta: dict from _extract_probe_metadata
        pkt: packet object
    """
    ssid = meta["ssid"]
    timestamp = meta["timestamp"]
    randomized = meta["randomized"]

    # Track SSID association
    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            state.probe_tracker[client_mac].add(ssid)
            # #7: Track shared probe SSIDs for mesh discovery detection
            state.shared_probe_ssids[ssid].add(client_mac)

    # #1: MAC fingerprinting for randomized MAC clustering
    try:
        fp = extract_mac_fingerprint(pkt)
        if fp.supported_rates or fp.he_capabilities:
            # Phase 1A: Add HE cap hashes to fingerprint if present
            he_full = parse_he_capabilities_full(pkt)
            if he_full:
                fp.he_mac_cap_hash = he_full.get("mac_cap_hash", "")
                fp.he_phy_cap_hash = he_full.get("phy_cap_hash", "")
            cluster_mac(client_mac, fp)
    except Exception as e:
        logger.debug(f"Fingerprint extraction failed for {client_mac}: {e}")

    # Phase 2A: IE fingerprint hash + SN continuity for de-randomization
    if randomized:
        try:
            fp_hash = ie_fingerprint_hash(pkt)
            dot11 = pkt[Dot11] if pkt.haslayer(Dot11) else None
            if dot11:
                seq = (dot11.SC >> 4) & 0xFFF
                prev_mac = check_sn_continuity(client_mac, seq, timestamp, fp_hash)
                if prev_mac:
                    logger.info(f"MAC de-randomized: {client_mac} ← {prev_mac} (SN continuity)")
                    # Link into existing cluster
                    with state.lock:
                        for cid, members in state.mac_clusters.items():
                            if prev_mac in members:
                                members.add(client_mac)
                                break
        except Exception as e:
            logger.debug(f"SN continuity check failed for {client_mac}: {e}")

    # Phase 2C: WPS UUID-E extraction
    try:
        uuid_e = extract_wps_uuid(pkt)
        if uuid_e:
            logger.debug(f"WPS UUID-E for {client_mac}: {uuid_e.hex()}")
    except Exception as e:
        logger.error(f"Failed to extract WPS UUID for {client_mac}: {e}")


def _run_probe_detections(client_mac, meta, pkt):
    """Run detection engines for probe request.

    Args:
        client_mac: MAC address of probe source
        meta: dict from _extract_probe_metadata
        pkt: packet object
    """
    ssid = meta["ssid"]
    timestamp = meta["timestamp"]
    signal_dbm = meta["signal_dbm"]

    # ── Identity Engine: observe client ───────────────────────────
    if state.identity_engine:
        try:
            from identity import extract_ie_type_order
            ie_types = extract_ie_type_order(pkt)
            # Try to get fingerprint if available from earlier extraction
            fp = None
            try:
                fp = extract_mac_fingerprint(pkt)
            except Exception:
                pass
            state.identity_engine.observe(
                mac=client_mac,
                fingerprint=fp,
                clock_skew=None,
                ie_types=ie_types,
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
    _track_probe_device(client_mac, meta, pkt)

    # Run detection engines
    _run_probe_detections(client_mac, meta, pkt)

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


# ── Probe Response Handler ───────────────────────────────────────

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
        except Exception:
            pass

    # ── Feed adversarial detector (deauth sources may be monitoring) ──
    if state.adversarial_detector and src_mac:
        try:
            rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else 0
            state.adversarial_detector.record_frame(
                src_mac, state.current_channel, 'deauth',
                rssi=rssi, timestamp=timestamp)
        except Exception:
            pass

    if check_deauth_flood(bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="DEAUTH_FLOOD",
            severity="CRITICAL",
            details=f">{CONFIG['deauth_threshold']} in {CONFIG['deauth_window']}s",
        )
        state.alert_queue.put(alert)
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

    if attempts > 3:
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="PMKID_HARVEST",
            severity="HIGH", details="Multiple EAPOL key exchanges",
        )
        state.alert_queue.put(alert)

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
        if mesh_action_result and not _airsnitch_throttled("MESH_ACTION", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="MESH_BEACON", severity="HIGH",
                details=mesh_action_result,
            )
            state.alert_queue.put(alert)

    # WiFi Direct / P2P action frames
    if hasattr(pkt, 'load') and len(pkt.load) >= 5:
        if len(pkt.load) >= 4 and pkt.load[1:4] == b'\x50\x6f\x9a':
            action_type = pkt.load[4] if len(pkt.load) > 4 else 0
            p2p_detector.handle_p2p_action(src, dst, action_type, timestamp)


# ── Data Frame Handler ───────────────────────────────────────────

# ── Gateway auto-detection helper ────────────────────────────────
# Tracks how many distinct destination MACs each source addr3 (SA) sends
# to in FromDS frames. A MAC that sources traffic to 5+ different clients
# is almost certainly the default gateway.
_gateway_candidates: dict = {}  # sa_mac → set of dest_macs
_gateway_candidate_lock = __import__('threading').Lock()
_GATEWAY_CANDIDATES_MAX = 500  # cap to prevent unbounded growth


def _track_potential_gateway(sa_mac: str, dest_mac: str):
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
            logger.info(f"Auto-detected gateway MAC: {sa} "
                        f"(seen delivering to {len(_gateway_candidates[sa])} clients)")
            _gateway_candidates.pop(sa, None)


def _resolve_data_frame_bssid(dot11, fc: int) -> Tuple[Optional[str], bool, bool, bool, int, str, str, str]:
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
        except AttributeError:
            pass

    # Method 2: Scapy Dot11WEP layer (older scapy, also matches CCMP)
    if key_id == -1 and Dot11WEP is not None:
        try:
            if pkt.haslayer(Dot11WEP):
                wep = pkt[Dot11WEP]
                key_id = (wep.keyid >> 6) & 0x03
        except AttributeError:
            pass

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
            dev.signals.append(signal_dbm)
            if hasattr(dev, 'times'):
                dev.times.append(timestamp)
        else:
            dev = DeviceState(
                first_seen=timestamp, last_seen=timestamp,
            )
            dev.times.append(timestamp)
            dev.signals.append(signal_dbm)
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
        if gtk_result and not _airsnitch_throttled("GTK_ABUSE", src or bssid, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src or bssid,
                anomaly_type="GTK_ABUSE", severity="HIGH",
                details=gtk_result,
            )
            state.alert_queue.put(alert)

    # Broadcast Reflection Detection
    if to_ds and not from_ds:
        bcast_result = check_broadcast_reflection(
            src_mac=src, addr3=addr3,
            to_ds=to_ds, from_ds=from_ds,
            timestamp=timestamp,
        )
        if bcast_result and not _airsnitch_throttled("BROADCAST_REFLECTION", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="BROADCAST_REFLECTION", severity="HIGH",
                details=bcast_result,
            )
            state.alert_queue.put(alert)

    # Port Stealing Detection
    if to_ds and not from_ds and src:
        port_result = check_port_stealing(
            src_mac=src, bssid=dst,  # In ToDS: addr1=RA(AP BSSID)
            dest_mac=addr3, timestamp=timestamp,
        )
        if port_result and not _airsnitch_throttled("PORT_STEALING", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="PORT_STEALING", severity="HIGH",
                details=port_result,
            )
            state.alert_queue.put(alert)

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
        if bounce_result and not _airsnitch_throttled("GATEWAY_BOUNCE", bounce_src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=bounce_src,
                anomaly_type="GATEWAY_BOUNCE", severity="MEDIUM",
                details=bounce_result,
            )
            state.alert_queue.put(alert)

    # MAC Spoofing Detection
    if src and src != "ff:ff:ff:ff:ff:ff":
        spoof_result = check_mac_spoofing(src_mac=src)
        if spoof_result and not _airsnitch_throttled("MAC_SPOOFING", src, timestamp):
            alert = AlertRecord(
                timestamp=timestamp, bssid=src,
                anomaly_type="MAC_SPOOFING", severity="HIGH",
                details=spoof_result,
            )
            state.alert_queue.put(alert)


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

    # Check for broadcast relay pattern
    relay_result = check_broadcast_relay_pattern(src, timestamp)
    if relay_result and not _airsnitch_throttled("BROADCAST_RELAY", src, timestamp):
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=src,
            severity="HIGH", details=relay_result,
            cooldown=120,
        )

    # Check sustained data flow
    flow_result = check_sustained_flow(src, timestamp)
    if flow_result and not _airsnitch_throttled("SUSTAINED_FLOW", src, timestamp):
        record_detection_hit(src, "sustained_flow", timestamp)
        state.emit_alert(
            anomaly_type="ROGUE_MESH", bssid=src,
            severity="HIGH", details=flow_result,
            cooldown=120,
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


def handle_data_frame(pkt):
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
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100

    key_id = _extract_ccmp_key_id(pkt, dot11, is_protected, to_ds, from_ds, src, dst)

    # Phase 1B: Radiotap HE per-frame metadata on data frames
    rt_he_data = parse_radiotap_he(pkt)

    # Phase 2B: Flag randomized MAC on data frames
    if src and src != "ff:ff:ff:ff:ff:ff":
        _randomized = is_mac_randomized(src)
        # Set on signal record below if we had one

    # Centralized SN/RSSI tracking (once per frame)
    # Must run BEFORE check_port_stealing and check_mac_spoofing
    if src and src != "ff:ff:ff:ff:ff:ff":
        update_seq_tracker(src, seq, signal_dbm, timestamp)

    # Auto-detect gateways from traffic patterns
    if from_ds and not to_ds and addr3 and dst:
        if (addr3.lower() != "ff:ff:ff:ff:ff:ff" and
                dst.lower() != "ff:ff:ff:ff:ff:ff"):
            _track_potential_gateway(addr3, dst)

    _track_data_device(src, timestamp, signal_dbm)

    # Track unassociated data devices
    if src and src != "ff:ff:ff:ff:ff:ff":
        with state.lock:
            if src not in state.association_map and src not in state.authorized_devices:
                if src not in state.data_only_devices:
                    state.data_only_devices[src] = timestamp
                state.unassociated_data_devices.add(src)

    _run_mesh_data_detection(src, dst, addr3, bssid, to_ds, from_ds, dot11, timestamp, frame_size)
    _run_airsnitch_data_detectors(bssid, src, dst, addr3, key_id, seq, signal_dbm, from_ds, to_ds, is_protected, timestamp, frame_size)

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
        )
        state.alert_queue.put(alert)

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


# ── Main Packet Dispatcher ───────────────────────────────────────

def packet_handler(pkt):
    global _pcap_pkt_count
    try:
        if state.pcap_active and state.pcap_writer:
            state.pcap_writer.write(pkt)
            # Check rotation every ~1000 packets (not every packet)
            _pcap_pkt_count += 1
            if _pcap_pkt_count >= 1000:
                _pcap_pkt_count = 0
                check_pcap_rotation()

        if pkt.haslayer(Dot11Beacon):
            handle_beacon(pkt)
        elif pkt.haslayer(Dot11ProbeReq):
            handle_probe_request(pkt)
        elif pkt.haslayer(Dot11ProbeResp):
            handle_probe_response(pkt)
        elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            handle_deauth(pkt)
        elif pkt.haslayer(Dot11):
            if pkt.type == 0:  # Management
                if pkt.subtype in (0, 1, 2, 3):
                    handle_association(pkt)
                elif pkt.subtype == 11:
                    handle_auth(pkt)
                elif pkt.subtype == 13:
                    handle_action_frame(pkt)
            elif pkt.type == 1:  # Control
                # Phase 3B: Trigger frame detection (subtype 2)
                if pkt.subtype == 2:
                    handle_trigger_frame(pkt)
            elif pkt.type == 2:  # Data
                handle_data_frame(pkt)
                if pkt.haslayer(scapy.EAPOL):
                    handle_eapol(pkt)
        # ── Hunt Mode: feed RSSI for any frame matching target ──────
        if state.hunt_mode and state.hunt_mode.active:
            try:
                rssi = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else None
                if rssi is not None and pkt.haslayer(Dot11):
                    # Check all address fields for target MAC
                    d = pkt[Dot11]
                    for addr in (d.addr1, d.addr2, d.addr3):
                        if addr and addr.lower() == state.hunt_mode.target_mac:
                            state.hunt_mode.feed_rssi(addr, rssi, float(pkt.time))
                            break
            except Exception as e:
                logger.debug(f"Hunt mode address matching error: {e}")

    except Exception as e:
        logger.debug(f"Packet error: {e}")


# ── Auth Filter Controls ─────────────────────────────────────────

def set_ignore_authorized(value: bool):
    global IGNORE_AUTHORIZED
    IGNORE_AUTHORIZED = value


def get_ignore_authorized() -> bool:
    return IGNORE_AUTHORIZED


# ── Channel Hopper ───────────────────────────────────────────────

def channel_hopper():
    """
    Background thread: adaptive channel scanning.

    When MAB scheduler is available (state.channel_scheduler), uses UCB1
    algorithm to adaptively allocate dwell time based on detection yield.

    Fallback: 3-phase heuristic (Phase 4C) —
      Phase 1 (Priority): Ch 1,6,11 + non-DFS 5GHz + PSC 6GHz
      Phase 2 (Secondary): Remaining 2.4GHz + DFS 5GHz + non-PSC 6GHz
      Phase 3 (Adaptive): Revisit channels with detected activity
    """
    import random

    iface = CONFIG["wifi_interface"]

    # ── MAB-driven scanning ───────────────────────────────────────
    if state.channel_scheduler:
        logger.info(
            f"Channel hopper started (UCB1 MAB) on {iface}"
        )
        _channel_hopper_mab(iface)
        return

    # ── Fallback: 3-phase heuristic ───────────────────────────────
    channels_2g = CONFIG.get("channels_2g", [1, 6, 11])
    channels_5g = CONFIG.get("channels_5g", CHANNELS_5GHZ)
    psc_channels = CONFIG.get("psc_channels_6g",
                               [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229])

    non_dfs_5g = [ch for ch in channels_5g if ch <= 48 or ch >= 149]
    dfs_5g = [ch for ch in channels_5g if 52 <= ch <= 144]
    non_psc_6g = [ch for ch in CHANNELS_6GHZ if ch not in psc_channels]
    remaining_2g = [ch for ch in CHANNELS_2G if ch not in [1, 6, 11]]

    phase1 = [1, 6, 11] + non_dfs_5g + psc_channels
    phase2 = remaining_2g + dfs_5g + non_psc_6g

    phase1_dwell = CONFIG.get("scan_phase1_dwell", 200) / 1000.0
    phase2_dwell = CONFIG.get("scan_phase2_dwell", 100) / 1000.0
    phase3_dwell = CONFIG.get("scan_phase3_dwell", 400) / 1000.0

    logger.info(
        f"Channel hopper started (3-phase fallback): "
        f"P1={len(phase1)} P2={len(phase2)} channels on {iface}"
    )

    while not state.shutdown.is_set():
        for ch in phase1:
            if state.shutdown.is_set():
                return
            _set_channel(iface, ch)
            jitter = phase1_dwell * random.uniform(0.8, 1.2)
            state.shutdown.wait(jitter)

        for ch in phase2:
            if state.shutdown.is_set():
                return
            _set_channel(iface, ch)
            jitter = phase2_dwell * random.uniform(0.8, 1.2)
            state.shutdown.wait(jitter)

        active_channels = []
        for ch, activity in state.channel_activity.items():
            if activity > 0.5:
                active_channels.append((ch, activity))
        active_channels.sort(key=lambda x: x[1], reverse=True)

        for ch, activity in active_channels[:20]:
            if state.shutdown.is_set():
                return
            _set_channel(iface, ch)
            weighted_dwell = phase3_dwell * min(1 + activity, 3)
            jitter = weighted_dwell * random.uniform(0.8, 1.2)
            state.shutdown.wait(jitter)
            state.channel_activity[ch] *= 0.9


def _channel_hopper_mab(iface: str):
    """MAB-driven channel hopper. Uses UCB1 to select channels."""
    import random

    scheduler = state.channel_scheduler
    prev_channel = 0
    prev_dwell_start = time.time()
    prev_device_snapshot = set()
    prev_alert_count = 0

    while not state.shutdown.is_set():
        # Select next channel via UCB1
        ch, dwell_ms = scheduler.select_next_channel()

        # Record reward for PREVIOUS dwell (if any)
        if prev_channel > 0:
            actual_dwell = int((time.time() - prev_dwell_start) * 1000)
            # Count new devices on previous channel
            with state.lock:
                current_devices = set(state.device_history.keys())
            new_devs = len(current_devices - prev_device_snapshot)
            # Count alerts
            current_alerts = len(state.recent_alerts)
            new_alerts = max(0, current_alerts - prev_alert_count)

            scheduler.record_reward(
                channel=prev_channel,
                new_devices=new_devs,
                alerts=new_alerts,
                frames_captured=0,  # approximate from device activity
                dwell_ms=actual_dwell,
            )

        # Snapshot state before this dwell
        with state.lock:
            prev_device_snapshot = set(state.device_history.keys())
        prev_alert_count = len(state.recent_alerts)
        prev_channel = ch
        prev_dwell_start = time.time()

        # Set channel and dwell
        _set_channel(iface, ch)
        # +/- 10% jitter
        jitter_ms = dwell_ms * random.uniform(0.9, 1.1)
        state.shutdown.wait(jitter_ms / 1000.0)


def _set_channel(iface: str, ch: int):
    """Set channel on interface, handling 6GHz via frequency."""
    try:
        if ch > 177:  # 6GHz channel — use frequency
            from analysis import get_frequency_from_channel
            freq = get_frequency_from_channel(ch)
            result = subprocess.run(
                ["iw", "dev", iface, "set", "freq", str(freq)],
                capture_output=True, timeout=2,
            )
            if result.returncode != 0:
                subprocess.run(
                    ["iw", "dev", iface, "set", "channel", str(ch)],
                    capture_output=True, timeout=2,
                )
        else:
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", str(ch)],
                capture_output=True, timeout=2,
            )
        state.current_channel = ch
    except Exception as e:
        logger.error(f"Failed to set channel {ch} on interface {iface}: {e}")


def _ensure_monitor_mode(iface: str, is_6g: bool = False) -> tuple:
    """
    Check interface mode and attempt to set monitor mode if needed.
    Returns (success: bool, message: str, diagnostics: dict).
    """
    diagnostics = {"interface": iface, "is_6g": is_6g}

    # Check if interface exists
    if not os.path.exists(f"/sys/class/net/{iface}"):
        diagnostics["error"] = "interface_missing"
        return False, f"{iface} does not exist (not plugged in or wrong name)", diagnostics

    # Get current mode
    try:
        r = subprocess.run(
            ["iw", "dev", iface, "info"], capture_output=True, text=True, timeout=5
        )
        diagnostics["iw_info"] = r.stdout.strip()
        current_mode = "unknown"
        for line in r.stdout.splitlines():
            if "type" in line:
                current_mode = line.strip().split()[-1]
                break
        diagnostics["current_mode"] = current_mode
    except FileNotFoundError:
        diagnostics["error"] = "iw_not_installed"
        return False, "iw not found — install iw (pacman -S iw)", diagnostics
    except subprocess.TimeoutExpired:
        diagnostics["error"] = "iw_timeout"
        return False, f"iw timed out querying {iface}", diagnostics

    if current_mode == "monitor":
        # Check rfkill — interface can be in monitor mode but soft-blocked
        try:
            r = subprocess.run(["rfkill", "list", "wifi"],
                               capture_output=True, text=True, timeout=5)
            if "Soft blocked: yes" in r.stdout:
                logger.info(f"WiFi sniffer: {iface} in monitor mode but rfkill soft-blocked — unblocking")
                subprocess.run(["rfkill", "unblock", "wifi"], capture_output=True, timeout=5)
                import time as _time
                _time.sleep(0.5)
                # Bring interface back up after unblock
                subprocess.run(["ip", "link", "set", iface, "up"],
                               capture_output=True, timeout=5)
                diagnostics["rfkill_unblocked"] = True
            if "Hard blocked: yes" in r.stdout:
                diagnostics["rfkill_hard_blocked"] = True
                return False, f"{iface} is hardware rfkill blocked (check physical switch)", diagnostics
        except Exception as e:
            logger.debug(f"rfkill check failed: {e}")
        # Mark monitor mode active in state so dashboard reflects reality
        if is_6g:
            state.monitor_mode_6g_active = True
        else:
            state.monitor_mode_active = True
        return True, f"{iface} already in monitor mode", diagnostics

    # Get driver info for diagnostics
    try:
        driver_link = os.readlink(f"/sys/class/net/{iface}/device/driver")
        diagnostics["driver"] = os.path.basename(driver_link)
    except Exception as e:
        logger.debug(f"Failed to read driver for {iface}: {e}")
        diagnostics["driver"] = "unknown"

    # Attempt to set monitor mode
    logger.info(f"WiFi sniffer: {iface} is in {current_mode} mode — setting monitor mode")
    try:
        from hardware_detect import start_monitor_mode
        success, msg = start_monitor_mode(iface=iface, is_6g=is_6g)
        diagnostics["monitor_result"] = msg
        if success:
            return True, msg, diagnostics
        else:
            diagnostics["error"] = "monitor_mode_failed"
            return False, msg, diagnostics
    except Exception as e:
        diagnostics["error"] = f"monitor_mode_exception: {e}"
        return False, str(e), diagnostics


def _dump_sniffer_diagnostics(iface: str, diagnostics: dict):
    """Log detailed diagnostics when sniffer can't start."""
    logger.error(f"WiFi sniffer cannot start on {iface} — diagnostics:")
    for key, val in diagnostics.items():
        if key == "iw_info":
            continue  # too verbose for error log
        logger.error(f"  {key}: {val}")

    # Extra checks
    try:
        r = subprocess.run(["ip", "link", "show", iface],
                           capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            logger.error(f"  ip_link: {r.stdout.strip()}")
        else:
            logger.error(f"  ip_link: {r.stderr.strip()}")
    except Exception as e:
        logger.error(f"Failed to run ip link show for {iface}: {e}")

    # Check if interface is rfkill-blocked
    try:
        r = subprocess.run(["rfkill", "list", "wifi"],
                           capture_output=True, text=True, timeout=5)
        if "Soft blocked: yes" in r.stdout or "Hard blocked: yes" in r.stdout:
            logger.error(f"  rfkill: WiFi is blocked! Run: rfkill unblock wifi")
    except Exception as e:
        logger.error(f"Failed to check rfkill status: {e}")


def wifi_sniffer():
    """
    Background thread: ensures monitor mode then runs scapy.sniff.
    Exponential backoff on failure, updates service_status for dashboard.
    """
    iface = CONFIG["wifi_interface"]
    logger.info(f"WiFi sniffer started on {iface}")

    MAX_RETRIES = 30          # ~5 minutes with backoff before giving up
    BASE_DELAY = 2            # starting delay in seconds
    MAX_DELAY = 30            # cap backoff at 30s
    retry_count = 0
    _consecutive_net_down = 0  # tracks "Network is down" across monitor-check cycles

    while not state.shutdown.is_set():
        # ── Ensure monitor mode before sniffing ──────────────────
        success, msg, diag = _ensure_monitor_mode(iface)
        if not success:
            retry_count += 1
            _consecutive_net_down = 0
            delay = min(BASE_DELAY * (2 ** min(retry_count - 1, 4)), MAX_DELAY)

            if retry_count == 1:
                # First failure — log full diagnostics
                _dump_sniffer_diagnostics(iface, diag)
            elif retry_count % 5 == 0:
                # Periodic reminder
                logger.warning(
                    f"WiFi sniffer: {iface} still not ready after {retry_count} attempts — {msg}"
                )

            with state.lock:
                state.service_status["WiFiSniffer"] = {
                    "status": "waiting",
                    "reason": msg,
                    "retries": retry_count,
                }

            if retry_count >= MAX_RETRIES:
                logger.error(
                    f"WiFi sniffer: giving up on {iface} after {MAX_RETRIES} attempts. "
                    f"Last error: {msg}. Use the System panel to configure manually."
                )
                with state.lock:
                    state.service_status["WiFiSniffer"] = {
                        "status": "failed",
                        "reason": f"Could not enable monitor mode on {iface}: {msg}",
                    }
                return  # thread exits — thread monitor will report it as dead

            state.shutdown.wait(delay)
            continue

        # ── Monitor mode confirmed ────────────────────────────────
        # Only reset retry counter if we haven't been in a net-down loop
        if _consecutive_net_down == 0:
            if retry_count > 0:
                logger.info(f"WiFi sniffer: {iface} ready after {retry_count} retries")
            retry_count = 0
            with state.lock:
                state.service_status["WiFiSniffer"] = {"status": "running", "reason": ""}

        # ── Sniff ────────────────────────────────────────────────
        try:
            scapy.sniff(
                iface=iface, prn=packet_handler, store=0,
                stop_filter=lambda _: state.shutdown.is_set(),
            )
            # Normal exit (shutdown) — reset counters
            _consecutive_net_down = 0
        except OSError as e:
            err_str = str(e)
            if "Network is down" in err_str or "No such device" in err_str:
                _consecutive_net_down += 1
                retry_count = _consecutive_net_down  # use persistent counter for backoff
                delay = min(BASE_DELAY * (2 ** min(_consecutive_net_down - 1, 4)), MAX_DELAY)
                if _consecutive_net_down == 1:
                    logger.warning(f"WiFi sniffer: {iface} lost during capture — {e}")
                elif _consecutive_net_down % 10 == 0:
                    logger.warning(
                        f"WiFi sniffer: {iface} still down after {_consecutive_net_down} attempts "
                        f"(next retry in {delay}s)"
                    )
                with state.lock:
                    state.service_status["WiFiSniffer"] = {
                        "status": "waiting",
                        "reason": f"Interface lost: {e}",
                        "retries": _consecutive_net_down,
                    }
                if _consecutive_net_down >= MAX_RETRIES:
                    logger.error(
                        f"WiFi sniffer: giving up on {iface} — network down for "
                        f"{_consecutive_net_down} attempts. Check rfkill and adapter."
                    )
                    with state.lock:
                        state.service_status["WiFiSniffer"] = {
                            "status": "failed",
                            "reason": f"Network persistently down on {iface}",
                        }
                    return
                state.shutdown.wait(delay)
            else:
                logger.error(f"WiFi sniffer OS error: {e}")
                _consecutive_net_down = 0
                state.shutdown.wait(BASE_DELAY)
        except Exception as e:
            logger.error(f"WiFi sniffer error: {e}")
            _consecutive_net_down = 0
            state.shutdown.wait(BASE_DELAY)


def wifi_sniffer_6g():
    """
    Dedicated 6GHz sniffer for second adapter.
    Same monitor-mode enforcement and retry logic as primary sniffer.
    """
    iface = CONFIG.get("wifi_interface_6g")
    if not iface:
        return
    logger.info(f"6GHz sniffer started on {iface}")

    MAX_RETRIES = 20
    BASE_DELAY = 2
    MAX_DELAY = 30
    retry_count = 0

    while not state.shutdown.is_set():
        success, msg, diag = _ensure_monitor_mode(iface, is_6g=True)
        if not success:
            retry_count += 1
            delay = min(BASE_DELAY * (2 ** min(retry_count - 1, 4)), MAX_DELAY)

            if retry_count == 1:
                _dump_sniffer_diagnostics(iface, diag)

            with state.lock:
                state.service_status["WiFiSniffer6G"] = {
                    "status": "waiting",
                    "reason": msg,
                    "retries": retry_count,
                }

            if retry_count >= MAX_RETRIES:
                logger.error(
                    f"6GHz sniffer: giving up on {iface} after {MAX_RETRIES} attempts. "
                    f"Last error: {msg}."
                )
                with state.lock:
                    state.service_status["WiFiSniffer6G"] = {
                        "status": "failed",
                        "reason": f"Could not enable monitor mode on {iface}: {msg}",
                    }
                return

            state.shutdown.wait(delay)
            continue

        if retry_count > 0:
            logger.info(f"6GHz sniffer: {iface} ready after {retry_count} retries")
        retry_count = 0
        with state.lock:
            state.service_status["WiFiSniffer6G"] = {"status": "running", "reason": ""}

        try:
            scapy.sniff(
                iface=iface, prn=packet_handler, store=0,
                stop_filter=lambda _: state.shutdown.is_set(),
            )
        except OSError as e:
            err_str = str(e)
            if "Network is down" in err_str or "No such device" in err_str:
                logger.warning(f"6GHz sniffer: {iface} lost during capture — {e}")
                with state.lock:
                    state.service_status["WiFiSniffer6G"] = {
                        "status": "waiting",
                        "reason": f"Interface lost: {e}",
                    }
                retry_count += 1
                state.shutdown.wait(BASE_DELAY)
            else:
                logger.error(f"6GHz sniffer OS error: {e}")
                state.shutdown.wait(BASE_DELAY)
        except Exception as e:
            logger.error(f"6GHz sniffer error: {e}")
            state.shutdown.wait(BASE_DELAY)


def channel_hopper_6g():
    """Channel hopper for dedicated 6GHz interface."""
    iface = CONFIG.get("wifi_interface_6g")
    if not iface:
        return

    channels_6g = CONFIG.get("channels_6g", [1, 5, 9, 13, 17, 21, 25, 29])
    base_dwell = CONFIG.get("channel_dwell_6g", 0.5)
    idx = 0

    logger.info(f"6GHz channel hopper started: {len(channels_6g)} channels on {iface}")

    while not state.shutdown.is_set():
        ch = channels_6g[idx % len(channels_6g)]
        try:
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", str(ch)],
                capture_output=True, timeout=2,
            )
            state.current_channel_6g = ch
        except Exception as e:
            logger.error(f"Failed to set 6GHz channel {ch} on {iface}: {e}")

        state.shutdown.wait(base_dwell)
        idx += 1


# ── Discovery Scan (#5/#6) ────────────────────────────────────────

def run_discovery_scan(interface: str = None, band: str = "all",
                       dwell_ms: int = 150):
    """
    Full-spectrum discovery sweep across all channels (including 6 GHz).
    Dwells briefly on each channel to catch hidden/quiet devices.
    Called periodically and on-demand via API.
    """
    if not interface:
        interface = CONFIG.get("wifi_interface", "wlan0")

    channels = get_discovery_channels(band)
    logger.info(f"Discovery scan: {len(channels)} channels ({band}), "
                f"dwell={dwell_ms}ms on {interface}")

    state.last_discovery_scan = time.time()
    original_channel = state.current_channel

    for ch in channels:
        if state.shutdown.is_set():
            break

        try:
            freq = get_frequency_from_channel(ch)
            # Use iw to set frequency directly (works for 6 GHz)
            result = subprocess.run(
                ["iw", "dev", interface, "set", "freq", str(freq)],
                capture_output=True, timeout=2,
            )
            if result.returncode != 0:
                # Fallback to channel number
                subprocess.run(
                    ["iw", "dev", interface, "set", "channel", str(ch)],
                    capture_output=True, timeout=2,
                )
            state.current_channel = ch
            time.sleep(dwell_ms / 1000.0)
        except Exception as e:
            logger.debug(f"Discovery scan: failed to set channel {ch}: {e}")
            continue

    # Restore original channel
    try:
        subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(original_channel)],
            capture_output=True, timeout=2,
        )
        state.current_channel = original_channel
    except Exception as e:
        logger.debug(f"Failed to restore channel {original_channel}: {e}")

    logger.info(f"Discovery scan complete: swept {len(channels)} channels")
    return {"channels_scanned": len(channels), "band": band}