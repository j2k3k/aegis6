"""
Aegis-6 WiFi Packet Handler
Processes all 802.11 frame types with rules engine integration.
"""

import time
import logging
import numpy as np
import scapy.all as scapy
from scapy.layers.dot11 import (
    Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Deauth, Dot11Disas, Dot11Elt
)
from typing import Optional, Tuple

from config import CONFIG
from state import state
from models import SignalRecord, AlertRecord, DeviceState, TransmitEvent
from oui import get_vendor
from gps_handler import get_gps
from analysis import (
    get_frequency_from_channel, calculate_distance, calculate_entropy,
    parse_security, parse_he_capabilities, parse_twt_info, parse_he_operation,
    get_ssid, analyze_timing, check_deauth_flood, track_bss_color,
)
from countermeasures import execute_countermeasure
from correlation import p2p_detector

logger = logging.getLogger("aegis6.wifi")

IGNORE_AUTHORIZED = False


# ── Beacon Handler ────────────────────────────────────────────────

def handle_beacon(pkt):
    global IGNORE_AUTHORIZED

    bssid = pkt.addr3
    if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
        return

    if IGNORE_AUTHORIZED:
        with state.lock:
            if bssid in state.authorized_devices:
                return

    timestamp = float(pkt.time)
    ssid = get_ssid(pkt)
    security = parse_security(pkt)
    he_capable = parse_he_capabilities(pkt)
    vendor = get_vendor(bssid)
    signal_dbm = pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100
    channel = state.current_channel
    frequency = get_frequency_from_channel(channel)
    dist_ft = calculate_distance(signal_dbm, frequency)

    twt_info = parse_twt_info(pkt)
    he_op = parse_he_operation(pkt)

    # ── FIX #5: Full device state update on EVERY beacon ──────────
    with state.lock:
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
            dev.vendor = vendor
            dev.he_capable = he_capable
            # Extended fields (added by models.py fix)
            if hasattr(dev, 'last_ssid'):
                dev.last_ssid = ssid if ssid and ssid != "<HIDDEN>" else dev.last_ssid
            if hasattr(dev, 'channel_history'):
                dev.channel_history.append((timestamp, channel))
            if hasattr(dev, 'device_type'):
                dev.device_type = "WIFI"
            # WiFi 6 fields
            if twt_info:
                dev.twt_info = twt_info
            if he_op.get("bss_color") is not None:
                dev.bss_color = he_op["bss_color"]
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
            dev.vendor = vendor
            dev.he_capable = he_capable
            if hasattr(dev, 'last_ssid'):
                dev.last_ssid = ssid if ssid and ssid != "<HIDDEN>" else ""
            if hasattr(dev, 'channel_history'):
                dev.channel_history.append((timestamp, channel))
            if hasattr(dev, 'device_type'):
                dev.device_type = "WIFI"
            if twt_info:
                dev.twt_info = twt_info
            if he_op.get("bss_color") is not None:
                dev.bss_color = he_op["bss_color"]
            state.device_history[bssid] = dev

        # Populate ssid_bssid_map for rules engine evil twin detection
        if ssid and ssid != "<HIDDEN>":
            state.ssid_bssid_map[ssid].add((bssid, security))

        # Track hidden SSIDs
        if ssid == "<HIDDEN>":
            state.hidden_ssid_map[bssid] = ""

    # Track BSS color (FIX: function takes 2 args, not 3)
    if he_op.get("bss_color") is not None:
        track_bss_color(bssid, he_op["bss_color"])

    # Timing analysis (needed for jitter value in SignalRecord)
    jitter, timing_anomaly = analyze_timing(bssid, timestamp)

    # ── FIX #6: Removed legacy check_evil_twin, check_signal_anomaly,
    # check_twt_anomaly calls. Rules engine handles all detection now.
    # Only timing_anomaly remains for the SignalRecord anomaly field. ──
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
        he_capable=he_capable, security=security, device_type="WIFI",
    )
    state.signal_queue.put(record)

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
            if d and hasattr(d, 'last_anomaly'):
                d.last_anomaly = triggered[0]["rule_id"]


# ── Probe Request Handler ────────────────────────────────────────

def handle_probe_request(pkt):
    client_mac = pkt.addr2
    if not client_mac:
        return

    ssid = get_ssid(pkt)
    timestamp = float(pkt.time)

    if ssid and ssid != "<HIDDEN>":
        with state.lock:
            state.probe_tracker[client_mac].add(ssid)

    # Correlation engine
    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=client_mac,
            signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
            frame_size=len(pkt), channel=state.current_channel,
        )
        state.correlation_engine.add_event(event)

    gps = get_gps()
    record = SignalRecord(
        timestamp=timestamp, bssid=client_mac, ssid=ssid, vendor=get_vendor(client_mac),
        signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
        dist_ft=0, jitter_ms=0, entropy=0, anomaly_type="PROBE_REQ",
        lat=gps.get('lat'), lon=gps.get('lon'), channel=state.current_channel,
        frequency=get_frequency_from_channel(state.current_channel),
        frame_type="PROBE_REQ", he_capable=False, security="", device_type="WIFI",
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
        if bssid in state.hidden_ssid_map and ssid != "<HIDDEN>":
            state.hidden_ssid_map[bssid] = ssid

        # Track SSIDs on this BSSID for karma detection by rules engine
        dev = state.device_history.get(bssid)
        if dev and ssid and ssid != "<HIDDEN>":
            dev.ssids.add(ssid)

    # FIX #6: Removed legacy check_karma_attack + direct alert.
    # Rules engine _eval_karma_attack reads dev.ssids (populated above).
    # Still trigger countermeasure if rules engine detects karma.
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

    if check_deauth_flood(bssid, timestamp):
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="DEAUTH_FLOOD",
            severity="CRITICAL",
            details=f">{CONFIG['deauth_threshold']} in {CONFIG['deauth_window']}s",
        )
        state.alert_queue.put(alert)
        execute_countermeasure(bssid, "DEAUTH_FLOOD")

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
    with state.lock:
        state.pmkid_attempts[bssid] += 1
        attempts = state.pmkid_attempts[bssid]

    if attempts > 3:
        alert = AlertRecord(
            timestamp=timestamp, bssid=bssid, anomaly_type="PMKID_HARVEST",
            severity="HIGH", details="Multiple EAPOL key exchanges",
        )
        state.alert_queue.put(alert)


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

    if hasattr(pkt, 'load') and len(pkt.load) >= 5:
        if len(pkt.load) >= 4 and pkt.load[1:4] == b'\x50\x6f\x9a':
            action_type = pkt.load[4] if len(pkt.load) > 4 else 0
            p2p_detector.handle_p2p_action(src, dst, action_type, timestamp)


# ── Data Frame Handler ───────────────────────────────────────────

def handle_data_frame(pkt):
    if not pkt.haslayer(Dot11):
        return

    bssid = pkt.addr3 or pkt.addr2 or pkt.addr1
    if not bssid:
        return

    timestamp = float(pkt.time)
    frame_size = len(pkt)

    # Burst detector
    if state.burst_detector:
        state.burst_detector.add_frame(bssid, timestamp, frame_size)

    # Correlation engine
    if state.correlation_engine:
        event = TransmitEvent(
            timestamp=timestamp, bssid=bssid,
            signal_dbm=pkt.dBm_AntSignal if hasattr(pkt, 'dBm_AntSignal') else -100,
            frame_size=frame_size, channel=state.current_channel,
        )
        state.correlation_engine.add_event(event)

    # High-entropy exfiltration check
    if hasattr(pkt, 'load') and len(pkt.load) > 50:
        entropy = calculate_entropy(pkt.load)
        if entropy > 7.5:
            jitter, timing_anom = analyze_timing(bssid, timestamp)
            if timing_anom == "BURST_EXFIL":
                alert = AlertRecord(
                    timestamp=timestamp, bssid=bssid,
                    anomaly_type="HIGH_ENTROPY_EXFIL",
                    severity="HIGH", details=f"Entropy:{entropy:.2f}",
                )
                state.alert_queue.put(alert)


# ── Main Packet Dispatcher ───────────────────────────────────────

def packet_handler(pkt):
    try:
        if state.pcap_active and state.pcap_writer:
            state.pcap_writer.write(pkt)

        if pkt.haslayer(Dot11Beacon):
            handle_beacon(pkt)
        elif pkt.haslayer(Dot11ProbeReq):
            handle_probe_request(pkt)
        elif pkt.haslayer(Dot11ProbeResp):
            handle_probe_response(pkt)
        elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            handle_deauth(pkt)
        elif pkt.haslayer(scapy.EAPOL):
            handle_eapol(pkt)
        elif pkt.haslayer(Dot11):
            if pkt.type == 0 and pkt.subtype == 13:
                handle_action_frame(pkt)
            elif pkt.type == 2:
                handle_data_frame(pkt)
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
    Background thread: cycles through configured 2.4/5GHz channels.
    Uses adaptive dwell — stays longer on channels with more activity.
    """
    channels_2g = CONFIG.get("channels_2g", [1, 6, 11])
    channels_5g = CONFIG.get("channels_5g", [36, 40, 44, 48, 149, 153, 157, 161])
    all_channels = channels_2g + channels_5g
    if not all_channels:
        all_channels = [1, 6, 11]

    iface = CONFIG["wifi_interface"]
    base_dwell = CONFIG.get("channel_dwell", 0.3)
    idx = 0

    logger.info(f"Channel hopper started: {len(all_channels)} channels on {iface}")

    while not state.shutdown.is_set():
        ch = all_channels[idx % len(all_channels)]
        try:
            import subprocess
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", str(ch)],
                capture_output=True, timeout=2,
            )
            state.current_channel = ch

            # Adaptive dwell: stay longer on active channels
            activity = state.channel_activity.get(ch, 0)
            dwell = base_dwell * (1 + min(activity, 5))
            state.channel_activity[ch] *= 0.9  # decay
        except Exception:
            dwell = base_dwell

        state.shutdown.wait(dwell)
        idx += 1


def wifi_sniffer():
    """Background thread: runs scapy.sniff on the primary WiFi interface."""
    iface = CONFIG["wifi_interface"]
    logger.info(f"WiFi sniffer started on {iface}")

    while not state.shutdown.is_set():
        try:
            scapy.sniff(
                iface=iface, prn=packet_handler, store=0,
                stop_filter=lambda _: state.shutdown.is_set(),
            )
        except OSError as e:
            if "Network is down" in str(e) or "No such device" in str(e):
                logger.warning(f"WiFi sniffer: {iface} not ready — retrying in 5s")
                time.sleep(5)
            else:
                logger.error(f"WiFi sniffer error: {e}")
                time.sleep(2)
        except Exception as e:
            logger.error(f"WiFi sniffer error: {e}")
            time.sleep(2)


def wifi_sniffer_6g():
    """Dedicated 6GHz sniffer for second adapter."""
    iface = CONFIG.get("wifi_interface_6g")
    if not iface:
        return
    logger.info(f"6GHz sniffer started on {iface}")
    scapy.sniff(iface=iface, prn=packet_handler, store=0,
                stop_filter=lambda _: state.shutdown.is_set())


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
            import subprocess
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", str(ch)],
                capture_output=True, timeout=2,
            )
            state.current_channel_6g = ch
        except Exception:
            pass

        state.shutdown.wait(base_dwell)
        idx += 1