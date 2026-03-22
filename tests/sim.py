"""
Aegis-6 Simulation Mode — Test the full detection pipeline without hardware.

Provides:
  1. PCAP replay: feed .pcap files through packet_handler()
  2. Synthetic packet generator: build attack scenarios programmatically
  3. Mock GPS: inject fake GPS coordinates
  4. No-op channel hopper: skips iw commands

Usage (from project root):
  python tests/sim.py                         # Run all built-in scenarios
  python tests/sim.py --pcap capture.pcap     # Replay a pcap file
  python tests/sim.py --scenario evil_twin    # Run one scenario
  python tests/sim.py --list                  # List available scenarios
  python tests/sim.py --web                   # Also start dashboard on :5000
"""

import os
import sys
import time
import struct
import random
import hashlib
import logging
import argparse
import threading
from collections import defaultdict

# Ensure project root on path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.sim")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)

# ═══════════════════════════════════════════════════════════════════
#  Mock GPS — inject static or moving coordinates
# ═══════════════════════════════════════════════════════════════════

def set_mock_gps(lat=38.8977, lon=-77.0365, alt=15.0, speed=0.0, heading=0.0):
    """Inject a fake GPS fix into state. Default: Washington DC."""
    with state.lock:
        state.gps_cache.update({
            "lat": lat, "lon": lon, "alt": alt,
            "speed": speed, "heading": heading,
            "mode": 3, "timestamp": time.time(),
        })
    logger.info(f"Mock GPS set: {lat:.4f}, {lon:.4f}")


def gps_walk_simulator(lat=38.8977, lon=-77.0365, speed_ms=1.5):
    """Background thread that simulates walking at ~1.5 m/s."""
    heading = random.uniform(0, 360)
    while not state.shutdown.is_set():
        # ~1.5 m/s ≈ 0.0000135° lat per second
        lat += speed_ms * 0.0000090 * (random.uniform(0.8, 1.2))
        lon += speed_ms * 0.0000090 * (random.uniform(0.8, 1.2))
        heading = (heading + random.uniform(-15, 15)) % 360
        set_mock_gps(lat, lon, speed=speed_ms, heading=heading)
        state.shutdown.wait(1.0)


# ═══════════════════════════════════════════════════════════════════
#  Scapy Packet Builders — create 802.11 frames without hardware
# ═══════════════════════════════════════════════════════════════════

def _import_scapy():
    """Import scapy layers. Returns module or raises ImportError."""
    try:
        from scapy.all import (
            Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
            Dot11Elt, Dot11Deauth, Dot11Auth, RadioTap,
            Dot11AssoReq, Dot11AssoResp, EAPOL, Raw,
        )
        return {
            "Dot11": Dot11, "Dot11Beacon": Dot11Beacon,
            "Dot11ProbeReq": Dot11ProbeReq, "Dot11ProbeResp": Dot11ProbeResp,
            "Dot11Elt": Dot11Elt, "Dot11Deauth": Dot11Deauth,
            "Dot11Auth": Dot11Auth, "RadioTap": RadioTap,
            "Dot11AssoReq": Dot11AssoReq, "Dot11AssoResp": Dot11AssoResp,
            "EAPOL": EAPOL, "Raw": Raw,
        }
    except ImportError:
        logger.error("scapy not installed — pip install scapy")
        raise


def _radiotap(rssi, s):
    """Build a RadioTap header with proper present flags so dBm_AntSignal is set."""
    return s["RadioTap"](present='dBm_AntSignal', dBm_AntSignal=rssi)


def build_beacon(bssid, ssid, channel=6, rssi=-45, interval=100,
                 he_caps=True, rsn_ie=True, extra_ies=None):
    """Build a complete Dot11Beacon packet."""
    s = _import_scapy()
    radio = _radiotap(rssi, s)

    # Dot11 header: type=0 (mgmt), subtype=8 (beacon)
    dot11 = s["Dot11"](
        type=0, subtype=8,
        addr1="ff:ff:ff:ff:ff:ff",  # broadcast
        addr2=bssid,
        addr3=bssid,
    )

    # Beacon frame body
    beacon = s["Dot11Beacon"](
        cap="ESS+privacy",
        beacon_interval=interval,
        timestamp=int(time.time() * 1e6),  # TSF
    )

    # Information Elements
    ies = s["Dot11Elt"](ID=0, info=ssid.encode())  # SSID
    ies /= s["Dot11Elt"](ID=1, info=b"\x82\x84\x8b\x96\x0c\x12\x18\x24")  # Rates
    ies /= s["Dot11Elt"](ID=3, info=struct.pack("B", channel))  # DS Parameter
    ies /= s["Dot11Elt"](ID=5, info=b"\x00\x01\x00\x00")  # TIM

    # RSN IE (WPA2)
    if rsn_ie:
        rsn_data = _build_rsn_ie_bytes()
        ies /= s["Dot11Elt"](ID=48, info=rsn_data)

    # HE Capabilities IE (WiFi 6)
    if he_caps:
        he_data = _build_he_cap_ie_bytes(bssid)
        # Extension element: ID=255, info starts with ext_id=35
        ies /= s["Dot11Elt"](ID=255, info=bytes([35]) + he_data)

    # Extra IEs
    if extra_ies:
        for ie_id, ie_data in extra_ies:
            ies /= s["Dot11Elt"](ID=ie_id, info=ie_data)

    pkt = radio / dot11 / beacon / ies
    return pkt


def build_probe_request(src_mac, ssid="", rssi=-55, he_caps=False,
                        randomized=True):
    """Build a Dot11ProbeReq packet."""
    s = _import_scapy()
    if randomized and not src_mac:
        src_mac = _random_mac(locally_administered=True)

    radio = _radiotap(rssi, s)
    dot11 = s["Dot11"](
        type=0, subtype=4,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=src_mac,
        addr3="ff:ff:ff:ff:ff:ff",
    )
    probe = s["Dot11ProbeReq"]()
    ies = s["Dot11Elt"](ID=0, info=ssid.encode())
    ies /= s["Dot11Elt"](ID=1, info=b"\x82\x84\x8b\x96")

    if he_caps:
        he_data = _build_he_cap_ie_bytes(src_mac)
        ies /= s["Dot11Elt"](ID=255, info=bytes([35]) + he_data)

    pkt = radio / dot11 / probe / ies
    return pkt


def build_deauth(src, dst, bssid=None, reason=7, count=1):
    """Build deauth frame(s)."""
    s = _import_scapy()
    pkts = []
    for _ in range(count):
        radio = _radiotap(-30, s)
        dot11 = s["Dot11"](
            type=0, subtype=12,
            addr1=dst, addr2=src, addr3=bssid or src,
        )
        deauth = s["Dot11Deauth"](reason=reason)
        pkts.append(radio / dot11 / deauth)
    return pkts


def build_data_frame(src, dst, bssid, rssi=-50, payload=b"\x00" * 100):
    """Build a data frame."""
    s = _import_scapy()
    radio = _radiotap(rssi, s)
    dot11 = s["Dot11"](
        type=2, subtype=0,
        addr1=dst, addr2=src, addr3=bssid,
        FCfield="from_DS",
    )
    pkt = radio / dot11 / s["Raw"](load=payload)
    return pkt


def _build_rsn_ie_bytes(akm="psk"):
    """Build RSN IE body: WPA2 CCMP + PSK/SAE."""
    version = struct.pack("<H", 1)
    group_cipher = b"\x00\x0f\xac\x04"  # CCMP
    pairwise_count = struct.pack("<H", 1)
    pairwise = b"\x00\x0f\xac\x04"  # CCMP
    akm_count = struct.pack("<H", 1)
    if akm == "sae":
        akm_suite = b"\x00\x0f\xac\x08"  # SAE
    else:
        akm_suite = b"\x00\x0f\xac\x02"  # PSK
    # RSN Capabilities: MFP capable
    capabilities = struct.pack("<H", 0x00C0)
    return version + group_cipher + pairwise_count + pairwise + akm_count + akm_suite + capabilities


def _build_he_cap_ie_bytes(seed_mac):
    """Build HE Capabilities IE data (MAC + PHY caps). Uses seed for determinism."""
    h = hashlib.md5(seed_mac.encode()).digest()
    mac_caps = h[:6]   # 6 bytes = 48 bits MAC caps
    phy_caps = h[5:16]  # 11 bytes = 88 bits PHY caps
    return mac_caps + phy_caps


def _random_mac(locally_administered=False):
    """Generate a random MAC address."""
    octets = [random.randint(0, 255) for _ in range(6)]
    if locally_administered:
        octets[0] |= 0x02  # Set locally administered bit
        octets[0] &= 0xFE  # Clear multicast bit
    else:
        octets[0] &= 0xFC  # Clear both LA and multicast
    return ":".join(f"{b:02x}" for b in octets)


# ═══════════════════════════════════════════════════════════════════
#  PCAP Replay
# ═══════════════════════════════════════════════════════════════════

def replay_pcap(pcap_path, speed=1.0, loop=False):
    """
    Replay a .pcap file through the detection pipeline.
    speed: 1.0 = real-time, 0 = as fast as possible, 2.0 = 2x speed
    """
    try:
        from scapy.all import rdpcap, PcapReader
    except ImportError:
        logger.error("scapy not installed — pip install scapy")
        return

    from wifi_handler import packet_handler

    if not os.path.exists(pcap_path):
        logger.error(f"PCAP file not found: {pcap_path}")
        return

    iteration = 0
    while not state.shutdown.is_set():
        iteration += 1
        logger.info(f"Replaying {pcap_path} (pass {iteration}, speed={'max' if speed == 0 else f'{speed}x'})")

        pkt_count = 0
        alert_count_before = len(state.recent_alerts)

        try:
            # Use PcapReader for memory efficiency on large files
            reader = PcapReader(pcap_path)
            prev_time = None

            for pkt in reader:
                if state.shutdown.is_set():
                    break

                # Timing: maintain inter-packet delays at given speed
                if speed > 0 and prev_time is not None and hasattr(pkt, 'time'):
                    delay = float(pkt.time - prev_time) / speed
                    if 0 < delay < 5.0:  # Cap at 5s to avoid long gaps
                        time.sleep(delay)
                prev_time = getattr(pkt, 'time', None)

                try:
                    packet_handler(pkt)
                    pkt_count += 1
                except Exception as e:
                    logger.debug(f"Packet {pkt_count} error: {e}")

                if pkt_count % 1000 == 0:
                    logger.info(f"  Replayed {pkt_count} packets...")

            reader.close()
        except Exception as e:
            logger.error(f"PCAP replay error: {e}")
            return

        new_alerts = len(state.recent_alerts) - alert_count_before
        logger.info(
            f"Replay complete: {pkt_count} packets, "
            f"{new_alerts} new alerts, "
            f"{len(state.device_history)} devices tracked"
        )

        if not loop:
            break


# ═══════════════════════════════════════════════════════════════════
#  Attack Scenario Generators
# ═══════════════════════════════════════════════════════════════════

SCENARIOS = {}


def scenario(name, description=""):
    """Decorator to register a scenario."""
    def decorator(fn):
        SCENARIOS[name] = {"fn": fn, "desc": description or fn.__doc__ or ""}
        return fn
    return decorator


@scenario("evil_twin", "Evil twin AP with same SSID, different BSSID + clock skew")
def scenario_evil_twin(handler):
    """Simulate an evil twin AP attack."""
    legit_bssid = "aa:bb:cc:dd:ee:01"
    evil_bssid = "aa:bb:cc:dd:ee:02"
    ssid = "CorpNet-5G"

    logger.info(f"[evil_twin] Legit AP: {legit_bssid}, Evil AP: {evil_bssid}, SSID: {ssid}")

    # Send legit beacons to establish baseline
    for i in range(80):
        if state.shutdown.is_set():
            return
        pkt = build_beacon(legit_bssid, ssid, channel=36, rssi=-40)
        handler(pkt)
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    logger.info("[evil_twin] Baseline established, injecting evil twin...")

    # Interleave legit + evil beacons
    for i in range(100):
        if state.shutdown.is_set():
            return
        handler(build_beacon(legit_bssid, ssid, channel=36, rssi=-40))
        # Evil twin: different channel, weaker RSN, slightly different HE caps
        handler(build_beacon(evil_bssid, ssid, channel=1, rssi=-35, he_caps=True))
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    _report_scenario_results("evil_twin")


@scenario("deauth_flood", "Mass deauthentication attack")
def scenario_deauth_flood(handler):
    """Simulate a deauth flood targeting a client."""
    ap_bssid = "aa:bb:cc:11:22:33"
    client = "cc:dd:ee:ff:00:11"
    ssid = "TargetNet"

    logger.info(f"[deauth_flood] AP: {ap_bssid}, target: {client}")

    # Establish the AP first
    for _ in range(10):
        handler(build_beacon(ap_bssid, ssid, rssi=-45))

    # Deauth flood: 200 frames in ~2 seconds
    deauths = build_deauth(ap_bssid, client, bssid=ap_bssid, reason=7, count=200)
    for pkt in deauths:
        if state.shutdown.is_set():
            return
        handler(pkt)
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    _report_scenario_results("deauth_flood")


@scenario("mac_randomization", "Devices with randomized MACs probing same SSIDs")
def scenario_mac_randomization(handler):
    """Simulate MAC randomization with IE fingerprint linking."""
    target_ssid = "HomeWiFi"

    logger.info(f"[mac_randomization] Simulating randomized probes for '{target_ssid}'")

    # Same device, cycling through randomized MACs
    # All will have same IE fingerprint if built with same parameters
    macs = [_random_mac(locally_administered=True) for _ in range(8)]

    seq = 100
    for i, mac in enumerate(macs):
        if state.shutdown.is_set():
            return
        pkt = build_probe_request(mac, ssid=target_ssid, rssi=-60, he_caps=True)
        # Manually set sequence number to simulate continuity
        if hasattr(pkt, 'SC'):
            pkt.SC = seq << 4
        seq += random.randint(1, 5)
        handler(pkt)
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    _report_scenario_results("mac_randomization")


@scenario("beacon_tamper", "AP beacon content changes mid-session (compromise indicator)")
def scenario_beacon_tamper(handler):
    """Simulate beacon IE changes indicating AP compromise."""
    bssid = "aa:bb:cc:44:55:66"
    ssid = "SecureAP"

    logger.info(f"[beacon_tamper] AP: {bssid}")

    # Normal beacons to establish baseline hash
    for _ in range(30):
        if state.shutdown.is_set():
            return
        handler(build_beacon(bssid, ssid, channel=11, rssi=-42))
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    logger.info("[beacon_tamper] Baseline set, now sending tampered beacons...")

    # Tampered: different RSN IE (downgraded security)
    weak_rsn = struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 0x0000)
    for _ in range(30):
        if state.shutdown.is_set():
            return
        handler(build_beacon(bssid, ssid, channel=11, rssi=-42,
                             rsn_ie=False,
                             extra_ies=[(48, weak_rsn)]))
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    _report_scenario_results("beacon_tamper")


@scenario("covert_channel", "Beacon timing + SN gap covert channel indicators")
def scenario_covert_channel(handler):
    """Simulate covert channel via structured beacon timing patterns."""
    bssid = "aa:bb:cc:77:88:99"
    ssid = "CovertAP"

    logger.info(f"[covert_channel] AP: {bssid}")

    # Normal beacons with very regular timing (suspicious)
    for i in range(100):
        if state.shutdown.is_set():
            return
        pkt = build_beacon(bssid, ssid, channel=6, rssi=-50, interval=100)
        handler(pkt)
        # Very regular timing — low jitter (suspicious for covert channel)
        time.sleep(0.1024)  # exactly 102.4ms = 100 TU

    _report_scenario_results("covert_channel")


@scenario("rogue_ap", "Multiple APs with same SSID, different security configs")
def scenario_rogue_ap(handler):
    """Simulate rogue AP with mismatched RSN compared to legitimate."""
    legit = "aa:bb:cc:aa:bb:01"
    rogue = "aa:bb:cc:aa:bb:02"
    ssid = "Enterprise-WiFi"

    logger.info(f"[rogue_ap] Legit: {legit}, Rogue: {rogue}")

    # Legit AP: WPA3 SAE + MFP
    rsn_wpa3 = _build_rsn_ie_bytes(akm="sae")
    for _ in range(50):
        if state.shutdown.is_set():
            return
        handler(build_beacon(legit, ssid, channel=36, rssi=-40,
                             rsn_ie=False, extra_ies=[(48, rsn_wpa3)]))
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    # Rogue: WPA2 PSK (downgrade)
    for _ in range(50):
        if state.shutdown.is_set():
            return
        handler(build_beacon(rogue, ssid, channel=1, rssi=-30))  # default RSN = WPA2-PSK
        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    _report_scenario_results("rogue_ap")


@scenario("mixed_traffic", "Realistic mixed traffic: beacons, probes, data, deauths")
def scenario_mixed_traffic(handler):
    """Generate realistic mixed 802.11 traffic."""
    aps = {
        "aa:11:22:33:44:01": ("Office-5G", 36),
        "aa:11:22:33:44:02": ("Guest", 6),
        "aa:11:22:33:44:03": ("IoT-Net", 11),
    }
    clients = [_random_mac(locally_administered=False) for _ in range(15)]

    logger.info(f"[mixed_traffic] {len(aps)} APs, {len(clients)} clients")

    for _ in range(200):
        if state.shutdown.is_set():
            return

        action = random.random()

        if action < 0.4:
            # Beacon from random AP
            bssid, (ssid, ch) = random.choice(list(aps.items()))
            handler(build_beacon(bssid, ssid, channel=ch, rssi=random.randint(-70, -30)))
        elif action < 0.6:
            # Probe request
            client = random.choice(clients)
            ssid = random.choice(["", "Office-5G", "Guest", "HomeNet"])
            handler(build_probe_request(client, ssid=ssid, rssi=random.randint(-80, -40)))
        elif action < 0.8:
            # Data frame
            client = random.choice(clients)
            bssid = random.choice(list(aps.keys()))
            handler(build_data_frame(client, "ff:ff:ff:ff:ff:ff", bssid, rssi=random.randint(-75, -35)))
        else:
            # Occasional deauth (low rate = normal roaming)
            client = random.choice(clients)
            bssid = random.choice(list(aps.keys()))
            for pkt in build_deauth(bssid, client, count=1):
                handler(pkt)

        # Reduced sleep - yield to event loop but don't wait
        time.sleep(0.0001)

    _report_scenario_results("mixed_traffic")


def _report_scenario_results(name):
    """Print alert summary after a scenario runs."""
    # Give rules engine eval loop time to process - reduced for faster tests
    time.sleep(0.05)
    alerts = list(state.recent_alerts)
    device_count = len(state.device_history)
    logger.info(f"[{name}] Results: {len(alerts)} total alerts, {device_count} devices")
    if alerts:
        for a in alerts[-10:]:  # Last 10
            logger.info(f"  [{a.severity}] {a.anomaly_type}: {a.details[:80]}")


# ═══════════════════════════════════════════════════════════════════
#  Simulation Runner
# ═══════════════════════════════════════════════════════════════════

def init_sim_environment():
    """Initialize state + engines without requiring hardware."""
    # Database (in-memory or file)
    try:
        from database import init_db
        init_db()
    except Exception as e:
        logger.warning(f"DB init skipped: {e}")

    # OUI database
    try:
        from oui import load_oui_database
        load_oui_database()
    except Exception:
        pass

    # Correlation engine
    try:
        from correlation import CorrelationEngine, DistributedBurstDetector
        state.correlation_engine = CorrelationEngine()
        state.burst_detector = DistributedBurstDetector()
    except Exception as e:
        logger.warning(f"Correlation engine unavailable: {e}")

    # Rules engine
    try:
        from rules_engine import RulesEngine
        state.rules_engine = RulesEngine()
        logger.info(f"Rules engine loaded: {len(state.rules_engine.rules)} rules")
    except Exception as e:
        logger.warning(f"Rules engine unavailable: {e}")

    # Mock GPS
    set_mock_gps()

    # Mark monitor mode as "active" so handlers don't skip
    state.monitor_mode_active = True
    state.setup_complete = True
    CONFIG["setup_complete"] = True

    logger.info("Simulation environment initialized (no hardware required)")


def run_scenario(name, handler=None):
    """Run a named scenario."""
    if name not in SCENARIOS:
        logger.error(f"Unknown scenario '{name}'. Available: {', '.join(SCENARIOS.keys())}")
        return False

    if handler is None:
        from wifi_handler import packet_handler
        handler = packet_handler

    logger.info(f"{'=' * 60}")
    logger.info(f"  Running scenario: {name}")
    logger.info(f"  {SCENARIOS[name]['desc']}")
    logger.info(f"{'=' * 60}")

    SCENARIOS[name]["fn"](handler)
    return True


def run_all_scenarios():
    """Run every registered scenario sequentially."""
    from wifi_handler import packet_handler

    for name in SCENARIOS:
        if state.shutdown.is_set():
            break
        run_scenario(name, handler=packet_handler)
        # Reduced sleep between scenarios for faster test execution
        time.sleep(0.05)

    # Final summary
    logger.info("=" * 60)
    logger.info("  ALL SCENARIOS COMPLETE")
    logger.info(f"  Total devices tracked: {len(state.device_history)}")
    logger.info(f"  Total alerts: {len(state.recent_alerts)}")
    logger.info("=" * 60)

    for a in state.recent_alerts:
        logger.info(f"  [{a.severity:8s}] {a.anomaly_type}: {a.details[:100]}")


# ═══════════════════════════════════════════════════════════════════
#  CLI Entry Point
# ═══════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Aegis-6 Simulation Mode — test detection without hardware"
    )
    parser.add_argument("--pcap", help="Replay a .pcap file through the pipeline")
    parser.add_argument("--speed", type=float, default=0,
                        help="Replay speed: 0=max, 1=realtime, 2=2x (default: 0)")
    parser.add_argument("--loop", action="store_true",
                        help="Loop pcap replay continuously")
    parser.add_argument("--scenario", help="Run a specific attack scenario")
    parser.add_argument("--all", action="store_true",
                        help="Run all built-in scenarios")
    parser.add_argument("--list", action="store_true",
                        help="List available scenarios")
    parser.add_argument("--web", action="store_true",
                        help="Start the dashboard web server during simulation")
    parser.add_argument("--gps-walk", action="store_true",
                        help="Simulate GPS movement (walking)")

    args = parser.parse_args()

    if args.list:
        print("\nAvailable scenarios:")
        for name, info in SCENARIOS.items():
            print(f"  {name:20s}  {info['desc']}")
        print(f"\nUsage: python sim.py --scenario <name>")
        print(f"       python sim.py --all")
        print(f"       python sim.py --pcap <file.pcap>")
        return

    # Initialize environment
    init_sim_environment()

    # Optional GPS walk simulator
    if args.gps_walk:
        t = threading.Thread(target=gps_walk_simulator, daemon=True, name="GPSWalk")
        t.start()

    # Optional web dashboard
    if args.web:
        try:
            from main import start_web_server
            from web.events import start_emitter
            start_emitter()
            t = threading.Thread(target=start_web_server, daemon=True, name="WebServer")
            t.start()
            logger.info(f"Dashboard: http://localhost:{CONFIG.get('web_port', 5000)}")
            # Reduced sleep - brief yield for web server startup
            time.sleep(0.1)
        except Exception as e:
            logger.warning(f"Web server failed to start: {e}")

    # Start rules engine evaluation loop if available
    if state.rules_engine:
        t = threading.Thread(
            target=state.rules_engine.evaluation_loop,
            daemon=True, name="RulesEngine",
        )
        t.start()

    try:
        if args.pcap:
            replay_pcap(args.pcap, speed=args.speed, loop=args.loop)
        elif args.scenario:
            run_scenario(args.scenario)
        elif args.all:
            run_all_scenarios()
        else:
            # Default: run all scenarios
            run_all_scenarios()
    except KeyboardInterrupt:
        state.shutdown.set()
        logger.info("Simulation interrupted")

    # Keep alive if web server is running
    if args.web:
        logger.info("Dashboard still running. Ctrl+C to stop.")
        try:
            while not state.shutdown.is_set():
                state.shutdown.wait(1.0)
        except KeyboardInterrupt:
            state.shutdown.set()

    state.shutdown.set()
    logger.info("Simulation complete.")


if __name__ == "__main__":
    main()
