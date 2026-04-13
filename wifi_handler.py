"""Aegis-6 WiFi Handler — sniffer threads, channel hopping, discovery scans."""

import os
import time
import logging
import subprocess
import random
import scapy.all as scapy

from config import CONFIG
from state import state
from analysis import (
    get_frequency_from_channel, get_discovery_channels,
    CHANNELS_6GHZ, CHANNELS_5GHZ, CHANNELS_2G,
)
from web.validators import validate_interface, validate_channel

logger = logging.getLogger(__name__)

from handlers.pipeline import (  # noqa: F401
    packet_handler, _airsnitch_throttled, prune_airsnitch_throttle_cache,
    set_ignore_authorized, get_ignore_authorized, IGNORE_AUTHORIZED,
)
from handlers.beacon import (  # noqa: F401
    handle_beacon, _extract_beacon_metadata, _update_device_state, _evaluate_beacon_rules,
)
from handlers.probe import (  # noqa: F401
    handle_probe_request, handle_probe_response,
    _extract_probe_metadata, _track_probe_device, _run_probe_detections,
)
from handlers.data import (  # noqa: F401
    handle_data_frame, _resolve_data_frame_bssid,
    _extract_ccmp_key_id, _track_data_device,
    _run_airsnitch_data_detectors, _run_mesh_data_detection, _track_potential_gateway,
)
from handlers.mgmt import (  # noqa: F401
    handle_deauth, handle_eapol, handle_action_frame,
    handle_association, handle_auth, handle_trigger_frame,
)


def channel_hopper():
    """Background thread: adaptive channel scanning with UCB1 MAB or 3-phase heuristic.

    LOCKS: Acquires state.lock (writes channel_activity for adaptive dwell).
    """
    iface = CONFIG["wifi_interface"]

    if state.channel_scheduler:
        logger.info(f"Channel hopper started (UCB1 MAB) on {iface}")
        _channel_hopper_mab(iface)
        return

    channels_5g = CONFIG.get("channels_5g", CHANNELS_5GHZ)
    psc_channels = CONFIG.get("psc_channels_6g", [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229])
    non_dfs_5g = [ch for ch in channels_5g if ch <= 48 or ch >= 149]
    dfs_5g = [ch for ch in channels_5g if 52 <= ch <= 144]
    non_psc_6g = [ch for ch in CHANNELS_6GHZ if ch not in psc_channels]
    remaining_2g = [ch for ch in CHANNELS_2G if ch not in [1, 6, 11]]

    phase1 = [1, 6, 11] + non_dfs_5g + psc_channels
    phase2 = remaining_2g + dfs_5g + non_psc_6g
    phase1_dwell = CONFIG.get("scan_phase1_dwell", 200) / 1000.0
    phase2_dwell = CONFIG.get("scan_phase2_dwell", 100) / 1000.0
    phase3_dwell = CONFIG.get("scan_phase3_dwell", 400) / 1000.0

    logger.info(f"Channel hopper started (3-phase): P1={len(phase1)} P2={len(phase2)} channels on {iface}")

    while not state.shutdown.is_set():
        for phase, dwell_time in [(phase1, phase1_dwell), (phase2, phase2_dwell)]:
            for ch in phase:
                if state.shutdown.is_set():
                    return
                _set_channel(iface, ch)
                jitter = dwell_time * random.uniform(0.8, 1.2)
                state.shutdown.wait(jitter)

        with state.lock:
            active_channels = [(ch, activity) for ch, activity in state.channel_activity.items() if activity > 0.5]
        active_channels.sort(key=lambda x: x[1], reverse=True)

        for ch, activity in active_channels[:20]:
            if state.shutdown.is_set():
                return
            _set_channel(iface, ch)
            weighted_dwell = phase3_dwell * min(1 + activity, 3)
            jitter = weighted_dwell * random.uniform(0.8, 1.2)
            state.shutdown.wait(jitter)
            with state.lock:
                state.channel_activity[ch] *= 0.9


def _channel_hopper_mab(iface: str):
    """MAB-driven channel hopper using UCB1.

    LOCKS: Acquires state.lock.read() (reads device_history count, recent_alerts count)
           and state.lock (writes channel_activity).
    """
    scheduler = state.channel_scheduler
    prev_channel, prev_dwell_start = 0, time.time()
    prev_device_snapshot: set[str] = set()
    prev_alert_count = 0

    while not state.shutdown.is_set():
        ch, dwell_ms = scheduler.select_next_channel()

        if prev_channel > 0:
            actual_dwell = int((time.time() - prev_dwell_start) * 1000)
            with state.lock:
                current_devices = set(state.device_history.keys())
                current_alerts = len(state.recent_alerts)
            new_devs = len(current_devices - prev_device_snapshot)
            new_alerts = max(0, current_alerts - prev_alert_count)
            scheduler.record_reward(prev_channel, new_devices=new_devs, alerts=new_alerts,
                                   frames_captured=0, dwell_ms=actual_dwell)

        with state.lock:
            prev_device_snapshot = set(state.device_history.keys())
            prev_alert_count = len(state.recent_alerts)
        prev_channel = ch
        prev_dwell_start = time.time()

        _set_channel(iface, ch)
        jitter_ms = dwell_ms * random.uniform(0.9, 1.1)
        state.shutdown.wait(jitter_ms / 1000.0)


def _set_channel(iface: str, ch: int):
    """Set channel on interface, handling 6GHz via frequency."""
    try:
        iface = validate_interface(iface)
        ch = validate_channel(ch)
    except ValueError as e:
        logger.warning(f"_set_channel: invalid interface/channel: {e}")
        return

    try:
        if ch > 177:
            freq = get_frequency_from_channel(ch)
            result = subprocess.run(["iw", "dev", iface, "set", "freq", str(freq)],
                                   capture_output=True, timeout=2)
            if result.returncode != 0:
                subprocess.run(["iw", "dev", iface, "set", "channel", str(ch)],
                              capture_output=True, timeout=2)
        else:
            subprocess.run(["iw", "dev", iface, "set", "channel", str(ch)],
                          capture_output=True, timeout=2)
        state.current_channel = ch
    except Exception as e:
        logger.error(f"Failed to set channel {ch} on {iface}: {e}")


def _ensure_monitor_mode(iface: str, is_6g: bool = False) -> tuple:
    """Check interface mode and set monitor mode if needed. Returns (success, message, diagnostics).

    LOCKS: Acquires state.lock (writes _sensor.monitor_mode_active / monitor_mode_6g_active).
    """
    try:
        iface = validate_interface(iface)
    except ValueError as e:
        return False, f"Invalid interface: {e}", {"interface": iface, "error": "invalid_interface"}

    diagnostics = {"interface": iface, "is_6g": is_6g}

    if not os.path.exists(f"/sys/class/net/{iface}"):
        diagnostics["error"] = "interface_missing"
        return False, f"{iface} does not exist", diagnostics

    try:
        r = subprocess.run(["iw", "dev", iface, "info"], capture_output=True, text=True, timeout=5)
        diagnostics["iw_info"] = r.stdout.strip()
        current_mode = "unknown"
        for line in r.stdout.splitlines():
            if "type" in line:
                current_mode = line.strip().split()[-1]
                break
        diagnostics["current_mode"] = current_mode
    except FileNotFoundError:
        return False, "iw not found — install iw", {"error": "iw_not_installed"}
    except subprocess.TimeoutExpired:
        return False, f"iw timed out querying {iface}", {"error": "iw_timeout"}

    if current_mode == "monitor":
        try:
            r = subprocess.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=5)
            if "Soft blocked: yes" in r.stdout:
                logger.info(f"WiFi sniffer: {iface} soft-blocked — unblocking")
                subprocess.run(["rfkill", "unblock", "wifi"], capture_output=True, timeout=5)
                time.sleep(0.5)
                subprocess.run(["ip", "link", "set", iface, "up"], capture_output=True, timeout=5)
                diagnostics["rfkill_unblocked"] = True
            if "Hard blocked: yes" in r.stdout:
                return False, f"{iface} is hardware rfkill blocked", {"rfkill_hard_blocked": True}
        except Exception as e:
            logger.debug(f"rfkill check failed: {e}")

        with state.lock:
            if is_6g:
                state.monitor_mode_6g_active = True
            else:
                state.monitor_mode_active = True
        return True, f"{iface} already in monitor mode", diagnostics

    try:
        driver_link = os.readlink(f"/sys/class/net/{iface}/device/driver")
        diagnostics["driver"] = os.path.basename(driver_link)
    except Exception:
        diagnostics["driver"] = "unknown"

    logger.info(f"WiFi sniffer: {iface} is in {current_mode} mode — setting monitor mode")
    try:
        from hardware_detect import start_monitor_mode
        success, msg = start_monitor_mode(iface=iface, is_6g=is_6g)
        diagnostics["monitor_result"] = msg
        if success:
            return True, msg, diagnostics
        diagnostics["error"] = "monitor_mode_failed"
        return False, msg, diagnostics
    except Exception as e:
        return False, str(e), {"error": f"monitor_mode_exception: {e}"}


def _dump_sniffer_diagnostics(iface: str, diagnostics: dict):
    """Log detailed diagnostics when sniffer can't start."""
    logger.error(f"WiFi sniffer cannot start on {iface} — diagnostics:")
    for key, val in diagnostics.items():
        if key != "iw_info":
            logger.error(f"  {key}: {val}")

    try:
        r = subprocess.run(["ip", "link", "show", iface], capture_output=True, text=True, timeout=5)
        logger.error(f"  ip_link: {r.stdout.strip() if r.returncode == 0 else r.stderr.strip()}")
    except Exception as e:
        logger.error(f"ip link show failed for {iface}: {e}")

    try:
        r = subprocess.run(["rfkill", "list", "wifi"], capture_output=True, text=True, timeout=5)
        if "blocked: yes" in r.stdout:
            logger.error("  rfkill: WiFi is blocked! Run: rfkill unblock wifi")
    except Exception as e:
        logger.error(f"rfkill check failed: {e}")


def wifi_sniffer():
    """Background thread: ensures monitor mode then runs scapy.sniff with exponential backoff.

    LOCKS: Acquires state.lock (writes service_status["WiFiSniffer"]).
    """
    iface = CONFIG["wifi_interface"]
    logger.info(f"WiFi sniffer started on {iface}")

    MAX_RETRIES, BASE_DELAY, MAX_DELAY = 30, 2, 30
    retry_count, _consecutive_net_down = 0, 0

    while not state.shutdown.is_set():
        success, msg, diag = _ensure_monitor_mode(iface)
        if not success:
            retry_count += 1
            _consecutive_net_down = 0
            delay = min(BASE_DELAY * (2 ** min(retry_count - 1, 4)), MAX_DELAY)

            if retry_count == 1:
                _dump_sniffer_diagnostics(iface, diag)
            elif retry_count % 5 == 0:
                logger.warning(f"WiFi sniffer: {iface} not ready after {retry_count} attempts — {msg}")

            with state.lock:
                state.service_status["WiFiSniffer"] = {"status": "waiting", "reason": msg, "retries": retry_count}

            if retry_count >= MAX_RETRIES:
                logger.error(f"WiFi sniffer: giving up on {iface} after {MAX_RETRIES} attempts. Last: {msg}")
                with state.lock:
                    state.service_status["WiFiSniffer"] = {"status": "failed", "reason": f"Could not enable monitor mode on {iface}: {msg}"}
                return

            state.shutdown.wait(delay)
            continue

        if _consecutive_net_down == 0:
            if retry_count > 0:
                logger.info(f"WiFi sniffer: {iface} ready after {retry_count} retries")
            retry_count = 0
            with state.lock:
                state.service_status["WiFiSniffer"] = {"status": "running", "reason": ""}

        try:
            scapy.sniff(iface=iface, prn=packet_handler, store=0,
                       stop_filter=lambda _: state.shutdown.is_set())
            _consecutive_net_down = 0
        except OSError as e:
            err_str = str(e)
            if "Network is down" in err_str or "No such device" in err_str:
                _consecutive_net_down += 1
                retry_count = _consecutive_net_down
                delay = min(BASE_DELAY * (2 ** min(_consecutive_net_down - 1, 4)), MAX_DELAY)
                if _consecutive_net_down == 1:
                    logger.warning(f"WiFi sniffer: {iface} lost during capture — {e}")
                elif _consecutive_net_down % 10 == 0:
                    logger.warning(f"WiFi sniffer: {iface} still down after {_consecutive_net_down} attempts (retry in {delay}s)")
                with state.lock:
                    state.service_status["WiFiSniffer"] = {"status": "waiting", "reason": f"Interface lost: {e}", "retries": _consecutive_net_down}
                if _consecutive_net_down >= MAX_RETRIES:
                    logger.error(f"WiFi sniffer: giving up on {iface} — network down {_consecutive_net_down} attempts")
                    with state.lock:
                        state.service_status["WiFiSniffer"] = {"status": "failed", "reason": f"Network persistently down on {iface}"}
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
    """Dedicated 6GHz sniffer for second adapter.

    LOCKS: Acquires state.lock (writes service_status["WiFiSniffer6G"]).
    """
    iface = CONFIG.get("wifi_interface_6g")
    if not iface:
        return
    logger.info(f"6GHz sniffer started on {iface}")

    MAX_RETRIES, BASE_DELAY, MAX_DELAY = 20, 2, 30
    retry_count = 0

    while not state.shutdown.is_set():
        success, msg, diag = _ensure_monitor_mode(iface, is_6g=True)
        if not success:
            retry_count += 1
            delay = min(BASE_DELAY * (2 ** min(retry_count - 1, 4)), MAX_DELAY)
            if retry_count == 1:
                _dump_sniffer_diagnostics(iface, diag)
            with state.lock:
                state.service_status["WiFiSniffer6G"] = {"status": "waiting", "reason": msg, "retries": retry_count}
            if retry_count >= MAX_RETRIES:
                logger.error(f"6GHz sniffer: giving up on {iface} after {MAX_RETRIES} attempts")
                with state.lock:
                    state.service_status["WiFiSniffer6G"] = {"status": "failed", "reason": f"Could not enable monitor mode on {iface}: {msg}"}
                return
            state.shutdown.wait(delay)
            continue

        if retry_count > 0:
            logger.info(f"6GHz sniffer: {iface} ready after {retry_count} retries")
        retry_count = 0
        with state.lock:
            state.service_status["WiFiSniffer6G"] = {"status": "running", "reason": ""}

        try:
            scapy.sniff(iface=iface, prn=packet_handler, store=0,
                       stop_filter=lambda _: state.shutdown.is_set())
        except OSError as e:
            if "Network is down" in str(e) or "No such device" in str(e):
                logger.warning(f"6GHz sniffer: {iface} lost — {e}")
                with state.lock:
                    state.service_status["WiFiSniffer6G"] = {"status": "waiting", "reason": f"Interface lost: {e}"}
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

    try:
        iface = validate_interface(iface)
    except ValueError as e:
        logger.error(f"6GHz channel hopper: invalid interface: {e}")
        return

    channels_6g = CONFIG.get("channels_6g", [1, 5, 9, 13, 17, 21, 25, 29])
    base_dwell = CONFIG.get("channel_dwell_6g", 0.5)
    idx = 0

    logger.info(f"6GHz channel hopper started: {len(channels_6g)} channels on {iface}")

    while not state.shutdown.is_set():
        ch = channels_6g[idx % len(channels_6g)]
        try:
            validated_ch = validate_channel(ch)
            subprocess.run(["iw", "dev", iface, "set", "channel", str(validated_ch)],
                          capture_output=True, timeout=2)
            state.current_channel_6g = ch
        except ValueError as e:
            logger.error(f"6GHz channel hopper: invalid channel {ch}: {e}")
        except Exception as e:
            logger.error(f"Failed to set 6GHz channel {ch} on {iface}: {e}")
        state.shutdown.wait(base_dwell)
        idx += 1


def run_discovery_scan(interface: str | None = None, band: str = "all", dwell_ms: int = 150):
    """Full-spectrum discovery sweep across all channels."""
    if not interface:
        interface = CONFIG.get("wifi_interface", "wlan0")

    try:
        interface = validate_interface(interface)
    except ValueError as e:
        logger.error(f"Discovery scan: invalid interface: {e}")
        return {"error": f"Invalid interface: {e}", "channels_scanned": 0, "band": band}

    channels = get_discovery_channels(band)
    logger.info(f"Discovery scan: {len(channels)} channels ({band}), dwell={dwell_ms}ms on {interface}")

    state.last_discovery_scan = time.time()
    original_channel = state.current_channel

    for ch in channels:
        if state.shutdown.is_set():
            break
        try:
            validated_ch = validate_channel(ch)
            freq = get_frequency_from_channel(validated_ch)
            result = subprocess.run(["iw", "dev", interface, "set", "freq", str(freq)],
                                   capture_output=True, timeout=2)
            if result.returncode != 0:
                subprocess.run(["iw", "dev", interface, "set", "channel", str(validated_ch)],
                              capture_output=True, timeout=2)
            state.current_channel = validated_ch
            time.sleep(dwell_ms / 1000.0)
        except ValueError as e:
            logger.debug(f"Discovery scan: invalid channel {ch}: {e}")
        except Exception as e:
            logger.debug(f"Discovery scan: failed to set channel {ch}: {e}")

    try:
        validated_original = validate_channel(original_channel)
        subprocess.run(["iw", "dev", interface, "set", "channel", str(validated_original)],
                      capture_output=True, timeout=2)
        state.current_channel = validated_original
    except (ValueError, Exception) as e:
        logger.debug(f"Failed to restore channel {original_channel}: {e}")

    state.last_discovery_scan_end = time.time()
    logger.info(f"Discovery scan complete: swept {len(channels)} channels")
    return {"channels_scanned": len(channels), "band": band}
