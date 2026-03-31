"""
Aegis-6 WiFi Handler — sniffer threads, channel hopping, discovery scans.

Frame handling has been extracted to focused modules:
  handlers/pipeline.py  — packet dispatcher, throttle cache, auth filter
  handlers/beacon.py    — beacon frame processing
  handlers/probe.py     — probe request/response processing
  handlers/data.py      — data frame processing (AirSnitch L2 attacks)
  handlers/mgmt.py      — deauth, eapol, action, association, auth, trigger

All handler functions are re-exported here for backward compatibility.
"""

import os
import time
import logging
import subprocess
import scapy.all as scapy

from config import CONFIG
from state import state
from analysis import (
    get_frequency_from_channel, get_discovery_channels,
    CHANNELS_6GHZ, CHANNELS_5GHZ, CHANNELS_2G,
)
from web.validators import validate_interface, validate_channel

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Re-exports (backward compatibility)
# ═══════════════════════════════════════════════════════════════════

from handlers.pipeline import (  # noqa: F401
    packet_handler, _airsnitch_throttled, prune_airsnitch_throttle_cache,
    set_ignore_authorized, get_ignore_authorized,
    IGNORE_AUTHORIZED,
)
from handlers.beacon import (  # noqa: F401
    handle_beacon, _extract_beacon_metadata,
    _update_device_state, _evaluate_beacon_rules,
)
from handlers.probe import (  # noqa: F401
    handle_probe_request, handle_probe_response,
    _extract_probe_metadata, _track_probe_device, _run_probe_detections,
)
from handlers.data import (  # noqa: F401
    handle_data_frame, _resolve_data_frame_bssid,
    _extract_ccmp_key_id, _track_data_device,
    _run_airsnitch_data_detectors, _run_mesh_data_detection,
    _track_potential_gateway,
)
from handlers.mgmt import (  # noqa: F401
    handle_deauth, handle_eapol, handle_action_frame,
    handle_association, handle_auth, handle_trigger_frame,
)


# ═══════════════════════════════════════════════════════════════════
#  Channel Hopper
# ═══════════════════════════════════════════════════════════════════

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

        with state.lock:
            active_channels = [
                (ch, activity)
                for ch, activity in state.channel_activity.items()
                if activity > 0.5
            ]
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
                current_alerts = len(state.recent_alerts)
            new_devs = len(current_devices - prev_device_snapshot)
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
        # Validate inputs to prevent command injection
        try:
            iface = validate_interface(iface)
            ch = validate_channel(ch)
        except ValueError as e:
            logger.warning(f"_set_channel: invalid interface/channel: {e}")
            return

        if ch > 177:  # 6GHz channel — use frequency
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


# ═══════════════════════════════════════════════════════════════════
#  Monitor Mode
# ═══════════════════════════════════════════════════════════════════

def _ensure_monitor_mode(iface: str, is_6g: bool = False) -> tuple:
    """
    Check interface mode and attempt to set monitor mode if needed.
    Returns (success: bool, message: str, diagnostics: dict).
    """
    # Validate interface name to prevent path traversal
    try:
        iface = validate_interface(iface)
    except ValueError as e:
        diagnostics = {"interface": iface, "is_6g": is_6g, "error": "invalid_interface"}
        return False, f"Invalid interface name: {e}", diagnostics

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
        with state.lock:
            if is_6g:
                state._sensor.monitor_mode_6g_active = True
            else:
                state._sensor.monitor_mode_active = True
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


# ═══════════════════════════════════════════════════════════════════
#  Sniffer Threads
# ═══════════════════════════════════════════════════════════════════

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

    # Validate interface name once at startup
    try:
        iface = validate_interface(iface)
    except ValueError as e:
        logger.error(f"6GHz channel hopper: invalid interface name: {e}")
        return

    channels_6g = CONFIG.get("channels_6g", [1, 5, 9, 13, 17, 21, 25, 29])
    base_dwell = CONFIG.get("channel_dwell_6g", 0.5)
    idx = 0

    logger.info(f"6GHz channel hopper started: {len(channels_6g)} channels on {iface}")

    while not state.shutdown.is_set():
        ch = channels_6g[idx % len(channels_6g)]
        try:
            # Validate channel before passing to subprocess
            validated_ch = validate_channel(ch)
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", str(validated_ch)],
                capture_output=True, timeout=2,
            )
            state.current_channel_6g = ch
        except ValueError as e:
            logger.error(f"6GHz channel hopper: invalid channel {ch}: {e}")
        except Exception as e:
            logger.error(f"Failed to set 6GHz channel {ch} on {iface}: {e}")

        state.shutdown.wait(base_dwell)
        idx += 1


# ═══════════════════════════════════════════════════════════════════
#  Discovery Scan
# ═══════════════════════════════════════════════════════════════════

def run_discovery_scan(interface: str = None, band: str = "all",
                       dwell_ms: int = 150):
    """
    Full-spectrum discovery sweep across all channels (including 6 GHz).
    Dwells briefly on each channel to catch hidden/quiet devices.
    Called periodically and on-demand via API.
    """
    if not interface:
        interface = CONFIG.get("wifi_interface", "wlan0")

    # Validate interface name to prevent command injection
    try:
        interface = validate_interface(interface)
    except ValueError as e:
        logger.error(f"Discovery scan: invalid interface name: {e}")
        return {"error": f"Invalid interface: {e}", "channels_scanned": 0, "band": band}

    channels = get_discovery_channels(band)
    logger.info(f"Discovery scan: {len(channels)} channels ({band}), "
                f"dwell={dwell_ms}ms on {interface}")

    state.last_discovery_scan = time.time()
    original_channel = state.current_channel

    for ch in channels:
        if state.shutdown.is_set():
            break

        try:
            # Validate channel before using in subprocess
            validated_ch = validate_channel(ch)
            freq = get_frequency_from_channel(validated_ch)
            # Use iw to set frequency directly (works for 6 GHz)
            result = subprocess.run(
                ["iw", "dev", interface, "set", "freq", str(freq)],
                capture_output=True, timeout=2,
            )
            if result.returncode != 0:
                # Fallback to channel number
                subprocess.run(
                    ["iw", "dev", interface, "set", "channel", str(validated_ch)],
                    capture_output=True, timeout=2,
                )
            state.current_channel = validated_ch
            time.sleep(dwell_ms / 1000.0)
        except ValueError as e:
            logger.debug(f"Discovery scan: invalid channel {ch}: {e}")
            continue
        except Exception as e:
            logger.debug(f"Discovery scan: failed to set channel {ch}: {e}")
            continue

    # Restore original channel
    try:
        validated_original = validate_channel(original_channel)
        subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(validated_original)],
            capture_output=True, timeout=2,
        )
        state.current_channel = validated_original
    except ValueError as e:
        logger.debug(f"Discovery scan: invalid original channel {original_channel}: {e}")
    except Exception as e:
        logger.debug(f"Failed to restore channel {original_channel}: {e}")

    state.last_discovery_scan_end = time.time()
    logger.info(f"Discovery scan complete: swept {len(channels)} channels")
    return {"channels_scanned": len(channels), "band": band}
