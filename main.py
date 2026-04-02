"""
Aegis-6 KERNELCON — WiFi 6 + BLE Threat Detection
Entry point. Starts all background threads and the web server.

Resilient startup: boots even when hardware, packages, or OS features
are unavailable. Dashboard always launches; degraded subsystems are
reported via state.service_status and the dashboard UI.
"""
import os
import sys
import signal
import platform
import threading
import time
import logging
from config import CONFIG
from state import state

logger = logging.getLogger(__name__)


class _JSONFormatter(logging.Formatter):
    """Structured JSON log formatter for machine-parseable output."""
    def format(self, record):
        import json
        entry = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "thread": record.threadName,
        }
        if record.exc_info and record.exc_info[0]:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


_log_json = CONFIG.get("log_json", False)
if _log_json:
    _handler = logging.StreamHandler()
    _handler.setFormatter(_JSONFormatter())
    logging.root.addHandler(_handler)
    logging.root.setLevel(logging.INFO)
else:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

IS_WINDOWS = platform.system() == "Windows"
IS_ROOT = True  # Will be checked properly below


# ══════════════════════════════════════════════════════════════════
#  Safe imports — each returns (module_or_func, error_string)
# ══════════════════════════════════════════════════════════════════

def _safe_import(description, import_fn):
    """Try an import; return (result, None) or (None, error_msg)."""
    try:
        return import_fn(), None
    except ImportError as e:
        return None, f"{description}: missing package — {e}"
    except Exception as e:
        return None, f"{description}: import error — {e}"


# ══════════════════════════════════════════════════════════════════
#  Signal Handler — Graceful Shutdown
# ══════════════════════════════════════════════════════════════════

_shutdown_requested = False


def _signal_handler(signum, frame):
    global _shutdown_requested
    sig_name = signal.Signals(signum).name
    if _shutdown_requested:
        logger.warning(f"Second {sig_name} — forcing exit")
        sys.exit(1)
    _shutdown_requested = True
    logger.info(f"\n{sig_name} received — shutting down gracefully...")
    try:
        from database import save_all_engine_state
        save_all_engine_state()
    except Exception as e:
        logger.error(f"Failed to save engine state on shutdown: {e}")
    state.shutdown.set()


# ══════════════════════════════════════════════════════════════════
#  Thread Monitor
# ══════════════════════════════════════════════════════════════════

_tracked_threads: list = []  # [(name, thread, target_func)]


def _safe_thread_target(name, target):
    """Wrapper that catches exceptions in thread targets and updates status."""
    def wrapper():
        try:
            with state.lock:
                state.service_status[name] = {"status": "running", "reason": ""}
            target()
        except Exception as e:
            logger.error(f"Thread '{name}' crashed: {e}")
            with state.lock:
                state.service_status[name] = {
                    "status": "crashed",
                    "reason": str(e),
                }
    return wrapper


def _thread_monitor():
    """Periodically check if critical threads are still alive; restart if needed."""
    from thread_defs import RESTARTABLE
    while not state.shutdown.is_set():
        state.shutdown.wait(30)
        if state.shutdown.is_set():
            break
        for i, entry in enumerate(_tracked_threads):
            name, thread, target = entry
            if thread.is_alive():
                continue
            if name in RESTARTABLE:
                logger.warning(f"Thread '{name}' died — restarting")
                wrapped = _safe_thread_target(name, target)
                t = threading.Thread(target=wrapped, daemon=True, name=name)
                t.start()
                _tracked_threads[i] = (name, t, target)
            else:
                logger.error(f"Thread '{name}' has died!")
                with state.lock:
                    state.service_status[name] = {
                        "status": "dead",
                        "reason": "Thread exited unexpectedly",
                    }


# ══════════════════════════════════════════════════════════════════
#  Deferred hardware service startup (called after setup wizard)
# ══════════════════════════════════════════════════════════════════

_deferred_started = False


def start_deferred_services():
    """Start WiFi/BLE/GPS services that were deferred during first-run setup.
    Called by /api/setup/complete once the wizard finishes."""
    global _deferred_started
    if _deferred_started:
        return {"status": "already_started"}
    _deferred_started = True

    thread_defs = []

    # GPS
    try:
        from gps_handler import gps_poller
        if not IS_WINDOWS:
            thread_defs.append(("GPS", gps_poller))
    except ImportError as e:
        logger.debug(f"GPS deferred service unavailable: {e}")

    # WiFi
    try:
        from wifi_handler import channel_hopper, wifi_sniffer
        if IS_ROOT and not IS_WINDOWS:
            thread_defs.append(("ChannelHop", channel_hopper))
            thread_defs.append(("WiFiSniffer", wifi_sniffer))
            if CONFIG.get("wifi_interface_6g"):
                try:
                    from wifi_handler import channel_hopper_6g, wifi_sniffer_6g
                    thread_defs.append(("ChannelHop6G", channel_hopper_6g))
                    thread_defs.append(("WiFiSniffer6G", wifi_sniffer_6g))
                except ImportError as e:
                    logger.debug(f"6 GHz WiFi deferred services unavailable: {e}")
    except ImportError as e:
        logger.debug(f"WiFi deferred services unavailable: {e}")

    # BLE
    try:
        from ble_handler import ble_scanner
        if CONFIG.get("ble_enabled", True) and not IS_WINDOWS:
            thread_defs.append(("BLEScanner", ble_scanner))
    except ImportError as e:
        logger.debug(f"BLE deferred service unavailable: {e}")

    # Discovery scan
    if not IS_WINDOWS and IS_ROOT:
        thread_defs.append(("DiscoveryScan", _discovery_scan_loop))

    running_names = {n for n, t, _ in _tracked_threads if t.is_alive()}

    started = []
    for name, target in thread_defs:
        if name in running_names:
            logger.debug(f"  {name} already running — skipping")
            continue
        wrapped = _safe_thread_target(name, target)
        t = threading.Thread(target=wrapped, daemon=True, name=name)
        t.start()
        _tracked_threads.append((name, t, target))
        started.append(name)
        logger.info(f"  ▸ {name} (post-setup)")

    return {"status": "ok", "started": started}


# ══════════════════════════════════════════════════════════════════
#  Web Server (SSE)
# ══════════════════════════════════════════════════════════════════

_web_server = None


def start_web_server():
    """Start web server with SSE support. Blocks until shutdown."""
    global _web_server

    try:
        from web import create_app
        from web.events import start_emitter
    except ImportError as e:
        logger.error(f"Cannot start web server: {e}")
        return

    app = create_app()

    host = CONFIG.get("web_host", "0.0.0.0")
    port = CONFIG.get("web_port", 5000)
    display_host = "127.0.0.1" if host == "0.0.0.0" else host

    start_emitter()

    try:
        from waitress import create_server
        logger.info(f"Dashboard (Waitress+SSE): http://{display_host}:{port}")
        _web_server = create_server(app, host=host, port=port, threads=16)
        try:
            _web_server.run()
        except OSError as e:
            if getattr(e, 'winerror', None) == 10038 or 'not a socket' in str(e).lower():
                logger.debug(f"Waitress stopped (benign socket teardown)")
            else:
                raise
    except ImportError:
        logger.info(f"Dashboard (Flask+SSE): http://{display_host}:{port}")
        app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)


def stop_web_server():
    """Stop the web server."""
    global _web_server
    if _web_server is not None:
        # Suppress waitress internal logging during shutdown —
        # WinError 10038 is benign on Windows when sockets tear down.
        # Keep suppressed permanently; worker threads log after close() returns.
        logging.getLogger('waitress').setLevel(logging.CRITICAL)
        try:
            _web_server.close()
        except OSError as e:
            if getattr(e, 'winerror', None) == 10038 or 'not a socket' in str(e).lower():
                logger.debug(f"Ignored benign waitress shutdown error: {e}")
            else:
                logger.error(f"Failed to close web server: {e}")
        except Exception as e:
            logger.error(f"Failed to close web server: {e}")


# ══════════════════════════════════════════════════════════════════
#  Discovery Scan Loop
# ══════════════════════════════════════════════════════════════════

def _discovery_scan_loop():
    """Periodic full-spectrum discovery scan including 6 GHz."""
    time.sleep(30)

    while not state.shutdown.is_set():
        interval = getattr(state, 'discovery_scan_interval', 300)

        if state.discovery_scan_requested:
            state.discovery_scan_requested = False
            try:
                from wifi_handler import run_discovery_scan
                run_discovery_scan(band="all", dwell_ms=200)
            except Exception as e:
                logger.error(f"Manual discovery scan failed: {e}")

        elapsed = time.time() - state.last_discovery_scan
        if elapsed >= interval:
            try:
                from wifi_handler import run_discovery_scan
                run_discovery_scan(band="all", dwell_ms=100)
            except Exception as e:
                logger.error(f"Periodic discovery scan failed: {e}")

        state.shutdown.wait(timeout=30)


# ══════════════════════════════════════════════════════════════════
#  Platform Init
# ══════════════════════════════════════════════════════════════════

def _init_platform():
    """Initialize platform detection, signal handlers, and privilege checks."""
    global IS_ROOT

    signal.signal(signal.SIGINT, _signal_handler)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, _signal_handler)

    logger.info("=" * 60)
    logger.info("  Aegis-6 KERNELCON — WiFi6 + BLE Threat Detection")
    logger.info("  Rules Engine + Chain Detection + Mesh Detection")
    logger.info("=" * 60)

    if not hasattr(state, 'service_status'):
        state.service_status = {}

    if IS_WINDOWS:
        IS_ROOT = True
        logger.warning(
            "Running on Windows — WiFi monitor mode, BLE scanning, "
            "and GPS serial access are unavailable. "
            "Dashboard and analysis features will work normally."
        )
        state.set_service_status("Platform", {
            "status": "degraded",
            "reason": "Windows: hardware capture unavailable",
        })
    else:
        try:
            IS_ROOT = os.geteuid() == 0
        except AttributeError:
            IS_ROOT = False

        if not IS_ROOT:
            logger.warning(
                "Not running as root — WiFi monitor mode and some "
                "hardware features will be unavailable. Run with sudo "
                "for full functionality."
            )
            state.set_service_status("Privileges", {
                "status": "degraded",
                "reason": "Not running as root (sudo required for full features)",
            })


# ══════════════════════════════════════════════════════════════════
#  Thread Launch
# ══════════════════════════════════════════════════════════════════

def _launch_threads(thread_defs):
    """Launch all background threads from thread_defs plus discovery scan and monitor."""
    for name, target in thread_defs:
        wrapped = _safe_thread_target(name, target)
        t = threading.Thread(target=wrapped, daemon=True, name=name)
        t.start()
        _tracked_threads.append((name, t, target))
        logger.info(f"  ▸ {name}")

    _setup_done = CONFIG.get("setup_complete", False)
    if not IS_WINDOWS and IS_ROOT and _setup_done:
        discovery_thread = threading.Thread(
            target=_discovery_scan_loop,
            name="DiscoveryScan",
            daemon=True,
        )
        discovery_thread.start()
        _tracked_threads.append(("DiscoveryScan", discovery_thread, _discovery_scan_loop))
        scan_interval = getattr(state, 'discovery_scan_interval', 300)
        logger.info(f"  ▸ DiscoveryScan (interval: {scan_interval}s, includes 6 GHz)")
    elif _setup_done:
        reason = "Windows" if IS_WINDOWS else "Not root"
        state.set_service_status("DiscoveryScan", {
            "status": "unavailable",
            "reason": f"Discovery scan unavailable: {reason}",
        })

    mon = threading.Thread(target=_thread_monitor, daemon=True, name="ThreadMonitor")
    mon.start()


# ══════════════════════════════════════════════════════════════════
#  Web Server & Shutdown
# ══════════════════════════════════════════════════════════════════

def _run_web_server_and_wait():
    """Print status summary, launch web server, wait for shutdown signal, and cleanup."""
    _print_status_summary()

    logger.info("-" * 60)
    host = CONFIG.get("web_host", "0.0.0.0")
    port = CONFIG.get("web_port", 5000)
    display_host = "127.0.0.1" if host == "0.0.0.0" else host
    logger.info(f"  Dashboard: http://{display_host}:{port}")
    if CONFIG.get("setup_complete"):
        logger.info("  Use System panel to manage monitor mode")
    else:
        logger.info("  Open browser to complete first-run setup")
    logger.info("-" * 60)

    web_thread = threading.Thread(target=start_web_server, daemon=True, name="WebServer")
    web_thread.start()

    try:
        while not state.shutdown.is_set():
            state.shutdown.wait(timeout=1.0)
    except KeyboardInterrupt:
        state.shutdown.set()

    bridge = getattr(state, 'btrpa_bridge', None)
    if bridge and hasattr(bridge, 'live_scanner') and bridge.live_scanner.running:
        logger.info("Stopping btrpa live scanner...")
        bridge.stop_live_scanner()

    logger.info("Shutting down...")
    stop_web_server()
    logger.info("Waiting for threads to flush...")
    time.sleep(2)
    logger.info("Aegis-6 stopped.")


def _print_status_summary():
    """Log a summary of what's running and what's degraded/down."""
    with state.lock:
        statuses = dict(state.service_status)

    down = {k: v for k, v in statuses.items() if v["status"] in ("down", "crashed")}
    degraded = {k: v for k, v in statuses.items() if v["status"] in ("degraded", "unavailable")}

    if not down and not degraded:
        logger.info("All subsystems operational ✓")
        return

    if degraded:
        logger.warning("Degraded subsystems:")
        for name, info in degraded.items():
            logger.warning(f"  ⚠ {name}: {info.get('reason', info.get('status', 'unknown'))}")

    if down:
        logger.error("Down subsystems:")
        for name, info in down.items():
            logger.error(f"  ✗ {name}: {info.get('reason', info.get('status', 'unknown'))}")


# ══════════════════════════════════════════════════════════════════
#  Main
# ══════════════════════════════════════════════════════════════════

def _parse_args():
    """Parse command-line arguments."""
    import argparse
    parser = argparse.ArgumentParser(
        description="Aegis-6 KERNELCON — WiFi 6 + BLE Threat Detection",
    )
    parser.add_argument(
        "--fresh", action="store_true",
        help="Start with a clean slate: wipe all collected data, alerts, "
             "and trained models while keeping config and authorized devices",
    )
    return parser.parse_args()


def main():
    """Main entry point: orchestrates platform init, engine init, thread launch, and web server."""
    from engine_init import init_database_and_oui, init_all_engines
    from thread_defs import build_all_thread_defs

    args = _parse_args()
    _init_platform()
    init_database_and_oui()

    if args.fresh:
        from database import reset_all_data
        cleared = reset_all_data()
        logger.info(f"--fresh: wiped {len(cleared)} tables for clean start")

    init_all_engines()
    thread_defs = build_all_thread_defs()
    _launch_threads(thread_defs)
    _run_web_server_and_wait()


if __name__ == "__main__":
    main()
