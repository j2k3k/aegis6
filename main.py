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

# ── Config defaults ──────────────────────────────────────────────────────
_DEFAULT_WEB_HOST = "0.0.0.0"
_DEFAULT_WEB_PORT = 5000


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


def _configure_logging(debug: bool = False):
    """Configure logging format. Call once at startup, not on import."""
    level = logging.DEBUG if debug else logging.INFO
    if CONFIG.get("log_json", False):
        handler = logging.StreamHandler()
        handler.setFormatter(_JSONFormatter())
        logging.root.addHandler(handler)
        logging.root.setLevel(level)
    else:
        logging.basicConfig(
            level=level,
            format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
            datefmt="%H:%M:%S",
        )

IS_WINDOWS = platform.system() == "Windows"
IS_ROOT = True  # Will be checked properly below


# ══════════════════════════════════════════════════════════════════
#  Signal Handler — Graceful Shutdown
# ══════════════════════════════════════════════════════════════════

def _signal_handler(signum, frame):
    sig_name = signal.Signals(signum).name
    if state.shutdown.is_set():
        logger.warning(f"Second {sig_name} — forcing exit")
        sys.exit(1)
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
_tracked_threads_lock = threading.Lock()


def _safe_thread_target(name, target):
    """Wrapper that catches exceptions in thread targets and updates status."""
    def wrapper():
        try:
            with state.service_lock:
                state.service_status[name] = {"status": "running", "reason": ""}
            target()
        except Exception as e:
            logger.error(f"Thread '{name}' crashed: {e}")
            with state.service_lock:
                state.service_status[name] = {
                    "status": "crashed",
                    "reason": str(e),
                }
    return wrapper


_SWEEP_INTERVAL = 120  # run detection state sweep every ~120 monitor cycles (~1 hour)
_sweep_counter = 0


def _thread_monitor():
    """Periodically check if critical threads are still alive; restart if needed."""
    global _sweep_counter
    from thread_defs import RESTARTABLE
    while not state.shutdown.is_set():
        state.shutdown.wait(30)
        if state.shutdown.is_set():
            break

        # Periodic detection state sweep — bound memory on long-running deployments
        _sweep_counter += 1
        if _sweep_counter >= _SWEEP_INTERVAL:
            _sweep_counter = 0
            try:
                with state.lock:
                    active = set(state.device_history.keys())
                    removed = state.sweep_stale_entries(active)
                if removed > 0:
                    logger.info(f"Detection state sweep: removed {removed} stale entries")
            except Exception as e:
                logger.warning(f"Detection state sweep failed: {e}")

        with _tracked_threads_lock:
            for i, entry in enumerate(_tracked_threads):
                name, thread, target = entry
                if thread.is_alive():
                    continue
                if name in RESTARTABLE:
                    try:
                        logger.warning(f"Thread '{name}' died — restarting")
                        wrapped = _safe_thread_target(name, target)
                        t = threading.Thread(target=wrapped, daemon=True, name=name)
                        t.start()
                        _tracked_threads[i] = (name, t, target)
                    except Exception as e:
                        logger.error(f"Failed to restart thread '{name}': {e}")
                else:
                    logger.error(f"Thread '{name}' has died!")
                    with state.service_lock:
                        state.service_status[name] = {
                            "status": "dead",
                            "reason": "Thread exited unexpectedly",
                        }


# ══════════════════════════════════════════════════════════════════
#  Deferred hardware service startup (called after setup wizard)
# ══════════════════════════════════════════════════════════════════

_deferred_started = threading.Event()


def start_deferred_services():
    """Start WiFi/BLE/GPS services that were deferred during first-run setup.
    Called by /api/setup/complete once the wizard finishes, or by
    /api/setup/arm-collection on restart re-arm.

    Requires collection_armed=True before launching sniffers.
    Reuses thread_defs.build_* functions — single source of truth for
    which threads run under which conditions.
    """
    if not CONFIG.get("collection_armed", False):
        return {"status": "error", "message": "Collection not armed — run setup wizard or re-arm"}
    if _deferred_started.is_set():
        return {"status": "already_started"}

    from thread_defs import (
        build_gps_threads, build_wifi_threads, build_ble_threads,
        _discovery_scan_loop,
    )

    thread_defs = []
    thread_defs.extend(build_gps_threads(setup_done=True))
    thread_defs.extend(build_wifi_threads(setup_done=True))
    thread_defs.extend(build_ble_threads(setup_done=True))

    if not IS_WINDOWS and IS_ROOT:
        thread_defs.append(("DiscoveryScan", _discovery_scan_loop))

    started = []
    try:
        with _tracked_threads_lock:
            running_names = {n for n, t, _ in _tracked_threads if t.is_alive()}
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
        # Only latch after all threads launched successfully
        _deferred_started.set()
    except Exception as e:
        logger.error(f"Deferred service startup failed after launching {started}: {e}")
        return {"status": "error", "message": f"Partial startup failure: {e}", "started": started}

    return {"status": "ok", "started": started}


# ══════════════════════════════════════════════════════════════════
#  Web Server (SSE)
# ══════════════════════════════════════════════════════════════════

_web_server = None


def _get_lan_ip():
    """Best-effort LAN IP detection for display purposes."""
    import socket
    try:
        # Connect to a public IP (doesn't send data) to find the default route interface
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception as e:
        logger.debug(f"Main initialization failed: {e}")
    try:
        import subprocess
        result = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2)
        if result.returncode == 0:
            ips = result.stdout.strip().split()
            if ips:
                return ips[0]
    except Exception as e:
        logger.debug(f"Main loop iteration failed: {e}")
    return "127.0.0.1"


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

    host = CONFIG.get("web_host", _DEFAULT_WEB_HOST)
    port = CONFIG.get("web_port", _DEFAULT_WEB_PORT)
    display_host = _get_lan_ip() if host in ("0.0.0.0", "::") else host

    start_emitter()

    try:
        from waitress import create_server
        logger.info(f"Dashboard (Waitress+SSE): http://{display_host}:{port}")
        _web_server = create_server(app, host=host, port=port, threads=64)
        try:
            _web_server.run()
        except OSError as e:
            if getattr(e, 'winerror', None) == 10038 or 'not a socket' in str(e).lower():
                logger.debug("Waitress stopped (benign socket teardown)")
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
            IS_ROOT = os.geteuid() == 0  # type: ignore[attr-defined]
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
    from thread_defs import _discovery_scan_loop

    for name, target in thread_defs:
        wrapped = _safe_thread_target(name, target)
        t = threading.Thread(target=wrapped, daemon=True, name=name)
        t.start()
        _tracked_threads.append((name, t, target))
        logger.debug(f"  ▸ {name}")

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
        logger.debug(f"  ▸ DiscoveryScan (interval: {scan_interval}s, includes 6 GHz)")
    elif _setup_done:
        reason = "Windows" if IS_WINDOWS else "Not root"
        state.set_service_status("DiscoveryScan", {
            "status": "unavailable",
            "reason": f"Discovery scan unavailable: {reason}",
        })

    mon = threading.Thread(target=_thread_monitor, daemon=True, name="ThreadMonitor")
    mon.start()

    logger.info(f"Threads: {len(_tracked_threads)} started (use --debug for list)")


# ══════════════════════════════════════════════════════════════════
#  Web Server & Shutdown
# ══════════════════════════════════════════════════════════════════

def _run_web_server_and_wait():
    """Print status summary, launch web server, wait for shutdown signal, and cleanup."""
    _print_status_summary()

    logger.info("-" * 60)
    host = CONFIG.get("web_host", _DEFAULT_WEB_HOST)
    port = CONFIG.get("web_port", _DEFAULT_WEB_PORT)
    if host in ("0.0.0.0", "::"):
        # Show the actual LAN IP so the user knows where to point their browser
        lan_ip = _get_lan_ip()
        logger.info(f"  Dashboard: http://{lan_ip}:{port}")
        logger.info("  (listening on all interfaces)")
    else:
        logger.info(f"  Dashboard: http://{host}:{port}")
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

    # Join critical threads to avoid data loss (e.g. DBWriter flushing queue)
    _CRITICAL_THREAD_NAMES = {"DBWriter", "MemPruner", "RulesEngine", "LifecycleTimeout"}
    _JOIN_TIMEOUT = 5  # seconds per thread
    with _tracked_threads_lock:
        for name, thread, _ in _tracked_threads:
            if name in _CRITICAL_THREAD_NAMES and thread.is_alive():
                logger.info(f"Waiting for {name} to finish...")
                thread.join(timeout=_JOIN_TIMEOUT)
                if thread.is_alive():
                    logger.warning(f"{name} did not stop within {_JOIN_TIMEOUT}s")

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

def _run_erase():
    """Full factory reset — equivalent to a fresh git clone."""
    import glob
    import shutil

    base_dir = os.path.dirname(os.path.abspath(__file__))

    # 1. Delete DB file
    db_path = CONFIG.get("db_path", "aegis6_recon.db")
    if not os.path.isabs(db_path):
        db_path = os.path.join(base_dir, db_path)
    for p in (db_path, db_path + ".wal", db_path + ".bak"):
        if os.path.exists(p):
            os.remove(p)
            logger.info(f"--erase: deleted {p}")

    # 2. Delete config
    yaml_path = os.path.join(base_dir, "aegis6.yaml")
    if os.path.exists(yaml_path):
        os.remove(yaml_path)
        logger.info("--erase: deleted aegis6.yaml")

    # 3. Delete API key
    key_dir = os.path.join(os.path.expanduser("~"), ".aegis6")
    if os.path.isdir(key_dir):
        shutil.rmtree(key_dir)
        logger.info(f"--erase: deleted {key_dir}")

    # 4. Delete PCAPs, missions, captures
    for d in ("captures", "missions", "reports", "uploads", "baselines"):
        d_path = os.path.join(base_dir, d)
        if os.path.isdir(d_path):
            shutil.rmtree(d_path)
            logger.info(f"--erase: deleted {d_path}")

    # 5. Delete OUI cache
    for f in glob.glob(os.path.join(base_dir, "oui.*")):
        os.remove(f)
        logger.info(f"--erase: deleted {f}")

    logger.info("--erase complete. Aegis-6 will start as fresh clone.")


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
    parser.add_argument(
        "--erase", action="store_true",
        help="Full factory reset: wipe ALL data, config, authorized devices, "
             "API keys, and trained models. Returns Aegis-6 to fresh-clone state.",
    )
    parser.add_argument(
        "--yes", action="store_true",
        help="Skip confirmation prompts (for --erase)",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Enable debug logging (verbose engine init, thresholds, threads)",
    )
    parser.add_argument(
        "--json-log", action="store_true",
        help="Enable JSON-formatted structured logging output (machine-parseable)",
    )
    parser.add_argument(
        "--host", type=str, default=None,
        help="Bind address (default: web_host from config, or 127.0.0.1). "
             "Use 0.0.0.0 to allow LAN access.",
    )
    parser.add_argument(
        "--port", type=int, default=None,
        help="Web server port (default: web_port from config, or 5000)",
    )
    return parser.parse_args()


def main():
    """Main entry point: orchestrates platform init, engine init, thread launch, and web server."""
    from engine_init import init_database_and_oui, init_all_engines
    from thread_defs import build_all_thread_defs

    args = _parse_args()

    # Apply CLI overrides before configure_logging so json_log is set in CONFIG
    # Uses config_update(persist=False) for temporary runtime settings
    if args.json_log:
        from config import config_update
        config_update("log_json", True, persist=False)

    _configure_logging(debug=args.debug)

    # CLI overrides — applied before anything reads CONFIG for host/port,
    # and persisted to aegis6.yaml so the user never needs the flag again.
    # Uses config_update(persist=True) to write only the changed keys,
    # avoiding accidental persistence of runtime-mutated CONFIG values.
    if args.host is not None:
        from config import config_update
        config_update("web_host", args.host, persist=True)
    if args.port is not None:
        from config import config_update
        config_update("web_port", args.port, persist=True)

    if args.erase and args.fresh:
        print("Error: --erase and --fresh are mutually exclusive (--erase subsumes --fresh).")
        raise SystemExit(1)

    if args.erase:
        if not args.yes:
            # Fail fast in non-interactive environments (systemd, docker, CI).
            # input() on a closed stdin returns EOFError or an empty string,
            # either of which would otherwise abort silently — be explicit.
            if not sys.stdin.isatty():
                print(
                    "Error: --erase requires interactive confirmation. "
                    "Re-run with --yes to skip the prompt in non-interactive environments."
                )
                raise SystemExit(1)
            try:
                confirm = input(
                    "\n\u26a0  --erase will permanently delete ALL data, config, and credentials.\n"
                    "   This cannot be undone. Continue? [y/N] "
                )
            except EOFError:
                print("Aborted (no input).")
                raise SystemExit(1)
            if confirm.strip().lower() not in ("y", "yes"):
                print("Aborted.")
                raise SystemExit(0)
        _run_erase()
        logger.info("Erase complete. Exiting — restart for a fresh instance.")
        raise SystemExit(0)

    # ── Always reset collection_armed on boot ──
    # Operator must explicitly re-arm collection via wizard or resume screen.
    from config import config_update
    config_update("collection_armed", False, persist=False)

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
