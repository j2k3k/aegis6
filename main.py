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
    # Persist engine states before shutdown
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

# Threads that should auto-restart on crash (critical services).
# Derived from thread target function names to avoid brittleness.
# Format: thread_name -> function_name that should be auto-restarted.
_RESTARTABLE_TARGETS = {
    "db_batch_writer": "DBWriter",
    "memory_pruner": "MemPruner",
    "evaluation_loop": "RulesEngine",  # state.rules_engine.evaluation_loop
    "lifecycle_timeout_checker": "LifecycleTimeout",
}
_RESTARTABLE = set()  # Will be populated in _build_thread_defs()


def _thread_monitor():
    """Periodically check if critical threads are still alive; restart if needed."""
    while not state.shutdown.is_set():
        state.shutdown.wait(30)
        if state.shutdown.is_set():
            break
        for i, entry in enumerate(_tracked_threads):
            name, thread, target = entry
            if thread.is_alive():
                continue
            if name in _RESTARTABLE:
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
#  Safe Thread Launcher
# ══════════════════════════════════════════════════════════════════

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
    except ImportError:
        pass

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
                except ImportError:
                    pass
    except ImportError:
        pass

    # BLE
    try:
        from ble_handler import ble_scanner
        if CONFIG.get("ble_enabled", True) and not IS_WINDOWS:
            thread_defs.append(("BLEScanner", ble_scanner))
    except ImportError:
        pass

    # Discovery scan
    if not IS_WINDOWS and IS_ROOT:
        try:
            # Re-use the discovery loop from main
            thread_defs.append(("DiscoveryScan", _discovery_scan_loop))
        except Exception:
            pass

    # Check which threads are already running to avoid duplicates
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

    # Start the SSE background emitter thread
    start_emitter()

    # Use Waitress if available (production), else Flask dev server
    # SSE holds one thread per connected client, so we need extra headroom
    try:
        from waitress import create_server
        logger.info(f"Dashboard (Waitress+SSE): http://{display_host}:{port}")
        _web_server = create_server(app, host=host, port=port, threads=16)
        try:
            _web_server.run()
        except OSError as e:
            # Waitress on Windows raises WinError 10038 during shutdown when
            # close() tears down the trigger socket while run() is still
            # polling.  Suppress this — the server is already stopping.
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
        try:
            _web_server.close()
        except OSError as e:
            # Waitress on Windows raises WinError 10038 ("not a socket") during
            # shutdown when the trigger socket is torn down before the last
            # pull_trigger() call.  This is harmless — the server is already
            # stopping — so we suppress it instead of logging a scary traceback.
            if getattr(e, 'winerror', None) == 10038 or 'not a socket' in str(e).lower():
                logger.debug(f"Ignored benign waitress shutdown error: {e}")
            else:
                logger.error(f"Failed to close web server: {e}")
        except Exception as e:
            logger.error(f"Failed to close web server: {e}")


# ══════════════════════════════════════════════════════════════════
#  Discovery Scan Loop (#6)
# ══════════════════════════════════════════════════════════════════

def _discovery_scan_loop():
    """Periodic full-spectrum discovery scan including 6 GHz."""
    # Wait for initial startup to complete
    time.sleep(30)

    while not state.shutdown.is_set():
        interval = getattr(state, 'discovery_scan_interval', 300)

        # Check if manual scan requested via API
        if state.discovery_scan_requested:
            state.discovery_scan_requested = False
            try:
                from wifi_handler import run_discovery_scan
                run_discovery_scan(band="all", dwell_ms=200)
            except Exception as e:
                logger.error(f"Manual discovery scan failed: {e}")

        # Periodic auto-scan
        elapsed = time.time() - state.last_discovery_scan
        if elapsed >= interval:
            try:
                from wifi_handler import run_discovery_scan
                run_discovery_scan(band="all", dwell_ms=100)
            except Exception as e:
                logger.error(f"Periodic discovery scan failed: {e}")

        state.shutdown.wait(timeout=30)  # Check every 30s


# ══════════════════════════════════════════════════════════════════
#  Helper Functions (called by main())
# ══════════════════════════════════════════════════════════════════

def _init_platform():
    """Initialize platform detection, signal handlers, and privilege checks."""
    global IS_ROOT

    # ── Register signal handlers ─────────────────────────────────
    signal.signal(signal.SIGINT, _signal_handler)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, _signal_handler)

    logger.info("=" * 60)
    logger.info("  Aegis-6 KERNELCON — WiFi6 + BLE Threat Detection")
    logger.info("  Rules Engine + Chain Detection + Mesh Detection")
    logger.info("=" * 60)

    # ── Initialize service status tracker ────────────────────────
    if not hasattr(state, 'service_status'):
        state.service_status = {}

    # ── Platform-aware privilege check ───────────────────────────
    if IS_WINDOWS:
        IS_ROOT = True
        logger.warning(
            "Running on Windows — WiFi monitor mode, BLE scanning, "
            "and GPS serial access are unavailable. "
            "Dashboard and analysis features will work normally."
        )
        state.service_status["Platform"] = {
            "status": "degraded",
            "reason": "Windows: hardware capture unavailable",
        }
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
            state.service_status["Privileges"] = {
                "status": "degraded",
                "reason": "Not running as root (sudo required for full features)",
            }


def _init_database_and_oui():
    """Initialize database, load OUI vendor database, create directories, and check hardware."""
    # ── Initialize database ──────────────────────────────────────
    try:
        from database import init_db
        init_db()
        state.service_status["Database"] = {"status": "running", "reason": ""}
    except Exception as e:
        logger.error(f"Database init failed: {e}")
        state.service_status["Database"] = {
            "status": "down",
            "reason": str(e),
        }

    # ── Load OUI vendor database ─────────────────────────────────
    try:
        from oui import load_oui_database
        load_oui_database()
    except Exception as e:
        logger.warning(f"OUI database load failed (vendor names unavailable): {e}")

    # ── Create required directories ──────────────────────────────
    for d in [CONFIG.get("pcap_dir", "captures"),
              CONFIG.get("missions_dir", "missions"),
              CONFIG.get("reports_dir", "reports"),
              CONFIG.get("baseline_dir", "baselines")]:
        os.makedirs(d, exist_ok=True)

    # ── Hardware status (non-fatal) ──────────────────────────────
    try:
        from hardware_detect import get_hardware_status
        hw = get_hardware_status()
        n_wifi = len(hw.get("wifi_adapters", []))
        n_ble = len(hw.get("ble_interfaces", []))
        logger.info(
            f"Hardware: {n_wifi} WiFi adapter(s), {n_ble} BLE, "
            f"GPS: {'yes' if hw.get('gps', {}).get('found') else 'no'}, "
            f"Antenna: {hw.get('antenna', {}).get('name', '?')}"
        )
    except Exception as e:
        logger.warning(f"Hardware detection failed (using defaults): {e}")
        state.service_status["Hardware"] = {
            "status": "degraded",
            "reason": str(e),
        }


def _init_engine(import_path, class_name, state_attr, service_name, post_init=None):
    """Generic single-class engine initializer.

    Args:
        import_path: Module path (e.g., 'correlation')
        class_name: Class to instantiate (e.g., 'CorrelationEngine')
        state_attr: State attribute to set (e.g., 'correlation_engine')
        service_name: Service name for status reporting (e.g., 'Correlation')
        post_init: Optional callable(instance) for custom post-init logic
    """
    try:
        mod = __import__(import_path, fromlist=[class_name])
        cls = getattr(mod, class_name)
        instance = cls()
        setattr(state, state_attr, instance)
        if post_init:
            post_init(instance)
        logger.info(f"{service_name} initialized")
        state.set_service_status(service_name, {"status": "running", "reason": ""})
    except ImportError:
        logger.warning(f"{service_name} not available (missing module)")
        setattr(state, state_attr, None)
        state.set_service_status(service_name, {"status": "unavailable", "reason": "Module not found"})
    except Exception as e:
        logger.warning(f"{service_name} unavailable: {e}")
        setattr(state, state_attr, None)
        state.set_service_status(service_name, {"status": "down", "reason": str(e)})


def _init_simple_engines():
    """Initialize table-driven engines (correlation, behavioral, etc.)."""
    SIMPLE_ENGINES = [
        ("correlation", "CorrelationEngine", "correlation_engine", "Correlation", None),
        ("behavioral", "BehavioralEngine", "behavioral_engine", "BehavioralEngine", None),
        ("alert_lifecycle", "AlertLifecycleManager", "alert_lifecycle", "AlertLifecycle", None),
        ("hunt_mode", "HuntModeEngine", "hunt_mode", "HuntMode", None),
        ("cross_protocol", "CrossProtocolEngine", "cross_protocol_engine", "CrossProtocol", None),
        ("probe_intel", "ProbeIntelEngine", "probe_intel_engine", "ProbeIntel", None),
        ("ble_cluster", "BLEClusterEngine", "ble_cluster_engine", "BLECluster", None),
        ("adversarial_detect", "AdversarialDetector", "adversarial_detector", "AdversarialDetect", None),
    ]
    for import_path, class_name, state_attr, service_name, post_init in SIMPLE_ENGINES:
        _init_engine(import_path, class_name, state_attr, service_name, post_init)


def _init_multi_class_engines():
    """Initialize multi-class engines (burst, attack chains, autoencoder, rsn/deauth)."""
    try:
        from correlation import DistributedBurstDetector
        state.burst_detector = DistributedBurstDetector()
        logger.info("Burst detector initialized")
    except Exception as e:
        logger.warning(f"Burst detector unavailable: {e}")
        state.burst_detector = None

    try:
        from attack_chains import AttackChainEngine
        state.attack_chain_engine = AttackChainEngine()
        logger.info(f"Attack chain engine: {len(state.attack_chain_engine.templates)} templates")
        state.set_service_status("AttackChains", {"status": "running", "reason": ""})
    except Exception as e:
        logger.warning(f"Attack chain engine unavailable: {e}")
        state.attack_chain_engine = None
        state.set_service_status("AttackChains", {"status": "down", "reason": str(e)})

    try:
        from autoencoder import AutoencoderEngine
        state.autoencoder_engine = AutoencoderEngine()
        logger.info("Autoencoder anomaly detection engine initialized")
        state.set_service_status("Autoencoder", {"status": "idle", "reason": "Waiting for baseline data"})
    except Exception as e:
        logger.warning(f"Autoencoder engine unavailable: {e}")
        state.autoencoder_engine = None
        state.set_service_status("Autoencoder", {"status": "down", "reason": str(e)})

    try:
        from rsn_compare import RSNCompareEngine, DeauthBaseline
        state.rsn_compare_engine = RSNCompareEngine()
        state.deauth_baseline = DeauthBaseline()
        logger.info("RSN comparison + deauth baseline engines initialized")
        state.set_service_status("RSNCompare", {"status": "running", "reason": ""})
    except Exception as e:
        logger.warning(f"RSN/deauth engines unavailable: {e}")
        state.rsn_compare_engine = None
        state.deauth_baseline = None
        state.set_service_status("RSNCompare", {"status": "down", "reason": str(e)})


def _init_btrpa_bridge():
    """Initialize btrpa-scan bridge for BLE RPA resolution."""
    try:
        from btrpa_bridge import BtrpaBridge
        bridge = BtrpaBridge()
        state.btrpa_bridge = bridge
        irk_count = len(bridge.irks)
        if irk_count:
            logger.info(f"btrpa-scan bridge: {irk_count} IRKs loaded")
        else:
            logger.info("btrpa-scan bridge ready (no IRKs yet)")
        state.service_status["btrpa-scan"] = {"status": "running", "reason": f"{irk_count} IRKs loaded"}
        if not bridge.live_scanner._find_script():
            logger.info("btrpa-scan not installed — IRK management works, live scanner/GUI unavailable. "
                       "Install for enhanced BLE: git clone https://github.com/HackingDave/btrpa-scan.git")
            state.service_status["btrpa-scan"] = {
                "status": "unavailable",
                "reason": "Not installed. Provides BLE radar/map, RPA resolution, and proximity alerts.",
                "install_hint": "git clone https://github.com/HackingDave/btrpa-scan.git && "
                               "pip install -r btrpa-scan/requirements.txt",
                "install_url": "https://github.com/HackingDave/btrpa-scan",
            }
    except ImportError:
        logger.warning("btrpa_bridge module not found — RPA features disabled")
        state.btrpa_bridge = None
        state.service_status["btrpa-scan"] = {"status": "unavailable", "reason": "btrpa_bridge.py missing from project"}
    except Exception as e:
        logger.error(f"btrpa-scan bridge init error: {e}")
        state.btrpa_bridge = None
        state.service_status["btrpa-scan"] = {"status": "down", "reason": str(e)}


def _init_identity_engine():
    """Initialize device identity engine with persistence."""
    try:
        from identity import IdentityEngine, IdentityStore
        state.identity_engine = IdentityEngine()
        store = IdentityStore()
        persisted = store.load_all()
        if persisted:
            state.identity_engine.load_from_store(persisted)
            logger.info(f"Identity engine: {len(persisted)} identities restored")
        else:
            logger.info("Identity engine initialized (no persisted identities)")
        state.service_status["IdentityEngine"] = {"status": "running", "reason": ""}
    except Exception as e:
        logger.warning(f"Identity engine unavailable: {e}")
        state.identity_engine = None
        state.service_status["IdentityEngine"] = {"status": "down", "reason": str(e)}


def _init_channel_scheduler():
    """Initialize channel scheduler (MAB-based)."""
    if CONFIG.get("mab_enabled", True):
        try:
            from channel_scheduler import ChannelScheduler
            from analysis import CHANNELS_2G, CHANNELS_5GHZ, CHANNELS_6GHZ
            all_channels = CHANNELS_2G + CHANNELS_5GHZ + CHANNELS_6GHZ
            state.channel_scheduler = ChannelScheduler(
                channels=all_channels,
                exploration_weight=CONFIG.get("mab_exploration_weight", 2.0),
            )
            logger.info(f"Channel scheduler (UCB1): {len(all_channels)} channels, "
                       f"exploration_weight={CONFIG.get('mab_exploration_weight', 2.0)}")
            state.service_status["ChannelScheduler"] = {"status": "running", "reason": ""}
        except Exception as e:
            logger.warning(f"Channel scheduler unavailable: {e}")
            state.channel_scheduler = None
            state.service_status["ChannelScheduler"] = {"status": "down", "reason": str(e)}


def _init_channel_analyzer():
    """Initialize channel state analyzer (Sprint 2)."""
    try:
        from channel_analysis import ChannelAnalyzer
        state.channel_analyzer = ChannelAnalyzer()
        state.channel_analyzer.learn_expected_from_baseline()
        logger.info("Channel analyzer initialized")
        state.service_status["ChannelAnalyzer"] = {"status": "running", "reason": ""}
    except Exception as e:
        logger.warning(f"Channel analyzer unavailable: {e}")
        state.channel_analyzer = None
        state.service_status["ChannelAnalyzer"] = {"status": "down", "reason": str(e)}

    # Load monitored networks (Sprint 5)
    try:
        from monitored_networks import load_networks
        load_networks()
    except Exception as e:
        logger.warning(f"Monitored networks load failed: {e}")


def _init_zone_engine():
    """Initialize zone estimation engine."""
    try:
        from zone_engine import ZoneEngine, Geofence, Zone
        state.zone_engine = ZoneEngine()
        if CONFIG.get("zone_suppress_distant", True):
            state.zone_engine.add_geofence(Geofence(
                fence_id="auto-distant-suppress",
                name="Distant Device Suppression",
                zone=Zone.DISTANT,
                policy="suppress",
            ))
        logger.info("Zone estimation engine initialized")
        state.service_status["ZoneEngine"] = {"status": "running", "reason": ""}
    except Exception as e:
        logger.warning(f"Zone engine unavailable: {e}")
        state.zone_engine = None
        state.service_status["ZoneEngine"] = {"status": "down", "reason": str(e)}


def _init_rules_engine():
    """Initialize rules engine."""
    try:
        from rules_engine import RulesEngine
        state.rules_engine = RulesEngine()
        logger.info(f"Rules engine: {len(state.rules_engine.rules)} rules loaded")
    except Exception as e:
        logger.warning(f"Rules engine unavailable: {e}")
        state.service_status["RulesEngine"] = {"status": "down", "reason": str(e)}


def _init_ai_agent():
    """Initialize AI Agent if enabled."""
    try:
        agent_cfg = CONFIG.get("agent", {})
        if agent_cfg.get("enabled"):
            from agent import AegisAgent
            state.agent = AegisAgent()
            if state.agent.available:
                from agent_memory import SituationTracker
                state.situation_tracker = SituationTracker()
                state.situation_tracker.ensure_table()
                logger.info("AI Agent (Aegis Analyst) initialized")
            else:
                logger.warning("AI Agent enabled but client unavailable — check API key")
                state.service_status["Agent"] = {"status": "down", "reason": "Client init failed. Check api_key and provider."}
        else:
            state.service_status["Agent"] = {"status": "unavailable", "reason": "AI Agent disabled. Set agent.enabled: true in aegis6.yaml"}
    except ImportError:
        logger.info("AI Agent not available (pip install openai)")
        state.agent = None
        state.service_status["Agent"] = {"status": "unavailable", "reason": "pip install openai"}
    except Exception as e:
        logger.error(f"Agent init error: {e}")
        state.agent = None
        state.service_status["Agent"] = {"status": "down", "reason": str(e)}


def _init_engines():
    """Initialize all analysis engines (main orchestrator)."""
    _init_simple_engines()
    _init_multi_class_engines()
    _init_btrpa_bridge()
    _init_identity_engine()
    _init_channel_scheduler()
    _init_channel_analyzer()
    _init_zone_engine()
    _init_rules_engine()

    try:
        from database import load_all_engine_state
        load_all_engine_state()
    except Exception as e:
        logger.debug(f"Engine state restore: {e}")

    gw_macs = CONFIG.get("known_gateway_macs", [])
    if gw_macs:
        state.known_gateways = set(m.lower() for m in gw_macs)
        logger.info(f"Loaded {len(state.known_gateways)} known gateway MACs")

    _init_ai_agent()

    try:
        from notifications import dispatch_alert
        state._alert_callbacks.append(
            lambda atype, bssid, sev, details: dispatch_alert(atype, bssid, sev, details, CONFIG)
        )
        logger.info("Notification callbacks registered")
    except Exception as e:
        logger.warning(f"Notification system unavailable: {e}")


def _build_db_threads():
    """Build database writer and memory pruner threads."""
    global _RESTARTABLE
    thread_defs = []
    db_writer, db_err = _safe_import("database batch writer",
        lambda: __import__("database", fromlist=["db_batch_writer", "memory_pruner"]))
    if db_writer:
        thread_defs.append(("DBWriter", db_writer.db_batch_writer))
        thread_defs.append(("MemPruner", db_writer.memory_pruner))
        for thread_name, target_func in [("DBWriter", db_writer.db_batch_writer), ("MemPruner", db_writer.memory_pruner)]:
            func_name = getattr(target_func, '__name__', '')
            if func_name in _RESTARTABLE_TARGETS:
                _RESTARTABLE.add(thread_name)
    else:
        logger.warning(db_err)
        state.service_status["DBWriter"] = {"status": "down", "reason": db_err}
    return thread_defs


def _build_gps_threads(_setup_done):
    """Build GPS handler thread."""
    thread_defs = []
    gps_mod, gps_err = _safe_import("GPS handler",
        lambda: __import__("gps_handler", fromlist=["gps_poller"]))
    if gps_mod and not IS_WINDOWS and _setup_done:
        thread_defs.append(("GPS", gps_mod.gps_poller))
    elif IS_WINDOWS:
        state.service_status["GPS"] = {"status": "unavailable", "reason": "GPS serial not supported on Windows"}
    elif gps_err:
        logger.warning(gps_err)
        state.service_status["GPS"] = {"status": "down", "reason": gps_err}
    return thread_defs


def _build_wifi_threads(_setup_done):
    """Build WiFi sniffer and channel hopper threads (2.4/5GHz and 6GHz)."""
    thread_defs = []
    wifi_mod, wifi_err = _safe_import("WiFi handler",
        lambda: __import__("wifi_handler", fromlist=["channel_hopper", "wifi_sniffer"]))
    if wifi_mod and IS_ROOT and not IS_WINDOWS and _setup_done:
        thread_defs.append(("ChannelHop", wifi_mod.channel_hopper))
        thread_defs.append(("WiFiSniffer", wifi_mod.wifi_sniffer))
        if CONFIG.get("wifi_interface_6g"):
            try:
                from wifi_handler import channel_hopper_6g, wifi_sniffer_6g
                thread_defs.append(("ChannelHop6G", channel_hopper_6g))
                thread_defs.append(("WiFiSniffer6G", wifi_sniffer_6g))
                logger.info(f"Dual-interface: 6GHz on {CONFIG['wifi_interface_6g']}")
            except ImportError:
                logger.warning("6GHz handler functions not found")
    elif _setup_done:
        reason = wifi_err or ("Windows" if IS_WINDOWS else "Not root")
        logger.warning(f"WiFi sniffing unavailable: {reason}")
        state.service_status["WiFiSniffer"] = {"status": "unavailable", "reason": reason}
        state.service_status["ChannelHop"] = {"status": "unavailable", "reason": reason}
    return thread_defs


def _build_ble_threads(_setup_done):
    """Build BLE scanner thread."""
    thread_defs = []
    if CONFIG.get("ble_enabled", True) and not IS_WINDOWS and _setup_done:
        ble_mod, ble_err = _safe_import("BLE handler",
            lambda: __import__("ble_handler", fromlist=["ble_scanner"]))
        if ble_mod:
            thread_defs.append(("BLEScanner", ble_mod.ble_scanner))
        else:
            logger.warning(ble_err)
            state.service_status["BLEScanner"] = {"status": "down", "reason": ble_err}
    elif IS_WINDOWS:
        state.service_status["BLEScanner"] = {"status": "unavailable", "reason": "BLE scanning not supported on Windows"}
    return thread_defs


def _build_hunt_and_lifecycle_threads():
    """Build hunt mode and alert lifecycle threads."""
    global _RESTARTABLE
    thread_defs = []
    if state.hunt_mode:
        try:
            from hunt_mode import hunt_lost_checker
            thread_defs.append(("HuntLostChecker", hunt_lost_checker))
        except ImportError:
            pass
    if state.alert_lifecycle:
        try:
            from alert_lifecycle import lifecycle_timeout_checker
            thread_defs.append(("LifecycleTimeout", lifecycle_timeout_checker))
            func_name = getattr(lifecycle_timeout_checker, '__name__', '')
            if func_name in _RESTARTABLE_TARGETS:
                _RESTARTABLE.add("LifecycleTimeout")
        except ImportError:
            pass
    return thread_defs


def _build_thread_defs():
    """Build the list of (name, target) pairs for all background threads."""
    thread_defs = []
    _setup_done = CONFIG.get("setup_complete", False)

    if not _setup_done:
        logger.info("First-run setup pending — hardware services deferred until setup completes")
        logger.info("  Open the dashboard to complete first-run setup")
        for svc in ("GPS", "WiFiSniffer", "ChannelHop", "BLEScanner"):
            state.service_status[svc] = {"status": "waiting", "reason": "Waiting for first-run setup"}

def _build_engine_threads():
    """Build all engine-specific analysis threads (identity, cross-protocol, probe intel, BLE, autoencoder, adversarial, deauth, rules)."""
    global _RESTARTABLE
    thread_defs = []

    if state.identity_engine:
        def _identity_saver():
            """Periodically save identities to DB and prune stale ones."""
            from identity import IdentityStore
            store = IdentityStore()
            while not state.shutdown.is_set():
                state.shutdown.wait(60)
                if state.shutdown.is_set():
                    break
                try:
                    if state.identity_engine:
                        store.save_all(state.identity_engine)
                        state.identity_engine.prune()
                except Exception as e:
                    logger.debug(f"Identity save error: {e}")
        thread_defs.append(("IdentitySaver", _identity_saver))

    if state.cross_protocol_engine:
        def _cross_protocol_loop():
            """Periodic cross-protocol analysis and anomaly detection."""
            while not state.shutdown.is_set():
                state.shutdown.wait(15)
                if state.shutdown.is_set():
                    break
                try:
                    from pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    new_links = state.cross_protocol_engine.analyze()
                    for link in new_links:
                        logger.debug(f"[CrossProtocol] New link: {link.wifi_mac} ↔ {link.ble_mac} (conf={link.confidence:.2f})")
                    anomalies = state.cross_protocol_engine.detect_anomalies(state)
                    for anom in anomalies:
                        state.emit_alert(anom["anomaly_type"], anom.get("bssid", ""), anom.get("severity", "MEDIUM"), anom.get("details", ""))
                except Exception as e:
                    logger.debug(f"Cross-protocol analysis error: {e}")
        thread_defs.append(("CrossProtocol", _cross_protocol_loop))

    if state.probe_intel_engine:
        def _probe_intel_loop():
            """Periodic probe intelligence analysis."""
            while not state.shutdown.is_set():
                state.shutdown.wait(30)
                if state.shutdown.is_set():
                    break
                try:
                    from pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    findings = state.probe_intel_engine.analyze()
                    for f in findings:
                        ftype = f.get("type", "")
                        if ftype == "MAC_ROTATION_DETECTED":
                            state.emit_alert("MAC_ROTATION", f.get("new_mac", ""), "MEDIUM", f.get("details", ""))
                        elif ftype == "PROBE_BEHAVIOR_CHANGE":
                            state.emit_alert("PROBE_ANOMALY", f.get("mac", ""), f.get("severity", "MEDIUM"), f.get("details", ""))
                except Exception as e:
                    logger.debug(f"Probe intel analysis error: {e}")
        thread_defs.append(("ProbeIntel", _probe_intel_loop))

    if state.ble_cluster_engine:
        def _ble_cluster_loop():
            """Periodic BLE identity clustering analysis."""
            while not state.shutdown.is_set():
                state.shutdown.wait(10)
                if state.shutdown.is_set():
                    break
                try:
                    from pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    events = state.ble_cluster_engine.analyze()
                    for evt in events:
                        if evt.get("type") == "BLE_MAC_ROTATION":
                            state.emit_alert("BLE_MAC_ROTATION", evt.get("new_mac", ""), "LOW", evt.get("details", "BLE MAC rotation detected"))
                except Exception as e:
                    logger.debug(f"BLE cluster analysis error: {e}")
        thread_defs.append(("BLECluster", _ble_cluster_loop))

    if state.autoencoder_engine:
        def _autoencoder_loop():
            """Periodic autoencoder anomaly checks."""
            while not state.shutdown.is_set():
                state.shutdown.wait(30)
                if state.shutdown.is_set():
                    break
                try:
                    from pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    if state.learning_mode:
                        state.autoencoder_engine.collect_sample()
                    else:
                        result = state.autoencoder_engine.check()
                        if result:
                            logger.warning(f"[Autoencoder] Anomaly: error={result['error']:.4f} ({result['ratio']:.1f}x threshold)")
                except Exception as e:
                    logger.debug(f"Autoencoder error: {e}")
        thread_defs.append(("Autoencoder", _autoencoder_loop))

    if state.adversarial_detector:
        def _adversarial_loop():
            """Periodic adversarial presence analysis."""
            while not state.shutdown.is_set():
                state.shutdown.wait(15)
                if state.shutdown.is_set():
                    break
                try:
                    from pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    detections = state.adversarial_detector.analyze()
                    for d in detections:
                        logger.warning(f"[Adversarial] Detection: {d['mac']} score={d['score']}")
                    state.adversarial_detector.prune()
                except Exception as e:
                    logger.debug(f"Adversarial detection error: {e}")
        thread_defs.append(("AdversarialDetect", _adversarial_loop))

    if state.deauth_baseline:
        def _deauth_baseline_loop():
            """Periodic deauth baseline recomputation."""
            while not state.shutdown.is_set():
                state.shutdown.wait(60)
                if state.shutdown.is_set():
                    break
                try:
                    from pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    state.deauth_baseline.compute_baselines()
                    with state.lock:
                        sources = list(state.deauth_source_tracker.keys())
                    for src in sources[:50]:
                        state.deauth_baseline.check_anomaly(src)
                        state.deauth_baseline.check_reason_code_anomaly(src)
                except Exception as e:
                    logger.debug(f"Deauth baseline error: {e}")
        thread_defs.append(("DeauthBaseline", _deauth_baseline_loop))

    if state.rules_engine:
        thread_defs.append(("RulesEngine", state.rules_engine.evaluation_loop))
        func_name = getattr(state.rules_engine.evaluation_loop, '__name__', '')
        if func_name in _RESTARTABLE_TARGETS:
            _RESTARTABLE.add("RulesEngine")

    # Phase 1C: Clock skew fingerprinting — precomputes skew cache + device swap detection
    try:
        from clock_skew import clock_skew_loop
        thread_defs.append(("ClockSkew", clock_skew_loop))
    except ImportError:
        logger.warning("Clock skew module not available")

    return thread_defs


def _build_utility_threads():
    """Build utility threads (engine state saver, AI agent reviewer)."""
    thread_defs = []

    def _engine_state_saver():
        """Periodically save engine states to DB."""
        from database import save_all_engine_state
        while not state.shutdown.is_set():
            state.shutdown.wait(300)
            if state.shutdown.is_set():
                break
            try:
                save_all_engine_state()
            except Exception as e:
                logger.debug(f"Engine state save error: {e}")
    thread_defs.append(("EngineStateSaver", _engine_state_saver))

    if getattr(state, 'agent', None) and state.agent.available:
        agent_cfg = CONFIG.get("agent", {})
        if agent_cfg.get("auto_review"):
            try:
                from agent import agent_reviewer
                thread_defs.append(("AgentReviewer", agent_reviewer))
            except ImportError:
                logger.warning("Agent reviewer import failed")

    return thread_defs


def _build_thread_defs():
    """Build the list of (name, target) pairs for all background threads."""
    thread_defs = []
    _setup_done = CONFIG.get("setup_complete", False)

    if not _setup_done:
        logger.info("First-run setup pending — hardware services deferred until setup completes")
        logger.info("  Open the dashboard to complete first-run setup")
        for svc in ("GPS", "WiFiSniffer", "ChannelHop", "BLEScanner"):
            state.service_status[svc] = {"status": "waiting", "reason": "Waiting for first-run setup"}

    thread_defs.extend(_build_db_threads())
    thread_defs.extend(_build_gps_threads(_setup_done))
    thread_defs.extend(_build_wifi_threads(_setup_done))
    thread_defs.extend(_build_ble_threads(_setup_done))
    thread_defs.extend(_build_hunt_and_lifecycle_threads())
    thread_defs.extend(_build_engine_threads())
    thread_defs.extend(_build_utility_threads())

    return thread_defs


def _launch_threads(thread_defs):
    """Launch all background threads from thread_defs plus discovery scan and monitor."""
    # ── Launch threads ───────────────────────────────────────────
    for name, target in thread_defs:
        wrapped = _safe_thread_target(name, target)
        t = threading.Thread(target=wrapped, daemon=True, name=name)
        t.start()
        _tracked_threads.append((name, t, target))
        logger.info(f"  ▸ {name}")

    # ── Discovery scan thread (#6) ───────────────────────────────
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
        state.service_status["DiscoveryScan"] = {
            "status": "unavailable",
            "reason": f"Discovery scan unavailable: {reason}",
        }

    # ── Start thread monitor ─────────────────────────────────────
    mon = threading.Thread(target=_thread_monitor, daemon=True, name="ThreadMonitor")
    mon.start()


def _run_web_server_and_wait():
    """Print status summary, launch web server, wait for shutdown signal, and cleanup."""
    # ── Print service status summary ─────────────────────────────
    _print_status_summary()

    # ── Launch web server (ALWAYS — this is the dashboard) ───────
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

    # Main thread waits for shutdown signal
    try:
        while not state.shutdown.is_set():
            state.shutdown.wait(timeout=1.0)
    except KeyboardInterrupt:
        state.shutdown.set()

    # Stop btrpa live scanner if running
    bridge = getattr(state, 'btrpa_bridge', None)
    if bridge and hasattr(bridge, 'live_scanner') and bridge.live_scanner.running:
        logger.info("Stopping btrpa live scanner...")
        bridge.stop_live_scanner()

    # ── Graceful shutdown ────────────────────────────────────────
    logger.info("Shutting down...")
    stop_web_server()
    logger.info("Waiting for threads to flush...")
    time.sleep(2)
    logger.info("Aegis-6 stopped.")


# ══════════════════════════════════════════════════════════════════
#  Main
# ══════════════════════════════════════════════════════════════════

def main():
    """Main entry point: orchestrates platform init, engine init, thread launch, and web server."""
    _init_platform()
    _init_database_and_oui()
    _init_engines()
    thread_defs = _build_thread_defs()
    _launch_threads(thread_defs)
    _run_web_server_and_wait()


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


if __name__ == "__main__":
    main()