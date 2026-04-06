"""Aegis-6 engine initialization (database, OUI, all 39 detection engines)."""

import logging
import os
import threading

from config import CONFIG, typed_config
from state import state

logger = logging.getLogger("aegis6.engine_init")


# ══════════════════════════════════════════════════════════════════
#  Database & OUI
# ══════════════════════════════════════════════════════════════════

def init_database():
    """Initialize DuckDB database."""
    from database import init_db
    init_db()


def init_oui():
    """Load OUI vendor database, downloading if missing."""
    tc = typed_config()
    oui_path = tc.storage.oui_path
    if not os.path.exists(oui_path):
        logger.info("OUI database not found — downloading from IEEE...")
        try:
            from system_control import download_oui_database
            success, msg = download_oui_database()
            if success:
                logger.debug(f"OUI database downloaded: {msg}")
            else:
                logger.warning(f"OUI download failed: {msg}")
        except Exception as e:
            logger.warning(f"OUI auto-download failed: {e}")
    if not state.oui_db:
        from oui import load_oui_database
        load_oui_database()


def init_database_and_oui():
    """Initialize database, OUI, required directories, and hardware status."""
    tc = typed_config()
    try:
        init_database()
        state.set_service_status("Database", {"status": "running", "reason": ""})
    except Exception as e:
        logger.error(f"Database init failed: {e}")
        state.set_service_status("Database", {"status": "down", "reason": str(e)})

    try:
        init_oui()
    except Exception as e:
        logger.warning(f"OUI database load failed (vendor names unavailable): {e}")

    for d in [tc.storage.pcap_dir,
              CONFIG.get("missions_dir", "missions"),
              CONFIG.get("reports_dir", "reports"),
              CONFIG.get("baseline_dir", "baselines")]:
        os.makedirs(d, exist_ok=True)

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
        state.set_service_status("Hardware", {"status": "degraded", "reason": str(e)})


# ══════════════════════════════════════════════════════════════════
#  Generic engine initializer
# ══════════════════════════════════════════════════════════════════

def _init_engine(import_path, class_name, state_attr, service_name, post_init=None):
    """Generic single-class engine initializer.

    Args: import_path (module), class_name, state_attr, service_name, post_init(optional).
    """
    try:
        mod = __import__(import_path, fromlist=[class_name])
        cls = getattr(mod, class_name)
        instance = cls()
        setattr(state, state_attr, instance)
        if post_init:
            post_init(instance)
        logger.debug(f"{service_name} initialized")
        state.set_service_status(service_name, {"status": "running", "reason": ""})
    except ImportError:
        logger.warning(f"{service_name} not available (missing module)")
        setattr(state, state_attr, None)
        state.set_service_status(service_name, {"status": "unavailable", "reason": "Module not found"})
    except Exception as e:
        logger.warning(f"{service_name} unavailable: {e}")
        setattr(state, state_attr, None)
        state.set_service_status(service_name, {"status": "down", "reason": str(e)})


# ══════════════════════════════════════════════════════════════════
#  Unified Engine Manifest (39 engines)
# ══════════════════════════════════════════════════════════════════

ENGINE_MANIFEST = [
    ("engines.correlation",       "CorrelationEngine",    "correlation_engine",    "Correlation",       None),
    ("engines.behavioral",        "BehavioralEngine",     "behavioral_engine",    "BehavioralEngine",  None),
    ("alerts.lifecycle",           "AlertLifecycleManager","alert_lifecycle",       "AlertLifecycle",    None),
    ("engines.hunt_mode",         "HuntModeEngine",       "hunt_mode",             "HuntMode",          None),
    ("engines.cross_protocol",    "CrossProtocolEngine",  "cross_protocol_engine", "CrossProtocol",     None),
    ("engines.probe_intel",       "ProbeIntelEngine",     "probe_intel_engine",    "ProbeIntel",        None),
    ("engines.ble_cluster",       "BLEClusterEngine",     "ble_cluster_engine",    "BLECluster",        None),
    ("engines.adversarial_detect","AdversarialDetector",  "adversarial_detector",  "AdversarialDetect", None),
    ("engines.attack_chains",     "AttackChainEngine",    "attack_chain_engine",   "AttackChains",
     lambda inst: logger.debug(f"Attack chain engine: {len(inst.templates)} templates")),
    ("engines.autoencoder",       "AutoencoderEngine",    "autoencoder_engine",    "Autoencoder",
     lambda inst: state.set_service_status("Autoencoder", {"status": "idle", "reason": "Waiting for baseline data"})),
    ("engines.channel_analysis",  "ChannelAnalyzer",      "channel_analyzer",      "ChannelAnalyzer",
     lambda inst: inst.learn_expected_from_baseline()),
    ("engines.credential_leak",   "CredentialLeakEngine", "credential_leak_engine","CredentialLeak",
     lambda inst: inst.start()),
]

_CORE_ENGINE_ATTRS = {"correlation_engine", "rules_engine"}


def _init_manifest_engines():
    """Initialize all manifest engines."""
    for entry in ENGINE_MANIFEST:
        _init_engine(*entry)


# ══════════════════════════════════════════════════════════════════
#  Custom init engines (multi-class, conditional, persistent)
# ══════════════════════════════════════════════════════════════════

def _init_burst_detector():
    """Initialize burst detector (second class from correlation module)."""
    try:
        from engines.correlation import DistributedBurstDetector
        state.burst_detector = DistributedBurstDetector()
        logger.debug("Burst detector initialized")
    except Exception as e:
        logger.warning(f"Burst detector unavailable: {e}")
        state.burst_detector = None


def _init_rsn_deauth():
    """Initialize RSN comparison + deauth baseline."""
    try:
        from engines.rsn_compare import RSNCompareEngine, DeauthBaseline
        state.rsn_compare_engine = RSNCompareEngine()
        state.deauth_baseline = DeauthBaseline()
        logger.debug("RSN comparison + deauth baseline engines initialized")
        state.set_service_status("RSNCompare", {"status": "running", "reason": ""})
    except Exception as e:
        logger.warning(f"RSN/deauth engines unavailable: {e}")
        state.rsn_compare_engine = None
        state.deauth_baseline = None
        state.set_service_status("RSNCompare", {"status": "down", "reason": str(e)})


def _init_btrpa_bridge():
    """Initialize btrpa-scan bridge for BLE RPA resolution."""
    try:
        from engines.btrpa_bridge import BtrpaBridge
        bridge = BtrpaBridge()
        state.btrpa_bridge = bridge
        irk_count = len(bridge.irks)
        if irk_count:
            logger.debug(f"btrpa-scan bridge: {irk_count} IRKs loaded")
        else:
            logger.debug("btrpa-scan bridge ready (no IRKs yet)")
        script = bridge.live_scanner._find_script()
        # Diagnostic: log what we searched
        from engines.btrpa_bridge import _get_search_paths
        search_paths = _get_search_paths()
        import shutil
        which_result = shutil.which("btrpa-scan")
        logger.info(f"btrpa-scan search: available={bridge.available}, script={script}, "
                    f"which={which_result}, paths={search_paths}")
        if script:
            state.set_service_status("btrpa-scan", {"status": "running", "reason": f"{irk_count} IRKs loaded"})
        elif bridge.available:
            state.set_service_status("btrpa-scan", {
                "status": "running",
                "reason": f"IRK engine ready ({irk_count} IRKs) — live scanner not found",
            })
            logger.debug("btrpa-scan IRK engine loaded but live scanner script not found")
        else:
            logger.info(f"btrpa-scan not found in: {search_paths}, which={which_result}")
            state.set_service_status("btrpa-scan", {
                "status": "unavailable",
                "reason": "Not installed. Provides BLE radar/map, RPA resolution, and proximity alerts.",
                "install_hint": "git clone https://github.com/HackingDave/btrpa-scan.git && "
                               "pip install --break-system-packages -r btrpa-scan/requirements.txt",
                "install_url": "https://github.com/HackingDave/btrpa-scan",
            })
    except ImportError:
        logger.warning("btrpa_bridge module not found — RPA features disabled")
        state.btrpa_bridge = None
        state.set_service_status("btrpa-scan", {"status": "unavailable", "reason": "engines.btrpa_bridge.py missing"})
    except Exception as e:
        logger.error(f"btrpa-scan bridge init error: {e}")
        state.btrpa_bridge = None
        state.set_service_status("btrpa-scan", {"status": "down", "reason": str(e)})


def _init_identity_engine():
    """Initialize device identity engine with persistence."""
    try:
        from engines.identity import IdentityEngine, IdentityStore
        state.identity_engine = IdentityEngine()
        store = IdentityStore()
        persisted = store.load_all()
        if persisted:
            state.identity_engine.load_from_store(persisted)
            logger.debug(f"Identity engine: {len(persisted)} identities restored")
        else:
            logger.debug("Identity engine initialized (no persisted identities)")
        state.set_service_status("IdentityEngine", {"status": "running", "reason": ""})
    except Exception as e:
        logger.warning(f"Identity engine unavailable: {e}")
        state.identity_engine = None
        state.set_service_status("IdentityEngine", {"status": "down", "reason": str(e)})


def _init_channel_scheduler():
    """Initialize channel scheduler (MAB-based if enabled)."""
    tc = typed_config()
    if tc.scan.mab_enabled:
        try:
            from engines.channel_scheduler import ChannelScheduler
            from analysis import CHANNELS_2G, CHANNELS_5GHZ, CHANNELS_6GHZ
            all_channels = CHANNELS_2G + CHANNELS_5GHZ + CHANNELS_6GHZ
            state.channel_scheduler = ChannelScheduler(
                channels=all_channels,
                exploration_weight=tc.scan.mab_exploration_weight,
            )
            logger.debug(f"Channel scheduler (UCB1): {len(all_channels)} channels, "
                        f"exploration_weight={tc.scan.mab_exploration_weight}")
            state.set_service_status("ChannelScheduler", {"status": "running", "reason": ""})
        except Exception as e:
            logger.warning(f"Channel scheduler unavailable: {e}")
            state.channel_scheduler = None
            state.set_service_status("ChannelScheduler", {"status": "down", "reason": str(e)})


def _init_monitored_networks():
    """Load monitored/expected-state network definitions."""
    try:
        from monitored_networks import load_networks
        load_networks()
    except Exception as e:
        logger.warning(f"Monitored networks load failed: {e}")


def _init_zone_engine():
    """Initialize zone estimation engine."""
    try:
        from engines.zone_engine import ZoneEngine, Geofence, Zone
        state.zone_engine = ZoneEngine()
        if CONFIG.get("zone_suppress_distant", True):
            state.zone_engine.add_geofence(Geofence(
                fence_id="auto-distant-suppress",
                name="Distant Device Suppression",
                zone=Zone.DISTANT,
                policy="suppress",
            ))
        logger.debug("Zone estimation engine initialized")
        state.set_service_status("ZoneEngine", {"status": "running", "reason": ""})
    except Exception as e:
        logger.warning(f"Zone engine unavailable: {e}")
        state.zone_engine = None
        state.set_service_status("ZoneEngine", {"status": "down", "reason": str(e)})


def _init_rules_engine():
    """Initialize rules engine."""
    try:
        from engines.rules_engine import RulesEngine
        state.rules_engine = RulesEngine()
        logger.debug(f"Rules engine: {len(state.rules_engine.rules)} rules loaded")
    except Exception as e:
        logger.warning(f"Rules engine unavailable: {e}")
        state.set_service_status("RulesEngine", {"status": "down", "reason": str(e)})


def _init_gap_analysis_engines():
    """Initialize module-level singletons that depend on database.

    These are not in ENGINE_MANIFEST because they use singleton pattern.
    Calling in dependency order: audit_log → privacy → detection_metrics →
    coverage → spectrum → pcap_indexer → auto_quarantine → pcap_replay →
    alert_dedup → alert_escalation → alert_records.
    """
    gap_singletons = [
        ("engines.audit_log", "audit_log", True),
        ("engines.privacy", "privacy_manager", False),
        ("engines.detection_metrics", "detection_metrics", False),
        ("engines.coverage_analysis", "coverage_analyzer", False),
        ("engines.spectrum_anomaly", "spectrum_analyzer", False),
        ("engines.pcap_indexer", "pcap_indexer", False),
        ("engines.auto_quarantine", "quarantine", False),
        ("engines.pcap_replay", "replay_engine", False),
        ("alerts.dedup", "alert_dedup", False),
        ("alerts.escalation", "alert_escalator", False),
        ("alerts.records", "alert_records", True),
    ]
    for module, attr, needs_table in gap_singletons:
        try:
            mod = __import__(module, fromlist=[attr])
            inst = getattr(mod, attr)
            if needs_table:
                inst.ensure_table()
            logger.debug(f"{attr} initialized (gap singleton)")
        except Exception as e:
            logger.warning(f"{attr} (gap singleton) init failed: {e}")


def _init_ai_agent():
    """Initialize AI Agent if enabled."""
    tc = typed_config()
    try:
        if tc.agent.enabled:
            from agent import AegisAgent
            state.agent = AegisAgent()
            if state.agent.available:
                from agent_memory import SituationTracker
                state.situation_tracker = SituationTracker()
                state.situation_tracker.ensure_table()
                logger.debug("AI Agent (Aegis Analyst) initialized")
            else:
                logger.warning("AI Agent enabled but client unavailable — check API key")
                state.set_service_status("Agent", {"status": "down", "reason": "Client init failed. Check api_key and provider."})
        else:
            state.set_service_status("Agent", {"status": "unavailable", "reason": "AI Agent disabled in config"})
    except ImportError:
        logger.debug("AI Agent not available (pip install openai)")
        state.agent = None
        state.set_service_status("Agent", {"status": "unavailable", "reason": "pip install openai"})
    except Exception as e:
        logger.error(f"Agent init error: {e}")
        state.agent = None
        state.set_service_status("Agent", {"status": "down", "reason": str(e)})


# ══════════════════════════════════════════════════════════════════
#  Public orchestrators
# ══════════════════════════════════════════════════════════════════

def init_all_engines():
    """Initialize all 39 analysis engines (main startup orchestrator)."""
    tc = typed_config()
    try:
        from config import resolve_thresholds
        baseline = getattr(state, 'active_baseline', None)
        provenance = resolve_thresholds(baseline)
        env = tc.setup.environment
        adjusted = sum(1 for s in provenance.values() if s != "default")
        logger.debug(f"Threshold resolution: env={env}, "
                     f"baseline={'active' if baseline else 'none'}, "
                     f"{adjusted} thresholds adjusted")
        from config import DEFAULTS
        from engines.threshold_resolver import log_resolution_snapshot, compute_baseline_context
        ctx = compute_baseline_context(baseline)
        log_resolution_snapshot(CONFIG, DEFAULTS, env, ctx, trigger="startup")
    except Exception as e:
        logger.warning(f"Threshold resolution at startup failed: {e}")

    _init_manifest_engines()
    _init_burst_detector()
    _init_rsn_deauth()
    _init_btrpa_bridge()
    _init_identity_engine()
    _init_channel_scheduler()
    _init_monitored_networks()
    _init_zone_engine()
    _init_rules_engine()

    try:
        from database import load_all_engine_state
        load_all_engine_state()
    except Exception as e:
        logger.debug(f"Engine state restore: {e}")

    _init_gap_analysis_engines()

    try:
        from engines.audit_log import audit_log
        running = sum(1 for attr in [state.correlation_engine, state.behavioral_engine,
                                      state.alert_lifecycle, state.hunt_mode, state.cross_protocol_engine,
                                      state.probe_intel_engine, state.ble_cluster_engine, state.adversarial_detector,
                                      state.attack_chain_engine, state.autoencoder_engine, state.channel_analyzer,
                                      state.credential_leak_engine] if attr is not None)
        audit_log.log("SYSTEM", "ENGINE_STARTUP", details=f"{running}/12 engines running")
    except Exception as e:
        logger.warning(f"Audit log write failed: {e}")

    gw_macs = CONFIG.get("known_gateway_macs", [])
    if gw_macs:
        state.known_gateways = set(m.lower() for m in gw_macs)
        logger.debug(f"Loaded {len(state.known_gateways)} known gateway MACs")

    _init_ai_agent()

    try:
        from notifications import dispatch_alert
        state._alert_callbacks.append(
            lambda atype, bssid, sev, details: dispatch_alert(atype, bssid, sev, details, CONFIG)
        )
        logger.debug("Notification callbacks registered")
    except Exception as e:
        logger.warning(f"Notification system unavailable: {e}")

    try:
        from engines.pcap_on_alert import alert_pcap
        if alert_pcap.enabled:
            state._alert_callbacks.append(alert_pcap.on_alert)
            logger.debug("Alert PCAP capture registered")
    except Exception as e:
        logger.warning(f"Alert PCAP unavailable: {e}")

    running = sum(1 for v in state.service_status.values() if v.get("status") == "running")
    total = len(state.service_status)
    logger.info(f"Engines: {running}/{total} running (use --debug for details)")


def init_core_engines():
    """Initialize minimum engines for packet processing (correlation, rules, burst).

    Safe to call multiple times — skips already-initialized engines.
    Does NOT start background threads.
    """
    for entry in ENGINE_MANIFEST:
        state_attr = entry[2]
        if state_attr in _CORE_ENGINE_ATTRS and not getattr(state, state_attr, None):
            _init_engine(*entry)

    if not getattr(state, "burst_detector", None):
        _init_burst_detector()

    if not getattr(state, "rules_engine", None):
        _init_rules_engine()


def start_rules_engine_thread():
    """Start rules engine evaluation loop in daemon thread.

    Returns thread object or None if rules engine not initialized.
    """
    if state.rules_engine and hasattr(state.rules_engine, "evaluation_loop"):
        t = threading.Thread(
            target=state.rules_engine.evaluation_loop,
            daemon=True, name="RulesEngine",
        )
        t.start()
        return t
    return None


def init_replay_environment():
    """Setup for PCAP replay and simulation: database, OUI, core engines, rules thread.

    Does NOT touch hardware or GPS.
    """
    try:
        init_database()
    except Exception as e:
        logger.warning(f"DB init skipped: {e}")

    try:
        init_oui()
    except Exception as e:
        logger.warning(f"OUI init skipped in replay environment: {e}")

    init_core_engines()
    start_rules_engine_thread()

    with state.lock:
        state._sensor.monitor_mode_active = True
