"""
Aegis-6 Shared Engine Initialization

Single source of truth for initializing analysis engines, database, and OUI.
Used by main.py (full startup), pcap_replay.py, and tests/sim.py.
"""

import logging
import os
import threading

from config import CONFIG, typed_config
from state import state

logger = logging.getLogger("aegis6.engine_init")


# ══════════════════════════════════════════════════════════════════
#  IMPORT DEPENDENCY GRAPH
# ══════════════════════════════════════════════════════════════════
#
# To avoid circular import issues, imports are deferred and lazy-loaded:
#
# Core Stack (safe to import at module-level):
#   config → (no internal deps)
#   state → config, models
#   models → (no internal deps except dataclasses)
#
# Lazy-loaded modules (imported inside functions to avoid cycles):
#   database → deferred to init_database() [imports state]
#   oui → deferred to init_oui() [imports state]
#   system_control → deferred to init_database_and_oui() [imports hardware_detect]
#   hardware_detect → (minimal internal deps)
#   handlers/* → imported by thread_defs, depend on state
#   engines/* → imported by init_all_engines(), depend on state
#
# Key Pattern: Handlers and engines import state but never import from
# each other directly. state acts as the single source of truth for
# shared mutable state and inter-module communication.
#
# If an engine or handler needs to call another module's function,
# use lazy import or access via state attributes, never module-level imports.


# ══════════════════════════════════════════════════════════════════
#  Database & OUI
# ══════════════════════════════════════════════════════════════════

def init_database():
    """Initialize the DuckDB database."""
    from database import init_db
    init_db()


def init_oui():
    """Load OUI vendor database into state.oui_db, downloading if missing."""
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
#  Unified Engine Manifest
# ══════════════════════════════════════════════════════════════════
#
# Every analysis engine is declared here.  init_all_engines() walks
# this list once; init_core_engines() picks out the subset it needs.
#
# Each entry is (module, class_name, state_attr, service_name, post_init).
# post_init is an optional callable(instance) run after successful init.
# Entries tagged "core" in _CORE_ENGINE_ATTRS are also initialized by
# init_core_engines() for lightweight startup (pcap replay, tests).
#
# INITIALIZATION DEPENDENCY GRAPH
# ════════════════════════════════════════════════════════════════════════
#
# Initialization happens in phases to respect dependencies:
#
#   Phase 0: Database & OUI (init_database_and_oui)
#     └─ Creates DuckDB connection, OUI vendor database
#
#   Phase 1: Manifest Engines (single-class, table-driven)
#     ├─ Correlation/Burst Detection (lowest latency detections)
#     ├─ RSN/Deauth Analysis (frame-level anomalies)
#     ├─ Behavioral Analysis (multi-packet patterns)
#     ├─ Attack Chains (correlation of multi-stage attacks)
#     ├─ Hunt Mode (manual threat investigation)
#     ├─ Cross-Protocol (BLE/WiFi correlation)
#     ├─ Probe Intelligence (client behavior analysis)
#     ├─ BLE Cluster Detection (physical device clustering)
#     ├─ Adversarial Detection (evasion technique detection)
#     ├─ Autoencoder (unsupervised anomaly learning)
#     ├─ Channel Analysis (RF health monitoring)
#     ├─ Alert Lifecycle (alert state machine)
#     └─ Credential Leak Detection (post-compromises)
#
#   Phase 2: Custom-Init Engines (multi-class, conditional, persistent)
#     ├─ Burst Detector (second class from correlation module)
#     ├─ RSN Compare + Deauth Baseline (two-class single-module pattern)
#     ├─ btrpa-scan Bridge (optional: BLE RPA resolution, depends on install)
#     ├─ Identity Engine (device identity persistence, optional)
#     ├─ Channel Scheduler (MAB-based if enabled in config)
#     ├─ Monitored Networks (network configuration loader)
#     ├─ Zone Engine (geofence-based alert suppression)
#     ├─ Rules Engine (detection rules evaluation)
#     ├─ Engine State Restore (load persisted detector state from DB)
#     ├─ Audit Log (tamper-evident logging, ensure_table())
#     └─ Gap-filling Singletons (module-level singletons initialized below)
#
#   Phase 3: Post-engine Setup
#     ├─ Notification System (alert dispatch callbacks)
#     ├─ Alert PCAP Capture (on-alert packet recording)
#     ├─ AI Agent (optional: Claude analyst)
#     └─ Known Gateway MAC loading (suppression list)
#
# REQUIRED vs OPTIONAL ENGINES
# ════════════════════════════════════════════════════════════════════════
#
# REQUIRED (initialization failure degrades to unavailable, not crash):
#   • Correlation Engine — core packet-to-alert pipeline
#   • Rules Engine — detection rules (fall back to hardcoded baseline)
#   • Database — persistent storage (if fails, all persistence gone)
#
# OPTIONAL (missing modules or import errors don't crash startup):
#   • Hunt Mode — manual investigation (disable without impact)
#   • Behavioral Analysis — pattern detection (use rules as fallback)
#   • Identity Engine — device identity (track without names)
#   • btrpa-scan Bridge — BLE RPA resolution (use generic BLE only)
#   • Channel Scheduler — MAB optimization (random channel scan fallback)
#   • AI Agent — Claude analyst (use manual investigation only)
#   • Autoencoder — unsupervised learning (use supervised only)
#   • Adversarial Detector — evasion detection (focus on known attacks)
#
# INITIALIZATION FAILURE MODES
# ════════════════════════════════════════════════════════════════════════
#
# If an engine fails to initialize:
#   1. Exception is caught in _init_engine() or custom _init_*()
#   2. state_attr is set to None (safe for getattr() checks)
#   3. Service status recorded (visible in /api/status)
#   4. Logging: WARNING if optional, ERROR if required
#   5. Startup continues (not fatal unless it's the database)
#
# Packet handling checks: if state.correlation_engine is None, packet
# is dropped and error logged (graceful degradation).
#
# Example: if ProbeIntel fails to load, packets flow normally through
# Correlation → Rules → Alert, but no client behavior analysis.
#
# WHY INITIALIZATION ORDER MATTERS
# ════════════════════════════════════════════════════════════════════════
#
# 1. Database-first: All engines expect DB connection via get_write_connection()
# 2. Manifest-first: Simple engines with no dependencies
# 3. Custom-second: Complex engines that use manifest engines as inputs
#     e.g., Autoencoder reads Correlation engine state
# 4. Agent-last: AI agent should see final system state
# 5. Persistent state restore (after all engines init)
#     allows individual engine state files to reference other engines
#
# ADDING NEW ENGINES
# ════════════════════════════════════════════════════════════════════════
#
# Option A: Single-class engine (simplest)
#   1. Add entry to ENGINE_MANIFEST with (module, class, state_attr, service_name, None)
#   2. _init_engine() handles the rest
#
# Option B: Multi-class or conditional engine
#   1. Write _init_custom_name() function
#   2. Call it from init_all_engines() after manifest
#   3. Handle ImportError (optional engine) or raise (required)
#
# Option C: Engine requires post-init setup
#   1. Pass post_init=lambda inst: inst.setup() to manifest entry, OR
#   2. Write custom function that calls setup methods manually
#

ENGINE_MANIFEST = [
    # ── Simple single-class engines ──────────────────────────────
    # import_path must be fully-qualified (engines.X), not bare module names
    ("engines.correlation",       "CorrelationEngine",    "correlation_engine",    "Correlation",       None),
    ("engines.behavioral",        "BehavioralEngine",     "behavioral_engine",    "BehavioralEngine",  None),
    ("engines.alert_lifecycle",   "AlertLifecycleManager","alert_lifecycle",       "AlertLifecycle",    None),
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

# state_attrs that init_core_engines() will initialize (lightweight mode)
_CORE_ENGINE_ATTRS = {"correlation_engine", "rules_engine"}


def _init_manifest_engines():
    """Walk ENGINE_MANIFEST once, initializing every declared engine."""
    for entry in ENGINE_MANIFEST:
        _init_engine(*entry)


# ══════════════════════════════════════════════════════════════════
#  Engines with custom init logic (not table-drivable)
# ══════════════════════════════════════════════════════════════════

def _init_burst_detector():
    """Initialize distributed burst detector (second class from correlation module)."""
    try:
        from engines.correlation import DistributedBurstDetector
        state.burst_detector = DistributedBurstDetector()
        logger.debug("Burst detector initialized")
    except Exception as e:
        logger.warning(f"Burst detector unavailable: {e}")
        state.burst_detector = None


def _init_rsn_deauth():
    """Initialize RSN comparison + deauth baseline (two classes, one module)."""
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
        state.set_service_status("btrpa-scan", {"status": "running", "reason": f"{irk_count} IRKs loaded"})
        if not bridge.live_scanner._find_script():
            logger.debug("btrpa-scan not installed — IRK management works, live scanner/GUI unavailable. "
                        "Install for enhanced BLE: git clone https://github.com/HackingDave/btrpa-scan.git")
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
        state.set_service_status("btrpa-scan", {"status": "unavailable", "reason": "engines.btrpa_bridge.py missing from project"})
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
    """Initialize channel scheduler (MAB-based)."""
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
    """Initialize module-level singletons that are not in ENGINE_MANIFEST.

    These engines have module-level singleton instances for import convenience
    but require database setup (which happens in init_database_and_oui()).
    This function ensures their setup methods are called in dependency order.

    SINGLETON INSTANCES (module-level):
      • engines.audit_log.audit_log (AuditLog) — tamper-evident logging
      • engines.privacy.privacy_manager (PrivacyManager) — data retention
      • engines.coverage_analysis.coverage_analyzer (CoverageAnalyzer) — RF coverage
      • engines.spectrum_anomaly.spectrum_analyzer (SpectrumAnalyzer) — RF health
      • engines.pcap_indexer.pcap_indexer (PcapIndexer) — PCAP metadata indexing
      • engines.detection_metrics.detection_metrics (DetectionMetrics) — accuracy metrics
      • engines.auto_quarantine.quarantine (AutoQuarantine) — policy-based device isolation
      • engines.pcap_replay.replay_engine (PcapReplayEngine) — PCAP file replay
      • alerts.dedup.alert_dedup (AlertDeduplicator) — alert deduplication
      • alerts.escalation.alert_escalator (AlertEscalator) — alert escalation rules
      • alerts.records.alert_records (AlertRecordWriter) — alert persistence

    These remain instantiated at module level for backwards compatibility with
    existing import patterns (e.g., from engines.audit_log import audit_log).
    This function calls their initialization methods that depend on the database.

    WHY NOT IN ENGINE_MANIFEST?
      • _init_engine() assumes a state_attr to store the instance, but these
        are already at module scope (singleton pattern)
      • Some are referenced via module import, not state.* access
      • Would require refactoring all imports to use state.audit_log etc.
      • Not worth the churn when current pattern works safely

    DEPENDENCY ORDER:
      1. Audit log (ensure_table) — logs all subsequent events
      2. Privacy manager (no DB setup needed in __init__, but document retention)
      3. Detection metrics (ensure_table) — tracks operator feedback
      4. Coverage analyzer (no setup)
      5. Spectrum analyzer (no setup)
      6. PCAP indexer (ensure_table) — indexes captures
      7. Auto-quarantine (ensure_table) — policy enforcement
      8. PCAP replay (no DB setup)
      9. Alert dedup (no setup, but register callback)
     10. Alert escalation (no setup)
     11. Alert records (ensure_table) — persistence layer
    """
    try:
        from engines.audit_log import audit_log
        audit_log.ensure_table()
        logger.debug("Audit log initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Audit log (gap singleton) init failed: {e}")

    try:
        from engines.privacy import privacy_manager
        logger.debug("Privacy manager initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Privacy manager (gap singleton) init failed: {e}")

    try:
        from engines.detection_metrics import detection_metrics
        # detection_metrics stores feedback to DB if available
        logger.debug("Detection metrics initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Detection metrics (gap singleton) init failed: {e}")

    try:
        from engines.coverage_analysis import coverage_analyzer
        logger.debug("Coverage analyzer initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Coverage analyzer (gap singleton) init failed: {e}")

    try:
        from engines.spectrum_anomaly import spectrum_analyzer
        logger.debug("Spectrum analyzer initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Spectrum analyzer (gap singleton) init failed: {e}")

    try:
        from engines.pcap_indexer import pcap_indexer
        logger.debug("PCAP indexer initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"PCAP indexer (gap singleton) init failed: {e}")

    try:
        from engines.auto_quarantine import quarantine
        logger.debug("Auto-quarantine initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Auto-quarantine (gap singleton) init failed: {e}")

    try:
        from engines.pcap_replay import replay_engine
        logger.debug("PCAP replay engine initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"PCAP replay engine (gap singleton) init failed: {e}")

    try:
        from alerts.dedup import alert_dedup
        logger.debug("Alert deduplicator initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Alert dedup (gap singleton) init failed: {e}")

    try:
        from alerts.escalation import alert_escalator
        logger.debug("Alert escalator initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Alert escalator (gap singleton) init failed: {e}")

    try:
        from alerts.records import alert_records
        alert_records.ensure_table()
        logger.debug("Alert records initialized (gap singleton)")
    except Exception as e:
        logger.warning(f"Alert records (gap singleton) init failed: {e}")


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
            state.set_service_status("Agent", {"status": "unavailable", "reason": "AI Agent disabled. Set agent.enabled: true in aegis6.yaml"})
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
    """Initialize all analysis engines (main startup orchestrator).

    Walks the unified ENGINE_MANIFEST, then initializes engines with
    custom logic (multi-class, conditional, persistence-backed).
    """
    tc = typed_config()
    # Resolve adaptive thresholds before any engine reads CONFIG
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

    # ── Manifest-driven engines (single-class, table-driven) ─────
    _init_manifest_engines()

    # ── Custom-init engines (multi-class, conditional, persistent) ─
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

    # ── Gap-filling singletons (module-level instances not in ENGINE_MANIFEST) ──
    _init_gap_analysis_engines()

    # ── Log engine startup ─────────────────────────────────────
    try:
        from engines.audit_log import audit_log
        running = sum(1 for attr in [state.correlation_engine, state.behavioral_engine,
                                      state.alert_lifecycle, state.hunt_mode, state.cross_protocol_engine,
                                      state.probe_intel_engine, state.ble_cluster_engine, state.adversarial_detector,
                                      state.attack_chain_engine, state.autoencoder_engine, state.channel_analyzer,
                                      state.credential_leak_engine] if attr is not None)
        total = 12
        audit_log.log("SYSTEM", "ENGINE_STARTUP", details=f"{running}/{total} engines running")
    except Exception as e:
        logger.warning(f"Audit log log write failed: {e}")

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

    # ── Alert PCAP capture ────────────────────────────────────
    try:
        from engines.pcap_on_alert import alert_pcap
        if alert_pcap.enabled:
            state._alert_callbacks.append(alert_pcap.on_alert)
            logger.debug("Alert PCAP capture registered")
        else:
            logger.debug("Alert PCAP capture disabled (set alert_pcap_enabled: true to enable)")
    except Exception as e:
        logger.warning(f"Alert PCAP unavailable: {e}")

    # One-line summary at INFO so non-debug startup shows something
    running = sum(1 for v in state.service_status.values() if v.get("status") == "running")
    total = len(state.service_status)
    logger.info(f"Engines: {running}/{total} running (use --debug for details)")


def init_core_engines():
    """Initialize the minimum set of analysis engines needed for packet
    processing (correlation, burst detection, rules engine).

    Safe to call multiple times — skips engines already initialized.
    Uses ENGINE_MANIFEST for correlation; rules engine and burst detector
    have custom init. Does NOT start background threads (caller decides).
    """
    # Manifest-driven core engines (skip if already initialized)
    for entry in ENGINE_MANIFEST:
        state_attr = entry[2]
        if state_attr in _CORE_ENGINE_ATTRS and not getattr(state, state_attr, None):
            _init_engine(*entry)

    # Burst detector (second class from correlation module)
    if not getattr(state, "burst_detector", None):
        _init_burst_detector()

    # Rules engine (custom init with rule count logging)
    if not getattr(state, "rules_engine", None):
        _init_rules_engine()


def start_rules_engine_thread():
    """Start the rules engine evaluation loop in a daemon thread.
    No-op if rules engine is not initialized."""
    if state.rules_engine and hasattr(state.rules_engine, "evaluation_loop"):
        t = threading.Thread(
            target=state.rules_engine.evaluation_loop,
            daemon=True, name="RulesEngine",
        )
        t.start()
        return t
    return None


def init_replay_environment():
    """One-call setup for PCAP replay and simulation modes:
    database, OUI, core engines, rules thread, monitor flag.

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

    # Mark monitor mode active so handlers don't skip packets
    with state.lock:
        state._sensor.monitor_mode_active = True
