"""
Aegis-6 Background Thread Definitions

Builds the list of (name, target_func) pairs for all daemon threads.
Extracted from main.py to keep the orchestrator thin and testable.
"""

import logging
import time

from config import CONFIG
from state import state

import platform
IS_WINDOWS = platform.system() == "Windows"

try:
    import os
    IS_ROOT = os.geteuid() == 0
except AttributeError:
    IS_ROOT = True  # Windows or missing geteuid


def _safe_import(description, import_fn):
    """Try an import; return (result, None) or (None, error_msg)."""
    try:
        return import_fn(), None
    except ImportError as e:
        return None, f"{description}: missing package — {e}"
    except Exception as e:
        return None, f"{description}: import error — {e}"

logger = logging.getLogger(__name__)


# Threads that should auto-restart on crash (critical services).
_RESTARTABLE_TARGETS = {
    "db_batch_writer": "DBWriter",
    "memory_pruner": "MemPruner",
    "evaluation_loop": "RulesEngine",
    "lifecycle_timeout_checker": "LifecycleTimeout",
}
RESTARTABLE: set = set()


def build_db_threads():
    """Build database writer and memory pruner threads."""
    thread_defs = []
    db_writer, db_err = _safe_import("database batch writer",
        lambda: __import__("database", fromlist=["db_batch_writer", "memory_pruner"]))
    if db_writer:
        thread_defs.append(("DBWriter", db_writer.db_batch_writer))
        thread_defs.append(("MemPruner", db_writer.memory_pruner))
        for thread_name, target_func in [("DBWriter", db_writer.db_batch_writer), ("MemPruner", db_writer.memory_pruner)]:
            func_name = getattr(target_func, '__name__', '')
            if func_name in _RESTARTABLE_TARGETS:
                RESTARTABLE.add(thread_name)
    else:
        logger.warning(db_err)
        state.set_service_status("DBWriter", {"status": "down", "reason": db_err})
    return thread_defs


def build_gps_threads(setup_done):
    """Build GPS handler thread."""
    thread_defs = []
    gps_mod, gps_err = _safe_import("GPS handler",
        lambda: __import__("gps_handler", fromlist=["gps_poller"]))
    if gps_mod and not IS_WINDOWS and setup_done:
        thread_defs.append(("GPS", gps_mod.gps_poller))
    elif IS_WINDOWS:
        state.set_service_status("GPS", {"status": "unavailable", "reason": "GPS serial not supported on Windows"})
    elif gps_err:
        logger.warning(gps_err)
        state.set_service_status("GPS", {"status": "down", "reason": gps_err})
    return thread_defs


def build_wifi_threads(setup_done):
    """Build WiFi sniffer and channel hopper threads (2.4/5GHz and 6GHz)."""
    thread_defs = []
    wifi_mod, wifi_err = _safe_import("WiFi handler",
        lambda: __import__("wifi_handler", fromlist=["channel_hopper", "wifi_sniffer"]))
    if wifi_mod and IS_ROOT and not IS_WINDOWS and setup_done:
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
    elif setup_done:
        reason = wifi_err or ("Windows" if IS_WINDOWS else "Not root")
        logger.warning(f"WiFi sniffing unavailable: {reason}")
        state.set_service_status("WiFiSniffer", {"status": "unavailable", "reason": reason})
        state.set_service_status("ChannelHop", {"status": "unavailable", "reason": reason})
    return thread_defs


def build_ble_threads(setup_done):
    """Build BLE scanner thread."""
    thread_defs = []
    if CONFIG.get("ble_enabled", True) and not IS_WINDOWS and setup_done:
        ble_mod, ble_err = _safe_import("BLE handler",
            lambda: __import__("ble_handler", fromlist=["ble_scanner"]))
        if ble_mod:
            thread_defs.append(("BLEScanner", ble_mod.ble_scanner))
        else:
            logger.warning(ble_err)
            state.set_service_status("BLEScanner", {"status": "down", "reason": ble_err})
    elif IS_WINDOWS:
        state.set_service_status("BLEScanner", {"status": "unavailable", "reason": "BLE scanning not supported on Windows"})
    return thread_defs


def build_hunt_and_lifecycle_threads():
    """Build hunt mode and alert lifecycle threads."""
    thread_defs = []
    if state.hunt_mode:
        try:
            from engines.hunt_mode import hunt_lost_checker
            thread_defs.append(("HuntLostChecker", hunt_lost_checker))
        except ImportError as e:
            logger.debug(f"ImportError for module: {e}")
    if state.alert_lifecycle:
        try:
            from engines.alert_lifecycle import lifecycle_timeout_checker
            thread_defs.append(("LifecycleTimeout", lifecycle_timeout_checker))
            func_name = getattr(lifecycle_timeout_checker, '__name__', '')
            if func_name in _RESTARTABLE_TARGETS:
                RESTARTABLE.add("LifecycleTimeout")
        except ImportError as e:
            logger.debug(f"ImportError for module: {e}")
    return thread_defs


def build_engine_threads():
    """Build all engine-specific analysis threads."""
    thread_defs = []

    if state.identity_engine:
        def _identity_saver():
            from engines.identity import IdentityStore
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
            while not state.shutdown.is_set():
                state.shutdown.wait(15)
                if state.shutdown.is_set():
                    break
                try:
                    from engines.pcap_replay import should_engines_run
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
            while not state.shutdown.is_set():
                state.shutdown.wait(30)
                if state.shutdown.is_set():
                    break
                try:
                    from engines.pcap_replay import should_engines_run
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
            while not state.shutdown.is_set():
                state.shutdown.wait(10)
                if state.shutdown.is_set():
                    break
                try:
                    from engines.pcap_replay import should_engines_run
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
            while not state.shutdown.is_set():
                state.shutdown.wait(30)
                if state.shutdown.is_set():
                    break
                try:
                    from engines.pcap_replay import should_engines_run
                    if not should_engines_run():
                        continue
                    if state._operator.learning_mode:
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
            while not state.shutdown.is_set():
                state.shutdown.wait(15)
                if state.shutdown.is_set():
                    break
                try:
                    from engines.pcap_replay import should_engines_run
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
            while not state.shutdown.is_set():
                state.shutdown.wait(60)
                if state.shutdown.is_set():
                    break
                try:
                    from engines.pcap_replay import should_engines_run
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
            RESTARTABLE.add("RulesEngine")

    try:
        from engines.clock_skew import clock_skew_loop
        thread_defs.append(("ClockSkew", clock_skew_loop))
    except ImportError:
        logger.warning("Clock skew module not available")

    return thread_defs


def build_utility_threads():
    """Build utility threads (engine state saver, AI agent reviewer)."""
    thread_defs = []

    def _engine_state_saver():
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


def build_all_thread_defs():
    """Build the complete list of (name, target) pairs for all background threads."""
    thread_defs = []
    setup_done = CONFIG.get("setup_complete", False)

    if not setup_done:
        logger.info("First-run setup pending — hardware services deferred until setup completes")
        logger.info("  Open the dashboard to complete first-run setup")
        for svc in ("GPS", "WiFiSniffer", "ChannelHop", "BLEScanner"):
            state.set_service_status(svc, {"status": "waiting", "reason": "Waiting for first-run setup"})

    thread_defs.extend(build_db_threads())
    thread_defs.extend(build_gps_threads(setup_done))
    thread_defs.extend(build_wifi_threads(setup_done))
    thread_defs.extend(build_ble_threads(setup_done))
    thread_defs.extend(build_hunt_and_lifecycle_threads())
    thread_defs.extend(build_engine_threads())
    thread_defs.extend(build_utility_threads())

    return thread_defs
