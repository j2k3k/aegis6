"""
Aegis-6 Shared Engine Initialization

Single source of truth for initializing analysis engines, database, and OUI.
Used by main.py (full startup), pcap_replay.py, and tests/sim.py.
"""

import logging
import threading

from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.engine_init")


def init_database():
    """Initialize the SQLite database."""
    from database import init_db
    init_db()


def init_oui():
    """Load OUI vendor database into state.oui_db."""
    if not state.oui_db:
        from oui import load_oui_database
        load_oui_database()


def init_core_engines():
    """Initialize the minimum set of analysis engines needed for packet
    processing (correlation, burst detection, rules engine).

    Safe to call multiple times — skips engines already initialized.
    Does NOT start background threads (caller decides).
    """
    # Correlation engine
    if not getattr(state, "correlation_engine", None):
        try:
            from correlation import CorrelationEngine, DistributedBurstDetector
            state.correlation_engine = CorrelationEngine()
            state.burst_detector = DistributedBurstDetector()
        except Exception as e:
            logger.warning(f"Correlation engine unavailable: {e}")

    # Rules engine
    if not getattr(state, "rules_engine", None):
        try:
            from rules_engine import RulesEngine
            state.rules_engine = RulesEngine()
            logger.info(f"Rules engine: {len(state.rules_engine.rules)} rules loaded")
        except Exception as e:
            logger.warning(f"Rules engine unavailable: {e}")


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
    except Exception:
        pass

    init_core_engines()
    start_rules_engine_thread()

    # Mark monitor mode active so handlers don't skip packets
    state.monitor_mode_active = True
