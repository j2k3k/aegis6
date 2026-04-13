"""
Aegis-6 OUI Database Auto-Updater

Checks OUI database freshness on startup and periodically (weekly by default).
Downloads from IEEE if stale. Runs in a background thread.

Usage:
    from oui_updater import start_oui_updater

    # In main.py startup:
    start_oui_updater()
"""

import os
import time
import logging
import threading

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)

DEFAULT_CHECK_INTERVAL = 86400      # Check once per day
DEFAULT_MAX_AGE_DAYS = 7            # Re-download if older than 7 days


def get_oui_age_days() -> float:
    """Return the age of the OUI database file in days, or -1 if missing."""
    oui_path = CONFIG.get("oui_path", "oui.txt")
    if not os.path.exists(oui_path):
        return -1
    mtime = os.path.getmtime(oui_path)
    return (time.time() - mtime) / 86400


def needs_update() -> bool:
    """Check whether the OUI database needs updating."""
    max_age = CONFIG.get("oui_max_age_days", DEFAULT_MAX_AGE_DAYS)
    age = get_oui_age_days()
    if age < 0:
        return True  # File doesn't exist
    return bool(age > max_age)


def update_oui() -> bool:
    """
    Download the OUI database if stale.
    Returns True if updated, False if skipped or failed.
    """
    if not needs_update():
        age = get_oui_age_days()
        logger.debug(f"OUI database is fresh ({age:.1f} days old), skipping update")
        return False

    try:
        from system_control import download_oui_database
        success, msg = download_oui_database()
        if success:
            logger.info(f"OUI database updated: {msg}")
            return True
        else:
            logger.warning(f"OUI update failed: {msg}")
            return False
    except Exception as e:
        logger.error(f"OUI update error: {e}")
        return False


def _updater_loop():
    """Background thread loop: check OUI freshness periodically."""
    interval = CONFIG.get("oui_check_interval", DEFAULT_CHECK_INTERVAL)

    # Initial check on startup (with small delay to let other services start)
    if state.shutdown.wait(5.0):
        # shutdown signal received during initial wait
        return

    logger.info("OUI auto-updater started")

    while not state.shutdown.is_set():
        try:
            update_oui()
        except Exception as e:
            logger.error(f"OUI updater error: {e}")

        # Wait for next check
        if state.shutdown.wait(interval):
            # shutdown signal received, exit gracefully
            break

    logger.info("OUI auto-updater stopped")


def start_oui_updater() -> threading.Thread | None:
    """Start the OUI auto-updater background thread."""
    if not CONFIG.get("oui_auto_update", True):
        logger.info("OUI auto-update disabled in config")
        return None

    t = threading.Thread(target=_updater_loop, daemon=True, name="OUI-Updater")
    t.start()
    return t
