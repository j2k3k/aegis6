"""
Aegis-6 Credential Leak Detection Engine

Checks whether observed WiFi networks have known-compromised PSKs by
querying the wpa-sec.stanev.org k-anonymity API.  Only SHA-1 hash
*prefixes* leave the device — the full hash (and therefore the BSSID/SSID
pair) is never transmitted, preserving operational privacy.

Offline-safe: if the API is unreachable the engine silently backs off
with exponential delay (up to 30 min) and resumes automatically when
connectivity returns.  Pending networks are retained and re-checked.

Flow:
    1. Beacon handler calls record_network(bssid, ssid) for every AP.
    2. Engine accumulates unseen (bssid, ssid) pairs in a pending set.
    3. A background thread wakes every `check_interval` seconds, batches
       the pending prefixes, queries wpa-sec, and compares locally.
    4. Any match fires a CREDENTIAL_LEAKED alert via state.emit_alert().

Config (aegis6.yaml):
    credential_leak:
        enabled: true          # master switch
        check_interval: 300    # seconds between batch queries
        prefix_len: 4          # hex chars sent to API (k-anonymity bucket)
        api_timeout: 10        # HTTP timeout in seconds
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import defaultdict
from typing import Dict, Optional, Set, Tuple

from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.credential_leak")

# ── Defaults ────────────────────────────────────────────────────
_DEFAULTS = {
    "enabled": True,
    "check_interval": 300,
    "prefix_len": 4,
    "api_timeout": 10,
}

WPA_SEC_URL = "https://wpa-sec.stanev.org/bmacssid"

# Backoff limits for offline/error scenarios
_MIN_BACKOFF = 60       # 1 minute
_MAX_BACKOFF = 1800     # 30 minutes


def _cfg(key: str) -> int | float | bool | str:
    """Read from config with fallback to module defaults."""
    section = CONFIG.get("credential_leak", {})
    val = section.get(key, _DEFAULTS[key])
    # Narrow the Any return from the Any-typed CONFIG dict.
    if isinstance(val, (int, float, bool, str)):
        return val
    return _DEFAULTS[key]


def _cfg_num(key: str) -> float:
    """Numeric config read — returns float for use in timeouts, intervals, etc."""
    val = _cfg(key)
    if isinstance(val, bool):
        return float(val)
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(val)
    except (TypeError, ValueError):
        default = _DEFAULTS[key]
        return float(default) if isinstance(default, (int, float, bool)) else 0.0


def _cfg_int(key: str) -> int:
    """Integer config read — for slice indices and counts."""
    return int(_cfg_num(key))


def _cfg_bool(key: str) -> bool:
    """Boolean config read."""
    val = _cfg(key)
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        return val.lower() in ("true", "1", "yes", "on")
    return False


def _compute_hash(bssid: str, ssid: str) -> str:
    """Derive the wpa-sec lookup hash for a BSSID/SSID pair.

    Algorithm (from the wpa-sec k-anonymity spec):
        1. Normalise BSSID to 12 lower-case hex digits (strip colons/dashes).
        2. Hex-encode the SSID bytes (UTF-8).
        3. SHA-1 the ASCII concatenation of (1) + (2).
        4. Return the 40-char hex digest.
    """
    mac = bssid.replace(":", "").replace("-", "").lower()
    if len(mac) != 12 or not all(c in "0123456789abcdef" for c in mac):
        return ""
    ssid_hex = ssid.encode("utf-8", errors="replace").hex()
    return hashlib.sha1(f"{mac}{ssid_hex}".encode("ascii"), usedforsecurity=False).hexdigest()


class CredentialLeakEngine:
    """Detect WiFi networks with publicly-known compromised credentials.

    Designed for field deployment: fully functional when online, completely
    inert when offline.  No crashes, no log spam, no wasted CPU.
    """

    def __init__(self):
        self._lock = threading.Lock()

        # (bssid, ssid) → full sha1 hex digest
        self._known_hashes: Dict[Tuple[str, str], str] = {}

        # Hashes not yet checked against wpa-sec
        self._pending: Set[Tuple[str, str]] = set()

        # Networks confirmed leaked: (bssid, ssid) → timestamp of detection
        self._leaked: Dict[Tuple[str, str], float] = {}

        # Statistics
        self._queries_made = 0
        self._networks_checked = 0

        # Offline backoff state
        self._consecutive_failures = 0
        self._last_failure_time = 0.0

        # Background thread
        self._thread: Optional[threading.Thread] = None
        self._started = False

    # ── Public API (called from beacon handler) ──────────────

    def record_network(self, bssid: str, ssid: str) -> None:
        """Register an observed AP.  Non-blocking; queues for batch check."""
        if not ssid or not bssid or not _cfg_bool("enabled"):
            return
        key = (bssid.upper(), ssid)
        with self._lock:
            if key in self._known_hashes:
                return  # already tracked
            h = _compute_hash(bssid, ssid)
            if not h:
                return
            self._known_hashes[key] = h
            self._pending.add(key)

    def is_leaked(self, bssid: str, ssid: str) -> bool:
        """Check if a network has been flagged as credential-leaked."""
        with self._lock:
            return (bssid.upper(), ssid) in self._leaked

    def get_leaked_networks(self) -> list[dict]:
        """Return list of all leaked (bssid, ssid, detected_at) tuples."""
        with self._lock:
            return [
                {"bssid": k[0], "ssid": k[1], "detected_at": v}
                for k, v in self._leaked.items()
            ]

    def get_statistics(self) -> dict[str, int | float | bool]:
        """Return statistics about the credential leak engine."""
        with self._lock:
            return {
                "networks_tracked": len(self._known_hashes),
                "networks_pending": len(self._pending),
                "networks_leaked": len(self._leaked),
                "queries_made": self._queries_made,
                "networks_checked": self._networks_checked,
                "enabled": _cfg_bool("enabled"),
                "online": self._consecutive_failures == 0,
                "consecutive_failures": self._consecutive_failures,
            }

    # ── Background thread ────────────────────────────────────

    def start(self) -> None:
        """Launch the background check loop (called once at startup)."""
        if self._started:
            return
        self._started = True
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="CredentialLeakCheck"
        )
        self._thread.start()
        logger.debug("Credential leak checker started (interval=%ds)", _cfg("check_interval"))

    def _current_backoff(self) -> float:
        """Exponential backoff: 60s, 120s, 240s, ... capped at 30min."""
        if self._consecutive_failures == 0:
            return 0
        return float(min(_MIN_BACKOFF * (2 ** (self._consecutive_failures - 1)), _MAX_BACKOFF))

    def _loop(self) -> None:
        """Periodically batch-check pending networks against wpa-sec."""
        while not state.shutdown.is_set():
            interval = _cfg_num("check_interval")

            # If we're in backoff, wait longer than the normal interval
            backoff = self._current_backoff()
            wait_time = max(interval, backoff)

            state.shutdown.wait(wait_time)
            if state.shutdown.is_set():
                break
            if not _cfg_bool("enabled"):
                continue

            with self._lock:
                has_pending = bool(self._pending)

            if not has_pending:
                continue

            try:
                self._batch_check()
            except Exception as e:
                logger.debug("Credential leak check error: %s", e)

    def _batch_check(self) -> None:
        """Take a snapshot of pending networks, group by prefix, query API."""
        with self._lock:
            if not self._pending:
                return
            # Snapshot pending items (originals stay in _pending until success)
            batch = set(self._pending)
            # Build prefix → [key] mapping
            prefix_map: Dict[str, list] = defaultdict(list)
            for key in batch:
                h = self._known_hashes.get(key, "")
                if h:
                    prefix = h[:_cfg_int("prefix_len")]
                    prefix_map[prefix].append((key, h))

        if not prefix_map:
            return

        # Query wpa-sec with all unique prefixes
        prefixes = list(prefix_map.keys())
        try:
            import requests
            resp = requests.post(
                WPA_SEC_URL,
                data=json.dumps(prefixes),
                headers={"Content-Type": "application/json"},
                timeout=_cfg_num("api_timeout"),
            )
            resp.raise_for_status()
            result = resp.json()  # {prefix: [suffix, ...], ...}
        except Exception as e:
            # Network failure — items remain in _pending, just update backoff
            with self._lock:
                self._consecutive_failures += 1
                self._last_failure_time = time.time()

            # Only log the first failure and transitions, not every retry
            if self._consecutive_failures == 1:
                logger.info("Credential leak checker offline (will retry with backoff): %s", e)
            elif self._consecutive_failures % 10 == 0:
                logger.debug("Credential leak checker still offline (%d retries)", self._consecutive_failures)
            return

        # Success — reset backoff
        was_offline = self._consecutive_failures > 0
        with self._lock:
            self._consecutive_failures = 0
            self._queries_made += 1
            self._networks_checked += sum(len(v) for v in prefix_map.values())

        if was_offline:
            logger.info("Credential leak checker back online")

        # Local comparison — only the suffix matching happens here
        now = time.time()
        for prefix, entries in prefix_map.items():
            suffixes = result.get(prefix)
            if not suffixes:
                continue
            suffix_set = set(suffixes) if isinstance(suffixes, list) else set()
            for key, full_hash in entries:
                # The API returns the hash portion after the prefix
                tail = full_hash[_cfg_int("prefix_len"):]
                if tail in suffix_set:
                    self._flag_leaked(key, now)

        # Clear batch from pending AFTER leak comparison completes,
        # so items aren't lost if comparison throws unexpectedly
        with self._lock:
            self._pending -= batch

    def _flag_leaked(self, key: Tuple[str, str], now: float) -> None:
        """Mark a network as credential-leaked and fire an alert."""
        bssid, ssid = key
        with self._lock:
            if key in self._leaked:
                return  # already flagged
            self._leaked[key] = now

        # Resolve vendor for richer alert details
        vendor = "Unknown"
        dev = state.get_device(bssid)
        if dev:
            vendor = getattr(dev, "vendor", "Unknown")

        state.emit_alert(
            "CREDENTIAL_LEAKED",
            bssid,
            "HIGH",
            f"Network \"{ssid}\" ({vendor}) has a publicly-known compromised PSK "
            f"(wpa-sec database match). Credential may allow unauthorized access.",
            cooldown=3600,  # once per hour per network
        )
        logger.warning(
            "[CredentialLeak] %s (%s) — PSK found in wpa-sec breach database",
            ssid, bssid,
        )
