"""
Attack Chain Template Matching
==============================

Detects multi-stage wireless attacks by matching temporal event sequences
against known attack templates.  Unlike simple threshold-based rules, this
module looks for *ordered patterns* of events that individually look benign
but collectively indicate a coordinated attack.

Templates
---------
1. Evil Twin Setup — deauth flood → new AP (same SSID) → client association
2. PMKID Sweep — single EAPOL-1 → no handshake completion → move to next AP
3. Crypto Downgrade — WPA3 disassoc → WPA2 reassoc → open reassoc
4. Kr00k Exploitation — disassociation → zero-key data burst
5. BLE Relay Recon — BLE scan burst → GAP connection → rapid char reads
6. Karma/MANA Deploy — new AP → responds to multiple probe SSIDs → client assoc

Each template defines an ordered list of event types with timing constraints.
The engine maintains a sliding window of events per device/BSSID and checks
for pattern matches.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class EventType(Enum):
    """Canonical event types for chain matching."""
    # WiFi management
    DEAUTH_BURST = "DEAUTH_BURST"           # Deauth flood detected
    DEAUTH_SINGLE = "DEAUTH_SINGLE"         # Single deauth frame
    DISASSOC = "DISASSOC"                    # Disassociation
    NEW_AP = "NEW_AP"                        # Previously unseen AP
    AP_SSID_MATCH = "AP_SSID_MATCH"         # AP appeared with known SSID
    CLIENT_ASSOC = "CLIENT_ASSOC"           # Client association/reassociation
    PROBE_RESPONSE_MULTI = "PROBE_RESP_MULTI"  # AP responding to many SSIDs

    # Authentication
    EAPOL_1_ONLY = "EAPOL_1_ONLY"           # EAPOL msg 1 with no completion
    EAPOL_COMPLETE = "EAPOL_COMPLETE"       # Full 4-way handshake

    # Encryption
    SECURITY_DOWNGRADE = "SECURITY_DOWNGRADE"  # Security level decreased
    OPEN_ASSOC = "OPEN_ASSOC"               # Association to open network

    # Data anomalies
    DATA_BURST_POST_DISASSOC = "DATA_BURST_POST_DISASSOC"
    ZERO_KEY_INDICATOR = "ZERO_KEY_INDICATOR"

    # BLE
    BLE_SCAN_BURST = "BLE_SCAN_BURST"
    BLE_CONNECT = "BLE_CONNECT"
    BLE_CHAR_READ_BURST = "BLE_CHAR_READ_BURST"


@dataclass
class ChainEvent:
    """A single event in the event stream."""
    event_type: EventType
    timestamp: float
    mac: str                    # Source MAC (attacker or victim)
    bssid: str = ""             # Relevant AP BSSID
    details: str = ""           # Free-form detail string
    security: str = ""          # Security level if relevant


@dataclass
class _TemplateStep:
    """A single step in an attack chain template."""
    event_type: EventType
    max_delay: float            # Max seconds after previous step
    match_field: str = "mac"    # Which field must match across steps: "mac", "bssid", "any"
    optional: bool = False      # If True, chain continues even if this step doesn't match


@dataclass
class AttackTemplate:
    """A multi-step attack pattern definition."""
    id: str
    name: str
    severity: str               # LOW, MEDIUM, HIGH, CRITICAL
    steps: List[_TemplateStep]
    description: str = ""
    cooldown: float = 120.0     # Minimum seconds between re-firing


# ---------------------------------------------------------------------------
# Built-in attack templates
# ---------------------------------------------------------------------------

EVIL_TWIN_SETUP = AttackTemplate(
    id="EVIL_TWIN_CHAIN",
    name="Evil Twin Deployment",
    severity="CRITICAL",
    description=(
        "Deauth flood targeting clients → new AP appears with same SSID → "
        "client associates to rogue AP.  Classic evil twin attack sequence."
    ),
    steps=[
        _TemplateStep(EventType.DEAUTH_BURST, max_delay=0, match_field="bssid"),
        _TemplateStep(EventType.AP_SSID_MATCH, max_delay=30, match_field="any"),
        _TemplateStep(EventType.CLIENT_ASSOC, max_delay=60, match_field="any",
                      optional=True),
    ],
)

PMKID_SWEEP = AttackTemplate(
    id="PMKID_SWEEP",
    name="PMKID Harvesting Sweep",
    severity="HIGH",
    description=(
        "Single EAPOL message 1 sent to AP with no handshake completion, "
        "repeated across multiple APs.  Indicates offline WPA2 cracking prep."
    ),
    steps=[
        _TemplateStep(EventType.EAPOL_1_ONLY, max_delay=0, match_field="mac"),
        _TemplateStep(EventType.EAPOL_1_ONLY, max_delay=30, match_field="mac"),
        _TemplateStep(EventType.EAPOL_1_ONLY, max_delay=30, match_field="mac"),
    ],
    cooldown=300.0,
)

CRYPTO_DOWNGRADE = AttackTemplate(
    id="CRYPTO_DOWNGRADE_CHAIN",
    name="Cryptographic Downgrade Attack",
    severity="CRITICAL",
    description=(
        "Client progressively downgraded from WPA3 → WPA2 → Open through "
        "repeated disassociation.  Each step looks innocent; the chain reveals "
        "the attack."
    ),
    steps=[
        _TemplateStep(EventType.DISASSOC, max_delay=0, match_field="mac"),
        _TemplateStep(EventType.SECURITY_DOWNGRADE, max_delay=60, match_field="mac"),
        _TemplateStep(EventType.DISASSOC, max_delay=120, match_field="mac",
                      optional=True),
        _TemplateStep(EventType.OPEN_ASSOC, max_delay=120, match_field="mac",
                      optional=True),
    ],
)

KROOK_EXPLOIT = AttackTemplate(
    id="KROOK_EXPLOITATION",
    name="Kr00k Zero-Key Exploitation",
    severity="HIGH",
    description=(
        "Disassociation followed by data frame burst — consistent with "
        "CVE-2019-15126 (Kr00k) zero-key buffer theft."
    ),
    steps=[
        _TemplateStep(EventType.DISASSOC, max_delay=0, match_field="mac"),
        _TemplateStep(EventType.DATA_BURST_POST_DISASSOC, max_delay=2,
                      match_field="mac"),
    ],
)

KARMA_DEPLOY = AttackTemplate(
    id="KARMA_MANA_DEPLOY",
    name="KARMA/MANA Rogue AP",
    severity="HIGH",
    description=(
        "New AP appears and responds to probe requests for multiple SSIDs, "
        "then a client associates.  Classic KARMA/MANA attack tool behavior."
    ),
    steps=[
        _TemplateStep(EventType.NEW_AP, max_delay=0, match_field="bssid"),
        _TemplateStep(EventType.PROBE_RESPONSE_MULTI, max_delay=60,
                      match_field="bssid"),
        _TemplateStep(EventType.CLIENT_ASSOC, max_delay=120,
                      match_field="bssid", optional=True),
    ],
)

DEFAULT_TEMPLATES = [
    EVIL_TWIN_SETUP,
    PMKID_SWEEP,
    CRYPTO_DOWNGRADE,
    KROOK_EXPLOIT,
    KARMA_DEPLOY,
]


# ---------------------------------------------------------------------------
# Tracking state for in-progress chain matches
# ---------------------------------------------------------------------------

@dataclass
class _ActiveChain:
    """Tracks progress through a template."""
    template: AttackTemplate
    matched_steps: List[ChainEvent] = field(default_factory=list)
    step_idx: int = 0               # Next step to match
    started: float = 0.0
    match_key: str = ""             # The MAC/BSSID being tracked


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class AttackChainEngine:
    """
    Detects multi-stage attack chains by matching event sequences against
    templates.

    Thread-safe: all public methods acquire ``_lock``.
    """

    # Max events to retain per key
    MAX_EVENTS = 200
    # Max active chain trackers
    MAX_ACTIVE_CHAINS = 500
    # Event retention (seconds)
    EVENT_TTL = 300

    def __init__(self, templates: Optional[List[AttackTemplate]] = None):
        self._lock = threading.Lock()
        self.templates = templates or list(DEFAULT_TEMPLATES)
        # Event stream per MAC and per BSSID
        self._events_by_mac: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=self.MAX_EVENTS))
        self._events_by_bssid: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=self.MAX_EVENTS))
        # In-progress chain matches
        self._active: List[_ActiveChain] = []
        # Cooldown tracking: template_id → last_fired timestamp
        self._cooldowns: Dict[str, float] = {}
        # Completed chain log
        self.completed_chains: deque = deque(maxlen=200)

    def push_event(self, event: ChainEvent) -> List[dict]:
        """
        Push a new event and check for chain completions.

        Returns list of completed chain dicts (may be empty).
        """
        with self._lock:
            # Store event
            self._events_by_mac[event.mac].append(event)
            if event.bssid:
                self._events_by_bssid[event.bssid].append(event)

            results = []

            # Advance existing active chains
            results.extend(self._advance_chains(event))

            # Start new chain trackers for any template whose step 0 matches
            self._start_new_chains(event)

            # Prune stale active chains
            self._prune_active(event.timestamp)

            return results

    def _advance_chains(self, event: ChainEvent) -> List[dict]:
        """Try to advance all active chains with this event."""
        results = []
        completed_indices = []

        for i, chain in enumerate(self._active):
            tmpl = chain.template
            if chain.step_idx >= len(tmpl.steps):
                continue

            step = tmpl.steps[chain.step_idx]

            # Skip optional steps if this event matches a later step
            while (step.optional and chain.step_idx < len(tmpl.steps) - 1 and
                   event.event_type != step.event_type):
                chain.step_idx += 1
                step = tmpl.steps[chain.step_idx]

            if event.event_type != step.event_type:
                continue

            # Check timing constraint
            if chain.matched_steps:
                elapsed = event.timestamp - chain.matched_steps[-1].timestamp
                if elapsed > step.max_delay and step.max_delay > 0:
                    continue

            # Check field match
            if step.match_field == "mac" and event.mac != chain.match_key:
                continue
            if step.match_field == "bssid" and event.bssid != chain.match_key:
                if chain.match_key and event.bssid:
                    continue

            # Match!
            chain.matched_steps.append(event)
            chain.step_idx += 1

            # Check if chain is complete
            # (all non-optional steps matched, or we've reached the end)
            required_remaining = sum(
                1 for s in tmpl.steps[chain.step_idx:]
                if not s.optional
            )
            if required_remaining == 0:
                result = self._complete_chain(chain)
                if result:
                    results.append(result)
                completed_indices.append(i)

        # Remove completed chains (reverse order to preserve indices)
        for i in sorted(completed_indices, reverse=True):
            self._active.pop(i)

        return results

    def _start_new_chains(self, event: ChainEvent) -> None:
        """Start new chain trackers for templates whose step 0 matches."""
        if len(self._active) >= self.MAX_ACTIVE_CHAINS:
            return

        for tmpl in self.templates:
            if not tmpl.steps:
                continue
            step0 = tmpl.steps[0]
            if event.event_type != step0.event_type:
                continue

            # Check cooldown
            last_fired = self._cooldowns.get(tmpl.id, 0)
            if event.timestamp - last_fired < tmpl.cooldown:
                continue

            # Determine match key
            if step0.match_field == "mac":
                key = event.mac
            elif step0.match_field == "bssid":
                key = event.bssid
            else:
                key = event.mac or event.bssid

            chain = _ActiveChain(
                template=tmpl,
                matched_steps=[event],
                step_idx=1,
                started=event.timestamp,
                match_key=key,
            )

            # If single-step template, complete immediately
            required_remaining = sum(
                1 for s in tmpl.steps[1:] if not s.optional
            )
            if required_remaining == 0 and len(tmpl.steps) == 1:
                result = self._complete_chain(chain)
                # single-step templates should just be normal rules
                continue

            self._active.append(chain)

    def _complete_chain(self, chain: _ActiveChain) -> Optional[dict]:
        """Mark a chain as completed and return result dict."""
        tmpl = chain.template

        # Check cooldown
        last_fired = self._cooldowns.get(tmpl.id, 0)
        now = chain.matched_steps[-1].timestamp
        if now - last_fired < tmpl.cooldown:
            return None

        self._cooldowns[tmpl.id] = now

        result = {
            "chain_id": tmpl.id,
            "chain_name": tmpl.name,
            "severity": tmpl.severity,
            "description": tmpl.description,
            "steps_matched": len(chain.matched_steps),
            "steps_total": len(tmpl.steps),
            "duration_sec": round(
                chain.matched_steps[-1].timestamp - chain.started, 2),
            "match_key": chain.match_key,
            "events": [
                {
                    "type": e.event_type.value,
                    "timestamp": e.timestamp,
                    "mac": e.mac,
                    "bssid": e.bssid,
                    "details": e.details,
                }
                for e in chain.matched_steps
            ],
        }

        self.completed_chains.append(result)
        logger.debug(
            "[AttackChain] DETECTED: %s (severity=%s, key=%s, "
            "steps=%d/%d, duration=%.1fs)",
            tmpl.name, tmpl.severity, chain.match_key,
            len(chain.matched_steps), len(tmpl.steps),
            result["duration_sec"])

        return result

    def _prune_active(self, now: float) -> None:
        """Remove stale active chains that have timed out."""
        if not self._active:
            return
        cutoff = now - self.EVENT_TTL
        self._active = [
            c for c in self._active
            if c.started > cutoff
        ]

    # ----- query -----

    def get_recent_chains(self, n: int = 20) -> List[dict]:
        """Return the N most recent completed chains."""
        with self._lock:
            return list(self.completed_chains)[-n:]

    def get_active_chains(self, n: int = 30) -> List[dict]:
        """Return active + recently completed chains for SSE emission."""
        with self._lock:
            active = []
            for chain in self._active:
                tmpl = chain.template
                active.append({
                    "chain_id": tmpl.id,
                    "template": tmpl.id,
                    "chain_name": tmpl.name,
                    "severity": tmpl.severity,
                    "steps_matched": len(chain.matched_steps),
                    "steps_total": len(tmpl.steps),
                    "target_bssid": chain.match_key,
                    "first_seen": chain.started,
                    "last_event": chain.matched_steps[-1].timestamp if chain.matched_steps else chain.started,
                    "steps": [
                        {"label": s.event_type.value, "matched": i < chain.step_idx}
                        for i, s in enumerate(tmpl.steps)
                    ],
                })
            # Append recent completions
            completed = list(self.completed_chains)[-n:]
            return (active + completed)[:n]

    def get_active_count(self) -> int:
        """Return number of in-progress chain trackers."""
        with self._lock:
            return len(self._active)

    def get_statistics(self) -> dict:
        """Return engine statistics."""
        with self._lock:
            return {
                "templates": len(self.templates),
                "active_chains": len(self._active),
                "completed_total": len(self.completed_chains),
                "cooldowns_active": len(self._cooldowns),
            }
