"""Detects multi-stage wireless attacks by matching temporal event sequences against templates."""

from __future__ import annotations

import logging
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any

logger = logging.getLogger(__name__)


class EventType(Enum):
    """Canonical event types for chain matching."""
    DEAUTH_BURST = "DEAUTH_BURST"
    DEAUTH_SINGLE = "DEAUTH_SINGLE"
    DISASSOC = "DISASSOC"
    NEW_AP = "NEW_AP"
    AP_SSID_MATCH = "AP_SSID_MATCH"
    CLIENT_ASSOC = "CLIENT_ASSOC"
    PROBE_RESPONSE_MULTI = "PROBE_RESP_MULTI"
    EAPOL_1_ONLY = "EAPOL_1_ONLY"
    EAPOL_COMPLETE = "EAPOL_COMPLETE"
    SECURITY_DOWNGRADE = "SECURITY_DOWNGRADE"
    OPEN_ASSOC = "OPEN_ASSOC"
    DATA_BURST_POST_DISASSOC = "DATA_BURST_POST_DISASSOC"
    ZERO_KEY_INDICATOR = "ZERO_KEY_INDICATOR"
    BLE_SCAN_BURST = "BLE_SCAN_BURST"
    BLE_CONNECT = "BLE_CONNECT"
    BLE_CHAR_READ_BURST = "BLE_CHAR_READ_BURST"


@dataclass
class ChainEvent:
    """Single event in the event stream."""
    event_type: EventType
    timestamp: float
    mac: str
    bssid: str = ""
    details: str = ""
    security: str = ""


@dataclass
class _TemplateStep:
    """Single step in an attack chain template."""
    event_type: EventType
    max_delay: float
    match_field: str = "mac"
    optional: bool = False


@dataclass
class AttackTemplate:
    """Multi-step attack pattern definition."""
    id: str
    name: str
    severity: str
    steps: List[_TemplateStep]
    description: str = ""
    cooldown: float = 120.0


EVIL_TWIN_SETUP = AttackTemplate(
    id="EVIL_TWIN_CHAIN",
    name="Evil Twin Deployment",
    severity="CRITICAL",
    description="Deauth flood → new AP (same SSID) → client association.",
    steps=[
        _TemplateStep(EventType.DEAUTH_BURST, max_delay=0, match_field="bssid"),
        _TemplateStep(EventType.AP_SSID_MATCH, max_delay=30, match_field="any"),
        _TemplateStep(EventType.CLIENT_ASSOC, max_delay=60, match_field="any", optional=True),
    ],
)

PMKID_SWEEP = AttackTemplate(
    id="PMKID_SWEEP",
    name="PMKID Harvesting Sweep",
    severity="HIGH",
    description="Single EAPOL-1 → no handshake completion across multiple APs.",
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
    description="Client downgraded from WPA3 → WPA2 → Open via disassociation.",
    steps=[
        _TemplateStep(EventType.DISASSOC, max_delay=0, match_field="mac"),
        _TemplateStep(EventType.SECURITY_DOWNGRADE, max_delay=60, match_field="mac"),
        _TemplateStep(EventType.DISASSOC, max_delay=120, match_field="mac", optional=True),
        _TemplateStep(EventType.OPEN_ASSOC, max_delay=120, match_field="mac", optional=True),
    ],
)

KROOK_EXPLOIT = AttackTemplate(
    id="KROOK_EXPLOITATION",
    name="Kr00k Zero-Key Exploitation",
    severity="HIGH",
    description="Disassociation followed by data burst (CVE-2019-15126).",
    steps=[
        _TemplateStep(EventType.DISASSOC, max_delay=0, match_field="mac"),
        _TemplateStep(EventType.DATA_BURST_POST_DISASSOC, max_delay=2, match_field="mac"),
    ],
)

KARMA_DEPLOY = AttackTemplate(
    id="KARMA_MANA_DEPLOY",
    name="KARMA/MANA Rogue AP",
    severity="HIGH",
    description="New AP → responds to multiple probe SSIDs → client associates.",
    steps=[
        _TemplateStep(EventType.NEW_AP, max_delay=0, match_field="bssid"),
        _TemplateStep(EventType.PROBE_RESPONSE_MULTI, max_delay=60, match_field="bssid"),
        _TemplateStep(EventType.CLIENT_ASSOC, max_delay=120, match_field="bssid", optional=True),
    ],
)

DEFAULT_TEMPLATES = [EVIL_TWIN_SETUP, PMKID_SWEEP, CRYPTO_DOWNGRADE, KROOK_EXPLOIT, KARMA_DEPLOY]


@dataclass
class _ActiveChain:
    """Tracks progress through a template."""
    template: AttackTemplate
    matched_steps: List[ChainEvent] = field(default_factory=list)
    step_idx: int = 0
    started: float = 0.0
    match_key: str = ""


class AttackChainEngine:
    """Detects multi-stage attack chains by matching event sequences against templates. Thread-safe."""

    MAX_EVENTS = 200
    MAX_ACTIVE_CHAINS = 500
    EVENT_TTL = 300

    def __init__(self, templates: list[AttackTemplate] | None = None) -> None:
        self._lock = threading.Lock()
        self.templates = templates or list(DEFAULT_TEMPLATES)
        self._events_by_mac: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=self.MAX_EVENTS))
        self._events_by_bssid: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=self.MAX_EVENTS))
        self._active: List[_ActiveChain] = []
        self._cooldowns: Dict[str, float] = {}
        self.completed_chains: deque = deque(maxlen=200)

    def push_event(self, event: ChainEvent) -> list[dict[str, Any]]:
        """Push event and check for chain completions. Returns list of completed chain dicts."""
        with self._lock:
            self._events_by_mac[event.mac].append(event)
            if event.bssid:
                self._events_by_bssid[event.bssid].append(event)

            results = self._advance_chains(event)
            self._start_new_chains(event)
            self._prune_active(event.timestamp)
            return results

    def _advance_chains(self, event: ChainEvent) -> list[dict[str, Any]]:
        """Try to advance all active chains with this event."""
        results = []
        completed_indices = []

        for i, chain in enumerate(self._active):
            tmpl = chain.template
            if chain.step_idx >= len(tmpl.steps):
                continue

            step = tmpl.steps[chain.step_idx]

            while (step.optional and chain.step_idx < len(tmpl.steps) - 1 and
                   event.event_type != step.event_type):
                chain.step_idx += 1
                step = tmpl.steps[chain.step_idx]

            if event.event_type != step.event_type:
                continue

            if chain.matched_steps:
                elapsed = event.timestamp - chain.matched_steps[-1].timestamp
                if elapsed > step.max_delay and step.max_delay > 0:
                    continue

            if step.match_field == "mac" and event.mac != chain.match_key:
                continue
            if step.match_field == "bssid" and event.bssid != chain.match_key:
                if chain.match_key and event.bssid:
                    continue

            chain.matched_steps.append(event)
            chain.step_idx += 1

            required_remaining = sum(1 for s in tmpl.steps[chain.step_idx:] if not s.optional)
            if required_remaining == 0:
                result = self._complete_chain(chain)
                if result:
                    results.append(result)
                completed_indices.append(i)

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

            last_fired = self._cooldowns.get(tmpl.id, 0)
            if event.timestamp - last_fired < tmpl.cooldown:
                continue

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

            required_remaining = sum(1 for s in tmpl.steps[1:] if not s.optional)
            if required_remaining == 0 and len(tmpl.steps) == 1:
                self._complete_chain(chain)
                continue

            self._active.append(chain)

    def _complete_chain(self, chain: _ActiveChain) -> dict[str, Any] | None:
        """Mark a chain as completed and return result dict."""
        tmpl = chain.template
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
            "duration_sec": round(chain.matched_steps[-1].timestamp - chain.started, 2),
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
            "[AttackChain] DETECTED: %s (severity=%s, key=%s, steps=%d/%d, duration=%.1fs)",
            tmpl.name, tmpl.severity, chain.match_key,
            len(chain.matched_steps), len(tmpl.steps), result["duration_sec"])

        return result

    def _prune_active(self, now: float) -> None:
        """Remove stale active chains that have timed out."""
        if not self._active:
            return
        cutoff = now - self.EVENT_TTL
        self._active = [c for c in self._active if c.started > cutoff]

    def get_recent_chains(self, n: int = 20) -> list[dict[str, Any]]:
        """Return the N most recent completed chains."""
        with self._lock:
            return list(self.completed_chains)[-n:]

    def get_active_chains(self, n: int = 30) -> list[dict[str, Any]]:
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
            return (active + list(self.completed_chains)[-n:])[:n]

    def get_active_count(self) -> int:
        """Return number of in-progress chain trackers."""
        with self._lock:
            return len(self._active)

    def get_statistics(self) -> dict[str, Any]:
        """Return engine statistics."""
        with self._lock:
            return {
                "templates": len(self.templates),
                "active_chains": len(self._active),
                "completed_total": len(self.completed_chains),
                "cooldowns_active": len(self._cooldowns),
            }
