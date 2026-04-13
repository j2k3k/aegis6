"""
Aegis-6 Agent Situation Memory
Tracks developing threats across patrol cycles in DuckDB.

A Situation is a developing concern that doesn't yet warrant a high-severity
alert but needs tracking. Over multiple patrol cycles, evidence accumulates
and the situation may escalate (or resolve).

Lifecycle: OPEN → ESCALATED → RESOLVED
           OPEN → RESOLVED (auto-expire or patrol dismisses)

Follows btrpa pattern: completely optional. Without this, patrol findings
are fire-and-forget. With this, the agent can say "I've been watching this
device for 3 patrol cycles and the evidence is mounting."
"""

import os
import time
import json
import logging
import threading
from typing import List, Dict, Optional
from dataclasses import dataclass

from database import db_read

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════
#  Data Model
# ═══════════════════════════════════════════════════════════════════

@dataclass
class Situation:
    """A developing concern the agent is tracking."""
    id: str
    hypothesis_id: str          # which patrol hypothesis created this
    summary: str                # one-line description
    severity: str               # LOW, MEDIUM, HIGH, CRITICAL
    devices: List[str]          # BSSIDs involved
    observations: List[dict]    # [{timestamp, text, tools_used}, ...]
    created_at: float = 0.0
    updated_at: float = 0.0
    escalated: bool = False
    resolved: bool = False
    resolve_reason: str = ""

    @property
    def age_minutes(self) -> float:
        return (time.time() - self.created_at) / 60

    @property
    def observation_count(self) -> int:
        return len(self.observations)


# ═══════════════════════════════════════════════════════════════════
#  Situation Tracker
# ═══════════════════════════════════════════════════════════════════

class SituationTracker:
    """
    Tracks developing situations across patrol cycles.
    Thread-safe. Uses DuckDB for persistence via write_queue.
    """

    def __init__(self):
        self._situations: Dict[str, Situation] = {}
        self._lock = threading.Lock()
        self._loaded = False

    def ensure_table(self):
        """No-op — table is created by _create_engine_tables() at startup."""
        pass

    def _load_from_db(self):
        """Load open situations from DB on first access."""
        if self._loaded:
            return
        try:
            rows = db_read(
                "SELECT id, hypothesis_id, summary, severity, devices, "
                "observations, created_at, updated_at, escalated, resolved, "
                "resolve_reason FROM situations WHERE resolved = false "
                "ORDER BY updated_at DESC LIMIT 10000"
            )
            with self._lock:
                for r in rows:
                    try:
                        sit = Situation(
                            id=r[0],
                            hypothesis_id=r[1],
                            summary=r[2],
                            severity=r[3],
                            devices=json.loads(r[4]) if isinstance(r[4], str) else (r[4] or []),
                            observations=json.loads(r[5]) if isinstance(r[5], str) else (r[5] or []),
                            created_at=r[6],
                            updated_at=r[7],
                            escalated=bool(r[8]),
                            resolved=bool(r[9]),
                            resolve_reason=r[10] or "",
                        )
                        self._situations[sit.id] = sit
                    except Exception as e:
                        logger.debug(f"Skipping corrupt situation row: {e}")
                self._loaded = True
                logger.info(f"Loaded {len(self._situations)} open situations from DB")
        except Exception as e:
            # Do NOT set _loaded on failure — allow retry on next access
            logger.warning(f"Could not load situations (table may not exist yet): {e}")

    def create(self, hypothesis_id: str, summary: str, severity: str,
               devices: List[str], observation_text: str,
               tools_used: List[str] | None = None) -> Situation:
        """Create a new situation from a patrol finding."""
        self._load_from_db()

        now = time.time()
        sit_id = f"sit_{hypothesis_id}_{int(now)}_{os.urandom(2).hex()}"

        observation = {
            "timestamp": now,
            "text": observation_text,
            "tools_used": tools_used or [],
        }

        sit = Situation(
            id=sit_id,
            hypothesis_id=hypothesis_id,
            summary=summary,
            severity=severity,
            devices=list(devices),
            observations=[observation],
            created_at=now,
            updated_at=now,
        )

        with self._lock:
            self._situations[sit_id] = sit
            snapshot = self._snapshot(sit)

        self._persist_snapshot(snapshot)
        logger.info(f"Situation created: {sit_id} [{severity}] {summary}")
        return sit

    def update(self, sit_id: str, observation_text: str,
               tools_used: List[str] | None = None,
               new_severity: str | None = None,
               additional_devices: List[str] | None = None) -> Optional[Situation]:
        """Add evidence to an existing situation."""
        self._load_from_db()

        with self._lock:
            sit = self._situations.get(sit_id)
            if not sit or sit.resolved:
                return None

            now = time.time()
            sit.observations.append({
                "timestamp": now,
                "text": observation_text,
                "tools_used": tools_used or [],
            })
            sit.updated_at = now

            if new_severity and _severity_rank(new_severity) > _severity_rank(sit.severity):
                sit.severity = new_severity

            if additional_devices:
                for d in additional_devices:
                    if d not in sit.devices:
                        sit.devices.append(d)

            snapshot = self._snapshot(sit)

        self._persist_snapshot(snapshot)
        return sit

    def escalate(self, sit_id: str, reason: str = "") -> Optional[Situation]:
        """Mark situation as escalated — requires operator attention."""
        self._load_from_db()

        with self._lock:
            sit = self._situations.get(sit_id)
            if not sit or sit.resolved:
                return None
            sit.escalated = True
            sit.updated_at = time.time()
            snapshot = self._snapshot(sit)

        self._persist_snapshot(snapshot)
        logger.info(f"Situation escalated: {sit_id} — {reason}")
        return sit

    def resolve(self, sit_id: str, reason: str = "auto") -> Optional[Situation]:
        """Mark situation as resolved."""
        self._load_from_db()

        with self._lock:
            sit = self._situations.get(sit_id)
            if not sit:
                return None
            sit.resolved = True
            sit.resolve_reason = reason
            sit.updated_at = time.time()
            snapshot = self._snapshot(sit)

        self._persist_snapshot(snapshot)
        logger.info(f"Situation resolved: {sit_id} — {reason}")
        return sit

    def find_matching(self, hypothesis_id: str,
                      devices: List[str] | None = None) -> Optional[Situation]:
        """
        Find an open situation that matches this hypothesis + device set.
        Used to decide whether to create a new situation or update existing.
        """
        self._load_from_db()

        with self._lock:
            for sit in self._situations.values():
                if sit.resolved:
                    continue
                if sit.hypothesis_id != hypothesis_id:
                    continue
                # Same hypothesis — check device overlap
                if devices:
                    overlap = set(sit.devices) & set(devices)
                    if overlap:
                        return sit
                else:
                    # No devices to match — same hypothesis is enough
                    return sit
        return None

    def get_open(self, limit: int = 20) -> List[dict]:
        """Get open situations sorted by severity then recency."""
        self._load_from_db()

        with self._lock:
            open_sits = [s for s in self._situations.values() if not s.resolved]

        open_sits.sort(key=lambda s: (_severity_rank(s.severity), s.updated_at), reverse=True)
        return [_serialize_situation(s) for s in open_sits[:limit]]

    def get_escalated(self, limit: int = 20) -> List[dict]:
        """Get escalated situations."""
        self._load_from_db()

        with self._lock:
            escalated = [s for s in self._situations.values()
                         if s.escalated and not s.resolved]

        escalated.sort(key=lambda s: s.updated_at, reverse=True)
        return [_serialize_situation(s) for s in escalated[:limit]]

    def get_all(self, include_resolved: bool = False, limit: int = 50) -> List[dict]:
        """Get all situations."""
        self._load_from_db()

        with self._lock:
            sits = list(self._situations.values())
            if not include_resolved:
                sits = [s for s in sits if not s.resolved]

        sits.sort(key=lambda s: s.updated_at, reverse=True)
        return [_serialize_situation(s) for s in sits[:limit]]

    def auto_resolve_stale(self, max_age_minutes: float = 60):
        """Auto-resolve situations that haven't been updated recently."""
        self._load_from_db()
        cutoff = time.time() - (max_age_minutes * 60)

        with self._lock:
            stale = [s for s in self._situations.values()
                     if not s.resolved and s.updated_at < cutoff]

        for sit in stale:
            self.resolve(sit.id, reason=f"Auto-resolved: no update in {max_age_minutes:.0f}min")

    @staticmethod
    def _snapshot(sit: Situation) -> dict:
        """Take a point-in-time snapshot of a situation for persistence.
        Must be called under self._lock."""
        return {
            "id": sit.id,
            "hypothesis_id": sit.hypothesis_id,
            "summary": sit.summary,
            "severity": sit.severity,
            "devices": json.dumps(list(sit.devices)),
            "observations": json.dumps(list(sit.observations), default=str),
            "created_at": sit.created_at,
            "updated_at": sit.updated_at,
            "escalated": sit.escalated,
            "resolved": sit.resolved,
            "resolve_reason": sit.resolve_reason,
        }

    @staticmethod
    def _persist_snapshot(snapshot: dict):
        """Queue a pre-built snapshot for DB write (no lock needed)."""
        try:
            from state import state
            state.write_queue.put(("situation_upsert", snapshot))
        except Exception as e:
            logger.error(f"Failed to persist situation {snapshot.get('id')}: {e}")


# ═══════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════

_SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

def _severity_rank(sev: str) -> int:
    return _SEVERITY_ORDER.get(sev, 0)


def _serialize_situation(sit: Situation) -> dict:
    return {
        "id": sit.id,
        "hypothesis_id": sit.hypothesis_id,
        "summary": sit.summary,
        "severity": sit.severity,
        "devices": sit.devices,
        "observation_count": sit.observation_count,
        "last_observation": sit.observations[-1]["text"] if sit.observations else "",
        "created_at": sit.created_at,
        "updated_at": sit.updated_at,
        "age_minutes": round(sit.age_minutes, 1),
        "escalated": sit.escalated,
        "resolved": sit.resolved,
        "resolve_reason": sit.resolve_reason,
    }
