"""
Aegis-6 AI Agent ("Aegis Analyst")
Optional LLM-powered RF security analyst.

Follows btrpa pattern: completely optional, graceful degradation.
Without this: rules engine handles all detection (app works identically).
With this: adds chat interface + background anomaly review.

Config (aegis6.yaml):
    agent:
      enabled: true
      provider: "openai"
      api_key: "sk-..."
      model: "gpt-4o-mini"

Requires: pip install openai  (only when enabled)
"""

import os
import time
import json
import logging
import threading
from typing import List, Dict, Optional
from collections import deque
from dataclasses import dataclass, field

from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.agent")

SYSTEM_PROMPT = """You are Aegis Analyst, an expert RF security analyst embedded in the
Aegis-6 wireless threat detection platform. You have deep knowledge of:

- WiFi 802.11a/b/g/n/ac/ax/be protocols and security (WPA2/3, PMF/MFP, PMKID)
- Bluetooth Low Energy (BLE) including RPA, IRK resolution, advertisement types
- Common wireless attacks: evil twin, deauth floods, karma/MANA, relay attacks,
  signal spoofing, covert exfiltration, rogue mesh networks
- RF propagation, signal analysis, RSSI interpretation, distance estimation
- Operational security for wireless assessments

You are reviewing live sensor data from Aegis-6. When analyzing:
- Be specific about WHY something is suspicious (cite signal levels, timing, behavior)
- Explain RF concepts in accessible terms when the operator asks
- Suggest concrete next steps (authorize, investigate, adjust thresholds)
- Distinguish between confirmed threats and anomalies worth watching
- Reference specific BSSIDs, SSIDs, and signal characteristics

You are a helpful analyst, not an alarmist. Not every anomaly is an attack."""


@dataclass
class ChatMessage:
    role: str       # "user", "assistant", "system"
    content: str
    timestamp: float = 0.0


@dataclass
class AgentFinding:
    summary: str
    severity: str
    devices: List[str]
    details: str
    timestamp: float = 0.0


class AegisAgent:
    """
    LLM-powered analyst with two modes:
    1. Interactive chat — operator asks questions about the RF environment
    2. Background review — periodic anomaly scan, emits findings as alerts
    """

    def __init__(self):
        self._chat_history: deque = deque(maxlen=50)
        self._findings: deque = deque(maxlen=100)
        self._lock = threading.Lock()
        self._client = None
        self._init_client()

    def _init_client(self):
        cfg = CONFIG.get("agent", {})
        provider = cfg.get("provider", "openai")
        api_key = cfg.get("api_key") or os.environ.get("AEGIS_AGENT_API_KEY", "")
        base_url = cfg.get("base_url", "")

        if not api_key and provider not in ("ollama",):
            logger.warning("Agent: No API key configured")
            return

        try:
            from openai import OpenAI

            kwargs = {"api_key": api_key}
            if base_url:
                kwargs["base_url"] = base_url
            elif provider == "ollama":
                kwargs["base_url"] = "http://localhost:11434/v1"
                kwargs["api_key"] = "ollama"

            self._client = OpenAI(**kwargs)
            logger.info(f"Agent: {provider} client ready (model: {cfg.get('model')})")

        except ImportError:
            logger.warning("Agent: 'openai' package not installed. pip install openai")
        except Exception as e:
            logger.error(f"Agent init failed: {e}")

    @property
    def available(self) -> bool:
        return self._client is not None

    def _build_context(self) -> str:
        """Assemble current environment snapshot for LLM context."""
        cfg = CONFIG.get("agent", {})
        parts = []

        # Active mission
        if state.active_mission:
            m = state.active_mission
            parts.append(f"ACTIVE MISSION: {m.name}"
                         + (f" — {m.description}" if m.description else ""))

        # Live devices
        if cfg.get("include_devices", True):
            with state.lock:
                devices = []
                count = 0
                for bssid, dev in state.device_history.items():
                    if bssid.startswith("deauth_") or count >= cfg.get("max_context_devices", 50):
                        continue
                    count += 1
                    ssid = ""
                    if hasattr(dev, 'last_ssid') and dev.last_ssid:
                        ssid = dev.last_ssid
                    elif dev.ssids_probed:
                        ssid = next(iter(dev.ssids_probed), '')
                    sig = list(dev.signal_history)[-1] if dev.signal_history else -100
                    auth = "✓" if bssid in state.authorized_devices else "✗"
                    devices.append(
                        f"  {bssid} | SSID:{ssid or '(hidden)'} | "
                        f"Vendor:{dev.vendor} | Sig:{sig}dBm | "
                        f"Sec:{dev.security} | HE:{dev.he_capable} | "
                        f"MFP:{dev.mfp_capable} | Auth:{auth}"
                    )
            if devices:
                parts.append(f"LIVE DEVICES ({len(devices)}):\n" + "\n".join(devices))

        # Recent alerts
        if cfg.get("include_alerts", True):
            from database import db_read
            rows = db_read(
                "SELECT timestamp, bssid, anomaly_type, severity, details "
                "FROM alerts ORDER BY timestamp DESC LIMIT ?",
                [cfg.get("max_context_alerts", 30)]
            )
            if rows:
                alerts = [f"  [{r[3]}] {r[2]} on {r[1]}: {r[4]}" for r in rows]
                parts.append(f"RECENT ALERTS ({len(rows)}):\n" + "\n".join(alerts))

        # Active rules with recent hits
        if cfg.get("include_rules", True) and state.rules_engine:
            triggered = [
                f"  {rid}: {r.name} ({r.category.value})"
                for rid, r in state.rules_engine.rules.items()
                if r.enabled and r._last_fired
            ]
            if triggered:
                parts.append("ACTIVE RULES WITH HITS:\n" + "\n".join(triggered))

        return "\n\n".join(parts)

    def chat(self, user_message: str) -> str:
        """Interactive chat with environment context."""
        if not self.available:
            return "Agent not available. Check API key and provider config."

        cfg = CONFIG.get("agent", {})
        system = cfg.get("system_prompt") or SYSTEM_PROMPT
        context = self._build_context()

        messages = [
            {"role": "system", "content": f"{system}\n\n--- CURRENT ENVIRONMENT ---\n{context}"},
        ]
        with self._lock:
            for msg in self._chat_history:
                messages.append({"role": msg.role, "content": msg.content})
        messages.append({"role": "user", "content": user_message})

        try:
            resp = self._client.chat.completions.create(
                model=cfg.get("model", "gpt-4o-mini"),
                messages=messages,
                temperature=cfg.get("temperature", 0.3),
                max_tokens=cfg.get("max_tokens", 1024),
            )
            reply = resp.choices[0].message.content

            with self._lock:
                self._chat_history.append(ChatMessage("user", user_message, time.time()))
                self._chat_history.append(ChatMessage("assistant", reply, time.time()))

            return reply

        except Exception as e:
            logger.error(f"Agent chat error: {e}")
            return f"Agent error: {e}"

    def background_review(self) -> List[AgentFinding]:
        """Periodic analysis — returns findings that may warrant alerts."""
        if not self.available:
            return []

        cfg = CONFIG.get("agent", {})
        context = self._build_context()
        if not context.strip():
            return []

        prompt = (
            "Review the current environment data. Identify anomalous devices or "
            "patterns the rule-based system might miss. Focus on:\n"
            "- Unusual behavior patterns or device attribute combinations\n"
            "- Suspicious timing correlations\n"
            "- Devices warranting operator attention\n\n"
            "Respond ONLY with a JSON array. Each finding:\n"
            '{"summary": "...", "severity": "LOW|MEDIUM|HIGH|CRITICAL", '
            '"devices": ["bssid1"], "details": "..."}\n\n'
            "If nothing notable, respond with: []"
        )

        try:
            resp = self._client.chat.completions.create(
                model=cfg.get("model", "gpt-4o-mini"),
                messages=[
                    {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{context}"},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.2,
                max_tokens=cfg.get("max_tokens", 1024),
            )

            text = resp.choices[0].message.content.strip()
            if text.startswith("```"):
                text = text.split("\n", 1)[-1].rsplit("```", 1)[0]

            findings_raw = json.loads(text)
            findings = []
            for f in findings_raw:
                finding = AgentFinding(
                    summary=f.get("summary", ""),
                    severity=f.get("severity", cfg.get("agent_alert_severity", "MEDIUM")),
                    devices=f.get("devices", []),
                    details=f.get("details", ""),
                    timestamp=time.time(),
                )
                findings.append(finding)
                with self._lock:
                    self._findings.append(finding)

            return findings

        except json.JSONDecodeError:
            logger.debug("Agent review: nothing notable")
            return []
        except Exception as e:
            logger.error(f"Agent review error: {e}")
            return []

    def get_findings(self, limit: int = 20) -> List[dict]:
        with self._lock:
            return [
                {"summary": f.summary, "severity": f.severity,
                 "devices": f.devices, "details": f.details,
                 "timestamp": f.timestamp}
                for f in list(self._findings)[-limit:]
            ]

    def get_chat_history(self) -> List[dict]:
        with self._lock:
            return [
                {"role": m.role, "content": m.content, "timestamp": m.timestamp}
                for m in self._chat_history
            ]

    def clear_history(self):
        with self._lock:
            self._chat_history.clear()


def agent_reviewer():
    """Background thread — periodic anomaly review via LLM."""
    cfg = CONFIG.get("agent", {})
    if not cfg.get("enabled") or not cfg.get("auto_review"):
        return

    agent = state.agent
    if not agent or not agent.available:
        return

    logger.info("Agent background reviewer started")
    interval = cfg.get("review_interval", 60)

    while not state.shutdown.is_set():
        state.shutdown.wait(interval)
        if state.shutdown.is_set():
            break

        try:
            findings = agent.background_review()
            if findings and cfg.get("alert_on_findings"):
                for f in findings:
                    for bssid in (f.devices or [""]):
                        state.emit_alert(
                            anomaly_type="AGENT_FINDING",
                            bssid=bssid or "N/A",
                            severity=f.severity,
                            details=f"[AI] {f.summary}: {f.details}",
                        )
                logger.info(f"Agent review: {len(findings)} findings")
        except Exception as e:
            logger.error(f"Agent reviewer error: {e}")

    logger.info("Agent background reviewer stopped")