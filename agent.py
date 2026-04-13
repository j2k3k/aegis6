"""
Aegis-6 AI Agent ("Aegis Analyst")
Local-first LLM-powered RF security analyst running on Ollama.

Tool-augmented reasoning loop: the agent queries live state through typed
tools (query_devices, suggest_whitelist, etc.) instead of getting context dumps.

Follows btrpa pattern: completely optional, graceful degradation.
Without this: rules engine handles all detection (app works identically).
With this: adds chat interface + background patrol review + whitelist suggestions.

Config (aegis6.yaml):
    agent:
      enabled: true
      provider: "ollama"           # ollama (default), openai, or custom
      model: "llama3.1:8b"         # any Ollama model
      base_url: "http://localhost:11434/v1"  # auto-set for ollama
      auto_review: true            # enable background patrol
      review_interval: 120         # seconds between patrol cycles

Requires: pip install openai  (used as Ollama's OpenAI-compatible client)
"""

import os
import time
import logging
import threading
from typing import List
from collections import deque
from dataclasses import dataclass, field

from config import CONFIG
from state import state

logger = logging.getLogger(__name__)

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
- Suggest concrete next steps (authorize, investigate, adjust thresholds)
- Distinguish between confirmed threats and anomalies worth watching
- Reference specific BSSIDs, SSIDs, and signal characteristics
- When devices look safe, proactively suggest whitelisting to reduce noise

You are a helpful analyst, not an alarmist. Not every anomaly is an attack.
Help the operator separate signal from noise efficiently."""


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
    tools_used: List[str] = field(default_factory=list)


class AegisAgent:
    """
    Tool-augmented LLM analyst with two modes:
    1. Interactive chat — operator asks, agent investigates with tools
    2. Background patrol — hypothesis-driven sweeps for missed threats + noise reduction
    """

    def __init__(self):
        self._chat_history: deque = deque(maxlen=50)
        self._findings: deque = deque(maxlen=100)
        self._lock = threading.Lock()
        self._client = None
        self._model = ""
        self._init_client()

    def _init_client(self):
        cfg = CONFIG.get("agent", {})
        provider = cfg.get("provider", "ollama")
        api_key = cfg.get("api_key") or os.environ.get("AEGIS_AGENT_API_KEY", "")
        base_url = cfg.get("base_url", "")
        self._model = cfg.get("model", "llama3.1:8b")

        try:
            from openai import OpenAI

            kwargs = {}

            if provider == "ollama":
                kwargs["base_url"] = base_url or "http://localhost:11434/v1"
                kwargs["api_key"] = "ollama"
            else:
                if not api_key:
                    logger.warning("Agent: No API key configured")
                    return
                kwargs["api_key"] = api_key
                if base_url:
                    kwargs["base_url"] = base_url

            self._client = OpenAI(**kwargs)
            logger.info(f"Agent: {provider} client ready (model: {self._model})")

        except ImportError:
            logger.warning("Agent: 'openai' package not installed. pip install openai")
        except Exception as e:
            logger.error(f"Agent init failed: {e}")

    @property
    def available(self) -> bool:
        return self._client is not None

    def chat(self, user_message: str) -> str:
        """Interactive chat — agent investigates with tools and responds."""
        if not self.available:
            return "Agent not available. Is Ollama running? (ollama serve)"

        try:
            from agent_loop import run_agent_loop
        except ImportError as e:
            logger.error(f"Agent loop import failed: {e}")
            return f"Agent error: {e}"

        cfg = CONFIG.get("agent", {})
        system = cfg.get("system_prompt") or SYSTEM_PROMPT

        # Build chat history for context
        with self._lock:
            history = [
                {"role": m.role, "content": m.content}
                for m in self._chat_history
            ]

        try:
            answer, tool_log = run_agent_loop(
                client=self._client,
                model=self._model,
                system_prompt=system,
                user_message=user_message,
                chat_history=history,
                mode="chat",
            )

            with self._lock:
                self._chat_history.append(ChatMessage("user", user_message, time.time()))
                self._chat_history.append(ChatMessage("assistant", answer, time.time()))

            if tool_log:
                tools_str = ", ".join(t["tool"] for t in tool_log)
                logger.debug(f"Agent chat used tools: {tools_str}")

            return answer

        except Exception as e:
            logger.error(f"Agent chat error: {e}")
            return f"Agent error: {e}"

    def background_review(self) -> List[AgentFinding]:
        """
        Patrol mode — run targeted hypothesis checks.
        Returns findings that may warrant alerts or operator attention.
        """
        if not self.available:
            return []

        try:
            from agent_loop import run_patrol_hypothesis, PATROL_HYPOTHESES, HUNT_HYPOTHESIS
        except ImportError as e:
            logger.error(f"Agent loop import failed: {e}")
            return []

        cfg = CONFIG.get("agent", {})
        system = cfg.get("system_prompt") or SYSTEM_PROMPT
        findings = []

        # Build hypothesis list — include hunt analysis when hunt is active
        hypotheses = list(PATROL_HYPOTHESES)
        hm = getattr(state, 'hunt_mode', None)
        if hm and hm.active:
            hypotheses.insert(0, HUNT_HYPOTHESIS)  # prioritize hunt target

        for hypothesis in hypotheses:
            try:
                answer, tool_log = run_patrol_hypothesis(
                    client=self._client,
                    model=self._model,
                    system_prompt=system,
                    hypothesis=hypothesis,
                )

                # Skip "nothing notable" responses
                if not answer or "nothing notable" in answer.lower():
                    continue

                finding = AgentFinding(
                    summary=f"[{hypothesis['id']}] {answer[:200]}",
                    severity="LOW",  # patrol findings start low
                    devices=[],
                    details=answer,
                    timestamp=time.time(),
                    tools_used=[t["tool"] for t in tool_log],
                )

                # Elevate severity based on content
                answer_lower = answer.lower()
                if any(w in answer_lower for w in ("critical", "evil twin", "pineapple", "attack")):
                    finding.severity = "HIGH"
                elif any(w in answer_lower for w in ("suspicious", "anomal", "elevated", "unusual")):
                    finding.severity = "MEDIUM"

                findings.append(finding)
                with self._lock:
                    self._findings.append(finding)

                # Track as situation for cross-cycle correlation
                tracker = state.situation_tracker
                if tracker:
                    existing = tracker.find_matching(hypothesis['id'], finding.devices)
                    if existing:
                        tracker.update(
                            existing.id, answer[:500],
                            tools_used=finding.tools_used,
                            new_severity=finding.severity,
                            additional_devices=finding.devices,
                        )
                    else:
                        tracker.create(
                            hypothesis_id=hypothesis['id'],
                            summary=finding.summary[:200],
                            severity=finding.severity,
                            devices=finding.devices,
                            observation_text=answer[:500],
                            tools_used=finding.tools_used,
                        )

                logger.info(f"Patrol [{hypothesis['id']}]: {finding.severity} finding")

            except Exception as e:
                logger.debug(f"Patrol hypothesis {hypothesis['id']} error: {e}")
                continue

        # Auto-resolve stale situations not seen recently
        tracker = state.situation_tracker
        if tracker:
            tracker.auto_resolve_stale(max_age_minutes=60)

        return findings

    def hunt_brief(self) -> str:
        """
        On-demand hunt advisor — run agent analysis focused on the active hunt target.
        Returns tactical intel: target assessment, movement guidance, threat indicators.
        """
        if not self.available:
            return "Agent not available."

        hm = getattr(state, 'hunt_mode', None)
        if not hm or not hm.active:
            return "No active hunt."

        try:
            from agent_loop import run_agent_loop, HUNT_HYPOTHESIS
        except ImportError as e:
            return f"Agent error: {e}"

        cfg = CONFIG.get("agent", {})
        system = cfg.get("system_prompt") or SYSTEM_PROMPT

        # Build a focused hunt context prompt
        telem = hm.get_telemetry_dict()
        target = telem.get("target", {})
        hunt_system = (
            f"{system}\n\n"
            f"HUNT MODE ACTIVE — You are advising an operator physically tracking a device.\n"
            f"Target: {target.get('mac', 'unknown')} | "
            f"SSID: {target.get('ssid', 'unknown')} | "
            f"Vendor: {target.get('vendor', 'unknown')}\n"
            f"Current zone: {telem.get('zone', 'unknown')} | "
            f"Trend: {telem.get('trend', 'unknown')} | "
            f"Filtered RSSI: {telem.get('filtered_rssi', -100):.1f} dBm\n"
            f"Be tactical, concise, and actionable. The operator is moving."
        )

        try:
            answer, tool_log = run_agent_loop(
                client=self._client,
                model=self._model,
                system_prompt=hunt_system,
                user_message=HUNT_HYPOTHESIS["prompt"],
                mode="hunt",
            )
            return answer
        except Exception as e:
            logger.error(f"Hunt brief error: {e}")
            return f"Hunt brief error: {e}"

    def get_findings(self, limit: int = 20) -> List[dict]:
        with self._lock:
            return [
                {
                    "summary": f.summary, "severity": f.severity,
                    "devices": f.devices, "details": f.details,
                    "timestamp": f.timestamp,
                    "tools_used": f.tools_used,
                }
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
    """Background thread — periodic patrol via tool-augmented LLM.

    Re-reads state.agent each iteration so that enabling/replacing the
    agent at runtime is picked up without a process restart.
    """
    cfg = CONFIG.get("agent", {})
    if not cfg.get("enabled") or not cfg.get("auto_review"):
        return

    logger.info("Agent patrol started")
    interval = cfg.get("review_interval", 300)

    while not state.shutdown.is_set():
        state.shutdown.wait(interval)
        if state.shutdown.is_set():
            break

        # Re-read agent each cycle — it may have been enabled/replaced at runtime
        agent = state.agent
        if not agent or not agent.available:
            continue

        try:
            findings = agent.background_review()
            if findings and cfg.get("alert_on_findings", True):
                for f in findings:
                    for bssid in (f.devices or ["N/A"]):
                        state.emit_alert(
                            anomaly_type="AGENT_FINDING",
                            bssid=bssid,
                            severity=f.severity,
                            details=f"[AI Patrol] {f.summary}: {f.details[:500]}",
                        )
                logger.info(f"Agent patrol: {len(findings)} findings")
        except Exception as e:
            logger.error(f"Agent patrol error: {e}")

    logger.info("Agent patrol stopped")
