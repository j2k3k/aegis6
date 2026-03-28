"""
Aegis-6 Agent Reasoning Loop
Thin synchronous adapter over agent_core.reason().

Public API:
  run_agent_loop()      — chat and hunt mode
  run_patrol_hypothesis() — patrol hypothesis checks
"""

import logging
from typing import List, Dict, Tuple

from config import CONFIG
from agent_core import (
    reason, build_messages, build_tool_descriptions, parse_react_response,
    REACT_TEMPLATE, MAX_ITERATIONS,
)

logger = logging.getLogger(__name__)

# Backward-compatible aliases for imports from other modules
_build_tool_descriptions = build_tool_descriptions
_parse_react_response = parse_react_response


# ═══════════════════════════════════════════════════════════════════
#  Public Interface
# ═══════════════════════════════════════════════════════════════════

def run_agent_loop(
    client,
    model: str,
    system_prompt: str,
    user_message: str,
    chat_history: list = None,
    mode: str = "chat",
) -> Tuple[str, List[dict]]:
    """
    Run the agent reasoning loop synchronously.

    Consumes the core generator, discards intermediate events,
    and returns (answer_text, tool_log).
    """
    answer = ""
    tool_log = []

    for event_type, data in reason(
        client, model, system_prompt, user_message,
        chat_history=chat_history, stream_tokens=False,
    ):
        if event_type == "done":
            answer = data["answer"]
            tool_log = data["tool_log"]
        elif event_type == "error":
            answer = f"Agent error: {data['error']}"

    return answer, tool_log


def run_patrol_hypothesis(
    client,
    model: str,
    system_prompt: str,
    hypothesis: dict,
) -> Tuple[str, List[dict]]:
    """
    Run a single patrol hypothesis check.
    Returns (finding_text, tool_log).
    """
    cfg = CONFIG.get("agent", {})
    prompt = hypothesis["prompt"].format(
        interval=cfg.get("review_interval", 60) // 60,
    )

    user_msg = (
        f"PATROL CHECK: {hypothesis['id']}\n\n{prompt}\n\n"
        "If you find something notable, describe it concisely with evidence. "
        "If nothing notable, respond with exactly: ANSWER: Nothing notable."
    )

    return run_agent_loop(
        client=client,
        model=model,
        system_prompt=system_prompt,
        user_message=user_msg,
        mode="patrol",
    )


# ═══════════════════════════════════════════════════════════════════
#  Patrol Hypotheses
# ═══════════════════════════════════════════════════════════════════

HUNT_HYPOTHESIS = {
    "id": "hunt_target_analysis",
    "prompt": (
        "Hunt mode is ACTIVE. Use query_hunt_telemetry to get the current hunt "
        "state, then query_device_detail on the target MAC. Provide tactical "
        "analysis:\n"
        "1. Is the target getting warmer or colder? What does the velocity suggest?\n"
        "2. Any AirSnitch indicators (SN anomalies, RSSI jumps) on the target?\n"
        "3. Any alerts associated with this device?\n"
        "4. Based on the zone and trend, suggest a next move (keep heading this "
        "direction, try a different angle, target may be behind a wall, etc.)\n"
        "5. If bearing data is available, incorporate it into guidance.\n"
        "Be concise — the operator is actively moving and needs quick intel."
    ),
}

PATROL_HYPOTHESES = [
    {
        "id": "whitelist_suggestions",
        "prompt": (
            "Check for unauthorized devices that have been stable on the network "
            "for a while and look like legitimate infrastructure. Use suggest_whitelist "
            "to find candidates. Summarize any strong candidates the operator should "
            "consider authorizing to reduce alert noise."
        ),
    },
    {
        "id": "alert_accumulation",
        "prompt": (
            "Look for devices with multiple different alert types in the last "
            "{interval} minutes. A single LOW alert is noise, but 3+ different "
            "alert types on one device is a pattern. Use query_alerts and "
            "query_device_detail to investigate."
        ),
    },
    {
        "id": "airsnitch_anomalies",
        "prompt": (
            "Check for devices with elevated AirSnitch indicators (SN anomalies, "
            "RSSI jumps) that haven't triggered high-severity alerts yet. These "
            "may be slow-developing evil twin or MAC spoofing attacks. Use "
            "query_environment_summary then query_airsnitch on suspicious devices."
        ),
    },
    {
        "id": "new_device_triage",
        "prompt": (
            "Look for recently appeared unauthorized devices (last {interval} minutes). "
            "For each, check vendor, security posture, signal stability, and any alerts. "
            "Flag anything that looks like attack infrastructure (software AP, open network, "
            "known attack tool OUI)."
        ),
    },
    {
        "id": "noise_assessment",
        "prompt": (
            "Assess the current noise level. How many unauthorized devices are there? "
            "Are most of them likely legitimate (known vendors, good security, stable signals)? "
            "If the unauthorized count is high, suggest using suggest_whitelist to identify "
            "candidates for bulk authorization."
        ),
    },
]
