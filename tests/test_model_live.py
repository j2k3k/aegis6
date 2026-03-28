#!/usr/bin/env python3
"""
Live Ollama model test harness for Aegis Agent.

Run BEFORE a demo to validate that the agent works end-to-end with a real
Ollama model — not mocks. Tests native tool calling, ReAct fallback,
streaming, tool execution, and response quality.

Usage:
    # Test default model (llama3.1:8b)
    python tests/test_model_live.py

    # Test a specific model
    python tests/test_model_live.py --model mistral

    # Test ReAct fallback explicitly
    python tests/test_model_live.py --force-react

    # Quick smoke test (1 query)
    python tests/test_model_live.py --quick

    # Verbose output
    python tests/test_model_live.py -v

Requires: Ollama running at localhost:11434 with the target model pulled.
"""

import sys
import os
import json
import time
import argparse
import traceback
from typing import List, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════════════════════════════════════════════════════
#  Test Fixtures — seed enough state that tools return real data
# ═══════════════════════════════════════════════════════════════════

def _seed_state():
    """Populate state with synthetic devices/alerts so tools have data to return."""
    from state import state

    now = time.time()

    with state.lock:
        # Add some WiFi devices
        state.device_history = {
            "aa:bb:cc:dd:ee:01": {
                "bssid": "aa:bb:cc:dd:ee:01",
                "ssid": "CorpNet-5G",
                "vendor": "Cisco Systems",
                "channel": 36,
                "frequency": 5180,
                "signal": -45,
                "security": "WPA3-Enterprise",
                "mfp": True,
                "first_seen": now - 3600,
                "last_seen": now - 5,
                "beacon_count": 500,
                "beacon_jitter_std": 1.2,
                "authorized": True,
                "packet_count": 15000,
            },
            "aa:bb:cc:dd:ee:02": {
                "bssid": "aa:bb:cc:dd:ee:02",
                "ssid": "FreeWiFi",
                "vendor": "Unknown",
                "channel": 6,
                "frequency": 2437,
                "signal": -65,
                "security": "OPEN",
                "mfp": False,
                "first_seen": now - 300,
                "last_seen": now - 2,
                "beacon_count": 40,
                "beacon_jitter_std": 8.5,
                "authorized": False,
                "packet_count": 200,
            },
            "aa:bb:cc:dd:ee:03": {
                "bssid": "aa:bb:cc:dd:ee:03",
                "ssid": "CorpNet-5G",
                "vendor": "Netgear",
                "channel": 36,
                "frequency": 5180,
                "signal": -50,
                "security": "WPA2-Personal",
                "mfp": False,
                "first_seen": now - 600,
                "last_seen": now - 10,
                "beacon_count": 100,
                "beacon_jitter_std": 5.1,
                "authorized": False,
                "packet_count": 800,
            },
        }

        state.authorized_devices = {"AA:BB:CC:DD:EE:01"}

        # AirSnitch tracking
        state.mac_seq_tracker = {
            "AA:BB:CC:DD:EE:02": {
                "anomalies": 3,
                "rssi_jumps": 2,
                "sn_gaps": 5,
            },
            "AA:BB:CC:DD:EE:03": {
                "anomalies": 1,
                "rssi_jumps": 0,
                "sn_gaps": 1,
            },
        }

    # Seed some alerts into the database
    try:
        from database import db_write
        alerts = [
            (now - 120, "aa:bb:cc:dd:ee:02", "EVIL_TWIN_CANDIDATE", "HIGH",
             json.dumps({"reason": "SSID 'CorpNet-5G' clone on channel 6, open security"})),
            (now - 60, "aa:bb:cc:dd:ee:02", "BEACON_JITTER_ANOMALY", "MEDIUM",
             json.dumps({"jitter_std": 8.5, "threshold": 5.0})),
            (now - 30, "aa:bb:cc:dd:ee:03", "UNAUTHORIZED_DEVICE", "LOW",
             json.dumps({"vendor": "Netgear", "ssid": "CorpNet-5G"})),
        ]
        for ts, bssid, atype, sev, details in alerts:
            db_write("alert", {
                "timestamp": ts, "bssid": bssid,
                "anomaly_type": atype, "severity": sev, "details": details,
            })
    except Exception:
        pass  # alerts table may not exist in test context


# ═══════════════════════════════════════════════════════════════════
#  Test Cases
# ═══════════════════════════════════════════════════════════════════

TEST_CASES = [
    {
        "id": "basic_query",
        "message": "How many devices are on the network right now?",
        "expect_tools": ["query_devices"],
        "expect_in_answer": ["device", "3"],
        "description": "Agent should call query_devices and report count",
    },
    {
        "id": "device_investigation",
        "message": "Is there anything suspicious about the FreeWiFi network on channel 6?",
        "expect_tools": ["query_devices"],
        "expect_in_answer": ["FreeWiFi", "open", "channel 6"],
        "description": "Agent should investigate the open AP and flag it",
    },
    {
        "id": "alert_check",
        "message": "Show me any high severity alerts.",
        "expect_tools": ["query_alerts"],
        "expect_in_answer": ["EVIL_TWIN", "HIGH"],
        "description": "Agent should find the evil twin alert",
    },
    {
        "id": "whitelist_suggestion",
        "message": "Are there any devices I should consider whitelisting?",
        "expect_tools": ["suggest_whitelist"],
        "expect_in_answer": [],  # content varies by model
        "description": "Agent should use the whitelist suggestion tool",
    },
    {
        "id": "multi_tool",
        "message": "Give me a full threat assessment of device aa:bb:cc:dd:ee:02.",
        "expect_tools": ["query_device_detail"],
        "expect_in_answer": ["aa:bb:cc:dd:ee:02"],
        "description": "Agent should deep-dive the suspicious device",
    },
]


# ═══════════════════════════════════════════════════════════════════
#  Test Runner
# ═══════════════════════════════════════════════════════════════════

class ModelTestResult:
    def __init__(self, test_id: str, description: str):
        self.test_id = test_id
        self.description = description
        self.passed = False
        self.answer = ""
        self.tools_used = []
        self.tool_log = []
        self.duration = 0.0
        self.error = None
        self.warnings = []

    def __str__(self):
        status = "\033[32mPASS\033[0m" if self.passed else "\033[31mFAIL\033[0m"
        return f"  [{status}] {self.test_id} ({self.duration:.1f}s) — {self.description}"


def _check_ollama(base_url: str) -> Tuple[bool, str]:
    """Check if Ollama is reachable."""
    import urllib.request
    try:
        # Strip /v1 to hit the base Ollama API
        url = base_url.replace("/v1", "")
        req = urllib.request.urlopen(f"{url}/api/tags", timeout=5)
        data = json.loads(req.read())
        models = [m["name"] for m in data.get("models", [])]
        return True, ", ".join(models) if models else "(no models pulled)"
    except Exception as e:
        return False, str(e)


def run_sync_test(client, model: str, system_prompt: str,
                  test_case: dict, force_react: bool) -> ModelTestResult:
    """Run a single test case through run_agent_loop."""
    from agent_loop import run_agent_loop
    from config import CONFIG

    result = ModelTestResult(test_case["id"], test_case["description"])

    if force_react:
        CONFIG["agent"]["native_tool_calling"] = False

    start = time.time()
    try:
        answer, tool_log = run_agent_loop(
            client=client,
            model=model,
            system_prompt=system_prompt,
            user_message=test_case["message"],
        )
        result.duration = time.time() - start
        result.answer = answer
        result.tool_log = tool_log
        result.tools_used = [t["tool"] for t in tool_log]

        # Check tool usage
        for expected_tool in test_case["expect_tools"]:
            if expected_tool not in result.tools_used:
                result.warnings.append(f"Expected tool '{expected_tool}' not used")

        # Check answer content
        for expected_text in test_case["expect_in_answer"]:
            if expected_text.lower() not in answer.lower():
                result.warnings.append(f"Expected '{expected_text}' in answer")

        # Basic sanity
        if not answer or len(answer) < 10:
            result.warnings.append("Answer too short or empty")
        if "error" in answer.lower() and "agent error" in answer.lower():
            result.error = answer
        else:
            result.passed = len(result.warnings) == 0

    except Exception as e:
        result.duration = time.time() - start
        result.error = str(e)

    if force_react:
        CONFIG["agent"]["native_tool_calling"] = True

    return result


def run_stream_test(client, model: str, system_prompt: str) -> ModelTestResult:
    """Test streaming path end-to-end."""
    result = ModelTestResult("streaming", "SSE streaming produces token + done events")

    start = time.time()
    try:
        from agent_stream import stream_chat

        final_answer = [None]
        events = []
        for event_str in stream_chat(
            client=client,
            model=model,
            system_prompt=system_prompt,
            user_message="How many devices do you see?",
            on_done=lambda a: final_answer.__setitem__(0, a),
        ):
            # Parse SSE
            lines = event_str.strip().split("\n")
            etype = None
            for line in lines:
                if line.startswith("event: "):
                    etype = line[7:]
                elif line.startswith("data: ") and etype:
                    events.append(etype)

        result.duration = time.time() - start
        result.answer = final_answer[0] or ""

        event_types = set(events)
        if "done" not in event_types:
            result.warnings.append("No 'done' event in stream")
        if "token" not in event_types and "tool_call" not in event_types:
            result.warnings.append("No 'token' or 'tool_call' events — stream may be empty")
        if not result.answer:
            result.warnings.append("on_done callback never fired")

        result.passed = len(result.warnings) == 0

    except Exception as e:
        result.duration = time.time() - start
        result.error = str(e)

    return result


def main():
    parser = argparse.ArgumentParser(description="Live Ollama model test harness")
    parser.add_argument("--model", default=None, help="Model name (default: from config)")
    parser.add_argument("--base-url", default=None, help="Ollama base URL")
    parser.add_argument("--force-react", action="store_true", help="Force ReAct fallback path")
    parser.add_argument("--quick", action="store_true", help="Run only first test case")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    # Initialize config
    from config import CONFIG
    cfg = CONFIG.get("agent", {})
    model = args.model or cfg.get("model", "llama3.1:8b")
    base_url = args.base_url or cfg.get("base_url", "http://localhost:11434/v1")

    print(f"\n\033[1m{'='*60}\033[0m")
    print(f"\033[1m  Aegis Agent — Live Model Test\033[0m")
    print(f"\033[1m{'='*60}\033[0m")
    print(f"  Model:    {model}")
    print(f"  Base URL: {base_url}")
    print(f"  Mode:     {'ReAct (forced)' if args.force_react else 'Native → ReAct fallback'}")

    # Check Ollama connectivity
    ok, info = _check_ollama(base_url)
    if not ok:
        print(f"\n  \033[31mOllama not reachable: {info}\033[0m")
        print(f"  Start Ollama with: ollama serve")
        print(f"  Pull model with:   ollama pull {model}")
        sys.exit(1)
    print(f"  Ollama:   connected ({info})")

    # Initialize OpenAI client
    try:
        from openai import OpenAI
    except ImportError:
        print("\n  \033[31mMissing dependency: pip install openai\033[0m")
        sys.exit(1)

    client = OpenAI(base_url=base_url, api_key="ollama")

    # Verify model is available
    try:
        client.models.retrieve(model)
    except Exception:
        print(f"\n  \033[33mWarning: Could not verify model '{model}' — proceeding anyway\033[0m")

    # Seed test data
    print(f"\n  Seeding test state...")
    _seed_state()

    # Get system prompt
    from agent import SYSTEM_PROMPT
    system = cfg.get("system_prompt") or SYSTEM_PROMPT

    # Run tests
    cases = TEST_CASES[:1] if args.quick else TEST_CASES
    results: List[ModelTestResult] = []

    print(f"\n  Running {len(cases)} test case(s) + streaming test...\n")

    for tc in cases:
        if args.verbose:
            print(f"  → {tc['id']}: {tc['message']}")
        result = run_sync_test(client, model, system, tc, args.force_react)
        results.append(result)
        print(result)

        if args.verbose and result.answer:
            print(f"    Tools: {result.tools_used}")
            print(f"    Answer: {result.answer[:200]}{'...' if len(result.answer) > 200 else ''}")
            for w in result.warnings:
                print(f"    \033[33m⚠ {w}\033[0m")
            if result.error:
                print(f"    \033[31m✗ {result.error}\033[0m")
            print()

    # Streaming test
    if args.verbose:
        print(f"  → streaming: SSE end-to-end")
    stream_result = run_stream_test(client, model, system)
    results.append(stream_result)
    print(stream_result)
    if args.verbose and stream_result.answer:
        print(f"    Answer: {stream_result.answer[:200]}")
        for w in stream_result.warnings:
            print(f"    \033[33m⚠ {w}\033[0m")
        print()

    # Summary
    passed = sum(1 for r in results if r.passed)
    failed = sum(1 for r in results if not r.passed)
    total_time = sum(r.duration for r in results)
    warnings = sum(len(r.warnings) for r in results)

    print(f"\n\033[1m{'─'*60}\033[0m")
    if failed == 0:
        print(f"  \033[32m✓ All {passed} tests passed\033[0m ({total_time:.1f}s total)")
    else:
        print(f"  \033[31m✗ {failed} failed\033[0m, {passed} passed ({total_time:.1f}s total)")
    if warnings > 0:
        print(f"  \033[33m  {warnings} warning(s) — check verbose output\033[0m")
    print(f"\033[1m{'─'*60}\033[0m\n")

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
