"""
Aegis-6 Agent Core — single reasoning engine.

Yields event tuples as the agent thinks, calls tools, and answers.
Both agent_loop (sync) and agent_stream (SSE) are thin adapters over this.

Event protocol:
  ("thinking", {"thought": str})
  ("tool_call", {"tool": str, "args": dict})
  ("tool_result", {"tool": str, "summary": str})
  ("token", {"text": str})
  ("done", {"answer": str, "tool_log": list})
  ("error", {"error": str})
"""

import json
import time
import logging
from typing import Generator, Iterator, Optional, Tuple, Any

from config import CONFIG
from agent_tools import TOOL_SCHEMAS, execute_tool, truncate_result

logger = logging.getLogger(__name__)

MAX_ITERATIONS = 5

# ═══════════════════════════════════════════════════════════════════
#  Shared Infrastructure
# ═══════════════════════════════════════════════════════════════════

def build_tool_descriptions() -> str:
    """Format tool schemas as text for the ReAct prompt."""
    lines = []
    for t in TOOL_SCHEMAS:
        params = t.get("parameters", {}).get("properties", {})
        param_str = ", ".join(
            f"{k}: {v.get('type', 'string')}"
            for k, v in params.items()
        )
        lines.append(f"  {t['name']}({param_str})\n    {t['description']}")
    return "\n\n".join(lines)


def build_tools_openai() -> list:
    """Build OpenAI-compatible tool definitions from TOOL_SCHEMAS."""
    return [{
        "type": "function",
        "function": {
            "name": s["name"],
            "description": s["description"],
            "parameters": s.get("parameters", {"type": "object", "properties": {}}),
        },
    } for s in TOOL_SCHEMAS]


REACT_TEMPLATE = """You are Aegis Analyst, an RF security analyst embedded in Aegis-6.
You have access to tools that query live WiFi/BLE sensor data, alerts, and detections.

AVAILABLE TOOLS:
{tool_descriptions}

INSTRUCTIONS:
- To use a tool, respond with EXACTLY this format (one tool per turn):
  THOUGHT: <your reasoning about what to investigate>
  ACTION: <tool_name>
  ACTION_INPUT: <json parameters>

- When you have enough information to answer, respond with:
  THOUGHT: <final reasoning>
  ANSWER: <your response to the operator>

- Always cite specific BSSIDs, signal levels, and timestamps in your answers.
- If a device looks safe to whitelist, explain why. If not, explain the risk.
- Be concise. No filler. Cite evidence.

RULES:
- Maximum {max_iterations} tool calls per question.
- Never fabricate data. Only reference what tools return.
- For authorize_device: ONLY call when operator explicitly confirms. Suggest first.
"""


def parse_react_response(text: str) -> Tuple:
    """
    Parse a ReAct-format LLM response.
    Returns (thought, action, action_input, answer).
    """
    thought = None
    action = None
    action_input = None
    answer = None

    lines = text.strip().split("\n")
    i = 0
    while i < len(lines):
        line = lines[i].strip()

        if line.upper().startswith("THOUGHT:"):
            thought = line.split(":", 1)[1].strip()

        elif line.upper().startswith("ACTION:"):
            action = line.split(":", 1)[1].strip()

        elif line.upper().startswith("ACTION_INPUT:"):
            raw = line.split(":", 1)[1].strip()
            if not raw.startswith("{"):
                raw = "{}"
            else:
                while i + 1 < len(lines) and not lines[i + 1].strip().upper().startswith(
                    ("THOUGHT:", "ACTION:", "ANSWER:", "OBSERVATION:")
                ):
                    i += 1
                    raw += "\n" + lines[i].strip()
            try:
                action_input = json.loads(raw)
            except json.JSONDecodeError:
                action_input = {}

        elif line.upper().startswith("ANSWER:"):
            answer_lines = [line.split(":", 1)[1].strip()]
            for j in range(i + 1, len(lines)):
                if not lines[j].strip().upper().startswith(("THOUGHT:", "ACTION:")):
                    answer_lines.append(lines[j])
                else:
                    break
            answer = "\n".join(answer_lines).strip()
            break

        i += 1

    return thought, action, action_input, answer


def _execute_and_log(tool_name: str, args: dict, tool_log: list) -> str:
    """Execute a tool, log it, return the truncated result string."""
    if not isinstance(args, dict):
        args = {}
    try:
        result: dict = execute_tool(tool_name, args)
    except Exception as e:
        logger.error(f"Tool execution failed for {tool_name}: {e}")
        result = {"error": str(e)}
    result_str = truncate_result(result)
    tool_log.append({
        "tool": tool_name,
        "args": args,
        "result_summary": result_str[:200],
        "timestamp": time.time(),
    })
    return result_str


def _parse_tool_args(raw: str) -> dict:
    """Parse JSON tool arguments, returning {} on failure."""
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def build_messages(system_prompt: str, user_message: str,
                   chat_history: list | None = None) -> list:
    """Assemble the full message list with ReAct system prompt."""
    cfg = CONFIG.get("agent", {})
    react_system = REACT_TEMPLATE.format(
        tool_descriptions=build_tool_descriptions(),
        max_iterations=cfg.get("max_iterations", MAX_ITERATIONS),
    )
    full_system = f"{system_prompt}\n\n{react_system}"

    messages = [{"role": "system", "content": full_system}]
    for msg in (chat_history or []):
        messages.append({"role": msg["role"], "content": msg["content"]})
    messages.append({"role": "user", "content": user_message})
    return messages


def _completion_kwargs(cfg: dict) -> dict:
    """Common kwargs for chat.completions.create."""
    return {
        "temperature": cfg.get("temperature", 0.2),
        "max_tokens": cfg.get("max_tokens", 2048),
    }


# ═══════════════════════════════════════════════════════════════════
#  Core Reasoning Generator
# ═══════════════════════════════════════════════════════════════════

Event = Tuple  # (event_type: str, data: dict)


def reason(client, model: str, system_prompt: str,
           user_message: str, chat_history: list | None = None,
           stream_tokens: bool = False) -> Iterator[Event]:
    """
    Single reasoning engine. Yields event tuples as the agent works.

    Args:
        stream_tokens: If True, attempt LLM streaming for token-by-token output.
                      If False, get full responses (faster for batch/patrol).

    Tries native function calling first, falls back to ReAct.
    Final event is always ("done", ...) or ("error", ...).
    """
    cfg = CONFIG.get("agent", {})
    messages = build_messages(system_prompt, user_message, chat_history)
    tool_log: list[Any] = []
    use_native = cfg.get("native_tool_calling", True)

    if use_native:
        try:
            result = yield from _reason_native(
                client, model, list(messages), cfg, tool_log, stream_tokens)
            if result is not None:
                return
            logger.info("Native tool calling not supported, falling back to ReAct")
        except GeneratorExit:
            raise
        except Exception as e:
            logger.debug(f"Native tool call attempt failed: {e}")

    yield from _reason_react(client, model, messages, cfg, tool_log, stream_tokens)


def _reason_native(client, model: str, messages: list, cfg: dict,
                   tool_log: list, stream_tokens: bool) -> Generator[Event, None, Optional[bool]]:
    """
    Native function calling path.
    Returns True when complete, None to signal ReAct fallback.
    """
    tools = build_tools_openai()
    max_iter = cfg.get("max_iterations", MAX_ITERATIONS)
    ckw = _completion_kwargs(cfg)

    for _iteration in range(max_iter):
        # Attempt streaming or non-streaming based on caller preference
        if stream_tokens:
            result = yield from _native_iteration_streaming(
                client, model, messages, tools, ckw, tool_log)
        else:
            result = yield from _native_iteration_batch(
                client, model, messages, tools, ckw, tool_log)

        if result is None:
            return None  # signal ReAct fallback
        if result is True:
            return True  # done

    yield ("done", {"answer": "Investigation limit reached.", "tool_log": tool_log})
    return True


def _native_iteration_streaming(client, model, messages, tools, ckw, tool_log):
    """One iteration of native tool calling with LLM streaming.
    Returns True=done, None=fallback to ReAct, False=continue looping."""
    try:
        resp = client.chat.completions.create(
            model=model, messages=messages, tools=tools, stream=True, **ckw)
    except Exception as e:
        err = str(e).lower()
        if "tool" in err or "function" in err:
            return None
        if "stream" in err:
            # Fall back to batch within native path
            return (yield from _native_iteration_batch(
                client, model, messages, tools, ckw, tool_log))
        yield ("error", {"error": str(e)})
        return True

    content_parts = []
    tool_calls_acc = {}

    for chunk in resp:
        delta = chunk.choices[0].delta if chunk.choices else None
        if not delta:
            continue

        if delta.content:
            content_parts.append(delta.content)
            yield ("token", {"text": delta.content})

        if delta.tool_calls:
            for tc_delta in delta.tool_calls:
                idx = tc_delta.index
                if idx not in tool_calls_acc:
                    tool_calls_acc[idx] = {
                        "id": getattr(tc_delta, 'id', f"call_{idx}") or f"call_{idx}",
                        "name": "", "arguments": "",
                    }
                if tc_delta.function:
                    if tc_delta.function.name:
                        tool_calls_acc[idx]["name"] = tc_delta.function.name
                    if tc_delta.function.arguments:
                        tool_calls_acc[idx]["arguments"] += tc_delta.function.arguments

    full_content = "".join(content_parts)

    if not tool_calls_acc:
        yield ("done", {"answer": full_content, "tool_log": tool_log})
        return True

    return (yield from _process_native_tool_calls(
        messages, full_content, tool_calls_acc, tool_log))


def _native_iteration_batch(client, model, messages, tools, ckw, tool_log):
    """One iteration of native tool calling without streaming.
    Returns True=done, None=fallback to ReAct, False=continue looping."""
    try:
        resp = client.chat.completions.create(
            model=model, messages=messages, tools=tools, **ckw)
    except Exception as e:
        err = str(e).lower()
        if "tool" in err or "function" in err:
            return None
        yield ("error", {"error": str(e)})
        return True

    msg = resp.choices[0].message

    if not msg.tool_calls:
        content = msg.content or ""
        yield ("token", {"text": content})
        yield ("done", {"answer": content, "tool_log": tool_log})
        return True

    # Build tool_calls_acc from the response for shared processing
    messages.append(msg)
    for tc in msg.tool_calls:
        fn_name = tc.function.name
        fn_args = _parse_tool_args(tc.function.arguments)
        yield ("tool_call", {"tool": fn_name, "args": fn_args})
        result_str = _execute_and_log(fn_name, fn_args, tool_log)
        yield ("tool_result", {"tool": fn_name, "summary": result_str[:500]})
        messages.append({"role": "tool", "tool_call_id": tc.id, "content": result_str})

    return False  # continue looping


def _process_native_tool_calls(messages, content, tool_calls_acc, tool_log):
    """Process accumulated streaming tool calls. Returns False to continue looping."""
    assistant_msg = {"role": "assistant", "content": content or None}
    tc_list = []
    for idx in sorted(tool_calls_acc):
        tc = tool_calls_acc[idx]
        tc_list.append({
            "id": tc["id"], "type": "function",
            "function": {"name": tc["name"], "arguments": tc["arguments"]},
        })
    assistant_msg["tool_calls"] = tc_list
    messages.append(assistant_msg)

    for tc_data in tc_list:
        fn_name = tc_data["function"]["name"]
        fn_args = _parse_tool_args(tc_data["function"]["arguments"])
        yield ("tool_call", {"tool": fn_name, "args": fn_args})
        result_str = _execute_and_log(fn_name, fn_args, tool_log)
        yield ("tool_result", {"tool": fn_name, "summary": result_str[:500]})
        messages.append({
            "role": "tool", "tool_call_id": tc_data["id"], "content": result_str,
        })

    return False  # continue looping


def _reason_react(client, model: str, messages: list, cfg: dict,
                  tool_log: list, stream_tokens: bool) -> Iterator[Event]:
    """ReAct text-based tool use path."""
    max_iter = cfg.get("max_iterations", MAX_ITERATIONS)
    ckw = _completion_kwargs(cfg)

    for _iteration in range(max_iter):
        text = yield from _react_get_response(
            client, model, messages, ckw, stream_tokens)
        if text is None:
            return  # error already yielded

        thought, action, action_input, answer = parse_react_response(text)

        if thought:
            yield ("thinking", {"thought": thought})

        if answer:
            yield ("token", {"text": answer})
            yield ("done", {"answer": answer, "tool_log": tool_log})
            return

        if action:
            yield ("tool_call", {"tool": action, "args": action_input or {}})
            result_str = _execute_and_log(action, action_input or {}, tool_log)
            yield ("tool_result", {"tool": action, "summary": result_str[:500]})
            messages.append({"role": "assistant", "content": text})
            messages.append({"role": "user", "content": f"OBSERVATION: {result_str}"})
        else:
            yield ("token", {"text": text})
            yield ("done", {"answer": text, "tool_log": tool_log})
            return

    yield ("done", {"answer": "Investigation limit reached.", "tool_log": tool_log})


def _react_get_response(client, model, messages, ckw, stream_tokens):
    """Get LLM response for ReAct iteration. Returns text or None on error."""
    try:
        if stream_tokens:
            try:
                resp = client.chat.completions.create(
                    model=model, messages=messages, stream=True, **ckw)
                parts = []
                for chunk in resp:
                    delta = chunk.choices[0].delta if chunk.choices else None
                    if delta and delta.content:
                        parts.append(delta.content)
                return "".join(parts)
            except Exception:
                pass  # fall through to non-streaming

        resp = client.chat.completions.create(
            model=model, messages=messages, **ckw)
        return resp.choices[0].message.content or ""
    except Exception as e:
        logger.error(f"LLM API error: {e}")
        yield ("error", {"error": str(e)})
        return None
