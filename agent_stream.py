"""
Aegis-6 Agent Streaming
Thin SSE adapter over agent_core.reason().

Maps event tuples from the core reasoning engine to SSE-formatted strings.

Events:
  event: thinking    data: {"thought": "..."}
  event: tool_call   data: {"tool": "query_devices", "args": {...}}
  event: tool_result data: {"tool": "query_devices", "summary": "..."}
  event: token       data: {"text": "partial answer text"}
  event: done        data: {"answer": "...", "tools_used": [...]}
  event: error       data: {"error": "..."}
"""

import json
import logging
from typing import Any, Callable, Iterator

from agent_core import reason

logger = logging.getLogger(__name__)


def _sse_event(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


def _emit_done(answer: str, tool_log: list, on_done: Callable[[str], Any] | None = None) -> str:
    """Build a done SSE event and fire the on_done callback if provided."""
    if on_done:
        on_done(answer)
    return _sse_event("done", {
        "answer": answer,
        "tools_used": [t["tool"] for t in tool_log],
    })


def stream_chat(client, model: str, system_prompt: str,
                user_message: str, chat_history: list | None = None,
                on_done: Callable[[str], Any] | None = None) -> Iterator[str]:
    """
    Generator that yields SSE-formatted strings as the agent reasons.
    on_done: optional callback invoked with the final answer string.
    """
    for event_type, data in reason(
        client, model, system_prompt, user_message,
        chat_history=chat_history, stream_tokens=True,
    ):
        if event_type == "done":
            yield _emit_done(data["answer"], data["tool_log"], on_done)
        elif event_type == "error":
            yield _sse_event("error", data)
        else:
            # thinking, tool_call, tool_result, token — pass through
            yield _sse_event(event_type, data)
