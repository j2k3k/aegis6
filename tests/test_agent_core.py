"""
Unit tests for agent_core.py — the shared reasoning engine.
Tests the core generator, parsing, tool helpers, and both native + ReAct paths.
"""

import sys
import os
import json
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.modules.setdefault("openai", MagicMock())

from agent_core import (
    parse_react_response,
    build_tool_descriptions,
    build_tools_openai,
    _parse_tool_args,
    _execute_and_log,
    build_messages,
    reason,
    REACT_TEMPLATE,
    MAX_ITERATIONS,
)


# ═══════════════════════════════════════════════════════════════════
#  ReAct Response Parsing
# ═══════════════════════════════════════════════════════════════════

class TestParseReactResponse(unittest.TestCase):

    def test_parse_thought_action(self):
        text = (
            "THOUGHT: I should check what devices are on the network.\n"
            "ACTION: query_devices\n"
            'ACTION_INPUT: {"limit": 10}'
        )
        thought, action, action_input, answer = parse_react_response(text)
        self.assertEqual(thought, "I should check what devices are on the network.")
        self.assertEqual(action, "query_devices")
        self.assertEqual(action_input, {"limit": 10})
        self.assertIsNone(answer)

    def test_parse_answer(self):
        text = (
            "THOUGHT: I have enough information.\n"
            "ANSWER: The network has 3 unauthorized devices."
        )
        thought, action, action_input, answer = parse_react_response(text)
        self.assertEqual(thought, "I have enough information.")
        self.assertIsNone(action)
        self.assertEqual(answer, "The network has 3 unauthorized devices.")

    def test_parse_multiline_answer(self):
        text = (
            "THOUGHT: Final analysis.\n"
            "ANSWER: Found two issues:\n"
            "1. Evil twin on channel 6\n"
            "2. Deauth flood detected"
        )
        _, _, _, answer = parse_react_response(text)
        self.assertIn("Evil twin", answer)
        self.assertIn("Deauth flood", answer)

    def test_parse_multiline_json(self):
        text = (
            "THOUGHT: Need details.\n"
            "ACTION: query_device_detail\n"
            'ACTION_INPUT: {\n'
            '  "bssid": "AA:BB:CC:DD:EE:FF"\n'
            '}'
        )
        _, action, action_input, _ = parse_react_response(text)
        self.assertEqual(action, "query_device_detail")
        self.assertEqual(action_input["bssid"], "AA:BB:CC:DD:EE:FF")

    def test_parse_invalid_json_defaults_empty(self):
        text = (
            "THOUGHT: Let me check.\n"
            "ACTION: query_devices\n"
            "ACTION_INPUT: not valid json"
        )
        _, _, action_input, _ = parse_react_response(text)
        self.assertEqual(action_input, {})

    def test_parse_no_action_no_answer_returns_nones(self):
        text = "Just some random text without format."
        thought, action, action_input, answer = parse_react_response(text)
        self.assertIsNone(thought)
        self.assertIsNone(action)
        self.assertIsNone(answer)

    def test_parse_case_insensitive(self):
        text = (
            "thought: checking.\n"
            "action: query_alerts\n"
            'action_input: {"severity": "HIGH"}'
        )
        thought, action, action_input, _ = parse_react_response(text)
        self.assertEqual(thought, "checking.")
        self.assertEqual(action, "query_alerts")


# ═══════════════════════════════════════════════════════════════════
#  Tool Helpers
# ═══════════════════════════════════════════════════════════════════

class TestToolHelpers(unittest.TestCase):

    def test_build_tool_descriptions_contains_all_tools(self):
        desc = build_tool_descriptions()
        for name in ("query_devices", "query_alerts", "suggest_whitelist",
                      "authorize_device", "submit_finding"):
            self.assertIn(name, desc)

    def test_build_tool_descriptions_not_empty(self):
        self.assertGreater(len(build_tool_descriptions()), 100)

    def test_build_tools_openai_format(self):
        tools = build_tools_openai()
        self.assertGreater(len(tools), 0)
        for t in tools:
            self.assertEqual(t["type"], "function")
            self.assertIn("name", t["function"])
            self.assertIn("description", t["function"])

    def test_parse_tool_args_valid(self):
        self.assertEqual(_parse_tool_args('{"limit": 5}'), {"limit": 5})

    def test_parse_tool_args_empty(self):
        self.assertEqual(_parse_tool_args(""), {})
        self.assertEqual(_parse_tool_args(None), {})

    def test_parse_tool_args_invalid(self):
        self.assertEqual(_parse_tool_args("not json"), {})


class TestExecuteAndLog(unittest.TestCase):

    @patch("agent_core.execute_tool", return_value={"data": "result"})
    def test_logs_tool_call(self, mock_exec):
        tool_log = []
        result = _execute_and_log("query_devices", {"limit": 5}, tool_log)
        self.assertEqual(len(tool_log), 1)
        self.assertEqual(tool_log[0]["tool"], "query_devices")
        self.assertIn("result", result)

    @patch("agent_core.execute_tool", return_value={"data": "x" * 5000})
    def test_truncates_result(self, mock_exec):
        tool_log = []
        result = _execute_and_log("query_devices", {}, tool_log)
        self.assertLessEqual(len(result), 4200)


# ═══════════════════════════════════════════════════════════════════
#  Message Building
# ═══════════════════════════════════════════════════════════════════

class TestBuildMessages(unittest.TestCase):

    def test_basic_message_structure(self):
        msgs = build_messages("Be helpful.", "What's happening?")
        self.assertEqual(msgs[0]["role"], "system")
        self.assertEqual(msgs[-1]["role"], "user")
        self.assertEqual(msgs[-1]["content"], "What's happening?")

    def test_chat_history_included(self):
        history = [
            {"role": "user", "content": "Hi"},
            {"role": "assistant", "content": "Hello"},
        ]
        msgs = build_messages("System", "New msg", chat_history=history)
        roles = [m["role"] for m in msgs]
        self.assertEqual(roles, ["system", "user", "assistant", "user"])


# ═══════════════════════════════════════════════════════════════════
#  Core Reasoning Generator
# ═══════════════════════════════════════════════════════════════════

def _collect(gen):
    """Collect all events from the reason generator."""
    return list(gen)


class TestReasonNative(unittest.TestCase):
    """Test native function calling through the reason() generator."""

    def _mock_client(self):
        return MagicMock()

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_direct_answer_no_tools(self):
        client = self._mock_client()
        msg = MagicMock()
        msg.tool_calls = None
        msg.content = "There are 5 devices."
        choice = MagicMock()
        choice.message = msg
        resp = MagicMock()
        resp.choices = [choice]
        client.chat.completions.create.return_value = resp

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("done", types)
        done = [e for e in events if e[0] == "done"][0]
        self.assertEqual(done[1]["answer"], "There are 5 devices.")

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    @patch("agent_core.execute_tool", return_value={"devices": []})
    def test_tool_call_then_answer(self, mock_exec):
        client = self._mock_client()

        # First call: tool call
        tc = MagicMock()
        tc.function.name = "query_devices"
        tc.function.arguments = '{"limit": 5}'
        tc.id = "call_1"
        msg1 = MagicMock()
        msg1.tool_calls = [tc]
        msg1.content = None
        choice1 = MagicMock()
        choice1.message = msg1
        resp1 = MagicMock()
        resp1.choices = [choice1]

        # Second call: answer
        msg2 = MagicMock()
        msg2.tool_calls = None
        msg2.content = "Found 0 devices."
        choice2 = MagicMock()
        choice2.message = msg2
        resp2 = MagicMock()
        resp2.choices = [choice2]

        client.chat.completions.create.side_effect = [resp1, resp2]

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("tool_call", types)
        self.assertIn("tool_result", types)
        self.assertIn("done", types)

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_tool_not_supported_falls_to_react(self):
        """Model doesn't support tools → falls back to ReAct."""
        client = self._mock_client()

        # First call (native): tool error
        # Second call (ReAct): answer
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "THOUGHT: simple.\nANSWER: All clear."
        client.chat.completions.create.side_effect = [
            RuntimeError("tools not supported"),
            resp,
        ]

        events = _collect(reason(client, "phi3", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("done", types)
        done = [e for e in events if e[0] == "done"][0]
        self.assertEqual(done[1]["answer"], "All clear.")


class TestReasonReact(unittest.TestCase):
    """Test ReAct path through the reason() generator."""

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_direct_answer(self):
        client = MagicMock()
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "THOUGHT: Simple.\nANSWER: Nothing suspicious."
        client.chat.completions.create.return_value = resp

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        done = [e for e in events if e[0] == "done"]
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0][1]["answer"], "Nothing suspicious.")

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    @patch("agent_core.execute_tool", return_value={"devices": []})
    def test_tool_then_answer(self, mock_exec):
        client = MagicMock()

        resp1 = MagicMock()
        resp1.choices = [MagicMock()]
        resp1.choices[0].message.content = (
            "THOUGHT: Need to check.\nACTION: query_devices\nACTION_INPUT: {}")

        resp2 = MagicMock()
        resp2.choices = [MagicMock()]
        resp2.choices[0].message.content = "THOUGHT: Done.\nANSWER: Network clear."

        client.chat.completions.create.side_effect = [resp1, resp2]

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("thinking", types)
        self.assertIn("tool_call", types)
        self.assertIn("tool_result", types)
        self.assertIn("done", types)

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_unformatted_response_as_answer(self):
        client = MagicMock()
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "Three suspicious devices on channel 6."
        client.chat.completions.create.return_value = resp

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        done = [e for e in events if e[0] == "done"]
        self.assertIn("suspicious", done[0][1]["answer"])

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_error_event_on_llm_failure(self):
        client = MagicMock()
        client.chat.completions.create.side_effect = RuntimeError("timeout")

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("error", types)

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False, "max_iterations": 2}})
    @patch("agent_core.execute_tool", return_value={})
    def test_iteration_limit(self, mock_exec):
        client = MagicMock()
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = (
            "THOUGHT: checking\nACTION: query_devices\nACTION_INPUT: {}")
        client.chat.completions.create.return_value = resp

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        done = [e for e in events if e[0] == "done"]
        self.assertEqual(len(done), 1)
        self.assertIn("limit", done[0][1]["answer"].lower())


class TestReasonStreaming(unittest.TestCase):
    """Test with stream_tokens=True."""

    def _mock_chunk(self, content=None, tool_calls=None, finish_reason=None):
        chunk = MagicMock()
        choice = MagicMock()
        delta = MagicMock()
        delta.content = content
        delta.tool_calls = tool_calls
        choice.delta = delta
        choice.finish_reason = finish_reason
        chunk.choices = [choice]
        return chunk

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_streaming_tokens(self):
        client = MagicMock()
        chunks = [
            self._mock_chunk(content="All "),
            self._mock_chunk(content="clear."),
            self._mock_chunk(finish_reason="stop"),
        ]
        client.chat.completions.create.return_value = iter(chunks)

        events = _collect(reason(
            client, "test-model", "sys", "test", stream_tokens=True))
        tokens = [e for e in events if e[0] == "token"]
        self.assertEqual(len(tokens), 2)
        self.assertEqual(tokens[0][1]["text"], "All ")
        self.assertEqual(tokens[1][1]["text"], "clear.")

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    @patch("agent_core.execute_tool", return_value={"devices": []})
    def test_streaming_tool_calls(self, mock_exec):
        client = MagicMock()

        tc_delta = MagicMock()
        tc_delta.index = 0
        tc_delta.id = "call_1"
        tc_delta.function = MagicMock()
        tc_delta.function.name = "query_devices"
        tc_delta.function.arguments = '{"limit": 5}'

        chunks_1 = [
            self._mock_chunk(tool_calls=[tc_delta]),
            self._mock_chunk(finish_reason="tool_calls"),
        ]
        chunks_2 = [
            self._mock_chunk(content="Found devices."),
            self._mock_chunk(finish_reason="stop"),
        ]

        client.chat.completions.create.side_effect = [
            iter(chunks_1), iter(chunks_2)]

        events = _collect(reason(
            client, "test-model", "sys", "test", stream_tokens=True))
        types = [e[0] for e in events]
        self.assertIn("tool_call", types)
        self.assertIn("tool_result", types)
        self.assertIn("done", types)


if __name__ == "__main__":
    unittest.main()
