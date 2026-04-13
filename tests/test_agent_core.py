import unittest
from unittest.mock import patch, MagicMock
import sys
sys.modules.setdefault("openai", MagicMock())

from agent_core import (
    parse_react_response, build_tool_descriptions, build_tools_openai,
    _parse_tool_args, _execute_and_log, build_messages, reason,
)


class TestParseReactResponse(unittest.TestCase):
    def test_parse_thought_action(self):
        text = (
            "THOUGHT: I should check devices.\n"
            "ACTION: query_devices\n"
            'ACTION_INPUT: {"limit": 10}'
        )
        thought, action, action_input, answer = parse_react_response(text)
        self.assertEqual(thought, "I should check devices.")
        self.assertEqual(action, "query_devices")
        self.assertEqual(action_input, {"limit": 10})
        self.assertIsNone(answer)

    def test_parse_answer(self):
        text = "THOUGHT: Done.\nANSWER: 3 devices found."
        thought, action, action_input, answer = parse_react_response(text)
        self.assertEqual(thought, "Done.")
        self.assertIsNone(action)
        self.assertEqual(answer, "3 devices found.")

    def test_parse_multiline_answer(self):
        text = "THOUGHT: Final.\nANSWER: Found:\n1. Twin\n2. Flood"
        _, _, _, answer = parse_react_response(text)
        self.assertIn("Twin", answer)

    def test_parse_multiline_json(self):
        text = (
            "THOUGHT: Details.\n"
            "ACTION: query_device_detail\n"
            'ACTION_INPUT: {\n  "bssid": "AA:BB:CC:DD:EE:FF"\n}'
        )
        _, action, action_input, _ = parse_react_response(text)
        self.assertEqual(action, "query_device_detail")
        self.assertEqual(action_input["bssid"], "AA:BB:CC:DD:EE:FF")

    def test_parse_invalid_json_defaults_empty(self):
        text = "THOUGHT: Check.\nACTION: query_devices\nACTION_INPUT: not json"
        _, _, action_input, _ = parse_react_response(text)
        self.assertEqual(action_input, {})

    def test_parse_no_action_no_answer(self):
        text = "Random text without format."
        thought, action, action_input, answer = parse_react_response(text)
        self.assertIsNone(thought)
        self.assertIsNone(action)
        self.assertIsNone(answer)

    def test_parse_case_insensitive(self):
        text = "thought: check.\naction: query_alerts\naction_input: {}"
        thought, action, _, _ = parse_react_response(text)
        self.assertEqual(thought, "check.")
        self.assertEqual(action, "query_alerts")


class TestToolHelpers(unittest.TestCase):
    def test_build_tool_descriptions_contains_tools(self):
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

    def test_parse_tool_args(self):
        cases = [
            ('{"limit": 5}', {"limit": 5}),
            ("", {}),
            (None, {}),
            ("not json", {}),
        ]
        for inp, expected in cases:
            with self.subTest(inp=inp):
                self.assertEqual(_parse_tool_args(inp), expected)


class TestExecuteAndLog(unittest.TestCase):
    @patch("agent_core.execute_tool", return_value={"data": "result"})
    def test_logs_tool_call(self, mock_exec):
        tool_log = []
        result = _execute_and_log("query_devices", {"limit": 5}, tool_log)
        self.assertEqual(len(tool_log), 1)
        self.assertEqual(tool_log[0]["tool"], "query_devices")

    @patch("agent_core.execute_tool", return_value={"data": "x" * 5000})
    def test_truncates_result(self, mock_exec):
        tool_log = []
        result = _execute_and_log("query_devices", {}, tool_log)
        self.assertLessEqual(len(result), 4200)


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


def _collect(gen):
    return list(gen)


class TestReasonNative(unittest.TestCase):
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

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    @patch("agent_core.execute_tool", return_value={"devices": []})
    def test_tool_call_then_answer(self, mock_exec):
        client = self._mock_client()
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
        self.assertIn("done", types)

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_tool_not_supported_falls_to_react(self):
        client = self._mock_client()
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


class TestReasonReact(unittest.TestCase):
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

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    @patch("agent_core.execute_tool", return_value={"devices": []})
    def test_tool_then_answer(self, mock_exec):
        client = MagicMock()
        resp1 = MagicMock()
        resp1.choices = [MagicMock()]
        resp1.choices[0].message.content = (
            "THOUGHT: Check.\nACTION: query_devices\nACTION_INPUT: {}")
        resp2 = MagicMock()
        resp2.choices = [MagicMock()]
        resp2.choices[0].message.content = "THOUGHT: Done.\nANSWER: Clear."
        client.chat.completions.create.side_effect = [resp1, resp2]

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("tool_call", types)

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_unformatted_response_as_answer(self):
        client = MagicMock()
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "Three suspicious on channel 6."
        client.chat.completions.create.return_value = resp

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        done = [e for e in events if e[0] == "done"]
        self.assertIn("suspicious", done[0][1]["answer"])

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_error_on_llm_failure(self):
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
        resp.choices[0].message.content = "THOUGHT: checking\nACTION: query_devices\nACTION_INPUT: {}"
        client.chat.completions.create.return_value = resp

        events = _collect(reason(client, "llama3.1:8b", "sys", "test"))
        done = [e for e in events if e[0] == "done"]
        self.assertIn("limit", done[0][1]["answer"].lower())


class TestReasonStreaming(unittest.TestCase):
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

        events = _collect(reason(client, "test-model", "sys", "test", stream_tokens=True))
        tokens = [e for e in events if e[0] == "token"]
        self.assertEqual(len(tokens), 2)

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

        client.chat.completions.create.side_effect = [iter(chunks_1), iter(chunks_2)]
        events = _collect(reason(client, "test-model", "sys", "test", stream_tokens=True))
        types = [e[0] for e in events]
        self.assertIn("tool_call", types)


if __name__ == "__main__":
    unittest.main()
