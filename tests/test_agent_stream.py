"""Tests for agent_stream.py — SSE adapter over agent_core.reason()."""

import sys
import os
import json
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.modules.setdefault("openai", MagicMock())


def _parse_sse(event_str):
    """Parse an SSE string into (event_type, data_dict)."""
    lines = event_str.strip().split("\n")
    event_type = None
    data = None
    for line in lines:
        if line.startswith("event: "):
            event_type = line[7:]
        elif line.startswith("data: "):
            data = json.loads(line[6:])
    return event_type, data


def _collect_events(generator):
    """Collect all SSE events from a generator."""
    events = []
    for event_str in generator:
        etype, data = _parse_sse(event_str)
        if etype:
            events.append((etype, data))
    return events


class TestSSEEvent(unittest.TestCase):
    def test_format(self):
        from agent_stream import _sse_event
        result = _sse_event("token", {"text": "hello"})
        self.assertIn("event: token", result)
        self.assertIn('"text": "hello"', result)
        self.assertTrue(result.endswith("\n\n"))


class TestEmitDone(unittest.TestCase):
    def test_callback_fired(self):
        from agent_stream import _emit_done
        captured = []
        result = _emit_done("answer text", [{"tool": "query_devices"}],
                           on_done=lambda a: captured.append(a))
        self.assertEqual(captured, ["answer text"])
        etype, data = _parse_sse(result)
        self.assertEqual(etype, "done")
        self.assertEqual(data["answer"], "answer text")
        self.assertEqual(data["tools_used"], ["query_devices"])


class TestStreamChat(unittest.TestCase):
    """Test stream_chat by mocking agent_core.reason()."""

    def _mock_reason(self, events):
        """Create a mock reason generator yielding given events."""
        def fake_reason(*args, **kwargs):
            for e in events:
                yield e
        return fake_reason

    @patch("agent_stream.reason")
    def test_direct_answer(self, mock_reason):
        mock_reason.return_value = iter([
            ("token", {"text": "All clear."}),
            ("done", {"answer": "All clear.", "tool_log": []}),
        ])
        from agent_stream import stream_chat
        events = _collect_events(stream_chat(
            MagicMock(), "model", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("token", types)
        self.assertIn("done", types)
        done = [e for e in events if e[0] == "done"][0]
        self.assertEqual(done[1]["answer"], "All clear.")

    @patch("agent_stream.reason")
    def test_tool_call_events(self, mock_reason):
        mock_reason.return_value = iter([
            ("tool_call", {"tool": "query_devices", "args": {}}),
            ("tool_result", {"tool": "query_devices", "summary": "{}"}),
            ("token", {"text": "Found devices."}),
            ("done", {"answer": "Found devices.", "tool_log": [
                {"tool": "query_devices", "args": {}, "result_summary": "{}", "timestamp": 0}
            ]}),
        ])
        from agent_stream import stream_chat
        events = _collect_events(stream_chat(
            MagicMock(), "model", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("tool_call", types)
        self.assertIn("tool_result", types)
        self.assertIn("done", types)
        done = [e for e in events if e[0] == "done"][0]
        self.assertEqual(done[1]["tools_used"], ["query_devices"])

    @patch("agent_stream.reason")
    def test_thinking_event_passed_through(self, mock_reason):
        mock_reason.return_value = iter([
            ("thinking", {"thought": "Let me investigate."}),
            ("done", {"answer": "Done.", "tool_log": []}),
        ])
        from agent_stream import stream_chat
        events = _collect_events(stream_chat(
            MagicMock(), "model", "sys", "test"))
        thinking = [e for e in events if e[0] == "thinking"]
        self.assertEqual(len(thinking), 1)
        self.assertEqual(thinking[0][1]["thought"], "Let me investigate.")

    @patch("agent_stream.reason")
    def test_error_event(self, mock_reason):
        mock_reason.return_value = iter([
            ("error", {"error": "connection failed"}),
        ])
        from agent_stream import stream_chat
        events = _collect_events(stream_chat(
            MagicMock(), "model", "sys", "test"))
        types = [e[0] for e in events]
        self.assertIn("error", types)

    @patch("agent_stream.reason")
    def test_on_done_callback(self, mock_reason):
        mock_reason.return_value = iter([
            ("done", {"answer": "Result.", "tool_log": []}),
        ])
        from agent_stream import stream_chat
        captured = []
        events = _collect_events(stream_chat(
            MagicMock(), "model", "sys", "test",
            on_done=lambda a: captured.append(a)))
        self.assertEqual(captured, ["Result."])

    @patch("agent_stream.reason")
    def test_multiple_tokens_streamed(self, mock_reason):
        mock_reason.return_value = iter([
            ("token", {"text": "First "}),
            ("token", {"text": "second "}),
            ("token", {"text": "third."}),
            ("done", {"answer": "First second third.", "tool_log": []}),
        ])
        from agent_stream import stream_chat
        events = _collect_events(stream_chat(
            MagicMock(), "model", "sys", "test"))
        tokens = [e for e in events if e[0] == "token"]
        self.assertEqual(len(tokens), 3)


class TestStreamChatIntegration(unittest.TestCase):
    """End-to-end test with actual agent_core.reason (mocked LLM client)."""

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_full_flow_native(self):
        from agent_stream import stream_chat

        client = MagicMock()
        msg = MagicMock()
        msg.tool_calls = None
        msg.content = "All quiet."
        choice = MagicMock()
        choice.message = msg
        resp = MagicMock()
        resp.choices = [choice]
        client.chat.completions.create.return_value = resp

        events = _collect_events(stream_chat(
            client, "test-model", "system", "what's up?"))
        types = [e[0] for e in events]
        self.assertIn("done", types)

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_full_flow_react(self):
        from agent_stream import stream_chat

        client = MagicMock()
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "THOUGHT: ok.\nANSWER: All clear."

        # Streaming attempt fails, falls back to non-streaming
        client.chat.completions.create.side_effect = [
            Exception("no stream"),  # stream=True attempt
            resp,                    # non-streaming fallback
        ]

        events = _collect_events(stream_chat(
            client, "test-model", "system", "what's up?"))
        types = [e[0] for e in events]
        self.assertIn("done", types)
        done = [e for e in events if e[0] == "done"][0]
        self.assertEqual(done[1]["answer"], "All clear.")


if __name__ == "__main__":
    unittest.main()
