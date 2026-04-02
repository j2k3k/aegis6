"""
Unit tests for agent_loop.py — sync adapter over agent_core.
Tests run_agent_loop, run_patrol_hypothesis, hypotheses, and backward-compat aliases.
"""

import sys
import os
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.modules.setdefault("openai", MagicMock())

from agent_loop import (
    _parse_react_response,
    _build_tool_descriptions,
    run_agent_loop,
    run_patrol_hypothesis,
    PATROL_HYPOTHESES,
)
from agent_core import REACT_TEMPLATE


# ═══════════════════════════════════════════════════════════════════
#  Backward-Compatible Aliases
# ═══════════════════════════════════════════════════════════════════

class TestBackwardCompat(unittest.TestCase):
    """Ensure aliases still work for external consumers."""

    def test_parse_react_response_alias(self):
        thought, _, _, answer = _parse_react_response(
            "THOUGHT: hi.\nANSWER: done.")
        self.assertEqual(thought, "hi.")
        self.assertEqual(answer, "done.")

    def test_build_tool_descriptions_alias(self):
        desc = _build_tool_descriptions()
        self.assertIn("query_devices", desc)

    def test_react_template_exists(self):
        self.assertIn("{tool_descriptions}", REACT_TEMPLATE)


# ═══════════════════════════════════════════════════════════════════
#  run_agent_loop
# ═══════════════════════════════════════════════════════════════════

class TestRunAgentLoop(unittest.TestCase):

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_direct_answer(self):
        client = MagicMock()
        msg = MagicMock()
        msg.tool_calls = None
        msg.content = "All clear."
        choice = MagicMock()
        choice.message = msg
        resp = MagicMock()
        resp.choices = [choice]
        client.chat.completions.create.return_value = resp

        answer, log = run_agent_loop(client, "llama3.1:8b", "sys", "test")
        self.assertEqual(answer, "All clear.")
        self.assertEqual(log, [])

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    @patch("agent_core.execute_tool", return_value={"devices": []})
    def test_tool_call_then_answer(self, mock_exec):
        client = MagicMock()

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

        answer, log = run_agent_loop(client, "llama3.1:8b", "sys", "test")
        self.assertEqual(answer, "Found 0 devices.")
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["tool"], "query_devices")

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": False}})
    def test_react_fallback(self):
        client = MagicMock()
        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "THOUGHT: ok.\nANSWER: ReAct answer"
        client.chat.completions.create.return_value = resp

        answer, log = run_agent_loop(client, "phi3", "sys", "test")
        self.assertEqual(answer, "ReAct answer")

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_native_fails_falls_back(self):
        client = MagicMock()

        resp = MagicMock()
        resp.choices = [MagicMock()]
        resp.choices[0].message.content = "THOUGHT: ok.\nANSWER: Fallback"

        client.chat.completions.create.side_effect = [
            RuntimeError("tools not supported"),
            resp,
        ]

        answer, log = run_agent_loop(client, "llama3.1:8b", "sys", "test")
        self.assertEqual(answer, "Fallback")

    @patch("agent_core.CONFIG", {"agent": {"native_tool_calling": True}})
    def test_chat_history_included(self):
        client = MagicMock()
        msg = MagicMock()
        msg.tool_calls = None
        msg.content = "Answer."
        choice = MagicMock()
        choice.message = msg
        resp = MagicMock()
        resp.choices = [choice]
        client.chat.completions.create.return_value = resp

        history = [
            {"role": "user", "content": "Previous question"},
            {"role": "assistant", "content": "Previous answer"},
        ]
        run_agent_loop(client, "llama3.1:8b", "sys", "new q", chat_history=history)

        call_args = client.chat.completions.create.call_args
        messages = call_args[1]["messages"]
        user_msgs = [m for m in messages if m["role"] == "user"]
        self.assertGreaterEqual(len(user_msgs), 2)


# ═══════════════════════════════════════════════════════════════════
#  Patrol Hypotheses
# ═══════════════════════════════════════════════════════════════════

class TestPatrolHypotheses(unittest.TestCase):

    def test_hypothesis_count(self):
        self.assertEqual(len(PATROL_HYPOTHESES), 5)

    def test_hypotheses_have_required_keys(self):
        for h in PATROL_HYPOTHESES:
            self.assertIn("id", h)
            self.assertIn("prompt", h)

    def test_hypothesis_ids_unique(self):
        ids = [h["id"] for h in PATROL_HYPOTHESES]
        self.assertEqual(len(ids), len(set(ids)))

    @patch("agent_loop.run_agent_loop", return_value=("Nothing notable.", []))
    @patch("agent_loop.CONFIG", {"agent": {"review_interval": 120}})
    def test_run_patrol_hypothesis(self, mock_loop):
        client = MagicMock()
        hypothesis = {"id": "test_hyp", "prompt": "Check in last {interval} minutes."}
        answer, log = run_patrol_hypothesis(
            client=client, model="llama3.1:8b",
            system_prompt="system", hypothesis=hypothesis,
        )
        self.assertEqual(answer, "Nothing notable.")
        call_kwargs = mock_loop.call_args[1]
        self.assertIn("2", call_kwargs["user_message"])  # 120//60 = 2
        self.assertEqual(call_kwargs["mode"], "patrol")


if __name__ == "__main__":
    unittest.main()
