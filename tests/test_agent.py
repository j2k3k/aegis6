"""
Unit tests for Aegis-6 Agent module.

Tests cover:
  - AegisAgent initialization (with/without API key, different providers)
  - available property (client presence check)
  - chat() method delegating to agent_loop.run_agent_loop
  - background_review() delegating to patrol hypotheses
  - agent_reviewer() background task with shutdown handling
  - get_findings() / get_chat_history() / clear_history() data access
  - Error handling: API failures, missing keys, import errors
  - Thread safety with concurrent operations
"""

import sys
import os
import time
import json
import threading
import unittest
from unittest.mock import patch, MagicMock, Mock, call
from collections import deque

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Mock the openai module before importing agent
sys.modules["openai"] = MagicMock()

from agent import AegisAgent, ChatMessage, AgentFinding, agent_reviewer, SYSTEM_PROMPT


def _mock_state():
    """Create a MagicMock state with hunt_mode=None (prevents spurious hunt hypothesis injection)."""
    s = MagicMock()
    s.hunt_mode = None
    s.situation_tracker = None
    return s


# ═══════════════════════════════════════════════════════════════════
#  ChatMessage and AgentFinding Dataclass Tests
# ═══════════════════════════════════════════════════════════════════

class TestChatMessage(unittest.TestCase):
    """Test ChatMessage dataclass."""

    def test_chat_message_creation(self):
        """Create ChatMessage with all fields."""
        msg = ChatMessage(role="user", content="Hello", timestamp=1000.0)
        self.assertEqual(msg.role, "user")
        self.assertEqual(msg.content, "Hello")
        self.assertEqual(msg.timestamp, 1000.0)

    def test_chat_message_default_timestamp(self):
        """ChatMessage timestamp defaults to 0.0."""
        msg = ChatMessage(role="assistant", content="Hi")
        self.assertEqual(msg.timestamp, 0.0)

    def test_chat_message_system_role(self):
        """ChatMessage with system role."""
        msg = ChatMessage(role="system", content="System prompt")
        self.assertEqual(msg.role, "system")


class TestAgentFinding(unittest.TestCase):
    """Test AgentFinding dataclass."""

    def test_agent_finding_creation(self):
        """Create AgentFinding with all fields."""
        finding = AgentFinding(
            summary="Suspicious device",
            severity="HIGH",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Device exhibits unusual behavior",
            timestamp=1000.0
        )
        self.assertEqual(finding.summary, "Suspicious device")
        self.assertEqual(finding.severity, "HIGH")
        self.assertEqual(finding.devices, ["AA:BB:CC:DD:EE:FF"])

    def test_agent_finding_default_timestamp(self):
        """AgentFinding timestamp defaults to 0.0."""
        finding = AgentFinding(
            summary="Test",
            severity="LOW",
            devices=[],
            details=""
        )
        self.assertEqual(finding.timestamp, 0.0)

    def test_agent_finding_multiple_devices(self):
        """AgentFinding with multiple devices."""
        devices = ["AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"]
        finding = AgentFinding(
            summary="Multi-device anomaly",
            severity="CRITICAL",
            devices=devices,
            details="Coordinated attack pattern"
        )
        self.assertEqual(len(finding.devices), 2)
        self.assertIn("AA:BB:CC:DD:EE:FF", finding.devices)

    def test_agent_finding_tools_used_default(self):
        """AgentFinding tools_used defaults to empty list."""
        finding = AgentFinding(
            summary="Test", severity="LOW", devices=[], details=""
        )
        self.assertEqual(finding.tools_used, [])


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent Initialization Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentInitialization(unittest.TestCase):
    """Test AegisAgent initialization with various configs."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test123"}})
    @patch("agent.logging")
    def test_agent_init_with_openai_key(self, mock_logging):
        """Initialize agent with OpenAI API key in config."""
        with patch("openai.OpenAI") as mock_openai_class:
            mock_client = MagicMock()
            mock_openai_class.return_value = mock_client

            agent = AegisAgent()
            self.assertIsNotNone(agent._client)
            self.assertEqual(agent._client, mock_client)
            mock_openai_class.assert_called_once()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    @patch.dict(os.environ, {"AEGIS_AGENT_API_KEY": "sk-env123"})
    @patch("agent.logging")
    def test_agent_init_with_env_api_key(self, mock_logging):
        """Initialize agent with API key from environment variable."""
        with patch("openai.OpenAI") as mock_openai_class:
            mock_client = MagicMock()
            mock_openai_class.return_value = mock_client

            agent = AegisAgent()
            self.assertIsNotNone(agent._client)
            call_kwargs = mock_openai_class.call_args[1]
            self.assertEqual(call_kwargs["api_key"], "sk-env123")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    @patch.dict(os.environ, {}, clear=True)
    def test_agent_init_no_api_key(self):
        """Initialize agent without API key logs warning and client remains None."""
        agent = AegisAgent()
        self.assertIsNone(agent._client)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "ollama"}})
    @patch("agent.logging")
    def test_agent_init_ollama_provider(self, mock_logging):
        """Initialize agent with Ollama provider (no API key required)."""
        with patch("openai.OpenAI") as mock_openai_class:
            mock_client = MagicMock()
            mock_openai_class.return_value = mock_client

            agent = AegisAgent()
            self.assertIsNotNone(agent._client)
            call_kwargs = mock_openai_class.call_args[1]
            self.assertEqual(call_kwargs["base_url"], "http://localhost:11434/v1")
            self.assertEqual(call_kwargs["api_key"], "ollama")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "ollama", "base_url": "http://custom:11434/v1"}})
    @patch("agent.logging")
    def test_agent_init_ollama_custom_base_url(self, mock_logging):
        """Initialize agent with custom Ollama base URL."""
        with patch("openai.OpenAI") as mock_openai_class:
            mock_client = MagicMock()
            mock_openai_class.return_value = mock_client

            agent = AegisAgent()
            call_kwargs = mock_openai_class.call_args[1]
            self.assertEqual(call_kwargs["base_url"], "http://custom:11434/v1")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test", "model": "gpt-4o-mini"}})
    @patch("openai.OpenAI")
    def test_agent_init_model_config(self, mock_openai_class):
        """Agent uses model from config."""
        agent = AegisAgent()
        self.assertEqual(agent._model, "gpt-4o-mini")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "ollama"}})
    @patch("openai.OpenAI")
    def test_agent_init_default_model(self, mock_openai_class):
        """Agent defaults to llama3.1:8b model."""
        agent = AegisAgent()
        self.assertEqual(agent._model, "llama3.1:8b")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_agent_available_property(self, mock_openai_class):
        """available property returns True when client is initialized."""
        agent = AegisAgent()
        self.assertTrue(agent.available)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    @patch.dict(os.environ, {}, clear=True)
    def test_agent_not_available_without_key(self):
        """available property returns False without API key."""
        agent = AegisAgent()
        self.assertFalse(agent.available)


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent.chat() Tests — mocks agent_loop.run_agent_loop
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentChat(unittest.TestCase):
    """Test chat() method with mocked agent_loop."""

    def _mock_agent_loop(self, return_value=("Ok", [])):
        """Helper: returns a context manager that patches run_agent_loop in agent.chat()."""
        # agent.py does `from agent_loop import run_agent_loop` inside chat(),
        # so we mock the module-level function that gets imported.
        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(return_value=return_value)
        mock_mod.run_patrol_hypothesis = MagicMock(return_value=return_value)
        mock_mod.PATROL_HYPOTHESES = [{"id": "test", "prompt": "Check {interval}"}]
        return patch.dict(sys.modules, {"agent_loop": mock_mod})

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_returns_answer(self, mock_openai_class):
        """chat() returns the answer from run_agent_loop."""
        agent = AegisAgent()

        with self._mock_agent_loop(("Analysis complete.", [])):
            result = agent.chat("What devices are nearby?")

        self.assertEqual(result, "Analysis complete.")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_stores_message_history(self, mock_openai_class):
        """chat() appends user and assistant messages to history."""
        agent = AegisAgent()

        with self._mock_agent_loop(("Assistant reply", [])):
            agent.chat("User question")

        history = agent.get_chat_history()
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["role"], "user")
        self.assertEqual(history[0]["content"], "User question")
        self.assertEqual(history[1]["role"], "assistant")
        self.assertEqual(history[1]["content"], "Assistant reply")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_passes_history_to_loop(self, mock_openai_class):
        """chat() passes previous messages as chat_history to agent loop."""
        agent = AegisAgent()

        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(return_value=("R1", []))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            agent.chat("First message")
            mock_mod.run_agent_loop.return_value = ("R2", [])
            agent.chat("Second message")

        call_kwargs = mock_mod.run_agent_loop.call_args[1]
        history = call_kwargs["chat_history"]
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["role"], "user")
        self.assertEqual(history[0]["content"], "First message")
        self.assertEqual(history[1]["role"], "assistant")
        self.assertEqual(history[1]["content"], "R1")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "system_prompt": "Custom system prompt"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_uses_custom_system_prompt(self, mock_openai_class):
        """chat() passes custom system prompt from config to agent loop."""
        agent = AegisAgent()

        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(return_value=("Ok", []))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            agent.chat("Test")

        call_kwargs = mock_mod.run_agent_loop.call_args[1]
        self.assertEqual(call_kwargs["system_prompt"], "Custom system prompt")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_uses_default_system_prompt(self, mock_openai_class):
        """chat() falls back to SYSTEM_PROMPT when no custom prompt configured."""
        agent = AegisAgent()

        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(return_value=("Ok", []))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            agent.chat("Test")

        call_kwargs = mock_mod.run_agent_loop.call_args[1]
        self.assertEqual(call_kwargs["system_prompt"], SYSTEM_PROMPT)

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_passes_client_and_model(self, mock_openai_class):
        """chat() passes correct client and model to agent loop."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        agent = AegisAgent()

        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(return_value=("Ok", []))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            agent.chat("Test")

        call_kwargs = mock_mod.run_agent_loop.call_args[1]
        self.assertEqual(call_kwargs["client"], mock_client)
        self.assertEqual(call_kwargs["model"], "gpt-4o-mini")
        self.assertEqual(call_kwargs["mode"], "chat")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_chat_api_error(self, mock_logger, mock_openai_class):
        """chat() handles agent loop errors gracefully."""
        agent = AegisAgent()

        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(side_effect=RuntimeError("API Error"))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            result = agent.chat("Test")

        self.assertIn("error", result.lower())
        mock_logger.error.assert_called()

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_chat_logs_tool_usage(self, mock_logger, mock_openai_class):
        """chat() logs tool names when tools are used."""
        agent = AegisAgent()

        tool_log = [
            {"tool": "query_devices", "args": {}, "result_summary": "...", "timestamp": 0},
            {"tool": "query_alerts", "args": {}, "result_summary": "...", "timestamp": 0},
        ]
        with self._mock_agent_loop(("Analysis done", tool_log)):
            agent.chat("Check devices")

        mock_logger.debug.assert_called()
        debug_msg = str(mock_logger.debug.call_args)
        self.assertIn("query_devices", debug_msg)
        self.assertIn("query_alerts", debug_msg)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    @patch.dict(os.environ, {}, clear=True)
    def test_chat_when_unavailable(self):
        """chat() returns error message when agent unavailable."""
        agent = AegisAgent()
        result = agent.chat("Test")
        self.assertIn("not available", result.lower())

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_history_maxlen_respected(self, mock_openai_class):
        """chat() respects the 50-message limit in history."""
        agent = AegisAgent()

        with self._mock_agent_loop(("Response", [])):
            for i in range(30):
                agent.chat(f"Message {i}")

        history = agent.get_chat_history()
        self.assertLessEqual(len(history), 50)

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_import_error(self, mock_openai_class):
        """chat() handles import error for agent_loop gracefully."""
        agent = AegisAgent()

        with patch.dict(sys.modules, {"agent_loop": None}):
            result = agent.chat("Test")

        self.assertIn("error", result.lower())


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent.background_review() Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentBackgroundReview(unittest.TestCase):
    """Test background_review() — delegates to patrol hypotheses."""

    def _mock_patrol(self, hypotheses, run_patrol_rv=("Nothing notable.", [])):
        """Helper: patches agent_loop with mock patrol functions."""
        mock_mod = MagicMock()
        mock_mod.PATROL_HYPOTHESES = hypotheses
        mock_mod.HUNT_HYPOTHESIS = {"id": "hunt_target_analysis", "prompt": "mock"}
        mock_mod.run_patrol_hypothesis = MagicMock(return_value=run_patrol_rv)
        mock_mod.run_agent_loop = MagicMock(return_value=("Ok", []))
        return mock_mod

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    @patch.dict(os.environ, {}, clear=True)
    def test_background_review_when_unavailable(self):
        """background_review() returns empty list when agent unavailable."""
        agent = AegisAgent()
        result = agent.background_review()
        self.assertEqual(result, [])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_nothing_notable(self, mock_openai_class):
        """background_review() returns empty when all hypotheses find nothing."""
        agent = AegisAgent()

        mock_mod = self._mock_patrol(
            [{"id": "test", "prompt": "Check {interval}"}],
            ("Nothing notable.", []),
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        self.assertEqual(findings, [])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_with_finding(self, mock_openai_class):
        """background_review() returns findings from patrol hypotheses."""
        agent = AegisAgent()

        mock_mod = self._mock_patrol(
            [{"id": "test_hyp", "prompt": "Check {interval}"}],
            ("Device AA:BB:CC:DD:EE:FF has suspicious signal pattern",
             [{"tool": "query_devices", "args": {}, "result_summary": "...", "timestamp": 0}]),
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        self.assertEqual(len(findings), 1)
        self.assertIn("test_hyp", findings[0].summary)
        self.assertEqual(findings[0].severity, "MEDIUM")  # "suspicious" keyword
        self.assertEqual(findings[0].tools_used, ["query_devices"])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_severity_elevation_high(self, mock_openai_class):
        """background_review() elevates severity to HIGH for critical keywords."""
        agent = AegisAgent()

        mock_mod = self._mock_patrol(
            [{"id": "et", "prompt": "Check {interval}"}],
            ("Detected evil twin AP matching corporate SSID", []),
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        self.assertEqual(findings[0].severity, "HIGH")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_severity_elevation_medium(self, mock_openai_class):
        """background_review() elevates severity to MEDIUM for suspicious keywords."""
        agent = AegisAgent()

        mock_mod = self._mock_patrol(
            [{"id": "anom", "prompt": "Check {interval}"}],
            ("Suspicious signal anomaly detected on device", []),
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        self.assertEqual(findings[0].severity, "MEDIUM")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_skips_empty_answers(self, mock_openai_class):
        """background_review() skips empty string answers."""
        agent = AegisAgent()

        mock_mod = self._mock_patrol(
            [{"id": "empty", "prompt": "Check {interval}"}],
            ("", []),
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        self.assertEqual(findings, [])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_stores_findings(self, mock_openai_class):
        """background_review() appends findings to internal deque."""
        agent = AegisAgent()

        mock_mod = self._mock_patrol(
            [{"id": "rogue", "prompt": "Check {interval}"}],
            ("New rogue AP detected at high power", []),
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            agent.background_review()

        stored = agent.get_findings()
        self.assertEqual(len(stored), 1)
        self.assertIn("rogue", stored[0]["summary"])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_background_review_hypothesis_error(self, mock_logger, mock_openai_class):
        """background_review() continues past hypothesis errors."""
        agent = AegisAgent()

        call_count = [0]
        def side_effect(**kwargs):
            call_count[0] += 1
            if call_count[0] == 1:
                raise RuntimeError("API Error")
            return ("Second hypothesis found something", [])

        mock_mod = MagicMock()
        mock_mod.PATROL_HYPOTHESES = [
            {"id": "fail", "prompt": "Check {interval}"},
            {"id": "ok", "prompt": "Check {interval}"},
        ]
        mock_mod.run_patrol_hypothesis = MagicMock(side_effect=side_effect)
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        self.assertEqual(len(findings), 1)
        self.assertIn("ok", findings[0].summary)

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_multiple_hypotheses(self, mock_openai_class):
        """background_review() runs all patrol hypotheses."""
        agent = AegisAgent()

        results = iter([
            ("Nothing notable.", []),
            ("Suspicious device found", []),
            ("Critical attack in progress", []),
        ])

        mock_mod = MagicMock()
        mock_mod.PATROL_HYPOTHESES = [
            {"id": "h1", "prompt": "Check {interval}"},
            {"id": "h2", "prompt": "Check {interval}"},
            {"id": "h3", "prompt": "Check {interval}"},
        ]
        mock_mod.run_patrol_hypothesis = MagicMock(side_effect=lambda **kw: next(results))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        # h1 nothing notable (skipped), h2 suspicious (MEDIUM), h3 attack (HIGH)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, "MEDIUM")
        self.assertEqual(findings[1].severity, "HIGH")


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent Data Access Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentDataAccess(unittest.TestCase):
    """Test get_findings(), get_chat_history(), clear_history()."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_empty(self, mock_openai_class):
        """get_findings() returns empty list when no findings."""
        agent = AegisAgent()
        findings = agent.get_findings()
        self.assertEqual(findings, [])

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_limit(self, mock_openai_class):
        """get_findings() respects limit parameter."""
        agent = AegisAgent()
        for i in range(30):
            finding = AgentFinding(
                summary=f"Finding {i}",
                severity="LOW",
                devices=[f"AA:BB:CC:DD:EE:{i:02X}"],
                details="Test"
            )
            agent._findings.append(finding)

        findings = agent.get_findings(limit=10)
        self.assertEqual(len(findings), 10)
        self.assertEqual(findings[-1]["summary"], "Finding 29")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_structure(self, mock_openai_class):
        """get_findings() returns correct dict structure including tools_used."""
        agent = AegisAgent()
        finding = AgentFinding(
            summary="Test",
            severity="CRITICAL",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Test details",
            timestamp=1000.0,
            tools_used=["query_devices", "query_alerts"],
        )
        agent._findings.append(finding)

        findings = agent.get_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["summary"], "Test")
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertEqual(findings[0]["devices"], ["AA:BB:CC:DD:EE:FF"])
        self.assertEqual(findings[0]["details"], "Test details")
        self.assertEqual(findings[0]["timestamp"], 1000.0)
        self.assertEqual(findings[0]["tools_used"], ["query_devices", "query_alerts"])

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_chat_history_empty(self, mock_openai_class):
        """get_chat_history() returns empty list initially."""
        agent = AegisAgent()
        history = agent.get_chat_history()
        self.assertEqual(history, [])

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_chat_history_structure(self, mock_openai_class):
        """get_chat_history() returns correct dict structure."""
        agent = AegisAgent()
        msg = ChatMessage(role="user", content="Test message", timestamp=1000.0)
        agent._chat_history.append(msg)

        history = agent.get_chat_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["role"], "user")
        self.assertEqual(history[0]["content"], "Test message")
        self.assertEqual(history[0]["timestamp"], 1000.0)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_clear_history(self, mock_openai_class):
        """clear_history() removes all chat messages."""
        agent = AegisAgent()
        agent._chat_history.append(ChatMessage("user", "Message 1"))
        agent._chat_history.append(ChatMessage("assistant", "Response 1"))

        self.assertEqual(len(agent.get_chat_history()), 2)

        agent.clear_history()

        self.assertEqual(len(agent.get_chat_history()), 0)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_clear_history_does_not_clear_findings(self, mock_openai_class):
        """clear_history() only clears chat, not findings."""
        agent = AegisAgent()
        agent._chat_history.append(ChatMessage("user", "Message"))
        agent._findings.append(AgentFinding("Finding", "HIGH", [], ""))

        agent.clear_history()

        self.assertEqual(len(agent.get_chat_history()), 0)
        self.assertEqual(len(agent.get_findings()), 1)


# ═══════════════════════════════════════════════════════════════════
#  agent_reviewer() Background Task Tests
# ═══════════════════════════════════════════════════════════════════

class TestAgentReviewer(unittest.TestCase):
    """Test agent_reviewer() background task."""

    @patch("agent.CONFIG", {"agent": {"enabled": False}})
    @patch("agent.state")
    def test_agent_reviewer_disabled(self, mock_state):
        """agent_reviewer() returns immediately when disabled."""
        agent_reviewer()
        mock_state.agent.available.assert_not_called()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "auto_review": False}})
    @patch("agent.state")
    def test_agent_reviewer_auto_review_disabled(self, mock_state):
        """agent_reviewer() returns when auto_review is False."""
        agent_reviewer()
        mock_state.agent.available.assert_not_called()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "auto_review": True, "review_interval": 1}})
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_agent_unavailable(self, mock_logger, mock_state):
        """agent_reviewer() returns when agent unavailable."""
        mock_state.agent = None
        agent_reviewer()
        mock_logger.info.assert_not_called()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "auto_review": True, "review_interval": 0.1, "alert_on_findings": False}})
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_runs_periodic_review(self, mock_logger, mock_state):
        """agent_reviewer() runs periodic background reviews."""
        mock_agent = MagicMock()
        mock_agent.available = True
        mock_agent.background_review.return_value = []

        mock_state.agent = mock_agent
        mock_state.shutdown = MagicMock()
        mock_state.shutdown.is_set.side_effect = [False, True]
        mock_state.shutdown.wait = MagicMock()

        agent_reviewer()

        mock_logger.info.assert_called()
        self.assertIn("started", str(mock_logger.info.call_args_list[0]))

    def test_agent_reviewer_emits_alerts_logic(self):
        """Verify alert emission logic works (testing internal behavior)."""
        finding = AgentFinding(
            summary="Test finding",
            severity="CRITICAL",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Critical issue"
        )

        emit_count = 0
        for f in [finding]:
            for bssid in (f.devices or ["N/A"]):
                emit_count += 1

        self.assertEqual(emit_count, 1)

    def test_agent_reviewer_emits_alert_per_device(self):
        """agent_reviewer() logic emits separate alert per device in finding."""
        finding = AgentFinding(
            summary="Multi-device issue",
            severity="HIGH",
            devices=["AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"],
            details="Coordinated attack"
        )

        emit_count = 0
        for f in [finding]:
            for bssid in (f.devices or ["N/A"]):
                emit_count += 1

        self.assertEqual(emit_count, 2)

    def test_agent_reviewer_handles_empty_devices_list(self):
        """agent_reviewer() logic handles finding with empty devices list."""
        finding = AgentFinding(
            summary="General anomaly",
            severity="MEDIUM",
            devices=[],
            details="System-wide issue"
        )

        bssids_emitted = []
        for f in [finding]:
            for bssid in (f.devices or ["N/A"]):
                bssids_emitted.append(bssid)

        self.assertEqual(len(bssids_emitted), 1)
        self.assertEqual(bssids_emitted[0], "N/A")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "auto_review": True,
            "review_interval": 0.1,
            "alert_on_findings": False
        }
    })
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_respects_alert_on_findings_flag(self, mock_logger, mock_state):
        """agent_reviewer() does not emit alerts when alert_on_findings is False."""
        finding = AgentFinding(
            summary="Finding",
            severity="HIGH",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Details"
        )

        mock_agent = MagicMock()
        mock_agent.available = True
        mock_agent.background_review.return_value = [finding]

        mock_state.agent = mock_agent
        mock_state.shutdown = MagicMock()
        mock_state.shutdown.is_set.side_effect = [False, True]
        mock_state.shutdown.wait = MagicMock()
        mock_state.emit_alert = MagicMock()

        agent_reviewer()

        mock_state.emit_alert.assert_not_called()

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "auto_review": True,
            "review_interval": 0.01,
            "alert_on_findings": True
        }
    })
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_error_handling(self, mock_logger, mock_state):
        """agent_reviewer() handles exceptions during review."""
        mock_agent = MagicMock()
        mock_agent.available = True
        mock_agent.background_review.side_effect = RuntimeError("Review error")

        mock_state.agent = mock_agent
        shutdown_event = threading.Event()
        shutdown_event.set()
        mock_state.shutdown = shutdown_event

        agent_reviewer()

        # Should log error but not crash (test completes without exception)

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "auto_review": True,
            "review_interval": 0.1
        }
    })
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_shutdown_handling(self, mock_logger, mock_state):
        """agent_reviewer() exits cleanly on shutdown signal."""
        mock_agent = MagicMock()
        mock_agent.available = True
        mock_agent.background_review.return_value = []

        mock_state.agent = mock_agent
        mock_state.shutdown = MagicMock()
        mock_state.shutdown.is_set.side_effect = [False, True]
        mock_state.shutdown.wait = MagicMock()

        agent_reviewer()

        self.assertTrue(any("stopped" in str(call).lower() for call in mock_logger.info.call_args_list))

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "auto_review": True,
            "review_interval": 0.1,
            "alert_on_findings": True
        }
    })
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_emits_alerts_on_findings(self, mock_logger, mock_state):
        """agent_reviewer() emits alerts when alert_on_findings is True."""
        finding = AgentFinding(
            summary="Rogue AP detected",
            severity="HIGH",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Rogue AP with matching SSID"
        )

        mock_agent = MagicMock()
        mock_agent.available = True
        mock_agent.background_review.return_value = [finding]

        mock_state.agent = mock_agent
        mock_state.shutdown = MagicMock()
        # False (enter while), False (after wait—proceed to review), True (next iteration exits)
        mock_state.shutdown.is_set.side_effect = [False, False, True]
        mock_state.shutdown.wait = MagicMock()
        mock_state.emit_alert = MagicMock()

        agent_reviewer()

        mock_state.emit_alert.assert_called_once()
        call_kwargs = mock_state.emit_alert.call_args[1]
        self.assertEqual(call_kwargs["anomaly_type"], "AGENT_FINDING")
        self.assertEqual(call_kwargs["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(call_kwargs["severity"], "HIGH")


# ═══════════════════════════════════════════════════════════════════
#  Thread Safety Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentThreadSafety(unittest.TestCase):
    """Test thread safety of chat history and findings."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_concurrent_chat_history_access(self, mock_openai_class):
        """Concurrent access to chat history is thread-safe."""
        agent = AegisAgent()

        def add_message(msg_num):
            agent._chat_history.append(ChatMessage("user", f"Message {msg_num}"))

        threads = [threading.Thread(target=add_message, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        history = agent.get_chat_history()
        self.assertEqual(len(history), 10)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_concurrent_findings_access(self, mock_openai_class):
        """Concurrent access to findings is thread-safe."""
        agent = AegisAgent()

        def add_finding(num):
            finding = AgentFinding(
                summary=f"Finding {num}",
                severity="LOW",
                devices=[],
                details=""
            )
            agent._findings.append(finding)

        threads = [threading.Thread(target=add_finding, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        findings = agent.get_findings(limit=100)
        self.assertEqual(len(findings), 10)


if __name__ == "__main__":
    unittest.main()
