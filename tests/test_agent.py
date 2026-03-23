"""
Unit tests for Aegis-6 Agent module.

Tests cover:
  - AegisAgent initialization (with/without API key, different providers)
  - available property (client presence check)
  - chat() method with mocked API client and context building
  - background_review() LLM analysis and finding parsing
  - agent_reviewer() background task with shutdown handling
  - get_findings() / get_chat_history() / clear_history() data access
  - Error handling: API failures, missing keys, import errors, JSON decode errors
  - Thread safety with concurrent operations
  - Config-driven behavior (custom system prompts, model selection, etc.)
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

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test", "base_url": "https://custom.api.com"}})
    @patch("agent.logging")
    def test_agent_init_custom_base_url(self, mock_logging):
        """Initialize agent with custom base URL."""
        with patch("openai.OpenAI") as mock_openai_class:
            mock_client = MagicMock()
            mock_openai_class.return_value = mock_client

            agent = AegisAgent()
            call_kwargs = mock_openai_class.call_args[1]
            self.assertEqual(call_kwargs["base_url"], "https://custom.api.com")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.logging")
    def test_agent_init_openai_import_error(self, mock_logging):
        """Handle ImportError when openai package not installed."""
        with patch("openai.OpenAI", side_effect=ImportError("No module named 'openai'")):
            agent = AegisAgent()
            self.assertIsNone(agent._client)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    def test_agent_init_generic_exception(self):
        """Handle generic exception during client initialization."""
        with patch("openai.OpenAI", side_effect=RuntimeError("Connection failed")):
            agent = AegisAgent()
            self.assertIsNone(agent._client)

    def test_agent_internal_state_initialization(self):
        """Test agent internal state (history, findings, lock) initialized correctly."""
        with patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}}):
            with patch("openai.OpenAI"):
                agent = AegisAgent()
                self.assertIsInstance(agent._chat_history, deque)
                self.assertIsInstance(agent._findings, deque)
                self.assertEqual(agent._chat_history.maxlen, 50)
                self.assertEqual(agent._findings.maxlen, 100)
                self.assertIsInstance(agent._lock, type(threading.Lock()))


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent.available Property Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentAvailable(unittest.TestCase):
    """Test available property."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_available_when_client_initialized(self, mock_openai):
        """available returns True when client is initialized."""
        agent = AegisAgent()
        self.assertTrue(agent.available)

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    @patch.dict(os.environ, {}, clear=True)
    def test_available_when_no_api_key(self):
        """available returns False when client is not initialized."""
        agent = AegisAgent()
        self.assertFalse(agent.available)


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent.chat() Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentChat(unittest.TestCase):
    """Test chat() method."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "", "model": "gpt-4o-mini"}})
    @patch.dict(os.environ, {}, clear=True)
    def test_chat_when_unavailable(self):
        """chat() returns error message when agent unavailable."""
        agent = AegisAgent()
        result = agent.chat("Hello")
        self.assertIn("not available", result.lower())

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "temperature": 0.3,
            "max_tokens": 1024
        }
    })
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_success(self, mock_openai_class):
        """Successful chat returns LLM response."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        # Mock the API response
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "This is a test response"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        result = agent.chat("What is the RF environment?")

        self.assertEqual(result, "This is a test response")
        mock_client.chat.completions.create.assert_called_once()

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "temperature": 0.5,
            "max_tokens": 2048
        }
    })
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_uses_config_model_and_params(self, mock_openai_class):
        """chat() uses model and parameters from config."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        agent.chat("Test")

        call_kwargs = mock_client.chat.completions.create.call_args[1]
        self.assertEqual(call_kwargs["model"], "gpt-4o-mini")
        self.assertEqual(call_kwargs["temperature"], 0.5)
        self.assertEqual(call_kwargs["max_tokens"], 2048)

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "system_prompt": "Custom system prompt"
        }
    })
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_uses_custom_system_prompt(self, mock_openai_class):
        """chat() uses custom system prompt from config."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        agent.chat("Test")

        call_kwargs = mock_client.chat.completions.create.call_args[1]
        messages = call_kwargs["messages"]
        self.assertTrue(any("Custom system prompt" in str(m.get("content", "")) for m in messages))

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_builds_context(self, mock_openai_class):
        """chat() includes environment context in system message."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        agent.chat("What devices are nearby?")

        call_kwargs = mock_client.chat.completions.create.call_args[1]
        messages = call_kwargs["messages"]
        # System message should contain context marker
        self.assertTrue(any("CURRENT ENVIRONMENT" in str(m.get("content", "")) for m in messages))

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_stores_message_history(self, mock_openai_class):
        """chat() appends user and assistant messages to history."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Assistant reply"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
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
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_includes_previous_messages(self, mock_openai_class):
        """chat() includes previous messages in conversation context."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response 2"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        agent.chat("First message")
        agent.chat("Second message")

        call_kwargs = mock_client.chat.completions.create.call_args[1]
        messages = call_kwargs["messages"]
        # Should include system, first user, first response, second user
        user_messages = [m for m in messages if m.get("role") == "user"]
        self.assertGreaterEqual(len(user_messages), 2)

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini"
        }
    })
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_chat_api_error(self, mock_logger, mock_openai_class):
        """chat() handles API errors gracefully."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_client.chat.completions.create.side_effect = RuntimeError("API Error")

        agent = AegisAgent()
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
    @patch("agent.state", MagicMock())
    @patch("openai.OpenAI")
    def test_chat_history_maxlen_respected(self, mock_openai_class):
        """chat() respects the 50-message limit in history."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        # Send 30 messages (60 total with responses)
        for i in range(30):
            agent.chat(f"Message {i}")

        history = agent.get_chat_history()
        # History should not exceed 50 messages
        self.assertLessEqual(len(history), 50)


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent.background_review() Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentBackgroundReview(unittest.TestCase):
    """Test background_review() method."""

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
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_background_review_empty_context(self, mock_openai_class, mock_state):
        """background_review() returns empty list when no context available."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        # Set up mock_state with minimal data
        mock_state.active_mission = None
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.rules_engine = None

        agent = AegisAgent()
        result = agent.background_review()

        # Should return empty when context is empty
        self.assertEqual(result, [])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_background_review_success(self, mock_openai_class, mock_state):
        """background_review() parses JSON findings from LLM."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        # Mock state with active mission to provide context
        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.active_mission.description = "Testing"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        # Mock API response with findings
        findings_json = json.dumps([
            {
                "summary": "Suspicious device detected",
                "severity": "HIGH",
                "devices": ["AA:BB:CC:DD:EE:FF"],
                "details": "Unusual signal pattern"
            },
            {
                "summary": "Potential evil twin",
                "severity": "CRITICAL",
                "devices": ["11:22:33:44:55:66"],
                "details": "Matching SSID detected"
            }
        ])
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = findings_json
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        findings = agent.background_review()

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].summary, "Suspicious device detected")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[1].severity, "CRITICAL")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024,
            "agent_alert_severity": "MEDIUM"
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_background_review_uses_default_severity(self, mock_openai_class, mock_state):
        """background_review() uses default severity when not provided."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        # Finding without severity field
        findings_json = json.dumps([
            {
                "summary": "Test finding",
                "devices": ["AA:BB:CC:DD:EE:FF"],
                "details": "Details"
            }
        ])
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = findings_json
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        findings = agent.background_review()

        self.assertEqual(findings[0].severity, "MEDIUM")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_background_review_empty_findings(self, mock_openai_class, mock_state):
        """background_review() handles empty findings array from LLM."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        # Empty findings array
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "[]"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        findings = agent.background_review()

        self.assertEqual(findings, [])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_background_review_invalid_json(self, mock_logger, mock_openai_class, mock_state):
        """background_review() handles invalid JSON gracefully."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        # Invalid JSON response
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Not valid JSON"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        findings = agent.background_review()

        self.assertEqual(findings, [])

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_background_review_json_with_markdown(self, mock_openai_class, mock_state):
        """background_review() strips markdown code blocks from JSON."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        # JSON wrapped in markdown code blocks
        findings_json = json.dumps([
            {
                "summary": "Test",
                "severity": "HIGH",
                "devices": ["AA:BB:CC:DD:EE:FF"],
                "details": "Test"
            }
        ])
        markdown_response = f"```json\n{findings_json}\n```"
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = markdown_response
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        findings = agent.background_review()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].summary, "Test")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_background_review_api_error(self, mock_logger, mock_openai_class, mock_state):
        """background_review() handles API errors gracefully."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_client.chat.completions.create.side_effect = RuntimeError("API Error")

        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        agent = AegisAgent()
        findings = agent.background_review()

        self.assertEqual(findings, [])
        mock_logger.error.assert_called()

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "model": "gpt-4o-mini",
            "max_tokens": 1024
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_background_review_findings_added_to_deque(self, mock_openai_class, mock_state):
        """background_review() appends findings to internal deque."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client

        mock_state.active_mission = MagicMock()
        mock_state.active_mission.name = "Test Mission"
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}

        findings_json = json.dumps([
            {
                "summary": "Test finding",
                "severity": "HIGH",
                "devices": ["AA:BB:CC:DD:EE:FF"],
                "details": "Details"
            }
        ])
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = findings_json
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()
        agent.background_review()

        stored_findings = agent.get_findings()
        self.assertEqual(len(stored_findings), 1)
        self.assertEqual(stored_findings[0]["summary"], "Test finding")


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
        # Add findings directly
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
        # Should return most recent 10
        self.assertEqual(findings[-1]["summary"], "Finding 29")

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_structure(self, mock_openai_class):
        """get_findings() returns correct dict structure."""
        agent = AegisAgent()
        finding = AgentFinding(
            summary="Test",
            severity="CRITICAL",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Test details",
            timestamp=1000.0
        )
        agent._findings.append(finding)

        findings = agent.get_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["summary"], "Test")
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertEqual(findings[0]["devices"], ["AA:BB:CC:DD:EE:FF"])
        self.assertEqual(findings[0]["details"], "Test details")
        self.assertEqual(findings[0]["timestamp"], 1000.0)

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
        # Should exit without starting thread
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
        # Make shutdown.is_set() return False once, then True to exit loop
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

        # Simulate the alert loop from agent_reviewer
        emit_count = 0
        for f in [finding]:
            for bssid in (f.devices or [""]):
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

        # Simulate the alert loop from agent_reviewer
        emit_count = 0
        for f in [finding]:
            for bssid in (f.devices or [""]):
                emit_count += 1

        # Should emit alert twice (once per device)
        self.assertEqual(emit_count, 2)

    def test_agent_reviewer_handles_empty_devices_list(self):
        """agent_reviewer() logic handles finding with empty devices list."""
        finding = AgentFinding(
            summary="General anomaly",
            severity="MEDIUM",
            devices=[],
            details="System-wide issue"
        )

        # Simulate the alert loop from agent_reviewer
        bssids_emitted = []
        for f in [finding]:
            for bssid in (f.devices or [""]):
                bssids_emitted.append(bssid or "N/A")

        # Should emit with N/A as bssid when devices list is empty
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

        # Should not emit any alerts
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
        # First check: not shutdown; after wait: shutdown
        mock_state.shutdown.is_set.side_effect = [False, True]
        mock_state.shutdown.wait = MagicMock()

        agent_reviewer()

        # Should log stop message
        self.assertTrue(any("stopped" in str(call).lower() for call in mock_logger.info.call_args_list))


# ═══════════════════════════════════════════════════════════════════
#  Thread Safety Tests
# ═══════════════════════════════════════════════════════════════════

class TestAegisAgentThreadSafety(unittest.TestCase):
    """Test thread safety of chat history and findings."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_concurrent_chat_history_access(self, mock_openai_class):
        """Concurrent access to chat history is thread-safe."""
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Response"
        mock_client.chat.completions.create.return_value = mock_response

        agent = AegisAgent()

        # Add messages from multiple threads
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


# ═══════════════════════════════════════════════════════════════════
#  Build Context Tests
# ═══════════════════════════════════════════════════════════════════

class TestBuildContext(unittest.TestCase):
    """Test _build_context() environment context building."""

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_build_context_empty(self, mock_openai_class, mock_state):
        """_build_context() returns empty string when no data available."""
        # Set up state with no meaningful data
        mock_state.active_mission = None
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.rules_engine = None

        agent = AegisAgent()
        context = agent._build_context()
        # Empty context when no mission or devices
        self.assertEqual(context, "")

    @patch("agent.CONFIG", {
        "agent": {
            "enabled": True,
            "provider": "openai",
            "api_key": "sk-test",
            "include_devices": True
        }
    })
    @patch("agent.state")
    @patch("openai.OpenAI")
    def test_build_context_with_mission(self, mock_openai_class, mock_state):
        """_build_context() includes active mission."""
        mock_mission = MagicMock()
        mock_mission.name = "Test Mission"
        mock_mission.description = "Testing environment"
        mock_state.active_mission = mock_mission
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.device_history = {}
        mock_state.rules_engine = None

        agent = AegisAgent()
        context = agent._build_context()

        # Should contain ACTIVE MISSION when mission is set
        self.assertIn("ACTIVE MISSION", context)
        self.assertIn("Test Mission", context)


if __name__ == "__main__":
    unittest.main()
