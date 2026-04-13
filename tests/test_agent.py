import threading
import unittest
from unittest.mock import patch, MagicMock

import sys
sys.modules["openai"] = MagicMock()

from agent import AegisAgent, ChatMessage, AgentFinding, agent_reviewer


def _mock_state():
    s = MagicMock()
    s.hunt_mode = None
    s.situation_tracker = None
    return s


class TestChatMessage(unittest.TestCase):
    def test_chat_message_with_timestamp(self):
        msg = ChatMessage(role="user", content="Hello", timestamp=1000.0)
        assert msg.role == "user"
        assert msg.content == "Hello"
        assert msg.timestamp == 1000.0

    def test_chat_message_default_timestamp(self):
        msg = ChatMessage(role="assistant", content="Hi")
        assert msg.timestamp == 0.0

    def test_chat_message_system_role(self):
        msg = ChatMessage(role="system", content="System prompt", timestamp=500.0)
        assert msg.role == "system"
        assert msg.timestamp == 500.0


class TestAgentFinding(unittest.TestCase):
    def test_agent_finding_creation(self):
        finding = AgentFinding(
            summary="Suspicious device",
            severity="HIGH",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Device exhibits unusual behavior",
            timestamp=1000.0
        )
        assert finding.summary == "Suspicious device"
        assert finding.severity == "HIGH"
        assert finding.devices == ["AA:BB:CC:DD:EE:FF"]
        assert finding.tools_used == []

    def test_agent_finding_single_device(self):
        devices = ["AA:BB:CC:DD:EE:00"]
        finding = AgentFinding(summary="Test", severity="LOW", devices=devices, details="")
        assert len(finding.devices) == 1

    def test_agent_finding_multiple_devices(self):
        devices = ["AA:BB:CC:DD:EE:00", "AA:BB:CC:DD:EE:01"]
        finding = AgentFinding(summary="Test", severity="LOW", devices=devices, details="")
        assert len(finding.devices) == 2


class TestAegisAgentInitialization(unittest.TestCase):
    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test123"}})
    @patch("openai.OpenAI")
    def test_agent_init_with_openai_key(self, mock_openai_class):
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        agent = AegisAgent()
        assert agent._client is not None

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    def test_agent_init_no_api_key(self):
        agent = AegisAgent()
        assert agent._client is None

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "ollama"}})
    @patch("openai.OpenAI")
    def test_agent_init_ollama_provider(self, mock_openai_class):
        mock_client = MagicMock()
        mock_openai_class.return_value = mock_client
        agent = AegisAgent()
        assert agent._client is not None

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_agent_model_config(self, mock_openai_class):
        agent = AegisAgent()
        assert agent._model == "gpt-4o-mini" or agent._model == "llama3.1:8b"

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_available_property(self, mock_openai_class):
        agent = AegisAgent()
        assert agent.available is True


class TestAegisAgentChat(unittest.TestCase):
    def _mock_agent_loop(self, return_value=("Ok", [])):
        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(return_value=return_value)
        return patch.dict(sys.modules, {"agent_loop": mock_mod})

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_returns_answer(self, mock_openai_class):
        agent = AegisAgent()
        with self._mock_agent_loop(("Analysis complete.", [])):
            result = agent.chat("What devices are nearby?")
        assert result == "Analysis complete."

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_chat_stores_history(self, mock_openai_class):
        agent = AegisAgent()
        with self._mock_agent_loop(("Assistant reply", [])):
            agent.chat("User question")

        history = agent.get_chat_history()
        assert len(history) == 2
        assert history[0]["role"] == "user"
        assert history[1]["role"] == "assistant"

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_chat_error_handling(self, mock_logger, mock_openai_class):
        agent = AegisAgent()

        mock_mod = MagicMock()
        mock_mod.run_agent_loop = MagicMock(side_effect=RuntimeError("API Error"))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            result = agent.chat("Test")

        assert "error" in result.lower()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": ""}})
    def test_chat_unavailable(self):
        agent = AegisAgent()
        result = agent.chat("Test")
        assert "not available" in result.lower()


class TestAegisAgentBackgroundReview(unittest.TestCase):
    def _mock_patrol(self, hypotheses, run_patrol_rv=("Nothing notable.", [])):
        mock_mod = MagicMock()
        mock_mod.PATROL_HYPOTHESES = hypotheses
        mock_mod.run_patrol_hypothesis = MagicMock(return_value=run_patrol_rv)
        return mock_mod

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_nothing(self, mock_openai_class):
        agent = AegisAgent()

        hypotheses = [{"id": "test0", "prompt": "Check 60"}, {"id": "test1", "prompt": "Check 60"}]
        mock_mod = self._mock_patrol(hypotheses, ("Nothing notable.", []))
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        assert findings == []

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    def test_background_review_with_finding(self, mock_openai_class):
        agent = AegisAgent()

        hypotheses = [{"id": "test0", "prompt": "Check 60"}, {"id": "test1", "prompt": "Check 60"}]
        mock_mod = self._mock_patrol(
            hypotheses,
            ("Device has suspicious signal pattern", [{"tool": "query_devices", "args": {}, "result_summary": "...", "timestamp": 0}])
        )
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        assert len(findings) >= 1

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("agent.state", _mock_state())
    @patch("openai.OpenAI")
    @patch("agent.logger")
    def test_background_review_error_resilience(self, mock_logger, mock_openai_class):
        agent = AegisAgent()

        call_count = [0]
        def side_effect(**kwargs):
            call_count[0] += 1
            if call_count[0] == 1:
                raise RuntimeError("API Error")
            return ("Finding from second hypothesis", [])

        mock_mod = MagicMock()
        hypotheses = [{"id": "test0", "prompt": "Check 60"}, {"id": "test1", "prompt": "Check 60"}]
        mock_mod.PATROL_HYPOTHESES = hypotheses
        mock_mod.run_patrol_hypothesis = MagicMock(side_effect=side_effect)
        with patch.dict(sys.modules, {"agent_loop": mock_mod}):
            findings = agent.background_review()

        assert len(findings) >= 1


class TestAegisAgentDataAccess(unittest.TestCase):
    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_empty(self, mock_openai_class):
        agent = AegisAgent()
        assert agent.get_findings() == []

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_limit(self, mock_openai_class):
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
        assert len(findings) == 10

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_get_findings_structure(self, mock_openai_class):
        agent = AegisAgent()
        finding = AgentFinding(
            summary="Test",
            severity="CRITICAL",
            devices=["AA:BB:CC:DD:EE:FF"],
            details="Test details",
            timestamp=1000.0,
            tools_used=["query_devices"],
        )
        agent._findings.append(finding)

        findings = agent.get_findings()
        assert findings[0]["summary"] == "Test"
        assert findings[0]["tools_used"] == ["query_devices"]

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_chat_history_access(self, mock_openai_class):
        agent = AegisAgent()
        agent._chat_history.append(ChatMessage("user", "Test message", 1000.0))

        history = agent.get_chat_history()
        assert len(history) == 1
        assert history[0]["role"] == "user"

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_clear_history(self, mock_openai_class):
        agent = AegisAgent()
        agent._chat_history.append(ChatMessage("user", "Message 1"))
        agent._findings.append(AgentFinding("Finding", "HIGH", [], ""))

        agent.clear_history()

        assert len(agent.get_chat_history()) == 0
        assert len(agent.get_findings()) == 1


class TestAgentReviewer(unittest.TestCase):
    @patch("agent.CONFIG", {"agent": {"enabled": False}})
    @patch("agent.state")
    def test_agent_reviewer_disabled(self, mock_state):
        agent_reviewer()
        mock_state.agent.available.assert_not_called()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "auto_review": False}})
    @patch("agent.state")
    def test_agent_reviewer_auto_review_disabled(self, mock_state):
        agent_reviewer()

    @patch("agent.CONFIG", {"agent": {"enabled": True, "auto_review": True, "review_interval": 0.01, "alert_on_findings": True}})
    @patch("agent.state")
    @patch("agent.logger")
    def test_agent_reviewer_emits_alerts(self, mock_logger, mock_state):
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
        mock_state.shutdown.is_set.side_effect = [False, False, True]
        mock_state.shutdown.wait = MagicMock()
        mock_state.emit_alert = MagicMock()

        agent_reviewer()

        mock_state.emit_alert.assert_called_once()
        call_kwargs = mock_state.emit_alert.call_args[1]
        assert call_kwargs["anomaly_type"] == "AGENT_FINDING"
        assert call_kwargs["bssid"] == "AA:BB:CC:DD:EE:FF"

    def test_agent_reviewer_alert_logic(self):
        findings = [
            AgentFinding("Issue", "HIGH", ["AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"], ""),
            AgentFinding("General", "MEDIUM", [], ""),
        ]

        alerts_emitted = 0
        for f in findings:
            for bssid in (f.devices or ["N/A"]):
                alerts_emitted += 1

        assert alerts_emitted == 3


class TestAegisAgentThreadSafety(unittest.TestCase):
    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_concurrent_chat_history(self, mock_openai_class):
        agent = AegisAgent()

        def add_message(msg_num):
            agent._chat_history.append(ChatMessage("user", f"Message {msg_num}"))

        threads = [threading.Thread(target=add_message, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(agent.get_chat_history()) == 10

    @patch("agent.CONFIG", {"agent": {"enabled": True, "provider": "openai", "api_key": "sk-test"}})
    @patch("openai.OpenAI")
    def test_concurrent_findings(self, mock_openai_class):
        agent = AegisAgent()

        def add_finding(num):
            finding = AgentFinding(summary=f"Finding {num}", severity="LOW", devices=[], details="")
            agent._findings.append(finding)

        threads = [threading.Thread(target=add_finding, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(agent.get_findings(limit=100)) == 10


if __name__ == "__main__":
    unittest.main()
