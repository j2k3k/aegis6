"""
Unit tests for Sprint 7: Hunt Mode Advisor.

Tests cover:
  - query_hunt_telemetry tool (active/inactive, enrichment data)
  - HUNT_HYPOTHESIS patrol integration (injected when hunt active, skipped when not)
  - hunt_target_brief() agent method
  - /api/agent/hunt/brief route
"""

import sys
import os
import time
import json
import unittest
from unittest.mock import patch, MagicMock, PropertyMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Mock heavyweight imports
sys.modules.setdefault("openai", MagicMock())

from agent_tools import execute_tool, TOOL_SCHEMAS, TOOL_EXECUTORS
from agent_loop import HUNT_HYPOTHESIS, PATROL_HYPOTHESES


# ═══════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════

def _mock_hunt_mode(active=True, state_str="tracking", target_mac="AA:BB:CC:DD:EE:FF",
                    ssid="EvilCorp", vendor="Unknown", filtered_rssi=-55.0,
                    trend="warmer", zone="medium"):
    """Build a mock hunt mode engine."""
    hm = MagicMock()
    hm.active = active
    hm.get_telemetry_dict.return_value = {
        "state": state_str,
        "target": {"mac": target_mac, "ssid": ssid, "vendor": vendor},
        "raw_rssi": -58,
        "filtered_rssi": filtered_rssi,
        "rssi_velocity": 1.2,
        "trend": trend,
        "zone": zone,
        "sample_rate": 3.5,
        "samples_total": 42,
        "duration_sec": 30.0,
        "peak_rssi": -48.0,
        "bearing": None,
        "antenna_guidance": "Rotate slowly clockwise",
    }
    return hm


def _mock_device(ssid="TestAP", vendor="Cisco", signal=-45):
    dev = MagicMock()
    dev.last_ssid = ssid
    dev.ssids_probed = set()
    dev.vendor = vendor
    dev.signal_history = [signal]
    dev.first_seen = time.time() - 300
    dev.last_seen = time.time()
    dev.channel = 6
    dev.channels_seen = {6}
    dev.security = "WPA2"
    dev.he_capable = True
    dev.mfp_capable = True
    return dev


# ═══════════════════════════════════════════════════════════════════
#  Tool Schema
# ═══════════════════════════════════════════════════════════════════

class TestHuntToolSchema(unittest.TestCase):

    def test_hunt_telemetry_schema_exists(self):
        names = {s["name"] for s in TOOL_SCHEMAS}
        self.assertIn("query_hunt_telemetry", names)

    def test_hunt_telemetry_executor_exists(self):
        self.assertIn("query_hunt_telemetry", TOOL_EXECUTORS)

    def test_schema_executor_parity(self):
        """Schema and executor sets must match."""
        schema_names = {s["name"] for s in TOOL_SCHEMAS}
        executor_names = set(TOOL_EXECUTORS.keys())
        self.assertEqual(schema_names, executor_names)


# ═══════════════════════════════════════════════════════════════════
#  query_hunt_telemetry Executor
# ═══════════════════════════════════════════════════════════════════

class TestQueryHuntTelemetry(unittest.TestCase):

    @patch("agent_tools.state")
    @patch("agent_tools.db_read")
    def test_no_hunt_mode_returns_inactive(self, mock_db, mock_state):
        mock_state.hunt_mode = None
        result = execute_tool("query_hunt_telemetry", {})
        self.assertFalse(result["active"])

    @patch("agent_tools.state")
    @patch("agent_tools.db_read")
    def test_hunt_inactive_returns_false(self, mock_db, mock_state):
        mock_state.hunt_mode = _mock_hunt_mode(active=False)
        result = execute_tool("query_hunt_telemetry", {})
        self.assertFalse(result["active"])

    @patch("agent_tools.state")
    @patch("agent_tools.db_read")
    def test_active_hunt_returns_telemetry(self, mock_db, mock_state):
        mock_state.hunt_mode = _mock_hunt_mode()
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {"AA:BB:CC:DD:EE:FF": {"anomalies": 3, "rssi_jumps": 1}}
        mock_state.authorized_devices = set()
        mock_db.return_value = []

        result = execute_tool("query_hunt_telemetry", {})
        self.assertTrue(result["active"])
        self.assertEqual(result["state"], "tracking")
        self.assertEqual(result["trend"], "warmer")
        self.assertEqual(result["zone"], "medium")
        self.assertAlmostEqual(result["filtered_rssi"], -55.0)
        self.assertEqual(result["target"]["mac"], "AA:BB:CC:DD:EE:FF")

    @patch("agent_tools.state")
    @patch("agent_tools.db_read")
    def test_enrichment_includes_alerts(self, mock_db, mock_state):
        mock_state.hunt_mode = _mock_hunt_mode()
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {}
        mock_state.authorized_devices = set()
        mock_db.return_value = [
            (time.time(), "EVIL_TWIN", "HIGH", "Possible evil twin detected")
        ]

        result = execute_tool("query_hunt_telemetry", {})
        self.assertEqual(len(result["target_alerts"]), 1)
        self.assertEqual(result["target_alerts"][0]["type"], "EVIL_TWIN")

    @patch("agent_tools.state")
    @patch("agent_tools.db_read")
    def test_enrichment_includes_airsnitch(self, mock_db, mock_state):
        mock_state.hunt_mode = _mock_hunt_mode()
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {
            "AA:BB:CC:DD:EE:FF": {"anomalies": 5, "rssi_jumps": 2}
        }
        mock_state.authorized_devices = {"AA:BB:CC:DD:EE:FF"}
        mock_db.return_value = []

        result = execute_tool("query_hunt_telemetry", {})
        self.assertEqual(result["target_airsnitch"]["sn_anomalies"], 5)
        self.assertEqual(result["target_airsnitch"]["rssi_jumps"], 2)
        self.assertTrue(result["target_authorized"])

    @patch("agent_tools.state")
    @patch("agent_tools.db_read")
    def test_peak_rssi_and_bearing_passed_through(self, mock_db, mock_state):
        mock_state.hunt_mode = _mock_hunt_mode()
        mock_state.lock = MagicMock()
        mock_state.mac_seq_tracker = {}
        mock_state.authorized_devices = set()
        mock_db.return_value = []

        result = execute_tool("query_hunt_telemetry", {})
        self.assertAlmostEqual(result["peak_rssi"], -48.0)
        self.assertIsNone(result["bearing"])
        self.assertEqual(result["antenna_guidance"], "Rotate slowly clockwise")


# ═══════════════════════════════════════════════════════════════════
#  Hunt Hypothesis
# ═══════════════════════════════════════════════════════════════════

class TestHuntHypothesis(unittest.TestCase):

    def test_hunt_hypothesis_structure(self):
        self.assertEqual(HUNT_HYPOTHESIS["id"], "hunt_target_analysis")
        self.assertIn("query_hunt_telemetry", HUNT_HYPOTHESIS["prompt"])
        self.assertIn("query_device_detail", HUNT_HYPOTHESIS["prompt"])

    def test_hunt_hypothesis_not_in_default_patrol(self):
        """Hunt hypothesis should NOT be in the default PATROL_HYPOTHESES list."""
        ids = [h["id"] for h in PATROL_HYPOTHESES]
        self.assertNotIn("hunt_target_analysis", ids)


# ═══════════════════════════════════════════════════════════════════
#  AegisAgent.hunt_brief()
# ═══════════════════════════════════════════════════════════════════

class TestHuntBrief(unittest.TestCase):

    @patch("agent.state")
    @patch("agent.CONFIG", {"agent": {"provider": "ollama", "model": "test"}})
    def test_no_active_hunt_returns_message(self, mock_state):
        from agent import AegisAgent
        agent = AegisAgent.__new__(AegisAgent)
        agent._client = MagicMock()
        agent._model = "test"
        agent._chat_history = []
        agent._findings = []
        agent._lock = __import__("threading").Lock()

        mock_state.hunt_mode = None
        result = agent.hunt_brief()
        self.assertEqual(result, "No active hunt.")

    @patch("agent.state")
    @patch("agent.CONFIG", {"agent": {"provider": "ollama", "model": "test"}})
    def test_hunt_brief_calls_agent_loop(self, mock_state):
        from agent import AegisAgent
        agent = AegisAgent.__new__(AegisAgent)
        agent._client = MagicMock()
        agent._model = "test"
        agent._chat_history = []
        agent._findings = []
        agent._lock = __import__("threading").Lock()

        mock_state.hunt_mode = _mock_hunt_mode()

        mock_loop = MagicMock()
        mock_loop.return_value = ("Target is a software AP, converging fast.", [])
        mock_loop_mod = MagicMock()
        mock_loop_mod.run_agent_loop = mock_loop
        mock_loop_mod.HUNT_HYPOTHESIS = HUNT_HYPOTHESIS

        with patch.dict(sys.modules, {"agent_loop": mock_loop_mod}):
            result = agent.hunt_brief()

        self.assertIn("software AP", result)
        mock_loop.assert_called_once()
        # Verify mode was "hunt"
        call_kwargs = mock_loop.call_args
        self.assertEqual(call_kwargs.kwargs.get("mode") or call_kwargs[1].get("mode"), "hunt")

    @patch("agent.state")
    @patch("agent.CONFIG", {"agent": {"provider": "ollama", "model": "test"}})
    def test_hunt_brief_unavailable_agent(self, mock_state):
        from agent import AegisAgent
        agent = AegisAgent.__new__(AegisAgent)
        agent._client = None  # not available
        agent._model = "test"
        agent._chat_history = []
        agent._findings = []
        agent._lock = __import__("threading").Lock()

        result = agent.hunt_brief()
        self.assertEqual(result, "Agent not available.")


# ═══════════════════════════════════════════════════════════════════
#  Patrol Integration (hunt hypothesis injection)
# ═══════════════════════════════════════════════════════════════════

class TestPatrolHuntInjection(unittest.TestCase):

    @patch("agent.state")
    @patch("agent.CONFIG", {"agent": {"provider": "ollama", "model": "test",
                                      "system_prompt": "", "auto_review": True,
                                      "alert_on_findings": False}})
    def test_hunt_hypothesis_injected_when_active(self, mock_state):
        """When hunt is active, background_review should include hunt hypothesis."""
        from agent import AegisAgent

        agent = AegisAgent.__new__(AegisAgent)
        agent._client = MagicMock()
        agent._model = "test"
        agent._chat_history = []
        agent._findings = []
        agent._lock = __import__("threading").Lock()

        mock_state.hunt_mode = _mock_hunt_mode()
        mock_state.situation_tracker = None

        hypotheses_seen = []

        def capture_hypothesis(client, model, system_prompt, hypothesis):
            hypotheses_seen.append(hypothesis["id"])
            return ("Nothing notable", [])

        mock_loop_mod = MagicMock()
        mock_loop_mod.run_patrol_hypothesis = capture_hypothesis
        mock_loop_mod.PATROL_HYPOTHESES = PATROL_HYPOTHESES
        mock_loop_mod.HUNT_HYPOTHESIS = HUNT_HYPOTHESIS

        with patch.dict(sys.modules, {"agent_loop": mock_loop_mod}):
            agent.background_review()

        self.assertIn("hunt_target_analysis", hypotheses_seen)
        # Hunt hypothesis should be FIRST (prioritized)
        self.assertEqual(hypotheses_seen[0], "hunt_target_analysis")

    @patch("agent.state")
    @patch("agent.CONFIG", {"agent": {"provider": "ollama", "model": "test",
                                      "system_prompt": "", "auto_review": True,
                                      "alert_on_findings": False}})
    def test_hunt_hypothesis_skipped_when_inactive(self, mock_state):
        """When no hunt, patrol should NOT include hunt hypothesis."""
        from agent import AegisAgent

        agent = AegisAgent.__new__(AegisAgent)
        agent._client = MagicMock()
        agent._model = "test"
        agent._chat_history = []
        agent._findings = []
        agent._lock = __import__("threading").Lock()

        mock_state.hunt_mode = None
        mock_state.situation_tracker = None

        hypotheses_seen = []

        def capture_hypothesis(client, model, system_prompt, hypothesis):
            hypotheses_seen.append(hypothesis["id"])
            return ("Nothing notable", [])

        mock_loop_mod = MagicMock()
        mock_loop_mod.run_patrol_hypothesis = capture_hypothesis
        mock_loop_mod.PATROL_HYPOTHESES = PATROL_HYPOTHESES
        mock_loop_mod.HUNT_HYPOTHESIS = HUNT_HYPOTHESIS

        with patch.dict(sys.modules, {"agent_loop": mock_loop_mod}):
            agent.background_review()

        self.assertNotIn("hunt_target_analysis", hypotheses_seen)
        # Should still have the 5 default hypotheses
        self.assertEqual(len(hypotheses_seen), len(PATROL_HYPOTHESES))


if __name__ == "__main__":
    unittest.main()
