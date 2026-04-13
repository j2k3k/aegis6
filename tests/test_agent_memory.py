"""Tests for agent_memory.py — SituationTracker."""

import json
import sys
import time
import unittest
from unittest.mock import MagicMock, patch



def _mock_state_module():
    """Create a mock state module with write_queue for lazy imports."""
    mock_mod = MagicMock()
    mock_mod.state = MagicMock()
    mock_mod.state.write_queue = MagicMock()
    return mock_mod


class TestSituation(unittest.TestCase):
    """Tests for the Situation dataclass."""

    def test_age_minutes(self):
        from agent_memory import Situation
        sit = Situation(
            id="sit_test_1", hypothesis_id="h1", summary="test",
            severity="LOW", devices=[], observations=[],
            created_at=time.time() - 120, updated_at=time.time(),
        )
        self.assertAlmostEqual(sit.age_minutes, 2.0, delta=0.1)

    def test_observation_count(self):
        from agent_memory import Situation
        sit = Situation(
            id="sit_test_1", hypothesis_id="h1", summary="test",
            severity="LOW", devices=[], observations=[{"a": 1}, {"b": 2}],
        )
        self.assertEqual(sit.observation_count, 2)


class TestSeverityRank(unittest.TestCase):
    def test_ordering(self):
        from agent_memory import _severity_rank
        self.assertLess(_severity_rank("LOW"), _severity_rank("MEDIUM"))
        self.assertLess(_severity_rank("MEDIUM"), _severity_rank("HIGH"))
        self.assertLess(_severity_rank("HIGH"), _severity_rank("CRITICAL"))

    def test_unknown_defaults_zero(self):
        from agent_memory import _severity_rank
        self.assertEqual(_severity_rank("UNKNOWN"), 0)


class TestSerializeSituation(unittest.TestCase):
    def test_serialization(self):
        from agent_memory import Situation, _serialize_situation
        now = time.time()
        sit = Situation(
            id="sit_x", hypothesis_id="h1", summary="test sit",
            severity="MEDIUM", devices=["AA:BB:CC:DD:EE:FF"],
            observations=[{"timestamp": now, "text": "obs1", "tools_used": []}],
            created_at=now, updated_at=now,
        )
        d = _serialize_situation(sit)
        self.assertEqual(d["id"], "sit_x")
        self.assertEqual(d["severity"], "MEDIUM")
        self.assertEqual(d["observation_count"], 1)
        self.assertEqual(d["last_observation"], "obs1")
        self.assertFalse(d["escalated"])
        self.assertFalse(d["resolved"])

    def test_empty_observations(self):
        from agent_memory import Situation, _serialize_situation
        sit = Situation(
            id="sit_y", hypothesis_id="h1", summary="test",
            severity="LOW", devices=[], observations=[],
        )
        d = _serialize_situation(sit)
        self.assertEqual(d["last_observation"], "")


class TestSituationTracker(unittest.TestCase):
    """Tests for SituationTracker CRUD operations."""

    def _make_tracker(self):
        """Create a tracker with mocked DB access."""
        from agent_memory import SituationTracker
        tracker = SituationTracker()
        tracker._loaded = True  # skip DB load
        return tracker

    def _state_ctx(self):
        """Return a patch context that mocks the lazy `from state import state`."""
        return patch.dict(sys.modules, {"state": _mock_state_module()})

    def test_create_situation(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create(
                hypothesis_id="rogue_ap",
                summary="Possible rogue AP",
                severity="MEDIUM",
                devices=["AA:BB:CC:DD:EE:FF"],
                observation_text="Saw suspicious AP",
                tools_used=["query_devices"],
            )
        self.assertIn("rogue_ap", sit.id)
        self.assertEqual(sit.severity, "MEDIUM")
        self.assertEqual(len(sit.observations), 1)
        self.assertEqual(sit.observations[0]["text"], "Saw suspicious AP")

    def test_create_persists_via_write_queue(self):
        tracker = self._make_tracker()
        mock_st = _mock_state_module()
        with patch.dict(sys.modules, {"state": mock_st}):
            tracker.create("h1", "test", "LOW", [], "obs")
        mock_st.state.write_queue.put.assert_called_once()
        call_args = mock_st.state.write_queue.put.call_args[0][0]
        self.assertEqual(call_args[0], "situation_upsert")

    def test_update_adds_observation(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", ["dev1"], "first obs")
            updated = tracker.update(sit.id, "second obs", tools_used=["query_alerts"])
        self.assertEqual(len(updated.observations), 2)
        self.assertEqual(updated.observations[1]["text"], "second obs")

    def test_update_escalates_severity(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", [], "obs")
            updated = tracker.update(sit.id, "worse", new_severity="HIGH")
        self.assertEqual(updated.severity, "HIGH")

    def test_update_wont_downgrade_severity(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "HIGH", [], "obs")
            updated = tracker.update(sit.id, "better", new_severity="LOW")
        self.assertEqual(updated.severity, "HIGH")

    def test_update_adds_devices(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", ["dev1"], "obs")
            updated = tracker.update(sit.id, "more", additional_devices=["dev2", "dev1"])
        self.assertEqual(sorted(updated.devices), ["dev1", "dev2"])

    def test_update_nonexistent_returns_none(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            result = tracker.update("nonexistent", "obs")
        self.assertIsNone(result)

    def test_update_resolved_returns_none(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", [], "obs")
            tracker.resolve(sit.id, "done")
            result = tracker.update(sit.id, "more obs")
        self.assertIsNone(result)

    def test_escalate(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "HIGH", [], "obs")
            result = tracker.escalate(sit.id, "needs attention")
        self.assertTrue(result.escalated)

    def test_escalate_nonexistent(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            result = tracker.escalate("fake_id")
        self.assertIsNone(result)

    def test_resolve(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", [], "obs")
            result = tracker.resolve(sit.id, "false positive")
        self.assertTrue(result.resolved)
        self.assertEqual(result.resolve_reason, "false positive")

    def test_find_matching_same_hypothesis_and_device(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", ["dev1"], "obs")
            found = tracker.find_matching("h1", ["dev1"])
        self.assertEqual(found.id, sit.id)

    def test_find_matching_no_device_overlap(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            tracker.create("h1", "test", "LOW", ["dev1"], "obs")
            found = tracker.find_matching("h1", ["dev_other"])
        self.assertIsNone(found)

    def test_find_matching_same_hypothesis_no_devices(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", [], "obs")
            found = tracker.find_matching("h1")
        self.assertEqual(found.id, sit.id)

    def test_find_matching_wrong_hypothesis(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            tracker.create("h1", "test", "LOW", ["dev1"], "obs")
            found = tracker.find_matching("h2", ["dev1"])
        self.assertIsNone(found)

    def test_find_matching_skips_resolved(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "test", "LOW", ["dev1"], "obs")
            tracker.resolve(sit.id, "done")
            found = tracker.find_matching("h1", ["dev1"])
        self.assertIsNone(found)

    def test_get_open(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            tracker.create("h1", "low one", "LOW", [], "obs")
            tracker.create("h2", "high one", "HIGH", [], "obs")
            open_sits = tracker.get_open()
        self.assertEqual(len(open_sits), 2)
        # HIGH should sort first
        self.assertEqual(open_sits[0]["severity"], "HIGH")

    def test_get_escalated(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            s1 = tracker.create("h1", "one", "LOW", [], "obs")
            s2 = tracker.create("h2", "two", "HIGH", [], "obs")
            tracker.escalate(s2.id)
            result = tracker.get_escalated()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], s2.id)

    def test_get_all_excludes_resolved_by_default(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            s1 = tracker.create("h1", "one", "LOW", [], "obs")
            s2 = tracker.create("h2", "two", "LOW", [], "obs")
            tracker.resolve(s1.id, "done")
            all_open = tracker.get_all()
            all_inc = tracker.get_all(include_resolved=True)
        self.assertEqual(len(all_open), 1)
        self.assertEqual(len(all_inc), 2)

    def test_auto_resolve_stale(self):
        tracker = self._make_tracker()
        with self._state_ctx():
            sit = tracker.create("h1", "old", "LOW", [], "obs")
            # Backdate the update time
            sit.updated_at = time.time() - 7200  # 2 hours ago
            tracker.auto_resolve_stale(max_age_minutes=60)
            result = tracker.get_open()
        self.assertEqual(len(result), 0)

    def test_load_from_db(self):
        """Test lazy loading from DB populates situations."""
        from agent_memory import SituationTracker
        tracker = SituationTracker()
        now = time.time()
        mock_rows = [
            ("sit_1", "h1", "test sit", "MEDIUM", '["dev1"]',
             json.dumps([{"timestamp": now, "text": "obs1", "tools_used": []}]),
             now, now, False, False, ""),
        ]
        with patch("agent_memory.db_read", return_value=mock_rows):
            tracker._load_from_db()
        self.assertTrue(tracker._loaded)
        self.assertIn("sit_1", tracker._situations)

    def test_load_from_db_handles_error(self):
        """DB not ready yet — should not crash, and should allow retry."""
        from agent_memory import SituationTracker
        tracker = SituationTracker()
        with patch("agent_memory.db_read", side_effect=Exception("no table")):
            tracker._load_from_db()
        # _loaded stays False so a retry is possible on next access
        self.assertFalse(tracker._loaded)
        self.assertEqual(len(tracker._situations), 0)

    def test_ensure_table_is_noop(self):
        """ensure_table is a no-op (table created by _create_engine_tables)."""
        from agent_memory import SituationTracker
        tracker = SituationTracker()
        tracker.ensure_table()  # should not raise


if __name__ == "__main__":
    unittest.main()
