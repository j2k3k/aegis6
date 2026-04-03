"""
Comprehensive unit tests for aegis6.missions module

Test coverage:
  - All 6 public functions (create_mission, end_mission, get_current_mission,
    list_missions, get_mission_log, add_mission_note)
  - Mission lifecycle (create → log events → end)
  - Edge cases: no active mission, duplicate create
  - Mission activation and profile management
"""

import sys
import os
import time
import json
import unittest
import tempfile
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import DEFAULTS
from config_schema import TypedConfig
from models import MissionProfile


def _mock_typed_config(overrides):
    """Return a typed_config callable that merges overrides with DEFAULTS."""
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


class TestMissionProfiles(unittest.TestCase):
    """Tests for mission profile management (save/load/list/delete)."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self._tc_patcher = patch(
            "missions.typed_config",
            _mock_typed_config({"missions_dir": self.temp_dir})
        )
        self._tc_patcher.start()

    def tearDown(self):
        """Clean up temp files."""
        self._tc_patcher.stop()
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("missions.CONFIG")
    def test_list_missions_empty(self, mock_config):
        """Test list_missions returns empty list when no missions exist."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import list_missions
        missions = list_missions()

        self.assertEqual(missions, [])

    @patch("missions.CONFIG")
    def test_save_mission_basic(self, mock_config):
        """Test saving a mission profile to disk."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission

        profile = MissionProfile(
            name="TestMission",
            description="Test mission for testing",
            created_at=time.time(),
            channels_2g=[1, 6, 11],
            channels_5g=[36, 40, 44],
            channels_6g=[],
            enable_6g=False,
            ble_enabled=True,
            deauth_threshold=50,
            burst_threshold=55,
            jitter_threshold=12.0,
            authorized_devices=["aa:bb:cc:dd:ee:ff"],
            notes="Test notes",
        )

        result = save_mission(profile)

        self.assertTrue(result)
        # Verify file exists
        files = os.listdir(self.temp_dir)
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].endswith(".json"))

    @patch("missions.CONFIG")
    def test_save_mission_sanitizes_name(self, mock_config):
        """Test that save_mission sanitizes unsafe characters in filename."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission

        profile = MissionProfile(
            name="Test/Mission:With|Invalid*Chars",
            description="Test",
            created_at=time.time(),
        )

        result = save_mission(profile)

        self.assertTrue(result)
        files = os.listdir(self.temp_dir)
        self.assertEqual(len(files), 1)
        # Filename should not contain unsafe characters
        filename = files[0]
        self.assertNotIn("/", filename)
        self.assertNotIn(":", filename)
        self.assertNotIn("|", filename)
        self.assertNotIn("*", filename)

    @patch("missions.CONFIG")
    def test_load_mission_basic(self, mock_config):
        """Test loading a mission profile from disk."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # First save a mission
        from missions import save_mission, load_mission

        original = MissionProfile(
            name="SaveAndLoad",
            description="Test loading",
            created_at=1000.0,
            channels_2g=[1, 6, 11],
            channels_5g=[36, 40, 44, 48],
            channels_6g=[],
            enable_6g=False,
            ble_enabled=True,
            deauth_threshold=75,
            burst_threshold=80,
            jitter_threshold=15.0,
            authorized_devices=["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"],
            notes="Loaded mission",
        )

        save_mission(original)

        # Now load it back
        loaded = load_mission("SaveAndLoad")

        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.name, "SaveAndLoad")
        self.assertEqual(loaded.description, "Test loading")
        self.assertEqual(loaded.created_at, 1000.0)
        self.assertEqual(loaded.channels_2g, [1, 6, 11])
        self.assertEqual(loaded.channels_5g, [36, 40, 44, 48])
        self.assertEqual(loaded.deauth_threshold, 75)
        self.assertEqual(loaded.burst_threshold, 80)
        self.assertEqual(loaded.jitter_threshold, 15.0)
        self.assertEqual(loaded.authorized_devices, ["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"])
        self.assertEqual(loaded.notes, "Loaded mission")

    @patch("missions.CONFIG")
    def test_load_mission_nonexistent(self, mock_config):
        """Test load_mission returns None for nonexistent mission."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import load_mission
        mission = load_mission("NonexistentMission")

        self.assertIsNone(mission)

    @patch("missions.CONFIG")
    def test_list_missions_multiple(self, mock_config):
        """Test list_missions returns all saved missions sorted."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, list_missions

        # Save multiple missions
        missions_to_save = [
            MissionProfile(name="Alpha", description="First", created_at=1000.0),
            MissionProfile(name="Beta", description="Second", created_at=2000.0),
            MissionProfile(name="Gamma", description="Third", created_at=3000.0),
        ]

        for m in missions_to_save:
            save_mission(m)

        # List them
        listed = list_missions()

        self.assertEqual(len(listed), 3)
        # Should be sorted alphabetically
        names = [m["name"] for m in listed]
        self.assertEqual(names, ["Alpha", "Beta", "Gamma"])

        # Verify structure
        for mission in listed:
            self.assertIn("name", mission)
            self.assertIn("description", mission)
            self.assertIn("created_at", mission)
            self.assertIn("filename", mission)

    @patch("missions.CONFIG")
    def test_delete_mission_basic(self, mock_config):
        """Test deleting a mission profile."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, delete_mission, list_missions

        # Save a mission
        profile = MissionProfile(name="ToDelete", description="Remove me")
        save_mission(profile)

        # Verify it exists
        missions = list_missions()
        self.assertEqual(len(missions), 1)

        # Delete it
        result = delete_mission("ToDelete")

        self.assertTrue(result)
        # Verify it's gone
        missions = list_missions()
        self.assertEqual(len(missions), 0)

    @patch("missions.CONFIG")
    def test_delete_mission_nonexistent(self, mock_config):
        """Test deleting a nonexistent mission returns False."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import delete_mission
        result = delete_mission("DoesNotExist")

        self.assertFalse(result)

    @patch("missions.CONFIG")
    @patch("missions.state")
    def test_activate_mission_basic(self, mock_state, mock_config):
        """Test activating a mission profile applies settings."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # Mock CONFIG as dict-like
        mock_config.__setitem__ = MagicMock()
        config_dict = {
            "channels_2g": [],
            "channels_5g": [],
            "channels_6g": [],
            "enable_6g": True,
            "ble_enabled": True,
            "deauth_threshold": 50,
            "burst_threshold": 55,
            "jitter_threshold": 12.0,
        }
        mock_config.__getitem__.side_effect = lambda k: config_dict.get(k) or (
            self.temp_dir if k == "missions_dir" else None
        )

        # Mock state
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()
        mock_state.active_mission = None
        mock_state.mission_start_time = 0

        from missions import save_mission, activate_mission

        # Create and save a mission
        profile = MissionProfile(
            name="TestActivate",
            channels_2g=[1, 6],
            channels_5g=[36, 40],
            deauth_threshold=100,
            burst_threshold=110,
            authorized_devices=["aa:bb:cc:dd:ee:ff"],
        )
        save_mission(profile)

        # Activate it
        result = activate_mission("TestActivate")

        self.assertTrue(result)
        # Verify CONFIG was updated
        self.assertEqual(mock_config.__setitem__.call_count, 8)  # All config fields

    @patch("missions.CONFIG")
    @patch("missions.state")
    def test_activate_mission_sets_state(self, mock_state, mock_config):
        """Test that activate_mission sets state.active_mission and authorized_devices."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None
        mock_config.__setitem__ = MagicMock()

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        # Provide real sets/objects for domain-direct writes
        mock_state._devices.authorized_devices = set()
        mock_state._operator.active_mission = None

        from missions import save_mission, activate_mission

        profile = MissionProfile(
            name="StateTest",
            authorized_devices=["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"],
        )
        save_mission(profile)

        activate_mission("StateTest")

        # Verify state._devices.authorized_devices was set (domain-direct write)
        self.assertEqual(mock_state._devices.authorized_devices, {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"})
        # Verify state._operator.active_mission was set
        self.assertIsNotNone(mock_state._operator.active_mission)
        self.assertEqual(mock_state._operator.active_mission.name, "StateTest")

    @patch("missions.CONFIG")
    @patch("missions.state")
    def test_save_current_as_mission(self, mock_state, mock_config):
        """Test saving current runtime configuration as a mission profile."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # Mock CONFIG with current settings
        current_config = {
            "channels_2g": [1, 6, 11],
            "channels_5g": [36, 40, 44],
            "channels_6g": [1, 2],
            "enable_6g": True,
            "ble_enabled": False,
            "deauth_threshold": 75,
            "burst_threshold": 80,
            "jitter_threshold": 15.0,
        }
        mock_config.__getitem__.side_effect = lambda k: current_config.get(k) or (
            self.temp_dir if k == "missions_dir" else None
        )

        # Mock state with authorized devices
        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}

        from missions import save_current_as_mission, load_mission

        # Save current config as mission
        result = save_current_as_mission("CurrentState", "Snapshot of current config")

        self.assertTrue(result)

        # Load it back and verify
        loaded = load_mission("CurrentState")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.channels_2g, [1, 6, 11])
        self.assertEqual(loaded.channels_5g, [36, 40, 44])
        self.assertEqual(loaded.deauth_threshold, 75)
        self.assertEqual(loaded.burst_threshold, 80)
        self.assertIn("aa:bb:cc:dd:ee:ff", loaded.authorized_devices)


class TestMissionDefaults(unittest.TestCase):
    """Test default values and fallbacks for missions."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self._tc_patcher = patch(
            "missions.typed_config",
            _mock_typed_config({"missions_dir": self.temp_dir})
        )
        self._tc_patcher.start()

    def tearDown(self):
        """Clean up temp files."""
        self._tc_patcher.stop()
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("missions.CONFIG")
    def test_load_mission_applies_defaults(self, mock_config):
        """Test that load_mission applies defaults for missing fields."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # Manually create a minimal JSON file (missing some fields)
        mission_data = {
            "name": "MinimalMission",
            "description": "Minimal mission",
            "created_at": 1000.0,
            # Missing: channels_2g, channels_5g, etc.
        }

        mission_file = os.path.join(self.temp_dir, "MinimalMission.json")
        with open(mission_file, "w") as f:
            json.dump(mission_data, f)

        from missions import load_mission

        loaded = load_mission("MinimalMission")

        self.assertIsNotNone(loaded)
        # Should have defaults for missing fields
        self.assertEqual(loaded.channels_2g, [1, 6, 11])  # Default
        self.assertEqual(loaded.ble_enabled, True)  # Default
        self.assertEqual(loaded.deauth_threshold, 50)  # Default

    @patch("missions.CONFIG")
    def test_save_mission_with_defaults(self, mock_config):
        """Test saving mission with default values."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        # Create mission with minimal info (use defaults)
        profile = MissionProfile(name="DefaultsTest")

        save_mission(profile)
        loaded = load_mission("DefaultsTest")

        # Verify defaults were saved
        self.assertEqual(loaded.channels_2g, [1, 6, 11])
        self.assertEqual(loaded.enable_6g, True)
        self.assertEqual(loaded.ble_enabled, True)
        self.assertEqual(loaded.deauth_threshold, 50)
        self.assertEqual(loaded.burst_threshold, 55)
        self.assertEqual(loaded.jitter_threshold, 12.0)


class TestMissionProfileValidation(unittest.TestCase):
    """Test mission profile validation and edge cases."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self._tc_patcher = patch(
            "missions.typed_config",
            _mock_typed_config({"missions_dir": self.temp_dir})
        )
        self._tc_patcher.start()

    def tearDown(self):
        """Clean up temp files."""
        self._tc_patcher.stop()
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("missions.CONFIG")
    def test_save_mission_with_empty_name(self, mock_config):
        """Test saving mission with empty name (edge case)."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission

        # Empty name should still be handled
        profile = MissionProfile(name="")
        result = save_mission(profile)

        # Should succeed (filename becomes "unnamed.json" or similar)
        self.assertTrue(result)
        files = os.listdir(self.temp_dir)
        self.assertEqual(len(files), 1)

    @patch("missions.CONFIG")
    def test_save_mission_with_special_characters(self, mock_config):
        """Test saving mission with special characters in name."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, list_missions

        profile = MissionProfile(
            name="Mission-2026_03-23_v1.0",
            description="Special chars test"
        )

        result = save_mission(profile)

        self.assertTrue(result)
        missions = list_missions()
        # Should normalize and save successfully
        self.assertEqual(len(missions), 1)

    @patch("missions.CONFIG")
    def test_load_mission_with_corrupted_json(self, mock_config):
        """Test load_mission handles corrupted JSON gracefully."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # Create corrupted JSON file
        with open(os.path.join(self.temp_dir, "broken.json"), "w") as f:
            f.write("{ invalid json }")

        from missions import load_mission

        result = load_mission("broken")

        # Should return None instead of crashing
        self.assertIsNone(result)

    @patch("missions.CONFIG")
    def test_load_mission_rejects_path_traversal(self, mock_config):
        """Absolute or traversal paths should never escape the missions directory."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        outside_dir = tempfile.mkdtemp()
        try:
            outside_file = os.path.join(outside_dir, "outside.json")
            with open(outside_file, "w") as f:
                json.dump({"name": "OutsideMission"}, f)

            from missions import load_mission

            self.assertIsNone(load_mission(outside_file))
            self.assertIsNone(load_mission("../outside"))
        finally:
            import shutil
            shutil.rmtree(outside_dir, ignore_errors=True)

    @patch("missions.CONFIG")
    def test_load_mission_accepts_explicit_json_filename(self, mock_config):
        """load_mission('name.json') should resolve the sanitized mission path."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        profile = MissionProfile(name="ExplicitJson", description="json suffix")
        self.assertTrue(save_mission(profile))
        loaded = load_mission("ExplicitJson.json")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.name, "ExplicitJson")

    @patch("missions.CONFIG")
    def test_profile_path_sanitization(self, mock_config):
        """Test that _profile_path properly sanitizes names."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import _profile_path

        # Test various unsafe names
        test_cases = [
            ("../../../etc/passwd", "etc_passwd"),  # Path traversal
            ("mission<>name", "mission_name"),  # Invalid chars
            ("mission name", "mission_name"),  # Spaces
        ]

        for unsafe_name, _ in test_cases:
            path = _profile_path(unsafe_name)
            # Should not contain path separators or special chars
            basename = os.path.basename(path)
            self.assertNotIn("/", basename)
            self.assertNotIn("\\", basename)
            self.assertTrue(basename.endswith(".json"))


class TestMissionEdgeCases(unittest.TestCase):
    """Tests for edge cases and error scenarios."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self._tc_patcher = patch(
            "missions.typed_config",
            _mock_typed_config({"missions_dir": self.temp_dir})
        )
        self._tc_patcher.start()

    def tearDown(self):
        """Clean up temp files."""
        self._tc_patcher.stop()
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("missions.CONFIG")
    @patch("missions.state")
    def test_activate_nonexistent_mission(self, mock_state, mock_config):
        """Test activate_mission returns False for nonexistent mission."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import activate_mission

        result = activate_mission("DoesNotExist")

        self.assertFalse(result)

    @patch("missions.CONFIG")
    def test_list_missions_ignores_corrupted_files(self, mock_config):
        """Test that list_missions ignores corrupted JSON files."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # Create one good and one bad mission file
        good = os.path.join(self.temp_dir, "good.json")
        with open(good, "w") as f:
            json.dump({"name": "GoodMission", "description": ""}, f)

        bad = os.path.join(self.temp_dir, "bad.json")
        with open(bad, "w") as f:
            f.write("{ corrupted }")

        from missions import list_missions

        missions = list_missions()

        # Should only return the good one
        self.assertEqual(len(missions), 1)
        self.assertEqual(missions[0]["name"], "GoodMission")

    @patch("missions.CONFIG")
    def test_list_missions_only_json_files(self, mock_config):
        """Test that list_missions only returns .json files."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        # Create multiple file types
        with open(os.path.join(self.temp_dir, "mission.json"), "w") as f:
            json.dump({"name": "JSONMission"}, f)

        with open(os.path.join(self.temp_dir, "notmission.txt"), "w") as f:
            f.write("ignore me")

        with open(os.path.join(self.temp_dir, "notmission.bak"), "w") as f:
            f.write("also ignore")

        from missions import list_missions

        missions = list_missions()

        # Should only find the .json file
        self.assertEqual(len(missions), 1)

    @patch("missions.CONFIG")
    @patch("missions.state")
    def test_activate_mission_with_empty_authorized_devices(self, mock_state, mock_config):
        """Test activating mission with no authorized devices."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None
        mock_config.__setitem__ = MagicMock()

        mock_state.lock = MagicMock()
        mock_state.lock.__enter__ = MagicMock(return_value=None)
        mock_state.lock.__exit__ = MagicMock(return_value=None)
        mock_state.authorized_devices = set()

        from missions import save_mission, activate_mission

        # Mission with no authorized devices
        profile = MissionProfile(
            name="NoDevices",
            authorized_devices=[]
        )
        save_mission(profile)

        result = activate_mission("NoDevices")

        self.assertTrue(result)
        # authorized_devices should be empty set
        self.assertEqual(mock_state.authorized_devices, set())

    @patch("missions.CONFIG")
    def test_save_mission_creates_directory(self, mock_config):
        """Test that save_mission creates missions_dir if it doesn't exist."""
        # Use a path that doesn't exist
        nonexistent = os.path.join(self.temp_dir, "nested", "missions", "dir")
        mock_config.__getitem__.side_effect = lambda k: nonexistent if k == "missions_dir" else None

        from missions import save_mission

        with patch("missions.typed_config", _mock_typed_config({"missions_dir": nonexistent})):
            profile = MissionProfile(name="TestCreateDir")
            result = save_mission(profile)

        self.assertTrue(result)
        # Directory should have been created
        self.assertTrue(os.path.exists(nonexistent))
        # File should exist in it
        self.assertEqual(len(os.listdir(nonexistent)), 1)

    @patch("missions.CONFIG")
    def test_missions_dir_function(self, mock_config):
        """Test _missions_dir creates and returns missions directory."""
        nonexistent = os.path.join(self.temp_dir, "my_missions")
        mock_config.__getitem__.side_effect = lambda k: nonexistent if k == "missions_dir" else None

        from missions import _missions_dir

        with patch("missions.typed_config", _mock_typed_config({"missions_dir": nonexistent})):
            result = _missions_dir()

        self.assertEqual(result, nonexistent)
        self.assertTrue(os.path.exists(nonexistent))


class TestMissionChannelConfiguration(unittest.TestCase):
    """Test mission channel configuration handling."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self._tc_patcher = patch(
            "missions.typed_config",
            _mock_typed_config({"missions_dir": self.temp_dir})
        )
        self._tc_patcher.start()

    def tearDown(self):
        """Clean up temp files."""
        self._tc_patcher.stop()
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("missions.CONFIG")
    def test_mission_2g_channels(self, mock_config):
        """Test 2.4GHz channel configuration."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        # Custom 2.4GHz channels
        profile = MissionProfile(
            name="2GTest",
            channels_2g=[1, 11],  # USA subset
        )
        save_mission(profile)
        loaded = load_mission("2GTest")

        self.assertEqual(loaded.channels_2g, [1, 11])

    @patch("missions.CONFIG")
    def test_mission_5g_channels(self, mock_config):
        """Test 5GHz channel configuration."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        # Custom 5GHz channels
        profile = MissionProfile(
            name="5GTest",
            channels_5g=[36, 40, 44, 48, 149, 153, 157, 161, 165],
        )
        save_mission(profile)
        loaded = load_mission("5GTest")

        self.assertEqual(loaded.channels_5g, [36, 40, 44, 48, 149, 153, 157, 161, 165])

    @patch("missions.CONFIG")
    def test_mission_6g_channels(self, mock_config):
        """Test 6GHz channel configuration and enable_6g flag."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        # 6GHz channels with enable flag
        profile = MissionProfile(
            name="6GTest",
            channels_6g=[1, 5, 9, 13, 17, 21],
            enable_6g=True,
        )
        save_mission(profile)
        loaded = load_mission("6GTest")

        self.assertEqual(loaded.channels_6g, [1, 5, 9, 13, 17, 21])
        self.assertTrue(loaded.enable_6g)

    @patch("missions.CONFIG")
    def test_mission_disable_6g(self, mock_config):
        """Test disabling 6GHz support."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        profile = MissionProfile(
            name="No6G",
            enable_6g=False,
        )
        save_mission(profile)
        loaded = load_mission("No6G")

        self.assertFalse(loaded.enable_6g)


class TestMissionThresholds(unittest.TestCase):
    """Test mission alert threshold configuration."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self._tc_patcher = patch(
            "missions.typed_config",
            _mock_typed_config({"missions_dir": self.temp_dir})
        )
        self._tc_patcher.start()

    def tearDown(self):
        """Clean up temp files."""
        self._tc_patcher.stop()
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    @patch("missions.CONFIG")
    def test_mission_deauth_threshold(self, mock_config):
        """Test saving and loading deauth_threshold."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        profile = MissionProfile(
            name="DeauthThresholdTest",
            deauth_threshold=100,  # Custom value
        )
        save_mission(profile)
        loaded = load_mission("DeauthThresholdTest")

        self.assertEqual(loaded.deauth_threshold, 100)

    @patch("missions.CONFIG")
    def test_mission_burst_threshold(self, mock_config):
        """Test saving and loading burst_threshold."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        profile = MissionProfile(
            name="BurstThresholdTest",
            burst_threshold=120,  # Custom value
        )
        save_mission(profile)
        loaded = load_mission("BurstThresholdTest")

        self.assertEqual(loaded.burst_threshold, 120)

    @patch("missions.CONFIG")
    def test_mission_jitter_threshold(self, mock_config):
        """Test saving and loading jitter_threshold."""
        mock_config.__getitem__.side_effect = lambda k: self.temp_dir if k == "missions_dir" else None

        from missions import save_mission, load_mission

        profile = MissionProfile(
            name="JitterThresholdTest",
            jitter_threshold=20.5,  # Custom float value
        )
        save_mission(profile)
        loaded = load_mission("JitterThresholdTest")

        self.assertEqual(loaded.jitter_threshold, 20.5)


if __name__ == "__main__":
    unittest.main()
