import json
import os
import shutil
import tempfile
import time
import pytest
from unittest.mock import patch, MagicMock


from config import DEFAULTS
from config_schema import TypedConfig
from models import MissionProfile


def _mock_typed_config(overrides):
    cfg = dict(DEFAULTS)
    cfg.update(overrides)
    return lambda: TypedConfig(cfg)


@pytest.fixture
def temp_missions_dir():
    temp_dir = tempfile.mkdtemp()
    with patch("missions.typed_config", _mock_typed_config({"missions_dir": temp_dir})):
        yield temp_dir
    if os.path.exists(temp_dir):
        shutil.rmtree(temp_dir)


@pytest.fixture
def mock_config(temp_missions_dir):
    with patch("missions.CONFIG") as m:
        m.__getitem__.side_effect = lambda k: temp_missions_dir if k == "missions_dir" else None
        m.__setitem__ = MagicMock()
        yield m


@pytest.fixture
def mock_state():
    with patch("missions.state") as m:
        m.lock = MagicMock()
        m.lock.__enter__ = MagicMock(return_value=None)
        m.lock.__exit__ = MagicMock(return_value=None)
        m.authorized_devices = set()
        m._devices = MagicMock()
        m._devices.authorized_devices = set()
        m._operator = MagicMock()
        m._operator.active_mission = None
        yield m


class TestMissionProfileIO:
    """Save/load/list/delete mission profiles."""

    def test_list_missions_empty(self, mock_config, temp_missions_dir):
        from missions import list_missions
        assert list_missions() == []

    @pytest.mark.parametrize("name,desc", [
        ("TestMission", "Test mission for testing"),
        ("", "empty name"),
        ("Mission-2026_03-23_v1.0", "Special chars test"),
    ])
    def test_save_mission_variants(self, mock_config, temp_missions_dir, name, desc):
        from missions import save_mission
        profile = MissionProfile(name=name, description=desc, created_at=time.time())
        assert save_mission(profile) is True
        assert len(os.listdir(temp_missions_dir)) == 1

    def test_save_sanitizes_unsafe_chars(self, mock_config, temp_missions_dir):
        from missions import save_mission
        profile = MissionProfile(name="Test/Mission:With|Invalid*Chars", description="Test")
        assert save_mission(profile) is True
        filename = os.listdir(temp_missions_dir)[0]
        for char in ['/', ':', '|', '*']:
            assert char not in filename

    def test_save_and_load_roundtrip(self, mock_config, temp_missions_dir):
        from missions import save_mission, load_mission
        original = MissionProfile(
            name="SaveAndLoad",
            description="Test loading",
            created_at=1000.0,
            channels_2g=[1, 6, 11],
            channels_5g=[36, 40, 44, 48],
            deauth_threshold=75,
            burst_threshold=80,
            jitter_threshold=15.0,
            authorized_devices=["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"],
            notes="Loaded mission",
        )
        save_mission(original)
        loaded = load_mission("SaveAndLoad")

        assert loaded is not None
        assert loaded.name == "SaveAndLoad"
        assert loaded.description == "Test loading"
        assert loaded.created_at == 1000.0
        assert loaded.channels_2g == [1, 6, 11]
        assert loaded.channels_5g == [36, 40, 44, 48]
        assert loaded.deauth_threshold == 75
        assert loaded.burst_threshold == 80
        assert loaded.jitter_threshold == 15.0
        assert loaded.authorized_devices == ["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]

    def test_load_nonexistent(self, mock_config, temp_missions_dir):
        from missions import load_mission
        assert load_mission("NonexistentMission") is None

    def test_load_accepts_json_suffix(self, mock_config, temp_missions_dir):
        from missions import save_mission, load_mission
        profile = MissionProfile(name="ExplicitJson", description="json suffix")
        save_mission(profile)
        loaded = load_mission("ExplicitJson.json")
        assert loaded is not None
        assert loaded.name == "ExplicitJson"

    def test_list_multiple_missions(self, mock_config, temp_missions_dir):
        from missions import save_mission, list_missions
        for name in ["Alpha", "Beta", "Gamma"]:
            save_mission(MissionProfile(name=name, created_at=time.time()))

        missions = list_missions()
        assert len(missions) == 3
        assert [m["name"] for m in missions] == ["Alpha", "Beta", "Gamma"]
        for m in missions:
            assert all(k in m for k in ["name", "description", "created_at", "filename"])

    def test_delete_mission(self, mock_config, temp_missions_dir):
        from missions import save_mission, delete_mission, list_missions
        save_mission(MissionProfile(name="ToDelete", description="Remove me"))
        assert len(list_missions()) == 1
        assert delete_mission("ToDelete") is True
        assert len(list_missions()) == 0

    def test_delete_nonexistent(self, mock_config, temp_missions_dir):
        from missions import delete_mission
        assert delete_mission("DoesNotExist") is False


class TestMissionActivation:
    """Activate missions and apply settings."""

    def test_activate_mission_basic(self, mock_config, mock_state, temp_missions_dir):
        from missions import save_mission, activate_mission
        config_dict = {
            "channels_2g": [], "channels_5g": [], "channels_6g": [],
            "enable_6g": True, "ble_enabled": True, "deauth_threshold": 50,
            "burst_threshold": 55, "jitter_threshold": 12.0,
        }
        mock_config.__getitem__.side_effect = lambda k: config_dict.get(k) or (
            temp_missions_dir if k == "missions_dir" else None
        )

        profile = MissionProfile(
            name="TestActivate", channels_2g=[1, 6], channels_5g=[36, 40],
            deauth_threshold=100, burst_threshold=110,
            authorized_devices=["aa:bb:cc:dd:ee:ff"],
        )
        save_mission(profile)
        assert activate_mission("TestActivate") is True
        assert mock_config.__setitem__.call_count == 8

    def test_activate_nonexistent(self, mock_config, mock_state, temp_missions_dir):
        from missions import activate_mission
        assert activate_mission("DoesNotExist") is False

    def test_activate_sets_state_devices(self, mock_config, mock_state, temp_missions_dir):
        from missions import save_mission, activate_mission
        mock_config.__setitem__ = MagicMock()

        profile = MissionProfile(
            name="StateTest",
            authorized_devices=["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"],
        )
        save_mission(profile)
        activate_mission("StateTest")

        assert mock_state._devices.authorized_devices == {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}
        assert mock_state._operator.active_mission is not None
        assert mock_state._operator.active_mission.name == "StateTest"

    def test_activate_empty_devices(self, mock_config, mock_state, temp_missions_dir):
        from missions import save_mission, activate_mission
        mock_config.__setitem__ = MagicMock()

        profile = MissionProfile(name="NoDevices", authorized_devices=[])
        save_mission(profile)
        assert activate_mission("NoDevices") is True
        assert mock_state.authorized_devices == set()


class TestMissionDefaults:
    """Default values and fallback behavior."""

    def test_load_applies_defaults_for_missing_fields(self, mock_config, temp_missions_dir):
        from missions import load_mission
        mission_data = {"name": "MinimalMission", "description": "Minimal", "created_at": 1000.0}
        mission_file = os.path.join(temp_missions_dir, "MinimalMission.json")
        with open(mission_file, "w") as f:
            json.dump(mission_data, f)

        loaded = load_mission("MinimalMission")
        assert loaded is not None
        assert loaded.channels_2g == [1, 6, 11]
        assert loaded.ble_enabled is True
        assert loaded.deauth_threshold == 50

    def test_save_with_defaults(self, mock_config, temp_missions_dir):
        from missions import save_mission, load_mission
        save_mission(MissionProfile(name="DefaultsTest"))
        loaded = load_mission("DefaultsTest")

        assert loaded.channels_2g == [1, 6, 11]
        assert loaded.enable_6g is True
        assert loaded.ble_enabled is True
        assert loaded.deauth_threshold == 50
        assert loaded.burst_threshold == 55
        assert loaded.jitter_threshold == 12.0


class TestMissionValidation:
    """Edge cases and security: corrupted files, path traversal, sanitization."""

    def test_load_corrupted_json(self, mock_config, temp_missions_dir):
        from missions import load_mission
        with open(os.path.join(temp_missions_dir, "broken.json"), "w") as f:
            f.write("{ invalid json }")
        assert load_mission("broken") is None

    def test_rejects_path_traversal(self, mock_config, temp_missions_dir):
        from missions import load_mission
        outside_dir = tempfile.mkdtemp()
        try:
            outside_file = os.path.join(outside_dir, "outside.json")
            with open(outside_file, "w") as f:
                json.dump({"name": "OutsideMission"}, f)
            assert load_mission(outside_file) is None
            assert load_mission("../outside") is None
        finally:
            import shutil
            shutil.rmtree(outside_dir, ignore_errors=True)

    def test_profile_path_sanitization(self, mock_config, temp_missions_dir):
        from missions import _profile_path
        test_cases = [
            "../../../etc/passwd",
            "mission<>name",
            "mission name",
        ]
        for unsafe_name in test_cases:
            path = _profile_path(unsafe_name)
            basename = os.path.basename(path)
            assert "/" not in basename and "\\" not in basename
            assert basename.endswith(".json")

    def test_list_ignores_corrupted_files(self, mock_config, temp_missions_dir):
        from missions import list_missions
        with open(os.path.join(temp_missions_dir, "good.json"), "w") as f:
            json.dump({"name": "GoodMission", "description": ""}, f)
        with open(os.path.join(temp_missions_dir, "bad.json"), "w") as f:
            f.write("{ corrupted }")

        missions = list_missions()
        assert len(missions) == 1
        assert missions[0]["name"] == "GoodMission"

    def test_list_only_json_files(self, mock_config, temp_missions_dir):
        from missions import list_missions
        with open(os.path.join(temp_missions_dir, "mission.json"), "w") as f:
            json.dump({"name": "JSONMission"}, f)
        with open(os.path.join(temp_missions_dir, "notmission.txt"), "w") as f:
            f.write("ignore me")

        missions = list_missions()
        assert len(missions) == 1

    def test_creates_directory_if_missing(self, mock_config, temp_missions_dir):
        from missions import save_mission
        nonexistent = os.path.join(temp_missions_dir, "nested", "missions", "dir")
        with patch("missions.typed_config", _mock_typed_config({"missions_dir": nonexistent})):
            with patch("missions.CONFIG") as m:
                m.__getitem__.side_effect = lambda k: nonexistent if k == "missions_dir" else None
                result = save_mission(MissionProfile(name="TestCreateDir"))

        assert result is True
        assert os.path.exists(nonexistent)
        assert len(os.listdir(nonexistent)) == 1

    def test_missions_dir_function(self, mock_config, temp_missions_dir):
        from missions import _missions_dir
        nonexistent = os.path.join(temp_missions_dir, "my_missions")
        with patch("missions.typed_config", _mock_typed_config({"missions_dir": nonexistent})):
            with patch("missions.CONFIG") as m:
                m.__getitem__.side_effect = lambda k: nonexistent if k == "missions_dir" else None
                result = _missions_dir()

        assert result == nonexistent
        assert os.path.exists(nonexistent)


class TestMissionChannels:
    """Channel configuration (2G, 5G, 6G) persistence."""

    @pytest.mark.parametrize("name,channels_2g", [
        ("2GTest", [1, 11]),
        ("2GFullUS", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]),
    ])
    def test_2g_channels(self, mock_config, temp_missions_dir, name, channels_2g):
        from missions import save_mission, load_mission
        profile = MissionProfile(name=name, channels_2g=channels_2g)
        save_mission(profile)
        loaded = load_mission(name)
        assert loaded.channels_2g == channels_2g

    @pytest.mark.parametrize("name,channels_5g", [
        ("5GTest", [36, 40, 44, 48]),
        ("5GFull", [36, 40, 44, 48, 149, 153, 157, 161, 165]),
    ])
    def test_5g_channels(self, mock_config, temp_missions_dir, name, channels_5g):
        from missions import save_mission, load_mission
        profile = MissionProfile(name=name, channels_5g=channels_5g)
        save_mission(profile)
        loaded = load_mission(name)
        assert loaded.channels_5g == channels_5g

    @pytest.mark.parametrize("channels_6g,enable_6g", [
        ([1, 5, 9, 13], True),
        ([1, 5, 9, 13, 17, 21], True),
        ([], False),
    ])
    def test_6g_channels(self, mock_config, temp_missions_dir, channels_6g, enable_6g):
        from missions import save_mission, load_mission
        profile = MissionProfile(name="6GTest", channels_6g=channels_6g, enable_6g=enable_6g)
        save_mission(profile)
        loaded = load_mission("6GTest")
        assert loaded.channels_6g == channels_6g
        assert loaded.enable_6g == enable_6g


class TestMissionThresholds:
    """Alert threshold configuration persistence."""

    @pytest.mark.parametrize("threshold,value", [
        ("deauth", 100),
        ("deauth", 50),
        ("deauth", 200),
    ])
    def test_deauth_threshold(self, mock_config, temp_missions_dir, threshold, value):
        from missions import save_mission, load_mission
        profile = MissionProfile(name=f"Deauth{value}", deauth_threshold=value)
        save_mission(profile)
        loaded = load_mission(f"Deauth{value}")
        assert loaded.deauth_threshold == value

    @pytest.mark.parametrize("threshold,value", [
        ("burst", 110),
        ("burst", 55),
        ("burst", 200),
    ])
    def test_burst_threshold(self, mock_config, temp_missions_dir, threshold, value):
        from missions import save_mission, load_mission
        profile = MissionProfile(name=f"Burst{value}", burst_threshold=value)
        save_mission(profile)
        loaded = load_mission(f"Burst{value}")
        assert loaded.burst_threshold == value

    @pytest.mark.parametrize("threshold,value", [
        ("jitter", 12.0),
        ("jitter", 20.5),
        ("jitter", 30.0),
    ])
    def test_jitter_threshold(self, mock_config, temp_missions_dir, threshold, value):
        from missions import save_mission, load_mission
        profile = MissionProfile(name=f"Jitter{value}", jitter_threshold=value)
        save_mission(profile)
        loaded = load_mission(f"Jitter{value}")
        assert loaded.jitter_threshold == value


class TestMissionCurrentState:
    """Save current runtime config as mission profile."""

    def test_save_current_as_mission(self, mock_config, mock_state, temp_missions_dir):
        from missions import save_current_as_mission, load_mission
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
            temp_missions_dir if k == "missions_dir" else None
        )
        mock_state.authorized_devices = {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}

        assert save_current_as_mission("CurrentState", "Snapshot") is True
        loaded = load_mission("CurrentState")
        assert loaded is not None
        assert loaded.channels_2g == [1, 6, 11]
        assert loaded.channels_5g == [36, 40, 44]
        assert loaded.deauth_threshold == 75
        assert "aa:bb:cc:dd:ee:ff" in loaded.authorized_devices


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
