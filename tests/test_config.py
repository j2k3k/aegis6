import os
import unittest
from unittest.mock import patch, MagicMock, mock_open

from config import (
    DEFAULTS, _apply_secret_overrides, _check_startup_warnings,
    _validate_config, load_config, save_config,
)


class TestValidateConfigNegative(unittest.TestCase):
    def test_negative_numbers(self):
        cases = [
            ({"hop_interval": -0.5}, "hop_interval"),
            ({"db_batch_interval": -1.0}, "db_batch_interval"),
            ({"alert_cooldown": 0}, "alert_cooldown"),
        ]
        for cfg, field in cases:
            result = _validate_config(cfg)
            self.assertEqual(result[field], DEFAULTS[field])


class TestValidateConfigPort(unittest.TestCase):
    def test_invalid_ports(self):
        cases = [
            ("8080", "port_as_string"),
            (8080.5, "port_as_float"),
            (0, "port_below_range"),
            (70000, "port_above_range"),
        ]
        for val, name in cases:
            with self.subTest(name=name):
                cfg = {"web_port": val}
                result = _validate_config(cfg)
                self.assertEqual(result["web_port"], DEFAULTS["web_port"])

    def test_valid_port_boundaries(self):
        for val in [1, 65535]:
            with self.subTest(val=val):
                cfg = {"web_port": val}
                result = _validate_config(cfg)
                self.assertEqual(result["web_port"], val)


class TestValidateConfigChannels(unittest.TestCase):
    def test_invalid_channels(self):
        cases = [
            ({"channels_2g": "1,6,11"}, "channels_2g"),
            ({"channels_5g": {36: True}}, "channels_5g"),
            ({"channels_6g": 42}, "channels_6g"),
            ({"channels_2g": [1, 6, "11"]}, "channels_2g"),
            ({"psc_channels_6g": [1.0, 5.0]}, "psc_channels_6g"),
        ]
        for cfg, field in cases:
            with self.subTest(field=field):
                result = _validate_config(cfg)
                self.assertEqual(result[field], DEFAULTS[field])

    def test_empty_channels_valid(self):
        cfg = {"channels_2g": []}
        result = _validate_config(cfg)
        self.assertEqual(result["channels_2g"], ())

    def test_valid_channels_unchanged(self):
        channels = [1, 6, 11, 13]
        cfg = {"channels_2g": channels}
        result = _validate_config(cfg)
        self.assertEqual(result["channels_2g"], (1, 6, 11, 13))


class TestValidateConfigBooleans(unittest.TestCase):
    def test_invalid_bools(self):
        cases = [
            ({"ble_enabled": "true"}, "ble_enabled"),
            ({"ble_enabled": 1}, "ble_enabled"),
            ({"audio_alerts": "False"}, "audio_alerts"),
            ({"mesh_viz_enabled": [True]}, "mesh_viz_enabled"),
        ]
        for cfg, field in cases:
            with self.subTest(field=field):
                result = _validate_config(cfg)
                self.assertEqual(result[field], DEFAULTS[field])

    def test_none_optional_skipped(self):
        cfg = {"enable_6g": None}
        result = _validate_config(cfg)
        self.assertIsNone(result["enable_6g"])

    def test_valid_bool(self):
        for val in [True, False]:
            with self.subTest(val=val):
                cfg = {"ble_enabled": val}
                result = _validate_config(cfg)
                self.assertEqual(result["ble_enabled"], val)


class TestValidateConfigValid(unittest.TestCase):
    def test_valid_config_unchanged(self):
        cfg = {
            "hop_interval": 0.3,
            "web_port": 5000,
            "channels_2g": [1, 6, 11],
            "ble_enabled": True,
            "audio_alerts": False,
            "alert_cooldown": 30,
        }
        result = _validate_config(cfg)
        self.assertEqual(result["hop_interval"], 0.3)
        self.assertEqual(result["web_port"], 5000)
        self.assertEqual(result["ble_enabled"], True)

    def test_mixed_valid_invalid(self):
        cfg = {"hop_interval": 0.5, "web_port": "invalid", "ble_enabled": True}
        result = _validate_config(cfg)
        self.assertEqual(result["hop_interval"], 0.5)
        self.assertEqual(result["web_port"], DEFAULTS["web_port"])
        self.assertEqual(result["ble_enabled"], True)


class TestValidateConfigMissing(unittest.TestCase):
    def test_empty_config_dict(self):
        result = _validate_config({})
        self.assertIsInstance(result, dict)

    def test_unknown_key_passed_through(self):
        cfg = {"unknown_key": "some_value"}
        result = _validate_config(cfg)
        self.assertEqual(result.get("unknown_key"), "some_value")

    def test_none_optional_key(self):
        cfg = {"wifi_interface_6g": None}
        result = _validate_config(cfg)
        self.assertIsNone(result.get("wifi_interface_6g"))


class TestLoadConfig(unittest.TestCase):
    @patch("config.os.path.exists", return_value=False)
    def test_no_file_returns_defaults(self, mock_exists):
        result = load_config()
        for key in DEFAULTS:
            self.assertIn(key, result)

    @patch("config.os.path.exists", return_value=True)
    def test_user_values_override_defaults(self, mock_exists):
        yaml_content = "web_port: 9000"
        with patch("builtins.open", mock_open(read_data=yaml_content)):
            yaml_module = MagicMock()
            yaml_module.safe_load.return_value = {"web_port": 9000}
            with patch.dict("sys.modules", {"yaml": yaml_module}):
                result = load_config()
                self.assertEqual(result["web_port"], 9000)


class TestSaveConfig(unittest.TestCase):
    def test_save_config_calls_yaml_dump(self):
        cfg = {"web_port": 5000}
        yaml_module = MagicMock()
        with patch.dict("sys.modules", {"yaml": yaml_module}):
            with patch("builtins.open", mock_open()):
                result = save_config(cfg)
                self.assertTrue(result)
                yaml_module.dump.assert_called_once()

    def test_save_config_passes_correct_params(self):
        cfg = {"web_port": 5000}
        yaml_module = MagicMock()
        with patch.dict("sys.modules", {"yaml": yaml_module}):
            with patch("builtins.open", mock_open()):
                save_config(cfg)
                args, kwargs = yaml_module.dump.call_args
                self.assertEqual(args[0], cfg)
                self.assertFalse(kwargs["default_flow_style"])

    def test_save_config_yaml_error(self):
        cfg = {"hop_interval": 0.5}
        yaml_module = MagicMock()
        yaml_module.dump.side_effect = Exception("Write failed")
        with patch.dict("sys.modules", {"yaml": yaml_module}):
            with patch("builtins.open", mock_open()):
                result = save_config(cfg)
                self.assertFalse(result)


class TestStartupSecurity(unittest.TestCase):
    def test_default_web_host_loopback(self):
        self.assertEqual(DEFAULTS["web_host"], "127.0.0.1")

    def test_refuses_remote_bind_without_auth(self):
        cfg = {"api_key": "", "web_host": "0.0.0.0"}
        with self.assertRaises(SystemExit):
            _check_startup_warnings(cfg)

    def test_allows_remote_bind_with_auth(self):
        cfg = {"api_key": "some-secret", "web_host": "0.0.0.0"}
        _check_startup_warnings(cfg)

    def test_api_key_auto_generates(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            key_path = os.path.join(td, ".aegis6", "api_key")
            with patch("config._get_key_file_path", return_value=key_path):
                cfg = {"api_key": ""}
                _apply_secret_overrides(cfg)
                self.assertTrue(len(cfg["api_key"]) > 20)
                self.assertTrue(os.path.exists(key_path))


if __name__ == "__main__":
    unittest.main()
