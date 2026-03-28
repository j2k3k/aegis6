"""
Tests for aegis6.oui_updater — OUI database auto-update.
"""

import os
import time
import tempfile
import unittest
from unittest.mock import patch, MagicMock

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from oui_updater import get_oui_age_days, needs_update, update_oui


class TestGetOuiAgeDays(unittest.TestCase):
    def test_missing_file(self):
        with patch("oui_updater.CONFIG", {"oui_path": "/nonexistent/oui.txt"}):
            self.assertEqual(get_oui_age_days(), -1)

    def test_existing_file(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            f.write(b"test")
            path = f.name

        try:
            with patch("oui_updater.CONFIG", {"oui_path": path}):
                age = get_oui_age_days()
                self.assertGreaterEqual(age, 0)
                self.assertLess(age, 1)  # Just created
        finally:
            os.unlink(path)

    def test_old_file(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            f.write(b"test")
            path = f.name

        # Make the file appear 30 days old
        old_time = time.time() - 30 * 86400
        os.utime(path, (old_time, old_time))

        try:
            with patch("oui_updater.CONFIG", {"oui_path": path}):
                age = get_oui_age_days()
                self.assertGreater(age, 29)
        finally:
            os.unlink(path)


class TestNeedsUpdate(unittest.TestCase):
    def test_missing_file_needs_update(self):
        with patch("oui_updater.CONFIG", {
            "oui_path": "/nonexistent/oui.txt",
            "oui_max_age_days": 7,
        }):
            self.assertTrue(needs_update())

    def test_fresh_file_no_update(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            f.write(b"test")
            path = f.name

        try:
            with patch("oui_updater.CONFIG", {
                "oui_path": path,
                "oui_max_age_days": 7,
            }):
                self.assertFalse(needs_update())
        finally:
            os.unlink(path)

    def test_stale_file_needs_update(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            f.write(b"test")
            path = f.name

        old_time = time.time() - 10 * 86400
        os.utime(path, (old_time, old_time))

        try:
            with patch("oui_updater.CONFIG", {
                "oui_path": path,
                "oui_max_age_days": 7,
            }):
                self.assertTrue(needs_update())
        finally:
            os.unlink(path)


class TestUpdateOui(unittest.TestCase):
    @patch("oui_updater.needs_update", return_value=False)
    def test_skip_when_fresh(self, mock_needs):
        result = update_oui()
        self.assertFalse(result)

    @patch("oui_updater.needs_update", return_value=True)
    def test_downloads_when_stale(self, mock_needs):
        mock_dl = MagicMock(return_value=(True, "Updated"))
        with patch("system_control.download_oui_database", mock_dl):
            result = update_oui()
            self.assertTrue(result)
            mock_dl.assert_called_once()

    @patch("oui_updater.needs_update", return_value=True)
    def test_download_failure_returns_false(self, mock_needs):
        mock_dl = MagicMock(return_value=(False, "Connection error"))
        with patch("system_control.download_oui_database", mock_dl):
            result = update_oui()
            self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
