"""
Tests for engines.credential_leak — K-Anonymity credential leak detection.
"""

import hashlib
import time
import threading
import unittest
from unittest.mock import patch, MagicMock, PropertyMock

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from engines.credential_leak import CredentialLeakEngine, _compute_hash, _cfg


# ═══════════════════════════════════════════════════════════════════
#  Hash computation
# ═══════════════════════════════════════════════════════════════════

class TestComputeHash(unittest.TestCase):
    """Verify the wpa-sec hash algorithm: SHA-1(normalised_mac + hex_ssid)."""

    def test_basic_hash(self):
        h = _compute_hash("AA:BB:CC:DD:EE:FF", "TestNetwork")
        self.assertEqual(len(h), 40)  # SHA-1 hex digest

    def test_normalises_mac_lowercase_no_colons(self):
        """Hash should be the same regardless of MAC formatting."""
        h1 = _compute_hash("AA:BB:CC:DD:EE:FF", "X")
        h2 = _compute_hash("aa:bb:cc:dd:ee:ff", "X")
        h3 = _compute_hash("AA-BB-CC-DD-EE-FF", "X")
        self.assertEqual(h1, h2)
        self.assertEqual(h1, h3)

    def test_manual_verification(self):
        """Verify hash matches the expected SHA-1(mac_hex + ssid_hex)."""
        bssid = "AA:BB:CC:DD:EE:FF"
        ssid = "Test"
        mac = "aabbccddeeff"
        ssid_hex = "Test".encode("utf-8").hex()  # "54657374"
        expected = hashlib.sha1(
            f"{mac}{ssid_hex}".encode("ascii"), usedforsecurity=False
        ).hexdigest()
        self.assertEqual(_compute_hash(bssid, ssid), expected)

    def test_invalid_mac_returns_empty(self):
        self.assertEqual(_compute_hash("ZZZZ", "Test"), "")
        self.assertEqual(_compute_hash("", "Test"), "")
        self.assertEqual(_compute_hash("AA:BB:CC", "Test"), "")  # too short

    def test_unicode_ssid(self):
        """Non-ASCII SSIDs should be hex-encoded as UTF-8."""
        h = _compute_hash("AA:BB:CC:DD:EE:FF", "café")
        self.assertEqual(len(h), 40)

    def test_different_ssids_different_hashes(self):
        h1 = _compute_hash("AA:BB:CC:DD:EE:FF", "Network1")
        h2 = _compute_hash("AA:BB:CC:DD:EE:FF", "Network2")
        self.assertNotEqual(h1, h2)

    def test_different_bssids_different_hashes(self):
        h1 = _compute_hash("AA:BB:CC:DD:EE:FF", "Same")
        h2 = _compute_hash("11:22:33:44:55:66", "Same")
        self.assertNotEqual(h1, h2)


# ═══════════════════════════════════════════════════════════════════
#  Engine core logic (no network)
# ═══════════════════════════════════════════════════════════════════

class TestCredentialLeakEngine(unittest.TestCase):

    def setUp(self):
        self.engine = CredentialLeakEngine()

    def test_record_network_adds_to_pending(self):
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "TestNet")
        stats = self.engine.get_statistics()
        self.assertEqual(stats["networks_tracked"], 1)
        self.assertEqual(stats["networks_pending"], 1)

    def test_record_network_skips_empty_ssid(self):
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "")
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 0)

    def test_record_network_skips_empty_bssid(self):
        self.engine.record_network("", "TestNet")
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 0)

    def test_record_network_deduplicates(self):
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "TestNet")
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "TestNet")
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "TestNet")
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 1)

    def test_record_normalises_bssid_upper(self):
        self.engine.record_network("aa:bb:cc:dd:ee:ff", "Net")
        self.assertTrue(self.engine.is_leaked("AA:BB:CC:DD:EE:FF", "Net") is False)  # not leaked, but tracked
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 1)
        # Recording again with uppercase shouldn't double-count
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "Net")
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 1)

    def test_is_leaked_initially_false(self):
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "TestNet")
        self.assertFalse(self.engine.is_leaked("AA:BB:CC:DD:EE:FF", "TestNet"))

    def test_get_leaked_networks_empty(self):
        self.assertEqual(self.engine.get_leaked_networks(), [])

    @patch("engines.credential_leak._cfg")
    def test_record_skips_when_disabled(self, mock_cfg):
        mock_cfg.side_effect = lambda k: False if k == "enabled" else {"check_interval": 300, "prefix_len": 4, "api_timeout": 10}[k]
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "TestNet")
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 0)

    def test_statistics_structure(self):
        stats = self.engine.get_statistics()
        expected_keys = {
            "networks_tracked", "networks_pending", "networks_leaked",
            "queries_made", "networks_checked", "enabled", "online",
            "consecutive_failures",
        }
        self.assertEqual(set(stats.keys()), expected_keys)

    def test_multiple_networks_tracked(self):
        for i in range(5):
            self.engine.record_network(f"AA:BB:CC:DD:EE:{i:02X}", f"Net{i}")
        self.assertEqual(self.engine.get_statistics()["networks_tracked"], 5)
        self.assertEqual(self.engine.get_statistics()["networks_pending"], 5)


# ═══════════════════════════════════════════════════════════════════
#  Backoff logic
# ═══════════════════════════════════════════════════════════════════

class TestBackoff(unittest.TestCase):

    def setUp(self):
        self.engine = CredentialLeakEngine()

    def test_no_backoff_at_zero_failures(self):
        self.assertEqual(self.engine._current_backoff(), 0)

    def test_first_failure_60s(self):
        self.engine._consecutive_failures = 1
        self.assertEqual(self.engine._current_backoff(), 60)

    def test_second_failure_120s(self):
        self.engine._consecutive_failures = 2
        self.assertEqual(self.engine._current_backoff(), 120)

    def test_caps_at_1800s(self):
        self.engine._consecutive_failures = 100
        self.assertEqual(self.engine._current_backoff(), 1800)

    def test_exponential_progression(self):
        vals = []
        for i in range(1, 8):
            self.engine._consecutive_failures = i
            vals.append(self.engine._current_backoff())
        # 60, 120, 240, 480, 960, 1800, 1800
        self.assertEqual(vals, [60, 120, 240, 480, 960, 1800, 1800])


# ═══════════════════════════════════════════════════════════════════
#  Batch check with mocked HTTP
# ═══════════════════════════════════════════════════════════════════

class TestBatchCheck(unittest.TestCase):

    def setUp(self):
        self.engine = CredentialLeakEngine()
        # Add a network
        self.engine.record_network("AA:BB:CC:DD:EE:FF", "LeakedNet")
        self.full_hash = _compute_hash("AA:BB:CC:DD:EE:FF", "LeakedNet")
        self.prefix = self.full_hash[:4]
        self.suffix = self.full_hash[4:]

    @patch("engines.credential_leak.state")
    def test_batch_check_finds_leaked(self, mock_state):
        """Simulate API returning a matching suffix → network flagged as leaked."""
        mock_state.emit_alert = MagicMock()
        mock_state.get_device = MagicMock(return_value=None)

        mock_resp = MagicMock()
        mock_resp.json.return_value = {self.prefix: [self.suffix]}
        mock_resp.raise_for_status = MagicMock()

        with patch.dict("sys.modules", {"requests": MagicMock()}):
            import requests
            requests.post.return_value = mock_resp

            self.engine._batch_check()

        self.assertTrue(self.engine.is_leaked("AA:BB:CC:DD:EE:FF", "LeakedNet"))
        self.assertEqual(len(self.engine.get_leaked_networks()), 1)
        mock_state.emit_alert.assert_called_once()

    @patch("engines.credential_leak.state")
    def test_batch_check_no_match(self, mock_state):
        """API returns suffixes that don't match → nothing flagged."""
        mock_resp = MagicMock()
        mock_resp.json.return_value = {self.prefix: ["0000000000000000000000000000000000000000"]}
        mock_resp.raise_for_status = MagicMock()

        with patch.dict("sys.modules", {"requests": MagicMock()}):
            import requests
            requests.post.return_value = mock_resp
            self.engine._batch_check()

        self.assertFalse(self.engine.is_leaked("AA:BB:CC:DD:EE:FF", "LeakedNet"))

    def test_batch_check_network_failure_preserves_pending(self):
        """On HTTP failure, items should remain in pending for retry."""
        initial_pending = self.engine.get_statistics()["networks_pending"]
        self.assertEqual(initial_pending, 1)

        with patch.dict("sys.modules", {"requests": MagicMock()}):
            import requests
            requests.post.side_effect = ConnectionError("offline")

            self.engine._batch_check()

        stats = self.engine.get_statistics()
        self.assertEqual(stats["networks_pending"], 1)  # still pending
        self.assertEqual(stats["consecutive_failures"], 1)
        self.assertFalse(stats["online"])

    @patch("engines.credential_leak.state")
    def test_batch_check_resets_failures_on_success(self, mock_state):
        """After a successful check, consecutive_failures resets to 0."""
        self.engine._consecutive_failures = 5

        mock_resp = MagicMock()
        mock_resp.json.return_value = {}
        mock_resp.raise_for_status = MagicMock()

        with patch.dict("sys.modules", {"requests": MagicMock()}):
            import requests
            requests.post.return_value = mock_resp
            self.engine._batch_check()

        self.assertEqual(self.engine._consecutive_failures, 0)

    @patch("engines.credential_leak.state")
    def test_flag_leaked_only_once(self, mock_state):
        """Duplicate leak detection shouldn't fire duplicate alerts."""
        mock_state.emit_alert = MagicMock()
        mock_state.get_device = MagicMock(return_value=None)

        self.engine._flag_leaked(("AA:BB:CC:DD:EE:FF", "LeakedNet"), time.time())
        self.engine._flag_leaked(("AA:BB:CC:DD:EE:FF", "LeakedNet"), time.time())

        mock_state.emit_alert.assert_called_once()


if __name__ == "__main__":
    unittest.main()
