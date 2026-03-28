"""
Tests for aegis6.pcap_on_alert — Ring buffer + alert-triggered PCAP capture.
"""

import os
import time
import tempfile
import shutil
import unittest
from unittest.mock import MagicMock, patch

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pcap_on_alert import AlertPcapCapture, DEFAULT_RING_SIZE


class TestAlertPcapCapture(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.config_patch = patch("pcap_on_alert.CONFIG", {
            "alert_pcap_enabled": True,
            "alert_pcap_ring_size": 100,
            "alert_pcap_dir": self.tmpdir,
            "alert_pcap_cooldown": 5.0,
            "alert_pcap_pre_sec": 10.0,
            "alert_pcap_post_sec": 0.1,  # Short for tests
            "alert_pcap_max_mb": 10,
            "pcap_dir": self.tmpdir,
        })
        self.config_patch.start()

    def tearDown(self):
        self.config_patch.stop()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _make_pkt(self, bssid="AA:BB:CC:DD:EE:01", ts=None):
        pkt = MagicMock()
        pkt.time = ts or time.time()
        pkt.addr1 = bssid
        pkt.addr2 = "11:22:33:44:55:66"
        pkt.addr3 = bssid
        return pkt

    def test_feed_adds_to_ring(self):
        cap = AlertPcapCapture()
        pkt = self._make_pkt()
        cap.feed(pkt)
        stats = cap.get_stats()
        self.assertEqual(stats["ring_size"], 1)
        self.assertEqual(stats["total_fed"], 1)

    def test_ring_maxlen(self):
        cap = AlertPcapCapture()
        for i in range(200):
            cap.feed(self._make_pkt(ts=time.time() + i * 0.001))
        stats = cap.get_stats()
        self.assertEqual(stats["ring_size"], 100)

    def test_feed_disabled(self):
        with patch("pcap_on_alert.CONFIG", {"alert_pcap_enabled": False, "pcap_dir": self.tmpdir}):
            cap = AlertPcapCapture()
            cap.feed(self._make_pkt())
            self.assertEqual(cap.get_stats()["total_fed"], 0)

    def test_pkt_matches_bssid_addr1(self):
        pkt = MagicMock()
        pkt.addr1 = "AA:BB:CC:DD:EE:01"
        pkt.addr2 = "11:22:33:44:55:66"
        pkt.addr3 = "FF:FF:FF:FF:FF:FF"
        self.assertTrue(AlertPcapCapture._pkt_matches_bssid(pkt, "AA:BB:CC:DD:EE:01"))

    def test_pkt_matches_bssid_addr2(self):
        pkt = MagicMock()
        pkt.addr1 = "FF:FF:FF:FF:FF:FF"
        pkt.addr2 = "AA:BB:CC:DD:EE:01"
        pkt.addr3 = "11:22:33:44:55:66"
        self.assertTrue(AlertPcapCapture._pkt_matches_bssid(pkt, "AA:BB:CC:DD:EE:01"))

    def test_pkt_no_match(self):
        pkt = MagicMock()
        pkt.addr1 = "11:11:11:11:11:11"
        pkt.addr2 = "22:22:22:22:22:22"
        pkt.addr3 = "33:33:33:33:33:33"
        self.assertFalse(AlertPcapCapture._pkt_matches_bssid(pkt, "AA:BB:CC:DD:EE:01"))

    def test_pkt_match_case_insensitive(self):
        pkt = MagicMock()
        pkt.addr1 = "aa:bb:cc:dd:ee:01"
        pkt.addr2 = None
        pkt.addr3 = None
        self.assertTrue(AlertPcapCapture._pkt_matches_bssid(pkt, "AA:BB:CC:DD:EE:01"))

    def test_on_alert_skips_low_severity(self):
        cap = AlertPcapCapture()
        cap.feed(self._make_pkt())

        # LOW severity should not trigger capture
        cap.on_alert("TEST", "AA:BB:CC:DD:EE:01", "LOW")
        # No capture thread started (cooldown entry not set)
        self.assertEqual(len(cap._cooldowns), 0)

    def test_on_alert_skips_broadcast(self):
        cap = AlertPcapCapture()
        cap.on_alert("TEST", "ff:ff:ff:ff:ff:ff", "HIGH")
        self.assertEqual(len(cap._cooldowns), 0)

    def test_on_alert_cooldown(self):
        cap = AlertPcapCapture()
        cap.feed(self._make_pkt())

        # First alert sets cooldown
        cap.on_alert("TEST", "AA:BB:CC:DD:EE:01", "HIGH")
        self.assertIn("AA:BB:CC:DD:EE:01", cap._cooldowns)

        # Second alert within cooldown should not add another entry
        original_time = cap._cooldowns["AA:BB:CC:DD:EE:01"]
        cap.on_alert("TEST", "AA:BB:CC:DD:EE:01", "HIGH")
        # Time shouldn't change
        self.assertEqual(cap._cooldowns["AA:BB:CC:DD:EE:01"], original_time)

    def test_clear_ring(self):
        cap = AlertPcapCapture()
        for i in range(50):
            cap.feed(self._make_pkt())
        cap.clear_ring()
        self.assertEqual(cap.get_stats()["ring_size"], 0)

    def test_get_stats_structure(self):
        cap = AlertPcapCapture()
        stats = cap.get_stats()
        for key in ["enabled", "ring_size", "ring_capacity", "total_fed",
                     "total_captures", "cooldown_entries"]:
            self.assertIn(key, stats)

    def test_on_alert_high_sets_cooldown(self):
        """HIGH/CRITICAL alert triggers the capture pipeline (sets cooldown entry)."""
        cap = AlertPcapCapture()
        cap.feed(self._make_pkt())
        cap.on_alert("EVIL_TWIN", "AA:BB:CC:DD:EE:01", "CRITICAL")

        # Cooldown should be set, proving the capture pipeline was entered
        self.assertIn("AA:BB:CC:DD:EE:01", cap._cooldowns)


class TestDumpPackets(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @patch("pcap_on_alert.CONFIG", {
        "alert_pcap_enabled": True,
        "alert_pcap_ring_size": 100,
        "alert_pcap_pre_sec": 10.0,
        "alert_pcap_post_sec": 1.0,
        "alert_pcap_max_mb": 10,
        "pcap_dir": "/tmp",
    })
    def test_dump_no_matching_packets(self):
        cap = AlertPcapCapture()
        cap._captures_dir = self.tmpdir
        now = time.time()

        # Feed packets for a different BSSID
        pkt = MagicMock()
        pkt.time = now
        pkt.addr1 = "11:11:11:11:11:11"
        pkt.addr2 = "22:22:22:22:22:22"
        pkt.addr3 = "33:33:33:33:33:33"
        cap.feed(pkt)

        cap._dump_packets("AA:BB:CC:DD:EE:01", "TEST", now)
        # No files should be created
        files = os.listdir(self.tmpdir)
        self.assertEqual(len(files), 0)


if __name__ == "__main__":
    unittest.main()
