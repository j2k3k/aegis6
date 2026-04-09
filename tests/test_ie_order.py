"""Tests for IE order signature tracking and mismatch detection."""

import time
import unittest
from collections import defaultdict
from unittest.mock import patch, MagicMock

from engines.ie_fingerprint import IEProfile, IEFingerprintEngine
from parsers.ie import ie_order_signature
from state import state


class TestIEOrderSignature(unittest.TestCase):
    """Test ie_order_signature() extraction from packets."""

    def _make_pkt(self, ie_ids):
        """Build a mock packet with chained Dot11Elt layers."""
        if not ie_ids:
            pkt = MagicMock()
            pkt.getlayer.return_value = None
            return pkt

        elts = []
        for eid in ie_ids:
            elt = MagicMock()
            elt.ID = eid
            elt.info = b"\x00"
            elts.append(elt)

        # Chain payloads: each elt's payload.getlayer returns the next elt
        for i, elt in enumerate(elts):
            if i + 1 < len(elts):
                elt.payload.getlayer.return_value = elts[i + 1]
            else:
                elt.payload.getlayer.return_value = None

        pkt = MagicMock()
        pkt.getlayer.return_value = elts[0]
        return pkt

    def test_basic_order(self):
        pkt = self._make_pkt([0, 1, 3, 5, 48, 221])
        result = ie_order_signature(pkt)
        self.assertEqual(result, (0, 1, 3, 5, 48, 221))

    def test_empty_packet(self):
        pkt = self._make_pkt([])
        result = ie_order_signature(pkt)
        self.assertEqual(result, ())

    def test_duplicate_ids_preserved(self):
        pkt = self._make_pkt([0, 1, 221, 221, 255])
        result = ie_order_signature(pkt)
        self.assertEqual(result, (0, 1, 221, 221, 255))

    def test_order_matters(self):
        pkt_a = self._make_pkt([0, 1, 48, 221])
        pkt_b = self._make_pkt([0, 48, 1, 221])
        self.assertNotEqual(ie_order_signature(pkt_a), ie_order_signature(pkt_b))


class TestIEProfile(unittest.TestCase):
    """Test IEProfile IE order tracking."""

    def test_baseline_set_on_first_call(self):
        profile = IEProfile("aa:bb:cc:dd:ee:ff")
        order = (0, 1, 3, 48, 221)
        profile.update_ie_order(order)
        self.assertEqual(profile.baseline_ie_order, order)
        self.assertEqual(profile.ie_orders[order], 1)

    def test_counts_accumulate(self):
        profile = IEProfile("aa:bb:cc:dd:ee:ff")
        order = (0, 1, 3)
        profile.update_ie_order(order)
        profile.update_ie_order(order)
        profile.update_ie_order(order)
        self.assertEqual(profile.ie_orders[order], 3)

    def test_multiple_orders_tracked(self):
        profile = IEProfile("aa:bb:cc:dd:ee:ff")
        order_a = (0, 1, 3)
        order_b = (0, 3, 1)
        profile.update_ie_order(order_a)
        profile.update_ie_order(order_b)
        self.assertEqual(len(profile.ie_orders), 2)
        # Baseline stays as first seen
        self.assertEqual(profile.baseline_ie_order, order_a)

    def test_dominant_ie_order(self):
        profile = IEProfile("aa:bb:cc:dd:ee:ff")
        order_a = (0, 1, 3)
        order_b = (0, 3, 1)
        profile.update_ie_order(order_a)
        profile.update_ie_order(order_b)
        profile.update_ie_order(order_b)
        self.assertEqual(profile.get_dominant_ie_order(), order_b)

    def test_empty_order_ignored(self):
        profile = IEProfile("aa:bb:cc:dd:ee:ff")
        profile.update_ie_order(())
        self.assertIsNone(profile.baseline_ie_order)
        self.assertEqual(len(profile.ie_orders), 0)


class TestIEFingerprintEngineOrder(unittest.TestCase):
    """Test IEFingerprintEngine IE order tracking and mismatch detection."""

    def setUp(self):
        self.engine = IEFingerprintEngine()
        # Clear state for cross-BSSID checks
        with state.lock:
            state.ssid_bssid_map.clear()
            state.device_history.clear()

    def test_update_stores_order(self):
        order = (0, 1, 3, 48, 221)
        self.engine.update("aa:bb:cc:00:00:01", "fp_hash_1", ie_order=order)
        profile = self.engine.get_profile("aa:bb:cc:00:00:01")
        self.assertEqual(profile["baseline_ie_order"], order)

    def test_update_without_order(self):
        """Engine works when ie_order is None (backward compat)."""
        self.engine.update("aa:bb:cc:00:00:01", "fp_hash_1")
        profile = self.engine.get_profile("aa:bb:cc:00:00:01")
        self.assertIsNone(profile["baseline_ie_order"])

    def test_order_groups_populated(self):
        order = (0, 1, 3)
        self.engine.update("aa:bb:cc:00:00:01", "fp1", ie_order=order)
        self.engine.update("aa:bb:cc:00:00:02", "fp2", ie_order=order)
        self.assertEqual(
            self.engine._order_groups[order],
            {"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"},
        )

    def test_check_order_mismatch_detects_divergence(self):
        """Two BSSIDs with same SSID but very different IE orderings."""
        bssid_a = "aa:bb:cc:00:00:01"
        bssid_b = "aa:bb:cc:00:00:02"
        ssid = "TestNet"

        # Register both under same SSID
        with state.lock:
            state.ssid_bssid_map[ssid] = {(bssid_a, "WPA2"), (bssid_b, "WPA2")}

        # Legitimate AP: typical Cisco-like ordering
        order_legit = (0, 1, 3, 5, 7, 42, 48, 50, 221, 221, 255)
        # Evil twin: hostapd default ordering (very different)
        order_evil = (0, 1, 50, 3, 48, 221, 45, 191)

        self.engine.update(bssid_a, "fp1", ie_order=order_legit)
        self.engine.update(bssid_b, "fp2", ie_order=order_evil)

        result = self.engine.check_order_mismatch(bssid_b, ssid)
        self.assertIsNotNone(result)
        peer, reason = result
        self.assertEqual(peer, bssid_a)
        self.assertIn("IE order mismatch", reason)

    def test_check_order_mismatch_ignores_same_order(self):
        """Same IE ordering = same hardware/firmware, no alert."""
        bssid_a = "aa:bb:cc:00:00:01"
        bssid_b = "aa:bb:cc:00:00:02"
        ssid = "SameNet"

        with state.lock:
            state.ssid_bssid_map[ssid] = {(bssid_a, "WPA2"), (bssid_b, "WPA2")}

        order = (0, 1, 3, 48, 221, 255)
        self.engine.update(bssid_a, "fp1", ie_order=order)
        self.engine.update(bssid_b, "fp2", ie_order=order)

        result = self.engine.check_order_mismatch(bssid_b, ssid)
        self.assertIsNone(result)

    def test_check_order_mismatch_ignores_minor_diff(self):
        """Small differences (< 20% divergence) don't trigger."""
        bssid_a = "aa:bb:cc:00:00:01"
        bssid_b = "aa:bb:cc:00:00:02"
        ssid = "MinorDiff"

        with state.lock:
            state.ssid_bssid_map[ssid] = {(bssid_a, "WPA2"), (bssid_b, "WPA2")}

        # Nearly identical — just one extra IE at the end
        order_a = (0, 1, 3, 48, 221, 221, 255)
        order_b = (0, 1, 3, 48, 221, 221, 255, 127)

        self.engine.update(bssid_a, "fp1", ie_order=order_a)
        self.engine.update(bssid_b, "fp2", ie_order=order_b)

        result = self.engine.check_order_mismatch(bssid_b, ssid)
        self.assertIsNone(result)

    def test_check_order_mismatch_no_ssid(self):
        """Hidden SSID should not trigger."""
        self.engine.update("aa:bb:cc:00:00:01", "fp1", ie_order=(0, 1, 3))
        result = self.engine.check_order_mismatch("aa:bb:cc:00:00:01", "<HIDDEN>")
        self.assertIsNone(result)

    def test_prune_cleans_order_groups(self):
        order = (0, 1, 3)
        bssid = "aa:bb:cc:00:00:01"
        self.engine.update(bssid, "fp1", ie_order=order)
        self.assertIn(bssid, self.engine._order_groups[order])

        self.engine.prune_stale(set(), max_age=0)
        self.assertNotIn(bssid, self.engine._order_groups[order])


class TestEvalIEOrderMismatchRule(unittest.TestCase):
    """Test the _eval_ie_order_mismatch rule function."""

    def setUp(self):
        self.engine = IEFingerprintEngine()
        with state.lock:
            state.ssid_bssid_map.clear()
            state.device_history.clear()
            state.authorized_devices.clear()

    def test_rule_triggers_on_mismatch(self):
        from rules.eval_rogue import _eval_ie_order_mismatch
        from models import DeviceState

        bssid_a = "aa:bb:cc:00:00:01"
        bssid_b = "aa:bb:cc:00:00:02"
        ssid = "TargetNet"

        with state.lock:
            state.ssid_bssid_map[ssid] = {(bssid_a, "WPA2"), (bssid_b, "WPA2")}

        order_a = (0, 1, 3, 5, 7, 42, 48, 50, 221, 221, 255)
        order_b = (0, 1, 50, 3, 48, 221, 45, 191)

        self.engine.update(bssid_a, "fp1", ie_order=order_a)
        self.engine.update(bssid_b, "fp2", ie_order=order_b)

        dev = DeviceState(first_seen=time.time() - 60, last_seen=time.time())
        ctx = {"ssid": ssid}

        with patch.object(state, "ie_fingerprint_engine", self.engine):
            triggered, reason = _eval_ie_order_mismatch(bssid_b, dev, ctx)

        self.assertTrue(triggered)
        self.assertIn("IE order mismatch", reason)

    def test_rule_skips_authorized(self):
        from rules.eval_rogue import _eval_ie_order_mismatch
        from models import DeviceState

        bssid = "aa:bb:cc:00:00:01"
        with state.lock:
            state.authorized_devices.add(bssid)

        dev = DeviceState(first_seen=time.time(), last_seen=time.time())
        ctx = {"ssid": "TestNet"}

        with patch.object(state, "ie_fingerprint_engine", self.engine):
            triggered, _ = _eval_ie_order_mismatch(bssid, dev, ctx)

        self.assertFalse(triggered)


class TestSigIEOrder(unittest.TestCase):
    """Test _sig_ie_order signal used in evil twin scoring."""

    def setUp(self):
        self.engine = IEFingerprintEngine()

    def test_sig_scores_high_divergence(self):
        from rules.eval_rogue import _sig_ie_order

        bssid_a = "aa:bb:cc:00:00:01"
        bssid_b = "aa:bb:cc:00:00:02"

        order_a = (0, 1, 3, 5, 7, 42, 48, 50, 221, 221, 255)
        order_b = (0, 1, 50, 3, 48, 221, 45, 191)

        self.engine.update(bssid_a, "fp1", ie_order=order_a)
        self.engine.update(bssid_b, "fp2", ie_order=order_b)

        with patch.object(state, "ie_fingerprint_engine", self.engine):
            pts, reason = _sig_ie_order(bssid_a, bssid_b)

        self.assertGreater(pts, 0)
        self.assertIn("ie_order", reason)

    def test_sig_zero_for_matching_order(self):
        from rules.eval_rogue import _sig_ie_order

        bssid_a = "aa:bb:cc:00:00:01"
        bssid_b = "aa:bb:cc:00:00:02"
        order = (0, 1, 3, 48, 221, 255)

        self.engine.update(bssid_a, "fp1", ie_order=order)
        self.engine.update(bssid_b, "fp2", ie_order=order)

        with patch.object(state, "ie_fingerprint_engine", self.engine):
            pts, reason = _sig_ie_order(bssid_a, bssid_b)

        self.assertEqual(pts, 0)
        self.assertEqual(reason, "")


if __name__ == "__main__":
    unittest.main()
