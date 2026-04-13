"""Tests for BLE cross-protocol correlation enhancements."""

import time
import unittest
from unittest.mock import patch, MagicMock

from engines.cross_protocol import CrossProtocolEngine, CrossLink
from state import state


class TestClusterPropagation(unittest.TestCase):
    """Test BLE cluster-aware link propagation."""

    def setUp(self):
        self.engine = CrossProtocolEngine()
        # Lower threshold for testing
        self.engine.LINK_THRESHOLD = 0.3
        self.engine.ANALYSIS_INTERVAL = 0.0  # no throttle in tests
        with state.lock:
            state.recent_alerts.clear()

    def test_propagate_link_to_rotated_mac(self):
        """When BLE MAC rotates within a cluster, WiFi link should propagate."""
        now = time.time()
        wifi_mac = "aa:bb:cc:00:00:01"
        ble_old = "11:22:33:44:55:01"
        ble_new = "11:22:33:44:55:02"

        # Record observations
        self.engine.record_wifi(wifi_mac, now - 30, -50, "Apple")
        self.engine.record_ble(ble_old, now - 30, -55, "Apple")
        self.engine.record_ble(ble_new, now - 5, -52, "Apple")

        # Manually create initial link (simulating prior analysis)
        with self.engine._lock:
            self.engine.links[(wifi_mac, ble_old)] = CrossLink(
                wifi_mac=wifi_mac, ble_mac=ble_old,
                confidence=0.8, factors=["temporal=0.9"],
                first_linked=now - 30, last_updated=now - 10,
            )

        # Mock BLE cluster engine showing both MACs in same cluster
        mock_ble_cluster = MagicMock()
        mock_ble_cluster.get_clusters.return_value = [
            {"macs": [ble_old, ble_new], "confidence": 0.9}
        ]

        with patch.object(state, 'ble_cluster_engine', mock_ble_cluster):
            new_links = self.engine.analyze(now)

        # Should have propagated the link to ble_new
        with self.engine._lock:
            propagated = self.engine.links.get((wifi_mac, ble_new))
        self.assertIsNotNone(propagated)
        # Propagated link should have reduced confidence (75% of original)
        self.assertAlmostEqual(propagated.confidence, 0.8 * 0.75, places=2)
        self.assertIn("cluster_propagated", propagated.factors[0])

    def test_no_propagation_without_cluster(self):
        """Without BLE cluster engine, no propagation occurs."""
        now = time.time()
        wifi_mac = "aa:bb:cc:00:00:01"
        ble_old = "11:22:33:44:55:01"

        self.engine.record_wifi(wifi_mac, now, -50, "Apple")
        self.engine.record_ble(ble_old, now, -55, "Apple")

        with self.engine._lock:
            self.engine.links[(wifi_mac, ble_old)] = CrossLink(
                wifi_mac=wifi_mac, ble_mac=ble_old,
                confidence=0.8, factors=[],
                first_linked=now, last_updated=now,
            )

        with patch.object(state, 'ble_cluster_engine', None):
            new_links = self.engine.analyze(now + 1)

        # No new links from cluster propagation
        with self.engine._lock:
            total_links = len(self.engine.links)
        # Should only have the original link (plus possibly new ones from analysis)
        # The key check: no cluster-propagated links
        for key, link in self.engine.links.items():
            if key[0] == wifi_mac and key[1] != ble_old:
                # Any non-original link should not have cluster_propagated factor
                self.assertFalse(
                    any("cluster_propagated" in f for f in link.factors),
                    "Should not have cluster-propagated links without cluster engine"
                )

    def test_propagation_skips_stale_ble(self):
        """Don't propagate to BLE MACs not seen recently."""
        now = time.time()
        wifi_mac = "aa:bb:cc:00:00:01"
        ble_old = "11:22:33:44:55:01"
        ble_stale = "11:22:33:44:55:03"

        self.engine.record_wifi(wifi_mac, now, -50, "Apple")
        self.engine.record_ble(ble_old, now, -55, "Apple")
        # Stale BLE last seen 120s ago
        self.engine.record_ble(ble_stale, now - 120, -60, "Apple")

        with self.engine._lock:
            self.engine.links[(wifi_mac, ble_old)] = CrossLink(
                wifi_mac=wifi_mac, ble_mac=ble_old,
                confidence=0.8, factors=[],
                first_linked=now, last_updated=now,
            )

        mock_ble_cluster = MagicMock()
        mock_ble_cluster.get_clusters.return_value = [
            {"macs": [ble_old, ble_stale], "confidence": 0.9}
        ]

        with patch.object(state, 'ble_cluster_engine', mock_ble_cluster):
            self.engine.analyze(now + 1)

        with self.engine._lock:
            propagated = self.engine.links.get((wifi_mac, ble_stale))
        self.assertIsNone(propagated, "Should not propagate to stale BLE MAC")


class TestThreatProximity(unittest.TestCase):
    """Test BLE-near-WiFi-threat detection."""

    def setUp(self):
        self.engine = CrossProtocolEngine()
        with state.lock:
            state.recent_alerts.clear()

    def test_ble_near_wifi_threat_detected(self):
        """When a linked WiFi device is a threat, flag the BLE counterpart."""
        now = time.time()
        wifi_threat = "aa:bb:cc:00:00:01"
        ble_mac = "11:22:33:44:55:01"

        # Create a cross-protocol link
        with self.engine._lock:
            self.engine.links[(wifi_threat, ble_mac)] = CrossLink(
                wifi_mac=wifi_threat, ble_mac=ble_mac,
                confidence=0.8, factors=["temporal=0.9"],
                first_linked=now - 60, last_updated=now,
            )

        # Mock a HIGH severity alert on the WiFi MAC
        mock_alert = MagicMock()
        mock_alert.bssid = wifi_threat
        mock_alert.severity = "HIGH"
        mock_alert.anomaly_type = "EVIL_TWIN"

        with state.lock:
            state.recent_alerts.append(mock_alert)

        anomalies = self.engine.detect_anomalies(state)

        ble_threat = [a for a in anomalies if a["type"] == "BLE_NEAR_WIFI_THREAT"]
        self.assertEqual(len(ble_threat), 1)
        self.assertEqual(ble_threat[0]["ble_mac"], ble_mac)
        self.assertEqual(ble_threat[0]["wifi_mac"], wifi_threat)

    def test_no_threat_no_alert(self):
        """No threat proximity alert when WiFi device is clean."""
        now = time.time()
        wifi_mac = "aa:bb:cc:00:00:02"
        ble_mac = "11:22:33:44:55:02"

        with self.engine._lock:
            self.engine.links[(wifi_mac, ble_mac)] = CrossLink(
                wifi_mac=wifi_mac, ble_mac=ble_mac,
                confidence=0.8, factors=[],
                first_linked=now, last_updated=now,
            )

        anomalies = self.engine.detect_anomalies(state)
        ble_threat = [a for a in anomalies if a["type"] == "BLE_NEAR_WIFI_THREAT"]
        self.assertEqual(len(ble_threat), 0)


if __name__ == "__main__":
    unittest.main()
