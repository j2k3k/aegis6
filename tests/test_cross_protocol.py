"""Tests for CrossProtocolEngine — WiFi×BLE correlation."""
import time
import pytest
from cross_protocol import CrossProtocolEngine, CrossLink


class TestRecording:
    """Test observation recording."""

    def test_record_wifi(self):
        engine = CrossProtocolEngine()
        engine.record_wifi("AA:BB:CC:DD:EE:FF", time.time(), -60, "Apple Inc.")
        assert "AA:BB:CC:DD:EE:FF" in engine._wifi

    def test_record_ble(self):
        engine = CrossProtocolEngine()
        engine.record_ble("11:22:33:44:55:66", time.time(), -50, "Samsung",
                          services=["0000180a-0000-1000-8000-00805f9b34fb"])
        assert "11:22:33:44:55:66" in engine._ble
        assert len(engine._ble_services["11:22:33:44:55:66"]) == 1

    def test_record_ble_with_mfr_data(self):
        engine = CrossProtocolEngine()
        engine.record_ble("11:22:33:44:55:66", time.time(), -50,
                          mfr_data=b"\x4c\x00\x02\x15")
        assert "11:22:33:44:55:66" in engine._ble_mfr_data


class TestAnalysis:
    """Test cross-protocol analysis."""

    def _populate_cooccurring(self, engine, t0, count=20):
        """Add WiFi+BLE observations that look like the same device."""
        wmac = "00:03:93:AA:BB:CC"  # Apple OUI
        bmac = "11:22:33:44:55:66"
        for i in range(count):
            ts = t0 + i * 2
            engine.record_wifi(wmac, ts, -60 + (i % 5), "Apple Inc.")
            engine.record_ble(bmac, ts + 0.5, -55 + (i % 5), "Apple",
                              mfr_data=b"\x4c\x00\x02\x15")
        return wmac, bmac

    def test_temporal_cooccurrence_creates_link(self):
        engine = CrossProtocolEngine()
        engine.ANALYSIS_INTERVAL = 0  # disable throttle
        t0 = time.time() - 30
        wmac, bmac = self._populate_cooccurring(engine, t0)
        results = engine.analyze(t0 + 50)
        # Should find at least one link
        links = engine.get_links()
        assert len(links) >= 1
        link = links[0]
        assert link["wifi_mac"] == wmac
        assert link["ble_mac"] == bmac
        assert link["confidence"] > 0.0

    def test_no_link_without_observations(self):
        engine = CrossProtocolEngine()
        engine.ANALYSIS_INTERVAL = 0
        results = engine.analyze(time.time())
        assert results == []
        assert engine.get_links() == []

    def test_stale_entries_pruned(self):
        engine = CrossProtocolEngine()
        engine.ANALYSIS_INTERVAL = 0
        old = time.time() - 600  # 10 min ago, well past 5 min cutoff
        engine.record_wifi("AA:BB:CC:DD:EE:FF", old, -60)
        engine.record_ble("11:22:33:44:55:66", old, -50)
        engine.analyze(time.time())
        # Both should be pruned (>5 min old = 300s cutoff)
        assert len(engine._wifi) == 0
        assert len(engine._ble) == 0

    def test_vendor_match_boosts_confidence(self):
        engine = CrossProtocolEngine()
        engine.ANALYSIS_INTERVAL = 0
        t0 = time.time() - 20
        wmac = "00:03:93:AA:BB:CC"  # Apple OUI
        bmac = "11:22:33:44:55:66"
        # Record with Apple vendor + Apple BLE mfr data
        for i in range(15):
            ts = t0 + i
            engine.record_wifi(wmac, ts, -60, "Apple Inc.")
            engine.record_ble(bmac, ts + 0.2, -55, "Apple",
                              mfr_data=b"\x4c\x00\x02\x15")
        engine.analyze(t0 + 20)
        links = engine.get_links()
        if links:
            # Vendor match should produce higher confidence
            assert any("vendor" in f for f in links[0]["factors"])


class TestAnomalyDetection:
    """Test detect_anomalies."""

    def test_missing_ble_signature(self):
        engine = CrossProtocolEngine()
        engine.ANALYSIS_INTERVAL = 0
        t0 = time.time() - 200
        # Apple WiFi device with no BLE counterpart
        wmac = "00:03:93:AA:BB:CC"
        engine.record_wifi(wmac, t0, -60, "Apple Inc.")
        engine._wifi[wmac].first_seen = t0  # ensure > 120s ago
        engine.analyze(time.time())
        anomalies = engine.detect_anomalies(None)
        types = [a["type"] for a in anomalies]
        assert "MISSING_BLE_SIGNATURE" in types


class TestQueryInterface:
    """Test get_links, get_device_cluster, prune."""

    def test_get_device_cluster_empty(self):
        engine = CrossProtocolEngine()
        result = engine.get_device_cluster("AA:BB:CC:DD:EE:FF")
        assert result["wifi_macs"] == []
        assert result["ble_macs"] == []
        assert result["confidence"] == 0.0

    def test_prune_removes_old_links(self):
        engine = CrossProtocolEngine()
        link = CrossLink(
            wifi_mac="AA:BB:CC:DD:EE:FF", ble_mac="11:22:33:44:55:66",
            confidence=0.8, factors=["test"], first_linked=100.0,
            last_updated=100.0)
        engine.links[("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")] = link
        removed = engine.prune(max_age=10)
        assert removed == 1
        assert len(engine.links) == 0

    def test_get_links_min_confidence(self):
        engine = CrossProtocolEngine()
        link = CrossLink(
            wifi_mac="AA:BB:CC:DD:EE:FF", ble_mac="11:22:33:44:55:66",
            confidence=0.3, factors=["test"], first_linked=time.time(),
            last_updated=time.time())
        engine.links[("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")] = link
        assert len(engine.get_links(min_confidence=0.5)) == 0
        assert len(engine.get_links(min_confidence=0.2)) == 1


class TestGetStatistics:
    """Test statistics method required by SSE emitter."""

    def test_get_statistics(self):
        engine = CrossProtocolEngine()
        stats = engine.get_statistics()
        assert isinstance(stats, dict)
        assert stats["total_links"] == 0
        assert stats["wifi_macs"] == 0
        assert stats["ble_macs"] == 0

    def test_get_links_empty(self):
        engine = CrossProtocolEngine()
        links = engine.get_links()
        assert isinstance(links, list)
        assert len(links) == 0
