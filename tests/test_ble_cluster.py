"""Tests for BLEClusterEngine — identity clustering through MAC randomization."""
import time
import pytest
from ble_cluster import BLEClusterEngine, BLEFingerprint


class TestRecording:
    """Test BLE observation recording."""

    def test_record_creates_fingerprint(self):
        engine = BLEClusterEngine()
        engine.record("AA:BB:CC:DD:EE:FF", time.time(), -60)
        assert "AA:BB:CC:DD:EE:FF" in engine._fingerprints

    def test_record_uppercases_mac(self):
        engine = BLEClusterEngine()
        engine.record("aa:bb:cc:dd:ee:ff", time.time(), -60)
        assert "AA:BB:CC:DD:EE:FF" in engine._fingerprints

    def test_record_updates_existing(self):
        engine = BLEClusterEngine()
        t = time.time()
        engine.record("AA:BB:CC:DD:EE:FF", t, -60, name="Device1")
        engine.record("AA:BB:CC:DD:EE:FF", t + 1, -55, name="Device1")
        fp = engine._fingerprints["AA:BB:CC:DD:EE:FF"]
        assert fp.scan_count == 2
        assert len(fp.rssi_samples) == 2

    def test_record_with_services(self):
        engine = BLEClusterEngine()
        engine.record("AA:BB:CC:DD:EE:FF", time.time(), -60,
                       services=["0000180a-0000-1000-8000-00805f9b34fb"])
        fp = engine._fingerprints["AA:BB:CC:DD:EE:FF"]
        assert len(fp.service_uuids) == 1

    def test_record_with_mfr_data(self):
        engine = BLEClusterEngine()
        engine.record("AA:BB:CC:DD:EE:FF", time.time(), -60,
                       mfr_data={0x004C: b"\x02\x15\x00"})
        fp = engine._fingerprints["AA:BB:CC:DD:EE:FF"]
        assert fp.mfr_data_hash != ""

    def test_rssi_capped_at_50(self):
        engine = BLEClusterEngine()
        t = time.time()
        for i in range(60):
            engine.record("AA:BB:CC:DD:EE:FF", t + i, -60 + (i % 10))
        fp = engine._fingerprints["AA:BB:CC:DD:EE:FF"]
        assert len(fp.rssi_samples) <= 50


class TestSimilarity:
    """Test fingerprint similarity scoring."""

    def test_identical_fingerprints(self):
        engine = BLEClusterEngine()
        fp1 = BLEFingerprint(
            mac="AA:BB:CC:DD:EE:FF", first_seen=100, last_seen=200,
            rssi_samples=[-55, -56, -54], mfr_data_hash="abc123",
            service_uuids={"svc1", "svc2"}, tx_power=4)
        fp2 = BLEFingerprint(
            mac="11:22:33:44:55:66", first_seen=205, last_seen=210,
            rssi_samples=[-56, -55, -57], mfr_data_hash="abc123",
            service_uuids={"svc1", "svc2"}, tx_power=4)
        score = engine._similarity(fp1, fp2)
        assert score > 0.8

    def test_completely_different(self):
        engine = BLEClusterEngine()
        fp1 = BLEFingerprint(
            mac="AA:BB:CC:DD:EE:FF", first_seen=100, last_seen=200,
            rssi_samples=[-30], mfr_data_hash="aaa",
            service_uuids={"svc_a"}, tx_power=4)
        fp2 = BLEFingerprint(
            mac="11:22:33:44:55:66", first_seen=205, last_seen=210,
            rssi_samples=[-90], mfr_data_hash="zzz",
            service_uuids={"svc_z"}, tx_power=-20)
        score = engine._similarity(fp1, fp2)
        assert score < 0.3

    def test_mfr_hash_match_dominates(self):
        engine = BLEClusterEngine()
        fp1 = BLEFingerprint(
            mac="A", first_seen=100, last_seen=200,
            rssi_samples=[-60], mfr_data_hash="same_hash")
        fp2 = BLEFingerprint(
            mac="B", first_seen=205, last_seen=210,
            rssi_samples=[-60], mfr_data_hash="same_hash")
        score = engine._similarity(fp1, fp2)
        # mfr match = 0.40, rssi close = ~0.20, empty services ~0.05
        assert score >= 0.5


class TestAnalysis:
    """Test MAC rotation detection and clustering."""

    def test_rotation_detected(self):
        engine = BLEClusterEngine()
        engine.ANALYSIS_INTERVAL = 0
        t = time.time()

        services = ["svc1", "svc2"]
        mfr = {0x004C: b"\x02\x15"}

        # Old device: records at t, last_seen = t+2
        for i in range(3):
            engine.record("AA:BB:CC:DD:EE:FF", t + i, -55,
                          services=services, mfr_data=mfr, tx_power=4)

        # Analyze at t+32: old device is stale (32s > TEMPORAL_WINDOW=30s)
        # → moved to _disappeared with d_time = t+2 (its last_seen)
        engine.analyze(t + 32)

        # New device: appears at t+20, first_seen = t+20
        # time_gap = (t+20) - (t+2) = 18s < 30s ✓ (within TEMPORAL_WINDOW)
        for i in range(3):
            engine.record("11:22:33:44:55:66", t + 20 + i, -56,
                          services=services, mfr_data=mfr, tx_power=4)

        # Analyze at t+35: new device is active, old is in disappeared
        events = engine.analyze(t + 35)
        rotations = [e for e in events if e["type"] == "BLE_MAC_ROTATION"]
        assert len(rotations) == 1
        assert rotations[0]["old_mac"] == "AA:BB:CC:DD:EE:FF"
        assert rotations[0]["new_mac"] == "11:22:33:44:55:66"

    def test_no_rotation_without_similarity(self):
        engine = BLEClusterEngine()
        engine.ANALYSIS_INTERVAL = 0
        t = time.time()

        engine.record("AA:BB:CC:DD:EE:FF", t - 60, -55,
                       mfr_data={0x0001: b"\x01"})
        engine.analyze(t)

        engine.record("11:22:33:44:55:66", t + 5, -90,
                       mfr_data={0x9999: b"\xFF"}, tx_power=-20)
        events = engine.analyze(t + 10)
        assert len(events) == 0


class TestQueryMethods:
    """Test get_clusters, get_cluster_for_mac, get_statistics."""

    def test_get_clusters_empty(self):
        engine = BLEClusterEngine()
        assert engine.get_clusters() == []

    def test_get_cluster_for_mac_none(self):
        engine = BLEClusterEngine()
        assert engine.get_cluster_for_mac("AA:BB:CC:DD:EE:FF") is None

    def test_get_statistics(self):
        engine = BLEClusterEngine()
        stats = engine.get_statistics()
        assert stats["active_fingerprints"] == 0
        assert stats["clusters"] == 0
        assert stats["total_macs_clustered"] == 0

    def test_statistics_after_recording(self):
        engine = BLEClusterEngine()
        engine.record("AA:BB:CC:DD:EE:FF", time.time(), -60)
        stats = engine.get_statistics()
        assert stats["active_fingerprints"] == 1


class TestPayloadHash:
    """Test BLEFingerprint payload_hash stability."""

    def test_same_features_same_hash(self):
        fp1 = BLEFingerprint(
            mac="A", first_seen=0, last_seen=0,
            service_uuids={"svc1", "svc2"}, mfr_data_hash="abc", tx_power=4)
        fp2 = BLEFingerprint(
            mac="B", first_seen=0, last_seen=0,
            service_uuids={"svc2", "svc1"}, mfr_data_hash="abc", tx_power=4)
        assert fp1.payload_hash() == fp2.payload_hash()

    def test_different_features_different_hash(self):
        fp1 = BLEFingerprint(
            mac="A", first_seen=0, last_seen=0,
            mfr_data_hash="abc")
        fp2 = BLEFingerprint(
            mac="B", first_seen=0, last_seen=0,
            mfr_data_hash="xyz")
        assert fp1.payload_hash() != fp2.payload_hash()
