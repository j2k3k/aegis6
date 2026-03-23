"""Tests for ProbeIntelEngine — probe request intelligence."""
import time
import pytest
from probe_intel import ProbeIntelEngine, _categorize_ssid


class TestSSIDCategorization:
    """Test SSID category detection."""

    def test_hotel_ssid(self):
        assert _categorize_ssid("Marriott_WiFi") == "hotel"
        assert _categorize_ssid("Hilton-Honors") == "hotel"

    def test_airline_ssid(self):
        assert _categorize_ssid("Delta_SkyClub") == "airline"

    def test_corporate_ssid(self):
        assert _categorize_ssid("CorpNet-WPA3") == "corporate"

    def test_education_ssid(self):
        assert _categorize_ssid("eduroam") == "education"

    def test_unknown_ssid(self):
        assert _categorize_ssid("MyHomeNetwork") is None


class TestRecordProbe:
    """Test probe recording."""

    def test_record_creates_profile(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "TestSSID", time.time())
        assert "AA:BB:CC:DD:EE:FF" in engine.profiles

    def test_record_increments_count(self):
        engine = ProbeIntelEngine()
        t = time.time()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "SSID1", t)
        engine.record_probe("AA:BB:CC:DD:EE:FF", "SSID2", t + 1)
        assert engine.profiles["AA:BB:CC:DD:EE:FF"].probe_count == 2

    def test_record_ignores_hidden(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "<hidden>", time.time())
        assert "AA:BB:CC:DD:EE:FF" not in engine.profiles

    def test_record_ignores_empty(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "", time.time())
        assert "AA:BB:CC:DD:EE:FF" not in engine.profiles

    def test_record_categorizes_ssid(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "Marriott_WiFi", time.time())
        assert "hotel" in engine.profiles["AA:BB:CC:DD:EE:FF"].categories

    def test_ssid_index_updated(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "TestNet", time.time())
        assert "AA:BB:CC:DD:EE:FF" in engine._ssid_index["TestNet"]


class TestMACRotation:
    """Test MAC rotation detection."""

    def test_rotation_detected(self):
        engine = ProbeIntelEngine()
        engine.ANALYSIS_INTERVAL = 0
        now = time.time()
        shared = ["SSID1", "SSID2", "SSID3", "SSID4"]

        # Old device — appeared 3min ago, last seen 2min ago
        old_mac = "AA:BB:CC:DD:EE:FF"
        for ssid in shared:
            engine.record_probe(old_mac, ssid, now - 180)
        engine.profiles[old_mac].last_seen = now - 150

        # New device — appeared 30s ago with same SSIDs
        new_mac = "11:22:33:44:55:66"
        for ssid in shared:
            engine.record_probe(new_mac, ssid, now - 30)
        engine.profiles[new_mac].first_seen = now - 30

        findings = engine.analyze(now)
        rotation = [f for f in findings if f["type"] == "MAC_ROTATION_DETECTED"]
        assert len(rotation) == 1
        assert rotation[0]["old_mac"] == old_mac
        assert rotation[0]["new_mac"] == new_mac

    def test_no_rotation_with_different_ssids(self):
        engine = ProbeIntelEngine()
        engine.ANALYSIS_INTERVAL = 0
        now = time.time()

        engine.record_probe("AA:BB:CC:DD:EE:FF", "SSID_A", now - 180)
        engine.record_probe("AA:BB:CC:DD:EE:FF", "SSID_B", now - 180)
        engine.profiles["AA:BB:CC:DD:EE:FF"].last_seen = now - 150

        engine.record_probe("11:22:33:44:55:66", "SSID_X", now - 30)
        engine.record_probe("11:22:33:44:55:66", "SSID_Y", now - 30)
        engine.profiles["11:22:33:44:55:66"].first_seen = now - 30

        findings = engine.analyze(now)
        assert all(f["type"] != "MAC_ROTATION_DETECTED" for f in findings)


class TestClustering:
    """Test device clustering by probe similarity."""

    def test_cluster_formed(self):
        engine = ProbeIntelEngine()
        engine.ANALYSIS_INTERVAL = 0
        now = time.time()
        shared = ["Corp1", "Corp2", "Corp3", "Corp4"]

        for ssid in shared:
            engine.record_probe("AA:BB:CC:DD:EE:FF", ssid, now)
            engine.record_probe("11:22:33:44:55:66", ssid, now)

        findings = engine.analyze(now)
        clusters = engine.get_clusters()
        assert len(clusters) >= 1
        assert len(clusters[0]["macs"]) == 2

    def test_no_cluster_below_threshold(self):
        engine = ProbeIntelEngine()
        engine.ANALYSIS_INTERVAL = 0
        now = time.time()

        # Only 1 shared SSID — below MIN_SHARED_SSIDS (3)
        engine.record_probe("AA:BB:CC:DD:EE:FF", "Shared1", now)
        engine.record_probe("AA:BB:CC:DD:EE:FF", "Unique1", now)
        engine.record_probe("AA:BB:CC:DD:EE:FF", "Unique2", now)
        engine.record_probe("11:22:33:44:55:66", "Shared1", now)
        engine.record_probe("11:22:33:44:55:66", "Other1", now)
        engine.record_probe("11:22:33:44:55:66", "Other2", now)

        engine.analyze(now)
        clusters = engine.get_clusters()
        assert len(clusters) == 0


class TestQueryInterface:
    """Test query methods."""

    def test_get_profile(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "TestSSID", time.time())
        profile = engine.get_profile("AA:BB:CC:DD:EE:FF")
        assert profile is not None
        assert profile["mac"] == "AA:BB:CC:DD:EE:FF"
        assert "TestSSID" in profile["ssids"]

    def test_get_profile_missing(self):
        engine = ProbeIntelEngine()
        assert engine.get_profile("NONEXISTENT") is None

    def test_get_ssid_devices(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "SharedNet", time.time())
        engine.record_probe("11:22:33:44:55:66", "SharedNet", time.time())
        result = engine.get_ssid_devices("SharedNet")
        assert len(result) == 2

    def test_get_rotation_links(self):
        engine = ProbeIntelEngine()
        result = engine.get_rotation_links()
        assert isinstance(result, list)

    def test_get_network_intel(self):
        engine = ProbeIntelEngine()
        engine.record_probe("AA:BB:CC:DD:EE:FF", "eduroam", time.time())
        result = engine.get_network_intel("eduroam")
        assert result["category"] == "education"
        assert result["device_count"] == 1

    def test_get_rotations_method(self):
        """events.py calls engine.get_rotations(limit=20)."""
        engine = ProbeIntelEngine()
        result = engine.get_rotations(limit=20)
        assert isinstance(result, list)
        assert len(result) == 0  # no rotations in empty engine

    def test_get_statistics_method(self):
        """events.py calls engine.get_statistics()."""
        engine = ProbeIntelEngine()
        result = engine.get_statistics()
        assert isinstance(result, dict)
        assert result["total_clients"] == 0
        assert result["rotations_detected"] == 0
        assert result["clusters"] == 0
        assert result["ssids_tracked"] == 0


class TestEviction:
    """Test profile eviction at capacity."""

    def test_eviction_at_capacity(self):
        engine = ProbeIntelEngine()
        engine.MAX_PROFILES = 10
        t = time.time()
        for i in range(15):
            mac = f"AA:BB:CC:DD:EE:{i:02X}"
            engine.record_probe(mac, f"SSID_{i}", t + i)
        assert len(engine.profiles) <= 10
