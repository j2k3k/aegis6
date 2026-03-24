"""Tests for models.py — data structures, serialization, fingerprinting."""

from collections import deque
from models import DeviceState, AlertRecord, SignalRecord, MACFingerprint


class TestDeviceState:
    def test_defaults(self):
        dev = DeviceState(first_seen=1.0, last_seen=2.0)
        assert dev.first_seen == 1.0
        assert dev.last_seen == 2.0
        assert dev.vendor == "Unknown"
        assert dev.security == "OPEN"
        assert dev.device_type == "WIFI"
        assert len(dev.times) == 0
        assert len(dev.signal_history) == 0

    def test_deque_maxlen(self):
        dev = DeviceState(first_seen=0, last_seen=0)
        for i in range(300):
            dev.times.append(float(i))
        assert len(dev.times) == 200  # maxlen=200

    def test_ssids_probed_is_set(self):
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.ssids_probed.add("Net1")
        dev.ssids_probed.add("Net1")
        assert len(dev.ssids_probed) == 1

    def test_independent_instances(self):
        """Each DeviceState should have independent mutable fields."""
        d1 = DeviceState(first_seen=0, last_seen=0)
        d2 = DeviceState(first_seen=0, last_seen=0)
        d1.ssids_probed.add("A")
        assert len(d2.ssids_probed) == 0


class TestAlertRecord:
    def test_defaults(self):
        alert = AlertRecord(timestamp=1.0, bssid="aa:bb:cc:dd:ee:ff",
                            anomaly_type="EVIL_TWIN", severity="HIGH")
        assert alert.details == ""

    def test_with_details(self):
        alert = AlertRecord(timestamp=1.0, bssid="aa:bb:cc:dd:ee:ff",
                            anomaly_type="DEAUTH_FLOOD", severity="CRITICAL",
                            details="50 deauths in 10s")
        assert "50 deauths" in alert.details


class TestSignalRecord:
    def test_all_fields(self):
        rec = SignalRecord(
            timestamp=1.0, bssid="aa:bb:cc:dd:ee:ff", ssid="Test",
            vendor="Cisco", signal_dbm=-50, dist_ft=15.2, jitter_ms=3.1,
            entropy=0.0, anomaly_type="NORMAL", lat=None, lon=None,
            channel=6, frequency=2437, frame_type="beacon",
        )
        assert rec.he_capable is False
        assert rec.security == "OPEN"
        assert rec.is_randomized_mac is False


class TestMACFingerprint:
    def test_identical_similarity(self):
        fp = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\xff' * 12,
        )
        assert fp.similarity(fp) == 1.0

    def test_no_shared_axes(self):
        fp1 = MACFingerprint(supported_rates=(1, 2))
        fp2 = MACFingerprint(ht_capabilities=b'\x00' * 26)
        assert fp1.similarity(fp2) == 0.0

    def test_partial_match(self):
        fp1 = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),
            ht_capabilities=b'\x00' * 26,
        )
        fp2 = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),  # match
            ht_capabilities=b'\xff' * 26,      # mismatch
        )
        assert fp1.similarity(fp2) == 0.5

    def test_empty_fingerprints(self):
        fp1 = MACFingerprint()
        fp2 = MACFingerprint()
        assert fp1.similarity(fp2) == 0.0

    def test_he_hash_match(self):
        fp1 = MACFingerprint(he_mac_cap_hash="abc123", he_phy_cap_hash="def456")
        fp2 = MACFingerprint(he_mac_cap_hash="abc123", he_phy_cap_hash="def456")
        assert fp1.similarity(fp2) == 1.0

    def test_composite_hash_deterministic(self):
        fp = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\x00' * 26)
        assert fp.composite_hash == fp.composite_hash

    def test_composite_hash_different_for_different_fps(self):
        fp1 = MACFingerprint(supported_rates=(1, 2))
        fp2 = MACFingerprint(supported_rates=(6, 9))
        assert fp1.composite_hash != fp2.composite_hash

    def test_composite_hash_same_for_identical_fps(self):
        fp1 = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        fp2 = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        assert fp1.composite_hash == fp2.composite_hash

    def test_composite_hash_length(self):
        fp = MACFingerprint()
        assert len(fp.composite_hash) == 16  # truncated sha256
