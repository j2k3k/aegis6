"""
Comprehensive tests for models.py — data structures, serialization, fingerprinting.

Tests cover:
- DeviceState fields, defaults, and backward compat aliases
- AlertRecord and SignalRecord
- BLEDevice
- GPSTrackPoint
- MACFingerprint similarity and hashing
- MissionProfile and BaselineDevice
- TransmitEvent, P2PSession, ChainCandidate
- Edge cases: None values, empty collections, boundary conditions
"""

import time
from collections import deque
import unittest
from models import (
    DeviceState, AlertRecord, SignalRecord, MACFingerprint,
    BLEDevice, GPSTrackPoint, MissionProfile, BaselineDevice,
    TransmitEvent, P2PSession, ChainCandidate
)


class TestDeviceState:
    """Test DeviceState initialization, fields, and backward compatibility."""

    def test_defaults(self):
        """Verify default field values."""
        dev = DeviceState(first_seen=1.0, last_seen=2.0)
        assert dev.first_seen == 1.0
        assert dev.last_seen == 2.0
        assert dev.vendor == "Unknown"
        assert dev.security == "OPEN"
        assert dev.device_type == "WIFI"
        assert dev.he_capable is False
        assert dev.mfp_capable is False
        assert dev.last_ssid == ""
        assert dev.last_anomaly == ""
        assert dev.anomaly_score == 0.0
        assert dev.frame_count == 0
        assert dev.burst_bytes == 0
        assert len(dev.times) == 0
        assert len(dev.signal_history) == 0

    def test_signal_history_deque_maxlen_200(self):
        """Verify signal_history respects maxlen=200."""
        dev = DeviceState(first_seen=0, last_seen=0)
        for i in range(300):
            dev.signal_history.append(float(i))
        assert len(dev.signal_history) == 200

    def test_times_deque_maxlen_200(self):
        """Verify times deque respects maxlen=200."""
        dev = DeviceState(first_seen=0, last_seen=0)
        for i in range(250):
            dev.times.append(float(i))
        assert len(dev.times) == 200

    def test_burst_frames_deque_maxlen_200(self):
        """Verify burst_frames respects maxlen=200."""
        dev = DeviceState(first_seen=0, last_seen=0)
        for i in range(250):
            dev.burst_frames.append(i)
        assert len(dev.burst_frames) == 200

    def test_data_bytes_deque_maxlen_500(self):
        """Verify data_bytes respects maxlen=500."""
        dev = DeviceState(first_seen=0, last_seen=0)
        for i in range(600):
            dev.data_bytes.append(i)
        assert len(dev.data_bytes) == 500

    def test_burst_log_deque_maxlen_200(self):
        """Verify burst_log respects maxlen=200."""
        dev = DeviceState(first_seen=0, last_seen=0)
        for i in range(250):
            dev.burst_log.append((float(i), i * 100))
        assert len(dev.burst_log) == 200

    def test_ssids_probed_is_set(self):
        """Verify ssids_probed is a set and deduplicates."""
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.ssids_probed.add("Net1")
        dev.ssids_probed.add("Net1")
        dev.ssids_probed.add("Net2")
        assert len(dev.ssids_probed) == 2

    def test_channels_seen_is_set(self):
        """Verify channels_seen is a set."""
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.channels_seen.add(1)
        dev.channels_seen.add(1)
        dev.channels_seen.add(6)
        assert len(dev.channels_seen) == 2

    def test_wds_peers_is_set(self):
        """Verify wds_peers is a set."""
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.wds_peers.add("aa:bb:cc:dd:ee:00")
        dev.wds_peers.add("aa:bb:cc:dd:ee:00")
        assert len(dev.wds_peers) == 1

    def test_backward_compat_signals_property(self):
        """Verify signals property maps to signal_history."""
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history.append(-50)
        dev.signal_history.append(-60)
        assert dev.signals == dev.signal_history
        assert list(dev.signals) == [-50, -60]

    def test_backward_compat_ssids_property(self):
        """Verify ssids property maps to ssids_probed."""
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.ssids_probed.add("Net1")
        dev.ssids_probed.add("Net2")
        assert dev.ssids == dev.ssids_probed
        assert "Net1" in dev.ssids

    def test_backward_compat_channels_property(self):
        """Verify channels property maps to channels_seen."""
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.channels_seen.add(1)
        dev.channels_seen.add(6)
        assert dev.channels == dev.channels_seen
        assert 1 in dev.channels

    def test_independent_instances(self):
        """Each DeviceState should have independent mutable fields."""
        d1 = DeviceState(first_seen=0, last_seen=0)
        d2 = DeviceState(first_seen=0, last_seen=0)
        d1.ssids_probed.add("A")
        d1.signal_history.append(-50)
        d1.channels_seen.add(6)

        assert len(d2.ssids_probed) == 0
        assert len(d2.signal_history) == 0
        assert len(d2.channels_seen) == 0

    def test_twt_info_is_dict(self):
        """Verify twt_info is an empty dict by default."""
        dev = DeviceState(first_seen=0, last_seen=0)
        assert isinstance(dev.twt_info, dict)
        assert len(dev.twt_info) == 0

    def test_he_fingerprint_is_dict(self):
        """Verify he_fingerprint is an empty dict by default."""
        dev = DeviceState(first_seen=0, last_seen=0)
        assert isinstance(dev.he_fingerprint, dict)
        assert len(dev.he_fingerprint) == 0

    def test_channel_history_is_list(self):
        """Verify channel_history is an empty list by default."""
        dev = DeviceState(first_seen=0, last_seen=0)
        assert isinstance(dev.channel_history, list)
        assert len(dev.channel_history) == 0

    def test_custom_field_values(self):
        """Test creation with custom field values."""
        now = time.time()
        dev = DeviceState(
            first_seen=now - 3600,
            last_seen=now,
            vendor="Apple",
            security="WPA2",
            device_type="BLE",
            he_capable=True,
            mfp_capable=True,
            last_ssid="MyNetwork",
            last_anomaly="EVIL_TWIN",
            anomaly_score=0.85,
            frame_count=500,
            burst_bytes=10000,
            bss_color=42
        )
        assert dev.vendor == "Apple"
        assert dev.security == "WPA2"
        assert dev.device_type == "BLE"
        assert dev.he_capable is True
        assert dev.mfp_capable is True
        assert dev.last_ssid == "MyNetwork"
        assert dev.last_anomaly == "EVIL_TWIN"
        assert dev.anomaly_score == 0.85
        assert dev.frame_count == 500
        assert dev.burst_bytes == 10000
        assert dev.bss_color == 42


class TestAlertRecord:
    """Test AlertRecord field initialization and defaults."""

    def test_defaults(self):
        """Verify default details field."""
        alert = AlertRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            anomaly_type="EVIL_TWIN",
            severity="HIGH"
        )
        assert alert.timestamp == 1.0
        assert alert.bssid == "aa:bb:cc:dd:ee:ff"
        assert alert.anomaly_type == "EVIL_TWIN"
        assert alert.severity == "HIGH"
        assert alert.details == ""

    def test_with_details(self):
        """Test alert with details field populated."""
        alert = AlertRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            anomaly_type="DEAUTH_FLOOD",
            severity="CRITICAL",
            details="50 deauths in 10s"
        )
        assert "50 deauths" in alert.details
        assert alert.severity == "CRITICAL"

    def test_all_severity_levels(self):
        """Test alerts with all standard severity levels."""
        severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for sev in severities:
            alert = AlertRecord(
                timestamp=time.time(),
                bssid="aa:bb:cc:dd:ee:ff",
                anomaly_type="TEST",
                severity=sev
            )
            assert alert.severity == sev

    def test_long_details(self):
        """Test alert with long details string."""
        long_details = "A" * 1000
        alert = AlertRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            anomaly_type="TEST",
            severity="MEDIUM",
            details=long_details
        )
        assert alert.details == long_details

    def test_empty_details_explicit(self):
        """Test alert with explicitly empty details."""
        alert = AlertRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            anomaly_type="TEST",
            severity="MEDIUM",
            details=""
        )
        assert alert.details == ""

    def test_various_bssid_formats(self):
        """Test alert with different BSSID formats."""
        bssids = [
            "aa:bb:cc:dd:ee:ff",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "de:ad:be:ef:ca:fe",
        ]
        for bssid in bssids:
            alert = AlertRecord(
                timestamp=1.0,
                bssid=bssid,
                anomaly_type="TEST",
                severity="MEDIUM"
            )
            assert alert.bssid == bssid


class TestSignalRecord:
    """Test SignalRecord initialization and field defaults."""

    def test_all_fields_required(self):
        """Test all required SignalRecord fields."""
        rec = SignalRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="Test",
            vendor="Cisco",
            signal_dbm=-50,
            dist_ft=15.2,
            jitter_ms=3.1,
            entropy=0.0,
            anomaly_type="NORMAL",
            lat=None,
            lon=None,
            channel=6,
            frequency=2437,
            frame_type="beacon",
        )
        assert rec.timestamp == 1.0
        assert rec.bssid == "aa:bb:cc:dd:ee:ff"
        assert rec.ssid == "Test"
        assert rec.vendor == "Cisco"
        assert rec.signal_dbm == -50
        assert rec.dist_ft == 15.2
        assert rec.jitter_ms == 3.1
        assert rec.entropy == 0.0
        assert rec.anomaly_type == "NORMAL"
        assert rec.lat is None
        assert rec.lon is None
        assert rec.channel == 6
        assert rec.frequency == 2437
        assert rec.frame_type == "beacon"

    def test_default_optional_fields(self):
        """Test default values for optional fields."""
        rec = SignalRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="Test",
            vendor="Cisco",
            signal_dbm=-50,
            dist_ft=15.2,
            jitter_ms=3.1,
            entropy=0.0,
            anomaly_type="NORMAL",
            lat=None,
            lon=None,
            channel=6,
            frequency=2437,
            frame_type="beacon",
        )
        assert rec.he_capable is False
        assert rec.security == "OPEN"
        assert rec.device_type == "WIFI"
        assert rec.mfp_capable is False
        assert rec.is_randomized_mac is False

    def test_with_gps_coordinates(self):
        """Test SignalRecord with GPS coordinates."""
        rec = SignalRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="Test",
            vendor="Cisco",
            signal_dbm=-50,
            dist_ft=15.2,
            jitter_ms=3.1,
            entropy=0.0,
            anomaly_type="NORMAL",
            lat=37.7749,
            lon=-122.4194,
            channel=6,
            frequency=2437,
            frame_type="beacon",
        )
        assert rec.lat == 37.7749
        assert rec.lon == -122.4194

    def test_with_he_and_security(self):
        """Test SignalRecord with HE and MFP flags."""
        rec = SignalRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="Test",
            vendor="Cisco",
            signal_dbm=-50,
            dist_ft=15.2,
            jitter_ms=3.1,
            entropy=0.0,
            anomaly_type="NORMAL",
            lat=None,
            lon=None,
            channel=6,
            frequency=2437,
            frame_type="beacon",
            he_capable=True,
            security="WPA3",
            mfp_capable=True,
            is_randomized_mac=True,
            device_type="WIFI"
        )
        assert rec.he_capable is True
        assert rec.security == "WPA3"
        assert rec.mfp_capable is True
        assert rec.is_randomized_mac is True

    def test_negative_signal_dbm(self):
        """Test SignalRecord with various negative signal strengths."""
        for dbm in [-30, -50, -70, -90, -120]:
            rec = SignalRecord(
                timestamp=1.0,
                bssid="aa:bb:cc:dd:ee:ff",
                ssid="Test",
                vendor="Cisco",
                signal_dbm=dbm,
                dist_ft=15.2,
                jitter_ms=3.1,
                entropy=0.0,
                anomaly_type="NORMAL",
                lat=None,
                lon=None,
                channel=6,
                frequency=2437,
                frame_type="beacon",
            )
            assert rec.signal_dbm == dbm

    def test_various_anomaly_types(self):
        """Test SignalRecord with different anomaly types."""
        anomaly_types = [
            "NORMAL",
            "EVIL_TWIN",
            "DEAUTH_FLOOD",
            "SIGNAL_ANOMALY",
            "BURST_EXFIL"
        ]
        for anomaly in anomaly_types:
            rec = SignalRecord(
                timestamp=1.0,
                bssid="aa:bb:cc:dd:ee:ff",
                ssid="Test",
                vendor="Cisco",
                signal_dbm=-50,
                dist_ft=15.2,
                jitter_ms=3.1,
                entropy=0.0,
                anomaly_type=anomaly,
                lat=None,
                lon=None,
                channel=6,
                frequency=2437,
                frame_type="beacon",
            )
            assert rec.anomaly_type == anomaly


class TestBLEDevice:
    """Test BLEDevice initialization and fields."""

    def test_required_fields(self):
        """Test BLEDevice with all required fields."""
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0
        )
        assert dev.mac == "aa:bb:cc:dd:ee:ff"
        assert dev.name == "TestDevice"
        assert dev.rssi == -50
        assert dev.vendor == "Apple"
        assert dev.first_seen == 1.0
        assert dev.last_seen == 2.0

    def test_default_optional_fields(self):
        """Test BLEDevice default values for optional fields."""
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0
        )
        assert dev.adv_type == 0
        assert dev.scan_count == 1
        assert dev.is_rpa is False
        assert dev.resolved_identity == ""
        assert dev.identity_address == ""
        assert dev.rpa_resolve_count == 0
        assert dev.services == []
        assert dev.distance_m == 0.0
        assert dev.btrpa_managed is False

    def test_with_services(self):
        """Test BLEDevice with services list."""
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0,
            services=["180A", "180D", "181A"]
        )
        assert len(dev.services) == 3
        assert "180A" in dev.services

    def test_with_rpa_identity(self):
        """Test BLEDevice with RPA resolved identity."""
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0,
            is_rpa=True,
            resolved_identity="device_identity_123",
            identity_address="bb:cc:dd:ee:ff:00",
            rpa_resolve_count=5
        )
        assert dev.is_rpa is True
        assert dev.resolved_identity == "device_identity_123"
        assert dev.identity_address == "bb:cc:dd:ee:ff:00"
        assert dev.rpa_resolve_count == 5

    def test_with_distance_estimate(self):
        """Test BLEDevice with distance estimate."""
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0,
            distance_m=15.5
        )
        assert dev.distance_m == 15.5

    def test_empty_name(self):
        """Test BLEDevice with empty name."""
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0
        )
        assert dev.name == ""

    def test_various_vendors(self):
        """Test BLEDevice with different vendors."""
        vendors = ["Apple", "Microsoft", "Google", "Samsung", "Unknown"]
        for vendor in vendors:
            dev = BLEDevice(
                mac="aa:bb:cc:dd:ee:ff",
                name="TestDevice",
                rssi=-50,
                vendor=vendor,
                first_seen=1.0,
                last_seen=2.0
            )
            assert dev.vendor == vendor


class TestGPSTrackPoint:
    """Test GPSTrackPoint initialization and fields."""

    def test_required_fields(self):
        """Test GPSTrackPoint with required fields."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=37.7749,
            lon=-122.4194
        )
        assert point.timestamp == 1.0
        assert point.lat == 37.7749
        assert point.lon == -122.4194

    def test_default_optional_fields(self):
        """Test GPSTrackPoint default values."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=37.7749,
            lon=-122.4194
        )
        assert point.alt == 0.0
        assert point.speed == 0.0
        assert point.heading == 0.0

    def test_with_all_fields(self):
        """Test GPSTrackPoint with all fields populated."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=37.7749,
            lon=-122.4194,
            alt=100.5,
            speed=25.0,
            heading=45.0
        )
        assert point.alt == 100.5
        assert point.speed == 25.0
        assert point.heading == 45.0

    def test_negative_coordinates(self):
        """Test GPSTrackPoint with negative latitude/longitude."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=-37.7749,
            lon=-122.4194
        )
        assert point.lat == -37.7749
        assert point.lon == -122.4194

    def test_zero_coordinates(self):
        """Test GPSTrackPoint with zero coordinates."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=0.0,
            lon=0.0
        )
        assert point.lat == 0.0
        assert point.lon == 0.0

    def test_high_altitude(self):
        """Test GPSTrackPoint with high altitude."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=37.7749,
            lon=-122.4194,
            alt=30000.0  # 30km altitude
        )
        assert point.alt == 30000.0

    def test_high_speed(self):
        """Test GPSTrackPoint with high speed."""
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=37.7749,
            lon=-122.4194,
            speed=100.0  # 100 m/s ≈ 360 km/h
        )
        assert point.speed == 100.0


class TestMACFingerprint:
    """Test MACFingerprint similarity and hashing."""

    def test_identical_fingerprint_similarity_1_0(self):
        """Verify identical fingerprints have similarity == 1.0."""
        fp = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\xff' * 12,
        )
        assert fp.similarity(fp) == 1.0

    def test_no_shared_axes_similarity_0_0(self):
        """Verify fingerprints with no shared axes have similarity == 0.0."""
        fp1 = MACFingerprint(supported_rates=(1, 2))
        fp2 = MACFingerprint(ht_capabilities=b'\x00' * 26)
        assert fp1.similarity(fp2) == 0.0

    def test_partial_match_similarity_0_5(self):
        """Verify partial match gives 0.5 similarity."""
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
        """Verify empty fingerprints have 0.0 similarity."""
        fp1 = MACFingerprint()
        fp2 = MACFingerprint()
        assert fp1.similarity(fp2) == 0.0

    def test_he_mac_cap_hash_match(self):
        """Test similarity with matching HE MAC capability hashes."""
        fp1 = MACFingerprint(he_mac_cap_hash="abc123")
        fp2 = MACFingerprint(he_mac_cap_hash="abc123")
        assert fp1.similarity(fp2) == 1.0

    def test_he_phy_cap_hash_match(self):
        """Test similarity with matching HE PHY capability hashes."""
        fp1 = MACFingerprint(he_phy_cap_hash="def456")
        fp2 = MACFingerprint(he_phy_cap_hash="def456")
        assert fp1.similarity(fp2) == 1.0

    def test_both_he_hashes_match(self):
        """Test similarity with both HE hashes matching."""
        fp1 = MACFingerprint(he_mac_cap_hash="abc123", he_phy_cap_hash="def456")
        fp2 = MACFingerprint(he_mac_cap_hash="abc123", he_phy_cap_hash="def456")
        assert fp1.similarity(fp2) == 1.0

    def test_vendor_ies_match(self):
        """Test similarity with matching vendor IEs."""
        fp1 = MACFingerprint(vendor_ies=(b'\x01\x02', b'\x03\x04'))
        fp2 = MACFingerprint(vendor_ies=(b'\x01\x02', b'\x03\x04'))
        assert fp1.similarity(fp2) == 1.0

    def test_vendor_ies_mismatch(self):
        """Test similarity with mismatched vendor IEs."""
        fp1 = MACFingerprint(vendor_ies=(b'\x01\x02',))
        fp2 = MACFingerprint(vendor_ies=(b'\x03\x04',))
        assert fp1.similarity(fp2) == 0.0

    def test_mixed_axes_match_and_mismatch(self):
        """Test similarity with some axes matching and some not."""
        fp1 = MACFingerprint(
            supported_rates=(1, 2),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\xff' * 12,
            he_capabilities=b'\xaa' * 26,
        )
        fp2 = MACFingerprint(
            supported_rates=(1, 2),          # match
            ht_capabilities=b'\x00' * 26,     # match
            vht_capabilities=b'\x11' * 12,    # mismatch
            he_capabilities=b'\xaa' * 26,     # match
        )
        # 3 out of 4 axes match = 0.75
        assert fp1.similarity(fp2) == 0.75

    def test_composite_hash_deterministic(self):
        """Verify composite_hash is deterministic."""
        fp = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\x00' * 26)
        hash1 = fp.composite_hash
        hash2 = fp.composite_hash
        assert hash1 == hash2

    def test_composite_hash_different_for_different_fps(self):
        """Verify different fingerprints have different hashes."""
        fp1 = MACFingerprint(supported_rates=(1, 2))
        fp2 = MACFingerprint(supported_rates=(6, 9))
        assert fp1.composite_hash != fp2.composite_hash

    def test_composite_hash_same_for_identical_fps(self):
        """Verify identical fingerprints have same composite hash."""
        fp1 = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        fp2 = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        assert fp1.composite_hash == fp2.composite_hash

    def test_composite_hash_length_16(self):
        """Verify composite_hash is 16 characters (truncated SHA256)."""
        fp = MACFingerprint()
        assert len(fp.composite_hash) == 16

    def test_composite_hash_is_hex(self):
        """Verify composite_hash contains only hex characters."""
        fp = MACFingerprint(supported_rates=(1, 2))
        try:
            int(fp.composite_hash, 16)
        except ValueError:
            raise AssertionError(f"composite_hash {fp.composite_hash} is not valid hex")

    def test_all_capabilities_set(self):
        """Test fingerprint with all capability fields set."""
        fp = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11, 6, 9, 12, 18, 24, 36, 48, 54),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\xff' * 12,
            he_capabilities=b'\xaa' * 26,
            vendor_ies=(b'\x01\x02', b'\x03\x04'),
            he_mac_cap_hash="abc123def456",
            he_phy_cap_hash="xyz789uvw012"
        )
        assert len(fp.supported_rates) == 12
        assert len(fp.ht_capabilities) == 26
        assert len(fp.vht_capabilities) == 12
        assert len(fp.he_capabilities) == 26
        assert len(fp.vendor_ies) == 2
        assert fp.he_mac_cap_hash == "abc123def456"
        assert fp.he_phy_cap_hash == "xyz789uvw012"


class TestMissionProfile:
    """Test MissionProfile initialization and defaults."""

    def test_required_field_name(self):
        """Verify MissionProfile requires name field."""
        profile = MissionProfile(name="TestMission")
        assert profile.name == "TestMission"

    def test_default_fields(self):
        """Verify MissionProfile default field values."""
        profile = MissionProfile(name="TestMission")
        assert profile.description == ""
        assert profile.created_at == 0.0
        assert profile.channels_2g == [1, 6, 11]
        assert profile.channels_5g == []
        assert profile.channels_6g == []
        assert profile.enable_6g is True
        assert profile.ble_enabled is True
        assert profile.deauth_threshold == 50
        assert profile.burst_threshold == 55
        assert profile.jitter_threshold == 12.0
        assert profile.authorized_devices == []
        assert profile.notes == ""

    def test_custom_channels(self):
        """Test MissionProfile with custom channel lists."""
        profile = MissionProfile(
            name="TestMission",
            channels_2g=[1, 6, 11, 13],
            channels_5g=[36, 40, 44, 48],
            channels_6g=[1, 5, 9]
        )
        assert profile.channels_2g == [1, 6, 11, 13]
        assert len(profile.channels_5g) == 4
        assert len(profile.channels_6g) == 3

    def test_custom_thresholds(self):
        """Test MissionProfile with custom thresholds."""
        profile = MissionProfile(
            name="TestMission",
            deauth_threshold=100,
            burst_threshold=120,
            jitter_threshold=15.0
        )
        assert profile.deauth_threshold == 100
        assert profile.burst_threshold == 120
        assert profile.jitter_threshold == 15.0

    def test_with_authorized_devices(self):
        """Test MissionProfile with authorized devices."""
        devices = ["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01"]
        profile = MissionProfile(
            name="TestMission",
            authorized_devices=devices
        )
        assert len(profile.authorized_devices) == 2
        assert "aa:bb:cc:dd:ee:00" in profile.authorized_devices


class TestBaselineDevice:
    """Test BaselineDevice initialization and fields."""

    def test_all_required_fields(self):
        """Test BaselineDevice with all required fields."""
        dev = BaselineDevice(
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="TestNetwork",
            vendor="Cisco",
            security="WPA2",
            he_capable=True,
            mfp_capable=True
        )
        assert dev.bssid == "aa:bb:cc:dd:ee:ff"
        assert dev.ssid == "TestNetwork"
        assert dev.vendor == "Cisco"
        assert dev.security == "WPA2"
        assert dev.he_capable is True
        assert dev.mfp_capable is True

    def test_default_optional_fields(self):
        """Test BaselineDevice default values."""
        dev = BaselineDevice(
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="TestNetwork",
            vendor="Cisco",
            security="WPA2",
            he_capable=False,
            mfp_capable=False
        )
        assert dev.channels == []
        assert dev.avg_signal == -100.0

    def test_with_channels(self):
        """Test BaselineDevice with channel list."""
        dev = BaselineDevice(
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="TestNetwork",
            vendor="Cisco",
            security="WPA2",
            he_capable=False,
            mfp_capable=False,
            channels=[1, 6, 11]
        )
        assert len(dev.channels) == 3

    def test_with_avg_signal(self):
        """Test BaselineDevice with average signal."""
        dev = BaselineDevice(
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="TestNetwork",
            vendor="Cisco",
            security="WPA2",
            he_capable=False,
            mfp_capable=False,
            avg_signal=-55.0
        )
        assert dev.avg_signal == -55.0


class TestTransmitEvent:
    """Test TransmitEvent initialization and fields."""

    def test_all_fields(self):
        """Test TransmitEvent with all fields."""
        event = TransmitEvent(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            frame_size=1500,
            channel=6,
            signal_dbm=-50
        )
        assert event.timestamp == 1.0
        assert event.bssid == "aa:bb:cc:dd:ee:ff"
        assert event.frame_size == 1500
        assert event.channel == 6
        assert event.signal_dbm == -50

    def test_default_signal_dbm(self):
        """Test TransmitEvent default signal_dbm."""
        event = TransmitEvent(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            frame_size=1500,
            channel=6
        )
        assert event.signal_dbm == -100

    def test_various_frame_sizes(self):
        """Test TransmitEvent with different frame sizes."""
        for size in [64, 256, 1500, 4096]:
            event = TransmitEvent(
                timestamp=1.0,
                bssid="aa:bb:cc:dd:ee:ff",
                frame_size=size,
                channel=6
            )
            assert event.frame_size == size


class TestP2PSession:
    """Test P2PSession initialization and fields."""

    def test_required_fields(self):
        """Test P2PSession with required fields."""
        session = P2PSession(
            device_a="aa:bb:cc:dd:ee:00",
            device_b="aa:bb:cc:dd:ee:01",
            first_seen=1.0,
            last_seen=2.0
        )
        assert session.device_a == "aa:bb:cc:dd:ee:00"
        assert session.device_b == "aa:bb:cc:dd:ee:01"
        assert session.first_seen == 1.0
        assert session.last_seen == 2.0

    def test_default_optional_fields(self):
        """Test P2PSession default values."""
        session = P2PSession(
            device_a="aa:bb:cc:dd:ee:00",
            device_b="aa:bb:cc:dd:ee:01",
            first_seen=1.0,
            last_seen=2.0
        )
        assert session.frame_count == 0
        assert session.total_bytes == 0

    def test_with_frame_count_and_bytes(self):
        """Test P2PSession with frame count and bytes."""
        session = P2PSession(
            device_a="aa:bb:cc:dd:ee:00",
            device_b="aa:bb:cc:dd:ee:01",
            first_seen=1.0,
            last_seen=2.0,
            frame_count=100,
            total_bytes=50000
        )
        assert session.frame_count == 100
        assert session.total_bytes == 50000


class TestChainCandidate:
    """Test ChainCandidate initialization and fields."""

    def test_required_fields(self):
        """Test ChainCandidate with required fields."""
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
            correlation_score=0.85,
            first_detected=1.0,
            last_detected=2.0
        )
        assert len(chain.devices) == 3
        assert chain.correlation_score == 0.85
        assert chain.first_detected == 1.0
        assert chain.last_detected == 2.0

    def test_default_event_count(self):
        """Test ChainCandidate default event_count."""
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00"],
            correlation_score=0.5,
            first_detected=1.0,
            last_detected=2.0
        )
        assert chain.event_count == 1

    def test_with_event_count(self):
        """Test ChainCandidate with custom event_count."""
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01"],
            correlation_score=0.9,
            first_detected=1.0,
            last_detected=5.0,
            event_count=10
        )
        assert chain.event_count == 10

    def test_single_device_chain(self):
        """Test ChainCandidate with single device."""
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00"],
            correlation_score=0.0,
            first_detected=1.0,
            last_detected=1.0
        )
        assert len(chain.devices) == 1

    def test_many_devices_chain(self):
        """Test ChainCandidate with many devices."""
        devices = [f"aa:bb:cc:dd:ee:{i:02x}" for i in range(20)]
        chain = ChainCandidate(
            devices=devices,
            correlation_score=0.95,
            first_detected=1.0,
            last_detected=10.0
        )
        assert len(chain.devices) == 20
