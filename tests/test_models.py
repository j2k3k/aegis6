import time
import pytest
from models import (
    DeviceState, AlertRecord, SignalRecord, MACFingerprint,
    BLEDevice, GPSTrackPoint, MissionProfile, BaselineDevice,
    TransmitEvent, P2PSession, ChainCandidate
)


class TestDeviceState:
    def test_defaults(self):
        dev = DeviceState(first_seen=1.0, last_seen=2.0)
        assert dev.first_seen == 1.0
        assert dev.last_seen == 2.0
        assert dev.vendor == "Unknown"
        assert dev.security == "OPEN"
        assert dev.device_type == "WIFI"
        assert dev.he_capable is False
        assert dev.mfp_capable is False
        assert dev.last_ssid == ""
        assert dev.anomaly_score == 0.0
        assert dev.frame_count == 0
        assert dev.burst_bytes == 0

    def test_custom_fields(self):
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
        assert dev.bss_color == 42

    @pytest.mark.parametrize("deque_name,max_len,test_size", [
        ("signal_history", 200, 300),
        ("times", 200, 250),
        ("burst_frames", 200, 250),
        ("burst_log", 200, 250),
        ("data_bytes", 500, 600),
    ])
    def test_deque_maxlen(self, deque_name, max_len, test_size):
        dev = DeviceState(first_seen=0, last_seen=0)
        deque = getattr(dev, deque_name)
        for i in range(test_size):
            if deque_name == "burst_log":
                deque.append((float(i), i * 100))
            else:
                deque.append(float(i) if "time" in deque_name or "signal" in deque_name else i)
        assert len(deque) == max_len

    @pytest.mark.parametrize("attr_name,values", [
        ("ssids_probed", ["Net1", "Net1", "Net2"]),
        ("channels_seen", [1, 1, 6]),
        ("wds_peers", ["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:00"]),
    ])
    def test_set_deduplication(self, attr_name, values):
        dev = DeviceState(first_seen=0, last_seen=0)
        s = getattr(dev, attr_name)
        for v in values:
            s.add(v)
        assert len(s) == len(set(values))

    def test_backward_compat_aliases(self):
        dev = DeviceState(first_seen=0, last_seen=0)
        dev.signal_history.append(-50)
        dev.ssids_probed.add("Net1")
        dev.channels_seen.add(6)
        assert dev.signals == dev.signal_history
        assert dev.ssids == dev.ssids_probed
        assert dev.channels == dev.channels_seen

    def test_independent_instances(self):
        d1 = DeviceState(first_seen=0, last_seen=0)
        d2 = DeviceState(first_seen=0, last_seen=0)
        d1.ssids_probed.add("A")
        assert len(d2.ssids_probed) == 0


class TestAlertRecord:
    @pytest.mark.parametrize("severity", ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    def test_alert_creation(self, severity):
        alert = AlertRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            anomaly_type="TEST",
            severity=severity,
            details="Test details" if severity == "CRITICAL" else ""
        )
        assert alert.severity == severity
        assert alert.bssid == "aa:bb:cc:dd:ee:ff"

    def test_alert_with_long_details(self):
        long_details = "A" * 1000
        alert = AlertRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            anomaly_type="TEST",
            severity="MEDIUM",
            details=long_details
        )
        assert alert.details == long_details


class TestSignalRecord:
    def test_required_fields(self):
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
        assert rec.signal_dbm == -50
        assert rec.lat is None

    def test_defaults(self):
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

    @pytest.mark.parametrize("signal_dbm", [-30, -50, -70, -90, -120])
    def test_various_signal_strengths(self, signal_dbm):
        rec = SignalRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="Test",
            vendor="Cisco",
            signal_dbm=signal_dbm,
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
        assert rec.signal_dbm == signal_dbm

    @pytest.mark.parametrize("anomaly_type", [
        "NORMAL", "EVIL_TWIN", "DEAUTH_FLOOD", "SIGNAL_ANOMALY", "BURST_EXFIL"
    ])
    def test_anomaly_types(self, anomaly_type):
        rec = SignalRecord(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="Test",
            vendor="Cisco",
            signal_dbm=-50,
            dist_ft=15.2,
            jitter_ms=3.1,
            entropy=0.0,
            anomaly_type=anomaly_type,
            lat=None,
            lon=None,
            channel=6,
            frequency=2437,
            frame_type="beacon",
        )
        assert rec.anomaly_type == anomaly_type

    def test_with_gps_and_capabilities(self):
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
            he_capable=True,
            security="WPA3",
            mfp_capable=True,
            is_randomized_mac=True,
        )
        assert rec.lat == 37.7749
        assert rec.lon == -122.4194
        assert rec.he_capable is True
        assert rec.security == "WPA3"


class TestBLEDevice:
    def test_required_fields(self):
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0
        )
        assert dev.mac == "aa:bb:cc:dd:ee:ff"
        assert dev.rssi == -50

    def test_defaults(self):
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
        assert dev.rpa_resolve_count == 0
        assert dev.services == []

    def test_with_services_and_rpa(self):
        dev = BLEDevice(
            mac="aa:bb:cc:dd:ee:ff",
            name="TestDevice",
            rssi=-50,
            vendor="Apple",
            first_seen=1.0,
            last_seen=2.0,
            services=["180A", "180D", "181A"],
            is_rpa=True,
            resolved_identity="device_identity_123",
            identity_address="bb:cc:dd:ee:ff:00",
            rpa_resolve_count=5,
            distance_m=15.5
        )
        assert len(dev.services) == 3
        assert dev.is_rpa is True
        assert dev.distance_m == 15.5

    @pytest.mark.parametrize("vendor", ["Apple", "Microsoft", "Google", "Samsung", "Unknown"])
    def test_vendors(self, vendor):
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
    def test_required_fields(self):
        point = GPSTrackPoint(timestamp=1.0, lat=37.7749, lon=-122.4194)
        assert point.timestamp == 1.0
        assert point.lat == 37.7749
        assert point.lon == -122.4194

    def test_defaults(self):
        point = GPSTrackPoint(timestamp=1.0, lat=37.7749, lon=-122.4194)
        assert point.alt == 0.0
        assert point.speed == 0.0
        assert point.heading == 0.0

    @pytest.mark.parametrize("alt,speed,heading", [
        (0.0, 0.0, 0.0),
        (100.5, 25.0, 45.0),
        (30000.0, 100.0, 180.0),
        (-37.7749, -122.4194, 0.0),
    ])
    def test_coordinates_and_motion(self, alt, speed, heading):
        point = GPSTrackPoint(
            timestamp=1.0,
            lat=37.7749,
            lon=-122.4194,
            alt=alt,
            speed=speed,
            heading=heading
        )
        assert point.alt == alt
        assert point.speed == speed
        assert point.heading == heading


class TestMACFingerprint:
    def test_identical_similarity_1_0(self):
        fp = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\xff' * 12,
        )
        assert fp.similarity(fp) == 1.0

    def test_no_shared_axes_similarity_0_0(self):
        fp1 = MACFingerprint(supported_rates=(1, 2))
        fp2 = MACFingerprint(ht_capabilities=b'\x00' * 26)
        assert fp1.similarity(fp2) == 0.0

    def test_partial_match_similarity_0_5(self):
        fp1 = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),
            ht_capabilities=b'\x00' * 26,
        )
        fp2 = MACFingerprint(
            supported_rates=(1, 2, 5.5, 11),
            ht_capabilities=b'\xff' * 26,
        )
        assert fp1.similarity(fp2) == 0.5

    def test_empty_fingerprints(self):
        fp1 = MACFingerprint()
        fp2 = MACFingerprint()
        assert fp1.similarity(fp2) == 0.0

    @pytest.mark.parametrize("hash_field,hash_value", [
        ("he_mac_cap_hash", "abc123"),
        ("he_phy_cap_hash", "def456"),
    ])
    def test_he_hash_matches(self, hash_field, hash_value):
        kwargs1 = {hash_field: hash_value}
        kwargs2 = {hash_field: hash_value}
        fp1 = MACFingerprint(**kwargs1)
        fp2 = MACFingerprint(**kwargs2)
        assert fp1.similarity(fp2) == 1.0

    def test_both_he_hashes_match(self):
        fp1 = MACFingerprint(he_mac_cap_hash="abc123", he_phy_cap_hash="def456")
        fp2 = MACFingerprint(he_mac_cap_hash="abc123", he_phy_cap_hash="def456")
        assert fp1.similarity(fp2) == 1.0

    def test_vendor_ies_match(self):
        fp1 = MACFingerprint(vendor_ies=(b'\x01\x02', b'\x03\x04'))
        fp2 = MACFingerprint(vendor_ies=(b'\x01\x02', b'\x03\x04'))
        assert fp1.similarity(fp2) == 1.0

    def test_vendor_ies_mismatch(self):
        fp1 = MACFingerprint(vendor_ies=(b'\x01\x02',))
        fp2 = MACFingerprint(vendor_ies=(b'\x03\x04',))
        assert fp1.similarity(fp2) == 0.0

    def test_mixed_axes_match_3_of_4(self):
        fp1 = MACFingerprint(
            supported_rates=(1, 2),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\xff' * 12,
            he_capabilities=b'\xaa' * 26,
        )
        fp2 = MACFingerprint(
            supported_rates=(1, 2),
            ht_capabilities=b'\x00' * 26,
            vht_capabilities=b'\x11' * 12,
            he_capabilities=b'\xaa' * 26,
        )
        assert fp1.similarity(fp2) == 0.75

    def test_composite_hash_deterministic(self):
        fp = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\x00' * 26)
        assert fp.composite_hash == fp.composite_hash

    def test_composite_hash_different_fps(self):
        fp1 = MACFingerprint(supported_rates=(1, 2))
        fp2 = MACFingerprint(supported_rates=(6, 9))
        assert fp1.composite_hash != fp2.composite_hash

    def test_composite_hash_identical_fps(self):
        fp1 = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        fp2 = MACFingerprint(supported_rates=(1, 2), ht_capabilities=b'\xab' * 26)
        assert fp1.composite_hash == fp2.composite_hash

    def test_composite_hash_format(self):
        fp = MACFingerprint()
        assert len(fp.composite_hash) == 16
        try:
            int(fp.composite_hash, 16)
        except ValueError:
            raise AssertionError(f"composite_hash {fp.composite_hash} is not valid hex")

    def test_all_capabilities_set(self):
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
        assert len(fp.vendor_ies) == 2


class TestMissionProfile:
    def test_required_and_defaults(self):
        profile = MissionProfile(name="TestMission")
        assert profile.name == "TestMission"
        assert profile.description == ""
        assert profile.created_at == 0.0
        assert profile.channels_2g == [1, 6, 11]
        assert profile.ble_enabled is True
        assert profile.deauth_threshold == 50
        assert profile.burst_threshold == 55
        assert profile.jitter_threshold == 12.0

    def test_custom_config(self):
        profile = MissionProfile(
            name="TestMission",
            channels_2g=[1, 6, 11, 13],
            channels_5g=[36, 40, 44, 48],
            channels_6g=[1, 5, 9],
            deauth_threshold=100,
            burst_threshold=120,
            jitter_threshold=15.0,
            authorized_devices=["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01"]
        )
        assert len(profile.channels_5g) == 4
        assert len(profile.authorized_devices) == 2
        assert profile.burst_threshold == 120


class TestBaselineDevice:
    def test_required_fields(self):
        dev = BaselineDevice(
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="TestNetwork",
            vendor="Cisco",
            security="WPA2",
            he_capable=True,
            mfp_capable=True
        )
        assert dev.bssid == "aa:bb:cc:dd:ee:ff"
        assert dev.vendor == "Cisco"
        assert dev.he_capable is True

    def test_defaults(self):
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

    def test_with_channels_and_signal(self):
        dev = BaselineDevice(
            bssid="aa:bb:cc:dd:ee:ff",
            ssid="TestNetwork",
            vendor="Cisco",
            security="WPA2",
            he_capable=False,
            mfp_capable=False,
            channels=[1, 6, 11],
            avg_signal=-55.0
        )
        assert len(dev.channels) == 3
        assert dev.avg_signal == -55.0


class TestTransmitEvent:
    def test_creation(self):
        event = TransmitEvent(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            frame_size=1500,
            channel=6,
            signal_dbm=-50
        )
        assert event.frame_size == 1500

    def test_default_signal_dbm(self):
        event = TransmitEvent(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            frame_size=1500,
            channel=6
        )
        assert event.signal_dbm == -100

    @pytest.mark.parametrize("size", [64, 256, 1500, 4096])
    def test_various_frame_sizes(self, size):
        event = TransmitEvent(
            timestamp=1.0,
            bssid="aa:bb:cc:dd:ee:ff",
            frame_size=size,
            channel=6
        )
        assert event.frame_size == size


class TestP2PSession:
    def test_required_and_defaults(self):
        session = P2PSession(
            device_a="aa:bb:cc:dd:ee:00",
            device_b="aa:bb:cc:dd:ee:01",
            first_seen=1.0,
            last_seen=2.0
        )
        assert session.device_a == "aa:bb:cc:dd:ee:00"
        assert session.device_b == "aa:bb:cc:dd:ee:01"
        assert session.frame_count == 0
        assert session.total_bytes == 0

    def test_with_metrics(self):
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
    def test_required_fields(self):
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
            correlation_score=0.85,
            first_detected=1.0,
            last_detected=2.0
        )
        assert len(chain.devices) == 3
        assert chain.correlation_score == 0.85

    def test_default_event_count(self):
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00"],
            correlation_score=0.5,
            first_detected=1.0,
            last_detected=2.0
        )
        assert chain.event_count == 1

    def test_with_custom_event_count(self):
        chain = ChainCandidate(
            devices=["aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01"],
            correlation_score=0.9,
            first_detected=1.0,
            last_detected=5.0,
            event_count=10
        )
        assert chain.event_count == 10

    def test_many_devices(self):
        devices = [f"aa:bb:cc:dd:ee:{i:02x}" for i in range(20)]
        chain = ChainCandidate(
            devices=devices,
            correlation_score=0.95,
            first_detected=1.0,
            last_detected=10.0
        )
        assert len(chain.devices) == 20
