"""Unit tests for alerts_human.py module."""

from collections import namedtuple
from datetime import datetime
import pytest

from engines.alerts_human import (
    ALERT_INFO, _DEFAULT, get_alert_info, format_alert_plain,
)

AlertRecord = namedtuple('AlertRecord', ['timestamp', 'bssid', 'anomaly_type', 'severity', 'details'])


class TestAlertInfo:
    def test_alert_info_is_dict(self):
        assert isinstance(ALERT_INFO, dict)
        assert len(ALERT_INFO) > 0

    def test_alert_info_has_known_types(self):
        expected = {
            'EVIL_TWIN', 'DEAUTH_FLOOD', 'KARMA_ATTACK', 'PMKID_HARVEST',
            'VOLUME_EXFIL', 'BURST_EXFIL', 'SIGNAL_ANOMALY', 'BSS_COLOR_COLLISION',
            'ROGUE_MESH', 'GTK_ABUSE', 'PORT_STEALING', 'MAC_SPOOFING',
            'WIFI_PINEAPPLE', 'FLIPPER_WIFI', 'EVIL_TWIN_TOOL', 'MESH_BEACON',
        }
        for alert_type in expected:
            assert alert_type in ALERT_INFO

    def test_all_entries_have_required_keys(self):
        required = {'title', 'icon', 'summary'}
        for alert_type, info in ALERT_INFO.items():
            assert isinstance(info, dict)
            for key in required:
                assert key in info
                assert isinstance(info[key], str) and len(info[key]) > 0

    def test_all_entries_have_optional_keys(self):
        optional = {'what_it_means', 'action'}
        for alert_type, info in ALERT_INFO.items():
            for key in optional:
                if key in info:
                    assert isinstance(info[key], str)

    @pytest.mark.parametrize("alert_type,icon,title_contains", [
        ('EVIL_TWIN', "🔴", "Evil Twin"),
        ('DEAUTH_FLOOD', "🔴", "Deauth"),
        ('KARMA_ATTACK', "🔴", "Karma"),
        ('PMKID_HARVEST', "🟠", "PMKID"),
        ('VOLUME_EXFIL', "🟠", "Exfil"),
        ('SIGNAL_ANOMALY', "🟡", "Signal"),
        ('ROGUE_MESH', "🔴", "Mesh"),
        ('GTK_ABUSE', "🔴", "GTK"),
        ('PORT_STEALING', "🔴", "Port"),
        ('MAC_SPOOFING', "🔴", "MAC"),
        ('WIFI_PINEAPPLE', "🍍", "WiFi Pineapple"),
        ('FLIPPER_WIFI', "🐬", "Flipper"),
    ])
    def test_alert_entry_structure(self, alert_type, icon, title_contains):
        info = ALERT_INFO[alert_type]
        assert info['icon'] == icon
        assert title_contains in info['title']
        assert 'summary' in info

    def test_title_not_repeated_in_summary(self):
        for alert_type, info in ALERT_INFO.items():
            title = info['title'].lower()
            summary = info['summary'].lower()
            assert len(summary) > len(title) // 2


class TestDefaultAlert:
    def test_default_is_dict(self):
        assert isinstance(_DEFAULT, dict)

    def test_default_has_required_keys(self):
        required = {'title', 'icon', 'summary', 'what_it_means', 'action'}
        for key in required:
            assert key in _DEFAULT
            assert isinstance(_DEFAULT[key], str)

    def test_default_represents_unknown(self):
        assert _DEFAULT['title'] == "Unknown Alert"
        assert _DEFAULT['icon'] == "⚪"


class TestGetAlertInfo:
    def test_get_alert_info_known_type(self):
        info = get_alert_info('EVIL_TWIN')
        assert info == ALERT_INFO['EVIL_TWIN']

    @pytest.mark.parametrize("alert_type", [
        'EVIL_TWIN', 'DEAUTH_FLOOD', 'KARMA_ATTACK', 'MAC_SPOOFING'
    ])
    def test_get_alert_info_multiple_known(self, alert_type):
        info = get_alert_info(alert_type)
        assert info == ALERT_INFO[alert_type]
        assert 'title' in info and 'icon' in info

    @pytest.mark.parametrize("invalid_input", [
        'UNKNOWN_ANOMALY_TYPE', '', 'evil_twin', None
    ])
    def test_get_alert_info_unknown_returns_default(self, invalid_input):
        info = get_alert_info(invalid_input)
        assert info == _DEFAULT

    def test_get_alert_info_always_returns_dict(self):
        for inp in ['EVIL_TWIN', 'UNKNOWN', '', None]:
            info = get_alert_info(inp)
            assert isinstance(info, dict)


class TestFormatAlertPlain:
    def test_format_alert_plain_basic(self):
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 10, 30, 0),
            bssid='AA:BB:CC:DD:EE:FF',
            anomaly_type='EVIL_TWIN',
            severity='CRITICAL',
            details='Rogue AP detected at channel 6'
        )
        result = format_alert_plain(alert)

        assert isinstance(result, dict)
        assert result['timestamp'] == datetime(2026, 3, 12, 10, 30, 0)
        assert result['bssid'] == 'AA:BB:CC:DD:EE:FF'
        assert result['code'] == 'EVIL_TWIN'
        assert result['severity'] == 'CRITICAL'
        assert result['raw_details'] == 'Rogue AP detected at channel 6'

    def test_format_alert_plain_has_all_keys(self):
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 10, 30, 0),
            bssid='AA:BB:CC:DD:EE:FF',
            anomaly_type='EVIL_TWIN',
            severity='CRITICAL',
            details='Test details'
        )
        result = format_alert_plain(alert)

        expected = {
            'timestamp', 'bssid', 'code', 'severity', 'raw_details',
            'icon', 'title', 'summary', 'what_it_means', 'action'
        }
        assert set(result.keys()) == expected

    @pytest.mark.parametrize("anomaly_type,icon,title_part", [
        ('EVIL_TWIN', "🔴", "Evil Twin"),
        ('DEAUTH_FLOOD', "🔴", "Deauth"),
        ('PMKID_HARVEST', "🟠", "PMKID"),
        ('SIGNAL_ANOMALY', "🟡", "Signal"),
        ('NO_MFP', "ℹ️", "No Management"),
        ('WIFI_PINEAPPLE', "🍍", "Pineapple"),
        ('FLIPPER_WIFI', "🐬", "Flipper"),
    ])
    def test_format_alert_plain_multiple_types(self, anomaly_type, icon, title_part):
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 12, 0, 0),
            bssid='AA:BB:CC:DD:EE:FF',
            anomaly_type=anomaly_type,
            severity='HIGH',
            details='Test details'
        )
        result = format_alert_plain(alert)
        assert result['icon'] == icon
        assert result['code'] == anomaly_type
        assert title_part in result['title']

    def test_format_alert_plain_unknown_type_uses_fallback(self):
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 11, 0, 0),
            bssid='AA:BB:CC:DD:EE:FF',
            anomaly_type='UNKNOWN_ANOMALY',
            severity='MEDIUM',
            details='Unknown anomaly details'
        )
        result = format_alert_plain(alert)

        assert result['icon'] == _DEFAULT['icon']
        assert result['title'] == _DEFAULT['title']
        assert result['code'] == 'UNKNOWN_ANOMALY'
        assert result['bssid'] == 'AA:BB:CC:DD:EE:FF'

    def test_format_alert_plain_preserves_alert_data(self):
        original_ts = datetime(2026, 3, 12, 14, 30, 45)
        original_bssid = 'DE:AD:BE:EF:00:00'
        original_severity = 'CRITICAL'
        original_details = 'Very detailed information'

        alert = AlertRecord(
            timestamp=original_ts,
            bssid=original_bssid,
            anomaly_type='ROGUE_MESH',
            severity=original_severity,
            details=original_details
        )
        result = format_alert_plain(alert)

        assert result['timestamp'] == original_ts
        assert result['bssid'] == original_bssid
        assert result['severity'] == original_severity
        assert result['raw_details'] == original_details


class TestAlertInfoCompleteness:
    def test_all_entries_have_non_empty_title(self):
        for alert_type, info in ALERT_INFO.items():
            assert 'title' in info
            assert isinstance(info['title'], str)
            assert len(info['title'].strip()) > 0

    def test_all_entries_have_non_empty_icon(self):
        for alert_type, info in ALERT_INFO.items():
            assert 'icon' in info
            assert isinstance(info['icon'], str)
            assert len(info['icon'].strip()) > 0

    def test_all_entries_have_non_empty_summary(self):
        for alert_type, info in ALERT_INFO.items():
            assert 'summary' in info
            assert isinstance(info['summary'], str)
            assert len(info['summary'].strip()) > 0


class TestIntegration:
    def test_full_alert_processing_flow(self):
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 15, 45, 30),
            bssid='CA:FE:BA:BE:DE:AD',
            anomaly_type='KARMA_ATTACK',
            severity='CRITICAL',
            details='Multiple SSID responses detected from single BSSID'
        )

        info = get_alert_info(alert.anomaly_type)
        assert info is not None
        assert 'title' in info

        formatted = format_alert_plain(alert)
        assert formatted['code'] == alert.anomaly_type
        assert formatted['title'] == info['title']

    def test_unknown_alert_handling(self):
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 16, 0, 0),
            bssid='12:34:56:78:9A:BC',
            anomaly_type='FUTURE_ATTACK_TYPE_NOT_YET_DEFINED',
            severity='UNKNOWN',
            details='Future attack details'
        )

        formatted = format_alert_plain(alert)

        assert formatted['title'] == _DEFAULT['title']
        assert formatted['icon'] == _DEFAULT['icon']
        assert formatted['code'] == alert.anomaly_type
        assert formatted['bssid'] == alert.bssid
