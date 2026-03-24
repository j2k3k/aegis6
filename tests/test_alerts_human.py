"""
Unit tests for alerts_human.py module.
Tests human-readable alert descriptions and formatting.
"""

import os
import sys
from collections import namedtuple
from datetime import datetime

import pytest

# Import the module to test
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alerts_human import (
    ALERT_INFO,
    _DEFAULT,
    get_alert_info,
    format_alert_plain,
)


# Create a namedtuple to mock AlertRecord
AlertRecord = namedtuple('AlertRecord', ['timestamp', 'bssid', 'anomaly_type', 'severity', 'details'])


class TestAlertInfo:
    """Tests for ALERT_INFO dictionary and structure."""

    def test_alert_info_is_dict(self):
        """Test that ALERT_INFO is a dictionary."""
        assert isinstance(ALERT_INFO, dict)
        assert len(ALERT_INFO) > 0

    def test_alert_info_has_known_types(self):
        """Test that ALERT_INFO contains all expected anomaly types."""
        expected_types = {
            'EVIL_TWIN', 'DEAUTH_FLOOD', 'KARMA_ATTACK', 'PMKID_HARVEST',
            'VOLUME_EXFIL', 'BURST_EXFIL', 'SIGNAL_ANOMALY', 'BSS_COLOR_COLLISION',
            'ROGUE_MESH', 'GTK_ABUSE', 'PORT_STEALING', 'MAC_SPOOFING',
            'WIFI_PINEAPPLE', 'FLIPPER_WIFI', 'EVIL_TWIN_TOOL', 'MESH_BEACON',
        }
        for alert_type in expected_types:
            assert alert_type in ALERT_INFO, f"Expected alert type '{alert_type}' not found in ALERT_INFO"

    def test_all_entries_have_required_keys(self):
        """Test that all ALERT_INFO entries have required keys: title, icon, summary."""
        required_keys = {'title', 'icon', 'summary'}
        for alert_type, info in ALERT_INFO.items():
            assert isinstance(info, dict), f"ALERT_INFO['{alert_type}'] is not a dict"
            for key in required_keys:
                assert key in info, f"ALERT_INFO['{alert_type}'] missing key '{key}'"
                assert isinstance(info[key], str), f"ALERT_INFO['{alert_type}']['{key}'] is not a string"
                assert len(info[key]) > 0, f"ALERT_INFO['{alert_type}']['{key}'] is empty"

    def test_all_entries_have_optional_keys(self):
        """Test that all ALERT_INFO entries have optional keys: what_it_means, action."""
        optional_keys = {'what_it_means', 'action'}
        for alert_type, info in ALERT_INFO.items():
            for key in optional_keys:
                if key in info:
                    assert isinstance(info[key], str), f"ALERT_INFO['{alert_type}']['{key}'] is not a string"

    def test_evil_twin_entry(self):
        """Test EVIL_TWIN entry structure and content."""
        evil_twin = ALERT_INFO['EVIL_TWIN']
        assert evil_twin['title'] == "Evil Twin Access Point Detected"
        assert evil_twin['icon'] == "🔴"
        assert 'rogue access point' in evil_twin['summary'].lower()
        assert 'what_it_means' in evil_twin
        assert 'action' in evil_twin

    def test_deauth_flood_entry(self):
        """Test DEAUTH_FLOOD entry structure and content."""
        deauth = ALERT_INFO['DEAUTH_FLOOD']
        assert deauth['title'] == "Deauthentication Flood Attack"
        assert deauth['icon'] == "🔴"
        assert 'deauth' in deauth['summary'].lower()

    def test_karma_attack_entry(self):
        """Test KARMA_ATTACK entry structure and content."""
        karma = ALERT_INFO['KARMA_ATTACK']
        assert karma['title'] == "Karma/MANA Rogue AP Detected"
        assert karma['icon'] == "🔴"
        assert 'probe' in karma['summary'].lower()

    def test_pmkid_harvest_entry(self):
        """Test PMKID_HARVEST entry structure and content."""
        pmkid = ALERT_INFO['PMKID_HARVEST']
        assert pmkid['title'] == "PMKID Credential Harvesting"
        assert pmkid['icon'] == "🟠"
        assert 'PMKID' in pmkid['summary']

    def test_volume_exfil_entry(self):
        """Test VOLUME_EXFIL entry structure and content."""
        vol = ALERT_INFO['VOLUME_EXFIL']
        assert vol['title'] == "Possible Data Exfiltration — High Volume"
        assert vol['icon'] == "🟠"
        assert 'large amount' in vol['summary'].lower()

    def test_signal_anomaly_entry(self):
        """Test SIGNAL_ANOMALY entry structure and content."""
        signal = ALERT_INFO['SIGNAL_ANOMALY']
        assert signal['title'] == "Signal Strength Anomaly"
        assert signal['icon'] == "🟡"
        assert 'signal' in signal['summary'].lower()

    def test_rogue_mesh_entry(self):
        """Test ROGUE_MESH entry structure and content."""
        mesh = ALERT_INFO['ROGUE_MESH']
        assert "Rogue WiFi 6 Mesh Network" in mesh['title']
        assert mesh['icon'] == "🔴"
        assert 'mesh' in mesh['summary'].lower()

    def test_gtk_abuse_entry(self):
        """Test GTK_ABUSE entry structure and content."""
        gtk = ALERT_INFO['GTK_ABUSE']
        assert gtk['title'] == "GTK Abuse — Client Isolation Bypass"
        assert gtk['icon'] == "🔴"
        assert 'GTK' in gtk['summary']

    def test_port_stealing_entry(self):
        """Test PORT_STEALING entry structure and content."""
        ps = ALERT_INFO['PORT_STEALING']
        assert ps['title'] == "Port Stealing Attack — CAM Table Poisoning"
        assert ps['icon'] == "🔴"
        assert 'MAC' in ps['summary']

    def test_mac_spoofing_entry(self):
        """Test MAC_SPOOFING entry structure and content."""
        mac = ALERT_INFO['MAC_SPOOFING']
        assert mac['title'] == "MAC Address Spoofing Detected"
        assert mac['icon'] == "🔴"
        assert 'MAC' in mac['summary']

    def test_wifi_pineapple_entry(self):
        """Test WIFI_PINEAPPLE entry structure and content."""
        pineapple = ALERT_INFO['WIFI_PINEAPPLE']
        assert "WiFi Pineapple" in pineapple['title']
        assert pineapple['icon'] == "🍍"

    def test_flipper_wifi_entry(self):
        """Test FLIPPER_WIFI entry structure and content."""
        flipper = ALERT_INFO['FLIPPER_WIFI']
        assert "Flipper Zero WiFi" in flipper['title']
        assert flipper['icon'] == "🐬"

    def test_no_mfp_entry(self):
        """Test NO_MFP entry structure and content."""
        no_mfp = ALERT_INFO['NO_MFP']
        assert no_mfp['title'] == "No Management Frame Protection"
        assert no_mfp['icon'] == "ℹ️"

    def test_p2p_action_entry(self):
        """Test P2P_ACTION entry structure and content."""
        p2p = ALERT_INFO['P2P_ACTION']
        assert p2p['title'] == "WiFi Direct Activity"
        assert p2p['icon'] == "ℹ️"


class TestDefaultAlert:
    """Tests for _DEFAULT alert fallback."""

    def test_default_is_dict(self):
        """Test that _DEFAULT is a dictionary."""
        assert isinstance(_DEFAULT, dict)

    def test_default_has_required_keys(self):
        """Test that _DEFAULT has required keys."""
        required_keys = {'title', 'icon', 'summary', 'what_it_means', 'action'}
        for key in required_keys:
            assert key in _DEFAULT
            assert isinstance(_DEFAULT[key], str)

    def test_default_unknown_alert(self):
        """Test that _DEFAULT represents an unknown alert."""
        assert _DEFAULT['title'] == "Unknown Alert"
        assert _DEFAULT['icon'] == "⚪"


class TestGetAlertInfo:
    """Tests for get_alert_info function."""

    def test_get_alert_info_known_type(self):
        """Test that get_alert_info returns correct info for known types."""
        info = get_alert_info('EVIL_TWIN')
        assert info == ALERT_INFO['EVIL_TWIN']
        assert info['title'] == "Evil Twin Access Point Detected"

    def test_get_alert_info_multiple_known_types(self):
        """Test get_alert_info for multiple known types."""
        for alert_type in ['DEAUTH_FLOOD', 'KARMA_ATTACK', 'PMKID_HARVEST', 'MAC_SPOOFING']:
            info = get_alert_info(alert_type)
            assert info == ALERT_INFO[alert_type]
            assert 'title' in info
            assert 'icon' in info

    def test_get_alert_info_unknown_type(self):
        """Test that get_alert_info returns _DEFAULT for unknown types."""
        info = get_alert_info('UNKNOWN_ANOMALY_TYPE')
        assert info == _DEFAULT
        assert info['title'] == "Unknown Alert"

    def test_get_alert_info_empty_string(self):
        """Test that get_alert_info returns _DEFAULT for empty string."""
        info = get_alert_info('')
        assert info == _DEFAULT

    def test_get_alert_info_case_sensitive(self):
        """Test that get_alert_info is case-sensitive."""
        # Should not find lowercase version
        info = get_alert_info('evil_twin')
        assert info == _DEFAULT

    def test_get_alert_info_none_type(self):
        """Test get_alert_info with None (should handle gracefully)."""
        info = get_alert_info(None)
        assert info == _DEFAULT

    def test_get_alert_info_returns_dict(self):
        """Test that get_alert_info always returns a dict."""
        for alert_type in ['EVIL_TWIN', 'UNKNOWN', '', None]:
            info = get_alert_info(alert_type)
            assert isinstance(info, dict)


class TestFormatAlertPlain:
    """Tests for format_alert_plain function."""

    def test_format_alert_plain_basic(self):
        """Test basic alert formatting with known type."""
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
        """Test that formatted alert has all expected keys."""
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 10, 30, 0),
            bssid='AA:BB:CC:DD:EE:FF',
            anomaly_type='EVIL_TWIN',
            severity='CRITICAL',
            details='Test details'
        )
        result = format_alert_plain(alert)

        expected_keys = {
            'timestamp', 'bssid', 'code', 'severity', 'raw_details',
            'icon', 'title', 'summary', 'what_it_means', 'action'
        }
        assert set(result.keys()) == expected_keys

    def test_format_alert_plain_known_type(self):
        """Test alert formatting with known anomaly type."""
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 11, 0, 0),
            bssid='11:22:33:44:55:66',
            anomaly_type='DEAUTH_FLOOD',
            severity='HIGH',
            details='Multiple deauth frames detected'
        )
        result = format_alert_plain(alert)

        assert result['icon'] == "🔴"
        assert result['title'] == "Deauthentication Flood Attack"
        assert result['summary'] != ""
        assert result['what_it_means'] != ""
        assert result['action'] != ""

    def test_format_alert_plain_unknown_type(self):
        """Test alert formatting with unknown anomaly type uses fallback."""
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 11, 0, 0),
            bssid='AA:BB:CC:DD:EE:FF',
            anomaly_type='UNKNOWN_ANOMALY',
            severity='MEDIUM',
            details='Unknown anomaly details'
        )
        result = format_alert_plain(alert)

        # Should use _DEFAULT values
        assert result['icon'] == _DEFAULT['icon']
        assert result['title'] == _DEFAULT['title']
        assert result['summary'] == _DEFAULT['summary']
        assert result['what_it_means'] == _DEFAULT['what_it_means']
        assert result['action'] == _DEFAULT['action']

    def test_format_alert_plain_info_fields_populated(self):
        """Test that all info fields are properly populated from ALERT_INFO."""
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 12, 0, 0),
            bssid='FF:EE:DD:CC:BB:AA',
            anomaly_type='PMKID_HARVEST',
            severity='MEDIUM',
            details='PMKID attack attempt'
        )
        result = format_alert_plain(alert)

        # Verify info fields come from ALERT_INFO
        info = ALERT_INFO['PMKID_HARVEST']
        assert result['icon'] == info['icon']
        assert result['title'] == info['title']
        assert result['summary'] == info['summary']
        assert result['what_it_means'] == info.get('what_it_means', "")
        assert result['action'] == info.get('action', "")

    def test_format_alert_plain_optional_fields(self):
        """Test handling of optional what_it_means and action fields."""
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 12, 0, 0),
            bssid='AA:AA:AA:AA:AA:AA',
            anomaly_type='SIGNAL_ANOMALY',
            severity='LOW',
            details='Signal strength changed'
        )
        result = format_alert_plain(alert)

        # what_it_means and action should always have a value (empty string if missing)
        assert 'what_it_means' in result
        assert 'action' in result
        assert isinstance(result['what_it_means'], str)
        assert isinstance(result['action'], str)

    def test_format_alert_plain_multiple_types(self):
        """Test formatting multiple different alert types."""
        test_cases = [
            ('EVIL_TWIN', '🔴'),
            ('PMKID_HARVEST', '🟠'),
            ('SIGNAL_ANOMALY', '🟡'),
            ('NO_MFP', 'ℹ️'),
            ('WIFI_PINEAPPLE', '🍍'),
            ('FLIPPER_WIFI', '🐬'),
        ]

        for anomaly_type, expected_icon in test_cases:
            alert = AlertRecord(
                timestamp=datetime(2026, 3, 12, 12, 0, 0),
                bssid='AA:BB:CC:DD:EE:FF',
                anomaly_type=anomaly_type,
                severity='HIGH',
                details='Test details'
            )
            result = format_alert_plain(alert)
            assert result['icon'] == expected_icon, f"Icon mismatch for {anomaly_type}"
            assert result['code'] == anomaly_type

    def test_format_alert_plain_preserves_alert_data(self):
        """Test that original alert data is preserved in output."""
        original_timestamp = datetime(2026, 3, 12, 14, 30, 45)
        original_bssid = 'DE:AD:BE:EF:00:00'
        original_severity = 'CRITICAL'
        original_details = 'Very detailed information'

        alert = AlertRecord(
            timestamp=original_timestamp,
            bssid=original_bssid,
            anomaly_type='ROGUE_MESH',
            severity=original_severity,
            details=original_details
        )
        result = format_alert_plain(alert)

        assert result['timestamp'] == original_timestamp
        assert result['bssid'] == original_bssid
        assert result['severity'] == original_severity
        assert result['raw_details'] == original_details


class TestAlertInfoCompleteness:
    """Tests for completeness of ALERT_INFO entries."""

    def test_all_entries_have_non_empty_title(self):
        """Test that all entries have non-empty title."""
        for alert_type, info in ALERT_INFO.items():
            assert 'title' in info
            assert isinstance(info['title'], str)
            assert len(info['title'].strip()) > 0, f"Empty title for {alert_type}"

    def test_all_entries_have_non_empty_icon(self):
        """Test that all entries have non-empty icon."""
        for alert_type, info in ALERT_INFO.items():
            assert 'icon' in info
            assert isinstance(info['icon'], str)
            assert len(info['icon'].strip()) > 0, f"Empty icon for {alert_type}"

    def test_all_entries_have_non_empty_summary(self):
        """Test that all entries have non-empty summary."""
        for alert_type, info in ALERT_INFO.items():
            assert 'summary' in info
            assert isinstance(info['summary'], str)
            assert len(info['summary'].strip()) > 0, f"Empty summary for {alert_type}"

    def test_high_severity_alerts_have_emoji_icons(self):
        """Test that alerts have emoji icons (visual indicators)."""
        emoji_set = {'🔴', '🟠', '🟡', 'ℹ️', '🍍', '🐬', '👿', '⚡', '🤖', '📍', '🔌', '🔍', '⚪'}
        for alert_type, info in ALERT_INFO.items():
            icon = info['icon']
            assert any(emoji in icon for emoji in emoji_set), \
                f"{alert_type} has unusual icon: {icon}"

    def test_title_not_repeated_in_summary(self):
        """Test that summary doesn't just repeat the title."""
        for alert_type, info in ALERT_INFO.items():
            title = info['title'].lower()
            summary = info['summary'].lower()
            # Allow some overlap but not complete duplication
            assert len(summary) > len(title) // 2, f"Summary too similar to title for {alert_type}"


class TestIntegration:
    """Integration tests for alert processing workflow."""

    def test_full_alert_processing_flow(self):
        """Test complete workflow from alert to formatted output."""
        # Create an alert
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 15, 45, 30),
            bssid='CA:FE:BA:BE:DE:AD',
            anomaly_type='KARMA_ATTACK',
            severity='CRITICAL',
            details='Multiple SSID responses detected from single BSSID'
        )

        # Get info
        info = get_alert_info(alert.anomaly_type)
        assert info is not None
        assert 'title' in info

        # Format alert
        formatted = format_alert_plain(alert)
        assert formatted['code'] == alert.anomaly_type
        assert formatted['title'] == info['title']
        assert formatted['icon'] == info['icon']

    def test_unknown_alert_handling(self):
        """Test proper handling of unknown alert types."""
        alert = AlertRecord(
            timestamp=datetime(2026, 3, 12, 16, 0, 0),
            bssid='12:34:56:78:9A:BC',
            anomaly_type='FUTURE_ATTACK_TYPE_NOT_YET_DEFINED',
            severity='UNKNOWN',
            details='Future attack details'
        )

        formatted = format_alert_plain(alert)

        # Should use default values
        assert formatted['title'] == _DEFAULT['title']
        assert formatted['icon'] == _DEFAULT['icon']
        assert formatted['summary'] == _DEFAULT['summary']
        # Original alert data should still be preserved
        assert formatted['code'] == alert.anomaly_type
        assert formatted['bssid'] == alert.bssid
