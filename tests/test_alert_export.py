"""
Unit tests for alert_export.py
Tests CSV/JSON export functionality with mocked database.
"""

import os
import json
import csv
import tempfile
import pytest
from datetime import datetime
from unittest.mock import patch, MagicMock

# Import the module to test
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alert_export import (
    export_alerts_csv,
    export_alerts_json,
    export_signals_csv,
    export_session_report,
)


class TestAlertExportCSV:
    """Tests for export_alerts_csv function."""

    def test_export_alerts_csv_with_data(self):
        """Test exporting alerts to CSV with sample data."""
        sample_alerts = [
            (datetime(2026, 3, 12, 10, 0, 0), 'AA:BB:CC:DD:EE:FF', 'probe_flood', 'HIGH', 'Excessive probes'),
            (datetime(2026, 3, 12, 10, 5, 0), 'BB:CC:DD:EE:FF:00', 'jamming', 'CRITICAL', 'Strong interference'),
            (datetime(2026, 3, 12, 10, 10, 0), 'CC:DD:EE:FF:00:11', 'deauth_attack', 'MEDIUM', 'Deauth frames detected'),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'alerts.csv')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = sample_alerts

                count = export_alerts_csv(output_path, hours=24)

                assert count == 3
                assert os.path.exists(output_path)

                # Verify CSV contents
                with open(output_path, 'r') as f:
                    reader = csv.reader(f)
                    rows = list(reader)

                # Check header
                assert rows[0] == ['timestamp', 'bssid', 'anomaly_type', 'severity', 'details']

                # Check data rows
                assert len(rows) == 4  # Header + 3 data rows
                assert rows[1][1] == 'AA:BB:CC:DD:EE:FF'
                assert rows[1][2] == 'probe_flood'
                assert rows[2][1] == 'BB:CC:DD:EE:FF:00'
                assert rows[3][3] == 'MEDIUM'

    def test_export_alerts_csv_no_data(self):
        """Test exporting alerts when no data exists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'alerts.csv')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = []

                count = export_alerts_csv(output_path, hours=24)

                assert count == 0
                # File should not be created when empty
                assert not os.path.exists(output_path)

    def test_export_alerts_csv_db_error(self):
        """Test error handling when database query fails."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'alerts.csv')

            with patch('alert_export.db_read') as mock_db:
                mock_db.side_effect = Exception("Database connection failed")

                count = export_alerts_csv(output_path, hours=24)

                assert count == 0


class TestAlertExportJSON:
    """Tests for export_alerts_json function."""

    def test_export_alerts_json_with_data(self):
        """Test exporting alerts to JSON with sample data."""
        sample_alerts = [
            (datetime(2026, 3, 12, 10, 0, 0), 'AA:BB:CC:DD:EE:FF', 'probe_flood', 'HIGH', 'Excessive probes'),
            (datetime(2026, 3, 12, 10, 5, 0), 'BB:CC:DD:EE:FF:00', 'jamming', 'CRITICAL', 'Strong interference'),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'alerts.json')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = sample_alerts

                count = export_alerts_json(output_path, hours=24)

                assert count == 2
                assert os.path.exists(output_path)

                # Verify JSON contents
                with open(output_path, 'r') as f:
                    data = json.load(f)

                assert len(data) == 2
                assert data[0]['bssid'] == 'AA:BB:CC:DD:EE:FF'
                assert data[0]['anomaly_type'] == 'probe_flood'
                assert data[0]['severity'] == 'HIGH'
                assert data[1]['bssid'] == 'BB:CC:DD:EE:FF:00'
                assert 'timestamp' in data[0]

    def test_export_alerts_json_no_data(self):
        """Test exporting alerts to JSON when no data exists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'alerts.json')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = []

                count = export_alerts_json(output_path, hours=24)

                assert count == 0
                assert not os.path.exists(output_path)


class TestSignalsExportCSV:
    """Tests for export_signals_csv function."""

    def test_export_signals_csv_with_data(self):
        """Test exporting signals to CSV with sample data."""
        sample_signals = [
            (
                datetime(2026, 3, 12, 10, 0, 0), 'AA:BB:CC:DD:EE:FF', 'MySSID', 'Vendor1',
                -45, 20.5, 2.1, 5.3, 'normal', 40.7128, -74.0060, 6,
                2437, 'beacon', True, 'WPA2', 'ap'
            ),
            (
                datetime(2026, 3, 12, 10, 5, 0), 'BB:CC:DD:EE:FF:00', 'OtherSSID', 'Vendor2',
                -65, 45.2, 1.5, 6.1, 'anomaly', 40.7128, -74.0060, 11,
                2462, 'data', False, 'OPEN', 'station'
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'signals.csv')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = sample_signals

                count = export_signals_csv(output_path, hours=24)

                assert count == 2
                assert os.path.exists(output_path)

                # Verify CSV contents
                with open(output_path, 'r') as f:
                    reader = csv.reader(f)
                    rows = list(reader)

                # Check header
                assert rows[0][0] == 'timestamp'
                assert 'ssid' in rows[0]
                assert 'signal_dbm' in rows[0]

                # Check data
                assert len(rows) == 3  # Header + 2 rows
                assert rows[1][1] == 'AA:BB:CC:DD:EE:FF'
                assert rows[1][2] == 'MySSID'

    def test_export_signals_csv_no_data(self):
        """Test exporting signals when no data exists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, 'signals.csv')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = []

                count = export_signals_csv(output_path, hours=24)

                assert count == 0
                assert not os.path.exists(output_path)


class TestSessionReport:
    """Tests for export_session_report function."""

    def test_export_session_report_full(self):
        """Test generating a complete session report."""
        sample_alerts = [
            (datetime(2026, 3, 12, 10, 0, 0), 'AA:BB:CC:DD:EE:FF', 'probe_flood', 'HIGH', 'Excessive probes'),
            (datetime(2026, 3, 12, 10, 5, 0), 'BB:CC:DD:EE:FF:00', 'probe_flood', 'HIGH', 'Excessive probes'),
            (datetime(2026, 3, 12, 10, 10, 0), 'CC:DD:EE:FF:00:11', 'jamming', 'CRITICAL', 'Strong interference'),
        ]

        sample_ble = [
            (
                datetime(2026, 3, 12, 10, 0, 0), 'AA:11:22:33:44:55', 'Device1', 'VendorBLE',
                -50, 40.7128, -74.0060, 0, 5.2
            ),
        ]

        anomaly_stats = [
            ('probe_flood', 2),
            ('jamming', 1),
        ]

        severity_stats = [
            ('HIGH', 2),
            ('CRITICAL', 1),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch('alert_export.db_read') as mock_db:
                # Use side_effect with call sequence
                mock_db.side_effect = [
                    sample_alerts,      # export_alerts_csv call
                    sample_alerts,      # export_signals_csv call (but will return alerts - OK for test)
                    sample_ble,         # export BLE devices
                    anomaly_stats,      # top anomaly types
                    severity_stats,     # top severity
                ]

                result = export_session_report(tmpdir)

                # Check result structure
                assert 'files' in result
                assert 'counts' in result
                assert 'summary' in result

                # Check files were created
                assert 'alerts' in result['files']
                assert 'signals' in result['files']
                assert 'ble_devices' in result['files']
                assert 'summary' in result['files']

                # Check all files exist
                for file_type, path in result['files'].items():
                    assert os.path.exists(path), f"{file_type} file not created: {path}"

                # Check counts
                assert result['counts']['alerts'] == 3
                assert result['counts']['signals'] == 3  # Due to mock
                assert result['counts']['ble_devices'] == 1

                # Check summary
                summary = result['summary']
                assert summary['total_alerts'] == 3
                assert summary['total_ble_devices'] == 1
                assert 'top_anomaly_types' in summary
                assert 'top_severity' in summary
                assert len(summary['top_anomaly_types']) > 0
                assert len(summary['top_severity']) > 0

    def test_export_session_report_empty(self):
        """Test session report with no data."""
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = []

                result = export_session_report(tmpdir)

                # Should still create summary
                assert 'summary' in result
                assert result['counts']['alerts'] == 0
                assert result['counts']['signals'] == 0
                assert result['counts']['ble_devices'] == 0

                # Summary file should exist
                assert os.path.exists(result['files']['summary'])

                with open(result['files']['summary'], 'r') as f:
                    summary = json.load(f)
                    assert summary['total_alerts'] == 0


class TestExportErrorHandling:
    """Tests for error handling across export functions."""

    def test_export_handles_missing_directory(self):
        """Test that export functions create directories if needed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nested_path = os.path.join(tmpdir, 'nonexistent', 'path', 'alerts.csv')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = [
                    (datetime(2026, 3, 12, 10, 0, 0), 'AA:BB:CC:DD:EE:FF', 'test', 'HIGH', 'Test'),
                ]

                count = export_alerts_csv(nested_path, hours=24)

                assert count == 1
                assert os.path.exists(nested_path)

    def test_export_timestamp_format(self):
        """Test that timestamps are properly formatted in exports."""
        sample_alerts = [
            (datetime(2026, 3, 12, 10, 30, 45), 'AA:BB:CC:DD:EE:FF', 'test', 'HIGH', 'Test alert'),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = os.path.join(tmpdir, 'alerts.json')

            with patch('alert_export.db_read') as mock_db:
                mock_db.return_value = sample_alerts

                export_alerts_json(json_path, hours=24)

                with open(json_path, 'r') as f:
                    data = json.load(f)

                # Timestamp should be a string, not a datetime object
                assert isinstance(data[0]['timestamp'], str)
                assert '2026-03-12' in data[0]['timestamp']
