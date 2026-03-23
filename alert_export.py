"""
Aegis-6 Alert and Signal Export
Export alerts, signals, and BLE devices to CSV/JSON formats.
"""

import os
import json
import csv
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any

from database import db_read
from config import CONFIG

logger = logging.getLogger("aegis6.alert_export")


def export_alerts_csv(output_path: str, hours: int = 24) -> int:
    """
    Export alerts from last N hours to CSV.

    Args:
        output_path: Path to write CSV file to
        hours: Number of hours to look back (default 24)

    Returns:
        Number of rows exported
    """
    try:
        query = """
            SELECT timestamp, bssid, anomaly_type, severity, details
            FROM alerts
            WHERE timestamp > now() - interval '1 hours' * $1
            ORDER BY timestamp DESC
        """
        rows = db_read(query, [int(hours)])

        if not rows:
            logger.info(f"No alerts found in last {hours} hours")
            return 0

        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['timestamp', 'bssid', 'anomaly_type', 'severity', 'details'])
            writer.writerows(rows)

        logger.info(f"Exported {len(rows)} alerts to {output_path}")
        return len(rows)

    except Exception as e:
        logger.error(f"Failed to export alerts to CSV: {e}")
        return 0


def export_alerts_json(output_path: str, hours: int = 24) -> int:
    """
    Export alerts from last N hours to JSON.

    Args:
        output_path: Path to write JSON file to
        hours: Number of hours to look back (default 24)

    Returns:
        Number of rows exported
    """
    try:
        query = """
            SELECT timestamp, bssid, anomaly_type, severity, details
            FROM alerts
            WHERE timestamp > now() - interval '1 hours' * $1
            ORDER BY timestamp DESC
        """
        rows = db_read(query, [int(hours)])

        if not rows:
            logger.info(f"No alerts found in last {hours} hours")
            return 0

        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        alerts = [
            {
                'timestamp': str(row[0]),
                'bssid': row[1],
                'anomaly_type': row[2],
                'severity': row[3],
                'details': row[4],
            }
            for row in rows
        ]

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(alerts, f, indent=2)

        logger.info(f"Exported {len(rows)} alerts to {output_path}")
        return len(rows)

    except Exception as e:
        logger.error(f"Failed to export alerts to JSON: {e}")
        return 0


def export_signals_csv(output_path: str, hours: int = 24) -> int:
    """
    Export signals from last N hours to CSV.

    Args:
        output_path: Path to write CSV file to
        hours: Number of hours to look back (default 24)

    Returns:
        Number of rows exported
    """
    try:
        query = """
            SELECT timestamp, bssid, ssid, vendor, signal_dbm, dist_ft,
                   jitter_ms, entropy, anomaly_type, lat, lon, channel,
                   frequency, frame_type, he_capable, security, device_type
            FROM signals
            WHERE timestamp > now() - interval '1 hours' * $1
            ORDER BY timestamp DESC
        """
        rows = db_read(query, [int(hours)])

        if not rows:
            logger.info(f"No signals found in last {hours} hours")
            return 0

        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                'timestamp', 'bssid', 'ssid', 'vendor', 'signal_dbm', 'dist_ft',
                'jitter_ms', 'entropy', 'anomaly_type', 'lat', 'lon', 'channel',
                'frequency', 'frame_type', 'he_capable', 'security', 'device_type'
            ])
            writer.writerows(rows)

        logger.info(f"Exported {len(rows)} signals to {output_path}")
        return len(rows)

    except Exception as e:
        logger.error(f"Failed to export signals to CSV: {e}")
        return 0


def _export_ble_devices(output_dir: str, result: Dict[str, Any]) -> None:
    """Export BLE devices to CSV."""
    try:
        ble_query = """
            SELECT timestamp, mac, name, vendor, rssi, lat, lon, adv_type, distance_m
            FROM ble_devices
            WHERE timestamp > now() - interval '24 hours'
            ORDER BY timestamp DESC
        """
        ble_rows = db_read(ble_query)
        ble_path = os.path.join(output_dir, 'ble_devices.csv')

        if ble_rows:
            with open(ble_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'timestamp', 'mac', 'name', 'vendor', 'rssi', 'lat', 'lon',
                    'adv_type', 'distance_m'
                ])
                writer.writerows(ble_rows)
            result['files']['ble_devices'] = ble_path
            result['counts']['ble_devices'] = len(ble_rows)
        else:
            result['counts']['ble_devices'] = 0
    except Exception as e:
        logger.error(f"Failed to export BLE devices: {e}")
        result['counts']['ble_devices'] = 0


def _collect_anomaly_stats(summary: Dict[str, Any]) -> None:
    """Collect top anomaly types from alerts."""
    try:
        anomaly_query = """
            SELECT anomaly_type, COUNT(*) as count
            FROM alerts
            WHERE timestamp > now() - interval '24 hours'
            GROUP BY anomaly_type
            ORDER BY count DESC
            LIMIT 10
        """
        anomaly_rows = db_read(anomaly_query)
        if anomaly_rows:
            summary['top_anomaly_types'] = {row[0]: row[1] for row in anomaly_rows}
    except Exception as e:
        logger.error(f"Failed to collect anomaly stats: {e}")


def _collect_severity_stats(summary: Dict[str, Any]) -> None:
    """Collect severity distribution from alerts."""
    try:
        severity_query = """
            SELECT severity, COUNT(*) as count
            FROM alerts
            WHERE timestamp > now() - interval '24 hours'
            GROUP BY severity
            ORDER BY count DESC
        """
        severity_rows = db_read(severity_query)
        if severity_rows:
            summary['top_severity'] = {row[0]: row[1] for row in severity_rows}
    except Exception as e:
        logger.error(f"Failed to collect severity stats: {e}")


def _build_summary(output_dir: str, result: Dict[str, Any],
                   timestamp: str) -> Dict[str, Any]:
    """Build and save summary statistics."""
    try:
        summary = {
            'timestamp': timestamp,
            'time_range_hours': 24,
            'total_alerts': result['counts'].get('alerts', 0),
            'total_signals': result['counts'].get('signals', 0),
            'total_ble_devices': result['counts'].get('ble_devices', 0),
            'top_anomaly_types': {},
            'top_severity': {},
        }

        _collect_anomaly_stats(summary)
        _collect_severity_stats(summary)

        result['summary'] = summary

        # Write summary to JSON
        summary_path = os.path.join(output_dir, 'summary.json')
        with open(summary_path, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)

        result['files']['summary'] = summary_path
        logger.info(f"Session report exported to {output_dir}")

        return summary
    except Exception as e:
        logger.error(f"Failed to generate summary: {e}")
        return {}


def _collect_report_data(output_dir: str, result: Dict[str, Any]) -> None:
    """Collect alerts, signals, and BLE data."""
    try:
        alerts_path = os.path.join(output_dir, 'alerts.csv')
        alert_count = export_alerts_csv(alerts_path, hours=24)
        result['files']['alerts'] = alerts_path
        result['counts']['alerts'] = alert_count
    except Exception as e:
        logger.error(f"Failed to export alerts: {e}")
        result['counts']['alerts'] = 0

    try:
        signals_path = os.path.join(output_dir, 'signals.csv')
        signal_count = export_signals_csv(signals_path, hours=24)
        result['files']['signals'] = signals_path
        result['counts']['signals'] = signal_count
    except Exception as e:
        logger.error(f"Failed to export signals: {e}")
        result['counts']['signals'] = 0

    _export_ble_devices(output_dir, result)


def export_session_report(output_dir: str) -> Dict[str, Any]:
    """
    Export a full session report with alerts, signals, BLE devices and summary.

    Creates:
        - alerts.csv: Alert records from last 24 hours
        - signals.csv: Signal records from last 24 hours
        - ble_devices.csv: BLE device records from last 24 hours
        - summary.json: Statistics and time range

    Args:
        output_dir: Directory to write report files to

    Returns:
        Dict with 'files', 'counts', and 'summary' keys
    """
    os.makedirs(output_dir, exist_ok=True)
    result = {
        'files': {},
        'counts': {},
        'summary': {}
    }

    timestamp = datetime.now().isoformat()

    _collect_report_data(output_dir, result)
    _build_summary(output_dir, result, timestamp)

    return result
