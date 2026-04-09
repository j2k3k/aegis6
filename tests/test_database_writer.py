"""Tests for database/writer.py — action handlers and queue helpers."""

import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime

from database.writer import (
    _flush_signals, _flush_alerts, _note_exists,
    _handle_mission, _handle_countermeasure, _handle_chain,
    _handle_p2p, _handle_rule_hit, _handle_note_create,
    _handle_note_update, _handle_note_delete, _handle_note_restore,
    _handle_note_purge, _handle_identity_delete,
    _handle_retention_prune, _handle_clear_events,
    _handle_investigation_update, ACTION_HANDLERS,
    queue_track, queue_ble,
)


class TestFlushSignals:
    def test_empty_batch_no_op(self):
        mock_con = MagicMock()
        _flush_signals(mock_con, [])
        mock_con.executemany.assert_not_called()

    def test_flushes_batch(self):
        mock_con = MagicMock()
        sig = MagicMock()
        sig.timestamp = 1000.0
        sig.bssid = "aa:bb:cc:dd:ee:ff"
        sig.ssid = "Test"
        sig.vendor = "Intel"
        sig.signal_dbm = -65
        sig.dist_ft = 10.0
        sig.jitter_ms = 0.5
        sig.entropy = 0.1
        sig.anomaly_type = "BEACON"
        sig.lat = 37.0
        sig.lon = -122.0
        sig.channel = 6
        sig.frequency = 2437
        sig.frame_type = "BEACON"
        sig.he_capable = False
        sig.security = "WPA2"
        sig.device_type = "WIFI"
        sig.mfp_capable = False
        sig.is_randomized_mac = False
        _flush_signals(mock_con, [sig])
        mock_con.executemany.assert_called_once()


class TestFlushAlerts:
    def test_empty_batch_no_op(self):
        mock_con = MagicMock()
        _flush_alerts(mock_con, [])
        mock_con.executemany.assert_not_called()

    def test_flushes_alerts(self):
        mock_con = MagicMock()
        alert = MagicMock()
        alert.timestamp = 1000.0
        alert.bssid = "aa:bb:cc:dd:ee:ff"
        alert.anomaly_type = "EVIL_TWIN"
        alert.severity = "HIGH"
        alert.details = "test alert"
        _flush_alerts(mock_con, [alert])
        mock_con.executemany.assert_called_once()


class TestNoteExists:
    def test_exists(self):
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = (1,)
        assert _note_exists(mock_con, "abc123") is True

    def test_not_exists(self):
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = None
        assert _note_exists(mock_con, "xyz") is False


class TestActionHandlers:
    def test_mission_handler(self):
        mock_con = MagicMock()
        _handle_mission(mock_con, "test note")
        mock_con.execute.assert_called_once()

    def test_countermeasure_handler(self):
        mock_con = MagicMock()
        _handle_countermeasure(mock_con, {"bssid": "aa:bb:cc:dd:ee:ff", "action": "deauth", "packets": 10})
        mock_con.execute.assert_called_once()

    def test_chain_handler(self):
        mock_con = MagicMock()
        _handle_chain(mock_con, {
            "chain_type": "RELAY", "devices": "a,b", "correlation_score": 0.9, "details": "test"
        })
        mock_con.execute.assert_called_once()

    def test_p2p_handler(self):
        mock_con = MagicMock()
        _handle_p2p(mock_con, {
            "device_a": "a", "device_b": "b", "action_type": "PROBE", "duration_sec": 10.0
        })
        mock_con.execute.assert_called_once()

    def test_rule_hit_handler(self):
        mock_con = MagicMock()
        _handle_rule_hit(mock_con, {
            "rule_id": "r1", "rule_name": "test", "bssid": "a", "severity": "HIGH", "details": "x"
        })
        mock_con.execute.assert_called_once()

    def test_note_create(self):
        mock_con = MagicMock()
        _handle_note_create(mock_con, {
            "id": "n1", "operator": "op", "note": "hello", "mission": "m1"
        })
        mock_con.execute.assert_called_once()

    def test_note_update_nonexistent_skipped(self):
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = None
        _handle_note_update(mock_con, {"id": "n1", "note": "updated"})
        # Only the _note_exists check should fire
        assert mock_con.execute.call_count == 1

    def test_note_delete(self):
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = (1,)
        _handle_note_delete(mock_con, {"id": "n1"})
        assert mock_con.execute.call_count == 2  # exists check + update

    def test_note_restore(self):
        mock_con = MagicMock()
        mock_con.execute.return_value.fetchone.return_value = (1,)
        _handle_note_restore(mock_con, {"id": "n1"})
        assert mock_con.execute.call_count == 2

    def test_note_purge(self):
        mock_con = MagicMock()
        _handle_note_purge(mock_con, {"id": "n1"})
        mock_con.execute.assert_called_once()

    def test_identity_delete(self):
        mock_con = MagicMock()
        _handle_identity_delete(mock_con, {"identity_id": "id1"})
        mock_con.execute.assert_called_once()


class TestRetentionPrune:
    def test_prunes_tables(self):
        mock_con = MagicMock()
        with patch("database.writer._safe_table", side_effect=lambda x: x):
            _handle_retention_prune(mock_con, {"retention_hours": 12})
        assert mock_con.execute.call_count == 4  # signals, alerts, ble_devices, gps_track

    def test_minimum_one_hour(self):
        mock_con = MagicMock()
        with patch("database.writer._safe_table", side_effect=lambda x: x):
            _handle_retention_prune(mock_con, {"retention_hours": 0})
        # Should use max(1, 0) = 1 hour
        mock_con.execute.assert_called()


class TestInvestigationUpdate:
    def test_updates_whitelisted_fields(self):
        mock_con = MagicMock()
        _handle_investigation_update(mock_con, {
            "id": "inv1", "title": "Updated", "status": "closed",
        })
        call_args = mock_con.execute.call_args[0]
        assert "title" in call_args[0]
        assert "status" in call_args[0]

    def test_missing_id_skipped(self):
        mock_con = MagicMock()
        _handle_investigation_update(mock_con, {"title": "No ID"})
        mock_con.execute.assert_not_called()

    def test_no_valid_fields_skipped(self):
        mock_con = MagicMock()
        _handle_investigation_update(mock_con, {"id": "inv1", "bad_field": "x"})
        mock_con.execute.assert_not_called()


class TestClearEvents:
    @patch("database.writer.state")
    def test_clears_tables(self, mock_state):
        mock_state.recent_alerts = MagicMock()
        mock_state._alert_cooldowns = MagicMock()
        mock_con = MagicMock()
        with patch("database.writer._safe_table", side_effect=lambda x: x):
            _handle_clear_events(mock_con, {"tables": ["alerts", "signals"]})
        assert mock_con.execute.call_count == 2


class TestActionHandlersRegistry:
    def test_all_handlers_registered(self):
        expected = [
            "authorize", "unauthorize", "mission", "countermeasure", "cleanup",
            "chain", "p2p", "rule_hit", "track", "ble", "note_create",
            "note_update", "note_delete", "note_restore", "note_purge",
            "identity_save", "identity_delete", "retention_prune",
            "situation_upsert", "clear_events", "investigation_upsert",
            "investigation_update", "investigation_delete",
            "investigation_add_item", "investigation_remove_item",
            "investigation_log", "pcap_metadata", "audit_log",
        ]
        for key in expected:
            assert key in ACTION_HANDLERS, f"Missing handler: {key}"

    def test_all_handlers_callable(self):
        for key, handler in ACTION_HANDLERS.items():
            assert callable(handler), f"Handler {key} is not callable"


class TestQueueHelpers:
    @patch("database.writer.state")
    def test_queue_track(self, mock_state):
        mock_state.write_queue = MagicMock()
        tp = MagicMock()
        queue_track(tp)
        mock_state.write_queue.put.assert_called_once_with(("track", tp))

    @patch("database.writer.state")
    def test_queue_ble(self, mock_state):
        mock_state.write_queue = MagicMock()
        device = MagicMock()
        device.last_seen = 1000.0
        device.mac = "aa:bb:cc:dd:ee:ff"
        device.name = "Test"
        device.vendor = "Apple"
        device.rssi = -70
        device.adv_type = 0
        queue_ble(device, lat=37.0, lon=-122.0)
        args = mock_state.write_queue.put.call_args[0][0]
        assert args[0] == "ble"
        assert args[1]["mac"] == "aa:bb:cc:dd:ee:ff"
        assert args[1]["lat"] == 37.0
