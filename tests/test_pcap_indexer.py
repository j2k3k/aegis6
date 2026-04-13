"""
Tests for engines/pcap_indexer.py — PCAP metadata indexer.

Tests cover:
- PcapIndexer initialization
- Capture indexing with metadata extraction
- Search by BSSID, SSID, alert type, channel, etc.
- Statistics generation
"""

import time
from unittest.mock import patch, MagicMock
import pytest

from engines.pcap_indexer import PcapIndexer


class TestPcapIndexerInitialization:
    """Test PcapIndexer initialization."""

    def test_pcap_indexer_init(self):
        """PcapIndexer should initialize with a lock."""
        indexer = PcapIndexer()
        assert indexer._lock is not None

    def test_pcap_indexer_has_methods(self):
        """PcapIndexer should have required methods."""
        indexer = PcapIndexer()
        assert hasattr(indexer, "index_capture")
        assert hasattr(indexer, "search")
        assert hasattr(indexer, "get_stats")
        assert callable(indexer.index_capture)
        assert callable(indexer.search)
        assert callable(indexer.get_stats)


class TestIndexCapture:
    """Test PCAP capture indexing."""

    def test_index_capture_returns_meta_id(self):
        """index_capture should return a metadata ID."""
        indexer = PcapIndexer()

        with patch('state.state'):
            result = indexer.index_capture("/tmp/test.pcap")

            assert isinstance(result, str)
            assert len(result) == 12  # UUID truncated to 12 chars

    def test_index_capture_creates_record(self):
        """index_capture should create and queue a record."""
        indexer = PcapIndexer()

        with patch('state.state') as mock_state:
            indexer.index_capture(
                "/tmp/test.pcap",
                capture_type="manual",
                packet_count=100
            )

            # Check that write_queue.put was called
            assert mock_state.write_queue.put.called
            call_args = mock_state.write_queue.put.call_args[0][0]
            assert call_args[0] == "pcap_metadata"
            record = call_args[1]
            assert record["filename"] == "test.pcap"
            assert record["capture_type"] == "manual"
            assert record["packet_count"] == 100

    def test_index_capture_with_alert_context(self):
        """index_capture should store alert context."""
        indexer = PcapIndexer()

        with patch('state.state') as mock_state:
            indexer.index_capture(
                "/tmp/test.pcap",
                alert_type="EVIL_TWIN",
                bssid="AA:BB:CC:DD:EE:FF",
                severity="CRITICAL"
            )

            record = mock_state.write_queue.put.call_args[0][0][1]
            assert record["trigger_alert_type"] == "EVIL_TWIN"
            assert record["trigger_bssid"] == "AA:BB:CC:DD:EE:FF"
            assert record["trigger_severity"] == "CRITICAL"

    def test_index_capture_with_metadata(self):
        """index_capture should store BSSID, SSID, channel, frame type metadata."""
        indexer = PcapIndexer()

        with patch('state.state') as mock_state:
            indexer.index_capture(
                "/tmp/test.pcap",
                bssids={"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"},
                ssids={"TestSSID", "AnotherSSID"},
                channels={1, 6, 11},
                frame_types={"beacon", "probe_resp"}
            )

            record = mock_state.write_queue.put.call_args[0][0][1]
            assert "AA:BB:CC:DD:EE:FF" in record["bssids_seen"]
            assert "11:22:33:44:55:66" in record["bssids_seen"]
            assert "TestSSID" in record["ssids_seen"]
            assert "1" in record["channels_seen"]
            assert "6" in record["channels_seen"]
            assert "11" in record["channels_seen"]
            assert "beacon" in record["frame_types"]

    def test_index_capture_with_time_range(self):
        """index_capture should store start and end times."""
        indexer = PcapIndexer()
        now = time.time()

        with patch('state.state') as mock_state:
            indexer.index_capture(
                "/tmp/test.pcap",
                start_time=now - 3600,
                end_time=now
            )

            record = mock_state.write_queue.put.call_args[0][0][1]
            assert record["start_time"] is not None
            assert record["end_time"] is not None

    def test_index_capture_handles_nonexistent_file(self):
        """index_capture should handle missing files gracefully."""
        indexer = PcapIndexer()

        with patch('state.state') as mock_state:
            indexer.index_capture("/nonexistent/path/file.pcap")

            # Should still create a record with file_size_bytes = 0
            record = mock_state.write_queue.put.call_args[0][0][1]
            assert record["file_size_bytes"] == 0


class TestSearchCaptures:
    """Test searching PCAP captures by metadata."""

    def test_search_by_bssid(self):
        """search() should filter by BSSID."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(bssid="AA:BB:CC:DD:EE:FF")

            call_args = mock_con.execute.call_args[0]
            assert "bssids_seen LIKE ?" in call_args[0]
            # BSSID is wrapped with wildcards in search
            assert "%AA:BB:CC:DD:EE:FF%" in call_args[1]

    def test_search_by_ssid(self):
        """search() should filter by SSID."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(ssid="TestSSID")

            call_args = mock_con.execute.call_args[0]
            assert "ssids_seen LIKE ?" in call_args[0]
            # SSID is wrapped with wildcards in search
            assert "%TestSSID%" in call_args[1]

    def test_search_by_alert_type(self):
        """search() should filter by alert type."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(alert_type="EVIL_TWIN")

            call_args = mock_con.execute.call_args[0]
            assert "trigger_alert_type = ?" in call_args[0]
            assert "EVIL_TWIN" in call_args[1]

    def test_search_by_channel(self):
        """search() should handle channel search with word boundaries."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(channel=1)

            call_args = mock_con.execute.call_args[0]
            # Should include word-boundary matching for channels
            assert "channels_seen" in call_args[0]
            assert "1" in call_args[1]

    def test_search_by_capture_type(self):
        """search() should filter by capture type."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(capture_type="manual")

            call_args = mock_con.execute.call_args[0]
            assert "capture_type = ?" in call_args[0]
            assert "manual" in call_args[1]

    def test_search_by_time_range(self):
        """search() should filter by time range."""
        indexer = PcapIndexer()
        now = time.time()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(start_after=now - 3600, end_before=now)

            call_args = mock_con.execute.call_args[0]
            assert "start_time >=" in call_args[0]
            assert "end_time <=" in call_args[0]

    def test_search_respects_limit(self):
        """search() should respect limit parameter."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(limit=20)

            call_args = mock_con.execute.call_args[0]
            assert 20 in call_args[1]

    def test_search_combines_multiple_filters(self):
        """search() should combine multiple filter conditions."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchall.return_value = []
            mock_con.description = []
            mock_db.return_value = mock_con

            indexer.search(
                bssid="AA:BB:CC:DD:EE:FF",
                alert_type="EVIL_TWIN",
                capture_type="manual"
            )

            query = mock_con.execute.call_args[0][0]
            assert "bssids_seen LIKE ?" in query
            assert "trigger_alert_type = ?" in query
            assert "capture_type = ?" in query
            assert " AND " in query


class TestStatistics:
    """Test statistics generation."""

    def test_get_stats_returns_dict(self):
        """get_stats() should return a dictionary."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            mock_con.execute.return_value.fetchone.side_effect = [
                (10,),  # total count
                1024 * 1024 * 100,  # total size in bytes
            ]
            mock_con.execute.return_value.fetchall.return_value = []
            mock_db.return_value = mock_con

            result = indexer.get_stats()

            assert isinstance(result, dict)
            assert "total_captures" in result
            assert "by_type" in result
            assert "total_size_mb" in result

    def test_get_stats_calculates_totals(self):
        """get_stats() should calculate totals correctly."""
        indexer = PcapIndexer()

        with patch('database.get_read_connection') as mock_db:
            mock_con = MagicMock()
            # Setup side effects for multiple execute calls:
            # First call: COUNT(*)
            # Second call: GROUP BY capture_type
            # Third call: SUM(file_size_bytes)
            mock_con.execute.return_value.fetchone.side_effect = [
                (10,),  # total count
                (1024 * 1024 * 100,),  # 100 MB total size
            ]
            mock_con.execute.return_value.fetchall.side_effect = [
                [("manual", 5), ("auto", 5)],  # by_type
            ]
            mock_db.return_value = mock_con

            result = indexer.get_stats()

            assert result["total_captures"] == 10
            assert result["total_size_mb"] == 100.0
            assert result["by_type"]["manual"] == 5
            assert result["by_type"]["auto"] == 5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
