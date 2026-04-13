"""
PCAP metadata indexer — catalogs capture files with searchable metadata.

Indexes:
  - Alert-triggered captures (auto-indexed on creation)
  - Manual captures (indexed on start/stop)
  - Uploaded PCAPs (indexed on upload)
"""

from __future__ import annotations

import os
import time
import uuid
import logging
import threading
from datetime import datetime
from typing import Any

from config import CONFIG

logger = logging.getLogger(__name__)


class PcapIndexer:
    """Indexes PCAP files with searchable metadata."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def index_capture(self, filepath: str, capture_type: str = "manual",
                      alert_type: str = "", bssid: str = "", severity: str = "",
                      packet_count: int = 0, bssids: set | None = None,
                      ssids: set | None = None, channels: set | None = None,
                      frame_types: set | None = None,
                      start_time: float = 0, end_time: float = 0) -> str:
        """Index a PCAP capture file.

        Returns the metadata ID.
        """
        meta_id = str(uuid.uuid4())[:12]
        filename = os.path.basename(filepath)

        try:
            file_size = os.path.getsize(filepath) if os.path.exists(filepath) else 0
        except OSError:
            file_size = 0

        record = {
            "id": meta_id,
            "filename": filename,
            "filepath": filepath,
            "capture_type": capture_type,
            "trigger_alert_type": alert_type,
            "trigger_bssid": bssid,
            "trigger_severity": severity,
            "start_time": datetime.fromtimestamp(start_time) if start_time else datetime.now(),
            "end_time": datetime.fromtimestamp(end_time) if end_time else datetime.now(),
            "packet_count": packet_count,
            "file_size_bytes": file_size,
            "bssids_seen": ",".join(sorted(bssids or set())),
            "ssids_seen": ",".join(sorted(ssids or set())),
            "channels_seen": ",".join(str(c) for c in sorted(channels or set())),
            "frame_types": ",".join(sorted(frame_types or set())),
        }

        try:
            from state import state
            from database import get_read_connection
            state.write_queue.put(("pcap_metadata", record))
            logger.debug(f"PCAP indexed: {filename} ({capture_type}, {packet_count} pkts)")
        except Exception as e:
            logger.warning(f"PCAP indexing failed: {e}")

        return meta_id

    def search(self, bssid: str = "", ssid: str = "", alert_type: str = "",
               channel: int = 0, capture_type: str = "",
               start_after: float = 0, end_before: float = 0,
               limit: int = 50) -> list[dict]:
        """Search indexed PCAPs by metadata criteria."""
        try:
            from database import get_read_connection
            con = get_read_connection()

            conditions: list[str] = []
            params: list[Any] = []

            if bssid:
                conditions.append("bssids_seen LIKE ?")
                params.append(f"%{bssid}%")
            if ssid:
                conditions.append("ssids_seen LIKE ?")
                params.append(f"%{ssid}%")
            if alert_type:
                conditions.append("trigger_alert_type = ?")
                params.append(alert_type)
            if channel:
                # Use word-boundary matching to avoid partial hits (ch1 matching ch11)
                # channels_seen is comma-separated, so match exact value
                conditions.append(
                    "(channels_seen = ? OR channels_seen LIKE ? OR channels_seen LIKE ? OR channels_seen LIKE ?)"
                )
                ch_str = str(channel)
                params.extend([ch_str, f"{ch_str},%", f"%,{ch_str},%", f"%,{ch_str}"])
            if capture_type:
                conditions.append("capture_type = ?")
                params.append(capture_type)
            if start_after:
                conditions.append("start_time >= ?")
                params.append(datetime.fromtimestamp(start_after))
            if end_before:
                conditions.append("end_time <= ?")
                params.append(datetime.fromtimestamp(end_before))

            where = " AND ".join(conditions) if conditions else "1=1"
            query = f"SELECT * FROM pcap_metadata WHERE {where} ORDER BY created_at DESC LIMIT ?"
            params.append(limit)

            result = con.execute(query, params).fetchall()
            columns = [desc[0] for desc in con.description]
            return [dict(zip(columns, row)) for row in result]
        except Exception as e:
            logger.warning(f"PCAP search error: {e}")
            return []

    def get_stats(self) -> dict[str, int | float | dict]:
        """Get PCAP index statistics."""
        try:
            from database import get_read_connection
            con = get_read_connection()

            total_row = con.execute("SELECT COUNT(*) FROM pcap_metadata").fetchone()
            total = total_row[0] if total_row else 0
            by_type = con.execute(
                "SELECT capture_type, COUNT(*) FROM pcap_metadata GROUP BY capture_type"
            ).fetchall()
            size_row = con.execute(
                "SELECT COALESCE(SUM(file_size_bytes), 0) FROM pcap_metadata"
            ).fetchone()
            total_size = size_row[0] if size_row else 0

            return {
                "total_captures": total,
                "by_type": {row[0]: row[1] for row in by_type},
                "total_size_mb": round(total_size / (1024 * 1024), 2),
            }
        except Exception as e:
            logger.debug(f"PCAP stats error: {e}")
            return {"total_captures": 0, "by_type": {}, "total_size_mb": 0}


# Module-level singleton
pcap_indexer = PcapIndexer()
