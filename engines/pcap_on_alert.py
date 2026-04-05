"""
Aegis-6 PCAP-on-Alert — Capture packets around alert events.

Maintains a ring buffer of recent packets. When an alert fires,
dumps the last N seconds of packets for the target BSSID (plus a
short post-alert tail) to a timestamped pcap file.

Usage:
    from pcap_on_alert import AlertPcapCapture, alert_pcap

    # In packet_handler, feed every packet:
    alert_pcap.feed(pkt)

    # Register as alert callback in main.py:
    state._alert_callbacks.append(alert_pcap.on_alert)
"""

from __future__ import annotations

import os
import time
import logging
import threading
from collections import deque
from typing import Any, Optional

from config import CONFIG

logger = logging.getLogger(__name__)

# Defaults (overridable via CONFIG)
DEFAULT_RING_SIZE = 5000          # max packets in ring buffer
DEFAULT_PRE_ALERT_SEC = 10.0      # seconds before alert to capture
DEFAULT_POST_ALERT_SEC = 3.0      # seconds after alert to capture
DEFAULT_COOLDOWN_SEC = 30.0       # min gap between captures for same BSSID
DEFAULT_MAX_FILE_MB = 10          # max pcap file size


class AlertPcapCapture:
    """Ring-buffer based alert PCAP capture."""

    def __init__(self):
        ring_size = CONFIG.get("alert_pcap_ring_size", DEFAULT_RING_SIZE)
        self._ring: deque = deque(maxlen=ring_size)
        self._lock = threading.Lock()
        self._cooldowns: dict = {}  # bssid → last capture timestamp
        self._capture_tasks: deque = deque(maxlen=20)  # pending post-alert captures
        self._enabled = CONFIG.get("alert_pcap_enabled", False)
        self._captures_dir = CONFIG.get("alert_pcap_dir",
                                         os.path.join(CONFIG.get("pcap_dir", "captures"), "alerts"))

        # Stats
        self._total_fed = 0
        self._total_captures = 0

    @property
    def enabled(self) -> bool:  # type: ignore
        return self._enabled and CONFIG.get("alert_pcap_enabled", False)

    def feed(self, pkt: Any) -> None:
        """Feed a packet into the ring buffer. Called from packet_handler."""
        if not self.enabled:
            return
        try:
            ts = float(pkt.time)
        except (AttributeError, TypeError):
            ts = time.time()

        with self._lock:
            self._ring.append((ts, pkt))
            self._total_fed += 1

    def on_alert(self, anomaly_type: str, bssid: str, severity: str,
                 details: str = "") -> None:
        """
        Alert callback — triggers a PCAP dump for the given BSSID.
        Registered via state._alert_callbacks.
        """
        if not self.enabled:
            return
        if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
            return

        # Only capture for HIGH/CRITICAL
        if severity not in ("HIGH", "CRITICAL"):
            return

        now = time.time()
        cooldown = CONFIG.get("alert_pcap_cooldown", DEFAULT_COOLDOWN_SEC)

        with self._lock:
            last = self._cooldowns.get(bssid, 0)
            if now - last < cooldown:
                return
            self._cooldowns[bssid] = now

        # Schedule capture (pre-alert packets now, post-alert after delay)
        post_sec = CONFIG.get("alert_pcap_post_sec", DEFAULT_POST_ALERT_SEC)

        def _delayed_capture():
            time.sleep(post_sec)
            self._dump_packets(bssid, anomaly_type, now)

        t = threading.Thread(target=_delayed_capture, daemon=True,
                             name=f"pcap-alert-{bssid[:8]}")
        t.start()

    def _dump_packets(self, bssid: str, anomaly_type: str, alert_time: float) -> None:
        """Dump matching packets from ring buffer to a pcap file."""
        pre_sec = CONFIG.get("alert_pcap_pre_sec", DEFAULT_PRE_ALERT_SEC)
        post_sec = CONFIG.get("alert_pcap_post_sec", DEFAULT_POST_ALERT_SEC)

        start_time = alert_time - pre_sec
        end_time = alert_time + post_sec

        # Collect matching packets
        matching = []
        with self._lock:
            for ts, pkt in self._ring:
                if ts < start_time:
                    continue
                if ts > end_time:
                    break
                # Match packets involving this BSSID
                if self._pkt_matches_bssid(pkt, bssid):
                    matching.append(pkt)

        if not matching:
            logger.debug(f"Alert PCAP: no packets matched for {bssid}")
            return

        # Write to file
        os.makedirs(self._captures_dir, exist_ok=True)
        ts_str = time.strftime("%Y%m%d_%H%M%S", time.localtime(alert_time))
        safe_type = anomaly_type.replace("/", "_")[:30]
        safe_bssid = bssid.replace(":", "")[:12]
        filename = f"alert_{ts_str}_{safe_type}_{safe_bssid}.pcap"
        filepath = os.path.join(self._captures_dir, filename)

        try:
            from scapy.all import PcapWriter
            writer = PcapWriter(filepath, append=False, sync=True)
            for pkt in matching:
                writer.write(pkt)
            writer.close()

            self._total_captures += 1
            size_kb = os.path.getsize(filepath) / 1024
            logger.debug(f"Alert PCAP: {len(matching)} pkts → {filepath} ({size_kb:.1f} KB)")

            # Index the capture
            try:
                from engines.pcap_indexer import pcap_indexer
                bssids_in_capture = set()
                for p in matching:
                    for attr in ("addr1", "addr2", "addr3"):
                        a = getattr(p, attr, None)
                        if a and a.lower() != "ff:ff:ff:ff:ff:ff":
                            bssids_in_capture.add(a.lower())
                pcap_indexer.index_capture(
                    filepath=filepath,
                    capture_type="alert",
                    alert_type=anomaly_type,
                    bssid=bssid,
                    severity="HIGH",
                    packet_count=len(matching),
                    bssids=bssids_in_capture,
                    start_time=start_time,
                    end_time=end_time,
                )
            except Exception as idx_err:
                logger.debug(f"Alert PCAP index error: {idx_err}")

            # Enforce max file size
            max_mb = CONFIG.get("alert_pcap_max_mb", DEFAULT_MAX_FILE_MB)
            if size_kb > max_mb * 1024:
                os.remove(filepath)
                logger.warning(f"Alert PCAP too large ({size_kb:.0f}KB), removed: {filepath}")

        except ImportError:
            logger.warning("Alert PCAP: scapy not available for PcapWriter")
        except Exception as e:
            logger.error(f"Alert PCAP write error: {e}")

    @staticmethod
    def _pkt_matches_bssid(pkt: Any, bssid: str) -> bool:
        """Check if a packet involves the given BSSID (any address field)."""
        try:
            for attr in ("addr1", "addr2", "addr3"):
                addr = getattr(pkt, attr, None)
                if addr and addr.lower() == bssid.lower():
                    return True
        except Exception as e:
            logger.debug(f"Packet match check failed for {bssid}: {e}")
        return False

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "ring_size": len(self._ring),
                "ring_capacity": self._ring.maxlen,
                "total_fed": self._total_fed,
                "total_captures": self._total_captures,
                "cooldown_entries": len(self._cooldowns),
            }

    def clear_ring(self) -> None:
        """Clear the ring buffer (e.g. on shutdown)."""
        with self._lock:
            self._ring.clear()


# Module-level singleton
alert_pcap = AlertPcapCapture()
