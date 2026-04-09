"""
Aegis-6 PCAP Replay Engine — production replay of .pcap/.pcapng files
through the detection pipeline without requiring hardware.

Supports sequential queue replay: multiple PCAPs are played one after
another, with devices/alerts accumulating across files.

Adapted from tests/sim.py replay_pcap() but designed for:
  - Thread-safe start/stop via API
  - Progress reporting for the dashboard
  - SSE event emission so the UI updates in real time
  - Proper integration with state and config
"""

from __future__ import annotations

import os
import time
import logging
import threading
from typing import Any, Callable

from config import CONFIG
from state import state

logger = logging.getLogger("aegis6.pcap_replay")


class PcapReplayEngine:
    """Thread-safe PCAP replay engine with queue support and progress tracking."""

    def __init__(self):
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

        # Progress (read by status endpoint)
        self.running = False
        self.packets_replayed = 0
        self.total_packets = 0      # estimated from file, 0 if unknown
        self.current_pass = 0
        self.errors = 0
        self.pcap_path = ""
        self.start_time = 0.0
        self.finish_time = 0.0
        self.finished = False

        # Queue tracking
        self.queue: list[str] = []           # full list of paths in order
        self.queue_index = 0                 # which file we're currently on (0-based)
        self.queue_total = 0                 # len(queue)
        self.per_file_packets: list[int] = []  # packets replayed per file
        self.current_file_packets = 0        # packets in current file so far

    def start(self, pcap_path: str, speed: float = 0, loop: bool = False) -> tuple[bool, str]:  # type: ignore
        """Start replaying a single PCAP file. Backwards-compatible wrapper."""
        return self.start_queue([pcap_path], speed=speed, loop=loop)

    def start_queue(self, pcap_paths: list[str], speed: float = 0, loop: bool = False) -> tuple[bool, str]:  # type: ignore
        """Start replaying a queue of PCAP files sequentially. Returns (ok, message)."""
        with self._lock:
            if self.running:
                return False, "Replay already in progress"

            # Validate all files
            for p in pcap_paths:
                abs_p = os.path.abspath(p)
                if not os.path.exists(abs_p):
                    return False, f"PCAP file not found: {os.path.basename(p)}"
                try:
                    with open(abs_p, "rb") as f:
                        magic = f.read(4)
                    valid_magics = [b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\x0a\x0d\x0d\x0a"]
                    if magic not in valid_magics:
                        return False, f"Not a valid PCAP/PCAPNG: {os.path.basename(p)}"
                except Exception as e:
                    return False, f"Cannot read file {os.path.basename(p)}: {e}"

            self._stop_event.clear()
            self.running = True
            self.packets_replayed = 0
            self.total_packets = 0
            self.current_pass = 0
            self.errors = 0
            self.pcap_path = pcap_paths[0]
            self.start_time = time.time()
            self.finish_time = 0.0
            self.finished = False

            # Queue state
            self.queue = list(pcap_paths)
            self.queue_index = 0
            self.queue_total = len(pcap_paths)
            self.per_file_packets = []
            self.current_file_packets = 0

            self._thread = threading.Thread(
                target=self._replay_queue_loop,
                args=(pcap_paths, speed, loop),
                daemon=True,
                name="PcapReplay",
            )
            self._thread.start()
            names = [os.path.basename(p) for p in pcap_paths]
            logger.info(f"PCAP queue replay started: {names} (speed={'max' if speed == 0 else f'{speed}x'}, loop={loop})")
            return True, f"Replay started ({len(pcap_paths)} file{'s' if len(pcap_paths) != 1 else ''})"

    def stop(self) -> tuple[bool, str]:  # type: ignore
        """Stop the replay thread."""
        with self._lock:
            if not self.running:
                return False, "No replay in progress"
            self._stop_event.set()
        # Wait for thread to finish (with timeout)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        with self._lock:
            self.running = False
            self.finish_time = time.time()
        logger.info("PCAP replay stopped")
        return True, "Replay stopped"

    def get_status(self) -> dict[str, Any]:  # type: ignore
        """Return current replay status for the API (thread-safe snapshot)."""
        with self._lock:
            running = self.running
            finished = self.finished
            pcap_path = self.pcap_path
            packets = self.packets_replayed
            total = self.total_packets
            current_pass = self.current_pass
            errors = self.errors
            start = self.start_time
            finish = self.finish_time
            q_index = self.queue_index
            q_total = self.queue_total
            q_names = [os.path.basename(p) for p in self.queue]
            per_file = list(self.per_file_packets)
            cur_file_pkts = self.current_file_packets

        elapsed = 0.0
        if start > 0:
            end = finish if finish > 0 else time.time()
            elapsed = end - start
        pps = packets / elapsed if elapsed > 0 else 0

        return {
            "running": running,
            "finished": finished,
            "pcap_path": os.path.basename(pcap_path),
            "packets_replayed": packets,
            "total_packets": total,
            "current_pass": current_pass,
            "errors": errors,
            "elapsed_sec": round(elapsed, 1),
            "packets_per_sec": round(pps, 1),
            "start_time": start if start > 0 else None,
            "finish_time": finish if finish > 0 else None,
            # Queue info
            "queue_index": q_index,
            "queue_total": q_total,
            "queue_files": q_names,
            "per_file_packets": per_file + ([cur_file_pkts] if running else []),
        }

    def reset_state(self) -> None:  # type: ignore
        """Clear device/alert/detection state between replays so results
        from a previous PCAP don't bleed into the next one."""
        from state_domains import (
            _DeviceTracking, _AlertState, _DetectionState,
        )

        # Reset device tracking
        fresh_dev = _DeviceTracking()
        for attr in _DeviceTracking.__slots__:
            setattr(state, attr, getattr(fresh_dev, attr))

        # Reset alerts (preserve callbacks)
        callbacks = state._alert_callbacks  # __slots__ guaranteed
        fresh_alert = _AlertState()
        for attr in _AlertState.__slots__:
            setattr(state, attr, getattr(fresh_alert, attr))
        state._alert_callbacks = callbacks

        # Reset detection state
        fresh_det = _DetectionState()
        for attr in _DetectionState.__slots__:
            setattr(state, attr, getattr(fresh_det, attr))

        logger.info("Replay state reset complete")

    def _replay_single_file(self, pcap_path: str, speed: float, packet_handler: Callable[[Any], None], PcapReader: Any) -> int:  # type: ignore
        """Replay a single PCAP file. Returns packets_in_file count."""
        prev_time = None
        file_packets = 0
        total_count = 0

        with self._lock:
            self.pcap_path = pcap_path
            self.current_file_packets = 0

        reader = None
        try:
            reader = PcapReader(pcap_path)
            for pkt in reader:
                if self._stop_event.is_set() or state.shutdown.is_set():
                    break

                # Inter-packet timing
                if speed > 0 and prev_time is not None and hasattr(pkt, "time"):
                    delay = float(pkt.time - prev_time) / speed
                    if 0 < delay < 5.0:
                        if self._stop_event.wait(timeout=delay):
                            break
                prev_time = getattr(pkt, "time", None)

                try:
                    pkt_time = getattr(pkt, "time", 0)
                    if pkt_time:
                        state.replay_packet_time = float(pkt_time)
                    packet_handler(pkt)
                    with self._lock:
                        self.packets_replayed += 1
                        self.current_file_packets += 1
                        file_packets = self.current_file_packets
                        total_count = self.packets_replayed
                except Exception:
                    with self._lock:
                        self.errors += 1

                if total_count and total_count % 1000 == 0:
                    logger.info(f"  Replayed {total_count} packets total...")
        except Exception as e:
            logger.error(f"PCAP replay error on {os.path.basename(pcap_path)}: {e}")
            with self._lock:
                self.errors += 1
        finally:
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass  # best-effort cleanup

        return file_packets

    def _replay_queue_loop(self, pcap_paths: list[str], speed: float, loop: bool) -> None:  # type: ignore
        """Main replay loop — plays files sequentially in its own thread."""
        try:
            from scapy.all import PcapReader
        except ImportError:
            logger.error("scapy not installed — cannot replay PCAP")
            with self._lock:
                self.running = False
            return

        try:
            from wifi_handler import packet_handler
        except ImportError:
            logger.error("wifi_handler not available")
            with self._lock:
                self.running = False
            return

        # Clear previous replay state and initialize engines
        self.reset_state()
        from engine_init import init_replay_environment
        init_replay_environment()

        while not self._stop_event.is_set() and not state.shutdown.is_set():
            with self._lock:
                self.current_pass += 1

            for idx, pcap_path in enumerate(pcap_paths):
                if self._stop_event.is_set() or state.shutdown.is_set():
                    break

                with self._lock:
                    self.queue_index = idx

                logger.info(f"Replaying file {idx + 1}/{len(pcap_paths)}: {os.path.basename(pcap_path)}")
                file_pkts = self._replay_single_file(pcap_path, speed, packet_handler, PcapReader)

                with self._lock:
                    self.per_file_packets.append(file_pkts)

                logger.info(f"  File complete: {file_pkts} packets from {os.path.basename(pcap_path)}")

            if not loop:
                break

            # Throttle between loop passes to prevent tight-loop flooding on
            # small pcaps.  Use the stop_event so we can still cancel quickly.
            if self._stop_event.wait(timeout=1.0):
                break

        # Clear replay timestamp so background engines don't use stale time
        state.replay_packet_time = 0.0

        with self._lock:
            self.running = False
            self.finished = True
            self.finish_time = time.time()
            final_packets = self.packets_replayed
            final_errors = self.errors

        logger.info(
            f"Replay complete: {final_packets} packets across {len(pcap_paths)} file(s), "
            f"{final_errors} errors, "
            f"{len(state.device_history)} devices tracked"
        )


# Singleton instance
replay_engine = PcapReplayEngine()


def should_engines_run() -> bool:  # type: ignore
    """Check whether background analysis engines should keep evaluating.

    In live mode: always True.
    In PCAP mode: True only while replay is actively running.
    Background engines (rules, autoencoder, adversarial, clock_skew) call this
    at the top of their evaluation loops to avoid generating stale alerts from
    replay data after the replay finishes.
    """
    if CONFIG.get("ingest_mode") != "pcap":
        return True
    return replay_engine.running
