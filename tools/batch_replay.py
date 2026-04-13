#!/usr/bin/env python3
"""
Aegis-6 Batch PCAP Replay Tool
Replays a directory of .pcap files sequentially through packet_handler.
Reports alert counts per file and overall statistics.
"""

import os
import sys
import logging
import argparse
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from engine_init import init_database_and_oui, init_core_engines
from state import state

logger = logging.getLogger(__name__)


def _setup_logging():
    """Configure logging for batch replay."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def replay_pcap_file(filepath: str) -> dict:
    """
    Replay a single PCAP file through packet_handler.
    Returns dict with filename, packet_count, and alert_count.
    """
    from scapy.all import rdpcap
    from handlers.pipeline import packet_handler

    filename = os.path.basename(filepath)
    alerts_before = len(state.recent_alerts)

    try:
        packets = rdpcap(filepath)
        packet_count = len(packets)

        logger.info(f"Replaying {filename} ({packet_count} packets)...")

        for pkt in packets:
            try:
                packet_handler(pkt)
            except Exception as e:
                logger.debug(f"  Packet processing error in {filename}: {e}")

        alerts_after = len(state.recent_alerts)
        alert_count = alerts_after - alerts_before

        logger.info(f"  {filename}: {packet_count} packets → {alert_count} new alerts")

        return {
            "filename": filename,
            "path": filepath,
            "packet_count": packet_count,
            "alert_count": alert_count,
            "status": "ok",
        }

    except FileNotFoundError:
        logger.error(f"  PCAP not found: {filename}")
        return {
            "filename": filename,
            "path": filepath,
            "status": "not_found",
        }
    except Exception as e:
        logger.error(f"  Failed to replay {filename}: {e}")
        return {
            "filename": filename,
            "path": filepath,
            "status": "error",
            "error": str(e),
        }


def batch_replay(pcap_dir: str) -> None:
    """
    Replay all .pcap files in a directory sequentially.
    Prints summary statistics at the end.
    """
    pcap_path = Path(pcap_dir)

    if not pcap_path.exists():
        logger.error(f"Directory not found: {pcap_dir}")
        sys.exit(1)

    if not pcap_path.is_dir():
        logger.error(f"Not a directory: {pcap_dir}")
        sys.exit(1)

    # Find all .pcap files
    pcap_files = sorted(pcap_path.glob("**/*.pcap")) + sorted(pcap_path.glob("**/*.pcapng"))

    if not pcap_files:
        logger.warning(f"No .pcap or .pcapng files found in {pcap_dir}")
        return

    logger.info(f"Found {len(pcap_files)} PCAP file(s) to replay")
    logger.info("=" * 60)

    results = []
    total_packets = 0
    total_alerts = 0

    for pcap_file in pcap_files:
        result = replay_pcap_file(str(pcap_file))
        results.append(result)

        if result["status"] == "ok":
            total_packets += result["packet_count"]
            total_alerts += result["alert_count"]

    # Print summary
    logger.info("=" * 60)
    logger.info("BATCH REPLAY SUMMARY")
    logger.info("-" * 60)

    ok_count = sum(1 for r in results if r["status"] == "ok")
    error_count = sum(1 for r in results if r["status"] != "ok")

    logger.info(f"Files processed: {ok_count}/{len(pcap_files)}")
    if error_count > 0:
        logger.warning(f"Files with errors: {error_count}")

    logger.info(f"Total packets: {total_packets:,}")
    logger.info(f"Total alerts generated: {total_alerts}")

    if total_packets > 0:
        logger.info(f"Alert rate: {100.0 * total_alerts / total_packets:.2f}%")

    logger.info("=" * 60)


def main():
    """Parse arguments and run batch replay."""
    parser = argparse.ArgumentParser(
        description="Batch replay PCAP files through Aegis-6 packet handler"
    )
    parser.add_argument(
        "pcap_dir",
        help="Directory containing .pcap or .pcapng files",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Enable debug logging",
    )

    args = parser.parse_args()
    _setup_logging()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    logger.info("Aegis-6 Batch PCAP Replay Tool")
    logger.info("Initializing database and engines...")

    try:
        init_database_and_oui()
        init_core_engines()
    except Exception as e:
        logger.error(f"Failed to initialize: {e}")
        sys.exit(1)

    batch_replay(args.pcap_dir)


if __name__ == "__main__":
    main()
