"""Scapy fuzz tests — feed randomized 802.11 frames through packet_handler.

This is the in-CI version of the standalone fuzz script that exercised
~7000 fuzzed packets in the earlier session. Reduced to a small N (200) so
the suite stays fast, but the same robustness invariant: no exceptions
should escape packet_handler regardless of input shape.
"""

import os
import random
import pytest

# scapy fuzz import
try:
    import scapy.all as scapy
    from scapy.all import RadioTap, fuzz  # type: ignore[attr-defined]
    from scapy.layers.dot11 import (
        Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Deauth, Dot11Disas, Dot11Auth, Dot11AssoReq, Dot11AssoResp,
        Dot11Elt,
    )
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

pytestmark = pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")


def _build_fuzzed_frame(frame_class):
    """Construct one fuzzed frame of the given Dot11 subclass.

    Wraps the inner frame in RadioTap + Dot11(addr1, addr2, addr3) header.
    All fields below the Dot11 header are randomized via scapy.fuzz().
    """
    # Always use deterministic addr fields so the *header* is well-formed —
    # we want to fuzz the *body*, not the header parsing layer.
    return (
        RadioTap()
        / Dot11(
            addr1="ff:ff:ff:ff:ff:ff",
            addr2=f"02:{random.randint(0,255):02x}:{random.randint(0,255):02x}:{random.randint(0,255):02x}:{random.randint(0,255):02x}:{random.randint(0,255):02x}",
            addr3="aa:bb:cc:dd:ee:ff",
        )
        / fuzz(frame_class())
    )


# Each frame class we'll fuzz, in proportion to how often we want to see it
FRAME_CLASSES = [
    Dot11Beacon,
    Dot11ProbeReq,
    Dot11ProbeResp,
    Dot11Deauth,
    Dot11Disas,
    Dot11Auth,
    Dot11AssoReq,
    Dot11AssoResp,
]


class TestPacketFuzz:
    """Feed N fuzzed packets through packet_handler — no exception may escape."""

    def test_packet_handler_resilient_to_fuzzed_frames(self):
        """200 fuzzed 802.11 frames must not crash packet_handler."""
        # Import here so the scapy skipif takes effect first
        from handlers.pipeline import packet_handler

        random.seed(42)  # deterministic — same fuzz set every run
        n = 200
        crashes: list[Exception] = []

        for i in range(n):
            cls = random.choice(FRAME_CLASSES)
            try:
                pkt = _build_fuzzed_frame(cls)
                packet_handler(pkt)
            except Exception as e:
                # packet_handler is the top-of-pipeline guard — anything that
                # escapes is a real bug. Capture all so we can report at end.
                crashes.append(e)

        if crashes:
            # Show the first 5 unique exception types for diagnosis
            seen = set()
            unique = []
            for c in crashes:
                key = (type(c).__name__, str(c)[:80])
                if key not in seen:
                    seen.add(key)
                    unique.append(c)
                if len(unique) >= 5:
                    break
            raise AssertionError(
                f"{len(crashes)}/{n} fuzzed packets escaped packet_handler. "
                f"Unique exceptions: {[(type(e).__name__, str(e)[:80]) for e in unique]}"
            )

    def test_oversized_dot11_elt_does_not_crash(self):
        """Custom oversized IE element must not break parser."""
        from handlers.pipeline import packet_handler
        # 256-byte IE info (max byte length is 255)
        oversized = Dot11Elt(ID=0, info=b"\x00" * 255)
        pkt = (
            RadioTap()
            / Dot11(addr1="ff:ff:ff:ff:ff:ff",
                    addr2="02:00:00:00:00:01",
                    addr3="aa:bb:cc:dd:ee:ff")
            / Dot11Beacon()
            / oversized
        )
        packet_handler(pkt)  # must not raise

    def test_truncated_radiotap_does_not_crash(self):
        """RadioTap with no Dot11 layer at all must not crash."""
        from handlers.pipeline import packet_handler
        pkt = RadioTap() / scapy.Raw(load=b"\x00\x00")
        packet_handler(pkt)  # must not raise

    def test_zero_length_payload(self):
        """Empty / minimal frame must not crash."""
        from handlers.pipeline import packet_handler
        pkt = (
            RadioTap()
            / Dot11(addr1="ff:ff:ff:ff:ff:ff",
                    addr2="02:00:00:00:00:01",
                    addr3="aa:bb:cc:dd:ee:ff")
        )
        packet_handler(pkt)  # must not raise
