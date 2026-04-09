"""Tests for parsers/ie.py — IE iteration, SSID extraction, fingerprinting."""

import hashlib
import struct
import pytest
from unittest.mock import MagicMock

from parsers.ie import (
    iter_dot11_elts, get_ssid, ie_fingerprint_hash,
    extract_wps_uuid, ie_order_signature, beacon_element_hash,
)


# ── Helpers to build mock Dot11Elt chains ────────────────────────────────

def _make_elt(eid, info, payload=None):
    """Build a mock Dot11Elt with .ID, .info, .payload.getlayer()."""
    elt = MagicMock()
    elt.ID = eid
    elt.info = info
    if payload is None:
        elt.payload = MagicMock()
        elt.payload.getlayer = MagicMock(return_value=None)
    else:
        elt.payload = payload
    return elt


def _chain_elts(elts):
    """Link a list of mock Dot11Elts into a payload chain.

    Returns a mock packet whose getlayer returns the first matching element.
    """
    # Wire each elt's payload.getlayer to return the next matching elt
    for i in range(len(elts) - 1):
        next_elt = elts[i + 1]
        # Default: return next element regardless of ID filter
        def _make_getter(nxt):
            def getter(*args, **kwargs):
                eid_filter = kwargs.get("ID")
                if eid_filter is not None and nxt.ID != eid_filter:
                    # Walk forward to find next match
                    return None
                return nxt
            return getter
        elts[i].payload = MagicMock()
        elts[i].payload.getlayer = MagicMock(side_effect=_make_getter(next_elt))

    # Last element has no further payload
    if elts:
        elts[-1].payload = MagicMock()
        elts[-1].payload.getlayer = MagicMock(return_value=None)

    # Build packet mock
    pkt = MagicMock()

    def pkt_getlayer(*args, **kwargs):
        eid_filter = kwargs.get("ID")
        for e in elts:
            if eid_filter is not None and e.ID != eid_filter:
                continue
            return e
        return None

    pkt.getlayer = MagicMock(side_effect=pkt_getlayer)
    return pkt


def _empty_pkt():
    """Packet with no Dot11Elt layers."""
    pkt = MagicMock()
    pkt.getlayer = MagicMock(return_value=None)
    return pkt


# ── iter_dot11_elts ──────────────────────────────────────────────────────

class TestIterDot11Elts:
    def test_yields_all_elements(self):
        elts = [_make_elt(0, b"test"), _make_elt(1, b"\x06"), _make_elt(48, b"\x01\x00")]
        pkt = _chain_elts(elts)
        result = list(iter_dot11_elts(pkt))
        assert len(result) == 3

    def test_empty_packet(self):
        pkt = _empty_pkt()
        assert list(iter_dot11_elts(pkt)) == []

    def test_max_iter_cap(self):
        # Build a chain of 5 elements but cap at 3
        elts = [_make_elt(i, b"x") for i in range(5)]
        pkt = _chain_elts(elts)
        result = list(iter_dot11_elts(pkt, max_iter=3))
        assert len(result) == 3

    def test_eid_filter(self):
        elts = [_make_elt(0, b"ssid"), _make_elt(221, b"vendor")]
        pkt = _chain_elts(elts)
        # When filtering by eid=221, getlayer with ID=221 should find the vendor IE
        result = list(iter_dot11_elts(pkt, eid=221))
        # At least one result expected
        assert len(result) >= 1
        assert result[0].ID == 221


# ── get_ssid ─────────────────────────────────────────────────────────────

class TestGetSsid:
    def test_normal_ssid(self):
        elt = _make_elt(0, b"MyNetwork")
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=elt)
        assert get_ssid(pkt) == "MyNetwork"

    def test_empty_ssid_returns_hidden(self):
        elt = _make_elt(0, b"")
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=elt)
        assert get_ssid(pkt) == "<HIDDEN>"

    def test_no_ssid_ie_returns_hidden(self):
        pkt = _empty_pkt()
        assert get_ssid(pkt) == "<HIDDEN>"

    def test_utf8_ssid(self):
        elt = _make_elt(0, "café".encode("utf-8"))
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=elt)
        assert get_ssid(pkt) == "café"

    def test_binary_ssid_with_replacement(self):
        elt = _make_elt(0, b"\xff\xfe\x80")
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=elt)
        result = get_ssid(pkt)
        assert isinstance(result, str)
        assert len(result) > 0  # should decode with replacement chars


# ── ie_fingerprint_hash ──────────────────────────────────────────────────

class TestIeFingerprintHash:
    def test_deterministic(self):
        elts = [_make_elt(0, b"test"), _make_elt(1, b"\x06")]
        pkt = _chain_elts(elts)
        h1 = ie_fingerprint_hash(pkt)
        # Rebuild the same chain
        elts2 = [_make_elt(0, b"test"), _make_elt(1, b"\x06")]
        pkt2 = _chain_elts(elts2)
        h2 = ie_fingerprint_hash(pkt2)
        assert h1 == h2

    def test_empty_packet_produces_hash(self):
        pkt = _empty_pkt()
        h = ie_fingerprint_hash(pkt)
        assert isinstance(h, int)

    def test_different_content_different_hash(self):
        pkt1 = _chain_elts([_make_elt(0, b"AAA")])
        pkt2 = _chain_elts([_make_elt(0, b"BBB")])
        assert ie_fingerprint_hash(pkt1) != ie_fingerprint_hash(pkt2)


# ── extract_wps_uuid ─────────────────────────────────────────────────────

class TestExtractWpsUuid:
    def test_no_vendor_ie_returns_none(self):
        pkt = _empty_pkt()
        assert extract_wps_uuid(pkt) is None

    def test_non_wps_vendor_ie_returns_none(self):
        # Vendor IE with non-WPS OUI
        elt = _make_elt(221, b"\x00\x50\xf2\x02some_data")
        pkt = _chain_elts([elt])
        assert extract_wps_uuid(pkt) is None

    def test_extracts_uuid_from_wps_ie(self):
        # Build a WPS IE with UUID-E attribute (type 0x1047, len 16)
        uuid_bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
        wps_oui = b"\x00\x50\xf2\x04"
        # TLV: type=0x1047, length=16, value=uuid_bytes
        tlv = struct.pack(">HH", 0x1047, 16) + uuid_bytes
        info = wps_oui + tlv
        elt = _make_elt(221, info)
        pkt = _chain_elts([elt])
        result = extract_wps_uuid(pkt)
        assert result == uuid_bytes

    def test_malformed_tlv_returns_none(self):
        # WPS OUI but truncated TLV
        wps_oui = b"\x00\x50\xf2\x04"
        info = wps_oui + b"\x10\x47"  # incomplete TLV header
        elt = _make_elt(221, info)
        pkt = _chain_elts([elt])
        assert extract_wps_uuid(pkt) is None

    def test_wps_ie_without_uuid_returns_none(self):
        # Valid WPS IE with a different attribute (not 0x1047)
        wps_oui = b"\x00\x50\xf2\x04"
        tlv = struct.pack(">HH", 0x1011, 4) + b"\x00\x00\x00\x00"
        info = wps_oui + tlv
        elt = _make_elt(221, info)
        pkt = _chain_elts([elt])
        assert extract_wps_uuid(pkt) is None


# ── ie_order_signature ───────────────────────────────────────────────────

class TestIeOrderSignature:
    def test_returns_tuple_of_ids(self):
        elts = [_make_elt(0, b""), _make_elt(1, b""), _make_elt(48, b""), _make_elt(221, b"")]
        pkt = _chain_elts(elts)
        sig = ie_order_signature(pkt)
        assert isinstance(sig, tuple)
        assert sig[0] == 0

    def test_empty_packet(self):
        pkt = _empty_pkt()
        assert ie_order_signature(pkt) == ()

    def test_preserves_duplicates(self):
        elts = [_make_elt(221, b"a"), _make_elt(221, b"b")]
        pkt = _chain_elts(elts)
        sig = ie_order_signature(pkt)
        assert sig.count(221) == 2


# ── beacon_element_hash ──────────────────────────────────────────────────

class TestBeaconElementHash:
    def test_empty_packet_returns_empty_string(self):
        pkt = _empty_pkt()
        assert beacon_element_hash(pkt) == ""

    def test_returns_hex_digest(self):
        elts = [_make_elt(0, b"TestNet"), _make_elt(1, b"\x82\x84\x8b\x96")]
        pkt = _chain_elts(elts)
        h = beacon_element_hash(pkt)
        assert isinstance(h, str)
        assert len(h) == 64  # SHA256 hex digest

    def test_deterministic(self):
        elts1 = [_make_elt(0, b"Net"), _make_elt(48, b"\x01\x00")]
        pkt1 = _chain_elts(elts1)
        elts2 = [_make_elt(0, b"Net"), _make_elt(48, b"\x01\x00")]
        pkt2 = _chain_elts(elts2)
        assert beacon_element_hash(pkt1) == beacon_element_hash(pkt2)

    def test_different_content_different_hash(self):
        pkt1 = _chain_elts([_make_elt(0, b"NetA")])
        pkt2 = _chain_elts([_make_elt(0, b"NetB")])
        assert beacon_element_hash(pkt1) != beacon_element_hash(pkt2)
