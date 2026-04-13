"""Tests for parsers/rsn.py — RSN IE (802.11w, Security) parsing."""

import struct
import pytest
from unittest.mock import MagicMock

from parsers.rsn import (
    parse_mfp,
    parse_security,
    parse_rsn_details,
)


def _make_pkt(rsn_info=None, cap=0, wpa_info=None):
    """Build mock packet for RSN/WPA testing."""
    pkt = MagicMock()
    pkt.cap = cap

    def getlayer_by_id(*args, **kwargs):
        ie_id = kwargs.get("ID")
        if ie_id == 48 and rsn_info is not None:  # RSN
            elt = MagicMock()
            elt.info = rsn_info
            return elt
        if ie_id == 221 and wpa_info is not None:  # Vendor (WPA)
            elt = MagicMock()
            elt.info = wpa_info
            elt.payload.getlayer = MagicMock(return_value=None)
            return elt
        return None

    pkt.getlayer = MagicMock(side_effect=getlayer_by_id)
    return pkt


def _rsn(version=1, group=b"\x00\x0f\xac\x04", pairwise_suites=None, akm_suites=None, caps=0x0000, pmkid_count=None):
    """Build RSN IE info field."""
    if pairwise_suites is None:
        pairwise_suites = [b"\x00\x0f\xac\x04"]
    if akm_suites is None:
        akm_suites = [b"\x00\x0f\xac\x02"]

    info = struct.pack("<H", version) + group + struct.pack("<H", len(pairwise_suites))
    for p in pairwise_suites:
        info += p
    info += struct.pack("<H", len(akm_suites))
    for a in akm_suites:
        info += a
    info += struct.pack("<H", caps)
    if pmkid_count is not None:
        info += struct.pack("<H", pmkid_count)
    return info


# ═════════════════════════════════════════════════════════════════════
#  Test: MFP Detection
# ═════════════════════════════════════════════════════════════════════

class TestParseMfp:
    def test_no_rsn_ie(self):
        assert parse_mfp(_make_pkt()) is False

    def test_rsn_too_short(self):
        assert parse_mfp(_make_pkt(rsn_info=b"\x01\x00")) is False

    @pytest.mark.parametrize("caps,expected", [
        (0x0080, True),   # MFP Capable
        (0x00C0, True),   # MFP Required + Capable
        (0x0000, False),  # No MFP
    ])
    def test_mfp_capability_bits(self, caps, expected):
        pkt = _make_pkt(rsn_info=_rsn(caps=caps))
        assert parse_mfp(pkt) is expected

    def test_exception_handling(self):
        pkt = _make_pkt(rsn_info=b"\x01\x00\x02")
        assert parse_mfp(pkt) is False


# ═════════════════════════════════════════════════════════════════════
#  Test: Security Type Detection
# ═════════════════════════════════════════════════════════════════════

class TestParseSecurity:
    @pytest.mark.parametrize("rsn_info,cap,expected", [
        (None, 0, "OPEN"),  # No security
        (_rsn(), 0, "WPA2"),  # RSN present
        (_rsn(akm_suites=[b"\x00\x0f\xac\x08"]), 0, "WPA3-SAE"),  # SAE
        (None, 0x0010, "WEP"),  # WEP bit
    ])
    def test_security_types(self, rsn_info, cap, expected):
        pkt = _make_pkt(rsn_info=rsn_info, cap=cap)
        assert parse_security(pkt) == expected

    def test_wpa_legacy(self):
        wpa_info = b"\x00\x50\xf2\x01" + b"\x01\x00" + b"\x00\x0f\xac\x04"
        pkt = _make_pkt(wpa_info=wpa_info)
        assert parse_security(pkt) == "WPA"

    @pytest.mark.parametrize("cap_val", ["not_an_int", None])
    def test_cap_invalid_types(self, cap_val):
        pkt = _make_pkt()
        pkt.cap = cap_val
        assert parse_security(pkt) == "OPEN"


# ═════════════════════════════════════════════════════════════════════
#  Test: RSN Details Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseRsnDetails:
    def test_no_rsn_ie(self):
        assert parse_rsn_details(_make_pkt()) == {}

    def test_rsn_too_short(self):
        assert parse_rsn_details(_make_pkt(rsn_info=b"\x01\x00")) == {}

    def test_version_parsed(self):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(version=1)))
        assert result["version"] == 1

    @pytest.mark.parametrize("cipher,expected", [
        (b"\x00\x0f\xac\x00", "USE_GROUP"),
        (b"\x00\x0f\xac\x01", "WEP-40"),
        (b"\x00\x0f\xac\x02", "TKIP"),
        (b"\x00\x0f\xac\x04", "CCMP-128"),
        (b"\x00\x0f\xac\x05", "WEP-104"),
        (b"\x00\x0f\xac\x06", "BIP-CMAC-128"),
        (b"\x00\x0f\xac\x08", "GCMP-128"),
        (b"\x00\x0f\xac\x09", "GCMP-256"),
        (b"\x00\x0f\xac\x0a", "CCMP-256"),
    ])
    def test_ciphers(self, cipher, expected):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(group=cipher)))
        assert result["group_cipher"] == expected

    def test_unknown_cipher_hex(self):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(group=b"\x00\x00\x00\x00")))
        assert "group_cipher" in result
        assert isinstance(result["group_cipher"], str)

    def test_pairwise_ciphers(self):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn()))
        assert result["pairwise_ciphers"] == ["CCMP-128"]

    def test_multiple_pairwise_ciphers(self):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(pairwise_suites=[
            b"\x00\x0f\xac\x04",  # CCMP
            b"\x00\x0f\xac\x02",  # TKIP
        ])))
        assert len(result["pairwise_ciphers"]) == 2
        assert "CCMP-128" in result["pairwise_ciphers"]
        assert "TKIP" in result["pairwise_ciphers"]

    @pytest.mark.parametrize("akm,expected", [
        ([b"\x00\x0f\xac\x02"], ["PSK"]),
        ([b"\x00\x0f\xac\x08"], ["SAE"]),
        ([b"\x00\x0f\xac\x12"], ["OWE"]),
        ([b"\x00\x0f\xac\x02", b"\x00\x0f\xac\x08"], ["PSK", "SAE"]),
    ])
    def test_akm_suites(self, akm, expected):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(akm_suites=akm)))
        assert result["akm_suites"] == expected

    def test_capabilities_present(self):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn()))
        caps = result["rsn_capabilities"]
        assert all(k in caps for k in [
            "pre_auth", "no_pairwise", "ptksa_replay_counters",
            "gtksa_replay_counters", "mfp_required", "mfp_capable",
            "joint_multi_band_rsna", "peerkey_enabled"
        ])

    @pytest.mark.parametrize("caps,pre_auth,no_pair,mfp_req,mfp_cap", [
        (0x0001, True, False, False, False),   # Pre-auth
        (0x0002, False, True, False, False),   # No-pairwise
        (0x0040, False, False, True, False),   # MFP Required
        (0x0080, False, False, False, True),   # MFP Capable
        (0x00C0, False, False, True, True),    # MFP Required + Capable
    ])
    def test_capability_bits(self, caps, pre_auth, no_pair, mfp_req, mfp_cap):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(caps=caps)))
        c = result["rsn_capabilities"]
        assert c["pre_auth"] is pre_auth
        assert c["no_pairwise"] is no_pair
        assert c["mfp_required"] is mfp_req
        assert c["mfp_capable"] is mfp_cap

    def test_replay_counters(self):
        # bits 2-3 = PTKSA, bits 4-5 = GTKSA
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(caps=0x0014)))
        c = result["rsn_capabilities"]
        assert c["ptksa_replay_counters"] == 1
        assert c["gtksa_replay_counters"] == 1

    def test_pmkid_count(self):
        result = parse_rsn_details(_make_pkt(rsn_info=_rsn(pmkid_count=3)))
        assert result["pmkid_count"] == 3

    def test_truncated_pairwise_ignored(self):
        # Declare 2 pairwise but only provide 1
        info = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 2) + b"\x00\x0f\xac\x04"
        result = parse_rsn_details(_make_pkt(rsn_info=info))
        assert len(result.get("pairwise_ciphers", [])) == 1

    def test_exception_handling(self):
        pkt = _make_pkt(rsn_info=b"\x01\x00" + (b"\xFF" * 100))
        result = parse_rsn_details(pkt)
        assert isinstance(result, dict)
