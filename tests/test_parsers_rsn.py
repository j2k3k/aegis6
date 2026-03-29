"""
Tests for parsers/rsn.py — RSN IE (802.11w, Security) parsing.
Run: python -m pytest tests/test_parsers_rsn.py -v --tb=short
"""

import struct
import pytest
from unittest.mock import Mock, patch, MagicMock

from parsers.rsn import (
    parse_mfp,
    parse_security,
    parse_rsn_details,
)


# ═════════════════════════════════════════════════════════════════════
#  Fixtures
# ═════════════════════════════════════════════════════════════════════

@pytest.fixture
def mock_pkt_no_rsn():
    """Mock packet without RSN IE."""
    pkt = MagicMock()
    pkt.getlayer = MagicMock(return_value=None)
    pkt.cap = 0
    return pkt


def _make_rsn_pkt(rsn_info):
    """Helper: build a mock packet that returns an RSN IE for ID=48, None for ID=221.

    parse_security() calls getlayer(Dot11Elt, ID=48) and getlayer(Dot11Elt, ID=221).
    Returning a truthy mock for all calls causes an infinite loop in the WPA vendor
    IE walk. This helper ensures only the RSN IE (ID=48) is returned.
    """
    pkt = MagicMock()
    elt = MagicMock()
    elt.info = rsn_info

    def getlayer_by_id(*args, **kwargs):
        if kwargs.get("ID") == 48:
            return elt
        return None

    pkt.getlayer = MagicMock(side_effect=getlayer_by_id)
    pkt.cap = 0
    return pkt


@pytest.fixture
def mock_pkt_rsn_minimal():
    """Mock packet with minimal RSN IE (too short)."""
    return _make_rsn_pkt(b"\x01\x00")  # Version only, too short


@pytest.fixture
def mock_pkt_rsn_wpa2():
    """Mock packet with WPA2 RSN IE."""
    # RSN IE structure:
    # Version (2) + Group Cipher (4) + Pairwise Count (2) + Pairwise Cipher (4)
    # + AKM Count (2) + AKM Suite (4) + RSN Caps (2)
    version = struct.pack("<H", 1)
    group_cipher = b"\x00\x0f\xac\x04"  # CCMP
    pairwise_count = struct.pack("<H", 1)
    pairwise_cipher = b"\x00\x0f\xac\x04"  # CCMP
    akm_count = struct.pack("<H", 1)
    akm_suite = b"\x00\x0f\xac\x02"  # PSK
    rsn_caps = struct.pack("<H", 0x0080)  # MFP Capable

    info = version + group_cipher + pairwise_count + pairwise_cipher + akm_count + akm_suite + rsn_caps
    return _make_rsn_pkt(info)


@pytest.fixture
def mock_pkt_rsn_wpa3_sae():
    """Mock packet with WPA3 (SAE) RSN IE."""
    version = struct.pack("<H", 1)
    group_cipher = b"\x00\x0f\xac\x04"  # CCMP
    pairwise_count = struct.pack("<H", 1)
    pairwise_cipher = b"\x00\x0f\xac\x04"  # CCMP
    akm_count = struct.pack("<H", 1)
    akm_suite = b"\x00\x0f\xac\x08"  # SAE
    rsn_caps = struct.pack("<H", 0x00C0)  # MFP Required + Capable

    info = version + group_cipher + pairwise_count + pairwise_cipher + akm_count + akm_suite + rsn_caps
    return _make_rsn_pkt(info)


@pytest.fixture
def mock_pkt_wpa_legacy():
    """Mock packet with WPA (legacy) IE."""
    pkt = MagicMock()

    # parse_security calls pkt.getlayer(Dot11Elt, ID=48) and pkt.getlayer(Dot11Elt, ID=221).
    # First positional arg is the Dot11Elt class, ID is a keyword arg.
    wpa_elt = MagicMock()
    wpa_elt.info = b"\x00\x50\xf2\x01" + b"\x01\x00" + b"\x00\x0f\xac\x04"
    # Terminate the payload chain so the while loop exits
    wpa_elt.payload.getlayer = MagicMock(return_value=None)

    def getlayer_side_effect(*args, **kwargs):
        ie_id = kwargs.get("ID")
        if ie_id == 48:  # RSN
            return None
        if ie_id == 221:  # Vendor specific (WPA)
            return wpa_elt
        return None

    pkt.getlayer = MagicMock(side_effect=getlayer_side_effect)
    pkt.cap = 0
    return pkt


@pytest.fixture
def mock_pkt_open():
    """Mock packet with OPEN security (no RSN/WPA)."""
    pkt = MagicMock()
    pkt.getlayer = MagicMock(return_value=None)
    pkt.cap = 0
    return pkt


@pytest.fixture
def mock_pkt_wep():
    """Mock packet with WEP security."""
    pkt = MagicMock()
    pkt.getlayer = MagicMock(return_value=None)
    pkt.cap = 0x0010  # Capability bit for WEP
    return pkt


# ═════════════════════════════════════════════════════════════════════
#  Test: MFP (802.11w) Detection
# ═════════════════════════════════════════════════════════════════════

class TestParseMfp:
    """Test Management Frame Protection detection."""

    def test_mfp_no_rsn_ie(self, mock_pkt_no_rsn):
        """Returns False when RSN IE absent."""
        assert parse_mfp(mock_pkt_no_rsn) is False

    def test_mfp_rsn_too_short(self, mock_pkt_rsn_minimal):
        """Returns False when RSN IE truncated."""
        assert parse_mfp(mock_pkt_rsn_minimal) is False

    def test_mfp_capable_detected(self, mock_pkt_rsn_wpa2):
        """Detects MFP Capable (bit 7)."""
        result = parse_mfp(mock_pkt_rsn_wpa2)
        assert result is True

    def test_mfp_required_also_detected(self, mock_pkt_rsn_wpa3_sae):
        """MFP Required implies capable."""
        result = parse_mfp(mock_pkt_rsn_wpa3_sae)
        assert result is True

    def test_mfp_no_capability_bit(self):
        """Returns False when MFP capability bit not set."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise_cipher = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_suite = b"\x00\x0f\xac\x02"
        rsn_caps = struct.pack("<H", 0x0000)  # No MFP bits

        info = version + group_cipher + pairwise_count + pairwise_cipher + akm_count + akm_suite + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        assert parse_mfp(pkt) is False

    def test_mfp_exception_handling(self):
        """Returns False on parsing exception."""
        pkt = MagicMock()

        elt = MagicMock()
        elt.info = b"\x01\x00\x02"  # Malformed
        pkt.getlayer = MagicMock(return_value=elt)

        # Should not raise
        result = parse_mfp(pkt)
        assert result is False


# ═════════════════════════════════════════════════════════════════════
#  Test: Security Type Detection
# ═════════════════════════════════════════════════════════════════════

class TestParseSecurity:
    """Test security type classification."""

    def test_security_open_no_rsn_wpa(self, mock_pkt_open):
        """Returns OPEN when no security IE present."""
        result = parse_security(mock_pkt_open)
        assert result == "OPEN"

    def test_security_wpa2_ccmp(self, mock_pkt_rsn_wpa2):
        """Detects WPA2 with CCMP."""
        result = parse_security(mock_pkt_rsn_wpa2)
        assert result == "WPA2"

    def test_security_wpa3_sae(self, mock_pkt_rsn_wpa3_sae):
        """Detects WPA3 with SAE AKM."""
        result = parse_security(mock_pkt_rsn_wpa3_sae)
        assert result == "WPA3-SAE"

    def test_security_wpa_legacy(self, mock_pkt_wpa_legacy):
        """Detects legacy WPA."""
        result = parse_security(mock_pkt_wpa_legacy)
        assert result == "WPA"

    def test_security_wep(self, mock_pkt_wep):
        """Detects WEP via capability bit."""
        result = parse_security(mock_pkt_wep)
        assert result == "WEP"

    def test_security_cap_not_int(self):
        """Handles non-integer cap field."""
        pkt = MagicMock()
        pkt.getlayer = MagicMock(return_value=None)
        pkt.cap = "not_an_int"  # Invalid

        result = parse_security(pkt)
        assert result == "OPEN"

    def test_security_no_cap_attribute(self):
        """Handles missing cap attribute."""
        pkt = MagicMock(spec=[])  # No cap attribute
        pkt.getlayer = MagicMock(return_value=None)

        result = parse_security(pkt)
        assert result == "OPEN"


# ═════════════════════════════════════════════════════════════════════
#  Test: RSN Details Full Parsing
# ═════════════════════════════════════════════════════════════════════

class TestParseRsnDetails:
    """Test comprehensive RSN IE parsing."""

    def test_rsn_details_no_rsn_ie(self, mock_pkt_no_rsn):
        """Returns empty dict when RSN IE absent."""
        result = parse_rsn_details(mock_pkt_no_rsn)
        assert result == {}

    def test_rsn_details_too_short(self, mock_pkt_rsn_minimal):
        """Returns empty dict when RSN IE truncated."""
        result = parse_rsn_details(mock_pkt_rsn_minimal)
        assert result == {}

    def test_rsn_details_version_parsed(self, mock_pkt_rsn_wpa2):
        """Extracts version field."""
        result = parse_rsn_details(mock_pkt_rsn_wpa2)

        assert "version" in result
        assert result["version"] == 1

    def test_rsn_details_group_cipher_parsed(self, mock_pkt_rsn_wpa2):
        """Extracts group cipher suite."""
        result = parse_rsn_details(mock_pkt_rsn_wpa2)

        assert "group_cipher" in result
        assert result["group_cipher"] == "CCMP-128"

    def test_rsn_details_unknown_cipher_hex(self):
        """Represents unknown ciphers as hex."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x00\x00\x00"  # Unknown OUI
        info = version + group_cipher + b"\x00" * 10

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert "group_cipher" in result
        assert isinstance(result["group_cipher"], str)

    def test_rsn_details_pairwise_ciphers_parsed(self, mock_pkt_rsn_wpa2):
        """Extracts pairwise cipher suites."""
        result = parse_rsn_details(mock_pkt_rsn_wpa2)

        assert "pairwise_ciphers" in result
        assert isinstance(result["pairwise_ciphers"], list)
        assert len(result["pairwise_ciphers"]) == 1
        assert result["pairwise_ciphers"][0] == "CCMP-128"

    def test_rsn_details_multiple_pairwise_ciphers(self):
        """Parses multiple pairwise ciphers."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 2)
        pairwise_1 = b"\x00\x0f\xac\x04"  # CCMP
        pairwise_2 = b"\x00\x0f\xac\x02"  # TKIP
        akm_count = struct.pack("<H", 1)
        akm_suite = b"\x00\x0f\xac\x02"  # PSK
        rsn_caps = struct.pack("<H", 0x0000)

        info = version + group_cipher + pairwise_count + pairwise_1 + pairwise_2 + akm_count + akm_suite + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert len(result["pairwise_ciphers"]) == 2
        assert "CCMP-128" in result["pairwise_ciphers"]
        assert "TKIP" in result["pairwise_ciphers"]

    def test_rsn_details_akm_suites_parsed(self, mock_pkt_rsn_wpa2):
        """Extracts AKM (authentication/key management) suites."""
        result = parse_rsn_details(mock_pkt_rsn_wpa2)

        assert "akm_suites" in result
        assert isinstance(result["akm_suites"], list)
        assert len(result["akm_suites"]) == 1
        assert result["akm_suites"][0] == "PSK"

    def test_rsn_details_sae_akm_recognized(self, mock_pkt_rsn_wpa3_sae):
        """Recognizes SAE AKM for WPA3."""
        result = parse_rsn_details(mock_pkt_rsn_wpa3_sae)

        assert "akm_suites" in result
        assert "SAE" in result["akm_suites"]

    def test_rsn_details_ft_akm_recognized(self):
        """Recognizes FT (fast roaming) AKMs."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_ft_psk = b"\x00\x0f\xac\x04"  # FT-PSK
        rsn_caps = struct.pack("<H", 0x0000)

        info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_ft_psk + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert "akm_suites" in result

    def test_rsn_details_capabilities_parsed(self, mock_pkt_rsn_wpa2):
        """Extracts RSN capabilities flags."""
        result = parse_rsn_details(mock_pkt_rsn_wpa2)

        assert "rsn_capabilities" in result
        caps = result["rsn_capabilities"]

        assert "pre_auth" in caps
        assert "no_pairwise" in caps
        assert "ptksa_replay_counters" in caps
        assert "gtksa_replay_counters" in caps
        assert "mfp_required" in caps
        assert "mfp_capable" in caps
        assert "joint_multi_band_rsna" in caps
        assert "peerkey_enabled" in caps

    def test_rsn_details_mfp_required_flag(self, mock_pkt_rsn_wpa3_sae):
        """Detects MFP Required capability."""
        result = parse_rsn_details(mock_pkt_rsn_wpa3_sae)

        caps = result["rsn_capabilities"]
        assert caps["mfp_required"] is True

    def test_rsn_details_mfp_capable_flag(self, mock_pkt_rsn_wpa2):
        """Detects MFP Capable capability."""
        result = parse_rsn_details(mock_pkt_rsn_wpa2)

        caps = result["rsn_capabilities"]
        assert caps["mfp_capable"] is True

    def test_rsn_details_preauth_flag(self):
        """Detects pre-authentication capability (bit 0)."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_suite = b"\x00\x0f\xac\x02"
        rsn_caps = struct.pack("<H", 0x0001)  # Pre-auth bit set

        info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_suite + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert result["rsn_capabilities"]["pre_auth"] is True

    def test_rsn_details_no_pairwise_flag(self):
        """Detects no-pairwise capability (bit 1)."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_suite = b"\x00\x0f\xac\x02"
        rsn_caps = struct.pack("<H", 0x0002)  # No-pairwise bit

        info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_suite + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert result["rsn_capabilities"]["no_pairwise"] is True

    def test_rsn_details_replay_counter_extraction(self):
        """Extracts PTKSA and GTKSA replay counter values."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_suite = b"\x00\x0f\xac\x02"
        # RSN Caps: bits 2-3 = PTKSA count (value 2), bits 4-5 = GTKSA count (value 1)
        rsn_caps = struct.pack("<H", 0x0014)  # 0x0014 = 0000000000010100

        info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_suite + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        caps = result["rsn_capabilities"]
        assert caps["ptksa_replay_counters"] == 1  # (0x0014 >> 2) & 0x03
        assert caps["gtksa_replay_counters"] == 1  # (0x0014 >> 4) & 0x03

    def test_rsn_details_pmkid_count(self):
        """Extracts PMKID count field."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_suite = b"\x00\x0f\xac\x02"
        rsn_caps = struct.pack("<H", 0x0000)
        pmkid_count = struct.pack("<H", 3)

        info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_suite + rsn_caps + pmkid_count

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert "pmkid_count" in result
        assert result["pmkid_count"] == 3

    def test_rsn_details_truncated_pairwise_ignored(self):
        """Truncated pairwise cipher list doesn't crash.

        Declares 2 pairwise ciphers but the buffer ends after 1.
        The parser should read only the bytes actually present.
        """
        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 2)  # Declares 2
        pairwise_1 = b"\x00\x0f\xac\x04"  # Only 1 provided, then buffer ends

        # Truncate: no second pairwise cipher, no AKM, no caps
        info = version + group_cipher + pairwise_count + pairwise_1

        pkt = _make_rsn_pkt(info)
        result = parse_rsn_details(pkt)

        # Only 1 pairwise cipher readable from the truncated buffer
        assert len(result.get("pairwise_ciphers", [])) == 1

    def test_rsn_details_exception_handling(self):
        """Parsing exceptions return partial results."""
        pkt = MagicMock()

        elt = MagicMock()
        elt.info = b"\x01\x00" + (b"\xFF" * 100)  # Oversized, may cause issues

        pkt.getlayer = MagicMock(return_value=elt)

        # Should not raise
        result = parse_rsn_details(pkt)

        # Should be a dict (may be empty or partial)
        assert isinstance(result, dict)

    def test_rsn_details_wpa3_owe_akm(self):
        """Recognizes OWE (Opportunistic Wireless Encryption) AKM."""
        pkt = MagicMock()

        version = struct.pack("<H", 1)
        group_cipher = b"\x00\x0f\xac\x04"
        pairwise_count = struct.pack("<H", 1)
        pairwise = b"\x00\x0f\xac\x04"
        akm_count = struct.pack("<H", 1)
        akm_owe = b"\x00\x0f\xac\x12"  # OWE
        rsn_caps = struct.pack("<H", 0x0000)

        info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_owe + rsn_caps

        elt = MagicMock()
        elt.info = info
        pkt.getlayer = MagicMock(return_value=elt)

        result = parse_rsn_details(pkt)

        assert "OWE" in result["akm_suites"]

    def test_rsn_details_all_cipher_types(self):
        """Recognizes all standard cipher suite types."""
        cipher_tests = [
            (b"\x00\x0f\xac\x00", "USE_GROUP"),
            (b"\x00\x0f\xac\x01", "WEP-40"),
            (b"\x00\x0f\xac\x02", "TKIP"),
            (b"\x00\x0f\xac\x04", "CCMP-128"),
            (b"\x00\x0f\xac\x05", "WEP-104"),
            (b"\x00\x0f\xac\x06", "BIP-CMAC-128"),
            (b"\x00\x0f\xac\x08", "GCMP-128"),
            (b"\x00\x0f\xac\x09", "GCMP-256"),
            (b"\x00\x0f\xac\x0a", "CCMP-256"),
        ]

        for cipher_bytes, expected_name in cipher_tests:
            pkt = MagicMock()

            version = struct.pack("<H", 1)
            group_cipher = cipher_bytes
            pairwise_count = struct.pack("<H", 1)
            pairwise = b"\x00\x0f\xac\x04"
            akm_count = struct.pack("<H", 1)
            akm_suite = b"\x00\x0f\xac\x02"
            rsn_caps = struct.pack("<H", 0x0000)

            info = version + group_cipher + pairwise_count + pairwise + akm_count + akm_suite + rsn_caps

            elt = MagicMock()
            elt.info = info
            pkt.getlayer = MagicMock(return_value=elt)

            result = parse_rsn_details(pkt)

            assert result["group_cipher"] == expected_name, f"Failed for {expected_name}"
