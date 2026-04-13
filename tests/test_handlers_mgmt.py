"""Tests for handlers.mgmt — deauth, EAPOL, action, association, auth, trigger."""

import time
import pytest
from types import SimpleNamespace
from contextlib import ExitStack
from unittest.mock import patch, MagicMock

from state import state
from models import DeviceState


pytest.importorskip("scapy")

from scapy.layers.dot11 import (
    Dot11, Dot11Deauth, Dot11Disas, Dot11AssoReq, Dot11AssoResp,
    Dot11ReassoReq, Dot11Auth,
)
from scapy.layers.eap import EAPOL


# ──────────────────────────────────────────────────────────────────
#  Helpers — MockPkt is a real class so __getitem__ dispatches correctly
# ──────────────────────────────────────────────────────────────────

class MockPkt:
    """A packet mock that supports both attribute access and pkt[LayerClass]."""

    def __init__(self, addr1="ff:ff:ff:ff:ff:ff", addr2="bb:bb:bb:bb:bb:bb",
                 addr3="aa:aa:aa:aa:aa:aa", subtype=12, reason=7, timestamp=None,
                 has_deauth=True, has_disas=False, has_dot11=True, has_eapol=False,
                 rssi=-55, load=None, length=100, eapol_layer=None):
        self.addr1 = addr1
        self.addr2 = addr2
        self.addr3 = addr3
        self.time = timestamp or time.time()
        self.subtype = subtype
        self.dBm_AntSignal = rssi
        self.reason = reason
        self.load = load or b""
        self._has_dot11 = has_dot11
        self._has_deauth = has_deauth
        self._has_disas = has_disas
        self._has_eapol = has_eapol
        self._length = length
        self._eapol_layer = eapol_layer

    def haslayer(self, cls):
        name = getattr(cls, "__name__", "")
        if name == "Dot11":
            return self._has_dot11
        if name == "Dot11Deauth":
            return self._has_deauth
        if name == "Dot11Disas":
            return self._has_disas
        if name == "EAPOL":
            return self._has_eapol
        return False

    def getlayer(self, cls, **kw):
        name = getattr(cls, "__name__", "")
        if name == "Dot11" and self._has_dot11:
            return SimpleNamespace(subtype=self.subtype, addr2=self.addr2)
        if name == "Dot11Deauth" and self._has_deauth:
            return SimpleNamespace(reason=self.reason)
        if name == "Dot11Disas" and self._has_disas:
            return SimpleNamespace(reason=self.reason)
        return None

    def __getitem__(self, cls):
        name = getattr(cls, "__name__", "")
        if name == "Dot11Deauth":
            return SimpleNamespace(reason=self.reason)
        if name == "Dot11Disas":
            return SimpleNamespace(reason=self.reason)
        if name == "Dot11" and self._has_dot11:
            return SimpleNamespace(subtype=self.subtype, addr2=self.addr2)
        if name == "EAPOL" and self._has_eapol:
            return self._eapol_layer
        raise KeyError(name)

    def __len__(self):
        return self._length


def _make_pkt(**kwargs):
    """Factory wrapper — kept for backward compat with tests written around it."""
    return MockPkt(**kwargs)


def _reset_state():
    with state.lock:
        state.deauth_source_tracker.clear()
        state.pmkid_attempts.clear()
        state.pmkid_sweep_tracker.clear()
        state.eapol_handshake_tracker.clear()
        state.eap_method_tracker.clear()
        state.chan_switch_tracker.clear()
        state.association_map.clear()
        state.assoc_flood_tracker.clear()
        state.reassoc_tracker.clear()
        state.auth_flood_tracker.clear()
        state.device_history.clear()
        state.hidden_ssid_map.clear()
        state.unassociated_data_devices.clear()
        state.data_only_devices.clear()


@pytest.fixture(autouse=True)
def clean_state():
    _reset_state()
    yield
    _reset_state()


# ──────────────────────────────────────────────────────────────────
#  handle_deauth
# ──────────────────────────────────────────────────────────────────

class TestHandleDeauth:
    def test_no_bssid_returns_early(self):
        from handlers.mgmt import handle_deauth
        pkt = MockPkt(addr3=None, addr2=None)
        handle_deauth(pkt)  # no crash

    def test_deauth_recorded_in_source_tracker(self):
        from handlers.mgmt import handle_deauth
        pkt = MockPkt(addr2="ee:ee:ee:ee:ee:01", addr3="aa:aa:aa:aa:aa:01")
        with ExitStack() as stack:
            stack.enter_context(patch("handlers.mgmt.check_deauth_flood", return_value=False))
            stack.enter_context(patch("handlers.mgmt.execute_countermeasure"))
            handle_deauth(pkt)
        assert "ee:ee:ee:ee:ee:01" in state.deauth_source_tracker

    def test_deauth_flood_emits_alert_and_countermeasure(self):
        from handlers.mgmt import handle_deauth
        pkt = MockPkt()

        with ExitStack() as stack:
            mock_exec = stack.enter_context(patch("handlers.mgmt.execute_countermeasure"))
            stack.enter_context(patch("handlers.mgmt.check_deauth_flood", return_value=True))
            handle_deauth(pkt)

        mock_exec.assert_called_once()
        assert mock_exec.call_args[0][1] == "DEAUTH_FLOOD"

    def test_roaming_suppresses_flood_alert(self):
        from handlers.mgmt import handle_deauth
        pkt = MockPkt()

        with ExitStack() as stack:
            mock_tracker = MagicMock()
            mock_tracker.observe_deauth = MagicMock(return_value=True)
            stack.enter_context(patch("analysis.roaming_tracker.roaming_tracker", mock_tracker))
            mock_exec = stack.enter_context(patch("handlers.mgmt.execute_countermeasure"))
            stack.enter_context(patch("handlers.mgmt.check_deauth_flood", return_value=True))
            handle_deauth(pkt)

        # countermeasure should NOT be called when roaming suppresses the alert
        mock_exec.assert_not_called()


# ──────────────────────────────────────────────────────────────────
#  _parse_eapol_key_info
# ──────────────────────────────────────────────────────────────────

class _Payload:
    """Minimal payload wrapper supporting bytes() and bool()."""
    def __init__(self, data):
        self._data = data
    def __bytes__(self):
        return self._data
    def __bool__(self):
        return bool(self._data)


class TestParseEapolKeyInfo:
    def _make_eapol_pkt(self, type_val=3, key_info=0x0080, payload_extra=b""):
        """Build a MockPkt with an EAPOL layer."""
        import struct as _s
        desc_type = b"\x02"  # one-byte key descriptor type
        key_info_bytes = _s.pack("!H", key_info)
        key_length = b"\x00\x10"
        replay_counter = b"\x00\x00\x00\x00\x00\x00\x00\x01"  # 8 bytes
        raw = desc_type + key_info_bytes + key_length + replay_counter + payload_extra
        eapol_layer = SimpleNamespace(type=type_val, payload=_Payload(raw))
        return MockPkt(has_eapol=True, eapol_layer=eapol_layer)

    def test_non_key_frame_returns_zeros(self):
        from handlers.mgmt import _parse_eapol_key_info
        pkt = self._make_eapol_pkt(type_val=0)
        msg, rc = _parse_eapol_key_info(pkt)
        assert msg == 0 and rc == 0

    def test_msg1_ack_no_mic(self):
        from handlers.mgmt import _parse_eapol_key_info
        # key_info: ACK=0x0080, MIC=0x0100 → MSG1 = ACK + no MIC
        pkt = self._make_eapol_pkt(type_val=3, key_info=0x0080)
        msg, rc = _parse_eapol_key_info(pkt)
        assert msg == 1
        assert rc == 1

    def test_msg3_ack_and_mic(self):
        from handlers.mgmt import _parse_eapol_key_info
        # ACK=0x0080, MIC=0x0100 → MSG3 = both
        pkt = self._make_eapol_pkt(type_val=3, key_info=0x0180)
        msg, rc = _parse_eapol_key_info(pkt)
        assert msg == 3

    def test_msg2_no_ack_mic_no_install(self):
        from handlers.mgmt import _parse_eapol_key_info
        # MIC set, no ACK, no install, nonce nonzero → MSG2
        nonce = b"\x01" * 32
        pkt = self._make_eapol_pkt(type_val=3, key_info=0x0100, payload_extra=nonce)
        msg, rc = _parse_eapol_key_info(pkt)
        assert msg == 2

    def test_msg4_zero_nonce(self):
        from handlers.mgmt import _parse_eapol_key_info
        # MIC only, no ACK, no install, nonce all-zero → MSG4
        nonce = b"\x00" * 32
        pkt = self._make_eapol_pkt(type_val=3, key_info=0x0100, payload_extra=nonce)
        msg, rc = _parse_eapol_key_info(pkt)
        assert msg == 4

    def test_truncated_payload_returns_zeros(self):
        from handlers.mgmt import _parse_eapol_key_info
        eapol_layer = SimpleNamespace(type=3, payload=_Payload(b"\x00\x00"))
        pkt = MockPkt(has_eapol=True, eapol_layer=eapol_layer)
        msg, rc = _parse_eapol_key_info(pkt)
        assert msg == 0 and rc == 0


# ──────────────────────────────────────────────────────────────────
#  handle_eapol
# ──────────────────────────────────────────────────────────────────

class TestHandleEapol:
    def test_no_eapol_returns_early(self):
        from handlers.mgmt import handle_eapol
        pkt = MockPkt(has_eapol=False)
        handle_eapol(pkt)  # no-op

    def test_no_bssid_returns_early(self):
        from handlers.mgmt import handle_eapol
        eapol_layer = SimpleNamespace(type=0, payload=_Payload(b""))
        pkt = MockPkt(addr2=None, addr3=None, has_eapol=True, eapol_layer=eapol_layer)
        handle_eapol(pkt)  # no crash

    def test_increments_pmkid_attempts(self):
        from handlers.mgmt import handle_eapol
        eapol_layer = SimpleNamespace(type=1, payload=_Payload(b""))
        pkt = MockPkt(addr3="aa:aa:aa:aa:aa:01", addr2="cc:cc:cc:cc:cc:01",
                     has_eapol=True, eapol_layer=eapol_layer)

        with patch("handlers.mgmt._parse_eapol_key_info", return_value=(0, 0)):
            handle_eapol(pkt)

        assert state.pmkid_attempts["aa:aa:aa:aa:aa:01"] == 1


# ──────────────────────────────────────────────────────────────────
#  handle_action_frame
# ──────────────────────────────────────────────────────────────────

class TestHandleActionFrame:
    def test_no_dot11_returns_early(self):
        from handlers.mgmt import handle_action_frame
        pkt = MockPkt(has_dot11=False)
        handle_action_frame(pkt)  # no-op

    def test_non_action_subtype_returns_early(self):
        from handlers.mgmt import handle_action_frame
        pkt = MockPkt(subtype=8)  # not 13
        handle_action_frame(pkt)  # no-op

    def test_csa_tracked(self):
        from handlers.mgmt import handle_action_frame
        pkt = MockPkt(subtype=13, addr1="aa:aa:aa:aa:aa:01",
                      addr2="bb:bb:bb:bb:bb:01",
                      load=bytes([0, 4, 0, 0]))  # category=0, action=4 (CSA)

        handle_action_frame(pkt)

        assert "bb:bb:bb:bb:bb:01" in state.chan_switch_tracker


# ──────────────────────────────────────────────────────────────────
#  handle_auth
# ──────────────────────────────────────────────────────────────────

class TestHandleAuth:
    def test_no_dot11_returns_early(self):
        from handlers.mgmt import handle_auth
        pkt = _make_pkt(has_dot11=False)
        handle_auth(pkt)  # no-op

    def test_no_src_returns_early(self):
        from handlers.mgmt import handle_auth
        pkt = _make_pkt(addr2=None)
        handle_auth(pkt)  # no-op

    def test_auth_tracked(self):
        from handlers.mgmt import handle_auth
        pkt = MockPkt(addr2="cc:cc:cc:cc:cc:01", addr3="aa:aa:aa:aa:aa:01")
        with patch("handlers.mgmt._pmkid_harvest_detector"):
            handle_auth(pkt)
        assert "aa:aa:aa:aa:aa:01" in state.auth_flood_tracker


# ──────────────────────────────────────────────────────────────────
#  handle_trigger_frame
# ──────────────────────────────────────────────────────────────────

class TestHandleTriggerFrame:
    def test_no_dot11_returns_early(self):
        from handlers.mgmt import handle_trigger_frame
        pkt = MockPkt(has_dot11=False)
        handle_trigger_frame(pkt)  # no-op

    def test_no_bssid_returns_early(self):
        from handlers.mgmt import handle_trigger_frame
        pkt = MockPkt(has_dot11=True, addr2=None)
        handle_trigger_frame(pkt)

    def test_trigger_frame_with_info(self):
        from handlers.mgmt import handle_trigger_frame
        pkt = MockPkt(has_dot11=True, addr2="aa:aa:aa:aa:aa:01")
        with ExitStack() as stack:
            stack.enter_context(patch("handlers.mgmt.parse_trigger_frame",
                                       return_value={"trigger_name": "basic",
                                                     "user_count": 4}))
            mock_track = stack.enter_context(patch("handlers.mgmt.track_trigger_patterns"))
            handle_trigger_frame(pkt)
            mock_track.assert_called_once()

    def test_no_trigger_info_returns(self):
        from handlers.mgmt import handle_trigger_frame
        pkt = MockPkt(has_dot11=True, addr2="aa")
        with patch("handlers.mgmt.parse_trigger_frame", return_value=None):
            handle_trigger_frame(pkt)


# ──────────────────────────────────────────────────────────────────
#  handle_association
# ──────────────────────────────────────────────────────────────────

class TestHandleAssociation:
    def test_no_dot11_returns_early(self):
        from handlers.mgmt import handle_association
        pkt = _make_pkt(has_dot11=False)
        handle_association(pkt)

    def test_invalid_subtype_returns(self):
        from handlers.mgmt import handle_association
        pkt = _make_pkt(subtype=8)  # not 0/1/2/3
        handle_association(pkt)  # no mutation

    def test_assoc_request_tracked(self):
        from handlers.mgmt import handle_association
        pkt = MockPkt(subtype=0, addr1="aa:aa:aa:aa:aa:01",
                      addr2="cc:cc:cc:cc:cc:01")
        with ExitStack() as stack:
            stack.enter_context(patch("handlers.mgmt.get_ssid", return_value="CorpNet"))
            stack.enter_context(patch("handlers.mgmt.extract_mac_fingerprint",
                                       return_value=MagicMock(supported_rates=(), he_capabilities=None)))
            stack.enter_context(patch("handlers.mgmt.cluster_mac"))
            stack.enter_context(patch("handlers.mgmt._pmkid_harvest_detector"))
            handle_association(pkt)

        # subtype 0 = assoc request; client = addr2, ap = addr1
        assert "aa:aa:aa:aa:aa:01" in state.assoc_flood_tracker

    def test_assoc_response_maps_client_to_ap(self):
        from handlers.mgmt import handle_association
        pkt = MockPkt(subtype=1, addr1="cc:cc:cc:cc:cc:02",
                      addr2="aa:aa:aa:aa:aa:02")
        with ExitStack() as stack:
            stack.enter_context(patch("handlers.mgmt.get_ssid", return_value="CorpNet"))
            stack.enter_context(patch("handlers.mgmt.extract_mac_fingerprint",
                                       return_value=MagicMock(supported_rates=(), he_capabilities=None)))
            stack.enter_context(patch("handlers.mgmt.cluster_mac"))
            handle_association(pkt)

        # subtype 1 = assoc response; client = addr1, ap = addr2
        assert state.association_map.get("cc:cc:cc:cc:cc:02") == "aa:aa:aa:aa:aa:02"
