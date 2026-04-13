import time
import pytest
from unittest.mock import MagicMock, patch

from state import state

try:
    from scapy.layers.dot11 import Dot11, Dot11ProbeReq, Dot11ProbeResp, Dot11Deauth
    import scapy.all as scapy
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


def _make_pkt_mock(layers=None, addr1=None, addr2=None, addr3=None, signal=-65, pkt_time=None):
    pkt = MagicMock()
    pkt.time = pkt_time or time.time()
    pkt.addr1 = addr1
    pkt.addr2 = addr2
    pkt.addr3 = addr3
    pkt.dBm_AntSignal = signal
    pkt.__len__ = MagicMock(return_value=200)
    pkt.haslayer = lambda layer_cls: (layers or set()) and layer_cls in layers
    return pkt


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestPacketHandlerBehavior:
    @pytest.mark.parametrize("pcap_active,should_write", [(True, True), (False, False)])
    def test_pcap_writer_behavior(self, pcap_active, should_write):
        from wifi_handler import packet_handler

        mock_writer = MagicMock()
        state.pcap_active = pcap_active
        state.pcap_writer = mock_writer

        pkt = _make_pkt_mock(layers=set())
        packet_handler(pkt)

        if should_write:
            mock_writer.write.assert_called_once_with(pkt)
        else:
            assert not mock_writer.write.called

    def test_exception_handling_graceful(self):
        from wifi_handler import packet_handler

        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=RuntimeError("boom"))
        pkt.time = time.time()
        state.pcap_active = False

        packet_handler(pkt)


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleDeauthBehavior:
    @patch("handlers.mgmt.execute_countermeasure")
    @patch("handlers.mgmt.get_gps", return_value={"lat": 0, "lon": 0})
    @pytest.mark.parametrize("flood_detected,expected_alert", [(True, True), (False, False)])
    def test_deauth_flood_alert(self, mock_gps, mock_cm, flood_detected, expected_alert):
        from wifi_handler import handle_deauth

        with patch("handlers.mgmt.check_deauth_flood", return_value=flood_detected):
            pkt = _make_pkt_mock(layers={Dot11Deauth}, addr2="AA:BB:CC:DD:EE:01", addr3="AA:BB:CC:DD:EE:01")
            handle_deauth(pkt)

        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        deauth_alerts = [a for a in alerts if a.anomaly_type == "DEAUTH_FLOOD"]

        if expected_alert:
            assert len(deauth_alerts) > 0
            assert deauth_alerts[0].severity == "CRITICAL"
        else:
            assert len(deauth_alerts) == 0


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleEapolBehavior:
    @pytest.mark.parametrize("pkt_count,expected_alert", [(12, True), (2, False)])
    def test_pmkid_threshold(self, pkt_count, expected_alert):
        from wifi_handler import handle_eapol

        bssid = "AA:BB:CC:DD:EE:99" if pkt_count == 12 else "AA:BB:CC:DD:EE:88"

        for i in range(pkt_count):
            pkt = MagicMock()
            pkt.haslayer = lambda cls: True
            pkt.addr3 = bssid
            pkt.addr2 = bssid
            pkt.time = time.time()
            handle_eapol(pkt)

        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        pmkid_alerts = [a for a in alerts if a.anomaly_type == "PMKID_HARVEST"]

        if expected_alert:
            assert len(pmkid_alerts) > 0
        else:
            assert len(pmkid_alerts) == 0


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleProbeRequestBehavior:
    @patch("handlers.common.get_gps", return_value={"lat": 37.0, "lon": -122.0})
    @patch("handlers.probe.get_vendor", return_value="Apple")
    @patch("handlers.probe._track_probe_device", return_value=(None, None))
    @patch("handlers.probe._run_probe_detections")
    def test_probe_request_signal_queue(self, mock_detect, mock_track, mock_vendor, mock_gps):
        from wifi_handler import handle_probe_request

        pkt = _make_pkt_mock(layers={Dot11ProbeReq}, addr2="AA:BB:CC:DD:EE:FF", signal=-60)
        handle_probe_request(pkt)

        assert not state.signal_queue.empty()
        record = state.signal_queue.get_nowait()
        assert record.anomaly_type == "PROBE_REQ"
        assert record.signal_dbm == -60

    @patch("handlers.common.get_gps", return_value={"lat": 0, "lon": 0})
    def test_probe_request_missing_client_mac(self, mock_gps):
        from wifi_handler import handle_probe_request

        pkt = _make_pkt_mock(layers={Dot11ProbeReq}, addr2=None)
        handle_probe_request(pkt)

        assert state.signal_queue.empty()


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleProbeResponseBehavior:
    @patch("handlers.probe.extract_mac_fingerprint")
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.get_ssid", return_value="TestNetwork")
    def test_probe_response_fingerprint(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_probe_response

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = [0x82, 0x84]
        mock_fp.return_value = mock_fp_obj

        pkt = _make_pkt_mock(layers={Dot11ProbeResp}, addr1="AA:BB:CC:DD:EE:FF", addr3="AA:BB:CC:DD:EE:FF", signal=-50)
        handle_probe_response(pkt)

        mock_fp.assert_called_once()
        mock_cluster.assert_called_once()

    def test_probe_response_missing_bssid(self):
        from wifi_handler import handle_probe_response

        pkt = _make_pkt_mock(layers={Dot11ProbeResp}, addr1="AA:BB:CC:DD:EE:FF", addr3=None)
        handle_probe_response(pkt)


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleAssociationBehavior:
    @patch("handlers.mgmt.extract_mac_fingerprint")
    @patch("handlers.mgmt.cluster_mac")
    @patch("handlers.mgmt.get_ssid", return_value="MyNetwork")
    def test_assoc_resp_basic(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_association

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = []
        mock_fp.return_value = mock_fp_obj

        client = "AA:BB:CC:DD:EE:FF"
        ap = "11:22:33:44:55:66"

        pkt = _make_pkt_mock(layers={Dot11}, addr1=client, addr2=ap, addr3=ap)
        handle_association(pkt)


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleDataFrameBehavior:
    @patch("handlers.data._resolve_data_frame_bssid")
    @patch("handlers.data._extract_ccmp_key_id", return_value=0)
    @patch("handlers.data.parse_radiotap_he", return_value=None)
    @patch("handlers.data.update_seq_tracker")
    @patch("handlers.data._track_data_device")
    def test_data_frame_tracking(self, mock_track, mock_seq, mock_he, mock_ccmp, mock_resolve):
        from wifi_handler import handle_data_frame

        mock_resolve.return_value = ("AA:BB:CC:DD:EE:FF", False, True, False, 0, "11:22:33:44:55:66", "99:88:77:66:55:44", "AA:BB:CC:DD:EE:FF")

        pkt = _make_pkt_mock(layers={Dot11}, addr1="99:88:77:66:55:44", addr2="11:22:33:44:55:66", addr3="AA:BB:CC:DD:EE:FF")
        handle_data_frame(pkt)

        mock_track.assert_called_once()

    @patch("handlers.data._resolve_data_frame_bssid")
    def test_data_frame_invalid_bssid(self, mock_resolve):
        from wifi_handler import handle_data_frame

        mock_resolve.return_value = (None, False, False, False, 0, None, None, None)
        pkt = _make_pkt_mock(layers={Dot11})
        handle_data_frame(pkt)


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleActionFrameBehavior:
    @patch("handlers.mgmt.airsnitch_throttled", return_value=False)
    def test_action_frame_basic(self, mock_throttle):
        from wifi_handler import handle_action_frame

        pkt = _make_pkt_mock(layers={Dot11}, addr1="AA:BB:CC:DD:EE:FF", addr2="AA:BB:CC:DD:EE:01")
        pkt.load = b'\x0d'
        handle_action_frame(pkt)


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleAuthBehavior:
    @patch("handlers.mgmt.TransmitEvent")
    def test_auth_frame_basic(self, mock_event):
        from wifi_handler import handle_auth

        pkt = _make_pkt_mock(layers={Dot11}, addr2="AA:BB:CC:DD:EE:FF", addr3="11:22:33:44:55:66", signal=-60)
        handle_auth(pkt)


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestHandleTriggerFrameBehavior:
    @patch("handlers.mgmt.parse_trigger_frame")
    @patch("handlers.mgmt.track_trigger_patterns")
    def test_trigger_frame_tracking(self, mock_track, mock_parse):
        from wifi_handler import handle_trigger_frame

        mock_parse.return_value = {"trigger_name": "BFRP", "user_count": 3}

        pkt = _make_pkt_mock(layers={Dot11}, addr2="AA:BB:CC:DD:EE:FF")
        handle_trigger_frame(pkt)

        mock_track.assert_called_once()


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestAirSnitchThrottling:
    def test_throttle_cache_logic(self):
        from handlers.pipeline import _airsnitch_throttled, _airsnitch_last_alert
        _airsnitch_last_alert.clear()

        now = time.time()
        assert _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now) is False
        assert _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now + 5) is True
        assert _airsnitch_throttled("port_steal", "AA:BB:CC:DD:EE:01", now) is False


@pytest.mark.skipif(not HAS_SCAPY, reason="scapy not installed")
class TestIgnoreAuthorizedFlag:
    def test_flag_control(self):
        from wifi_handler import set_ignore_authorized, get_ignore_authorized

        set_ignore_authorized(True)
        assert get_ignore_authorized() is True
        set_ignore_authorized(False)
        assert get_ignore_authorized() is False
