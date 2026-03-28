"""
Tests for aegis6.wifi_handler — packet_handler() routing + handler functions.
Uses mocked scapy packets to test the dispatch logic without requiring
a real WiFi interface or monitor mode.
"""

import time
import unittest
from unittest.mock import MagicMock, patch, PropertyMock
from collections import deque

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from state import state
from models import DeviceState


# ── Scapy mock helpers ────────────────────────────────────────────

def _mock_layer(name):
    """Create a mock scapy layer class for haslayer() checks."""
    cls = type(name, (), {})
    return cls


# We need the actual layer classes for isinstance/haslayer checks
# Import them if available, otherwise create mocks
try:
    from scapy.layers.dot11 import (
        Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Deauth, Dot11Disas
    )
    import scapy.all as scapy
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


def _make_pkt(layers=None, addr1=None, addr2=None, addr3=None,
              signal=-65, pkt_time=None, pkt_type=0, subtype=0,
              fcfield=0, sc=0):
    """Build a mock packet with the given layers and addresses."""
    pkt = MagicMock()
    pkt.time = pkt_time or time.time()
    pkt.addr1 = addr1
    pkt.addr2 = addr2
    pkt.addr3 = addr3
    pkt.dBm_AntSignal = signal
    pkt.type = pkt_type
    pkt.subtype = subtype
    pkt.FCfield = fcfield
    pkt.SC = sc

    # Make len() work
    pkt.__len__ = MagicMock(return_value=200)

    # Configure haslayer to return True for specified layers
    if layers is None:
        layers = set()

    def has_layer(layer_cls):
        return layer_cls in layers

    pkt.haslayer = has_layer

    # __getitem__ for pkt[Dot11] etc.
    dot11_mock = MagicMock()
    dot11_mock.addr1 = addr1
    dot11_mock.addr2 = addr2
    dot11_mock.addr3 = addr3
    dot11_mock.FCfield = fcfield
    dot11_mock.SC = sc
    dot11_mock.type = pkt_type
    dot11_mock.subtype = subtype

    pkt.__getitem__ = MagicMock(return_value=dot11_mock)

    return pkt


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestPacketHandlerRouting(unittest.TestCase):
    """Test that packet_handler dispatches to correct sub-handlers."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.deauth_tracker.clear()
            state.pmkid_attempts.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
            state.pcap_active = False
            state.pcap_writer = None

    @patch("handlers.pipeline.handle_beacon")
    def test_beacon_routes_to_handle_beacon(self, mock_hb):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11Beacon})
        packet_handler(pkt)
        mock_hb.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_probe_request")
    def test_probe_req_routes(self, mock_hp):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11ProbeReq})
        packet_handler(pkt)
        mock_hp.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_probe_response")
    def test_probe_resp_routes(self, mock_hp):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11ProbeResp})
        packet_handler(pkt)
        mock_hp.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_deauth")
    def test_deauth_routes(self, mock_hd):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11Deauth})
        packet_handler(pkt)
        mock_hd.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_deauth")
    def test_disas_routes_to_deauth_handler(self, mock_hd):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11Disas})
        packet_handler(pkt)
        mock_hd.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_data_frame")
    def test_data_frame_routes(self, mock_hdf):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=2, subtype=0)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        # Need to handle the EAPOL check after data frame
        packet_handler(pkt)
        mock_hdf.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_association")
    def test_association_routes(self, mock_ha):
        from wifi_handler import packet_handler
        # subtype 0 = assoc request, type 0 = mgmt
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=0)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_ha.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_association")
    def test_reassociation_routes(self, mock_ha):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=2)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_ha.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_auth")
    def test_auth_routes(self, mock_ha):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=11)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_ha.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_action_frame")
    def test_action_frame_routes(self, mock_haf):
        from wifi_handler import packet_handler
        pkt = _make_pkt(layers={Dot11}, pkt_type=0, subtype=13)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_haf.assert_called_once_with(pkt)

    @patch("handlers.pipeline.handle_trigger_frame")
    def test_trigger_frame_routes(self, mock_htf):
        from wifi_handler import packet_handler
        # Control frame (type 1), subtype 2 = trigger
        pkt = _make_pkt(layers={Dot11}, pkt_type=1, subtype=2)
        pkt.haslayer = lambda cls: cls == Dot11 or False
        packet_handler(pkt)
        mock_htf.assert_called_once_with(pkt)

    def test_pcap_write_when_active(self):
        from wifi_handler import packet_handler
        mock_writer = MagicMock()
        state.pcap_active = True
        state.pcap_writer = mock_writer

        pkt = _make_pkt(layers=set())
        packet_handler(pkt)

        mock_writer.write.assert_called_once_with(pkt)
        state.pcap_active = False
        state.pcap_writer = None

    def test_no_pcap_write_when_inactive(self):
        from wifi_handler import packet_handler
        mock_writer = MagicMock()
        state.pcap_active = False
        state.pcap_writer = mock_writer

        pkt = _make_pkt(layers=set())
        packet_handler(pkt)

        mock_writer.write.assert_not_called()

    def test_exception_caught_gracefully(self):
        from wifi_handler import packet_handler
        # A packet that will raise in haslayer
        pkt = MagicMock()
        pkt.haslayer = MagicMock(side_effect=RuntimeError("boom"))
        pkt.time = time.time()
        state.pcap_active = False

        # Should not raise
        packet_handler(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleDeauth(unittest.TestCase):
    """Test deauth handling and flood detection."""

    def setUp(self):
        with state.lock:
            state.deauth_tracker.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        # Drain any leftover alerts
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()
        # Clear escalator state to prevent SUSTAINED_ATTACK meta-alerts
        try:
            from alert_escalation import alert_escalator
            alert_escalator.clear()
        except ImportError:
            pass

    @patch("handlers.mgmt.execute_countermeasure")
    @patch("handlers.mgmt.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.mgmt.check_deauth_flood")
    def test_deauth_flood_triggers_alert(self, mock_flood, mock_gps, mock_cm):
        from wifi_handler import handle_deauth
        mock_flood.return_value = True

        pkt = _make_pkt(
            layers={Dot11Deauth},
            addr2="AA:BB:CC:DD:EE:01",
            addr3="AA:BB:CC:DD:EE:01",
        )
        handle_deauth(pkt)

        # Drain queue and find the DEAUTH_FLOOD alert (escalator may add extras)
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        deauth_alerts = [a for a in alerts if a.anomaly_type == "DEAUTH_FLOOD"]
        self.assertGreater(len(deauth_alerts), 0)
        self.assertEqual(deauth_alerts[0].severity, "CRITICAL")
        mock_cm.assert_called_once()

    @patch("handlers.mgmt.get_gps", return_value={"lat": 0, "lon": 0})
    @patch("handlers.mgmt.check_deauth_flood")
    def test_deauth_no_flood_no_alert(self, mock_flood, mock_gps):
        from wifi_handler import handle_deauth
        mock_flood.return_value = False

        pkt = _make_pkt(
            layers={Dot11Deauth},
            addr2="AA:BB:CC:DD:EE:01",
            addr3="AA:BB:CC:DD:EE:01",
        )
        handle_deauth(pkt)

        # No DEAUTH_FLOOD alert should be queued (escalator meta-alerts ok to ignore)
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        deauth_alerts = [a for a in alerts if a.anomaly_type == "DEAUTH_FLOOD"]
        self.assertEqual(len(deauth_alerts), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleEapol(unittest.TestCase):
    """Test EAPOL/PMKID harvest detection."""

    def setUp(self):
        with state.lock:
            state.pmkid_attempts.clear()
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        # Drain alert queue
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

    def test_pmkid_harvest_after_threshold(self):
        from wifi_handler import handle_eapol

        bssid = "AA:BB:CC:DD:EE:99"
        # Real threshold is > 10 attempts (fires on 11th)
        for i in range(12):
            pkt = MagicMock()
            pkt.haslayer = lambda cls: True  # has EAPOL
            pkt.addr3 = bssid
            pkt.addr2 = bssid
            pkt.time = time.time()
            handle_eapol(pkt)

        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        pmkid_alerts = [a for a in alerts if a.anomaly_type == "PMKID_HARVEST"]
        self.assertGreater(len(pmkid_alerts), 0)

    def test_no_alert_under_threshold(self):
        from wifi_handler import handle_eapol

        bssid = "AA:BB:CC:DD:EE:88"
        for i in range(2):
            pkt = MagicMock()
            pkt.haslayer = lambda cls: True
            pkt.addr3 = bssid
            pkt.addr2 = bssid
            pkt.time = time.time()
            handle_eapol(pkt)

        # Only 2 attempts — no alert
        alerts = []
        while not state.alert_queue.empty():
            alerts.append(state.alert_queue.get_nowait())
        pmkid_alerts = [a for a in alerts if a.anomaly_type == "PMKID_HARVEST"]
        self.assertEqual(len(pmkid_alerts), 0)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestAirsnitchThrottling(unittest.TestCase):
    """Test the AirSnitch alert throttle mechanism."""

    def setUp(self):
        from handlers.pipeline import _airsnitch_last_alert
        _airsnitch_last_alert.clear()

    def test_first_alert_not_throttled(self):
        from handlers.pipeline import _airsnitch_throttled
        self.assertFalse(_airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", time.time()))

    def test_repeat_alert_throttled(self):
        from handlers.pipeline import _airsnitch_throttled
        now = time.time()
        _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now)
        self.assertTrue(_airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now + 5))

    def test_different_detector_not_throttled(self):
        from handlers.pipeline import _airsnitch_throttled
        now = time.time()
        _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now)
        self.assertFalse(_airsnitch_throttled("port_steal", "AA:BB:CC:DD:EE:01", now))

    def test_cooldown_expires(self):
        from handlers.pipeline import _airsnitch_throttled, _AIRSNITCH_ALERT_COOLDOWN
        now = time.time()
        _airsnitch_throttled("gtk_abuse", "AA:BB:CC:DD:EE:01", now)
        # After cooldown expires
        self.assertFalse(_airsnitch_throttled(
            "gtk_abuse", "AA:BB:CC:DD:EE:01",
            now + _AIRSNITCH_ALERT_COOLDOWN + 1
        ))


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestPruneAirsnitchCache(unittest.TestCase):
    def test_prunes_stale_entries(self):
        from handlers.pipeline import _airsnitch_last_alert, prune_airsnitch_throttle_cache, _AIRSNITCH_ALERT_COOLDOWN
        now = time.time()
        _airsnitch_last_alert.clear()
        _airsnitch_last_alert[("old", "AA:BB")] = now - _AIRSNITCH_ALERT_COOLDOWN * 20
        _airsnitch_last_alert[("new", "CC:DD")] = now

        prune_airsnitch_throttle_cache(now)

        self.assertNotIn(("old", "AA:BB"), _airsnitch_last_alert)
        self.assertIn(("new", "CC:DD"), _airsnitch_last_alert)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestIgnoreAuthorized(unittest.TestCase):
    def test_set_and_get(self):
        from wifi_handler import set_ignore_authorized, get_ignore_authorized
        set_ignore_authorized(True)
        self.assertTrue(get_ignore_authorized())
        set_ignore_authorized(False)
        self.assertFalse(get_ignore_authorized())


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleProbeResponse(unittest.TestCase):
    """Test probe response handler — SSID de-cloaking, fingerprinting."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.hidden_ssid_map.clear()
            state.probe_response_tracker.clear()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

    @patch("handlers.probe.extract_mac_fingerprint")
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.get_ssid", return_value="TestNetwork")
    def test_probe_response_basic(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_probe_response

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = [0x82, 0x84]
        mock_fp.return_value = mock_fp_obj

        pkt = _make_pkt(
            layers={Dot11ProbeResp},
            addr1="AA:BB:CC:DD:EE:FF",
            addr3="AA:BB:CC:DD:EE:FF",
            signal=-50
        )

        handle_probe_response(pkt)
        # Should extract fingerprint and call cluster_mac
        mock_fp.assert_called_once()
        mock_cluster.assert_called_once()

    @patch("handlers.probe.extract_mac_fingerprint")
    @patch("handlers.probe.get_ssid", return_value="<HIDDEN>")
    def test_probe_response_hidden_ssid(self, mock_ssid, mock_fp):
        from wifi_handler import handle_probe_response

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = []
        mock_fp.return_value = mock_fp_obj

        bssid = "AA:BB:CC:DD:EE:AA"
        pkt = _make_pkt(
            layers={Dot11ProbeResp},
            addr1="11:22:33:44:55:66",
            addr3=bssid,
        )

        handle_probe_response(pkt)
        # Should still process even with hidden SSID
        mock_fp.assert_called_once()

    @patch("handlers.probe.extract_mac_fingerprint")
    @patch("handlers.probe.cluster_mac")
    @patch("handlers.probe.get_ssid", return_value=None)
    def test_probe_response_no_ssid(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_probe_response

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = []
        mock_fp_obj.he_capabilities = None
        mock_fp.return_value = mock_fp_obj

        pkt = _make_pkt(
            layers={Dot11ProbeResp},
            addr1="AA:BB:CC:DD:EE:FF",
            addr3="AA:BB:CC:DD:EE:FF",
        )

        # Should not crash on None SSID
        handle_probe_response(pkt)

    def test_probe_response_no_bssid(self):
        from wifi_handler import handle_probe_response

        pkt = _make_pkt(
            layers={Dot11ProbeResp},
            addr1="AA:BB:CC:DD:EE:FF",
            addr3=None,  # Missing BSSID
        )

        # Should return early
        handle_probe_response(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleProbeRequest(unittest.TestCase):
    """Test probe request handler — device tracking, detection."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
        while not state.signal_queue.empty():
            state.signal_queue.get_nowait()

    @patch("handlers.probe.get_gps", return_value={"lat": 37.0, "lon": -122.0})
    @patch("handlers.probe.get_vendor", return_value="Apple")
    @patch("handlers.probe._track_probe_device", return_value=(None, None))
    @patch("handlers.probe._run_probe_detections")
    def test_probe_request_basic(self, mock_detect, mock_track, mock_vendor, mock_gps):
        from wifi_handler import handle_probe_request

        pkt = _make_pkt(
            layers={Dot11ProbeReq},
            addr2="AA:BB:CC:DD:EE:FF",
            signal=-60
        )

        handle_probe_request(pkt)

        # Should track device and run detections
        mock_track.assert_called_once()
        mock_detect.assert_called_once()

        # Signal record should be queued
        self.assertFalse(state.signal_queue.empty())
        record = state.signal_queue.get_nowait()
        self.assertEqual(record.anomaly_type, "PROBE_REQ")
        self.assertEqual(record.signal_dbm, -60)

    @patch("handlers.probe.get_gps", return_value={"lat": 0, "lon": 0})
    def test_probe_request_no_client_mac(self, mock_gps):
        from wifi_handler import handle_probe_request

        pkt = _make_pkt(
            layers={Dot11ProbeReq},
            addr2=None,  # Missing client MAC
        )

        # Should return early without processing
        handle_probe_request(pkt)
        self.assertTrue(state.signal_queue.empty())


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleActionFrame(unittest.TestCase):
    """Test action frame handler — mesh detection, P2P handling."""

    def setUp(self):
        with state.lock:
            state.recent_alerts.clear()
            state._alert_cooldowns.clear()
        while not state.alert_queue.empty():
            state.alert_queue.get_nowait()

    @patch("handlers.mgmt.airsnitch_throttled", return_value=False)
    @patch("handlers.mgmt.check_mesh_action_frame", return_value=None)
    def test_action_frame_basic(self, mock_mesh, mock_throttle):
        from wifi_handler import handle_action_frame

        pkt = _make_pkt(
            layers={Dot11},
            addr1="AA:BB:CC:DD:EE:FF",
            addr2="AA:BB:CC:DD:EE:01",
            pkt_type=0,
            subtype=13
        )
        pkt.load = b'\x0d'  # Category 13

        handle_action_frame(pkt)
        # Should attempt mesh check
        mock_mesh.assert_called_once()

    def test_action_frame_no_dot11(self):
        from wifi_handler import handle_action_frame

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)

        # Should return early
        handle_action_frame(pkt)

    def test_action_frame_wrong_subtype(self):
        from wifi_handler import handle_action_frame

        pkt = _make_pkt(
            layers={Dot11},
            addr1="AA:BB:CC:DD:EE:FF",
            addr2="AA:BB:CC:DD:EE:01",
            pkt_type=0,
            subtype=11  # Not 13
        )

        # Should return early
        handle_action_frame(pkt)

    def test_action_frame_missing_addresses(self):
        from wifi_handler import handle_action_frame

        pkt = _make_pkt(
            layers={Dot11},
            addr1=None,  # Missing src
            addr2="AA:BB:CC:DD:EE:01",
            pkt_type=0,
            subtype=13
        )

        # Should return early
        handle_action_frame(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleDataFrame(unittest.TestCase):
    """Test data frame handler — gateway detection, device tracking."""

    def setUp(self):
        with state.lock:
            state.device_history.clear()
            state.unassociated_data_devices.clear()
            state.data_only_devices.clear()
            state.association_map.clear()

    @patch("handlers.data._resolve_data_frame_bssid")
    @patch("handlers.data._extract_ccmp_key_id", return_value=0)
    @patch("handlers.data.parse_radiotap_he", return_value=None)
    @patch("handlers.data.update_seq_tracker")
    @patch("handlers.data._track_data_device")
    def test_data_frame_basic(self, mock_track, mock_seq, mock_he, mock_ccmp, mock_resolve):
        from wifi_handler import handle_data_frame

        mock_resolve.return_value = ("AA:BB:CC:DD:EE:FF", False, True, False, 0,
                                     "11:22:33:44:55:66", "99:88:77:66:55:44", "AA:BB:CC:DD:EE:FF")

        pkt = _make_pkt(
            layers={Dot11},
            addr1="99:88:77:66:55:44",
            addr2="11:22:33:44:55:66",
            addr3="AA:BB:CC:DD:EE:FF",
        )

        handle_data_frame(pkt)
        mock_track.assert_called_once()

    @patch("handlers.data._resolve_data_frame_bssid")
    def test_data_frame_no_bssid(self, mock_resolve):
        from wifi_handler import handle_data_frame

        # Return None BSSID (invalid frame)
        mock_resolve.return_value = (None, False, False, False, 0, None, None, None)

        pkt = _make_pkt(layers={Dot11})

        # Should return early
        handle_data_frame(pkt)

    def test_data_frame_no_dot11(self):
        from wifi_handler import handle_data_frame

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)

        # Should return early
        handle_data_frame(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleAssociation(unittest.TestCase):
    """Test association handler — client-AP mapping, SSID de-cloaking."""

    def setUp(self):
        with state.lock:
            state.association_map.clear()
            state.hidden_ssid_map.clear()
            state.unassociated_data_devices.clear()

    @patch("handlers.mgmt.extract_mac_fingerprint")
    @patch("handlers.mgmt.cluster_mac")
    @patch("handlers.mgmt.get_ssid", return_value="MyNetwork")
    def test_assoc_req_tracking(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_association

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = [0x82]
        mock_fp.return_value = mock_fp_obj

        client = "AA:BB:CC:DD:EE:FF"
        ap = "11:22:33:44:55:66"

        pkt = _make_pkt(
            layers={Dot11},
            addr1=ap,
            addr2=client,
            addr3=ap,
            pkt_type=0,
            subtype=0  # Assoc req
        )

        handle_association(pkt)
        mock_fp.assert_called_once()

    @patch("handlers.mgmt.extract_mac_fingerprint")
    @patch("handlers.mgmt.cluster_mac")
    @patch("handlers.mgmt.get_ssid", return_value="MyNetwork")
    def test_assoc_resp_mapping(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_association

        mock_fp_obj = MagicMock()
        mock_fp_obj.supported_rates = []
        mock_fp.return_value = mock_fp_obj

        client = "AA:BB:CC:DD:EE:FF"
        ap = "11:22:33:44:55:66"

        pkt = _make_pkt(
            layers={Dot11},
            addr1=client,  # Swapped for response
            addr2=ap,
            addr3=ap,
            pkt_type=0,
            subtype=1  # Assoc resp
        )

        handle_association(pkt)

        # Should map client to AP
        with state.lock:
            self.assertEqual(state.association_map.get(client), ap)

    @patch("handlers.mgmt.extract_mac_fingerprint")
    @patch("handlers.mgmt.cluster_mac")
    @patch("handlers.mgmt.get_ssid", return_value=None)
    def test_assoc_no_ssid(self, mock_ssid, mock_cluster, mock_fp):
        from wifi_handler import handle_association

        mock_fp.return_value = MagicMock(supported_rates=[], he_capabilities=None)

        pkt = _make_pkt(
            layers={Dot11},
            addr1="11:22:33:44:55:66",
            addr2="AA:BB:CC:DD:EE:FF",
            addr3="11:22:33:44:55:66",
            pkt_type=0,
            subtype=0
        )

        # Should not crash without SSID
        handle_association(pkt)

    def test_assoc_invalid_subtype(self):
        from wifi_handler import handle_association

        pkt = _make_pkt(
            layers={Dot11},
            addr1="11:22:33:44:55:66",
            addr2="AA:BB:CC:DD:EE:FF",
            addr3="11:22:33:44:55:66",
            pkt_type=0,
            subtype=5  # Invalid subtype
        )

        # Should return early
        handle_association(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleAuth(unittest.TestCase):
    """Test authentication frame handler — correlation engine integration."""

    def setUp(self):
        pass

    @patch("handlers.mgmt.TransmitEvent")
    def test_auth_frame_basic(self, mock_event):
        from wifi_handler import handle_auth

        pkt = _make_pkt(
            layers={Dot11},
            addr2="AA:BB:CC:DD:EE:FF",
            addr3="11:22:33:44:55:66",
            signal=-60
        )

        handle_auth(pkt)
        # Should create TransmitEvent if correlation engine exists
        # (may be None if not initialized)

    def test_auth_no_dot11(self):
        from wifi_handler import handle_auth

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)

        # Should return early
        handle_auth(pkt)

    def test_auth_missing_addresses(self):
        from wifi_handler import handle_auth

        pkt = _make_pkt(
            layers={Dot11},
            addr2=None,  # Missing src
            addr3="11:22:33:44:55:66",
        )

        # Should return early
        handle_auth(pkt)


@unittest.skipUnless(HAS_SCAPY, "scapy not installed")
class TestHandleTriggerFrame(unittest.TestCase):
    """Test trigger frame handler — WiFi 6 OFDMA tracking."""

    def setUp(self):
        pass

    @patch("handlers.mgmt.parse_trigger_frame")
    @patch("handlers.mgmt.track_trigger_patterns")
    def test_trigger_frame_basic(self, mock_track, mock_parse):
        from wifi_handler import handle_trigger_frame

        mock_parse.return_value = {
            "trigger_name": "BFRP",
            "user_count": 3
        }

        pkt = _make_pkt(
            layers={Dot11},
            addr2="AA:BB:CC:DD:EE:FF",
            pkt_type=1,
            subtype=2
        )

        handle_trigger_frame(pkt)
        mock_track.assert_called_once()

    def test_trigger_frame_no_dot11(self):
        from wifi_handler import handle_trigger_frame

        pkt = MagicMock()
        pkt.haslayer = MagicMock(return_value=False)

        # Should return early
        handle_trigger_frame(pkt)

    @patch("handlers.mgmt.parse_trigger_frame", return_value=None)
    def test_trigger_frame_parse_fails(self, mock_parse):
        from wifi_handler import handle_trigger_frame

        pkt = _make_pkt(
            layers={Dot11},
            addr2="AA:BB:CC:DD:EE:FF",
        )

        # Should return early if parse fails
        handle_trigger_frame(pkt)

    def test_trigger_frame_no_bssid(self):
        from wifi_handler import handle_trigger_frame

        pkt = _make_pkt(
            layers={Dot11},
            addr2=None,  # Missing TA (AP)
        )

        # Should return early
        handle_trigger_frame(pkt)


if __name__ == "__main__":
    unittest.main()
