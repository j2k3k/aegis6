"""
End-to-end handler tests for beacon, probe, and data frames.

Calls real handler functions with SimpleNamespace packets and verifies
actual state changes.  Uses context-manager patching (not decorator
stacks) to avoid the parameter-ordering bugs that plague @patch towers.

Mocks only:
  - GPS (get_gps) — needs real hardware
  - Countermeasures (execute_countermeasure) — external system
  - Scapy-dependent helpers — no real Dot11 layers in unit tests
  - Detection/analysis engines that need full system state
"""

import time
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch, MagicMock
import pytest

from state import state


@pytest.fixture(autouse=True)
def _restore_beacon_extract():
    """Restore _extract_beacon_metadata if a prior test leaked a MagicMock.

    test_handler_concurrency.py patches _extract_beacon_metadata inside
    concurrent threads, which can race and leave a MagicMock behind.
    """
    import handlers.beacon as _mod
    if isinstance(_mod._extract_beacon_metadata, MagicMock):
        import importlib
        importlib.reload(_mod)
    yield


# ── Packet Factories ─────────────────────────────────────────────

def make_beacon_packet(bssid, signal_dbm=-55, ts=None):
    """Create a SimpleNamespace beacon packet."""
    pkt = SimpleNamespace(
        addr1=None, addr2=None, addr3=bssid,
        time=ts or time.time(),
        dBm_AntSignal=signal_dbm,
        timestamp=None,
    )
    pkt.haslayer = lambda cls: False
    pkt.getlayer = lambda cls, **kw: None
    return pkt


def make_probe_packet(client_mac, signal_dbm=-65, ts=None):
    """Create a SimpleNamespace probe request packet."""
    pkt = SimpleNamespace(
        addr1=None, addr2=client_mac, addr3=None,
        time=ts or time.time(),
        dBm_AntSignal=signal_dbm,
        timestamp=None,
    )
    pkt.haslayer = lambda cls: False
    pkt.getlayer = lambda cls, **kw: None
    return pkt


# ── Patch Helpers ────────────────────────────────────────────────
# Instead of 35 @patch decorators (which silently misalign params),
# we use ExitStack with named patches.  Each patch is explicit.

def _beacon_patches(stack, ssid="TestNet", security="WPA2", vendor="Cisco"):
    """Apply all patches needed to run handle_beacon with a SimpleNamespace.

    Returns nothing — patches are applied via the ExitStack context.
    Caller sets up stack as: `with ExitStack() as stack:`
    """
    B = "handlers.beacon"

    # Scapy-dependent parsers (need real Dot11 layers)
    stack.enter_context(patch(f"{B}.get_ssid", return_value=ssid))
    stack.enter_context(patch(f"{B}.parse_security", return_value=security))
    stack.enter_context(patch(f"{B}.get_vendor", return_value=vendor))
    stack.enter_context(patch(f"{B}.parse_he_capabilities", return_value=False))
    stack.enter_context(patch(f"{B}.get_frequency_from_channel", return_value=2437))
    stack.enter_context(patch(f"{B}.calculate_distance", return_value=100.0))
    stack.enter_context(patch(f"{B}.parse_twt_info", return_value=None))
    stack.enter_context(patch(f"{B}.parse_he_operation", return_value=None))
    stack.enter_context(patch(f"{B}.parse_he_capabilities_full", return_value={}))
    stack.enter_context(patch(f"{B}.parse_radiotap_he", return_value=None))
    stack.enter_context(patch(f"{B}.record_tsf"))
    stack.enter_context(patch(f"{B}.beacon_element_hash", return_value="hash"))
    stack.enter_context(patch(f"{B}.parse_rsn_details", return_value={}))
    stack.enter_context(patch(f"{B}.parse_phy_capabilities", return_value={}))

    # External systems
    stack.enter_context(patch(f"{B}.get_gps", return_value={"lat": 0, "lon": 0}))
    stack.enter_context(patch(f"{B}.execute_countermeasure"))
    stack.enter_context(patch(f"{B}.analyze_timing", return_value=(0.0, None)))

    # Detection/tracking functions (would need full system state)
    stack.enter_context(patch(f"{B}.learn_device"))
    stack.enter_context(patch(f"{B}.track_bss_color"))
    stack.enter_context(patch(f"{B}.track_vendor_cluster"))
    stack.enter_context(patch(f"{B}.track_periodic_frame"))
    stack.enter_context(patch(f"{B}.track_dual_role"))
    stack.enter_context(patch(f"{B}.track_new_ap"))
    M = "detection.mesh_handler"
    stack.enter_context(patch(f"{M}.check_mesh_vendor_ie", return_value=None))
    stack.enter_context(patch(f"{M}.check_vendor_cluster", return_value=None))
    stack.enter_context(patch(f"{M}.check_dual_role_device", return_value=None))
    stack.enter_context(patch(f"{M}.check_coordinated_heartbeat", return_value=[]))
    stack.enter_context(patch(f"{M}.check_ie_fingerprint_mesh", return_value=None))
    stack.enter_context(patch(f"{M}.check_multi_channel_mesh", return_value=None))
    stack.enter_context(patch(f"{M}.check_slow_burn", return_value=None))
    stack.enter_context(patch(f"{M}.check_cross_detection", return_value=None))
    stack.enter_context(patch(f"{M}.record_detection_hit"))
    stack.enter_context(patch(f"{M}.check_mesh_beacon", return_value=None))
    stack.enter_context(patch(f"{M}.detect_easymesh_ie", return_value=None))
    stack.enter_context(patch(f"{M}.build_mesh_clusters"))

    # State
    stack.enter_context(patch(f"{B}.state.current_channel", 6))


def _probe_patches(stack, ssid="ProbeNet", vendor="Intel"):
    """Apply patches needed to run handle_probe_request with a SimpleNamespace."""
    P = "handlers.probe"

    stack.enter_context(patch("handlers.common.get_gps", return_value={"lat": 0, "lon": 0}))
    stack.enter_context(patch(f"{P}.get_vendor", return_value=vendor))
    stack.enter_context(patch(f"{P}.get_ssid", return_value=ssid))
    stack.enter_context(patch(f"{P}.is_mac_randomized", return_value=False))
    stack.enter_context(patch("handlers.common.get_frequency_from_channel", return_value=2437))
    stack.enter_context(patch(f"{P}.extract_mac_fingerprint",
                              return_value=MagicMock(supported_rates=(), he_capabilities=None)))
    stack.enter_context(patch(f"{P}.cluster_mac"))
    stack.enter_context(patch(f"{P}.parse_he_capabilities_full", return_value=None))
    stack.enter_context(patch(f"{P}.ie_fingerprint_hash", return_value=0))
    stack.enter_context(patch(f"{P}.check_sn_continuity", return_value=None))
    stack.enter_context(patch(f"{P}.extract_wps_uuid", return_value=None))


# ══════════════════════════════════════════════════════════════════
#  Beacon Handler Tests
# ══════════════════════════════════════════════════════════════════

class TestBeaconHandler:
    """Test handle_beacon end-to-end with real state."""

    def test_creates_device_entry(self):
        """Beacon creates a device in state.device_history."""
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:01"
        with ExitStack() as stack:
            _beacon_patches(stack, ssid="TestNetwork", security="WPA3", vendor="Cisco")
            handle_beacon(make_beacon_packet(bssid, signal_dbm=-55))

        assert bssid in state.device_history
        dev = state.device_history[bssid]
        assert dev.security == "WPA3"
        assert dev.vendor == "Cisco"
        assert dev.frame_count == 1
        assert dev.last_ssid == "TestNetwork"
        assert dev.beacon_seen is True

    def test_multiple_beacons_increment_count(self):
        """Repeated beacons increment frame_count and append signal history."""
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:02"
        with ExitStack() as stack:
            _beacon_patches(stack, ssid="MyNet", security="WPA2", vendor="Intel")
            for i in range(3):
                handle_beacon(make_beacon_packet(bssid, signal_dbm=-60 + i, ts=time.time() + i))

        dev = state.device_history[bssid]
        assert dev.frame_count == 3
        assert len(dev.signal_history) == 3
        assert len(dev.times) == 3

    def test_populates_ssid_bssid_map(self):
        """Beacon populates ssid_bssid_map for evil twin detection."""
        from handlers.beacon import handle_beacon

        bssid = "AA:BB:CC:DD:EE:03"
        with ExitStack() as stack:
            _beacon_patches(stack, ssid="OpenNet", security="OPEN", vendor="Apple")
            handle_beacon(make_beacon_packet(bssid))

        assert "OpenNet" in state.ssid_bssid_map
        assert (bssid, "OPEN") in state.ssid_bssid_map["OpenNet"]

    def test_ignores_broadcast_bssid(self):
        """Broadcast BSSID (ff:ff:ff:ff:ff:ff) is ignored."""
        from handlers.beacon import handle_beacon

        with ExitStack() as stack:
            _beacon_patches(stack)
            handle_beacon(make_beacon_packet("ff:ff:ff:ff:ff:ff"))

        assert len(state.device_history) == 0

    def test_ignores_none_bssid(self):
        """None BSSID is ignored."""
        from handlers.beacon import handle_beacon

        with ExitStack() as stack:
            _beacon_patches(stack)
            handle_beacon(make_beacon_packet(None))

        assert len(state.device_history) == 0


# ══════════════════════════════════════════════════════════════════
#  Probe Request Handler Tests
# ══════════════════════════════════════════════════════════════════

class TestProbeHandler:
    """Test handle_probe_request end-to-end with real state."""

    def test_populates_probe_tracker(self):
        """Probe request creates entry in probe_tracker."""
        from handlers.probe import handle_probe_request

        client = "AA:BB:CC:DD:EE:10"
        with ExitStack() as stack:
            _probe_patches(stack, ssid="ProbeNet", vendor="Intel")
            handle_probe_request(make_probe_packet(client))

        assert client in state.probe_tracker

    def test_ignores_none_mac(self):
        """Probe request with None MAC is ignored."""
        from handlers.probe import handle_probe_request

        with ExitStack() as stack:
            _probe_patches(stack)
            handle_probe_request(make_probe_packet(None))

        assert len(state.probe_tracker) == 0

    def test_populates_shared_ssids(self):
        """Multiple clients probing same SSID populates shared_probe_ssids."""
        from handlers.probe import handle_probe_request

        with ExitStack() as stack:
            _probe_patches(stack, ssid="SharedSSID", vendor="Intel")
            for i in range(3):
                client = f"AA:BB:CC:DD:EE:{i:02X}"
                handle_probe_request(make_probe_packet(client))

        assert "SharedSSID" in state.shared_probe_ssids
        assert len(state.shared_probe_ssids["SharedSSID"]) == 3
