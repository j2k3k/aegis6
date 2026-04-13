"""Mesh detection rule tests."""

import time
import pytest
from unittest.mock import patch, MagicMock


from models import DeviceState
from state import state


def dev(**kw):
    now = time.time()
    d = DeviceState(first_seen=kw.get("fs", now - 60), last_seen=kw.get("ls", now))
    d.he_capable = kw.get("he", False)
    d.wds_peers = kw.get("wds", set())
    return d


class TestStandardIndicators:
    @pytest.mark.parametrize("hidden,he,score", [(False, False, 0), (True, False, 25), (False, True, 20), (True, True, 45)])
    def test_basic(self, hidden, he, score):
        from rules.eval_mesh import _mesh_standard_indicators
        s, _ = _mesh_standard_indicators("AA:BB:CC:DD:EE:FF", dev(), hidden, he)
        assert s == score

    def test_chain(self):
        from rules.eval_mesh import _mesh_standard_indicators
        with state.lock:
            state.detected_chains.append({'devices': ["AA:BB:CC:DD:EE:FF", "B"], 'correlation_score': 0.95})
        assert _mesh_standard_indicators("AA:BB:CC:DD:EE:FF", dev(), False, False)[0] == 30

    def test_cluster(self):
        from rules.eval_mesh import _mesh_standard_indicators
        with state.lock:
            state.mac_clusters = {"c": ["AA:BB:CC:DD:EE:FF", "B"]}
            state.hidden_ssid_map["AA:BB:CC:DD:EE:FF"] = "<hidden>"
            state.hidden_ssid_map["B"] = "<hidden>"
        assert _mesh_standard_indicators("AA:BB:CC:DD:EE:FF", dev(), False, False)[0] == 25

    def test_unassoc_data(self):
        from rules.eval_mesh import _mesh_standard_indicators
        with state.lock:
            state.unassociated_data_devices.add("AA:BB:CC:DD:EE:FF")
        assert _mesh_standard_indicators("AA:BB:CC:DD:EE:FF", dev(), False, False)[0] == 20

    def test_wds(self):
        from rules.eval_mesh import _mesh_standard_indicators
        assert _mesh_standard_indicators("A", dev(wds={"B"}), False, False)[0] == 30

    def test_hidden_he_nearby(self):
        from rules.eval_mesh import _mesh_standard_indicators
        with state.lock:
            for mac in ["B", "C"]:
                state.hidden_ssid_map[mac] = "<hidden>"
                d = DeviceState(first_seen=time.time(), last_seen=time.time())
                d.he_capable = True
                state.device_history[mac] = d
        assert _mesh_standard_indicators("A", dev(), False, False)[0] == 15

    def test_accumulate(self):
        from rules.eval_mesh import _mesh_standard_indicators
        with state.lock:
            state.unassociated_data_devices.add("A")
        assert _mesh_standard_indicators("A", dev(wds={"B"}), True, True)[0] == 95


class TestProprietaryIndicators:
    def test_none(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        assert _mesh_proprietary_indicators("A", "AAA")[0] == 0

    @pytest.mark.parametrize("known,min_s", [(False, 25), (True, 35)])
    def test_cluster(self, known, min_s):
        from rules.eval_mesh import _mesh_proprietary_indicators
        with state.lock:
            state.vendor_cluster_tracker["A"] = {"macs": ["A", "B"], "vendor": "T", "known_mesh": known}
        assert _mesh_proprietary_indicators("A", "A")[0] >= min_s

    def test_topology(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        with state.lock:
            state.vendor_cluster_tracker["A"] = {"macs": ["A", "B", "C"], "vendor": "T", "known_mesh": False}
        assert _mesh_proprietary_indicators("A", "A")[0] >= 40

    def test_vendor_ie(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        with state.lock:
            state.esp_vendor_ies["A"] = {("AA0000", "d")}
        with patch('analysis._KNOWN_MESH_IE_OUIS', [bytes.fromhex("AA0000")]):
            assert _mesh_proprietary_indicators("A", "A")[0] >= 25

    def test_shared_ie(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        with state.lock:
            state.esp_vendor_ies["A"] = {("AA0011", "d")}
            state.esp_vendor_ies["B"] = {("AA0011", "d")}
        assert _mesh_proprietary_indicators("A", "A")[0] >= 20

    def test_relay(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        now = time.time()
        with state.lock:
            state.broadcast_relay_tracker["A"] = [(now - i*5, i < 6, 100) for i in range(12)]
        assert _mesh_proprietary_indicators("A", "A")[0] >= 25

    def test_dual_role(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        with state.lock:
            state.dual_role_tracker["A"] = {"ap_seen": True, "client_seen": True, "ap_count": 5, "client_count": 5}
        assert _mesh_proprietary_indicators("A", "A")[0] >= 30

    def test_flow(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        now = time.time()
        with state.lock:
            state.sustained_flow_tracker[("A", "B")] = [(now - 12 + i*0.1, 100) for i in range(120)]
        assert _mesh_proprietary_indicators("A", "A")[0] >= 20


class TestAdvancedIndicators:
    def test_none(self):
        from rules.eval_mesh import _mesh_advanced_indicators
        assert _mesh_advanced_indicators("A")[0] == 0

    def test_ie_cluster(self):
        from rules.eval_mesh import _mesh_advanced_indicators
        with state.lock:
            state.mac_clusters = {"c": ["A", "B"]}
            state.hidden_ssid_map["A"] = "<hidden>"
            state.hidden_ssid_map["B"] = "<hidden>"
        with patch('detection.mesh._is_authorized_inline', return_value=False):
            assert _mesh_advanced_indicators("A")[0] >= 20

    def test_multichannel(self):
        from rules.eval_mesh import _mesh_advanced_indicators
        now = time.time()
        with state.lock:
            state.new_ap_tracker["A"] = {"channel": 6, "first_seen": now - 100}
            state.new_ap_tracker["B"] = {"channel": 11, "first_seen": now - 100}
        with patch('detection.mesh._is_authorized_inline', return_value=False):
            assert _mesh_advanced_indicators("A")[0] >= 15

    def test_bimodal(self):
        from rules.eval_mesh import _mesh_advanced_indicators
        with state.lock:
            state.frame_size_tracker["A"] = [100]*15 + [300]*3 + [500]*15 + [250]*17
        assert isinstance(_mesh_advanced_indicators("A")[0], int)

    def test_suspicion(self):
        from rules.eval_mesh import _mesh_advanced_indicators
        with patch('analysis.get_suspicion_bonus', return_value=15):
            assert _mesh_advanced_indicators("A")[0] == 15

    def test_cross_detect(self):
        from rules.eval_mesh import _mesh_advanced_indicators
        now = time.time()
        with state.lock:
            state.detection_hits["A"] = {"deauth_flood": now - 100, "pmkid_harvest": now - 150}
        assert _mesh_advanced_indicators("A")[0] >= 10


class TestRogueMesh:
    def test_null(self):
        from rules.eval_mesh import _eval_rogue_mesh
        assert not _eval_rogue_mesh("A", None, {})[0]

    def test_authorized(self):
        from rules.eval_mesh import _eval_rogue_mesh
        with state.lock:
            state.authorized_devices.add("A")
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            assert not _eval_rogue_mesh("A", dev(), {})[0]

    def test_low_score(self):
        from rules.eval_mesh import _eval_rogue_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(10, [])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(5, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(5, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(5, [])):
                            assert not _eval_rogue_mesh("A", dev(), {})[0]

    def test_threshold(self):
        from rules.eval_mesh import _eval_rogue_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(20, [])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(20, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(10, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(5, [])):
                            with patch('analysis.flag_suspicion'):
                                triggered, details = _eval_rogue_mesh("A", dev(), {})
                                assert triggered and "score=55" in details

    def test_hidden_ssid(self):
        from rules.eval_mesh import _eval_rogue_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators') as m:
                m.return_value = (0, [])
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(0, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            _eval_rogue_mesh("A", dev(), {"ssid": "<hidden>"})
                            assert m.call_args[0][2] is True


class TestChainCorrelation:
    def test_no_engine(self):
        from rules.eval_mesh import _eval_chain_correlation
        assert not _eval_chain_correlation("A", dev(), {})[0]

    def test_authorized(self):
        from rules.eval_mesh import _eval_chain_correlation
        with state.lock:
            state.correlation_engine = MagicMock()
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            assert not _eval_chain_correlation("A", dev(), {})[0]

    def test_small(self):
        from rules.eval_mesh import _eval_chain_correlation
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({'devices': ["A", "B"], 'correlation_score': 0.95})
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            assert not _eval_chain_correlation("A", dev(), {})[0]

    def test_large_high_corr(self):
        from rules.eval_mesh import _eval_chain_correlation
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({'devices': ["A", "B", "C", "D"], 'correlation_score': 0.92})
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            triggered, details = _eval_chain_correlation("A", dev(), {})
            assert triggered and "4-device chain" in details

    def test_low_corr(self):
        from rules.eval_mesh import _eval_chain_correlation
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({'devices': ["A", "B", "C", "D"], 'correlation_score': 0.85})
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            assert not _eval_chain_correlation("A", dev(), {})[0]

    def test_all_auth(self):
        from rules.eval_mesh import _eval_chain_correlation
        with state.lock:
            state.correlation_engine = MagicMock()
            state.detected_chains.append({'devices': ["A", "B", "C", "D"], 'correlation_score': 0.92})
        with patch('rules.eval_mesh.is_authorized_or_mesh_sibling', return_value=True):
            assert not _eval_chain_correlation("A", dev(), {})[0]


class TestP2p:
    @pytest.mark.parametrize("peers,expect", [(0, False), (2, False), (3, True), (4, True)])
    def test_count(self, peers, expect):
        from rules.eval_mesh import _eval_p2p_activity
        if peers > 0:
            with state.lock:
                state.p2p_graph["A"] = {f"B{i}" for i in range(peers)}
        assert _eval_p2p_activity("A", dev(), {})[0] == expect

    def test_many(self):
        from rules.eval_mesh import _eval_p2p_activity
        with state.lock:
            state.p2p_graph["A"] = {f"B{i}" for i in range(5)}
        triggered, details = _eval_p2p_activity("A", dev(), {})
        assert triggered and "5 devices" in details


class TestExternalMesh:
    def test_null(self):
        from rules.eval_mesh import _eval_external_mesh
        assert not _eval_external_mesh("A", None, {})[0]

    def test_auth(self):
        from rules.eval_mesh import _eval_external_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            assert not _eval_external_mesh("A", dev(), {})[0]

    def test_detected(self):
        from rules.eval_mesh import _eval_external_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_external_mesh', return_value="Ext"):
                triggered, details = _eval_external_mesh("A", dev(), {})
                assert triggered and details == "Ext"

    def test_not(self):
        from rules.eval_mesh import _eval_external_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_external_mesh', return_value=None):
                assert not _eval_external_mesh("A", dev(), {})[0]


class TestSuspiciousMesh:
    def test_null(self):
        from rules.eval_mesh import _eval_suspicious_mesh
        assert not _eval_suspicious_mesh("A", None, {})[0]

    def test_auth(self):
        from rules.eval_mesh import _eval_suspicious_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=True):
            assert not _eval_suspicious_mesh("A", dev(), {})[0]

    def test_detected(self):
        from rules.eval_mesh import _eval_suspicious_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_suspicious_mesh', return_value="Evil"):
                triggered, details = _eval_suspicious_mesh("A", dev(), {})
                assert triggered and details == "Evil"

    def test_not(self):
        from rules.eval_mesh import _eval_suspicious_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('detection.mesh.eval_suspicious_mesh', return_value=None):
                assert not _eval_suspicious_mesh("A", dev(), {})[0]


class TestEdgeCases:
    def test_empty_state(self):
        from rules.eval_mesh import _eval_rogue_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(10, [])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(0, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            assert isinstance(_eval_rogue_mesh("A", dev(), {})[0], bool)

    def test_zero_duration(self):
        from rules.eval_mesh import _mesh_proprietary_indicators
        now = time.time()
        with state.lock:
            state.sustained_flow_tracker[("A", "B")] = [(now, 100)]*50
        assert isinstance(_mesh_proprietary_indicators("A", "A")[0], int)

    def test_none_ctx(self):
        from rules.eval_mesh import _eval_rogue_mesh
        with patch('analysis.is_authorized_or_mesh_sibling', return_value=False):
            with patch('rules.eval_mesh._mesh_standard_indicators', return_value=(10, [])):
                with patch('rules.eval_mesh._mesh_proprietary_indicators', return_value=(0, [])):
                    with patch('rules.eval_mesh._mesh_advanced_indicators', return_value=(0, [])):
                        with patch('detection.esp_mesh.score_esp_mesh_lite', return_value=(0, [])):
                            assert isinstance(_eval_rogue_mesh("A", dev(), {"ssid": None})[0], bool)
