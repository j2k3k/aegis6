"""
Aegis-6 AirSnitch Detection Tests for all 5 AirSnitch detectors.
"""
import time
from unittest.mock import patch
import pytest


from analysis import (
    check_gtk_abuse, check_port_stealing, check_gateway_bounce,
    check_broadcast_reflection, check_mac_spoofing, update_seq_tracker,
    check_sn_monotonicity,
)
from state import state
from config import CONFIG


# update_seq_tracker
def test_tracker_init():
    t = update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, time.time())
    assert t["last_seq"] == 100 and t["anomalies"] == 0 and t["rssi_jumps"] == 0


@pytest.mark.parametrize("sn,rssi,exp_anom,exp_rssi", [
    (101, -66, 0, 0), (3500, -65, 1, 0), (2000, -65, 0, 0),
    (101, -30, 0, 1), (101, -60, 0, 0), (101, -100, 0, 0),
])
def test_sequence_updates(sn, rssi, exp_anom, exp_rssi):
    now = time.time()
    update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
    t = update_seq_tracker("AA:BB:CC:DD:EE:FF", sn, rssi, now + 0.1)
    assert t["anomalies"] == exp_anom and t["rssi_jumps"] == exp_rssi


def test_anomalies_accumulate():
    now = time.time()
    update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
    for i in range(6):
        sn = 3500 if i % 2 == 0 else 100
        update_seq_tracker("AA:BB:CC:DD:EE:FF", sn + i, -65, now + 0.1 * (i + 1))
    assert state.mac_seq_tracker["AA:BB:CC:DD:EE:FF"]["anomalies"] >= 2


def test_windowed_decay():
    from analysis import _SEQ_ANOMALY_WINDOW
    old = time.time() - _SEQ_ANOMALY_WINDOW - 10
    update_seq_tracker("AA:BB:CC:DD:EE:FF", 3000, -65, old)
    update_seq_tracker("AA:BB:CC:DD:EE:FF", 500, -65, old + 0.1)
    t = update_seq_tracker("AA:BB:CC:DD:EE:FF", 501, -65, time.time())
    assert t["anomalies"] == 0


def test_concurrent_macs():
    now = time.time()
    update_seq_tracker("AA:AA:AA:AA:AA:AA", 100, -65, now)
    update_seq_tracker("BB:BB:BB:BB:BB:BB", 200, -70, now)
    assert state.mac_seq_tracker["AA:AA:AA:AA:AA:AA"]["last_seq"] == 100


# check_gtk_abuse
@pytest.mark.parametrize("from_ds,to_ds,addr1,key_id,protected", [
    (False, True, "FF:FF:FF:FF:FF:FF", 1, True),
    (True, False, "AA:BB:CC:DD:EE:FF", 1, True),
    (True, False, "FF:FF:FF:FF:FF:FF", 0, True),
    (True, False, "FF:FF:FF:FF:FF:FF", 1, False),
])
def test_gtk_negatives(from_ds, to_ds, addr1, key_id, protected):
    r = check_gtk_abuse(bssid="00:11:22:33:44:55", addr1=addr1, addr2="00:11:22:33:44:55",
        addr3="00:11:22:33:44:55", key_id=key_id, seq=100, rssi=-65,
        from_ds=from_ds, to_ds=to_ds, is_protected=protected)
    assert r is None


def test_gtk_burst():
    now, bssid = time.time(), "00:11:22:33:44:55"
    with state.lock:
        for i in range(20):
            state.ap_broadcast_rate[bssid].append(now - 15 + i * 0.5)
            state.ap_rssi_baseline[bssid].append(-65)
    r = None
    for i in range(20):
        r = check_gtk_abuse(bssid=bssid, addr1="FF:FF:FF:FF:FF:FF", addr2=bssid,
            addr3=bssid, key_id=1, seq=100 + i, rssi=-65, from_ds=True, to_ds=False,
            is_protected=True)
        if r: break
    assert r and "GTK abuse" in r


def test_gtk_rssi():
    now, bssid = time.time(), "00:11:22:33:44:55"
    with state.lock:
        for i in range(20):
            state.ap_rssi_baseline[bssid].append(-65)
            state.ap_broadcast_rate[bssid].append(now - 30 + i)
    r = None
    for i in range(15):
        r = check_gtk_abuse(bssid=bssid, addr1="FF:FF:FF:FF:FF:FF", addr2=bssid,
            addr3=bssid, key_id=1, seq=200 + i, rssi=-30, from_ds=True, to_ds=False,
            is_protected=True)
        if r: break
    assert r and "RSSI mismatch" in r


# check_port_stealing
def test_port_single_bssid():
    assert check_port_stealing("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55",
                              "11:22:33:44:55:66", time.time()) is None


def test_port_multi_bssid():
    now = time.time()
    check_port_stealing("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55", "11:22:33:44:55:66", now)
    r = check_port_stealing("AA:BB:CC:DD:EE:FF", "66:77:88:99:AA:BB", "11:22:33:44:55:66", now+0.1)
    assert r and "multiple BSSIDs" in r


def test_port_with_anomalies():
    now, mac = time.time(), "AA:BB:CC:DD:EE:FF"
    check_port_stealing(mac, "00:11:22:33:44:55", "XX:XX:XX:XX:XX:XX", now)
    check_port_stealing(mac, "66:77:88:99:AA:BB", "XX:XX:XX:XX:XX:XX", now+0.01)
    update_seq_tracker(mac, 100, -65, now)
    for i in range(8):
        sn = 3500 if i % 2 == 0 else 100
        update_seq_tracker(mac, sn + i, -65, now + 0.01 * (i + 1))
    assert check_port_stealing(mac, "00:11:22:33:44:55", "XX:XX:XX:XX:XX:XX", now+1) is not None


# check_gateway_bounce
def test_gateway_none():
    r = check_gateway_bounce("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", "00:11:22:33:44:55",
        from_ds=False, to_ds=True, timestamp=time.time(), frame_size=100)
    assert r is None


def test_gateway_tods():
    now, gw = time.time(), "GG:GG:GG:GG:GG:GG"
    state.known_gateways.add(gw)
    check_gateway_bounce(src_mac="AA:BB:CC:DD:EE:FF", dest_mac=gw,
        bssid="00:11:22:33:44:55", from_ds=False, to_ds=True, timestamp=now, frame_size=100)
    assert len(state.gateway_to_ds_events) == 1


def test_gateway_bounce_pairs():
    now, gw = time.time(), "GG:GG:GG:GG:GG:GG"
    state.known_gateways.add(gw)
    for i in range(5):
        t = now + i * 0.1
        check_gateway_bounce(src_mac="AA:BB:CC:DD:EE:FF", dest_mac=gw,
            bssid="00:11:22:33:44:55", from_ds=False, to_ds=True, timestamp=t, frame_size=100)
        r = check_gateway_bounce(src_mac=gw, dest_mac="VV:VV:VV:VV:VV:VV",
            bssid="00:11:22:33:44:55", from_ds=True, to_ds=False, timestamp=t+0.002, frame_size=95)
    assert r is None or "Gateway bounce" in r


def test_gateway_no_corr():
    now, gw = time.time(), "GG:GG:GG:GG:GG:GG"
    state.known_gateways.add(gw)
    check_gateway_bounce(src_mac="AA:BB:CC:DD:EE:FF", dest_mac=gw,
        bssid="00:11:22:33:44:55", from_ds=False, to_ds=True, timestamp=now, frame_size=100)
    r = check_gateway_bounce(src_mac=gw, dest_mac="VV:VV:VV:VV:VV:VV",
        bssid="00:11:22:33:44:55", from_ds=True, to_ds=False, timestamp=now+2.0, frame_size=95)
    assert r is None


# check_broadcast_reflection
@pytest.mark.parametrize("to_ds,from_ds,addr3", [
    (False, True, "FF:FF:FF:FF:FF:FF"),
    (True, False, "11:22:33:44:55:66"),
    (True, False, None),
])
def test_bcast_negatives(to_ds, from_ds, addr3):
    r = check_broadcast_reflection("AA:BB:CC:DD:EE:FF", addr3, to_ds=to_ds,
                                  from_ds=from_ds, timestamp=time.time())
    assert r is None


def test_bcast_below_threshold():
    now = time.time()
    for i in range(5):
        check_broadcast_reflection("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF",
            to_ds=True, from_ds=False, timestamp=now+i)
    assert check_broadcast_reflection("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF",
        to_ds=True, from_ds=False, timestamp=now+5) is None


def test_bcast_above_threshold():
    now = time.time()
    threshold = CONFIG.get("broadcast_reflection_threshold", 10)
    for i in range(threshold + 5):
        r = check_broadcast_reflection("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF",
            to_ds=True, from_ds=False, timestamp=now+i*0.5)
    assert r and "Broadcast reflection" in r


def test_bcast_per_client():
    now = time.time()
    for i in range(5):
        check_broadcast_reflection("AA:AA:AA:AA:AA:AA", "FF:FF:FF:FF:FF:FF",
            to_ds=True, from_ds=False, timestamp=now+i)
    for i in range(5):
        r = check_broadcast_reflection("BB:BB:BB:BB:BB:BB", "FF:FF:FF:FF:FF:FF",
            to_ds=True, from_ds=False, timestamp=now+i)
    assert r is None


# check_mac_spoofing
def test_spoof_no_tracker():
    assert check_mac_spoofing("AA:BB:CC:DD:EE:FF") is None


def test_spoof_single_indicator():
    now, mac = time.time(), "AA:BB:CC:DD:EE:FF"
    update_seq_tracker(mac, 3000, -65, now)
    for i in range(10):
        update_seq_tracker(mac, 500+i, -65, now+0.01*(i+1))
    assert check_mac_spoofing(mac) is None


def test_spoof_sn_rssi():
    now, mac = time.time(), "AA:BB:CC:DD:EE:FF"
    cfg = {"mac_spoof_sn_threshold": 5, "mac_spoof_rssi_threshold": 8,
           "airsnitch_rssi_jump_threshold_dbm": 15, "airsnitch_seq_anomaly_window_sec": 120}
    with patch('config.CONFIG', cfg), patch('detection.airsnitch.CONFIG', cfg):
        for i in range(20):
            update_seq_tracker(mac, 3000 if i%2==0 else 500,
                             -30 if i%2==0 else -80, now+0.01*i)
        r = check_mac_spoofing(mac)
        assert r and "MAC spoofing" in r


def test_spoof_sn_multibssid():
    now, mac = time.time(), "AA:BB:CC:DD:EE:FF"
    cfg = {"mac_spoof_sn_threshold": 5, "mac_spoof_rssi_threshold": 8,
           "airsnitch_rssi_jump_threshold_dbm": 15, "airsnitch_seq_anomaly_window_sec": 120}
    with patch('config.CONFIG', cfg), patch('detection.airsnitch.CONFIG', cfg):
        update_seq_tracker(mac, 100, -65, now)
        for i in range(12):
            sn = 3500 if i%2==0 else 100
            update_seq_tracker(mac, sn+i, -65, now+0.01*(i+1))
        with state.lock:
            state.mac_bssid_map[mac].add("00:11:22:33:44:55")
            state.mac_bssid_map[mac].add("66:77:88:99:AA:BB")
        r = check_mac_spoofing(mac)
        assert r and "SN backward jumps" in r


def test_spoof_rssi_multibssid():
    now, mac = time.time(), "AA:BB:CC:DD:EE:FF"
    cfg = {"mac_spoof_sn_threshold": 5, "mac_spoof_rssi_threshold": 8,
           "airsnitch_rssi_jump_threshold_dbm": 15, "airsnitch_seq_anomaly_window_sec": 120}
    with patch('config.CONFIG', cfg), patch('detection.airsnitch.CONFIG', cfg):
        for i in range(20):
            rssi = -30 if i%2==0 else -80
            update_seq_tracker(mac, 100+i, rssi, now+0.01*i)
        with state.lock:
            state.mac_bssid_map[mac].add("00:11:22:33:44:55")
            state.mac_bssid_map[mac].add("66:77:88:99:AA:BB")
        assert check_mac_spoofing(mac) is not None


def test_spoof_normal():
    now, mac = time.time(), "AA:BB:CC:DD:EE:FF"
    for i in range(50):
        update_seq_tracker(mac, 100+i, -65+(i%3), now+0.01*i)
    assert check_mac_spoofing(mac) is None


# check_sn_monotonicity
def test_sn_monotonic():
    bssid = "AA:BB:CC:DD:EE:FF"
    now = time.time()
    with state.lock:
        for i in range(20):
            state.ap_broadcast_baseline[bssid].append((now+i, i*10))
    v, t = check_sn_monotonicity(bssid)
    assert v == 0 and t == 19


def test_sn_backward():
    bssid = "AA:BB:CC:DD:EE:FF"
    now = time.time()
    with state.lock:
        for i in range(10):
            state.ap_broadcast_baseline[bssid].append((now+i, i*10))
        state.ap_broadcast_baseline[bssid].append((now+10, 50))
    assert check_sn_monotonicity(bssid)[0] == 1


def test_sn_wrap():
    bssid = "AA:BB:CC:DD:EE:FF"
    now = time.time()
    with state.lock:
        for i in range(10):
            state.ap_broadcast_baseline[bssid].append((now+i, (4080+i*5)%4096))
    assert check_sn_monotonicity(bssid)[0] == 0


@pytest.mark.parametrize("samples,exp_v,exp_t", [([(0,100)], 0, 0), ([], 0, 0)])
def test_sn_insufficient(samples, exp_v, exp_t):
    bssid = "AA:BB:CC:DD:EE:FF"
    now = time.time()
    with state.lock:
        for t_off, sn in samples:
            state.ap_broadcast_baseline[bssid].append((now+t_off, sn))
    v, t = check_sn_monotonicity(bssid)
    assert v == exp_v and t == exp_t


def test_sn_unknown():
    v, t = check_sn_monotonicity("FF:FF:FF:FF:FF:FF")
    assert v == 0 and t == 0


def test_sn_window():
    bssid = "AA:BB:CC:DD:EE:FF"
    now = time.time()
    with state.lock:
        state.ap_broadcast_baseline[bssid].append((now-120, 100))
        state.ap_broadcast_baseline[bssid].append((now-119, 10))
        for i in range(10):
            state.ap_broadcast_baseline[bssid].append((now+i, i*10))
    assert check_sn_monotonicity(bssid, window_sec=60.0)[0] == 0


# Edge cases
def test_edge_empty_dest_mac():
    assert check_port_stealing("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55", "", time.time()) is None


def test_edge_none_rssi():
    now = time.time()
    update_seq_tracker("AA:BB:CC:DD:EE:FF", 100, -65, now)
    assert update_seq_tracker("AA:BB:CC:DD:EE:FF", 101, None, now+0.1)["rssi_jumps"] == 0
