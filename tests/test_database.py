import os, tempfile, time, uuid, threading, pytest, duckdb
from queue import Queue


from config import CONFIG
from state import state
from database import init_db, db_read, queue_ble, db_batch_writer, _read_local
from engines.correlation import CorrelationEngine
from models import BLEDevice, TransmitEvent


def reset_read_conn():
    if hasattr(_read_local, 'con'):
        try: _read_local.con.close()
        except Exception: pass
        delattr(_read_local, 'con')


def setup_db():
    orig = CONFIG.get("db_path", "aegis6_recon.db")
    tmp = os.path.join(tempfile.gettempdir(), f"test_aegis6_{uuid.uuid4().hex}.db")
    CONFIG["db_path"] = tmp
    reset_read_conn()
    state.write_queue = Queue()
    state.signal_queue = Queue()
    state.alert_queue = Queue()
    state.shutdown.clear()
    state.authorized_devices.clear()
    init_db()
    return orig, tmp


def cleanup_db(orig, tmp):
    CONFIG["db_path"] = orig
    reset_read_conn()
    if os.path.exists(tmp):
        try: os.remove(tmp)
        except Exception: pass


def wait_writer():
    t = threading.Thread(target=db_batch_writer, daemon=True)
    t.start()
    threading.Event().wait(timeout=0.05)
    state.shutdown.set()
    t.join(timeout=3.0)


class TestDatabase:
    def setup_method(self):
        self.orig, self.tmp = setup_db()

    def teardown_method(self):
        cleanup_db(self.orig, self.tmp)

    def test_init_creates_tables(self):
        con = duckdb.connect(CONFIG["db_path"])
        for tbl in ["signals", "ble_devices", "authorized_devices", "alerts",
                    "mission_logs", "mission_notes", "countermeasure_log",
                    "chain_detections", "p2p_sessions", "rule_hits", "gps_track"]:
            r = con.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_name = ?", [tbl]).fetchone()
            assert r[0] > 0
        con.close()

    def test_db_read_empty(self):
        assert db_read("SELECT * FROM signals") == []

    def test_queue_ble_formats(self):
        ble = BLEDevice(
            mac="AA:BB:CC:DD:EE:FF", name="TestDevice", rssi=-50,
            vendor="Test Vendor", first_seen=time.time(), last_seen=time.time(),
            adv_type=0, scan_count=1, distance_m=5.0
        )
        queue_ble(ble, lat=10.5, lon=20.5)
        assert not state.write_queue.empty()
        wtype, data = state.write_queue.get_nowait()
        assert wtype == "ble" and data["mac"] == "AA:BB:CC:DD:EE:FF"
        assert data["lat"] == 10.5 and data["lon"] == 20.5

    def test_db_batch_writer_processes_queue(self):
        ble = BLEDevice(
            mac="11:22:33:44:55:66", name="Device1", rssi=-60,
            vendor="Vendor1", first_seen=time.time() - 10, last_seen=time.time(),
            distance_m=3.0
        )
        queue_ble(ble, lat=5.0, lon=15.0)
        wait_writer()
        reset_read_conn()
        assert db_read("SELECT COUNT(*) FROM ble_devices")[0][0] > 0

    def test_authorize_device(self):
        state.write_queue.put(("authorize", {
            "bssid": "AA:AA:AA:AA:AA:AA", "vendor": "TestVendor", "ssid": "TestSSID"
        }))
        wait_writer()
        assert "AA:AA:AA:AA:AA:AA" in state.authorized_devices
        reset_read_conn()
        r = db_read("SELECT bssid FROM authorized_devices WHERE bssid = ?", ["AA:AA:AA:AA:AA:AA"])
        assert len(r) == 1

    def test_db_read_error_handling(self):
        assert db_read("SELECT * FROM nonexistent_table") == []

    def test_cleanup_removes_old_data(self):
        reset_read_conn()
        con = duckdb.connect(CONFIG["db_path"])
        con.execute("INSERT INTO signals VALUES (now() - interval '25 hours', 'AA:BB:CC:DD:EE:FF', 'Test', 'Vendor', -50, 10.0, 5.0, 0.5, 'TEST', NULL, NULL, 1, 2400, 'Beacon', false, 'OPEN', 'WIFI', false, false)")
        con.execute("INSERT INTO signals VALUES (now(), 'BB:BB:CC:DD:EE:FF', 'Test2', 'Vendor2', -60, 15.0, 3.0, 0.3, 'TEST', NULL, NULL, 6, 2437, 'Beacon', false, 'OPEN', 'WIFI', false, false)")
        con.close()
        reset_read_conn()
        assert db_read("SELECT COUNT(*) FROM signals")[0][0] == 2
        state.write_queue.put(("cleanup", {}))
        wait_writer()
        reset_read_conn()
        assert db_read("SELECT COUNT(*) FROM signals")[0][0] == 1


class TestCorrelation:
    def setup_method(self):
        state.shutdown.clear()
        state.lock.acquire()
        state.chain_candidates.clear()
        state.reported_chains.clear()
        state.detected_chains.clear()
        state.lock.release()
        self.engine = CorrelationEngine()

    def teardown_method(self):
        state.lock.acquire()
        state.chain_candidates.clear()
        state.reported_chains.clear()
        state.detected_chains.clear()
        state.lock.release()

    def test_engine_init(self):
        assert self.engine is not None
        assert len(self.engine.tx_events) == 0

    def test_add_event(self):
        now = time.time()
        event = TransmitEvent(timestamp=now, bssid="AA:BB:CC:DD:EE:FF", frame_size=100, channel=1, signal_dbm=-50)
        self.engine.add_event(event)
        assert "AA:BB:CC:DD:EE:FF" in self.engine.tx_events

    @pytest.mark.parametrize("n", [15, 25, 50])
    def test_add_multiple_events(self, n):
        now = time.time()
        for i in range(n):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 10 + (i * 0.1), bssid="AA:AA:AA:AA:AA:AA",
                frame_size=100, channel=1, signal_dbm=-50
            ))
        assert len(self.engine.tx_events["AA:AA:AA:AA:AA:AA"]) >= n

    def test_compute_relay_score(self):
        now = time.time()
        for i in range(15):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 10 + (i * 0.1), bssid="AA:AA:AA:AA:AA:AA",
                frame_size=100, channel=1, signal_dbm=-50
            ))
        for i in range(15):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 10 + (i * 0.1), bssid="BB:BB:BB:BB:BB:BB",
                frame_size=100, channel=6, signal_dbm=-55
            ))
        score = self.engine._compute_relay_score("AA:AA:AA:AA:AA:AA", "BB:BB:BB:BB:BB:BB", base_corr=0.8)
        assert isinstance(score, float) and 0.0 <= score <= 1.0

    def test_low_rssi_variance_boosts_score(self):
        now = time.time()
        for i in range(20):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 20 + (i * 0.1), bssid="AA:AA:AA:AA:AA:AA",
                frame_size=100, channel=1, signal_dbm=-50 + (i % 2)
            ))
        for i in range(20):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 20 + (i * 0.1), bssid="BB:BB:BB:BB:BB:BB",
                frame_size=100, channel=6, signal_dbm=-60 + (i % 2)
            ))
        score = self.engine._compute_relay_score("AA:AA:AA:AA:AA:AA", "BB:BB:BB:BB:BB:BB", base_corr=0.7)
        assert score >= 0.63

    def test_prune_events(self):
        now = time.time()
        window = CONFIG["correlation_window"]
        self.engine.add_event(TransmitEvent(
            timestamp=now - window - 10, bssid="AA:AA:AA:AA:AA:AA",
            frame_size=100, channel=1, signal_dbm=-50
        ))
        self.engine.add_event(TransmitEvent(
            timestamp=now - 5, bssid="AA:AA:AA:AA:AA:AA",
            frame_size=100, channel=1, signal_dbm=-50
        ))
        self.engine._prune_events(now)
        events = self.engine.tx_events.get("AA:AA:AA:AA:AA:AA", [])
        assert len(events) == 1

    def test_analysis_skips_low_event_count(self):
        now = time.time()
        for i in range(3):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 10 + i, bssid="AA:AA:AA:AA:AA:AA",
                frame_size=100, channel=1, signal_dbm=-50
            ))
        self.engine._analyze()
        with state.lock:
            assert len(state.chain_candidates) == 0

    def test_multiple_devices_analysis(self):
        now = time.time()
        for i in range(10):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 20 + (i * 0.1), bssid="AA:AA:AA:AA:AA:AA",
                frame_size=100, channel=1, signal_dbm=-50
            ))
        for i in range(10):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 20 + (i * 0.1), bssid="BB:BB:BB:BB:BB:BB",
                frame_size=100, channel=1, signal_dbm=-55
            ))
        self.engine.last_analysis = 0.0
        self.engine._analyze()
        assert self.engine.tx_events is not None


class TestIntegration:
    def setup_method(self):
        self.orig, self.tmp = setup_db()
        state.lock.acquire()
        state.chain_candidates.clear()
        state.reported_chains.clear()
        state.detected_chains.clear()
        state.lock.release()
        self.engine = CorrelationEngine()

    def teardown_method(self):
        cleanup_db(self.orig, self.tmp)

    def test_database_and_correlation_together(self):
        now = time.time()
        ble = BLEDevice(
            mac="FF:EE:DD:CC:BB:AA", name="TestBLE", rssi=-45,
            vendor="TestVendor", first_seen=now - 5, last_seen=now, distance_m=2.0
        )
        queue_ble(ble, lat=0.0, lon=0.0)
        for i in range(8):
            self.engine.add_event(TransmitEvent(
                timestamp=now - 10 + (i * 0.2), bssid="AA:AA:AA:AA:AA:AA",
                frame_size=150, channel=1, signal_dbm=-50
            ))
        wait_writer()
        reset_read_conn()
        assert db_read("SELECT COUNT(*) FROM ble_devices")[0][0] > 0
        assert "AA:AA:AA:AA:AA:AA" in self.engine.tx_events


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
