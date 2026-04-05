import io
import json
import os
import struct
import time
import unittest
import tempfile
from unittest.mock import patch

from config import CONFIG
from state import state

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


def _pcap_header():
    hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    return hdr + struct.pack("<IIII", int(time.time()), 0, 0, 0)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class PcapAPIBase(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.db_patchers = [
            patch("web.routes_core.db_read", return_value=[]),
            patch("web.routes_sensor.db_read", return_value=[]),
            patch("web.routes_ops.db_read", return_value=[]),
            patch("web.routes_ops_notes.db_read", return_value=[]),
            patch("web.routes_ops_device.db_read", return_value=[]),
        ]
        for p in self.db_patchers:
            p.start()
        self.upload_dir = tempfile.mkdtemp()
        self._orig_up = CONFIG.get("pcap_upload_dir")
        self._orig_cap = CONFIG.get("pcap_dir")
        CONFIG["pcap_upload_dir"] = self.upload_dir
        CONFIG["pcap_dir"] = os.path.join(self.upload_dir, "captures")
        os.makedirs(CONFIG["pcap_dir"], exist_ok=True)
        register_routes(self.app)
        self.client = self.app.test_client()

    def tearDown(self):
        for p in self.db_patchers:
            p.stop()
        CONFIG["pcap_upload_dir"] = self._orig_up
        CONFIG["pcap_dir"] = self._orig_cap
        import shutil
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def _upload(self, name="test.pcap"):
        data = {"file": (io.BytesIO(_pcap_header()), name)}
        return self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPcapUpload(PcapAPIBase):

    def test_upload_valid(self):
        resp = self._upload("test.pcap")
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        self.assertEqual(body["status"], "ok")
        self.assertNotIn("path", body)

    def test_upload_extensions(self):
        for name, ok in [("t.pcap", True), ("t.pcapng", True),
                         ("t.cap", True), ("t.exe", False)]:
            code = 200 if ok else 400
            self.assertEqual(self._upload(name).status_code, code)

    def test_upload_no_file(self):
        self.assertEqual(self.client.post("/api/pcap/upload", data={},
                         content_type="multipart/form-data").status_code, 400)

    def test_upload_sanitizes(self):
        for name in ["../../etc/passwd.pcap", ".hidden.pcap"]:
            resp = self._upload(name)
            self.assertEqual(resp.status_code, 200)
            fn = json.loads(resp.data)["filename"]
            self.assertNotIn("..", fn)
            self.assertNotIn("/", fn)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPcapListDelete(PcapAPIBase):

    _confirm = {"X-Confirm": "yes"}

    def test_list(self):
        self.assertEqual(self.client.get("/api/pcap/list").get_json()["files"], [])
        self._upload("a.pcap")
        self._upload("b.pcap")
        files = [f["filename"] for f in self.client.get("/api/pcap/list").get_json()["files"]]
        self.assertEqual(len(files), 2)

    def test_delete_single(self):
        self._upload("kill.pcap")
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "kill.pcap"}),
            content_type="application/json", headers=self._confirm)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(self.client.get("/api/pcap/list").get_json()["files"]), 0)

    def test_delete_all(self):
        self._upload("a.pcap")
        self._upload("b.pcap")
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"all": True}),
            content_type="application/json", headers=self._confirm)
        self.assertEqual(r.get_json()["deleted"], 2)

    def test_delete_errors(self):
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "nope.pcap"}),
            content_type="application/json", headers=self._confirm)
        self.assertEqual(r.status_code, 404)

    def test_delete_no_confirm(self):
        self.assertEqual(self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "test.pcap"}),
            content_type="application/json").status_code, 403)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPcapReplayAPI(PcapAPIBase):

    _confirm = {"X-Confirm": "yes"}

    def _up(self):
        r = self.client.post("/api/pcap/upload",
            data={"file": (io.BytesIO(_pcap_header()), "t.pcap")},
            content_type="multipart/form-data")
        return json.loads(r.data)["filename"]

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_start(self, m):
        m.start_queue.return_value = (True, "")
        r = self.client.post("/api/pcap/replay/start",
            data=json.dumps({"filename": self._up(), "speed": 0}),
            content_type="application/json", headers=self._confirm)
        self.assertEqual(r.status_code, 200)

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_traversal(self, m):
        r = self.client.post("/api/pcap/replay/start",
            data=json.dumps({"filename": "../../etc/passwd"}),
            content_type="application/json", headers=self._confirm)
        self.assertIn(r.status_code, [400, 404])
        m.start_queue.assert_not_called()

    def test_replay_no_filename(self):
        self.assertEqual(self.client.post("/api/pcap/replay/start",
            data=json.dumps({}), content_type="application/json",
            headers=self._confirm).status_code, 400)

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_cmds(self, m):
        m.stop.return_value = (True, "")
        m.get_status.return_value = {"running": False, "packets_replayed": 0,
                                      "errors": 0, "finished": False}
        self.assertEqual(self.client.post("/api/pcap/replay/stop",
                         headers=self._confirm).status_code, 200)
        self.assertEqual(self.client.get("/api/pcap/replay/status").status_code, 200)

    @patch("web.routes_sensor.db_read")
    def test_export(self, m):
        cols = ["timestamp", "bssid", "ssid", "vendor", "signal_dbm", "dist_ft",
                "jitter_ms", "entropy", "anomaly_type", "lat", "lon", "channel",
                "frequency", "frame_type", "he_capable", "security", "device_type",
                "mfp_capable", "is_randomized_mac"]
        m.return_value = [tuple(range(len(cols)))]
        before = set(os.listdir(CONFIG["pcap_dir"]))
        self.assertEqual(self.client.get("/api/export/csv").status_code, 200)
        self.assertEqual(set(os.listdir(CONFIG["pcap_dir"])), before)


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestIngestMode(PcapAPIBase):

    _confirm = {"X-Confirm": "yes"}

    def test_modes(self):
        for mode in ["pcap", "live"]:
            r = self.client.post("/api/setup/ingest-mode",
                data=json.dumps({"mode": mode}),
                content_type="application/json", headers=self._confirm)
            self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.post("/api/setup/ingest-mode",
            data=json.dumps({"mode": "bad"}),
            content_type="application/json", headers=self._confirm).status_code, 400)
        self.assertEqual(self.client.post("/api/setup/ingest-mode",
            data=json.dumps({"mode": "pcap"}),
            content_type="application/json").status_code, 403)


class TestPcapReplayEngine(unittest.TestCase):

    def test_bad_pcap(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(b"BAD")
            f.flush()
            self.assertFalse(engine.start(f.name)[0])
        os.unlink(f.name)

    def test_good_pcap(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            with patch.object(engine, '_replay_queue_loop'):
                self.assertTrue(engine.start(f.name)[0])
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)

    def test_missing_file(self):
        from engines.pcap_replay import PcapReplayEngine
        self.assertFalse(PcapReplayEngine().start("/nonexistent/x.pcap")[0])

    def test_stop_idle(self):
        from engines.pcap_replay import PcapReplayEngine
        self.assertFalse(PcapReplayEngine().stop()[0])

    def test_status(self):
        from engines.pcap_replay import PcapReplayEngine
        s = PcapReplayEngine().get_status()
        self.assertFalse(s["running"])
        self.assertEqual(s["packets_replayed"], 0)

    def test_double_start(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            with patch.object(engine, '_replay_queue_loop'):
                ok1, ok2 = engine.start(f.name)[0], engine.start(f.name)[0]
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)
        self.assertTrue(ok1)
        self.assertFalse(ok2)


class TestStateReset(unittest.TestCase):

    def test_reset(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        state.device_history["a"] = "b"
        state.recent_alerts.append("h")
        cb = lambda x: x
        state._alert_callbacks.append(cb)
        engine.reset_state()
        self.assertEqual(len(state.device_history), 0)
        self.assertEqual(len(state.recent_alerts), 0)
        self.assertIn(cb, state._alert_callbacks)


class TestLifecycle(unittest.TestCase):

    def test_operations(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            with patch.object(engine, '_replay_queue_loop'):
                engine.start(f.name)
                self.assertEqual(engine._thread.name, "PcapReplay")
            def fake(*args):
                engine._stop_event.wait(timeout=5)
                with engine._lock:
                    engine.running = False
            with patch.object(engine, '_replay_queue_loop', side_effect=fake):
                ok, _ = engine.stop()
                self.assertTrue(ok)
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)




@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestFeatureGating(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app = Flask(__name__)
        with patch("web.routes_core.db_read", return_value=[]), \
             patch("web.routes_sensor.db_read", return_value=[]), \
             patch("web.routes_ops.db_read", return_value=[]), \
             patch("web.routes_ops_notes.db_read", return_value=[]), \
             patch("web.routes_ops_device.db_read", return_value=[]):
            register_routes(app)
        cls.client = app.test_client()

    def setUp(self):
        CONFIG["ingest_mode"] = "pcap"

    def tearDown(self):
        CONFIG["ingest_mode"] = "live"

    def test_blocked(self):
        eps = [
            ("post", "/api/system/monitor/start", {"interface": "wlan0"}),
            ("post", "/api/system/monitor/stop", None),
            ("post", "/api/system/ble/start", {"interface": "hci0"}),
            ("post", "/api/system/ble/stop", None),
            ("post", "/api/pcap/start", None),
            ("post", "/api/pcap/stop", None),
            ("post", "/api/countermeasures/toggle", None),
        ]
        for method, path, body in eps:
            fn = getattr(self.client, method)
            kw = {"content_type": "application/json", "headers": {"X-Confirm": "yes"}}
            if body:
                kw["data"] = json.dumps(body)
            self.assertEqual(fn(path, **kw).status_code, 409)

    def test_live_mode(self):
        CONFIG["ingest_mode"] = "live"
        r = self.client.post("/api/system/monitor/start",
            content_type="application/json", headers={"X-Confirm": "yes"},
            data=json.dumps({"interface": "wlan0"}))
        self.assertNotEqual(r.status_code, 409)


if __name__ == "__main__":
    unittest.main()
