"""
Tests for PCAP replay mode: upload endpoint, replay start/stop/status,
ingest mode API, path traversal prevention, magic byte validation.
"""

import io
import json
import os
import struct
import time
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import CONFIG
from state import state

try:
    from flask import Flask
    from web.routes import register_routes
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


# ── Helpers ──────────────────────────────────────────────────────

def _pcap_header():
    """Minimal valid libpcap file header (24 bytes) + one empty packet."""
    # Global header: magic, version 2.4, timezone 0, sigfigs 0, snaplen 65535, linktype 1 (Ethernet)
    hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    # Packet header: ts_sec, ts_usec, incl_len=0, orig_len=0
    pkt = struct.pack("<IIII", int(time.time()), 0, 0, 0)
    return hdr + pkt


def _not_a_pcap():
    """Random bytes that aren't a valid PCAP."""
    return b"NOT_A_PCAP_FILE_AT_ALL_1234567890"


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class PcapAPIBase(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10MB for tests

        self.db_patchers = [
            patch("web.routes_core.db_read", return_value=[]),
            patch("web.routes_sensor.db_read", return_value=[]),
            patch("web.routes_ops.db_read", return_value=[]),
        ]
        self.mock_dbs = [p.start() for p in self.db_patchers]

        # Use a temp upload dir
        import tempfile
        self.upload_dir = tempfile.mkdtemp()
        self._orig_upload_dir = CONFIG.get("pcap_upload_dir")
        self._orig_pcap_dir = CONFIG.get("pcap_dir")
        CONFIG["pcap_upload_dir"] = self.upload_dir
        CONFIG["pcap_dir"] = os.path.join(self.upload_dir, "captures")
        os.makedirs(CONFIG["pcap_dir"], exist_ok=True)

        register_routes(self.app)
        self.client = self.app.test_client()

    def tearDown(self):
        for p in self.db_patchers:
            p.stop()
        CONFIG["pcap_upload_dir"] = self._orig_upload_dir
        CONFIG["pcap_dir"] = self._orig_pcap_dir
        # Clean up temp dir
        import shutil
        shutil.rmtree(self.upload_dir, ignore_errors=True)


# ══════════════════════════════════════════════════════════════════
#  Upload endpoint tests
# ══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPcapUpload(PcapAPIBase):

    def test_upload_valid_pcap(self):
        data = {"file": (io.BytesIO(_pcap_header()), "test_capture.pcap")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["filename"], "test_capture.pcap")
        self.assertIn("size_kb", body)
        # Must NOT contain absolute path
        self.assertNotIn("path", body)

    def test_upload_no_file(self):
        resp = self.client.post("/api/pcap/upload", data={}, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("No file", json.loads(resp.data)["error"])

    def test_upload_wrong_extension(self):
        data = {"file": (io.BytesIO(b"test"), "malware.exe")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 400)
        self.assertIn(".pcap", json.loads(resp.data)["error"])

    def test_upload_pcapng_extension(self):
        # pcapng magic: 0x0a0d0d0a
        pcapng_hdr = struct.pack("<I", 0x0a0d0d0a) + b"\x00" * 20
        data = {"file": (io.BytesIO(pcapng_hdr), "capture.pcapng")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200)

    def test_upload_cap_extension(self):
        data = {"file": (io.BytesIO(_pcap_header()), "wireshark.cap")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200)

    def test_upload_sanitizes_path_traversal(self):
        """Filenames with ../ should be sanitized by secure_filename."""
        data = {"file": (io.BytesIO(_pcap_header()), "../../etc/passwd.pcap")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        # secure_filename strips path components
        self.assertNotIn("..", body["filename"])
        self.assertNotIn("/", body["filename"])

    def test_upload_sanitizes_dotfile(self):
        """Leading-dot filenames should be sanitized."""
        data = {"file": (io.BytesIO(_pcap_header()), ".hidden.pcap")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        # secure_filename strips leading dots
        self.assertFalse(body["filename"].startswith("."))

    def test_upload_empty_filename(self):
        data = {"file": (io.BytesIO(_pcap_header()), "")}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 400)

    def test_upload_rejects_when_incoming_file_would_exceed_quota(self):
        original_quota = CONFIG.get("pcap_upload_quota_gb", 10)
        try:
            CONFIG["pcap_upload_quota_gb"] = 0.0000001  # ~107 bytes
            with open(os.path.join(self.upload_dir, "existing.pcap"), "wb") as f:
                f.write(b"x" * 90)

            data = {"file": (io.BytesIO(_pcap_header()), "new_capture.pcap")}
            resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")

            self.assertEqual(resp.status_code, 400)
            self.assertIn("quota", json.loads(resp.data)["error"].lower())
        finally:
            CONFIG["pcap_upload_quota_gb"] = original_quota


# ══════════════════════════════════════════════════════════════════
#  PCAP list and delete endpoint tests
# ══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPcapListDelete(PcapAPIBase):

    _confirm = {"X-Confirm": "yes"}

    def _upload(self, name="test.pcap"):
        data = {"file": (io.BytesIO(_pcap_header()), name)}
        return self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")

    def test_list_empty(self):
        r = self.client.get("/api/pcap/list")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["files"], [])

    def test_list_after_upload(self):
        self._upload("a.pcap")
        self._upload("b.pcap")
        r = self.client.get("/api/pcap/list")
        files = r.get_json()["files"]
        names = [f["filename"] for f in files]
        self.assertIn("a.pcap", names)
        self.assertIn("b.pcap", names)
        self.assertEqual(len(files), 2)

    def test_delete_single(self):
        self._upload("kill_me.pcap")
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "kill_me.pcap"}),
            content_type="application/json",
            headers=self._confirm)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["filename"], "kill_me.pcap")
        # Verify gone
        files = self.client.get("/api/pcap/list").get_json()["files"]
        self.assertEqual(len(files), 0)

    def test_delete_nonexistent(self):
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "nope.pcap"}),
            content_type="application/json",
            headers=self._confirm)
        self.assertEqual(r.status_code, 404)

    def test_delete_all(self):
        self._upload("a.pcap")
        self._upload("b.pcap")
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"all": True}),
            content_type="application/json",
            headers=self._confirm)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["deleted"], 2)
        files = self.client.get("/api/pcap/list").get_json()["files"]
        self.assertEqual(len(files), 0)

    def test_delete_path_traversal(self):
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "../../etc/passwd"}),
            content_type="application/json",
            headers=self._confirm)
        # secure_filename strips traversal, resulting file won't exist
        self.assertIn(r.status_code, [403, 404])

    def test_delete_requires_confirmation(self):
        r = self.client.post("/api/pcap/delete",
            data=json.dumps({"filename": "test.pcap"}),
            content_type="application/json")
        self.assertEqual(r.status_code, 403)


# ══════════════════════════════════════════════════════════════════
#  Replay start/stop/status endpoint tests
# ══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestPcapReplayAPI(PcapAPIBase):

    def _upload_file(self, filename="test.pcap"):
        """Helper: upload a valid PCAP and return the filename."""
        data = {"file": (io.BytesIO(_pcap_header()), filename)}
        resp = self.client.post("/api/pcap/upload", data=data, content_type="multipart/form-data")
        return json.loads(resp.data)["filename"]

    _confirm = {"X-Confirm": "yes"}

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_start_with_filename(self, mock_engine):
        mock_engine.start_queue.return_value = (True, "Replay started")
        fname = self._upload_file()
        resp = self.client.post("/api/pcap/replay/start",
                                data=json.dumps({"filename": fname, "speed": 0}),
                                content_type="application/json",
                                headers=self._confirm)
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        self.assertEqual(body["status"], "ok")
        # Verify the engine was called with paths inside upload_dir
        call_args = mock_engine.start_queue.call_args
        called_paths = call_args[0][0]  # start_queue receives a list
        self.assertTrue(all(p.startswith(self.upload_dir) for p in called_paths))

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_start_rejects_path_traversal(self, mock_engine):
        """A filename like ../../etc/passwd should be sanitized by secure_filename.
        The traversal is stripped, resulting in 'etc_passwd' which doesn't exist.
        The route returns 404 before start_queue is ever called."""
        resp = self.client.post("/api/pcap/replay/start",
                                data=json.dumps({"filename": "../../etc/passwd"}),
                                content_type="application/json",
                                headers=self._confirm)
        body = json.loads(resp.data)
        # secure_filename strips traversal → resolves inside upload_dir → file not found → 404
        self.assertIn(resp.status_code, [400, 404])
        # start_queue should never be called for a missing file
        mock_engine.start_queue.assert_not_called()

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_start_accepts_capture_directory_file(self, mock_engine):
        mock_engine.start_queue.return_value = (True, "Replay started")
        capture_path = os.path.join(CONFIG["pcap_dir"], "capture_only.pcap")
        with open(capture_path, "wb") as f:
            f.write(_pcap_header())

        resp = self.client.post(
            "/api/pcap/replay/start",
            data=json.dumps({"filename": "capture_only.pcap", "speed": 0}),
            content_type="application/json",
            headers=self._confirm,
        )
        self.assertEqual(resp.status_code, 200)
        called_paths = mock_engine.start_queue.call_args[0][0]
        self.assertTrue(all(p.startswith(CONFIG["pcap_dir"]) for p in called_paths))

    def test_replay_start_no_filename(self):
        resp = self.client.post("/api/pcap/replay/start",
                                data=json.dumps({}),
                                content_type="application/json",
                                headers=self._confirm)
        self.assertEqual(resp.status_code, 400)

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_stop(self, mock_engine):
        mock_engine.stop.return_value = (True, "Replay stopped")
        resp = self.client.post("/api/pcap/replay/stop", headers=self._confirm)
        self.assertEqual(resp.status_code, 200)

    @patch("engines.pcap_replay.replay_engine")
    def test_replay_status(self, mock_engine):
        mock_engine.get_status.return_value = {
            "running": False, "finished": False, "pcap_path": "",
            "packets_replayed": 0, "total_packets": 0, "current_pass": 0,
            "errors": 0, "elapsed_sec": 0, "packets_per_sec": 0,
        }
        resp = self.client.get("/api/pcap/replay/status")
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        self.assertIn("running", body)
        self.assertIn("packets_replayed", body)

    @patch("web.routes_sensor.db_read")
    def test_export_csv_does_not_create_capture_residue(self, mock_db_read):
        cols = [
            "timestamp", "bssid", "ssid", "vendor", "signal_dbm", "dist_ft",
            "jitter_ms", "entropy", "anomaly_type", "lat", "lon", "channel",
            "frequency", "frame_type", "he_capable", "security", "device_type",
            "mfp_capable", "is_randomized_mac",
        ]
        mock_db_read.return_value = [tuple(range(len(cols)))]
        before = set(os.listdir(CONFIG["pcap_dir"]))

        resp = self.client.get("/api/export/csv")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(set(os.listdir(CONFIG["pcap_dir"])), before)

    @patch("web.routes_sensor.db_read")
    def test_export_alerts_does_not_create_capture_residue(self, mock_db_read):
        mock_db_read.return_value = [(time.time(), "AA:BB:CC:DD:EE:FF", "TEST", "HIGH", "details")]
        before = set(os.listdir(CONFIG["pcap_dir"]))

        resp = self.client.get("/api/export/alerts")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(set(os.listdir(CONFIG["pcap_dir"])), before)


# ══════════════════════════════════════════════════════════════════
#  Ingest mode endpoint tests
# ══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestIngestMode(PcapAPIBase):

    _confirm = {"X-Confirm": "yes"}

    def test_set_pcap_mode(self):
        resp = self.client.post("/api/setup/ingest-mode",
                                data=json.dumps({"mode": "pcap"}),
                                content_type="application/json",
                                headers=self._confirm)
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.data)
        self.assertEqual(body["ingest_mode"], "pcap")
        self.assertEqual(CONFIG["ingest_mode"], "pcap")

    def test_set_live_mode(self):
        resp = self.client.post("/api/setup/ingest-mode",
                                data=json.dumps({"mode": "live"}),
                                content_type="application/json",
                                headers=self._confirm)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(CONFIG["ingest_mode"], "live")

    def test_invalid_mode_rejected(self):
        resp = self.client.post("/api/setup/ingest-mode",
                                data=json.dumps({"mode": "evil"}),
                                content_type="application/json",
                                headers=self._confirm)
        self.assertEqual(resp.status_code, 400)

    def test_empty_mode_rejected(self):
        resp = self.client.post("/api/setup/ingest-mode",
                                data=json.dumps({}),
                                content_type="application/json",
                                headers=self._confirm)
        self.assertEqual(resp.status_code, 400)

    def test_ingest_mode_requires_confirmation(self):
        resp = self.client.post("/api/setup/ingest-mode",
                                data=json.dumps({"mode": "pcap"}),
                                content_type="application/json")
        self.assertEqual(resp.status_code, 403)


# ══════════════════════════════════════════════════════════════════
#  PcapReplayEngine unit tests
# ══════════════════════════════════════════════════════════════════

class TestPcapReplayEngine(unittest.TestCase):

    def test_magic_byte_validation_rejects_non_pcap(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_not_a_pcap())
            f.flush()
            ok, msg = engine.start(f.name)
        os.unlink(f.name)
        self.assertFalse(ok)
        self.assertIn("valid PCAP", msg)

    def test_magic_byte_validation_accepts_pcap(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            # Patch the thread start so we don't actually replay
            with patch.object(engine, '_replay_queue_loop'):
                ok, msg = engine.start(f.name)
        # Clean up
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)
        self.assertTrue(ok)

    def test_start_rejects_missing_file(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        ok, msg = engine.start("/nonexistent/path.pcap")
        self.assertFalse(ok)
        self.assertIn("not found", msg)

    def test_stop_when_not_running(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        ok, msg = engine.stop()
        self.assertFalse(ok)
        self.assertIn("No replay", msg)

    def test_status_initial_state(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        s = engine.get_status()
        self.assertFalse(s["running"])
        self.assertFalse(s["finished"])
        self.assertEqual(s["packets_replayed"], 0)

    def test_double_start_rejected(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            with patch.object(engine, '_replay_queue_loop'):
                ok1, _ = engine.start(f.name)
                ok2, msg2 = engine.start(f.name)
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertIn("already", msg2)


# ══════════════════════════════════════════════════════════════════
#  State reset tests
# ══════════════════════════════════════════════════════════════════

class TestPcapStateReset(unittest.TestCase):

    def test_reset_clears_device_history(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        state.device_history["aa:bb:cc:dd:ee:ff"] = "dummy"
        engine.reset_state()
        self.assertEqual(len(state.device_history), 0)

    def test_reset_clears_alerts(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        state.recent_alerts.append("dummy_alert")
        state._alert_cooldowns["key"] = 12345.0
        engine.reset_state()
        self.assertEqual(len(state.recent_alerts), 0)
        self.assertEqual(len(state._alert_cooldowns), 0)

    def test_reset_preserves_alert_callbacks(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        cb = lambda x: x
        state._alert_callbacks.append(cb)
        engine.reset_state()
        self.assertIn(cb, state._alert_callbacks)

    def test_reset_clears_detection_state(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()
        state.mac_bssid_map["aa:bb"].add("test_bssid")
        state.chain_candidates[("a", "b")] = "dummy"
        engine.reset_state()
        self.assertEqual(len(state.mac_bssid_map), 0)
        self.assertEqual(len(state.chain_candidates), 0)


# ══════════════════════════════════════════════════════════════════
#  Replay engine lifecycle tests
# ══════════════════════════════════════════════════════════════════

class TestPcapReplayLifecycle(unittest.TestCase):

    def test_start_launches_thread(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            # Patch _replay_queue_loop so thread runs but does nothing
            with patch.object(engine, '_replay_queue_loop'):
                ok, msg = engine.start(f.name)
                self.assertTrue(ok)
                self.assertTrue(engine.running)
                self.assertIsNotNone(engine._thread)
                self.assertEqual(engine._thread.name, "PcapReplay")
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)

    def test_stop_ends_running_replay(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()

            # Make _replay_queue_loop block until stop event
            def fake_loop(*args):
                engine._stop_event.wait(timeout=5.0)
                with engine._lock:
                    engine.running = False
                    engine.finished = True

            with patch.object(engine, '_replay_queue_loop', side_effect=fake_loop):
                ok, _ = engine.start(f.name)
                self.assertTrue(ok)
                self.assertTrue(engine.running)

                ok_stop, _ = engine.stop()
                self.assertTrue(ok_stop)
                self.assertFalse(engine.running)
        os.unlink(f.name)

    def test_status_reflects_progress(self):
        from engines.pcap_replay import PcapReplayEngine
        engine = PcapReplayEngine()

        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(_pcap_header())
            f.flush()
            with patch.object(engine, '_replay_queue_loop'):
                engine.start(f.name)
                engine.packets_replayed = 42
                engine.errors = 3
                s = engine.get_status()
                self.assertTrue(s["running"])
                self.assertEqual(s["packets_replayed"], 42)
                self.assertEqual(s["errors"], 3)
        engine._stop_event.set()
        engine.running = False
        os.unlink(f.name)


# ══════════════════════════════════════════════════════════════════
#  Dead config removal verification
# ══════════════════════════════════════════════════════════════════

class TestDeadConfigRemoved(unittest.TestCase):

    def test_pcap_replay_path_not_in_defaults(self):
        """pcap_replay_path was removed — verify it's gone from DEFAULTS."""
        from config import DEFAULTS
        self.assertNotIn("pcap_replay_path", DEFAULTS)

    @unittest.skipUnless(HAS_FLASK, "flask not installed")
    def test_setup_complete_pcap_mode_no_auto_replay(self):
        """In PCAP mode, setup/complete should NOT try to start a replay."""
        app = Flask(__name__)
        app.config["TESTING"] = True
        with patch("web.routes_core.db_read", return_value=[]), \
             patch("web.routes_sensor.db_read", return_value=[]), \
             patch("web.routes_ops.db_read", return_value=[]):
            register_routes(app)
            client = app.test_client()
            CONFIG["ingest_mode"] = "pcap"
            CONFIG["setup_complete"] = False
            try:
                resp = client.post("/api/setup/complete", headers={"X-Confirm": "yes"})
                body = json.loads(resp.data)
                self.assertEqual(body["services"]["mode"], "pcap")
                self.assertEqual(body["services"]["status"], "ok")
            finally:
                CONFIG["ingest_mode"] = "live"
                CONFIG["setup_complete"] = False


# ══════════════════════════════════════════════════════════════════
#  API feature gating tests (require_live_mode)
# ══════════════════════════════════════════════════════════════════

@unittest.skipUnless(HAS_FLASK, "flask not installed")
class TestFeatureGating(unittest.TestCase):
    """Hardware endpoints return 409 in PCAP replay mode."""

    @classmethod
    def setUpClass(cls):
        app = Flask(__name__)
        app.config["TESTING"] = True
        with patch("web.routes_core.db_read", return_value=[]), \
             patch("web.routes_sensor.db_read", return_value=[]), \
             patch("web.routes_ops.db_read", return_value=[]):
            register_routes(app)
        cls.app = app
        cls.client = app.test_client()

    def setUp(self):
        CONFIG["ingest_mode"] = "pcap"

    def tearDown(self):
        CONFIG["ingest_mode"] = "live"

    def _assert_blocked(self, method, url, json_body=None):
        fn = getattr(self.client, method)
        kwargs = {"content_type": "application/json", "headers": {"X-Confirm": "yes"}}
        if json_body:
            kwargs["data"] = json.dumps(json_body)
        resp = fn(url, **kwargs)
        self.assertEqual(resp.status_code, 409, f"{method.upper()} {url} should be blocked in PCAP mode")
        body = json.loads(resp.data)
        self.assertIn("PCAP replay", body["error"])

    def test_monitor_start_blocked(self):
        self._assert_blocked("post", "/api/system/monitor/start", {"interface": "wlan0"})

    def test_monitor_stop_blocked(self):
        self._assert_blocked("post", "/api/system/monitor/stop")

    def test_ble_start_blocked(self):
        self._assert_blocked("post", "/api/system/ble/start", {"interface": "hci0"})

    def test_ble_stop_blocked(self):
        self._assert_blocked("post", "/api/system/ble/stop")

    def test_pcap_capture_start_blocked(self):
        self._assert_blocked("post", "/api/pcap/start")

    def test_pcap_capture_stop_blocked(self):
        self._assert_blocked("post", "/api/pcap/stop")

    def test_countermeasures_blocked(self):
        self._assert_blocked("post", "/api/countermeasures/toggle")

    def test_allowed_in_live_mode(self):
        """Verify endpoints are NOT blocked in live mode."""
        CONFIG["ingest_mode"] = "live"
        # monitor/start will fail (no hardware) but should NOT return 409
        resp = self.client.post("/api/system/monitor/start",
                                content_type="application/json",
                                headers={"X-Confirm": "yes"},
                                data=json.dumps({"interface": "wlan0"}))
        self.assertNotEqual(resp.status_code, 409)


if __name__ == "__main__":
    unittest.main()
