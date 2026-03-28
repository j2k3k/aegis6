"""
Tests for aegis6.heatmap_export — Signal heatmap data export.
"""

import os
import json
import csv
import time
import tempfile
import shutil
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from heatmap_export import (
    export_heatmap_csv, export_heatmap_geojson, export_heatmap_kml,
    get_signal_summary, _signal_to_kml_color, _xml_escape,
    _query_signal_data,
)


SAMPLE_ROWS = [
    # (timestamp, bssid, ssid, signal_dbm, lat, lon, channel, frequency, security, vendor, he_capable)
    (1700000000, "AA:BB:CC:DD:EE:01", "TestNet", -55, 37.7749, -122.4194, 6, 2437, "WPA3", "Cisco", True),
    (1700000010, "AA:BB:CC:DD:EE:02", "OpenNet", -75, 37.7750, -122.4195, 11, 2462, "OPEN", "Ubiquiti", False),
    (1700000020, "AA:BB:CC:DD:EE:01", "TestNet", -60, 37.7751, -122.4196, 6, 2437, "WPA3", "Cisco", True),
]


class TestQuerySignalData(unittest.TestCase):
    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_returns_dicts(self, mock_db):
        data = _query_signal_data()
        self.assertEqual(len(data), 3)
        self.assertEqual(data[0]["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertEqual(data[0]["signal_dbm"], -55)
        self.assertEqual(data[0]["lat"], 37.7749)

    @patch("heatmap_export.db_read", return_value=[])
    def test_empty_data(self, mock_db):
        data = _query_signal_data()
        self.assertEqual(len(data), 0)


class TestExportCSV(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_csv_created(self, mock_db):
        path = os.path.join(self.tmpdir, "test.csv")
        result = export_heatmap_csv(filepath=path)
        self.assertEqual(result, path)
        self.assertTrue(os.path.exists(path))

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_csv_content(self, mock_db):
        path = os.path.join(self.tmpdir, "test.csv")
        export_heatmap_csv(filepath=path)
        with open(path) as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        self.assertEqual(len(rows), 3)
        self.assertIn("bssid", rows[0])
        self.assertIn("lat", rows[0])
        self.assertIn("signal_dbm", rows[0])

    @patch("heatmap_export.db_read", return_value=[])
    def test_csv_empty_data(self, mock_db):
        result = export_heatmap_csv(filepath=os.path.join(self.tmpdir, "empty.csv"))
        self.assertEqual(result, "")


class TestExportGeoJSON(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_geojson_structure(self, mock_db):
        path = os.path.join(self.tmpdir, "test.geojson")
        export_heatmap_geojson(filepath=path)
        with open(path) as f:
            data = json.load(f)
        self.assertEqual(data["type"], "FeatureCollection")
        self.assertEqual(len(data["features"]), 3)

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_geojson_feature_format(self, mock_db):
        path = os.path.join(self.tmpdir, "test.geojson")
        export_heatmap_geojson(filepath=path)
        with open(path) as f:
            data = json.load(f)
        feat = data["features"][0]
        self.assertEqual(feat["type"], "Feature")
        self.assertEqual(feat["geometry"]["type"], "Point")
        self.assertEqual(len(feat["geometry"]["coordinates"]), 2)
        # GeoJSON uses [lon, lat]
        self.assertAlmostEqual(feat["geometry"]["coordinates"][1], 37.7749)

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_geojson_properties(self, mock_db):
        path = os.path.join(self.tmpdir, "test.geojson")
        export_heatmap_geojson(filepath=path)
        with open(path) as f:
            data = json.load(f)
        props = data["features"][0]["properties"]
        self.assertIn("bssid", props)
        self.assertIn("signal_dbm", props)
        self.assertIn("security", props)

    @patch("heatmap_export.db_read", return_value=[])
    def test_geojson_empty(self, mock_db):
        result = export_heatmap_geojson(filepath=os.path.join(self.tmpdir, "e.geojson"))
        self.assertEqual(result, "")


class TestExportKML(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_kml_created(self, mock_db):
        path = os.path.join(self.tmpdir, "test.kml")
        result = export_heatmap_kml(filepath=path)
        self.assertEqual(result, path)

    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_kml_contains_placemarks(self, mock_db):
        path = os.path.join(self.tmpdir, "test.kml")
        export_heatmap_kml(filepath=path)
        with open(path) as f:
            content = f.read()
        self.assertIn("<Placemark>", content)
        self.assertIn("<coordinates>", content)
        self.assertEqual(content.count("<Placemark>"), 3)

    @patch("heatmap_export.db_read", return_value=[])
    def test_kml_empty(self, mock_db):
        result = export_heatmap_kml(filepath=os.path.join(self.tmpdir, "e.kml"))
        self.assertEqual(result, "")


class TestSignalSummary(unittest.TestCase):
    @patch("heatmap_export.db_read", return_value=SAMPLE_ROWS)
    def test_summary_structure(self, mock_db):
        s = get_signal_summary()
        self.assertEqual(s["count"], 3)
        self.assertEqual(s["unique_bssids"], 2)
        self.assertEqual(s["signal_min"], -75)
        self.assertEqual(s["signal_max"], -55)

    @patch("heatmap_export.db_read", return_value=[])
    def test_summary_empty(self, mock_db):
        s = get_signal_summary()
        self.assertEqual(s["count"], 0)


class TestHelpers(unittest.TestCase):
    def test_signal_to_color_strong(self):
        self.assertEqual(_signal_to_kml_color(-40), "ff00ff00")  # Green

    def test_signal_to_color_moderate(self):
        self.assertEqual(_signal_to_kml_color(-70), "ff0080ff")  # Orange

    def test_signal_to_color_weak(self):
        self.assertEqual(_signal_to_kml_color(-90), "ff000080")  # Dark red

    def test_xml_escape(self):
        self.assertEqual(_xml_escape('a<b>c&d"e'), "a&lt;b&gt;c&amp;d&quot;e")

    def test_xml_escape_clean(self):
        self.assertEqual(_xml_escape("hello"), "hello")


if __name__ == "__main__":
    unittest.main()
