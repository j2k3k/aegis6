"""
Tests for oui.classify_by_name — Device subtype inference from SSID/BLE names.
"""

import unittest

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from oui import classify_by_name, DEVICE_SUBTYPES, NAME_SUBTYPE_RULES


# ═══════════════════════════════════════════════════════════════════
#  classify_by_name: edge cases
# ═══════════════════════════════════════════════════════════════════

class TestClassifyByNameEdgeCases(unittest.TestCase):

    def test_empty_string(self):
        r = classify_by_name("")
        self.assertIsNone(r["subtype"])
        self.assertEqual(r["subtype_label"], "")
        self.assertIsNone(r["class_hint"])

    def test_none_input(self):
        r = classify_by_name(None)
        self.assertIsNone(r["subtype"])

    def test_no_match(self):
        r = classify_by_name("RandomDeviceName12345")
        self.assertIsNone(r["subtype"])
        self.assertEqual(r["subtype_label"], "")
        self.assertIsNone(r["class_hint"])

    def test_case_insensitive(self):
        r1 = classify_by_name("ROKU TV")
        r2 = classify_by_name("roku tv")
        r3 = classify_by_name("Roku Tv")
        self.assertEqual(r1["subtype"], r2["subtype"])
        self.assertEqual(r1["subtype"], r3["subtype"])


# ═══════════════════════════════════════════════════════════════════
#  classify_by_name: vehicle detection
# ═══════════════════════════════════════════════════════════════════

class TestClassifyVehicles(unittest.TestCase):

    def test_sync(self):
        r = classify_by_name("SYNC 3")
        self.assertEqual(r["subtype"], "car")
        self.assertEqual(r["subtype_label"], "Vehicle")

    def test_car_brands(self):
        for brand in ["Ford Fusion", "Toyota Camry", "BMW X5", "Tesla Model 3",
                       "Honda Civic", "Hyundai Sonata"]:
            r = classify_by_name(brand)
            self.assertEqual(r["subtype"], "car", f"Failed for: {brand}")

    def test_car_no_class_override(self):
        """Vehicles shouldn't force a device_class override."""
        r = classify_by_name("Tesla Model 3")
        self.assertIsNone(r["class_hint"])


# ═══════════════════════════════════════════════════════════════════
#  classify_by_name: IoT devices with class_hint
# ═══════════════════════════════════════════════════════════════════

class TestClassifyIoT(unittest.TestCase):

    def test_security_camera_forces_iot(self):
        r = classify_by_name("Reolink RLC-810A")
        self.assertEqual(r["subtype"], "camera")
        self.assertEqual(r["class_hint"], "iot")

    def test_smart_tv_forces_iot(self):
        r = classify_by_name("Roku TV")
        self.assertEqual(r["subtype"], "tv")
        self.assertEqual(r["class_hint"], "iot")

    def test_printer_forces_iot(self):
        r = classify_by_name("HP OfficeJet Pro 9015")
        self.assertEqual(r["subtype"], "printer")
        self.assertEqual(r["class_hint"], "iot")

    def test_smart_lock_forces_iot(self):
        r = classify_by_name("August Smart Lock")
        self.assertEqual(r["subtype"], "lock")
        self.assertEqual(r["class_hint"], "iot")

    def test_thermostat_forces_iot(self):
        r = classify_by_name("Nest Thermostat")
        self.assertEqual(r["subtype"], "hvac")
        self.assertEqual(r["class_hint"], "iot")

    def test_speaker_forces_iot(self):
        r = classify_by_name("Sonos One")
        self.assertEqual(r["subtype"], "speaker")
        self.assertEqual(r["class_hint"], "iot")


# ═══════════════════════════════════════════════════════════════════
#  classify_by_name: consumer electronics
# ═══════════════════════════════════════════════════════════════════

class TestClassifyConsumer(unittest.TestCase):

    def test_headphones(self):
        for name in ["AirPods Pro", "Bose QC45", "Sony WH-1000XM5", "Jabra Elite 85t"]:
            r = classify_by_name(name)
            self.assertEqual(r["subtype"], "headphone", f"Failed for: {name}")

    def test_gaming(self):
        for name in ["PlayStation 5", "Xbox Series X", "Nintendo Switch"]:
            r = classify_by_name(name)
            self.assertEqual(r["subtype"], "game", f"Failed for: {name}")

    def test_gaming_forces_client(self):
        r = classify_by_name("PS5")
        self.assertEqual(r["class_hint"], "client")

    def test_drone(self):
        r = classify_by_name("DJI Mavic 3")
        self.assertEqual(r["subtype"], "drone")

    def test_wearable(self):
        for name in ["Apple Watch", "Fitbit Sense", "Garmin Venu"]:
            r = classify_by_name(name)
            self.assertEqual(r["subtype"], "watch", f"Failed for: {name}")

    def test_tracker(self):
        for name in ["AirTag", "SmartTag", "Tile Pro"]:
            r = classify_by_name(name)
            self.assertEqual(r["subtype"], "tracker", f"Failed for: {name}")

    def test_medical(self):
        r = classify_by_name("Dexcom G7")
        self.assertEqual(r["subtype"], "medical")
        self.assertEqual(r["class_hint"], "iot")


# ═══════════════════════════════════════════════════════════════════
#  classify_by_name: priority ordering
# ═══════════════════════════════════════════════════════════════════

class TestClassifyPriority(unittest.TestCase):

    def test_garmin_dash_is_dashcam_not_watch(self):
        """'GARMIN DASH' should match dashcam rule before the watch 'GARMIN' rule."""
        r = classify_by_name("Garmin Dash Cam 67W")
        self.assertEqual(r["subtype"], "dashcam")

    def test_garmin_alone_is_watch(self):
        r = classify_by_name("Garmin Fenix 7")
        self.assertEqual(r["subtype"], "watch")

    def test_all_subtypes_have_labels(self):
        """Every subtype used in rules must exist in DEVICE_SUBTYPES."""
        for _, subtype, _ in NAME_SUBTYPE_RULES:
            self.assertIn(subtype, DEVICE_SUBTYPES,
                          f"Subtype '{subtype}' in rules but not in DEVICE_SUBTYPES")


# ═══════════════════════════════════════════════════════════════════
#  classify_by_name: false-positive resistance
# ═══════════════════════════════════════════════════════════════════

class TestClassifyFalsePositives(unittest.TestCase):

    def test_cambium_is_not_camera(self):
        """Cambium (an AP vendor) should not match camera rules."""
        r = classify_by_name("Cambium Networks")
        self.assertNotEqual(r["subtype"], "camera")

    def test_generic_office_name(self):
        r = classify_by_name("OfficeWiFi-5G")
        self.assertIsNone(r["subtype"])

    def test_ssid_with_password(self):
        r = classify_by_name("MyHomeNetwork_2.4G")
        self.assertIsNone(r["subtype"])


if __name__ == "__main__":
    unittest.main()
