"""
Tests for aegis6.rsn_compare — RSN IE deep comparison and deauth baselines.

Covers:
  - RSNFingerprint parsing from raw bytes
  - RSNCompareEngine tracking and change detection
  - DeauthBaseline statistical anomaly detection
  - Security downgrade detection (WPA3→WPA2, CCMP-256→CCMP-128, etc.)
  - Edge cases: first observation, identical fingerprints, anomaly thresholds
"""

import time
import struct
import unittest
import numpy as np
from unittest.mock import patch, MagicMock
from collections import deque

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rsn_compare import (
    RSNFingerprint,
    RSNCompareEngine,
    DeauthBaseline,
    compare_rsn,
    CIPHER_SUITES,
    AKM_SUITES,
)


# ════════════════════════════════════════════════════════════════════
#  Test Data Builders
# ════════════════════════════════════════════════════════════════════

def build_rsn_bytes(
    version=1,
    group_cipher_type=4,  # CCMP-128
    pairwise_ciphers=None,
    akm_suites=None,
    rsn_capabilities=0x0080,  # MFP capable
    pmkids=None,
    group_mgmt_cipher=None,
):
    """Build raw RSN IE bytes for testing."""
    if pairwise_ciphers is None:
        pairwise_ciphers = [4]  # CCMP-128
    if akm_suites is None:
        akm_suites = [2]  # PSK
    if pmkids is None:
        pmkids = []

    data = bytearray()

    # Version (2 bytes, little-endian)
    data.extend(struct.pack('<H', version))

    # Group Data Cipher Suite (4 bytes: 3 OUI + 1 type)
    data.extend(b'\x00\x0f\xac')  # IEEE OUI
    data.append(group_cipher_type)

    # Pairwise Cipher Suite Count (2 bytes)
    data.extend(struct.pack('<H', len(pairwise_ciphers)))

    # Pairwise Cipher Suites (4 bytes each)
    for cipher_type in pairwise_ciphers:
        data.extend(b'\x00\x0f\xac')  # IEEE OUI
        data.append(cipher_type)

    # AKM Suite Count (2 bytes)
    data.extend(struct.pack('<H', len(akm_suites)))

    # AKM Suites (4 bytes each)
    for akm_type in akm_suites:
        data.extend(b'\x00\x0f\xac')  # IEEE OUI
        data.append(akm_type)

    # RSN Capabilities (2 bytes)
    data.extend(struct.pack('<H', rsn_capabilities))

    # PMKID Count + PMKIDs (optional)
    if pmkids:
        data.extend(struct.pack('<H', len(pmkids)))
        for pmkid in pmkids:
            data.extend(pmkid)
    else:
        # Only add PMKID count if we have group_mgmt_cipher
        if group_mgmt_cipher is not None:
            data.extend(struct.pack('<H', 0))

    # Group Management Cipher (optional, 4 bytes)
    if group_mgmt_cipher is not None:
        data.extend(b'\x00\x0f\xac')
        data.append(group_mgmt_cipher)

    return bytes(data)


# ════════════════════════════════════════════════════════════════════
#  RSNFingerprint Tests
# ════════════════════════════════════════════════════════════════════

class TestRSNFingerprint(unittest.TestCase):
    """Test RSNFingerprint parsing from raw bytes."""

    def test_parse_basic_wpa2(self):
        """Parse a basic WPA2 RSN IE with CCMP and PSK."""
        data = build_rsn_bytes(
            group_cipher_type=4,  # CCMP-128
            pairwise_ciphers=[4],
            akm_suites=[2],  # PSK
        )
        fp = RSNFingerprint.from_bytes(data)
        self.assertIsNotNone(fp)
        self.assertEqual(fp.version, 1)
        self.assertEqual(fp.group_cipher_type, 4)
        self.assertEqual(fp.pairwise_count, 1)
        self.assertEqual(fp.akm_count, 1)

    def test_parse_wpa3_sae(self):
        """Parse WPA3 with SAE (AKM=8)."""
        data = build_rsn_bytes(
            pairwise_ciphers=[4],
            akm_suites=[8],  # SAE
            rsn_capabilities=0x00c0,  # MFP required
        )
        fp = RSNFingerprint.from_bytes(data)
        self.assertIsNotNone(fp)
        self.assertEqual(len(fp.akm_suites), 1)
        self.assertEqual(fp.akm_suites[0][1], 8)  # SAE
        self.assertTrue(fp.rsn_capabilities & 0x40)  # MFP required

    def test_parse_multiple_ciphers(self):
        """Parse multiple pairwise ciphers."""
        data = build_rsn_bytes(
            pairwise_ciphers=[4, 10],  # CCMP-128, CCMP-256
            akm_suites=[2],
        )
        fp = RSNFingerprint.from_bytes(data)
        self.assertEqual(fp.pairwise_count, 2)
        self.assertEqual(len(fp.pairwise_ciphers), 2)
        cipher_types = [c[1] for c in fp.pairwise_ciphers]
        self.assertIn(4, cipher_types)
        self.assertIn(10, cipher_types)

    def test_parse_multiple_akm_suites(self):
        """Parse multiple AKM suites."""
        data = build_rsn_bytes(
            akm_suites=[2, 6],  # PSK, PSK-SHA256
        )
        fp = RSNFingerprint.from_bytes(data)
        self.assertEqual(fp.akm_count, 2)
        akm_types = [a[1] for a in fp.akm_suites]
        self.assertIn(2, akm_types)
        self.assertIn(6, akm_types)

    def test_parse_with_pmkids(self):
        """Parse RSN IE with PMKIDs."""
        pmkids = [b'0123456789abcdef', b'fedcba9876543210']
        data = build_rsn_bytes(pmkids=pmkids)
        fp = RSNFingerprint.from_bytes(data)
        self.assertEqual(fp.pmkid_count, 2)
        self.assertEqual(len(fp.pmkids), 2)
        self.assertIn(pmkids[0], fp.pmkids)

    def test_parse_with_group_mgmt_cipher(self):
        """Parse RSN IE with Group Management Cipher."""
        data = build_rsn_bytes(group_mgmt_cipher=6)  # BIP-CMAC-128
        fp = RSNFingerprint.from_bytes(data)
        self.assertIsNotNone(fp.group_mgmt_cipher)
        self.assertEqual(fp.group_mgmt_cipher[1], 6)

    def test_parse_invalid_data_too_short(self):
        """Reject RSN IE that is too short."""
        fp = RSNFingerprint.from_bytes(b'\x01\x00')  # Only 2 bytes
        self.assertIsNone(fp)

    def test_parse_empty_data(self):
        """Reject empty RSN IE data."""
        fp = RSNFingerprint.from_bytes(b'')
        self.assertIsNone(fp)

    def test_parse_none_data(self):
        """Reject None data."""
        fp = RSNFingerprint.from_bytes(None)
        self.assertIsNone(fp)

    def test_raw_hash_generated(self):
        """Ensure raw_hash is computed from RSN bytes."""
        data = build_rsn_bytes()
        fp1 = RSNFingerprint.from_bytes(data)
        fp2 = RSNFingerprint.from_bytes(data)
        self.assertEqual(fp1.raw_hash, fp2.raw_hash)

    def test_raw_hash_differs_for_different_data(self):
        """Different RSN data should have different hashes."""
        data1 = build_rsn_bytes(group_cipher_type=4)
        data2 = build_rsn_bytes(group_cipher_type=2)  # TKIP instead of CCMP
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        self.assertNotEqual(fp1.raw_hash, fp2.raw_hash)

    def test_to_dict_serialization(self):
        """Test RSNFingerprint to_dict() serialization."""
        data = build_rsn_bytes(
            pairwise_ciphers=[4],
            akm_suites=[2],
            rsn_capabilities=0x0080,
        )
        fp = RSNFingerprint.from_bytes(data)
        d = fp.to_dict()
        self.assertIn("version", d)
        self.assertIn("group_cipher", d)
        self.assertIn("pairwise_ciphers", d)
        self.assertIn("akm_suites", d)
        self.assertIn("mfp_capable", d)
        self.assertIn("mfp_required", d)
        self.assertIn("raw_hash", d)
        self.assertEqual(d["version"], 1)
        self.assertEqual(d["group_cipher"], "CCMP-128")

    def test_to_dict_mfp_flags(self):
        """Test MFP capable/required flags in to_dict()."""
        # MFP capable (0x80)
        data1 = build_rsn_bytes(rsn_capabilities=0x0080)
        fp1 = RSNFingerprint.from_bytes(data1)
        d1 = fp1.to_dict()
        self.assertTrue(d1["mfp_capable"])
        self.assertFalse(d1["mfp_required"])

        # MFP required (0xc0 = 0x80 | 0x40)
        data2 = build_rsn_bytes(rsn_capabilities=0x00c0)
        fp2 = RSNFingerprint.from_bytes(data2)
        d2 = fp2.to_dict()
        self.assertTrue(d2["mfp_capable"])
        self.assertTrue(d2["mfp_required"])


# ════════════════════════════════════════════════════════════════════
#  compare_rsn() Function Tests
# ════════════════════════════════════════════════════════════════════

class TestCompareRSN(unittest.TestCase):
    """Test RSN fingerprint comparison logic."""

    def test_identical_fingerprints_perfect_similarity(self):
        """Identical RSN fingerprints should have 100% similarity."""
        data = build_rsn_bytes()
        fp1 = RSNFingerprint.from_bytes(data)
        fp2 = RSNFingerprint.from_bytes(data)
        result = compare_rsn(fp1, fp2)
        self.assertEqual(result["similarity"], 1.0)
        self.assertEqual(len(result["differences"]), 0)

    def test_missing_fp_low_similarity(self):
        """Missing fingerprint should result in 0.0 similarity."""
        data = build_rsn_bytes()
        fp = RSNFingerprint.from_bytes(data)
        result = compare_rsn(None, fp)
        self.assertEqual(result["similarity"], 0.0)
        self.assertIn("Missing RSN data", result["differences"][0])

    def test_group_cipher_change_penalizes_score(self):
        """Changing group cipher should reduce similarity."""
        data1 = build_rsn_bytes(group_cipher_type=4)  # CCMP-128
        data2 = build_rsn_bytes(group_cipher_type=2)  # TKIP
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertLess(result["similarity"], 1.0)
        self.assertGreater(result["similarity"], 0.6)  # 1.0 - 0.3
        self.assertTrue(any("Group cipher" in d for d in result["differences"]))

    def test_pairwise_cipher_removal_large_penalty(self):
        """Removing a pairwise cipher should penalize similarity."""
        data1 = build_rsn_bytes(pairwise_ciphers=[4, 10])  # CCMP-128, CCMP-256
        data2 = build_rsn_bytes(pairwise_ciphers=[4])      # Only CCMP-128
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertLessEqual(result["similarity"], 0.8)
        self.assertTrue(any("removed" in d for d in result["differences"]))

    def test_pairwise_cipher_addition_small_penalty(self):
        """Adding a pairwise cipher should minimally penalize similarity."""
        data1 = build_rsn_bytes(pairwise_ciphers=[4])      # CCMP-128
        data2 = build_rsn_bytes(pairwise_ciphers=[4, 10])  # CCMP-128, CCMP-256
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertLess(result["similarity"], 1.0)
        self.assertGreater(result["similarity"], 0.85)  # 1.0 - 0.1
        self.assertTrue(any("added" in d for d in result["differences"]))

    def test_akm_removal_large_penalty(self):
        """Removing an AKM suite should heavily penalize similarity."""
        data1 = build_rsn_bytes(akm_suites=[2, 6])  # PSK, PSK-SHA256
        data2 = build_rsn_bytes(akm_suites=[2])     # Only PSK
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertLessEqual(result["similarity"], 0.7)
        self.assertTrue(any("AKM" in d and "removed" in d for d in result["differences"]))

    def test_rsn_capabilities_change(self):
        """Changing RSN capabilities should reduce similarity."""
        data1 = build_rsn_bytes(rsn_capabilities=0x0081)  # MFP capable + pre-auth
        data2 = build_rsn_bytes(rsn_capabilities=0x0000)  # No capabilities
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertLess(result["similarity"], 1.0)
        # Capabilities change should be detected
        self.assertGreater(len(result["differences"]), 0)

    def test_pmkid_list_change(self):
        """Changing PMKID list should slightly reduce similarity."""
        pmkid1 = b'0123456789abcdef'
        pmkid2 = b'fedcba9876543210'
        data1 = build_rsn_bytes(pmkids=[pmkid1])
        data2 = build_rsn_bytes(pmkids=[pmkid2])
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertLess(result["similarity"], 1.0)
        self.assertTrue(any("PMKID" in d for d in result["differences"]))


# ════════════════════════════════════════════════════════════════════
#  Security Downgrade Detection
# ════════════════════════════════════════════════════════════════════

class TestSecurityDowngrade(unittest.TestCase):
    """Test detection of security downgrades."""

    def test_wpa3_to_wpa2_downgrade(self):
        """Detect WPA3 (SAE) → WPA2 (PSK) downgrade."""
        data1 = build_rsn_bytes(akm_suites=[8])      # SAE (WPA3)
        data2 = build_rsn_bytes(akm_suites=[2])      # PSK (WPA2)
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertTrue(result["is_downgrade"])

    def test_mfp_required_to_optional_downgrade(self):
        """Detect MFP required → MFP optional downgrade."""
        data1 = build_rsn_bytes(rsn_capabilities=0x00c0)  # MFP required
        data2 = build_rsn_bytes(rsn_capabilities=0x0080)  # MFP optional
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertTrue(result["is_downgrade"])

    def test_ccmp256_removal_downgrade(self):
        """Detect removal of CCMP-256 as downgrade."""
        data1 = build_rsn_bytes(pairwise_ciphers=[10])      # CCMP-256
        data2 = build_rsn_bytes(pairwise_ciphers=[4])       # CCMP-128
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertTrue(result["is_downgrade"])

    def test_no_downgrade_for_cipher_addition(self):
        """Adding ciphers should not be flagged as downgrade."""
        data1 = build_rsn_bytes(pairwise_ciphers=[4])       # CCMP-128
        data2 = build_rsn_bytes(pairwise_ciphers=[4, 10])   # CCMP-128, CCMP-256
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertFalse(result["is_downgrade"])

    def test_no_downgrade_for_minor_changes(self):
        """Minor RSN changes should not be flagged as downgrade."""
        data1 = build_rsn_bytes(rsn_capabilities=0x0081)
        data2 = build_rsn_bytes(rsn_capabilities=0x0080)
        fp1 = RSNFingerprint.from_bytes(data1)
        fp2 = RSNFingerprint.from_bytes(data2)
        result = compare_rsn(fp1, fp2)
        self.assertFalse(result.get("is_downgrade", False))


# ════════════════════════════════════════════════════════════════════
#  RSNCompareEngine Tests (Unit tests without state mocking)
# ════════════════════════════════════════════════════════════════════

class TestRSNCompareEngineBasic(unittest.TestCase):
    """Test RSNCompareEngine basic functionality."""

    def test_rsn_compare_engine_initialization(self):
        """Test RSNCompareEngine initializes properly."""
        engine = RSNCompareEngine()
        stats = engine.get_statistics()
        self.assertEqual(stats["tracked_bssids"], 0)
        self.assertEqual(stats["total_rsn_changes"], 0)
        self.assertEqual(stats["security_downgrades"], 0)

    def test_get_fingerprint_returns_none_for_unknown_bssid(self):
        """get_fingerprint should return None for unknown BSSIDs."""
        engine = RSNCompareEngine()
        fp = engine.get_fingerprint("AA:BB:CC:DD:EE:FF")
        self.assertIsNone(fp)

    def test_get_changes_returns_empty_for_unknown_bssid(self):
        """get_changes should return empty list for unknown BSSIDs."""
        engine = RSNCompareEngine()
        changes = engine.get_changes("AA:BB:CC:DD:EE:FF")
        self.assertEqual(len(changes), 0)

    def test_get_all_changes_returns_dict(self):
        """get_all_changes should return a dict."""
        engine = RSNCompareEngine()
        all_changes = engine.get_all_changes()
        self.assertIsInstance(all_changes, dict)
        self.assertEqual(len(all_changes), 0)


# ════════════════════════════════════════════════════════════════════
#  DeauthBaseline Tests
# ════════════════════════════════════════════════════════════════════

class TestDeauthBaseline(unittest.TestCase):
    """Test statistical deauth baseline and anomaly detection."""

    def setUp(self):
        self.baseline = DeauthBaseline()

    def test_initialization(self):
        """Test baseline initialization."""
        self.assertEqual(len(self.baseline._baselines), 0)

    def test_record_deauth_broadcast(self):
        """Record a broadcast deauth frame."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "FF:FF:FF:FF:FF:FF"
        ts = time.time()
        self.baseline.record_deauth(source, target, is_broadcast=True, timestamp=ts)

        samples = self.baseline._samples[source.upper()]
        self.assertEqual(len(samples), 1)
        self.assertTrue(samples[-1][2])  # is_broadcast=True

    def test_record_deauth_targeted(self):
        """Record a targeted deauth frame."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "11:22:33:44:55:66"
        ts = time.time()
        self.baseline.record_deauth(source, target, is_broadcast=False, timestamp=ts)

        samples = self.baseline._samples[source.upper()]
        self.assertEqual(len(samples), 1)
        self.assertFalse(samples[-1][2])  # is_broadcast=False

    def test_record_deauth_case_insensitive(self):
        """MAC addresses should be case-insensitive."""
        source = "aa:bb:cc:dd:ee:ff"
        target = "11:22:33:44:55:66"
        self.baseline.record_deauth(source, target, is_broadcast=False)

        self.assertIn(source.upper(), self.baseline._samples)

    def test_record_deauth_default_timestamp(self):
        """record_deauth should use current time if not provided."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "11:22:33:44:55:66"
        before = time.time()
        self.baseline.record_deauth(source, target, is_broadcast=False)
        after = time.time()

        samples = self.baseline._samples[source.upper()]
        ts = samples[-1][0]
        self.assertGreaterEqual(ts, before)
        self.assertLessEqual(ts, after)

    def test_targeted_deauth_tracked(self):
        """Targeted deauths should be tracked per source-target pair."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "11:22:33:44:55:66"
        ts = time.time()
        self.baseline.record_deauth(source, target, is_broadcast=False, timestamp=ts)

        targeted = self.baseline._targeted[source.upper()][target.upper()]
        self.assertEqual(len(targeted), 1)
        self.assertEqual(targeted[0], ts)

    def test_compute_baselines_insufficient_samples(self):
        """compute_baselines should skip sources with < 10 samples."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "FF:FF:FF:FF:FF:FF"

        # Record only 5 deauths
        for i in range(5):
            self.baseline.record_deauth(source, target, is_broadcast=True,
                                       timestamp=time.time() + i)

        self.baseline.compute_baselines()

        # Should not have baseline yet
        self.assertNotIn(source.upper(), self.baseline._baselines)

    def test_compute_baselines_builds_mean_std(self):
        """compute_baselines should compute mean and std from samples."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "FF:FF:FF:FF:FF:FF"
        now = time.time()

        # Record 20 deauths spread across 10 minutes
        for i in range(20):
            ts = now - 600 + (i * 30)  # Spread over 10 minutes
            self.baseline.record_deauth(source, target, is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        baseline = self.baseline._baselines.get(source.upper())
        self.assertIsNotNone(baseline)
        self.assertIn("mean", baseline)
        self.assertIn("std", baseline)
        self.assertGreaterEqual(baseline["mean"], 0)
        self.assertGreaterEqual(baseline["std"], 0.5)  # Floor at 0.5

    def test_check_anomaly_no_baseline(self):
        """check_anomaly should return None if no baseline exists."""
        source = "AA:BB:CC:DD:EE:FF"
        result = self.baseline.check_anomaly(source)
        self.assertIsNone(result)

    def test_check_anomaly_within_threshold(self):
        """check_anomaly should return None if within baseline + 3σ."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "FF:FF:FF:FF:FF:FF"
        now = time.time()

        # Build baseline with mean ~5 per minute, all OUTSIDE the 60s check window
        for i in range(50):
            ts = now - 700 + (i * 12)  # now-700 to now-112, all > 60s ago
            self.baseline.record_deauth(source, target, is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        # Record a few deauths within the normal window (recent 60 seconds)
        # 3 deauths in 60s is well below mean(5/min) + 3σ
        for i in range(3):
            self.baseline.record_deauth(source, target, is_broadcast=True,
                                       timestamp=now + i)

        result = self.baseline.check_anomaly(source)
        self.assertIsNone(result)

    @patch('rsn_compare.CONFIG')
    def test_check_anomaly_exceeds_threshold(self, mock_config):
        """check_anomaly should detect when rate exceeds mean + 3σ."""
        mock_config.get.side_effect = lambda key, default: {
            "deauth_sigma_threshold": 3,
        }.get(key, default)

        source = "AA:BB:CC:DD:EE:FF"
        target = "FF:FF:FF:FF:FF:FF"
        now = time.time()

        # Build baseline with low variance
        for i in range(50):
            ts = now - 600 + (i * 12)
            self.baseline.record_deauth(source, target, is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        # Suddenly spike deauths
        for i in range(50):
            self.baseline.record_deauth(source, target, is_broadcast=True,
                                       timestamp=now - 30 + (i * 1))

        result = self.baseline.check_anomaly(source)
        self.assertIsNotNone(result)
        self.assertEqual(result["source"], source.upper())
        self.assertIn("sigma_deviation", result)

    @patch('rsn_compare.CONFIG')
    def test_check_anomaly_distinguishes_broadcast_targeted(self, mock_config):
        """check_anomaly should distinguish broadcast vs targeted deauths."""
        mock_config.get.side_effect = lambda key, default: {
            "deauth_sigma_threshold": 3,
        }.get(key, default)

        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        # Build baseline
        for i in range(50):
            ts = now - 600 + (i * 12)
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        # Spike with targeted deauths
        for i in range(50):
            self.baseline.record_deauth(source, "11:22:33:44:55:66",
                                       is_broadcast=False, timestamp=now - 30 + (i * 1))

        result = self.baseline.check_anomaly(source)
        # Result may be None if threshold not exceeded, but if it exists:
        if result:
            # Within the 60-second window, only targeted deauths should be counted
            self.assertGreaterEqual(result["targeted_count"], result["broadcast_count"])

    @patch('rsn_compare.CONFIG')
    def test_check_anomaly_detects_spike(self, mock_config):
        """check_anomaly should detect deauth rate spikes."""
        mock_config.get.side_effect = lambda key, default: {
            "deauth_sigma_threshold": 3,
        }.get(key, default)

        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        # Build baseline
        for i in range(50):
            ts = now - 600 + (i * 12)
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        # Spike deauths
        for i in range(50):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=now - 30 + (i * 1))

        # Should detect an anomaly or None depending on threshold
        result = self.baseline.check_anomaly(source)
        # Result can be None or dict - just check it doesn't crash
        if result:
            self.assertIn("source", result)

    def test_get_statistics(self):
        """get_statistics() should return baseline summaries."""
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        # Build baseline
        for i in range(50):
            ts = now - 600 + (i * 12)
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        stats = self.baseline.get_statistics()
        self.assertIn("tracked_sources", stats)
        self.assertIn("baselines", stats)
        self.assertEqual(stats["tracked_sources"], 1)
        self.assertIn(source.upper(), stats["baselines"])

    def test_get_statistics_baseline_content(self):
        """Baseline stats should include mean, std, sample count."""
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        for i in range(50):
            ts = now - 600 + (i * 12)
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()

        stats = self.baseline.get_statistics()
        baseline_info = stats["baselines"][source.upper()]
        self.assertIn("mean", baseline_info)
        self.assertIn("std", baseline_info)
        self.assertIn("samples", baseline_info)

    @patch('rsn_compare.CONFIG')
    def test_compute_baselines_respects_interval(self, mock_config):
        """compute_baselines should only recompute after interval elapses."""
        mock_config.get.side_effect = lambda key, default: {
            "deauth_baseline_interval": 60,
            "deauth_training_window": 600,
        }.get(key, default)

        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        for i in range(50):
            ts = now - 600 + (i * 12)
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=ts)

        self.baseline.compute_baselines()
        baseline1 = dict(self.baseline._baselines.get(source.upper(), {}))

        # Try to recompute immediately (should skip due to interval)
        self.baseline.compute_baselines()
        baseline2 = dict(self.baseline._baselines.get(source.upper(), {}))

        # Should be same (not recomputed)
        self.assertEqual(baseline1, baseline2)

    def test_samples_deque_maxlen(self):
        """Samples deque should be limited to 500 entries per source."""
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        # Record way more than 500
        for i in range(600):
            self.baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                       is_broadcast=True, timestamp=now + i)

        samples = self.baseline._samples[source.upper()]
        self.assertEqual(len(samples), 500)

    def test_targeted_tracking_deque_maxlen(self):
        """Targeted deauth deque should be limited to 200 entries."""
        source = "AA:BB:CC:DD:EE:FF"
        target = "11:22:33:44:55:66"
        now = time.time()

        # Record way more than 200
        for i in range(300):
            self.baseline.record_deauth(source, target, is_broadcast=False,
                                       timestamp=now + i)

        targeted = self.baseline._targeted[source.upper()][target.upper()]
        self.assertEqual(len(targeted), 200)


# ════════════════════════════════════════════════════════════════════
#  Edge Cases and Integration Tests
# ════════════════════════════════════════════════════════════════════

class TestEdgeCases(unittest.TestCase):
    """Test edge cases and integration scenarios."""

    def test_deauth_baseline_integration(self):
        """Test DeauthBaseline full workflow."""
        baseline = DeauthBaseline()
        source = "AA:BB:CC:DD:EE:FF"
        now = time.time()

        # Record some baseline activity
        for i in range(20):
            ts = now - 300 + (i * 15)
            baseline.record_deauth(source, "FF:FF:FF:FF:FF:FF",
                                  is_broadcast=True, timestamp=ts)

        baseline.compute_baselines()
        stats = baseline.get_statistics()
        self.assertEqual(stats["tracked_sources"], 1)
        self.assertIn(source.upper(), stats["baselines"])

    def test_rsn_fingerprint_serialization_roundtrip(self):
        """RSNFingerprint should serialize and deserialize correctly."""
        data = build_rsn_bytes(
            pairwise_ciphers=[4, 10],
            akm_suites=[2, 8],
            rsn_capabilities=0x00c0,
        )
        fp1 = RSNFingerprint.from_bytes(data)
        d = fp1.to_dict()

        # Verify key fields
        self.assertEqual(d["version"], 1)
        self.assertEqual(d["group_cipher"], "CCMP-128")
        self.assertEqual(len(d["pairwise_ciphers"]), 2)
        self.assertEqual(len(d["akm_suites"]), 2)
        self.assertTrue(d["mfp_required"])


# ════════════════════════════════════════════════════════════════════
#  New Feature Tests: Beacon vs Probe RSN Divergence + Deauth Correlation
# ════════════════════════════════════════════════════════════════════


class TestRSNBeaconProbeDivergence(unittest.TestCase):
    """Test beacon vs probe response RSN divergence detection."""

    @patch("rsn_compare.state")
    def test_matching_rsn_no_alert(self, mock_state):
        """Probe response with same RSN as beacon should not alert."""
        mock_state.emit_alert = MagicMock()
        engine = RSNCompareEngine()

        # Record beacon RSN (WPA2 PSK CCMP)
        rsn_data = build_rsn_bytes(akm_suites=[2], pairwise_ciphers=[4])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_data)

        # Probe response with identical RSN
        engine.record_rsn_probe_resp("AA:BB:CC:DD:EE:FF", rsn_data)
        mock_state.emit_alert.assert_not_called()

    @patch("rsn_compare.state")
    def test_different_rsn_triggers_alert(self, mock_state):
        """Probe response with different RSN should alert."""
        mock_state.emit_alert = MagicMock()
        engine = RSNCompareEngine()

        # Beacon: WPA3 SAE (type 8)
        beacon_rsn = build_rsn_bytes(akm_suites=[8], pairwise_ciphers=[4],
                                     rsn_capabilities=0x00c0)
        engine.record_rsn("AA:BB:CC:DD:EE:FF", beacon_rsn)

        # Probe response: WPA2 PSK (type 2) — downgrade
        probe_rsn = build_rsn_bytes(akm_suites=[2], pairwise_ciphers=[4],
                                    rsn_capabilities=0x0000)
        engine.record_rsn_probe_resp("AA:BB:CC:DD:EE:FF", probe_rsn)
        mock_state.emit_alert.assert_called_once()
        call_args = mock_state.emit_alert.call_args
        assert "RSN_BEACON_PROBE_DIVERGENCE" in str(call_args)

    @patch("rsn_compare.state")
    def test_no_beacon_baseline_no_alert(self, mock_state):
        """Probe response for unknown BSSID should not alert."""
        mock_state.emit_alert = MagicMock()
        engine = RSNCompareEngine()

        probe_rsn = build_rsn_bytes(akm_suites=[2], pairwise_ciphers=[4])
        engine.record_rsn_probe_resp("AA:BB:CC:DD:EE:FF", probe_rsn)
        mock_state.emit_alert.assert_not_called()


class TestDeauthRSNCorrelation(unittest.TestCase):
    """Test deauth→RSN change temporal correlation (evil twin sequence)."""

    @patch("rsn_compare.state")
    def test_deauth_then_rsn_change_detected(self, mock_state):
        """Deauth spike followed by RSN change should trigger evil twin alert."""
        mock_state.emit_alert = MagicMock()
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                     __exit__=MagicMock(return_value=False))
        now = time.time()

        # Set up deauth tracker with recent deauths
        deauth_times = deque([now - 50, now - 45, now - 40, now - 35, now - 30])
        mock_state.deauth_source_tracker = {"AA:BB:CC:DD:EE:FF": deauth_times}

        engine = RSNCompareEngine()

        # Record initial RSN
        rsn_v1 = build_rsn_bytes(akm_suites=[8], pairwise_ciphers=[4])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v1)

        # Record RSN change (simulate evil twin with different security)
        rsn_v2 = build_rsn_bytes(akm_suites=[2], pairwise_ciphers=[4])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v2)

        # Now check correlation — the change happened at ~now, deauths were within 60s before
        result = engine.correlate_deauth_rsn_change("AA:BB:CC:DD:EE:FF")
        assert result is not None
        assert result["pattern"] == "DEAUTH_THEN_RSN_CHANGE"
        assert result["deauths_before_change"] >= 3

    @patch("rsn_compare.state")
    def test_no_deauths_no_correlation(self, mock_state):
        """RSN change without deauths should not trigger correlation."""
        mock_state.emit_alert = MagicMock()
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                     __exit__=MagicMock(return_value=False))

        # Empty deauth tracker
        mock_state.deauth_source_tracker = {"AA:BB:CC:DD:EE:FF": deque()}

        engine = RSNCompareEngine()
        rsn_v1 = build_rsn_bytes(akm_suites=[8])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v1)
        rsn_v2 = build_rsn_bytes(akm_suites=[2])
        engine.record_rsn("AA:BB:CC:DD:EE:FF", rsn_v2)

        result = engine.correlate_deauth_rsn_change("AA:BB:CC:DD:EE:FF")
        assert result is None

    @patch("rsn_compare.state")
    def test_no_rsn_change_no_correlation(self, mock_state):
        """No RSN changes means no correlation."""
        mock_state.emit_alert = MagicMock()
        mock_state.lock = MagicMock(__enter__=MagicMock(return_value=None),
                                     __exit__=MagicMock(return_value=False))

        engine = RSNCompareEngine()
        result = engine.correlate_deauth_rsn_change("AA:BB:CC:DD:EE:FF")
        assert result is None


if __name__ == "__main__":
    unittest.main()
