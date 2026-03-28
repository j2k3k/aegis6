# Aegis-6 Testing Strategy Review

**Date**: March 28, 2026
**Suite**: 2215 tests, 100% pass rate, 21s execution time
**Scope**: Full audit of all 30+ test files for gaming patterns, mock fidelity, coverage gaps, and real-world signal accuracy

---

## Executive Summary

The test suite is solid for a pre-conference codebase — well-structured, fast, and comprehensive on core detection logic. However, there are specific areas where tests are gaming results (asserting on mocked values), where mock packets diverge from real 802.11 frame structures, and where critical attack tool detection rules have zero test coverage. This document catalogs every finding and provides concrete recommendations.

---

## 1. Gaming Patterns Found

### 1.1 Handler E2E Tests Assert on Mocked Return Values

**File**: `test_handler_e2e.py`, lines 127-151

The `_beacon_patches` decorator mocks `get_ssid="TestNetwork"`, `parse_security="WPA3"`, `get_vendor="Cisco"`, then the test asserts:

```python
self.assertEqual(dev.security, "WPA3")      # ← mocked by _beacon_patches
self.assertEqual(dev.vendor, "Cisco")        # ← mocked by _beacon_patches
self.assertEqual(dev.last_ssid, "TestNetwork") # ← mocked by _beacon_patches
```

**Verdict**: Partial gaming. These assertions verify that `handle_beacon()` correctly wires mocked return values into `DeviceState` fields — which is a valid integration test. But they do NOT test that `parse_security()` actually parses WPA3 from a real RSN IE, or that `get_ssid()` extracts an SSID from a real Dot11Elt chain. The E2E claim is misleading; these are integration-level tests with mocked internals.

**Recommendation**: Add a separate "true E2E" test that constructs a real Scapy `Dot11Beacon` packet with embedded IEs and runs `handle_beacon()` with NO mocks. Even one such test per handler would validate the full pipeline. The `test_phase_integration.py` `MockPacket` class already demonstrates the pattern — extend it.

### 1.2 Rules Engine Tests Use MockState Instead of Real State

**File**: `test_rules_engine.py`, lines 39-88

`MockState` replaces `GlobalState` with a plain object that has no locks, no domain composition, no `__getattr__` proxy. Tests pass a `MockState` to `_eval_*` functions via `@patch("rules_engine.state", mock_state)`. This means:

- Thread safety of rule evaluation is never tested
- `__getattr__` proxy behavior under concurrent rule evaluation is never tested
- Any rule that accesses a domain attribute through the proxy gets a direct dict lookup instead

**Verdict**: Not gaming per se, but the mock is structurally different from production state. Rules that work in tests could fail in production if they access an attribute that only exists through `__getattr__` proxy.

**Recommendation**: Keep MockState for unit tests but add one integration test that runs `engine.evaluate_all()` against real `GlobalState` with populated devices.

### 1.3 Risk Scoring Uses MagicMock DeviceState

**File**: `test_risk_scoring.py`, lines 37-54

`_make_dev()` creates a `MagicMock()` with manually set attributes. MagicMock auto-creates any attribute on access, so if `score_device()` accesses a misspelled or renamed field, the test silently passes with a new MagicMock instead of raising AttributeError.

**Verdict**: Gaming. A typo in production code like `dev.signalz` instead of `dev.signals` would return a MagicMock truthy value and the test would pass.

**Recommendation**: Replace `MagicMock()` with `spec=DeviceState` or use real `DeviceState` instances. This catches attribute typos at test time.

---

## 2. Mock Fidelity Issues

### 2.1 Packet Mocks Missing Real 802.11 Structure

**File**: `test_wifi_handler.py`, `_make_pkt()` (lines 40-79)

The mock packet has `addr1`, `addr2`, `addr3`, `dBm_AntSignal`, `type`, `subtype`, `FCfield`, `SC` — which covers the fields the handlers read. However:

- **No `Dot11Elt` layer chain**: Real beacons contain 10-30 information elements (SSID, Supported Rates, HT/VHT/HE capabilities, RSN, vendor IEs). Mock packets have none, which is why every beacon test must mock `get_ssid()`, `parse_security()`, etc.
- **No `RadioTap` layer**: `dBm_AntSignal` is set directly on the mock rather than being extracted from a RadioTap header.
- **`pkt.__getitem__`** returns a single MagicMock for all layer types, but real Scapy packets return different layer objects for `pkt[Dot11]` vs `pkt[Dot11Beacon]`.

**Impact**: The handler routing tests are valid (they just check which handler gets called). But any test claiming E2E packet processing is lying about the "E2E" part — the packet internals are all mocked.

**Recommendation**: `test_phase_integration.py` already has `MockPacket` and `MockDot11Elt` with proper IE chains. The `build_rsn_ie()`, `build_he_cap_ie()`, and `build_wps_ie()` helpers in that file are the gold standard. Extend this pattern to beacon/probe handler tests.

### 2.2 RSN IE Test Data Is Realistic

**File**: `test_rsn_compare.py`, `build_rsn_bytes()` (lines 37-97)

This is exemplary. The `build_rsn_bytes()` function constructs real RSN IE byte sequences with correct structure: version, OUI prefixes, cipher suite counts, AKM types, RSN capabilities, PMKIDs, and group management ciphers. Tests cover WPA2-PSK, WPA3-SAE, multiple ciphers, PMKID embedding, and security downgrade detection.

**Verdict**: Not gaming. This is how detection tests should work.

### 2.3 AirSnitch Tests Call Real Functions With Real Parameters

**File**: `test_airsnitch.py`

AirSnitch tests are the strongest in the suite. They:
- Call real `check_gtk_abuse()`, `check_port_stealing()`, etc. with explicit parameters
- Populate real `state.ap_broadcast_rate`, `state.ap_rssi_baseline` with realistic deques
- Test threshold boundaries (e.g., exactly `broadcast_reflection_threshold + 5` frames)
- Verify negative cases (below threshold, wrong direction, wrong key_id)
- Use real `update_seq_tracker()` with SN/RSSI values matching 802.11 spec (4096-space wrapping)

**Verdict**: Excellent. No gaming detected.

### 2.4 Signal Values Are Plausible

Across the test suite, RSSI values used are realistic:
- `-55` to `-70` dBm for normal traffic (typical indoor WiFi)
- `-30` dBm for anomalously strong signals (close proximity / spoofing)
- `-80` dBm for weak signals
- `35 dBm` jump threshold for RSSI spoofing detection matches real-world expectations

Sequence numbers use 12-bit space (0-4095) correctly, with 2048 as the backward-jump threshold.

---

## 3. Coverage Gaps

### 3.1 Untested Rule Evaluators (26 of 40 = 65% untested)

The `rules/` directory defines 40 `_eval_*` functions. Only 14 are tested:

**Tested** (14): `_eval_evil_twin`, `_eval_karma_attack`, `_eval_deauth_flood`, `_eval_pmkid_harvest`, `_eval_signal_anomaly`, `_eval_unauthorized_device`, `_eval_open_network`, `_eval_wep_network`, `_eval_ble_proximity_alert`, `_eval_ble_wifi_correlation`, `_eval_external_mesh`, `_eval_rogue_mesh`, `_eval_suspicious_mesh`

**UNTESTED** (26):
- **Attack tool detection** (highest risk): `_eval_pineapple`, `_eval_flipper`, `_eval_evil_twin_tool`, `_eval_rogue_adapter`, `_eval_deauth_tool`
- **AirSnitch rules**: `_eval_gtk_abuse`, `_eval_port_stealing`, `_eval_gateway_bounce`, `_eval_broadcast_reflection`, `_eval_mac_spoofing`, `_eval_mesh_beacon`
- **Anomaly rules**: `_eval_burst_exfil`, `_eval_rapid_channel_hop`, `_eval_unassociated_data`, `_eval_distributed_burst`, `_eval_covert_channel`, `_eval_trigger_anomaly`, `_eval_mac_derand_cluster`
- **Rogue AP rules**: `_eval_hidden_ssid`, `_eval_shared_probe_ssid`, `_eval_clock_skew_mismatch`, `_eval_beacon_hash_change`
- **Mesh rules**: `_eval_chain_correlation`, `_eval_p2p_activity`
- **BLE rules**: `_eval_ble_rpa_resolved`, `_eval_ble_rssi_anomaly`, `_eval_ble_mac_randomization`, `_eval_behavioral`

**Impact**: The untested attack tool evaluators (`_eval_pineapple`, `_eval_flipper`, etc.) are the headline features for KernelCon. If any of these misfire on real traffic, the demo breaks.

### 3.2 No Tests for Attack Tool Signatures

`rules/eval_tools.py` contains detection heuristics for WiFi Pineapple, Flipper Zero, deauth tools, rogue adapters, and evil twin tools. These check vendor OUIs, probe patterns, channel hopping behavior, and frame type distributions. **Zero tests exist for any of these.**

Specific concerns:
- `_eval_pineapple`: Checks for `Hak5` vendor, KARMA-like behavior, hidden SSID with many probe responses. No test verifies the OUI check or probe-response-to-probe ratio logic.
- `_eval_flipper`: Checks for rapid channel hopping with specific frame distributions. No test verifies the channel-hop-per-second threshold.
- `_eval_deauth_tool`: Checks for deauth flood patterns with specific timing characteristics. Overlaps with `_eval_deauth_flood` but adds tool-specific heuristics — untested.

### 3.3 No Integration Test for Full Alert Pipeline

The alert pipeline (detection → `state.emit_alert()` → `alert_queue` → `AlertDeduplicator` → `AlertEscalator` → WebSocket push) is tested in isolated pieces:
- `test_state.py` tests `emit_alert()` cooldown/queueing
- `test_alert_dedup.py` tests deduplication logic
- `test_alert_escalation.py` tests escalation patterns

But no test feeds a realistic attack sequence through the full pipeline and verifies the final alert output matches expectations.

### 3.4 No Adversarial Evasion Tests

The test suite tests detection under ideal conditions (clear attack signals, no noise) but never tests:
- **MAC randomization evasion**: Attacker rotating MACs mid-attack
- **Low-and-slow attacks**: One deauth every 29 seconds (just under the 30s cooldown)
- **Channel hopping during attack**: Attack frames appearing across channels
- **RSSI masking**: Attacker matching legitimate AP's signal strength
- **Beacon spoofing with valid IEs**: Evil twin with identical RSN IE to legitimate AP

### 3.5 Autoencoder Engine Has No End-to-End Detection Test

`test_adversarial_detect.py` (1089 lines) thoroughly tests `AdversarialDetector` internals (frame recording, scoring, channel analysis) but never runs a simulated attack scenario through the full `analyze()` pipeline to verify it produces correct detections.

---

## 4. Timing and Determinism

### 4.1 Fixed: Sleep-Based Tests

The `test_state.py` cooldown test was the only flaky sleep-based test, now fixed with `patch('time.time')`. All other sleeps in the test suite are legitimate (producer/consumer waits with timeouts, hardware detect mocks).

### 4.2 Clock Mocking Pattern Is Consistent

Tests that need time control consistently use:
```python
with patch('time.time', return_value=now + delta):
```

This is the correct pattern for Aegis-6's codebase since all detection functions use `time.time()` directly (no dependency injection).

### 4.3 Thread Safety Tests Use Real Concurrency

`test_thread_safety.py` runs actual threads (4-5 concurrent) against real `GlobalState` with real locks. This is excellent — not mocked concurrency.

---

## 5. Recommendations (Priority Ordered)

### P0 — Before KernelCon

1. **Add tests for `_eval_pineapple` and `_eval_flipper`**: These are the demo headliners. Test with realistic device profiles matching known Pineapple Mark VII and Flipper Zero WiFi board signatures.

2. **Add one true-E2E beacon test**: Construct a real `Dot11Beacon` with embedded IEs (SSID Elt, RSN IE, HE Capabilities IE) and run through `handle_beacon()` with zero mocks. Validates the full extraction pipeline.

3. **Replace `MagicMock()` with `spec=DeviceState`** in `test_risk_scoring.py`: Prevents silent attribute misses. One-line change per `_make_dev()` call.

### P1 — High Value

4. **Add evasion scenario tests**: Test MAC randomization mid-attack, low-and-slow deauth (one frame per 29s for 10 minutes), and evil twin with matching RSN IE. These are the scenarios that break detection in the field.

5. **Test the untested AirSnitch rule evaluators**: `_eval_gtk_abuse` through `_eval_mac_spoofing` in `rules/eval_attack.py` call the AirSnitch `check_*` functions (which ARE tested) but add rule-engine-specific logic (severity mapping, cooldown interaction) that is NOT tested.

6. **Add full-pipeline integration test**: Feed a simulated 60-second Pineapple KARMA attack (probe responses to broadcast probes, multiple SSIDs, hidden AP) through `packet_handler()` and verify the alert queue contains expected alerts with correct severity.

### P2 — Maintenance

7. **Test remaining rule evaluators incrementally**: Target 80% coverage of `_eval_*` functions. The anomaly and BLE evaluators are lower risk but should be covered before v1.0.

8. **Add property-based tests for SN arithmetic**: The 4096-modular SN space has edge cases at wrap boundaries. Use hypothesis to fuzz `update_seq_tracker()` with random SN sequences and verify no crashes or false positives at boundaries.

9. **Document mock packet conventions**: Create a `tests/conftest.py` with shared fixtures for realistic mock packets at each frame type. Consolidate `_make_pkt()`, `MockPacket`, `MockDot11Elt`, `build_rsn_ie()` into one place.

---

## 6. Test Health Scorecard

| Category | Tests | Health | Notes |
|----------|-------|--------|-------|
| AirSnitch detection | 45+ | ★★★★★ | Real functions, real state, real thresholds |
| RSN/Security parsing | 30+ | ★★★★★ | Real byte construction, spec-accurate |
| State management | 80+ | ★★★★☆ | Good, but uses real GlobalState (fragile teardown) |
| Thread safety | 25+ | ★★★★☆ | Real concurrency, good coverage |
| Rules engine | 40+ | ★★★☆☆ | Only 35% of evaluators tested |
| Handler routing | 15+ | ★★★★☆ | Clean dispatch tests, but shallow |
| Handler E2E | 12 | ★★☆☆☆ | Claims E2E but mocks internals |
| Attack tool detection | 0 | ☆☆☆☆☆ | Zero coverage on headline features |
| Adversarial evasion | 0 | ☆☆☆☆☆ | No evasion scenario tests |
| Risk scoring | 40+ | ★★★☆☆ | MagicMock without spec= |
| Alert pipeline | 15+ | ★★★☆☆ | Pieces tested, no end-to-end |
| Agent/AI | 100+ | ★★★★☆ | Well-structured, isolated |

**Overall**: Strong foundation, critical gaps in attack tool detection and evasion scenarios.
