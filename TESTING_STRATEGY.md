# Aegis-6 Testing Strategy

**Date:** 2026-04-05
**Status:** Replacing previous ad-hoc test approach

---

## Principles

1. **Test behavior, not wiring.** Never write a test whose only assertion is `mock.assert_called()`. If you can't assert on output or state change, the test adds no value.

2. **Use real objects.** Prefer real `state`, real data structures, real function calls. Only mock external boundaries (hardware, filesystem, network, GPS).

3. **One patch max per test.** If a test needs 5+ patches, either the code needs dependency injection or the test is testing the wrong thing.

4. **No tautological tests.** If you set `mock.return_value = X` then assert `result == X`, you've tested nothing. The function could return its argument unchanged and the test passes.

5. **Delete > fix.** A gamed test is worse than no test — it provides false confidence. Remove it.

---

## Test Categories

### Unit Tests (targets: detection/, engines/, models.py, analysis/)
- Call functions with real inputs, assert real outputs
- Use `state` directly (conftest resets it between tests)
- Zero patches in most cases
- Example: `test_detection_anomaly.py` — sets up real state, calls real functions, checks results

### Integration Tests (targets: handlers/, wifi_handler.py, database/)
- Test handler pipelines end-to-end with real state
- Mock only: GPS, hardware detection, countermeasure execution
- Use real scapy packet construction (not MagicMock packets)

### API Tests (targets: web/)
- Use Flask test client
- Hit real routes with real request data
- Mock only: database reads (return fixture data)

### Smoke Tests (targets: main.py, system startup)
- Verify startup/shutdown sequences
- Verify config loading
- Minimal mocking

---

## What to Delete

| File | Reason | Action |
|------|--------|--------|
| test_handler_units.py | 13 patches per test, purely tautological | Rewrite: test _extract_beacon_metadata with real scapy packets |
| test_wifi_handler.py (routing tests) | 23 assert_called tests, tests framework dispatch | Delete routing tests, keep handler behavior tests |
| test_handler_e2e.py | 36 patches for "e2e" — not actually e2e | Rewrite with real packets + real state |
| test_handlers_pipeline.py | 35 patches, tests mock wiring | Rewrite to test pipeline behavior |
| test_hardware_detect.py | 194 patches (!) for 50 tests | Rewrite with fixture-based OS simulation |

---

## Conftest Fixtures to Promote

The conftest already has good fixtures (`fake_device`, `fake_alert`, `mock_state`, `reset_state`). Tests should USE them instead of creating ad-hoc MagicMocks.

---

## Rules for New Tests

1. If testing a pure function → no mocking, pass real args
2. If testing state mutation → use real `state` (conftest resets it)
3. If testing a handler → construct a real scapy packet or use SimpleNamespace
4. If testing an API route → use Flask test client
5. If you need a mock, it should be for an EXTERNAL dependency (GPS, hardware, network)
6. Every test must assert on OUTPUT or STATE CHANGE, never just "was called"
