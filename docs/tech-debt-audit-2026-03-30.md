# Aegis-6 Technical Debt Audit

**Date:** 2026-03-30
**Scope:** Full codebase — architecture, code quality, tests, dependencies, infrastructure
**Method:** First-principles review of all source files, tests, configs, and frontend

---

## Executive Summary

Aegis-6 is a well-structured 28K LOC Python threat detection platform with 2,468 tests and clean architectural layering. The codebase has zero circular imports, zero bare excepts, zero TODO/FIXME markers, and a 1.56:1 test-to-code ratio. That said, rapid feature development has accumulated debt in six areas: missing CI/CD, inconsistent API response formats, oversized route files, magic numbers in rules, untested modules, and no type checking enforcement.

The debt is manageable. Nothing here is a ticking time bomb — it's all velocity drag and maintainability friction. The prioritized list below scores each item on Impact (how much it slows you down), Risk (what breaks if you ignore it), and Effort (how hard to fix), producing a priority score.

---

## Scoring Framework

Priority = (Impact + Risk) × (6 − Effort)

| Score | Meaning |
|-------|---------|
| 40+   | Fix now — blocking or high-risk |
| 25–39 | Fix soon — velocity drag |
| 15–24 | Fix when nearby — opportunistic |
| <15   | Track — low urgency |

---

## Prioritized Debt Items

### 1. No CI/CD Pipeline

**Category:** Infrastructure
**Score:** (5 + 5) × (6 − 2) = 40

No automated testing, linting, or build verification exists. No `.github/workflows`, no Makefile, no pre-commit hooks. The 2,468 tests only run when someone remembers to run them. The Pi pulls from GitHub, so a broken push means broken field deployment.

**Risk:** Regressions ship undetected. The recent threshold resolver work touched 15+ files — a single missed test run could push broken detection rules to a live Pi.

**Fix:** Create `.github/workflows/test.yml` running `pytest` and `npm run build` on push/PR. Add `[tool.ruff]` to pyproject.toml for lint gating. Half-day effort, permanent payoff — every `git pull` on the Pi is guaranteed green.

---

### 2. Inconsistent API Response Format

**Category:** Code debt
**Score:** (4 + 3) × (6 − 2) = 28

Five different response patterns across ~120 endpoints:

- `{"status": "ok", "data": ...}` — some routes
- `{"id": note_id}` — implicit 200 success
- `{}` — empty success body
- `{"error": "msg"}` with 4xx — some errors
- `{"status": "error", "message": msg}` — other errors

Frontend code has matching inconsistency: `.then()` chains, `async/await`, and conditional `"error" in res` checks.

**Risk:** Frontend bugs from mismatched error handling. New API consumers have to reverse-engineer each endpoint's format.

**Fix:** Standardize on two patterns — success returns data directly with 2xx, errors return `{"error": "message"}` with 4xx. Add a `json_response()` helper. Apply incrementally per route file.

---

### 3. routes_system.py God File (1,708 lines)

**Category:** Architecture debt
**Score:** (4 + 3) × (6 − 2) = 28

One file handles 25+ endpoints spanning hardware control, OUI management, antenna profiles, PCAP operations, GPS, WiFi scanning, threshold resolution, and infrastructure setup. Finding anything requires scrolling through 1,700 lines.

**Risk:** Merge conflicts, difficulty understanding endpoint ownership, slow navigation.

**Fix:** Split into `routes_hardware.py` (monitor, BLE, antenna, diagnostics), `routes_sensor.py` (GPS, PCAP), `routes_oui.py` (OUI CRUD), and keep `routes_system.py` for thresholds and infrastructure. The route registration in `__init__.py` already supports multiple files.

---

### 4. 15+ Magic Numbers in Rules

**Category:** Code debt
**Score:** (3 + 4) × (6 − 2) = 28

Despite the threshold resolver parameterizing 60+ thresholds, rules still contain hardcoded values that should be configurable:

- `eval_rogue.py:181` — 15 dBm RSSI proximity check
- `eval_rogue.py:182` — 60s timing correlation window
- `eval_attack.py:128` — 10 broadcast rate history minimum
- `eval_attack.py:147-148` — 2048/4096 SN gap modulo
- `eval_anomaly.py:23` — 10 signal history window size
- `eval_mesh.py:68` — 10 SN transition minimum
- `eval_mesh.py:260-263` — 200/400 frame size bins

**Risk:** Can't tune detection sensitivity for edge cases without code changes. Breaks the "all thresholds are config-driven" contract that the resolver system established.

**Fix:** Add these to `DEFAULTS` and `THRESHOLD_REGISTRY`. Most are structural/policy category (won't scale with environment). Straightforward — replace literal with `CONFIG.get(key, default)`.

---

### 5. 8 Untested Production Modules

**Category:** Test debt
**Score:** (3 + 4) × (6 − 3) = 21

These modules have zero test files:

| Module | LOC | Risk |
|--------|-----|------|
| clock_skew.py | ~300 | Medium — timing-sensitive detection |
| channel_analysis.py | ~250 | Medium — channel allocation logic |
| trilateration.py | ~200 | Medium — GPS math |
| antenna_profile.py | ~150 | Low — configuration helper |
| monitored_networks.py | ~150 | Low — network list management |
| state_domains.py | 383 | Low — tested indirectly via state tests |
| engine_init.py | ~300 | Low — tested indirectly via integration |
| thread_defs.py | ~200 | Low — thread setup |

**Risk:** clock_skew, channel_analysis, and trilateration contain math that could silently produce wrong results. The rest are lower risk (tested indirectly or simple).

**Fix:** Prioritize clock_skew.py, channel_analysis.py, and trilateration.py. These contain algorithmic logic where unit tests catch real bugs.

---

### 6. No Type Checking Enforcement

**Category:** Code debt
**Score:** (3 + 3) × (6 − 3) = 18

77% of modules import from `typing`, but only 47% of functions have return type annotations. No mypy configuration exists. Type hints are aspirational documentation, not enforced contracts.

**Risk:** Type mismatches caught at runtime instead of edit time. New contributors can't rely on type signatures being accurate.

**Fix:** Add `[tool.mypy]` to pyproject.toml with `--ignore-missing-imports`. Start with `strict = false` and `warn_return_any = true`. Run on CI. Tighten gradually.

---

### 7. Broad Exception Handling (~80 instances)

**Category:** Code debt
**Score:** (2 + 4) × (6 − 3) = 18

~80 occurrences of `except Exception as e:` across the codebase. While there are zero bare `except:` clauses (good), the broad catches mask specific failure modes in hardware initialization, database operations, and thread wrappers.

**Risk:** Bugs hidden behind "catch-all" handlers. A `KeyError` in a detection rule looks the same as a `ConnectionError` from the database.

**Fix:** Triage the 80 instances. Hardware/I/O catches are often intentional (graceful degradation). Target the ones in rules/ and detection/ where specific exceptions would reveal bugs. Audit in batches alongside feature work.

---

### 8. SetupWizard.jsx Mega-Component (1,542 lines)

**Category:** Code debt
**Score:** (3 + 2) × (6 − 3) = 15

Single React component handles 8 wizard phases with 100+ lines of state setup. No error boundaries wrap the wizard — an API failure in any phase crashes the whole component.

**Risk:** Difficult to modify individual phases. A bug in the channel selector can break the environment selector.

**Fix:** Extract each phase into its own component (SetupPhaseHardware, SetupPhaseEnvironment, etc.). Add ErrorBoundary wrapping. The state can stay in the parent; only the render logic moves.

---

### 9. Duplicated Authorization Checks in Rules (25+ occurrences)

**Category:** Code debt
**Score:** (2 + 2) × (6 − 1) = 20

Every rule file does `from analysis import is_authorized_or_mesh_sibling` as a local import inside each `_eval_*` function, repeated 25+ times across 6 files. The import itself is also repeated instead of being at module level.

**Risk:** If the authorization check API changes, 25+ call sites need updating. The local imports add ~0.1ms per rule evaluation (minor but unnecessary).

**Fix:** Move import to module level in each rule file. Extract a common `skip_if_authorized(bssid)` helper that all rules call. One-time cleanup.

---

### 10. Potential Race in eval_attack.py:60

**Category:** Code debt
**Score:** (2 + 4) × (6 − 1) = 30

Dict iteration without `.copy()` inside a lock:

```python
with state.lock:
    sweep = getattr(state, 'pmkid_sweep_tracker', {})
    for src_mac, targets in sweep.items():  # ← no .copy()
```

If another thread modifies `pmkid_sweep_tracker` between the getattr and the iteration, `RuntimeError: dictionary changed size during iteration` occurs.

**Risk:** Intermittent crash during PMKID sweep detection. Hard to reproduce, hard to debug.

**Fix:** Add `.copy()`: `sweep = getattr(state, 'pmkid_sweep_tracker', {}).copy()`. One-line fix.

---

### 11. Flaky Test Patterns (5 files)

**Category:** Test debt
**Score:** (2 + 3) × (6 − 2) = 20

Five test files use non-deterministic patterns:

- `test_risk_scoring.py` — `random.gauss()` for timing jitter without seed
- `test_autoencoder.py` — unseeded random in ML training
- `test_correlation.py` — `choice()`, `shuffle` without seed
- `test_antenna_gps.py` — real `time.time()` comparisons
- `test_hardware_detect.py` — 180 `@patch` decorators (brittle to refactoring)

**Risk:** Intermittent CI failures (once CI exists). The 180-patch test file will break on any hardware_detect.py refactor.

**Fix:** Add `random.seed(42)` in setUp for the random-dependent tests. For hardware_detect, consider testing at a higher level (integration) rather than mocking every internal call.

---

### 12. Unpinned btrpa-scan Dependencies

**Category:** Dependency debt
**Score:** (2 + 3) × (6 − 1) = 25

The btrpa-scan sub-package has `bleak>=0.21` and `cryptography>=41.0` without upper bounds. Main project properly pins with upper bounds (e.g., `flask>=3.0,<4.0`).

**Risk:** A major version bump in bleak or cryptography breaks BLE RPA resolution silently.

**Fix:** Pin to `bleak>=0.21,<2.0` and `cryptography>=41.0,<43.0`. Two-line change.

---

### 13. N+1 Loop in eval_mesh.py:138-148

**Category:** Code debt
**Score:** (2 + 2) × (6 − 2) = 16

Nested loop scans all vendor IEs for each signature in the current device's set:

```python
for sig in vie_set:
    count = sum(1 for ob, ie_s in state.esp_vendor_ies.items()
                if ob != bssid and sig in ie_s)
```

**Risk:** O(signatures × devices) per rule evaluation. With 200+ devices and 10+ vendor IEs, this is 2,000+ iterations per frame.

**Fix:** Precompute shared signature counts once, then check membership. Reduces to O(devices) per evaluation.

---

### 14. No Frontend TypeScript

**Category:** Code debt
**Score:** (2 + 2) × (6 − 4) = 8

Frontend is pure JavaScript with no type annotations. Vite + React 19 stack supports TypeScript natively.

**Risk:** Runtime type errors in component props, API response handling. Low severity given the UI is a monitoring dashboard, not a data entry app.

**Fix:** Add `tsconfig.json`, rename files incrementally to `.tsx`. Not urgent — only matters if frontend grows significantly.

---

## Phased Remediation Plan

### Phase A: Quick Wins (1-2 days, do alongside next feature work)

| Item | Effort | Impact |
|------|--------|--------|
| #10 — Fix race condition (.copy()) | 5 min | Prevents intermittent crash |
| #12 — Pin btrpa-scan deps | 5 min | Prevents silent breakage |
| #9 — Module-level auth imports | 30 min | Cleaner rules, faster eval |
| #11 — Seed random in flaky tests | 30 min | Deterministic test suite |

### Phase B: Foundation (1 week sprint)

| Item | Effort | Impact |
|------|--------|--------|
| #1 — CI/CD pipeline | 2-3 hours | All tests run automatically |
| #6 — mypy configuration | 1 hour | Type errors caught at CI |
| #4 — Extract magic numbers to CONFIG | 2-3 hours | All detection fully configurable |

### Phase C: Structural (spread across 2-3 sprints)

| Item | Effort | Impact |
|------|--------|--------|
| #3 — Split routes_system.py | 2-3 hours | Easier navigation and ownership |
| #2 — Standardize API responses | 4-6 hours | Consistent frontend error handling |
| #5 — Tests for clock_skew, channel_analysis, trilateration | 3-4 hours | Cover algorithmic blind spots |
| #8 — Split SetupWizard.jsx | 2-3 hours | Maintainable wizard phases |

### Phase D: Polish (when convenient)

| Item | Effort | Impact |
|------|--------|--------|
| #7 — Tighten exception handling | Ongoing | Better error diagnostics |
| #13 — Optimize mesh N+1 loop | 30 min | Better performance at scale |
| #14 — TypeScript migration | Ongoing | Frontend type safety |

---

## What's NOT Debt

Worth noting what's working well — these are strengths to preserve:

- **Zero circular imports** across 56 root modules and 12 subdirectories
- **Clean dependency layering:** config → state → models → engines → web
- **Thread-safe state management** with documented lock hierarchy
- **Service registry pattern** — engines are optional and gracefully degrade
- **Comprehensive test suite** — 2,468 tests, 1.56:1 test-to-code ratio
- **Excellent conftest.py** — autouse state reset, factory fixtures, proper isolation
- **No hardcoded credentials** — environment-based secrets per 12-factor
- **Structured JSON logging** option with thread context
- **Adaptive threshold system** (ADR-001) — all 60+ detection thresholds are environment-aware with provenance tracking
