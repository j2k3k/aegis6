# Aegis6 Tech Debt Audit

**Date:** 2026-03-27
**Scope:** Full codebase — code, architecture, tests, dependencies, security
**Codebase:** ~32K LOC Python, ~3K LOC JSX, 2215 tests

---

## Priority Matrix

Items scored on Impact (1-5), Risk (1-5), Effort (1-5 inverted). **Priority = (Impact + Risk) × (6 − Effort)**

| # | Finding | Type | Impact | Risk | Effort | Score | Phase |
|---|---------|------|--------|------|--------|-------|-------|
| 1 | SQL LIMIT injection in heatmap_export | Security | 3 | 5 | 1 | 40 | NOW |
| 2 | API key accepted via query param | Security | 2 | 4 | 1 | 30 | NOW |
| 3 | State god object (25+ importers) | Architecture | 5 | 3 | 5 | 8 | 3 |
| 4 | 27 untested subdirectory modules (~12K LOC) | Test | 4 | 5 | 5 | 9 | 2 |
| 5 | requirements.txt vs pyproject.toml conflict | Dependency | 2 | 3 | 1 | 25 | 1 |
| 6 | Backward-compat alert shim files | Code | 3 | 2 | 2 | 20 | 1 |
| 7 | Duplicate distance functions | Code | 2 | 2 | 1 | 20 | 1 |
| 8 | Magic numbers in detection thresholds | Code | 3 | 3 | 2 | 24 | 1 |
| 9 | God functions in routes (>100 LOC) | Code | 3 | 2 | 3 | 15 | 2 |
| 10 | Mutable global CONFIG dict | Architecture | 2 | 3 | 2 | 20 | 2 |
| 11 | Web routes fragmented/unbalanced | Architecture | 2 | 1 | 4 | 6 | 3 |
| 12 | Inconsistent logger naming | Code | 1 | 1 | 1 | 10 | 1 |
| 13 | Flaky sleep()-based tests (6 files) | Test | 2 | 3 | 2 | 20 | 2 |
| 14 | Over-mocked tests hiding real behavior | Test | 3 | 4 | 4 | 14 | 3 |
| 15 | Optional dependencies undocumented | Dependency | 2 | 2 | 2 | 16 | 1 |
| 16 | PCAP export missing path canonicalization | Security | 1 | 3 | 1 | 20 | 1 |
| 17 | pandas installed but not declared | Dependency | 1 | 2 | 1 | 15 | 1 |

---

## CRITICAL — Fix Before KernelCon

### 1. SQL Injection via LIMIT clause
**File:** `heatmap_export.py:44`
```python
# CURRENT — limit interpolated directly into SQL
f"ORDER BY timestamp DESC LIMIT {limit}"

# FIX — parameterize it
f"ORDER BY timestamp DESC LIMIT ?"
# and add limit to params list
```
**Risk:** If any future route passes user input as `limit`, attacker can inject `1 UNION SELECT...`. Currently internal-only callers, but one route change away from exploitable.
**Effort:** 5 minutes.

### 2. API key accepted in query params
**File:** `web/__init__.py:162`
```python
# CURRENT — key visible in logs, browser history, proxies
key = (flask_request.headers.get("X-API-Key")
       or flask_request.args.get("key")  # BAD
       or "")

# FIX — header only
key = flask_request.headers.get("X-API-Key", "")
```
**Risk:** Key leaks into server logs, browser history, proxy caches.
**Effort:** 1 line change.

### 3. PCAP export path canonicalization
**File:** `web/routes_system.py:832-844`
Already uses `basename()` + `islink()` check, but add canonical path containment:
```python
canonical = os.path.realpath(pcap_path)
if not canonical.startswith(os.path.realpath(pcap_dir)):
    return jsonify({"error": "Invalid path"}), 403
```
**Effort:** 3 lines.

---

## Phase 1 — Quick Wins (1-2 hours total)

### Delete requirements.txt
`pyproject.toml` already has proper version caps. `requirements.txt` is unpinned and conflicts. One source of truth.

### Remove alert backward-compat shims
`alert_dedup.py`, `alert_escalation.py`, `alert_lifecycle.py` are 10-line re-export stubs for `alerts/` subpackage. Grep for importers, update to use `alerts.*` directly, delete shims.

### Consolidate distance functions
`zone_engine.py:30-44` and `utils/distance.py:30` both implement `estimate_distance_ft()` with different signatures. Keep one in `utils/distance.py`, import in zone_engine.

### Standardize logger naming
Mixed use of `__name__` vs `"aegis6.module"`. Pick one, apply globally. `__name__` is idiomatic.

### Extract magic numbers to config
12+ hardcoded thresholds in detection modules. Examples:
- `detection/airsnitch.py:312` — `sn_threshold = 5` (should be CONFIG)
- `cross_protocol.py:200` — `0.5` confidence threshold
- `behavioral.py:439` — `gap_threshold = 300`

### Document optional dependencies
15+ `try/except ImportError` patterns across codebase. Add `[project.optional-dependencies]` groups in pyproject.toml for `hardware = [scapy, bleak, pyserial]` and document graceful degradation.

### Add pandas to pyproject.toml
`database.py:805` optionally imports pandas but it's not declared anywhere.

---

## Phase 2 — Sprint Work (1-2 weeks)

### Extract business logic from god routes
Three route handlers exceed 100 lines mixing DB queries, analysis, and response formatting:
- `routes_system.py:api_security_posture()` — 134 lines
- `routes_ops.py:api_device_detail()` — 123 lines
- `routes_system.py:api_infra_learn_results()` — 99 lines

Split each into: data retrieval → analysis → response formatting.

### Make CONFIG immutable after init
`CONFIG` is a plain dict mutated at runtime by any module. After `load_config()`, wrap in `MappingProxyType`. Mutations go through explicit `update_config()` that re-wraps.

### Fix flaky sleep-based tests
6 test files use `time.sleep()` for timing-dependent assertions:
- `test_state.py:451` — 20ms cooldown race
- `test_alert_pipeline.py:369,378` — 1ms polling loop
- `test_gps_handler.py:105+` — multiple sleeps

Replace with `freezegun` or mock `time.time()`.

### Add tests for critical untested modules
Priority by risk:
1. `handlers/data.py` (8 exception paths, frame parsing — core pipeline)
2. `detection/deauth.py` + `detection/exfil.py` (threat detection logic)
3. `web/routes_ops.py` + `web/routes_system.py` (API surface)
4. `alerts/lifecycle.py` (state machine)
5. `rules/eval_attack.py` + `rules/eval_rogue.py` (detection rules)

---

## Phase 3 — Strategic (Post-KernelCon)

### Break up State god object
`state.py` is 766 lines with 25+ `_init_*` methods. 25+ files import it directly. Refactor into domain-specific state classes:
- `DeviceState` (device_history, ble_devices, probe_tracker)
- `EngineState` (engine references)
- `SensorState` (channel, GPS)
- `AlertState` (queues, cooldowns)

### Restructure web routes by domain
4 files, 3K lines, unbalanced. Reorganize:
- `routes_admin.py` — hardware, setup, diagnostics
- `routes_data.py` — CSV, PCAP, reports, heatmaps
- `routes_devices.py` — device queries, detail, CRUD
- `routes_agent.py` — chat, findings, hunt advisor

### Reduce over-mocked tests
`test_hardware_detect.py` has 242 mock/patch calls. `test_agent.py` has 186. Add real integration tests alongside mocked unit tests, especially for the agent (we built `test_model_live.py` for this) and hardware detection.

---

## What's Actually Good

- **Agent architecture** — Clean 5-module design with single reasoning core, no duplication
- **Threading safety** — Proper lock hierarchy, documented in THREADING.md
- **Subprocess handling** — All calls use list syntax, no `shell=True`, inputs validated
- **Secret management** — Env var overrides, warnings for YAML-stored keys, random Flask secret
- **CSRF protection** — Origin/Referer validation on mutations
- **Rate limiting** — Token bucket per-IP with configurable burst
- **File export safety** — basename + symlink checks on PCAP/report exports
- **Graceful degradation** — Engines marked unavailable (not crashed) on missing deps
- **Test volume** — 2215 tests passing, good coverage on core modules
