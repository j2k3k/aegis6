# Aegis-6 Remaining Build-Out Phases

**Date:** 2026-04-03
**Context:** Post-investigation feature build. Three audits completed: backend tech debt (82 modules, ~39K LOC), frontend tech debt (108 files, ~15K LOC), and test strategy (2215 tests).

---

## Phase 1 — Critical Backend Fixes (3-5 days)

Thread safety and packaging bugs that affect correctness in production.

**1.1 Race condition in correlation.py (state.reported_chains outside lock)**
Two threads can both read `key not in state.reported_chains` as True before either writes, producing duplicate CRITICAL alerts for the same chain. Fix: move entire chain-check + emit block inside `with state.lock:`.

**1.2 Unprotected state mutations in web routes**
9 locations across routes_ops.py, routes_system.py, agent_tools.py, and database.py mutate shared sets (`authorized_devices`, `muted_ouis`, `muted_ssids`) without holding `state.lock`. Tests correctly use the lock — production code does not. Fix: wrap all mutations in `with state.lock:`, or add helper methods like `state.authorize_device(bssid)` that encapsulate locking.

**1.3 Broken packaging — 13 modules missing from pyproject.toml**
`pip install .` produces a broken install. 13 standalone modules and 7 subpackages not included. Fix: replace manual `py-modules` with `packages.find` using `where=["."]` include all, exclude tests/venv.

---

## Phase 2 — Structural Backend Cleanup (8-10 days)

Decompose god objects, consolidate engine init, fill critical test gaps.

**2.1 main.py decomposition (1134 lines)**
Currently handles logging setup, signal handlers, thread monitoring, hardware startup, web server lifecycle, 13 engine init functions, and thread builders. Fix: extract to startup.py (logging/signals/platform), move engine init to engine_init.py, thread builder via engine manifest registry.

**2.2 Duplicate engine initialization**
engine_init.py provides `init_core_engines()` for replay/test use. main.py implements its own `_init_simple_engines()` with overlapping engines done differently. Fix: single declarative ENGINE_MANIFEST consumed by both.

**2.3 Lock ordering documentation**
Four independent locks (`state.lock`, `state.alert_lock`, `state.gps_cache_lock`, `state.service_lock`) with no documented acquisition order — deadlock risk. Fix: document hierarchy, evaluate whether all four are needed.

**2.4 Test coverage for critical paths**
33 modules completely untested. Priority targets: handlers/pipeline.py (frame processing core), detection/mesh.py (947 lines, complex state machine), parsers/wifi6.py (fingerprinting), alerts/ package (dedup, escalation, lifecycle, records).

---

## Phase 3 — Frontend Remediation Phase 1 (5 days)

Quick wins: error handling and component deduplication.

**3.1 Silent error swallowing (30 instances)**
Empty catch blocks across App.jsx (3), stores (13), apiAuth.js (2), components (12). SSE disconnects, API failures, and store errors silently fail. Fix: add error logging, user-facing toasts for critical failures, telemetry hooks.

**3.2 Duplicate badge/tag components**
SeverityBadge reimplemented 5+ times across DeviceTable, StatusBar, Timeline, InvestigationsTab. Fix: extract shared `<Badge variant="critical">` component with consistent styling.

---

## Phase 4 — Frontend Remediation Phase 2 (8 days)

Color tokens, test coverage, prop validation, store coupling.

**4.1 Hardcoded colors consolidation**
180+ inline color values across components. Fix: CSS custom properties already exist (`--aegis-*`) but aren't used consistently. Audit and replace all hardcoded hex/rgb values.

**4.2 Component test coverage (currently 7.4%)**
Priority targets: stores (eventStore, deviceStore, uiStore), hooks (useSSE, useApi, useInvestigationActions), critical components (DeviceTable, InvestigationsTab, StatusBar). Target: 40% coverage.

**4.3 JSDoc + prop validation**
No PropTypes or TypeScript. 108 components with no type checking. Fix: add JSDoc annotations and ESLint plugin for prop validation. Defer full TypeScript migration to later.

**4.4 Store coupling refactor**
15+ instances of `useXStore.getState()` called from inside other stores or components, creating hidden dependencies. Fix: pass state via function parameters or use store subscriptions.

---

## Phase 5 — Frontend Optimization (8 days)

Bundle splitting, mega-component breakup.

**5.1 Bundle code splitting**
Main chunk is 900KB. recharts (200-300KB) and leaflet (100-150KB) are loaded upfront but only used in specific views. Fix: dynamic import() with React.lazy/Suspense for Dashboard analytics, Map view, SetupWizard.

**5.2 Mega-component breakup**
7 components over 300 lines: SetupWizard (809), DeviceTable (486), MeshGraph (481), EnvironmentPhase (439), StatusBar (422), ThresholdsPanel (386), MapView (323). Fix: extract logical sub-components, reduce prop drilling.

---

## Phase 6 — Backend Cleanup (5-8 days)

Config typing, package structure, error handling standardization.

**6.1 Config typing and validation**
280+ scattered `CONFIG.get()` / `CONFIG[...]` calls across 62 files with no grouping or type validation. Fix: typed dataclasses per domain (detection thresholds, hardware, agent). Validate on load.

**6.2 Package reorganization**
55 .py files in project root. Detection engines at root alongside utilities. `detection/` package exists but only has 5 files. Fix: move engines into `engines/` package.

**6.3 Error handling standardization in routes**
Three different error handling patterns (log with traceback, log without, swallow silently). Fix: `_error_response()` helper, always log with exc_info=True.

**6.4 Magic numbers in route handlers**
Hardcoded thresholds (10s windows, 50-item limits, 2.0 std threshold, Flipper Zero OUI prefixes). Fix: named constants at module level or in config.

---

## Phase 7 — Test Infrastructure (5 days)

Test isolation, backend test fidelity, missing coverage.

**7.1 Test state pollution**
29 test files directly import and mutate `state` with no `autouse` fixture to reset between tests. Fix: `@pytest.fixture(autouse=True)` that snapshots and restores state, or make engines accept state as constructor parameter.

**7.2 Backend test fidelity gaps**
Partial mocking issues: tests mock at wrong boundary, missing real 802.11 packet structures, unrealistic test data. 26 of 40 rule evaluators untested. Zero tests for attack tool detection (Pineapple, Flipper). Fix: true E2E beacon tests, evasion scenario tests, real pcap fixture data.

**7.3 API contract tests**
No tests verifying API response shapes match frontend expectations. Fix: contract test suite that validates every endpoint's JSON schema.

---

## Phase 8 — Documentation (5 days)

**8.1 Component API documentation**
No docs for 108 frontend components. Fix: JSDoc-generated component catalog with props, usage examples, visual screenshots.

**8.2 Error handling guide**
No documentation on what errors surface to users vs logged silently. Fix: error taxonomy document mapping error types to UX treatment.

**8.3 Naming convention guide**
Inconsistent naming: camelCase vs snake_case in API responses, mixed file naming. Fix: documented conventions with ESLint/Pylint enforcement.

---

## Summary Table

| Phase | Focus | Effort | Priority |
|-------|-------|--------|----------|
| 1 | Critical backend fixes (races, packaging) | 3-5 days | CRITICAL |
| 2 | Backend structural cleanup | 8-10 days | HIGH |
| 3 | Frontend error handling + dedup | 5 days | HIGH |
| 4 | Frontend color tokens, tests, types | 8 days | MEDIUM |
| 5 | Frontend bundle optimization | 8 days | MEDIUM |
| 6 | Backend config/structure/errors | 5-8 days | MEDIUM |
| 7 | Test infrastructure | 5 days | MEDIUM |
| 8 | Documentation | 5 days | LOW |

**Total estimated effort: 47-54 days**

Phases 1-2 are correctness and safety issues — do these first. Phases 3-5 are UX and DX improvements. Phases 6-8 are maintainability and onboarding.
