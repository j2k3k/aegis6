# Aegis-6 Remaining Build-Out Phases

**Date:** 2026-04-03
**Context:** UI overhaul Phase 1 (mode router + monitor view) is complete. Investigation feature is built. Three audits completed: backend tech debt (82 modules, ~39K LOC), frontend tech debt (108 files, ~15K LOC), and test strategy (2215 tests).

---

## UI OVERHAUL — Remaining Phases

### UI Phase 2 — Dashboard Mode (1-2 hours)

DashboardView.jsx exists with tabs but needs completion per the overhaul plan.

**2.1 AnalyticsTab — full-screen 2x2 chart grid**
Wraps existing AnalyticsCharts but gives them full viewport width. Signal strength, risk distribution, channel activity, detection timeline — each chart gets a proper card instead of being crammed into a 250px collapsible.

**2.2 SystemTab — absorb all Settings content**
Hardware, Rules, Thresholds, Services, Discovery, Debug move from SettingsDrawer into Dashboard > System as sub-tabs. Settings gear icon (⚙) navigates to Dashboard > System instead of opening a drawer. Delete SettingsDrawer.jsx.

**2.3 EventsTab — full-screen event log**
Standalone full event timeline with notes, AI analyst, all filters. Replace Timeline.jsx god component — distribute its content to EventDrawer (Monitor mode slide-out) and EventsTab (Dashboard).

**2.4 MeshTab / MapTab — full-screen wrappers**
MeshGraph and MapView get full viewport. Mesh force layout can use the full space instead of 320px. Map useful for passive monitoring situational awareness.

**Files to delete after:** SettingsDrawer.jsx, Timeline.jsx (content distributed).

---

### UI Phase 3 — Fix Mesh Layout (30-60 min)

meshGraphUtils.js has broken force simulation: nodes pile up on each other.

**Current problems:**
- Repulsion force `3000/(dist²)` too weak — nodes within 50px barely push apart
- Only 50 iterations — not enough for convergence
- No minimum distance enforcement — nodes overlap
- Initial spiral placement stacks nodes in a ring
- Centering force (`0.008`) fights against spreading

**Fixes:**
- Increase repulsion to `8000/(dist²)`
- Add minimum distance: if `dist < NODE_RADIUS * 3`, apply extra repulsion (×5)
- Increase iterations to 120
- Group-aware initial placement: place nodes in SSID group clusters first
- Reduce centering force to `0.003`
- Post-simulation collision pass: enforce `min_dist = NODE_RADIUS * 2.5`

---

### UI Phase 4 — Hunt Mode Map Integration (30 min)

**4.1 Add MapView below radar in HuntView.jsx**
Side-by-side with info panel. Map shows bearing line overlay + trilaterated position + sensor markers.

**4.2 Restructure HuntInfoPanel.jsx**
Share column with map. Large readable elements — analyst is walking around with a laptop.

---

### UI Phase 5 — Polish + Build (30 min)

- Wire keyboard shortcuts: Cmd+1=Monitor, Cmd+2=Investigate, Cmd+3=Hunt, Cmd+4=Dashboard
- Mode transition animations (simple fade or slide)
- Consolidate remaining color constants
- Test all mode transitions
- `npm run build` + `ruff check` + `pytest`
- Restart server, hard refresh, screenshot all modes

---

## TECH DEBT — Backend

### Backend Phase 1 — Critical Fixes (3-5 days)

Thread safety and packaging bugs that affect correctness in production.

**1.1 Race condition in correlation.py (state.reported_chains outside lock)**
Two threads can both read `key not in state.reported_chains` as True before either writes, producing duplicate CRITICAL alerts for the same chain. Fix: move entire chain-check + emit block inside `with state.lock:`.

**1.2 Unprotected state mutations in web routes**
9 locations across routes_ops.py, routes_system.py, agent_tools.py, and database.py mutate shared sets (`authorized_devices`, `muted_ouis`, `muted_ssids`) without holding `state.lock`. Tests correctly use the lock — production code does not. Fix: wrap all mutations in `with state.lock:`, or add helper methods like `state.authorize_device(bssid)` that encapsulate locking.

**1.3 Broken packaging — 13 modules missing from pyproject.toml**
`pip install .` produces a broken install. 13 standalone modules and 7 subpackages not included. Fix: replace manual `py-modules` with `packages.find` using `where=["."]` include all, exclude tests/venv.

---

### Backend Phase 2 — Structural Cleanup (8-10 days)

**2.1 main.py decomposition (1134 lines)**
Handles logging, signals, thread monitoring, hardware startup, web server lifecycle, 13 engine init functions, thread builders. Fix: extract to startup.py, consolidate engine init to engine_init.py, thread builder via engine manifest registry.

**2.2 Duplicate engine initialization**
engine_init.py and main.py both initialize overlapping engines differently. Fix: single declarative ENGINE_MANIFEST consumed by both.

**2.3 Lock ordering documentation**
Four independent locks with no documented acquisition order — deadlock risk. Fix: document hierarchy, evaluate whether all four are needed.

**2.4 Test coverage for critical paths**
33 modules completely untested. Priority: handlers/pipeline.py (frame processing core), detection/mesh.py (947 lines), parsers/wifi6.py, alerts/ package.

---

### Backend Phase 3 — Cleanup (5-8 days)

**3.1 Config typing and validation**
280+ scattered `CONFIG.get()` / `CONFIG[...]` calls across 62 files. Fix: typed dataclasses per domain, validate on load.

**3.2 Package reorganization**
55 .py files in project root. Fix: move engines into `engines/` package.

**3.3 Error handling standardization in routes**
Three different patterns. Fix: `_error_response()` helper, always log with exc_info=True.

**3.4 Magic numbers in route handlers**
Hardcoded thresholds and limits. Fix: named constants at module level or in config.

---

## TECH DEBT — Frontend

### Frontend Phase 1 — Error Handling + Dedup (5 days)

**1.1 Silent error swallowing (30 instances)**
Empty catch blocks across App.jsx (3), stores (13), apiAuth.js (2), components (12). Fix: add error logging, user-facing toasts for critical failures.

**1.2 Duplicate badge/tag components**
SeverityBadge reimplemented 5+ times. Fix: extract shared `<Badge variant="critical">` component.

---

### Frontend Phase 2 — Color Tokens, Tests, Types (8 days)

**2.1 Hardcoded colors consolidation**
180+ inline color values. CSS variables exist (`--aegis-*`) but aren't used consistently. Audit and replace.

**2.2 Component test coverage (currently 7.4%)**
Priority: stores, hooks, critical components. Target: 40%.

**2.3 JSDoc + prop validation**
108 components with no type checking. Add JSDoc annotations and ESLint plugin. Defer TypeScript.

**2.4 Store coupling refactor**
15+ instances of `useXStore.getState()` creating hidden dependencies. Fix: pass state via parameters or subscriptions.

---

### Frontend Phase 3 — Optimization (8 days)

**3.1 Bundle code splitting**
Main chunk 900KB. recharts (200-300KB) and leaflet (100-150KB) loaded upfront but only used in specific views. Fix: dynamic import() with React.lazy/Suspense.

**3.2 Mega-component breakup**
7 components over 300 lines: SetupWizard (809), DeviceTable (486), MeshGraph (481), EnvironmentPhase (439), StatusBar (422), ThresholdsPanel (386), MapView (323). Extract sub-components.

---

## TESTING

### Test Phase 1 — Infrastructure (5 days)

**1.1 Test state pollution**
29 test files directly import and mutate `state` with no `autouse` fixture. Fix: snapshot/restore fixture or pass state as constructor parameter.

**1.2 Backend test fidelity gaps**
Partial mocking, missing real 802.11 packet structures, 26 of 40 rule evaluators untested, zero attack tool detection tests. Fix: E2E beacon tests, evasion scenarios, real pcap fixtures.

**1.3 API contract tests**
No tests verifying API response shapes match frontend expectations. Fix: contract test suite validating every endpoint's JSON schema.

---

## DOCUMENTATION (5 days)

**1.1 Component API documentation** — JSDoc-generated catalog with props, usage, screenshots.

**1.2 Error handling guide** — Error taxonomy mapping error types to UX treatment.

**1.3 Naming convention guide** — camelCase vs snake_case conventions with linter enforcement.

---

## Summary Table

| Phase | Focus | Effort | Priority |
|-------|-------|--------|----------|
| **UI Phase 2** | Dashboard mode completion | 1-2 hrs | HIGH |
| **UI Phase 3** | Mesh layout fix | 30-60 min | HIGH |
| **UI Phase 4** | Hunt mode map integration | 30 min | MEDIUM |
| **UI Phase 5** | Polish + build | 30 min | MEDIUM |
| **Backend 1** | Critical fixes (races, packaging) | 3-5 days | CRITICAL |
| **Backend 2** | Structural cleanup (main.py, engines) | 8-10 days | HIGH |
| **Backend 3** | Config/structure/errors | 5-8 days | MEDIUM |
| **Frontend 1** | Error handling + dedup | 5 days | HIGH |
| **Frontend 2** | Color tokens, tests, types | 8 days | MEDIUM |
| **Frontend 3** | Bundle optimization | 8 days | MEDIUM |
| **Testing** | Infrastructure + fidelity | 5 days | MEDIUM |
| **Documentation** | API docs, guides, conventions | 5 days | LOW |

**UI overhaul remaining: ~3-4 hours**
**Tech debt total: ~47-54 days**
