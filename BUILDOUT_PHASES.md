# Aegis-6 Remaining Build-Out Phases

**Date:** 2026-04-03 (updated)
**Context:** UI overhaul Phase 1 complete. Investigation feature built. Backend Phases 1-3, Frontend Phases 1-3 complete. 2679 backend tests pass, 194 frontend tests pass. Main chunk 818KB → 306KB.

---

## COMPLETED

### Backend Phase 1 — Critical Fixes ✓
- 1.1 Race condition in correlation.py — chain check moved inside lock
- 1.2 Unprotected state mutations — all 12 mutations protected with state.lock
- 1.3 Packaging — added missing config_schema to pyproject.toml, all 9 subpackages discovered

### Backend Phase 2 — Structural Cleanup ✓
- 2.2 Unified ENGINE_MANIFEST (11 entries) replacing duplicate init code
- 2.3 Lock ordering documented
- 2.4 Fixed ~15 broken tests (btrpa_bridge, hardware_detect, missions)

### Backend Phase 3 — Partial ✓
- 3.1 Typed config — frozen dataclasses, `typed_config()` accessor, 15+ test files migrated
- 3.2 Package reorg — 31 engines moved into `engines/` with `sys.modules` shims

### Frontend Phase 1 — Error Handling + Dedup ✓
- 1.1 Error handling — 30 silent catches upgraded to always-on logging
- 1.2 Badge dedup — shared `SeverityBadge` component, replaced inline pills

### Frontend Phase 2 — Color Tokens, Tests, Types ✓
- 2.1 Hardcoded colors — 32 `#fff` → `var(--aegis-on-color)` across 19 files
- 2.2 Test coverage — 99 → 194 tests, all 5 stores tested, hooks tested, shared component tests
- 2.3 JSDoc — annotations on all stores, hooks, shared components (8 files)
- 2.4 Store coupling — bridge functions in huntStore, cross-store reads documented

### Frontend Phase 3 — Optimization ✓
- 3.1 Bundle splitting — main chunk 818KB → 306KB (62% reduction), recharts/leaflet/tanstack split out, 3 mode views lazy-loaded
- 3.2 Mega-component breakup — EnvironmentPhase (441→123), DeviceTable (483→301), ThresholdsPanel (386→258)

---

### UI Phase 2 — Dashboard Mode ✓
- 2.1 AnalyticsTab — AnalyticsCharts rendered full-viewport in Dashboard
- 2.2 SystemTab — SystemView absorbs all settings; SettingsDrawer.jsx deleted
- 2.3 EventsTab — inline EventsTabContent with filters, notes, AI analyst
- 2.4 MeshTab / MapTab — full-viewport lazy-loaded wrappers
- Timeline.jsx and SettingsDrawer.jsx deleted as planned

### UI Phase 3 — Mesh Layout Fix ✓
- Repulsion 3000→8000, iterations 50→120, centering 0.008→0.003
- MIN_DIST = NODE_RADIUS * 3 with 5× close repulsion multiplier
- 3-pass post-simulation collision resolution (min sep = NODE_RADIUS * 2.5)

### UI Phase 4 — Hunt Mode Map Integration ✓
- MapView lazy-loaded into HuntView.jsx below radar
- HuntInfoPanel.jsx shares column with map

### UI Phase 5 — Polish + Build ✓
- Keyboard shortcuts: 1=Monitor, 2=Investigate, 3=Hunt, 4=Dashboard, Cmd+K=search, Escape=hierarchical close
- CSS animations for transitions (fadeIn, slideIn, shimmer, pulse)

### Backend Phase 3.3 — Error Handling Standardization ✓
- `json_error()` helper in web/responses.py — consistent format, auto-logging (error at 500+, warning for client errors)

### Backend Phase 3.4 — Magic Numbers in Route Handlers ✓
- Named constants extracted in routes_engines.py, routes_ops.py, routes_investigations.py

### Backend Phase 2.1 — main.py Decomposition ✓
- main.py reduced to 428 lines; engine_init.py extracted for shared initialization

### Test Phase 1 — Infrastructure ✓
- 1.1 State pollution — before+after autouse reset fixture with _do_state_reset() helper
- 1.2 Backend fidelity — 99 new evaluator tests across 6 files (eval_anomaly, eval_attack, eval_downgrade, eval_disconnect, eval_asset, eval_network)
- 1.3 API contracts — 38 contract tests covering 20+ endpoint groups

### Documentation ✓
- 1.1 Component API — docs/COMPONENT_API.md
- 1.2 Error handling guide — docs/ERROR_HANDLING.md
- 1.3 Naming conventions — docs/NAMING_CONVENTIONS.md

---

## Summary Table

| Phase | Focus | Effort | Status |
|-------|-------|--------|--------|
| **Backend 1** | Critical fixes (races, packaging) | 3-5 days | ✓ DONE |
| **Backend 2** | Structural cleanup (manifest, locks, tests) | 8-10 days | ✓ DONE |
| **Backend 3.1-3.2** | Typed config, package reorg | 5-8 days | ✓ DONE |
| **Frontend 1** | Error handling + dedup | 5 days | ✓ DONE |
| **Frontend 2** | Color tokens, tests, types, store coupling | 8 days | ✓ DONE |
| **Frontend 3** | Bundle splitting, mega-component breakup | 8 days | ✓ DONE |
| **UI Phase 2** | Dashboard mode completion | 1-2 hrs | ✓ DONE |
| **UI Phase 3** | Mesh layout fix | 30-60 min | ✓ DONE |
| **UI Phase 4** | Hunt mode map integration | 30 min | ✓ DONE |
| **UI Phase 5** | Polish + build | 30 min | ✓ DONE |
| **Backend 3.3** | Error handling standardization | ~2 days | ✓ DONE |
| **Backend 3.4** | Magic numbers in routes | ~1 day | ✓ DONE |
| **Backend 2.1** | main.py decomposition | ~3 days | ✓ DONE |
| **Testing** | Infrastructure + fidelity | 5 days | ✓ DONE |
| **Documentation** | API docs, guides, conventions | 5 days | ✓ DONE |

**Completed: ~62-70 days of work**
**Remaining: Nothing — all buildout phases complete**

## Gotchas

- Vite 8 uses Rolldown, not Rollup — `manualChunks` must be a function, not an object
- Full frontend test suite hangs when running all 12 files together (jsdom setup overhead) — run individually or in small batches
- User principles: first principles, clean code, nothing unnecessary, readable and simple
