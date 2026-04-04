# Aegis-6 Code Review & Tech Debt Audit

**Date:** 2026-04-03
**Scope:** Full codebase — backend, frontend, tests, infrastructure

---

## Code Review Summary

### Critical Issues

| # | Area | File | Issue | Fix Effort |
|---|------|------|-------|------------|
| 1 | Backend | `web/__init__.py:206` | API key accepted as URL query param on SSE `/api/stream` — leaks to logs, proxies, referrers | 2h |
| 2 | Backend | `rules/eval_attack.py:298` | `_mesh_cluster_hashes` dict written by multiple threads without lock — race condition | 1h |
| 3 | Backend | `web/routes_ops.py:117` | Bare `except Exception` silently falls back to legacy schema — masks real DB errors | 30m |
| 4 | Backend | `state_domains.py:243-350` | Detection tracking dicts grow unbounded — no cleanup for devices that stop broadcasting | 4h |
| 5 | Frontend | `lib/apiAuth.js:3-17` | API key passed via URL params and stored in sessionStorage — XSS-extractable | 1d |
| 6 | Frontend | `lib/apiAuth.js:39-44` | EventSource SSE URL embeds API key in query string | (same fix as #5) |

### High Issues

| # | Area | File | Issue | Fix Effort |
|---|------|------|-------|------------|
| 7 | Backend | `web/__init__.py:76` | CSRF check trusts `X-Forwarded-Proto` without validation — origin bypass via proxy | 1h |
| 8 | Backend | `main.py:90` | `_safe_thread_target` uses `state.lock` for `service_status` — should use `service_lock` | 30m |
| 9 | Frontend | `stores/deviceStore.js:93` | `deviceHistory` grows to 5000 before eviction; eviction is O(n) per call | 2h |
| 10 | Frontend | `stores/deviceStore.js`, `huntStore.js` | Async actions don't use try-finally — loading state stuck on throw | 2h |
| 11 | Frontend | `stores/huntStore.js:82` | Cross-store coupling via `getState()` — hidden dependencies, hard to test | 4h |

### Medium Issues

| # | Area | File | Issue |
|---|------|------|-------|
| 12 | Backend | `main.py:60,83,133` | Module-level globals (`_shutdown_requested`, `_tracked_threads`) mutated without locks |
| 13 | Backend | Routes (multiple) | Broad `except Exception` instead of specific exception types |
| 14 | Backend | `web/routes_ops.py:672` | Pagination `offset` has no upper bound |
| 15 | Backend | `web/__init__.py` | No rate limiting middleware — DoS risk on expensive endpoints |
| 16 | Frontend | `hooks/useSSE.js` | EventSource listeners are anonymous — can't be removed on remount |
| 17 | Frontend | `hooks/useApi.js:61,79` | `console.error` in production without DEV check |
| 18 | Frontend | `stores/huntStore.js:186` | RSSI validation accepts positive numbers (should be -120 to 0) |

### What Looks Good

- **Parameterized queries everywhere** — no SQL injection vectors
- **Table name whitelist** via `_safe_table()`
- **CSRF protection** on all state-changing requests
- **Security headers** (X-Frame-Options, CSP, X-Content-Type-Options)
- **Thread-safe GlobalState** with documented lock ordering
- **Queue-based write architecture** isolating DB I/O from packet processing
- **Bundle splitting** — main chunk 818KB → 306KB
- **Virtual scrolling** with @tanstack/react-virtual on device table
- **Lazy-loaded route views** (Dashboard, Map, Mesh, Analytics)
- **Comprehensive test infrastructure** — 2822 tests, autouse state reset fixture

---

## Tech Debt Inventory

### Prioritization: Score = (Impact + Risk) × (6 - Effort)

| Item | Impact | Risk | Effort | Score | Category |
|------|--------|------|--------|-------|----------|
| Missing tests for eval_ble, eval_mesh, eval_rogue | 4 | 5 | 2 | 36 | Test debt |
| 28 backward-compat shim files at root | 3 | 2 | 2 | 20 | Code debt |
| Auth token architecture (URL params → cookies) | 4 | 5 | 4 | 18 | Architecture debt |
| Unbounded detection state dicts | 4 | 4 | 3 | 24 | Code debt |
| main.py unsynchronized globals | 3 | 3 | 1 | 30 | Code debt |
| pyproject.toml manual py-modules list (52 entries) | 2 | 2 | 1 | 20 | Infrastructure debt |
| mypy in advisory mode (|| true in CI) | 2 | 3 | 3 | 15 | Infrastructure debt |
| No coverage reporting in CI | 3 | 3 | 1 | 30 | Infrastructure debt |
| Overmocking in test_agent.py (186 mocks) | 2 | 3 | 4 | 10 | Test debt |
| time.sleep-based tests in sim.py | 2 | 3 | 2 | 20 | Test debt |
| Cross-store coupling (getState) | 3 | 2 | 4 | 10 | Architecture debt |
| Console.error without DEV guard | 1 | 2 | 1 | 15 | Code debt |

### Phase 1 — Quick Wins (1-2 days)

**1. Add tests for eval_ble, eval_mesh, eval_rogue** (Score: 36)
Three rule evaluator modules have zero test coverage. Follow the pattern established in test_eval_attack.py and test_eval_anomaly.py.

**2. Synchronize main.py globals** (Score: 30)
Replace `_shutdown_requested` with `state.shutdown` (already a threading.Event). Wrap `_tracked_threads` mutations with a lock.

**3. Add coverage reporting to CI** (Score: 30)
Add `--cov=. --cov-report=html` to pytest in `.github/workflows/test.yml`. Upload artifact.

**4. Fix service_status lock** (Score: high impact, 30 min)
Change `state.lock` → `state.service_lock` in `main.py:90-100`.

### Phase 2 — Medium Effort (3-5 days)

**5. Periodic cleanup for detection state** (Score: 24)
Add background thread that sweeps `mac_bssid_map`, `suspicion_tracker`, `new_ap_tracker`, etc. every hour, removing entries not seen in 24h.

**6. Thread-safe rule evaluator state**
Add `threading.Lock()` around `_mesh_cluster_hashes` in eval_attack.py. Audit other eval modules for similar patterns.

**7. Remove backward-compat shims**
Delete 28 root-level proxy files. Update all imports to use `engines.module_name` directly. Run full test suite to verify.

**8. Replace time.sleep tests with mock time**
Use `freezegun` or `unittest.mock.patch('time.time')` in sim.py.

### Phase 3 — Architecture (5-7 days)

**9. Auth token architecture**
Replace URL param + sessionStorage pattern with HTTP-only cookie auth. Requires backend session middleware and frontend auth flow changes.

**10. Simplify pyproject.toml**
Remove manual `py-modules` list, rely on setuptools auto-discovery. Remove unused ruff ignores.

**11. Enforce mypy in CI**
Remove `|| true` from mypy step. Fix type errors incrementally.

---

## Verdict

**Overall: Solid codebase with good security fundamentals.** The main risks are the auth token handling (URL params), unbounded state growth for long-running deployments, and three untested rule evaluator modules. The buildout work has been thorough — all 15 phases complete, 2822 tests passing, bundle optimized, documentation in place.

Priority fix order: auth tokens > detection state cleanup > missing eval tests > main.py globals > CI improvements.
