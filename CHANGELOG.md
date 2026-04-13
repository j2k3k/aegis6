# Changelog

All notable changes to Aegis-6 will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- `THREADING.md` lock hierarchy documentation was backwards. `state.lock`
  (order=1) must be acquired **before** `state.alert_lock` (order=2); the
  previous doc said the reverse. `state.service_lock` and `state.gps_cache_lock`
  are now clearly documented as independent locks outside the `OrderedLock`
  graph.
- `engines/autoencoder.py::extract_features` consolidated three separate
  `state.lock` acquisitions into a single snapshot under `state.lock.read()`,
  eliminating a minor cross-section inconsistency window.
- `web/routes_oui.py::api_oui_search` now caps query length at 64 characters
  to prevent a cheap O(n) full-table scan DoS on a LAN-accessible endpoint.
- `web/__init__.py` CSRF origin allowlist logs a warning when LAN IP
  enumeration yields zero origins (previously failed silently on OS quirks).
- `web/frontend` `LoginGate.jsx` now shows an explicit "offline" state with
  a retry button instead of silently rendering the app shell when the auth
  check can't reach the server.
- `web/frontend` `useApi.js` distinguishes 401/403 responses and dispatches
  an `aegis-auth-expired` custom event so `LoginGate` can re-prompt without
  a page reload.
- `main.py --erase` now fails fast with an explicit error when stdin is not
  a TTY (systemd, docker, CI) instead of blocking on `input()`.
- `main.jsx` wraps `localStorage` access in try/except to avoid crashing in
  private-browsing contexts where storage access throws `SecurityError`.
- `tests/conftest.py::reset_singletons` now resets singletons **before**
  yielding as well as after, so a test does not inherit pollution from the
  previous test's teardown if that teardown crashed.
- Stale comment in `handlers/beacon.py` removed a dead `try/except Exception
  as e: raise` around `_extract_beacon_metadata()`. The outer try/except in
  `packet_handler()` already catches; the inner clause was leftover debug
  scaffolding.
- `engines/risk_scoring.py::init_risk_scoring()` is now actually called during
  engine startup (via `SIMPLE_INITS` in `engine_init.py`). Previously it was
  defined but never invoked, leaving `state.bayesian_scorer = None` and
  causing `/api/bayesian` endpoints to return 503 in production.
- `engine_init.py` audit-log startup message no longer hardcodes `/12`
  engines; the count is derived from the engine list so it stays in sync
  when engines are added.
- `state_domains.py::enforce_memory_bounds` replaced an O(N²) hand-written
  tracker-name-by-identity lookup with a direct `getattr` on the attribute
  name.
- `config.py` now imports `_MAC_RE` from `utils.validation` instead of
  `web.validators`, breaking a config→web cross-layer import. `web.validators`
  re-exports the same constant for backward compatibility.
- `agent_tools.py` (5 sites) and `tests/test_agent_tools.py` (1 mock) now use
  `state.lock.read()` directly instead of the `state.rw_lock` alias. The
  alias has been removed from `state.py`; `ARCHITECTURE.md` and `conftest.py`
  updated to match.

### Type checking
- `pyproject.toml` now excludes `tests/*` from mypy via
  `[[tool.mypy.overrides]]`. Tests rely on heavy mocking patterns (MagicMock
  attribute chains, in-place mutation of module-level state) that mypy
  cannot usefully check, and pytest already exercises them. This removes
  ~540 noise errors from the mypy run.
- `config.py` now types internal config containers as `dict[str, Any]`
  instead of `dict[str, object]`. Raw `CONFIG.get()` was previously
  returning `object`, which poisoned every downstream arithmetic or
  comparison with ~430 spurious `[operator]` / `[arg-type]` errors. Real
  type safety for config values already lives in `config_schema.py`
  dataclasses reachable via `typed_config()`; the `dict[str, Any]`
  annotation is honest about the fact that raw `CONFIG` access is untyped.
- Fixed 28 `any` → `Any` type annotation bugs across engines, alerts, and
  handlers. `def foo(x: any)` used the builtin function as a type
  annotation — technically valid Python syntax but semantically wrong
  and caught by mypy. All converted to `Any` from `typing`.
- Fixed 34 implicit-`Optional` parameter defaults (`x: float = None`) by
  widening the annotation to `x: float | None = None`. Violated the
  already-configured `no_implicit_optional = true` mypy setting.
- Annotated 28 bare collection literals (`name = {}`, `name = []`,
  `name = defaultdict(int)`, etc.) with their container types. The
  remaining 35 var-annotated sites use more complex initializers
  (`defaultdict(lambda: deque(maxlen=500))`) and need context-aware
  annotations; left as follow-up.
- `tools/__init__.py` added so mypy doesn't see `tools/lint_locks.py`
  under two module names.
- `types-requests` added to `dev` extras so mypy can see `requests` stubs.

**Net mypy error count: 1397 → 330 (76% reduction).** Most of the
remaining errors cluster around (a) `GlobalState.__getattr__` forwarding
that mypy can't trace (58 errors, debt item A2), (b) 36 more
var-annotated sites with complex initializers, and (c) ~60
`[no-any-return]` warnings from functions returning `CONFIG.get(...)`
values without cast. Advisory mode remains enabled; see
`.github/workflows/test.yml` for the rationale.

### Added
- `tests/test_database_recovery.py` — end-to-end coverage of the
  `recover_database()` path: missing file, corrupt file, healthy-DB reuse,
  read-connection refresh, `db_write_sync` retry after a fatal error, and
  concurrent recovery attempts.
- `tests/test_audit_log.py` — hash-chain integrity, tamper detection
  (HASH_MISMATCH, CHAIN_BREAK), concurrent-write safety, query filtering.
- `tests/test_privacy_manager.py` — MAC hashing determinism and format
  normalization, retention allowlist enforcement.
- `tests/test_bayesian_scorer.py` — score adjustment, TP/FP learning,
  confidence bounds, geometric-mean combination, reset behavior.
- `.gitignore`: added `.mypy_cache/`, `/coverage/`, `coverage.xml`,
  `junit.xml`, `pytest-report.xml`, `.env.local`, `.env.*.local`,
  `.env.development`, `.env.production`, `.aider*`, `.cursor/`,
  `.windsurf/`, `uploads/`.
- `CHANGELOG.md` (this file).
- `Makefile` for local test/lint/typecheck parity with CI.

### Changed
- `tests/test_lock_stress.py` iteration counts bumped 10x (500 ops per
  worker in mixed R/W, 1000 ops in engine stress tests) so real regressions
  in `state.lock` semantics have a chance to surface.
- CI matrix adds Python 3.12 alongside 3.10 and 3.11.
- `docs/design-ingestion-filter.md` status updated from "Proposal" to
  "Shipped" — the feature is now in production.

---

## [1.0.0] — 2026-04-09

Initial release. WiFi 6 + BLE passive threat detection platform with:
- 84 configurable detection rules across 11 categories
- 40 analysis engines
- Gated collection with ingestion filters
- Device identity tracking with MAC de-randomization
- Behavioral profiling
- RF hunt mode with directional antenna bearing
- DuckDB persistence with single-writer model and automatic recovery
- React 19 + Vite 8 dashboard
- Optional BLE RPA resolution via btrpa-scan bridge
- AI agent analysis (optional, local-first via Ollama)

[Unreleased]: https://github.com/j2k3k/aegis6/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/j2k3k/aegis6/releases/tag/v1.0.0
