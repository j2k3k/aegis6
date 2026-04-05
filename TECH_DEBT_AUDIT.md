# Aegis-6 Technical Debt Audit

**Date:** 2026-04-05 (updated after full remediation)
**Codebase:** ~145 source files, ~45K LOC Python, 105+ test files (3335 tests)

---

## Prioritized Debt Items

Priority = (Impact + Risk) x (6 - Effort). Higher = fix first.

### 1. Silent Exception Swallowing — Priority: 50

| Metric | Score |
|--------|-------|
| Impact | 5 |
| Risk | 5 |
| Effort | 1 (easy) |

**447 `except Exception` blocks across 79 files. 53 of those are `except: pass`.**

Worst offenders by count: `web/events.py` (34), `database.py` (33), `engine_init.py` (32), `hardware_detect.py` (19), `gps_handler.py` (16), `web/routes_investigations.py` (15), `handlers/probe.py` (13).

Silent failures make production debugging impossible. When something breaks, there's no trail.

**Fix:** Sweep each file — add `logger.debug(...)` to every bare `pass` block. For critical paths (database, handlers, engines), escalate to `logger.warning`. Estimated: 2-3 hours across multiple PRs.

---

### 2. Test Coverage Gaps — Priority: 40

| Metric | Score |
|--------|-------|
| Impact | 4 |
| Risk | 5 |
| Effort | 3 (medium) |

**~80 source files have no dedicated test file.** Key untested modules:

- `detection/mesh.py` (984 lines) — largest untested file
- `detection/anomaly.py`, `detection/deauth.py`, `detection/exfil.py`, `detection/esp_mesh.py`
- `engines/audit_log.py`, `engines/pcap_indexer.py`, `engines/privacy.py`, `engines/antenna_profile.py`
- `analysis/fingerprint.py`, `analysis/entropy.py`, `analysis/timing.py`, `analysis/vendor_clusters.py`
- All `handlers/*.py` lack dedicated test files (tested indirectly via `test_handler_e2e.py` and `test_handler_units.py`)
- All `web/routes_*.py` files except sensor

**Note:** Many are tested indirectly through integration tests. The gap is in unit-level coverage for edge cases and error paths.

**Fix:** Phase over sprints. Start with `detection/mesh.py` (highest risk — 984 lines, no tests). Then `detection/` modules, then `engines/` singletons.

---

### 3. Pipeline Packet Counter Race Condition — Priority: 40

| Metric | Score |
|--------|-------|
| Impact | 3 |
| Risk | 5 |
| Effort | 1 (trivial) |

`handlers/pipeline.py` line 28: `_pcap_pkt_count` is a `global` int incremented without atomicity on line 64, checked on line 65, and reset on line 66. If multiple threads call `packet_handler()`, the count/reset can race.

**Fix:** One-liner — use `itertools.count()` or wrap in a lock. Or move the rotation check into the single-writer `db_batch_writer` thread.

---

### 4. `_should_stop_gps()` / GPS Thread Leak Fix Fragility — Priority: 32

| Metric | Score |
|--------|-------|
| Impact | 4 |
| Risk | 4 |
| Effort | 2 (low-medium) |

`gps_handler.py` (991 lines) has 16 exception handlers, many silent. The WiFi geolocation thread used `state.shutdown.wait(interval)` which we fixed to 1s tick polling, but:
- Serial port close paths in `_try_serial_gps()` aren't guaranteed if exception hits mid-read
- `_try_gpsd()` at ~150 lines is a monolithic state machine with nested try/except

**Fix:** Extract `_try_gpsd()` into smaller functions (already started with `_gpsd_handle_connection_error`). Add `finally:` blocks to serial port paths.

---

### 5. `database.py` God File — Priority: 30

| Metric | Score |
|--------|-------|
| Impact | 3 |
| Risk | 4 |
| Effort | 3 (medium) |

1,524 lines handling schema creation, migrations, batch writer, read queries, and 15+ action handlers. Every new table or write type adds more code here.

**Fix:** Split into:
- `database/schema.py` — table creation, migrations
- `database/writer.py` — batch writer, action handlers
- `database/reader.py` — read queries
- `database/__init__.py` — re-exports for backward compatibility

---

### 6. Lock Ordering Not Enforced — Priority: 28

| Metric | Score |
|--------|-------|
| Impact | 4 |
| Risk | 4 |
| Effort | 3 (medium) |

`state.py` documents a 4-level lock hierarchy (state.lock → alert_lock → service_lock → gps_cache_lock) but nothing enforces it. `utils/locks.py` has an `OrderedLock` utility that isn't integrated.

In practice the hierarchy appears respected today, but as the codebase grows, accidental deadlocks become likely.

**Fix:** Integrate `OrderedLock` for debug builds. Add a CI check or thread-sanitizer test that detects lock ordering violations.

---

### 7. Magic Numbers — Priority: 24

| Metric | Score |
|--------|-------|
| Impact | 3 |
| Risk | 3 |
| Effort | 2 (low-medium) |

Scattered hardcoded values: `-100` (default RSSI in beacon.py and probe.py), `30` (retry limits in wifi_handler.py and mgmt.py), `1000` (pcap rotation threshold in pipeline.py), `200`/`100` (disassoc tracker limits in mgmt.py).

Some are properly centralized in `web/route_constants.py`, but handler/engine constants are not.

**Fix:** Create `constants.py` at root level. Move handler/engine magic numbers there. Reference from config where appropriate.

---

### 8. `routes_ops.py` Mega-File — Priority: 21

| Metric | Score |
|--------|-------|
| Impact | 3 |
| Risk | 3 |
| Effort | 3 (medium) |

1,259 lines handling missions, notes, investigations, countermeasures, and reports in a single route file.

**Fix:** Split into `routes_missions.py`, `routes_countermeasures.py`, `routes_reports.py`. Investigations already has its own file.

---

### 9. Flaky Test: `test_extract_beacon_metadata_basic` — Priority: 20

| Metric | Score |
|--------|-------|
| Impact | 4 |
| Risk | 2 |
| Effort | 1 (trivial) |

Uses `time.time()` instead of the mocked timestamp, causing intermittent failures. Known pre-existing issue in `test_handler_units.py`.

**Fix:** Mock `time.time` or use a fixed timestamp in the test fixture.

---

### 10. Inconsistent Type Hints — Priority: 16

| Metric | Score |
|--------|-------|
| Impact | 2 |
| Risk | 2 |
| Effort | 4 (high) |

Some modules have good type hints (risk_scoring, validators, web init). Most handlers and engines have partial or no hints. `mypy` runs in CI but `ignore_missing_imports = true` reduces its value.

**Fix:** Low-priority, phased. Add return types to public functions first. Tighten mypy config per-module.

---

### 11. btrpa-scan Dependency Divergence — Priority: 15

| Metric | Score |
|--------|-------|
| Impact | 2 |
| Risk | 3 |
| Effort | 2 (low-medium) |

`btrpa-scan/requirements.txt` pins differently from main `pyproject.toml`. Flask and bleak versions could diverge.

**Fix:** Consolidate into a workspace or pin btrpa-scan deps to match main project ranges.

---

### 12. No Graceful Thread Shutdown — Priority: 15

| Metric | Score |
|--------|-------|
| Impact | 2 |
| Risk | 3 |
| Effort | 3 (medium) |

All background threads are `daemon=True`. `main.py` sets `state.shutdown` but doesn't `join()` threads. On exit, daemon threads are killed mid-operation — could lose buffered DB writes.

**Fix:** Add `join(timeout=5)` for critical threads (DBWriter, RulesEngine) before exit. Already have `shutdown` event; just need to wait for them.

---

## Phased Remediation Plan

### Phase 1 — Quick Wins ✅ COMPLETE

- [x] ~~Fix #4 from code review (iter_dot11_elts)~~ — done
- [x] **Item 3:** Fix pipeline counter race condition — added `_pcap_pkt_lock` in `handlers/pipeline.py`
- [x] **Item 9:** Fix flaky beacon metadata test — added setUp/tearDown to stop background threads via `state.shutdown`
- [x] **Item 7 (partial):** Extracted handler/engine magic numbers to new `constants.py` — replaced across beacon.py, probe.py, mgmt.py, data.py, pipeline.py

### Phase 2 — Error Visibility ✅ COMPLETE

- [x] **Item 1:** Added `logger.debug()` to all 53+ `except: pass` blocks across 66 files
- [x] **Item 1:** Audited remaining `except Exception` blocks — added context logging where missing
- [x] **Item 12:** Added `join(timeout=5)` for critical daemon threads (DBWriter, MemPruner, RulesEngine, LifecycleTimeout) in `main.py`

### Phase 3 — Structural Cleanup ✅ COMPLETE

- [x] **Item 5:** Split `database.py` into `database/` package (schema.py, writer.py, reader.py, persistence.py, management.py) with backward-compat `__init__.py`
- [x] **Item 8:** Split `routes_ops.py` into 9 focused sub-modules (notes, auth, reports, actions, baselines, missions, irk, airsnitch, device) with thin re-export layer
- [x] **Item 4:** Refactored `gps_handler.py` — extracted `_gpsd_read_loop()`, `_find_serial_port()`, added `finally:` blocks for socket/serial cleanup, 20+ module-level constants

### Phase 4 — Test Coverage ✅ COMPLETE

- [x] **Item 2:** Added tests for `detection/mesh.py` — 74 tests in `test_mesh_detection.py`
- [x] **Item 2:** Added tests for `detection/anomaly.py` — 39 tests in `test_detection_anomaly.py`
- [x] **Item 2:** Added tests for `detection/deauth.py` — 16 tests in `test_detection_deauth.py`
- [x] **Item 2:** Added tests for `detection/exfil.py` — 27 tests in `test_detection_exfil.py`
- [x] **Item 2:** Added tests for `detection/esp_mesh.py` — 32 tests in `test_detection_esp_mesh.py`
- [x] **Item 2:** Added tests for `engines/audit_log.py` — 20 tests in `test_audit_log_engine.py`
- [x] **Item 2:** Added tests for `engines/pcap_indexer.py` — 22 tests in `test_pcap_indexer.py`
- [x] **Item 2:** Added tests for `engines/privacy.py` — 21 tests in `test_privacy_engine.py`
- [x] **Item 6:** Integrated `OrderedLock` in `state.py` and `state_domains.py` for debug builds — enforces lock hierarchy when `CONFIG["debug"]` is True

### Phase 5 — Long-term Quality (partially complete)

- [x] **Item 11:** Aligned btrpa-scan dependency pinning with main project ranges
- [x] **Item 10:** Added type hints to all handler, detection, and engine modules (45+ files) using `from __future__ import annotations` and Python 3.10+ style
