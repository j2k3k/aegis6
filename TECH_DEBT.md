# Aegis-6 Tech Debt Audit

**Date:** 2026-03-29
**Scope:** Full codebase — 82 source modules, ~39K LOC (excluding venv)

---

## Priority Score

Each item scored on Impact (1-5), Risk (1-5), Effort to fix (1-5, inverted).
**Priority = (Impact + Risk) × (6 − Effort)**

---

## CRITICAL — Fix Before Shipping

### 1. Race condition in `correlation.py` — state.reported_chains outside lock
**Priority: 40** (Impact 5, Risk 5, Effort 3)

```python
# correlation.py:494-518
with state.lock:
    # ... cleanup stale sessions ...
    graph = dict(state.p2p_graph)
# Lock released here

chains = self._find_chains(graph)
for chain in chains:
    if len(chain) >= 3:
        key = tuple(sorted(chain))
        if key not in state.reported_chains:   # ← RACE: two threads read "not in"
            state.reported_chains.add(key)      # ← both add + emit duplicate alert
            state.emit_alert(...)
            state.detected_chains.append(...)   # ← deque.append outside lock
```

Two threads can both read `key not in state.reported_chains` as True before either writes. Result: duplicate CRITICAL alerts for same chain.

**Fix:** Move the entire chain-check + emit block inside `with state.lock:`, or use a dedicated lock for chain reporting.

---

### 2. Unprotected state mutations in web routes
**Priority: 36** (Impact 4, Risk 5, Effort 4)

Multiple route handlers mutate shared sets without locks:

| File | Line | Code |
|------|------|------|
| `web/routes_ops.py` | 154 | `state.authorized_devices.add(bssid)` |
| `web/routes_ops.py` | 156 | `state.authorized_devices.discard(bssid)` |
| `web/routes_system.py` | 146 | `state.muted_ouis.add(prefix)` |
| `web/routes_system.py` | 219 | `state.muted_ssids.add(ssid)` |
| `web/routes_system.py` | 225 | `state.authorized_devices.add(bssid)` |
| `web/routes_system.py` | 235 | `state.muted_ssids.discard(ssid)` |
| `agent_tools.py` | 705 | `state.authorized_devices.add(bssid)` |
| `database.py` | 663 | `state.authorized_devices.add(bssid)` |
| `database.py` | 674 | `state.authorized_devices.discard(bssid)` |

Meanwhile, test code consistently uses `with state.lock:` — the tests are more correct than the production code.

**Fix:** Wrap all mutations in `with state.lock:`. Consider adding helper methods on state (`state.authorize_device(bssid)`) that encapsulate the locking.

---

### 3. Packaging is broken — 13 modules missing from `pyproject.toml`
**Priority: 30** (Impact 5, Risk 5, Effort 5)

`py-modules` is missing:
```
agent_core, agent_loop, agent_memory, agent_stream, agent_tools,
antenna_profile, channel_analysis, clock_skew, engine_init,
monitored_networks, pcap_replay, state_domains, trilateration
```

`packages.find` only includes `web*` and `tests*`, missing 7 subpackages:
```
alerts, detection, handlers, parsers, rules, signal_analysis, utils
```

Anyone who `pip install .` gets a broken install. The app only works from the git checkout.

**Fix:** Replace manual `py-modules` + partial `packages.find` with:
```toml
[tool.setuptools.packages.find]
where = ["."]
include = ["*"]
exclude = ["tests*", "venv*"]
```
And remove the `py-modules` list entirely.

---

## HIGH — Address This Sprint

### 4. `main.py` is a 1134-line god orchestrator
**Priority: 28** (Impact 4, Risk 4, Effort 4)

Responsibilities that should be separate:
- Logging setup (22-49)
- Signal handlers (70-91)
- Thread monitoring/restart (95-134)
- Hardware startup (162-229)
- Web server lifecycle (234-297)
- 13 engine init functions (431-691)
- Thread builder functions (703-950+)

No way to test engine initialization in isolation. Adding a new engine requires editing this file.

**Fix:** Extract to focused modules:
- `startup.py` — logging, signals, platform detection
- Move engine init into `engine_init.py` (which already exists but is underused)
- Thread builder → each engine registers its own threads via a manifest/registry

---

### 5. Duplicate engine initialization: `engine_init.py` vs `main.py`
**Priority: 24** (Impact 3, Risk 4, Effort 4)

`engine_init.py` provides `init_core_engines()` for replay/test use. `main.py` implements its own `_init_simple_engines()` with a table-driven approach. Both initialize overlapping sets of engines differently.

**Fix:** Consolidate into one declarative ENGINE_MANIFEST. Both main.py and engine_init.py should read from it.

---

### 6. No lock ordering documentation — deadlock risk
**Priority: 20** (Impact 4, Risk 4, Effort 5)

Four independent locks with no documented hierarchy:
- `state.lock` — main
- `state.alert_lock` — alerts
- `state.gps_cache_lock` — GPS cache
- `state.service_lock` — service status

If any code path acquires these in inconsistent order → deadlock.

**Fix:** Document acquisition order. Consider whether all four are needed or if `state.lock` can cover more cases (it's not a hot path contention issue at current scale).

---

### 7. 40% test coverage gap — 33 modules untested
**Priority: 20** (Impact 4, Risk 4, Effort 5)

Completely untested:

| Subsystem | Modules | LOC |
|-----------|---------|-----|
| `handlers/` | beacon, data, mgmt, pipeline, probe, shared | ~500+ |
| `detection/` | anomaly, deauth, exfil, mesh | ~1400 (mesh alone is 947) |
| `parsers/` | ie, rsn, wifi6 | ~300 |
| `alerts/` | dedup, escalation, lifecycle, records | ~900+ |
| Standalone | antenna_profile, channel_analysis, clock_skew, engine_init, monitored_networks, state_domains, trilateration | ~800+ |

Old shim files (`alert_dedup.py` etc.) have tests, but the refactored `alerts/` package they delegate to does not.

**Fix:** Priority order for new tests: handlers/pipeline.py (frame processing core), detection/mesh.py (947 lines, complex state machine), parsers/wifi6.py (fingerprinting).

---

## MEDIUM — Next Sprint

### 8. 280+ scattered `CONFIG.get()` / `CONFIG[...]` calls
**Priority: 18** (Impact 3, Risk 3, Effort 3)

Detection thresholds spread across 62 files with no grouping or validation. Comments like `# was 0.7 — too many false chains` in config.py show trial-and-error tuning buried in code. No type checking — setting `"startup_grace_period": "90"` (string) would fail silently at runtime.

**Fix:** Group config into typed dataclasses per domain (detection thresholds, hardware, agent, etc.). Validate on load.

---

### 9. 55 `.py` files in project root — no package structure for engines
**Priority: 15** (Impact 3, Risk 2, Effort 3)

Detection engines (`adversarial_detect.py`, `autoencoder.py`, `rsn_compare.py`) live at root alongside `oui.py`, `gps_handler.py`, `missions.py`. Meanwhile `detection/` package exists but only has 5 files. No organizing principle.

**Fix:** Move engines into `engines/` package. Keep handlers, detection, parsers as-is.

---

### 10. Inconsistent error handling in web routes
**Priority: 15** (Impact 3, Risk 3, Effort 4)

Three different patterns:

```python
# Pattern A: Log with traceback
except Exception as e:
    logger.error(f"Failed: {e}", exc_info=True)
    return jsonify({"error": "Failed"}), 500

# Pattern B: Log without traceback
except Exception as e:
    logger.error(f"Error: {e}")
    return jsonify({"error": "Not available"}), 503

# Pattern C: Swallow silently
except Exception:
    return jsonify({"status": "error", "message": "Internal error"}), 500
```

**Fix:** Create `_error_response(logger, msg, status, exc=None)` helper. Use consistently. Always log with `exc_info=True`.

---

### 11. Magic numbers in route handlers
**Priority: 12** (Impact 2, Risk 2, Effort 4)

Examples:
- `routes_ops.py:490` — `recent_10s = sum(1 for t in history if now - t < 10)` (hardcoded 10s)
- `routes_ops.py:565` — `list(device_data.signal_history)[-50:]` (hardcoded 50)
- `routes_ops.py:579` — `std_int > 2.0` (magic threshold for software AP detection)
- `routes_ops.py:594` — Hardcoded Flipper Zero OUI prefixes (should be data, not code)
- `routes_core.py:23` — `max(1, min(limit, 1000))` (hardcoded pagination cap)

**Fix:** Named constants at module level or in config.

---

### 12. Tests pollute global state
**Priority: 12** (Impact 3, Risk 3, Effort 5)

29 test files directly import and mutate `state`. No `autouse` fixture to reset state between tests. Test isolation depends on manual tearDown cleanup which is incomplete and inconsistent.

**Fix:** Create `@pytest.fixture(autouse=True)` that snapshots and restores state fields. Or better: make engines accept state as a constructor parameter for testability.

---

## LOW — Backlog

### 13. `pandas` declared as optional dependency but never used
**Priority: 5** (Impact 1, Risk 1, Effort 5)

Listed in `[project.optional-dependencies].export` with comment "DataFrame support in database.py" but database.py doesn't import it.

**Fix:** Remove from pyproject.toml, or implement the feature.

---

### 14. `test_model_live.py` has zero assertions
**Priority: 5** (Impact 1, Risk 1, Effort 5)

421 lines that seed state, call the Ollama agent, and print results — but never assert anything. Can't run in CI (requires local Ollama). Not a test, it's a demo script in the tests directory.

**Fix:** Move to `tools/` or `examples/`. Or add actual assertions with a mock LLM backend.

---

### 15. Duplicate route: `api_antenna_profiles` was registered twice
**Priority: 3** (Impact 1, Risk 1, Effort 5)

Was in both `routes_engines.py` and `routes_system.py`. **Already fixed** (removed from routes_engines.py this session). Symptom of no automated check for duplicate endpoint names.

---

## Remediation Phases

**Phase 1 (This week):** Items 1-3. Thread safety bugs and broken packaging. These are correctness issues.

**Phase 2 (This sprint):** Items 4-7. Structural cleanup: main.py decomposition, engine init consolidation, test coverage for critical paths.

**Phase 3 (Next sprint):** Items 8-12. Config typing, package reorganization, error handling standardization, test isolation.

**Phase 4 (Backlog):** Items 13-15. Cleanup.
