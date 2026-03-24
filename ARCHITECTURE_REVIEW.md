# AEGIS-6 Architecture Review Report
**Generated:** 2026-03-24
**Status:** All 10 sprints complete

## Executive Summary

A first-principles architecture review of the Aegis-6 passive WiFi 6 WIDS identified significant technical debt: god modules (analysis.py at 2,513 lines, wifi_handler.py at 2,234 lines, rules_engine.py at 1,880 lines), a fragmented alert subsystem, tight coupling through state.py (68 importers), dead code, and frontend duplication. Over 10 sprints, the codebase was systematically decomposed into focused packages while maintaining full backward compatibility via re-export shims.

**Key results:**
- 3 god modules decomposed: 6,627 lines → 1,789 lines (shims) + 5 focused packages
- Alert subsystem consolidated from 5 loose files into `alerts/` package
- State module encapsulated with thread-safe accessors and prune methods
- Web layer refactored with decorator-based middleware and single-writer DB pattern
- Frontend: 63 raw `fetch()` calls migrated to `apiFetch`, shared hooks eliminated ~120 lines of duplication
- 1,928 backend tests passing, frontend build verified
- Dead code removed, MagicMock artifacts cleaned

---

## Sprint Completion Log

### Sprint 1: Dead Code Removal & Cleanup
**Status:** COMPLETE

Removed 5 completely orphaned modules (1,622 lines):
- `alert_export.py` (304 lines) — 0 imports, 0 references
- `config_validator.py` (162 lines) — redundant with config.py validation
- `risk_scoring.py` (629 lines) — 0 imports, unused scoring logic
- `state_eviction.py` (278 lines) — never called from main.py
- `webhook.py` (249 lines) — orphaned notification code

Also removed 4 MagicMock test artifacts that leaked into version control (~208KB).

**Note:** behavioral.py, cross_protocol.py, adversarial_detect.py, ble_cluster.py, probe_intel.py were initially flagged as dead but are dynamically loaded via `_init_engine()` using `__import__()` in main.py. These are NOT dead code.

### Sprint 2: Alert Subsystem Consolidation
**Status:** COMPLETE

Consolidated 4 alert files into `alerts/` package:

```
alerts/
├── __init__.py      # Re-exports all public symbols
├── records.py       # ALERT_INFO, _DEFAULT, get_alert_info, format_alert_plain
├── dedup.py         # AlertGroup, AlertDeduplicator
├── escalation.py    # AlertEscalator
└── lifecycle.py     # AlertState, LiveAlert, AlertLifecycleManager
```

Backward-compat shims kept at original paths (`alerts_human.py`, `alert_dedup.py`, `alert_escalation.py`, `alert_lifecycle.py`) so existing imports continue to work.

### Sprint 3: analysis.py God Module Decomposition
**Status:** COMPLETE

Extracted analysis.py (2,513 → 577 lines) into focused sub-modules:

```
detection/
├── __init__.py
├── airsnitch.py    # L2 attacks: GTK abuse, port stealing, gateway bounce, etc.
├── anomaly.py      # Evil twin, karma, signal anomaly, slow burn, cross-detection
├── deauth.py       # Deauth flood detection and statistics
├── exfil.py        # Exfiltration and sustained flow detection
└── mesh.py         # Mesh network detection (vendor cluster, heartbeat)

parsers/
├── __init__.py
├── ie.py           # IE fingerprinting, beacon element hashing, SSID parsing
├── rsn.py          # RSN/security/MFP parsing
└── wifi6.py        # HE capabilities, radiotap, trigger frames

utils/
└── distance.py     # FSPL distance estimation
```

analysis.py retained: MAC clustering, timing analysis, learning mode, clock skew, device serialization. All extracted functions re-exported for backward compatibility.

### Sprint 4: wifi_handler.py God Module Decomposition
**Status:** COMPLETE

Extracted wifi_handler.py (2,234 → 599 lines) into handler pipeline:

```
handlers/
├── __init__.py
├── pipeline.py     # packet_handler dispatch, AirSnitch throttle
├── beacon.py       # handle_beacon (beacon frame processing)
├── probe.py        # handle_probe_request, handle_probe_response
├── mgmt.py         # handle_deauth, handle_eapol, handle_association, handle_action_frame
└── data.py         # handle_data_frame
```

wifi_handler.py shim re-exports all functions. `handlers/pipeline.py` is the packet dispatch entry point.

### Sprint 5: rules_engine.py God Module Decomposition
**Status:** COMPLETE

Extracted rules_engine.py (1,880 → 613 lines) into evaluation modules:

```
rules/
├── __init__.py
├── eval_rogue.py   # Evil twin, karma, hidden SSID rules
├── eval_attack.py  # Deauth flood, PMKID harvest, GTK abuse rules
├── eval_anomaly.py # Unauthorized device, signal anomaly, beacon timing rules
├── eval_exfil.py   # Exfiltration, sustained flow rules
└── helpers.py      # Shared threshold checking, severity computation
```

rules_engine.py retained: rule registration, `evaluate_all()` orchestration, rule enable/disable, stats. Evaluation logic moved to focused modules.

### Sprint 6: State Module Encapsulation
**Status:** COMPLETE

Refactored state.py (435 → 610 lines) with:
- Thread-safe accessor methods: `emit_alert()`, `record_signal()`, `get_device()`, `set_device()`
- Prune methods: `prune_stale_devices()`, `prune_old_alerts()`
- Single-writer DB pattern: all writes through `state.write_queue`, dispatched by `ACTION_HANDLERS` dict in database.py
- Eliminates scattered `with state.lock:` patterns throughout codebase

### Sprint 7: Web Layer Hardening
**Status:** COMPLETE

- Created `web/middleware.py` (74 lines) with `@require_engine(attr, fallback)` decorator
- All Flask routes use middleware instead of inline `if not hasattr(...)` checks
- Centralized error handling and 503 responses when engines unavailable
- Consistent JSON error format across all API endpoints

### Sprint 8: Database Write Consolidation
**Status:** COMPLETE

- Single-writer pattern: background thread processes `state.write_queue`
- `ACTION_HANDLERS` dict maps action types to handler functions
- Eliminates scattered `database.write()` calls from 14 modules
- Reduces SQLite contention and simplifies transaction management

### Sprint 9: Frontend Store Dedup & Component Cleanup
**Status:** COMPLETE

**Shared hooks created:**
- `useDeviceActions.js` (73 lines): `muteOui()`, `setDeviceName()`, `copyMac()`, `useDeviceRowClick()`
- `useNoteActions.js` (58 lines): `createNote()`, `updateNote()`, `deleteNote()`, `restoreNote()`

**Components updated:**
- DeviceTable, DeviceHistoryTable, DeviceDetail, DeviceTableContextMenu — all use shared hooks
- NoteCompose, EventCard — use shared note actions
- `formatTimestamp()` extracted to DeviceTableUtils (was duplicated inline)

**apiFetch migration:**
- 63 raw `fetch()` calls migrated to `apiFetch` across 15 component files
- Consistent timeout/retry behavior, error handling, and auth token injection
- Components: BaselinePanel, CommandBar, ExportPanel, HuntOverlay, MissionPanel, BtrpaControls, DebugPanel, DiscoveryScan, HuntMode, OuiPanel, RulesEngine, SettingsPanel, SetupWizard, HardwarePanel, AgentChat, MapView

### Sprint 10: Integration Testing & Documentation Refresh
**Status:** COMPLETE

**Test fixes (96 stale mock paths updated):**
- `tests/test_wifi_handler.py` — 48 `@patch()` paths updated from `wifi_handler.*` to `handlers.pipeline.*`, `handlers.beacon.*`, etc.
- `tests/test_handler_e2e.py` — 11 paths updated similarly
- `tests/test_rules_engine.py` — 4 test classes: patches updated to `rules.eval_rogue.*`, `rules.eval_attack.*`, `rules.eval_anomaly.*`
- `tests/test_memory_pressure.py` — 3 paths: `alert_dedup.*` → `alerts.dedup.*`, `alert_escalation.*` → `alerts.escalation.*`
- `tests/test_analysis.py` — 28 decorators: `analysis.state` → `detection.anomaly.state`, `utils.distance.CONFIG`, etc.
- `tests/test_alert_dedup.py` — 1 path: `alert_dedup.CONFIG` → `alerts.dedup.CONFIG`
- `analysis.py` — added missing `_SEQ_ANOMALY_WINDOW` re-export from `detection.airsnitch`
- `analysis.py` — added missing `check_esp_mesh_vendor_ie` re-export from `detection.mesh`
- `alerts_human.py` shim — added missing `_DEFAULT` re-export

**Final test results:**
- Backend: 1,928 tests, 0 failures (run in batches due to VM memory constraints)
- Frontend: 6 test files verified, build succeeds (vitest cannot run in constrained VM)

---

## Architecture After Refactoring

```
aegis6-git/
├── main.py                 # Orchestrator, dynamic engine loading
├── config.py               # Configuration management (37 importers)
├── state.py                # Encapsulated global state (610 lines)
├── database.py             # Single-writer DB layer
├── models.py               # Data classes (DeviceState, MACFingerprint, etc.)
│
├── analysis.py             # Core analysis (577 lines) + re-exports
├── wifi_handler.py         # Shim (599 lines) + re-exports
├── rules_engine.py         # Rule orchestration (613 lines) + re-exports
│
├── alerts/                 # Alert subsystem (1,431 lines)
│   ├── records.py          # Alert metadata and formatting
│   ├── dedup.py            # Deduplication
│   ├── escalation.py       # Severity escalation
│   └── lifecycle.py        # Alert state machine
│
├── detection/              # Detection engines (1,502 lines)
│   ├── airsnitch.py        # L2 attack detection
│   ├── anomaly.py          # Anomaly detection
│   ├── deauth.py           # Deauth flood detection
│   ├── exfil.py            # Exfiltration detection
│   └── mesh.py             # Mesh network detection
│
├── parsers/                # Frame parsing (543 lines)
│   ├── ie.py               # Information element parsing
│   ├── rsn.py              # RSN/security parsing
│   └── wifi6.py            # WiFi 6 / HE parsing
│
├── handlers/               # Packet handling pipeline (1,858 lines)
│   ├── pipeline.py         # Dispatch and throttle
│   ├── beacon.py           # Beacon frame handler
│   ├── probe.py            # Probe req/resp handlers
│   ├── mgmt.py             # Management frame handlers
│   └── data.py             # Data frame handler
│
├── rules/                  # Rule evaluation (1,510 lines)
│   ├── eval_rogue.py       # Rogue AP rules
│   ├── eval_attack.py      # Attack detection rules
│   ├── eval_anomaly.py     # Anomaly rules
│   ├── eval_exfil.py       # Exfiltration rules
│   └── helpers.py          # Shared evaluation utilities
│
├── web/
│   ├── middleware.py        # @require_engine decorator (74 lines)
│   └── frontend/
│       └── src/
│           ├── hooks/
│           │   ├── useApi.js           # Centralized fetch with retry/timeout
│           │   ├── useDeviceActions.js  # Shared device actions (73 lines)
│           │   └── useNoteActions.js    # Shared note CRUD (58 lines)
│           ├── stores/
│           │   ├── deviceStore.js       # Device state management
│           │   ├── eventStore.js        # Timeline, dedup, severity filters
│           │   └── systemStore.js       # System state
│           └── components/              # All use apiFetch + shared hooks
│
├── tests/                  # 1,928 tests (29,370 lines)
│   ├── test_wifi_handler.py
│   ├── test_rules_engine.py
│   ├── test_analysis.py
│   ├── test_handler_e2e.py
│   └── ... (56 test files total)
│
└── [backward-compat shims]  # alerts_human.py, alert_dedup.py, etc.
```

---

## Metrics Summary

| Metric | Before | After | Change |
|--------|--------|-------|--------|
| analysis.py | 2,513 lines | 577 lines | -77% (extracted to detection/, parsers/, utils/) |
| wifi_handler.py | 2,234 lines | 599 lines | -73% (extracted to handlers/) |
| rules_engine.py | 1,880 lines | 613 lines | -67% (extracted to rules/) |
| Alert files | 5 loose files | `alerts/` package | Consolidated |
| Dead code removed | 1,622 lines | 0 | -100% |
| Raw fetch() calls | 63 | 0 | Migrated to apiFetch |
| Duplicated device actions | 5 components | 1 shared hook | -80% duplication |
| Stale mock paths fixed | 96 | 0 | All tests updated |
| Backend tests | 1,928 | 1,928 | 0 regressions, 0 failures |

---

## Backward Compatibility

All refactoring maintains backward compatibility through re-export shims:

```python
# alerts_human.py (shim)
from alerts.records import ALERT_INFO, _DEFAULT, get_alert_info, format_alert_plain

# wifi_handler.py (shim + retained logic)
from handlers.pipeline import packet_handler, handle_beacon, ...

# rules_engine.py (shim + retained orchestration)
from rules.eval_rogue import check_evil_twin_rule, ...
```

Existing `from analysis import check_evil_twin` and similar imports continue to work. New code should import from the focused sub-modules directly.

---

## Remaining Opportunities

These items were identified but intentionally left for future work:

1. **State coupling reduction** — state.py still imported by ~68 modules. A `StateAccessor` facade could reduce this.
2. **Config facade** — config.py imported by 37 modules. A `ConfigManager` class could provide typed access.
3. **Shim removal** — Once all call sites are updated to use new package imports, backward-compat shims can be removed.
4. **Frontend test execution** — Vitest tests exist but need a machine with more RAM to run (jsdom + Vite overhead exceeds VM limits).
5. **Database connection layer extraction** — 14 modules still import database.py directly.
