# Duplicate/Overlapping Functionality Analysis — Aegis-6

Date: 2026-04-05
Scope: `/sessions/magical-inspiring-gauss/mnt/aegis6-git` (excluding tests/, venv/)

---

## FINDING 1: Alert Lifecycle — Shim Pattern (Safe to Consolidate)

### Files Involved
- **Primary (Real)**: `alerts/lifecycle.py` (406 lines) — Core implementation
  - `AlertState` enum, `LiveAlert` dataclass, `AlertLifecycleManager` class
  - `lifecycle_timeout_checker()` background thread function
- **Duplicate (Shim)**: `engines/alert_lifecycle.py` (18 lines) — Re-export wrapper
  - Simply imports and re-exports from `alerts.lifecycle`

### Relationship
`engines/alert_lifecycle.py` is a **backward-compatibility shim** — it was created to support old import paths:
```python
# Old code could do:
from engines.alert_lifecycle import AlertLifecycleManager
# New code should do:
from alerts.lifecycle import AlertLifecycleManager
```

### Import Usage
- **Correct imports**: `alerts.lifecycle` used in `engine_init.py` (line 265)
- **Shim imports**: `engines.alert_lifecycle` imported in `thread_defs.py` (line 128)

### Can We Delete?
**YES, with conditions:**
1. Update `thread_defs.py` line 128 to import from `alerts.lifecycle` instead
2. Keep the shim for 1-2 releases as deprecation period (document in CHANGELOG)
3. Then delete `engines/alert_lifecycle.py`

**Risk Level**: VERY LOW — This is intentionally a shim; the fix is trivial.

---

## FINDING 2: Alert Deduplication — Shim Pattern (Safe to Consolidate)

### Files Involved
- **Primary (Real)**: `alerts/dedup.py` (179 lines) — Core implementation
  - `AlertGroup` class, `AlertDeduplicator` class with `alert_dedup` singleton
- **Duplicate (Shim)**: `engines/alert_dedup.py` (12 lines) — Re-export wrapper

### Relationship
Same shim pattern as Finding #1. `engines/alert_dedup.py` exists solely to maintain backward compatibility.

### Import Usage
- **Correct imports**: `alerts.dedup` imported in `engine_init.py` (line 528)
- **Shim usage**: Documented in docstring but not directly imported anywhere; shim exists for external callers

### Can We Delete?
**YES, with conditions:**
1. Check if any external code/tests import from `engines.alert_dedup`
2. If not, delete `engines/alert_dedup.py` immediately
3. Update any documentation mentioning the old import path

**Risk Level**: VERY LOW — Another harmless shim.

---

## FINDING 3: Alert Escalation — Shim Pattern (Safe to Consolidate)

### Files Involved
- **Primary (Real)**: `alerts/escalation.py` (157 lines) — Core implementation
  - `AlertEscalator` class with `alert_escalator` singleton
- **Duplicate (Shim)**: `engines/alert_escalation.py` (12 lines) — Re-export wrapper

### Relationship
Identical shim pattern as Findings #1 and #2.

### Import Usage
- The shim's re-exported `alert_escalator` singleton is not directly imported in the codebase (only mentioned in docstrings)

### Can We Delete?
**YES, with same approach:**
1. Verify no external imports depend on `engines.alert_escalation`
2. Delete `engines/alert_escalation.py`
3. Update documentation

**Risk Level**: VERY LOW

---

## FINDING 4: Deauth Detection — Two Different Systems (Intentional, Not Duplicates)

### Files Involved
- **System A**: `detection/deauth.py` (124 lines)
  - Functions: `check_deauth_flood()`, `get_deauth_statistics()`
  - Purpose: Real-time deauth frame counting with simple threshold-based detection
  - Uses: `state.device_history`, `typed_config().detection.deauth_*` params

- **System B**: `engines/rsn_compare.py` — `DeauthBaseline` class (lines 523+)
  - Class: `DeauthBaseline` with statistical baseline tracking
  - Purpose: Multi-minute rolling window baseline + 3σ outlier detection (advanced)
  - Uses: numpy, threading, deque, statistical analysis

### Relationship
**NOT DUPLICATES** — These are complementary systems:

1. **`detection/deauth.py`** is used for:
   - Real-time, immediate deauth flood detection (< 1 second latency)
   - Used by `handlers/mgmt.py` to flag active attacks
   - Simple, fast, threshold-based

2. **`DeauthBaseline`** (in `engines/rsn_compare.py`) is used for:
   - Long-term statistical anomaly detection
   - Distinguishes normal baseline churn from sustained attacks
   - More sophisticated: tracks per-source, per-target, reason codes
   - Background computation of rolling mean/std

### Current Usage
- `detection.deauth` functions imported by `analysis/__init__.py` and used in `handlers/mgmt.py`
- `DeauthBaseline` initialized in `engine_init.py` and recorded in `handlers/mgmt.py` (line 75-77)
- Both run independently; no conflict

### Can We Merge?
**NO — Keep separate:**
- Different detection philosophies (real-time vs. statistical)
- Different performance profiles (simple vs. numpy-based)
- Both used in parallel for complementary insights
- Merging would complicate code and slow real-time detection

**Risk Level**: NOT A PROBLEM — Intentional design.

---

## FINDING 5: State Organization — Architecture Pattern (No Duplication)

### Files Involved
- `state.py` (746 lines) — Global runtime state manager
- `state_domains.py` (570 lines) — Domain class definitions

### Relationship
**Not a duplicate — intentional architecture:**

`state.py` is the unified public API; `state_domains.py` is the internal domain organization:

```
GlobalState (in state.py)
├── Composes domain instances from state_domains.py
├── _devices = _DeviceTracking()
├── _engines = _EngineRegistry()
├── _sensor = _SensorHardware()
├── _alerts = _AlertState()
├── _detection = _DetectionState()
└── _operator = _OperatorConfig()

All access via __getattr__ proxy:
  state.device_history → state._devices.device_history (via __getattr__)
  state.alert_lifecycle → state._engines.alert_lifecycle (via __getattr__)
  etc.
```

**Design Benefits:**
- Clear separation of concerns (device tracking, engine registry, hardware, alerts, detection, operator config)
- Easier to document and maintain domain-specific state
- Locks documented per-domain (see LOCK HIERARCHY in state.py)
- Scales better than monolithic state.py

### Can We Merge?
**NO — Keep separate:**
- Already well-organized and intentional
- Merging would create a 1300+ line file with poor readability
- Domain class design is sound

**Risk Level**: NOT A PROBLEM — Well-architected separation of concerns.

---

## FINDING 6: Config Access Patterns — Multiple Approaches (Minor Tech Debt)

### Current Patterns Found

**Pattern A: Direct CONFIG dict access** (majority of codebase)
```python
from config import CONFIG
threshold = CONFIG.get("deauth_threshold", 50)
```
- Used in 15+ files
- Pros: Simple, no overhead
- Cons: String keys, easy to typo, no IDE autocomplete

**Pattern B: Typed config access** (growing usage)
```python
from config import typed_config
tc = typed_config()
threshold = tc.detection.deauth_threshold
```
- Used in: `detection/deauth.py`, `detection/anomaly.py`, `detection/airsnitch.py`, `database/writer.py`
- Pros: Type-safe, IDE autocomplete, schema validation
- Cons: Slight overhead (imports and object instantiation), less common in codebase

**Pattern C: config_schema imports** (rare)
```python
from config_schema import TypedConfig, validate_config
```
- Used only in `config.py` and `config_schema.py` itself

### Analysis
- **Inconsistency**: Some modules use Pattern A, others Pattern B — no uniform standard
- **Dead code**: `config_schema.py` imports `CONFIG` but mostly for self-reference
- **Recommendation**: Gradually standardize on Pattern B (typed_config) for new code
  - Benefits: Better IDE support, self-documenting, catches schema violations at runtime

### Can We Simplify?
**YES, gradually:**
1. Document that Pattern B is preferred for new code
2. Add type hints to `config_schema.TypedConfig` for full IDE support
3. Create a deprecation notice in `config.CONFIG` docstring
4. Migrate high-traffic modules (handlers/, engines/) to typed_config first
5. This is NOT urgent — low priority refactoring

**Risk Level**: LOW — No correctness issue, just style inconsistency.

---

## Summary Table

| Finding | Type | Can Delete? | Risk | Action |
|---------|------|-------------|------|--------|
| 1. alert_lifecycle shim | Shim/Compat | YES | VERY LOW | Delete `engines/alert_lifecycle.py`, update `thread_defs.py` |
| 2. alert_dedup shim | Shim/Compat | YES | VERY LOW | Delete `engines/alert_dedup.py` |
| 3. alert_escalation shim | Shim/Compat | YES | VERY LOW | Delete `engines/alert_escalation.py` |
| 4. Deauth systems | Complementary | NO | N/A | Keep both — different purposes |
| 5. state/state_domains | Intentional Design | NO | N/A | Keep separation — good architecture |
| 6. Config patterns | Style Inconsistency | GRADUAL | LOW | Prefer `typed_config()` going forward |

---

## Quick Consolidation Plan

### Phase 1 (Immediate, ~15 minutes)
1. Update `thread_defs.py` line 128:
   ```python
   # OLD: from engines.alert_lifecycle import lifecycle_timeout_checker
   # NEW:
   from alerts.lifecycle import lifecycle_timeout_checker
   ```
2. Delete `engines/alert_lifecycle.py`
3. Delete `engines/alert_dedup.py`
4. Delete `engines/alert_escalation.py`

### Phase 2 (Optional, 1-2 releases)
- Add deprecation notice if any external consumers need warning period
- Document migration in CHANGELOG

### Phase 3 (Future, no urgency)
- Standardize config access to `typed_config()` in new code
- Consider type hints in `config_schema.py`

---

## Verification Commands

```bash
# Verify no other imports from the shims:
grep -r "from engines.alert_" --include="*.py" . | grep -v test_ | grep -v venv

# Verify lifecycle import in thread_defs.py:
grep "lifecycle" thread_defs.py

# Verify deauth systems are both used:
grep -r "state.deauth_baseline" --include="*.py" . | grep -v test_ | grep -v venv
grep -r "check_deauth_flood" --include="*.py" . | grep -v test_ | grep -v venv

# Check config pattern distribution:
grep -c "CONFIG.get" alerts/*.py engines/*.py detection/*.py
grep -c "typed_config()" alerts/*.py engines/*.py detection/*.py
```

