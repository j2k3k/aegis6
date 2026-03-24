# AEGIS-6 Architecture Review Report
**Generated:** 2026-03-24

## Executive Summary

The Aegis-6 project contains significant technical debt in the form of:
- **12 unused modules** (~4,500 lines of dead code)
- **4 leaked MagicMock test artifacts** cluttering the root directory
- **Extreme tight coupling** with state.py imported by 68 modules
- **Fragmented alert subsystem** across 5 independent files
- **Orphaned but implemented features** that are disconnected from main execution

---

## 1. Dead Code & Unused Modules (12 Identified)

### Critical Priority (Completely Orphaned)

| Module | Size | Status | Action |
|--------|------|--------|--------|
| **alert_export.py** | 304 lines | 0 imports, 0 refs | DELETE |
| **config_validator.py** | 162 lines | 0 imports, 0 refs | DELETE |
| **risk_scoring.py** | 629 lines | 0 imports, 0 refs | DELETE |
| **state_eviction.py** | 278 lines | 0 imports, 0 refs | DELETE |
| **webhook.py** | 249 lines | 0 imports, 0 refs | DELETE |

**Total: 1,622 lines to remove**

### High Priority (Incomplete Integration)

| Module | Size | Status | Action |
|--------|------|--------|--------|
| **behavioral.py** | 472 lines | UNUSED, overlaps analysis.py | DELETE |
| **ble_cluster.py** | 326 lines | Referenced in strings, no imports | INVESTIGATE |
| **cross_protocol.py** | 651 lines | UNUSED, overlaps correlation.py | DELETE |
| **missions.py** | 170 lines | 2 string refs, no imports | INVESTIGATE |
| **probe_intel.py** | 400 lines | 6 string refs, no imports | INVESTIGATE |
| **reports.py** | 337 lines | 2 string refs, no imports | INVESTIGATE |

**Total: 2,356 lines**

### Medium Priority

- **adversarial_detect.py** (406 lines): String refs in main.py suggest incomplete integration; imports state/config/database

**Combined Dead Code: ~4,400 lines (~8% of codebase)**

---

## 2. MagicMock Test Artifacts (4 Files)

Files in root directory that are test output that leaked into version control:
```
-rwx------ 52KB Mar 24 06:01 <MagicMock name='state.__truediv__()' id='126051860696752'>
-rwx------ 52KB Mar 24 06:01 <MagicMock name='state.__truediv__()' id='126051862561888'>
-rwx------ 52KB Mar 24 06:05 <MagicMock name='state.__truediv__()' id='135774010420208'>
-rwx------ 52KB Mar 24 06:05 <MagicMock name='state.__truediv__()' id='135774010523456'>
```

**Recommendation:** Delete these 4 files (total ~208KB). They are Python unittest.mock.MagicMock objects that should never be committed.

---

## 3. Alert Module Consolidation

### Current Structure
Five independent modules, zero cross-imports (1,515 total lines):

```
alerts_human.py (685 lines)
├─ ALERT_INFO dict with ~30 attack type descriptions
├─ No classes, just data

alert_lifecycle.py (390 lines)
├─ AlertState enum
├─ LiveAlert class
├─ AlertLifecycleManager

alert_dedup.py (179 lines)
├─ AlertGroup class
├─ AlertDeduplicator class

alert_escalation.py (158 lines)
├─ AlertEscalator class

alert_export.py (304 lines, UNUSED)
├─ export_alerts_csv()
├─ export_alerts_json()
└─ No imports from other alert modules
```

### Problem
- No logical separation between files (they're all related to alerts)
- Importing alerts requires: `from alert_lifecycle import AlertLifecycleManager` then `from alerts_human import ALERT_INFO` then `from alert_dedup import AlertDeduplicator`
- New developers don't realize these are a cohesive subsystem
- No shared test fixtures

### Recommendation
Consolidate into `alerts/` package:
```
alerts/
├── __init__.py          # Export AlertLifecycleManager, AlertDeduplicator, etc.
├── lifecycle.py         # AlertState, LiveAlert, AlertLifecycleManager
├── dedup.py             # AlertGroup, AlertDeduplicator
├── escalation.py        # AlertEscalator
├── descriptions.py      # ALERT_INFO (from alerts_human.py)
├── export.py            # export_alerts_csv, export_alerts_json
└── test_alerts.py       # Unified test suite
```

Usage becomes:
```python
from alerts import AlertLifecycleManager, ALERT_INFO, AlertDeduplicator
```

**Benefit:** Single import point, clearer mental model, easier testing

---

## 4. State Management Tight Coupling

### The Problem

**state.py is imported by 68 modules** — the highest coupling hotspot in the codebase.

```
state.py (435 lines)
├─ Imported by: 68 modules
├─ Coupling Factor: CRITICAL
├─ Global access pattern: from state import state
└─ Single point of failure: any change breaks half the codebase
```

Modules that import state:
- Core: main, analysis, wifi_handler, ble_handler, database, rules_engine, identity
- Utilities: baseline, zone_engine, attack_chains, correlation, countermeasures
- Plus 57 others

### The Disconnection: state_eviction.py

**state_eviction.py** (278 lines) is completely orphaned:
```python
# state_eviction.py exists but:
def eviction_loop(interval: float = 60.0):
    """Background loop to evict stale state entries"""
    # Declared but NEVER CALLED from main.py

# Declares DEFAULT_TTLS but they're never integrated into state.py
DEFAULT_TTLS = {
    "device_history": 3600,
    "mac_seq_tracker": 600,
    # ... etc
}
```

**Root cause:** The eviction loop was implemented but never integrated into the main application startup.

### Recommendations

1. **Immediate:** Either integrate `eviction_loop()` into main.py startup OR delete state_eviction.py
   ```python
   # In main.py
   import threading
   from state_eviction import eviction_loop

   eviction_thread = threading.Thread(target=eviction_loop, daemon=True)
   eviction_thread.start()
   ```

2. **Medium-term:** Create a state access facade to reduce coupling:
   ```python
   # state/facade.py
   class StateManager:
       """Single access point for global state"""
       @staticmethod
       def get_device(mac): return state['devices'].get(mac)
       @staticmethod
       def set_device(mac, dev): state['devices'][mac] = dev
       # ... etc

   # Then: from state.facade import StateManager
   # Reduces direct state[] access from 68 modules to 1
   ```

3. **Long-term:** Consider extracting state into a configuration object or database layer to reduce memory coupling

---

## 5. Duplicate/Overlapping Functionality

### behavioral.py vs analysis.py

| Aspect | behavioral.py | analysis.py |
|--------|---------------|------------|
| **Size** | 472 lines (UNUSED) | 2,514 lines (used by 10 mods) |
| **Purpose** | Detect temporal anomalies | General anomaly detection, WiFi6 parsing |
| **Classes** | BehavioralEngine | None (76 functions) |
| **Methods** | record_probe(), record_appearance(), evaluate() | get_discovery_channels(), estimate_distance() |
| **Status** | Orphaned, no imports | Heavily used throughout codebase |

**Finding:** behavioral.py appears to be a partial implementation that was superseded.

**Recommendation:** DELETE behavioral.py. If unique logic exists, merge into analysis.py.

---

### correlation.py vs cross_protocol.py

| Aspect | correlation.py | cross_protocol.py |
|--------|----------------|------------------|
| **Size** | 651 lines (used by 2 mods) | 651 lines (UNUSED) |
| **Classes** | CorrelationEngine, DistributedBurstDetector, P2PChainDetector | CrossProtocolEngine |
| **Purpose** | Multi-device chains, relay exfil detection | WiFi × BLE correlation |
| **Status** | Integrated | Orphaned |

**Finding:** cross_protocol is more specific (WiFi+BLE), correlation is broader. Both are large modules but only correlation is actually used.

**Recommendation:** If cross_protocol is a future feature, either:
- Integrate it into main.py's detection pipeline, OR
- Delete it and consolidate its WiFi×BLE correlation logic into correlation.py

---

### identity.py vs btrpa_bridge.py

| Aspect | identity.py | btrpa_bridge.py |
|--------|-------------|-----------------|
| **Purpose** | Local device fingerprinting | External RPA bridge integration |
| **Classes** | IdentityEngine, IdentityStore | BtrpaLiveScanner, BtrpaBridge |
| **Coupling** | Internal (used by 5 modules) | External integration (used by 2 modules) |
| **Status** | Complementary, no overlap |

**Recommendation:** No action needed — these serve different purposes.

---

## 6. Configuration Sprawl

### Current Structure
```
config.py (405 lines)
├─ load_config() - reads aegis6.yaml
├─ save_config() - writes to aegis6.yaml
├─ _validate_config() - validates loaded config
└─ Imported by: 37 modules

config_validator.py (162 lines, UNUSED)
├─ validate_config() - redundant validation
└─ Never imported by anything

aegis6.yaml
└─ Configuration data file
```

### Problem
- **Redundancy:** Two modules doing the same validation
- **Orphaned:** config_validator.py is dead code
- **No clear interface:** 37 modules importing config.py creates tight coupling

### Recommendation
1. **DELETE config_validator.py** immediately (no dependencies)
2. **Review aegis6.yaml** for schema documentation
3. **Optional:** Create `config/schema.py` for complex validation rules if needed
4. **Consider:** Deprecate direct config.py imports in favor of a ConfigManager facade:
   ```python
   # config/manager.py
   class ConfigManager:
       @staticmethod
       def get_scan_interval(): return CONFIG['wifi']['scan_interval']
   ```

---

## 7. Hub Module Analysis (Tight Coupling Hotspots)

### Module Import Dependency Graph

```
state.py ────────────────────────────────────────── 68 modules
  ├─ wifi_handler, main, analysis, identity, ble_handler, ...

config.py ──────────────────────────────────────── 37 modules
  ├─ main, rules_engine, database, wifi_handler, ...

database.py ────────────────────────────────────── 14 modules
  ├─ main, wifi_handler, identity, gps_handler, ...

models.py ────────────────────────────────────── 12 modules
  ├─ state, analysis, wifi_handler, ble_handler, ...

analysis.py ────────────────────────────────── 10 modules
  ├─ rules_engine, wifi_handler, identity, ...

main.py ──────────────────────────── 35 modules
  └─ Imports: config, state, database, wifi_handler, ble_handler,
              correlation, identity, analysis, rules_engine, ...
```

### Risk Assessment

| Module | Imports | Imported By | Risk |
|--------|---------|-------------|------|
| **state.py** | config, models | 68 | CRITICAL - any change breaks codebase |
| **config.py** | (none) | 37 | CRITICAL - config structure changes break 37 mods |
| **database.py** | config, state | 14 | HIGH - schema changes need updates |
| **models.py** | (none) | 12 | MEDIUM - data class changes break contracts |
| **analysis.py** | config, state, models | 10 | MEDIUM - API changes need updates |
| **main.py** | 35 modules | 3 | CRITICAL - orchestrator, if refactored many imports change |

### Recommendation

**Reduce state.py coupling (68 references is unsustainable):**

Option 1: Use dependency injection
```python
# Old way: from state import state
# Then directly access: state['devices']

# New way:
class WiFiHandler:
    def __init__(self, state_accessor):
        self.state = state_accessor

    def process_frame(self, frame):
        self.state.get_device(frame.src)
```

Option 2: Create state access facade (lighter refactor)
```python
# state/facade.py
class StateAccessor:
    @staticmethod
    def get_device(mac): return state['devices'].get(mac)
    @staticmethod
    def add_alert(alert): state['alerts'].append(alert)
    # ... etc

# All 68 modules import from here instead
from state.facade import StateAccessor
```

Option 3: Extract state to database layer
```python
# Reduce in-memory coupling by using persistent storage
# with lazy caching instead of massive global dict
```

---

## 8. Circular Dependency Check

### Self-Imports Detected (Likely Copy-Paste Errors)

These modules import themselves (unusual pattern):
- alert_dedup
- alert_escalation
- auto_quarantine
- heatmap_export
- main
- oui_updater
- pcap_on_alert

These are probably accidental or indicate modules designed to run standalone.

### True Bidirectional Imports

**ble_handler ↔ btrpa_bridge** (acceptable)
- ble_handler imports from btrpa_bridge for device scanning
- btrpa_bridge imports from ble_handler for data structures
- This is the intended external integration pattern

### Recommendation
Review self-imports in the 7 modules listed above. If they're truly self-references, remove them.

---

## Prioritized Action Items

### TIER 1: Delete Immediately (No Dependencies)

```
[ ] Delete 4× <MagicMock name='state.__truediv__()' id='...'> files
    - These are pytest artifacts that leaked into version control
    - rm "<MagicMock ...>"

[ ] Delete alert_export.py (304 lines)
    - 0 imports, 0 references
    - Functionality can be re-implemented when needed

[ ] Delete config_validator.py (162 lines)
    - Redundant with config.py's _validate_config()
    - 0 imports, 0 references

[ ] Delete state_eviction.py OR integrate eviction_loop()
    - 278 lines, never called
    - If keeping: add to main.py startup: threading.Thread(target=eviction_loop)

[ ] Delete webhook.py (249 lines)
    - 0 imports, 0 references
    - 249 lines of orphaned notification code

[ ] Delete risk_scoring.py (629 lines)
    - 0 imports, 0 references
    - 629 lines of unused scoring logic
```

**Lines removed: 1,622 + artifacts**

---

### TIER 2: Consolidate (Clear Duplicates)

```
[ ] Delete behavioral.py (472 lines)
    - UNUSED, overlaps with analysis.py
    - Investigate if unique logic exists before deletion

[ ] Consolidate alert* modules into alerts/ package
    - Create alerts/__init__.py
    - Move alerts_human.py → descriptions.py
    - Move alert_lifecycle.py → lifecycle.py
    - Move alert_dedup.py → dedup.py
    - Move alert_escalation.py → escalation.py
    - Update all imports throughout codebase

[ ] Decide on correlation.py vs cross_protocol.py
    - If cross_protocol is future work: delete and document why
    - If current: integrate cross_protocol into main.py detection pipeline
```

**Lines refactored: ~1,500**

---

### TIER 3: Investigate Incomplete Integration

```
[ ] adversarial_detect.py (406 lines)
    - 5 string references in main.py
    - Imports: state, config, database
    - Decision: integrate into analysis.py OR delete

[ ] ble_cluster.py (326 lines)
    - 6 string references but 0 imports
    - Likely WIP feature
    - Decision: finish implementation OR delete

[ ] missions.py (170 lines)
    - 2 string references in main.py
    - Imports: config, state
    - Decision: implement OR delete

[ ] probe_intel.py (400 lines)
    - 6 string references but 0 imports
    - Likely WIP feature
    - Decision: finish OR delete

[ ] reports.py (337 lines)
    - 2 string references, 0 imports
    - Imports: config, state, database
    - Decision: integrate export functionality OR delete
```

**Decision needed on: ~1,600 lines**

---

### TIER 4: Reduce Coupling

```
[ ] Reduce state.py coupling (68 → ~15 imports)
    - Implement StateAccessor facade in state/facade.py
    - Update hottest importers first: main, wifi_handler, analysis
    - Document migration path for other modules

[ ] Create ConfigManager to reduce config.py coupling (37 → ~10)
    - config/manager.py with typed access methods
    - Reduces direct CONFIG dict access

[ ] Extract database connection layer
    - Reduce 14-module coupling through db_connection.py
    - Isolate schema from business logic

[ ] Document ble_handler ↔ btrpa_bridge interface
    - Clarify which module owns device representation
    - Define data contracts between them
```

---

## Impact Assessment

### Lines of Code Removed
- **Tier 1 deletions:** 1,622 lines
- **Tier 2 consolidation:** 1,515 lines (refactored, not removed)
- **Tier 3 investigation:** ~1,600 lines (pending decision)
- **Total potential cleanup:** ~4,700 lines (~8-9% of codebase)

### Coupling Reduction
- **state.py:** 68 → ~15 imports (78% reduction)
- **config.py:** 37 → ~10 imports (73% reduction)
- **Overall import graph:** ~20-30 edges removed

### Maintainability Improvement
- Single import point for alerts subsystem
- Clear separation between orphaned code and active code
- Reduced cognitive load for new developers
- Fewer merge conflicts from multiple alert modules

---

## File Locations Reference

All files in: `/sessions/great-gracious-hawking/mnt/aegis6-git/`

### Dead Code Files
- `/sessions/great-gracious-hawking/mnt/aegis6-git/alert_export.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/config_validator.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/risk_scoring.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/state_eviction.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/webhook.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/behavioral.py`

### Alert Modules (Consolidation Target)
- `/sessions/great-gracious-hawking/mnt/aegis6-git/alerts_human.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/alert_lifecycle.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/alert_dedup.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/alert_escalation.py`

### Critical Coupling Files (Hub Modules)
- `/sessions/great-gracious-hawking/mnt/aegis6-git/state.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/config.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/main.py`
- `/sessions/great-gracious-hawking/mnt/aegis6-git/database.py`

### Test Artifacts to Delete
```
/sessions/great-gracious-hawking/mnt/aegis6-git/<MagicMock name='state.__truediv__()' id='126051860696752'>
/sessions/great-gracious-hawking/mnt/aegis6-git/<MagicMock name='state.__truediv__()' id='126051862561888'>
/sessions/great-gracious-hawking/mnt/aegis6-git/<MagicMock name='state.__truediv__()' id='135774010420208'>
/sessions/great-gracious-hawking/mnt/aegis6-git/<MagicMock name='state.__truediv__()' id='135774010523456'>
```
