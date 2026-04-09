# Aegis-6 Naming Conventions

## Summary

| Context | Convention | Example |
|---------|-----------|---------|
| Python modules | snake_case | `rules_engine.py`, `eval_attack.py` |
| Python functions/variables | snake_case | `check_anomaly()`, `device_history` |
| Python classes | PascalCase | `DeviceState`, `GlobalState` |
| Python constants | SCREAMING_SNAKE | `MAX_PAGINATION_LIMIT`, `BLE_REF_RSSI` |
| JS/JSX files (components) | PascalCase | `DeviceTable.jsx`, `SeverityBadge.jsx` |
| JS files (hooks) | camelCase | `useApi.js`, `useKeyboard.js` |
| JS files (stores) | camelCase + Store | `deviceStore.js`, `uiStore.js` |
| JS files (utils) | camelCase | `formatTime.js`, `meshGraphUtils.js` |
| JS functions/variables | camelCase | `apiFetch()`, `selectedBssid` |
| JS constants | SCREAMING_SNAKE | `MODES`, `DASHBOARD_TABS` |
| React components | PascalCase | `<MacAddress />`, `<ErrorBoundary />` |
| CSS variables | kebab-case with prefix | `--aegis-bg`, `--aegis-accent` |
| API routes | kebab-case | `/api/risk/scores`, `/api/ble_devices` |
| DB columns | snake_case | `anomaly_type`, `first_seen` |
| Config keys | snake_case | `deauth_threshold`, `burst_threshold` |
| Test files | snake_case with test_ prefix | `test_eval_attack.py`, `useApi.test.js` |

## Python Conventions

### Modules
All Python source files use `snake_case.py`. Engine evaluators follow `eval_{domain}.py` pattern: `eval_attack.py`, `eval_anomaly.py`, `eval_rogue.py`, etc.

### Route files
`routes_{domain}.py`: `routes_core.py`, `routes_hardware.py`, `routes_investigations.py`.

### Private functions
Prefixed with underscore: `_eval_deauth_flood()`, `_has_recent_realtime_alert()`, `_do_state_reset()`.

### State domains
Private classes prefixed with underscore: `_DeviceTracking`, `_AlertState`, `_OperatorConfig`.

### Constants
Centralized in `web/route_constants.py` for values used by 2+ route files. Module-specific constants stay in their own file.

```python
# route_constants.py
MAX_PAGINATION_LIMIT = 1000
PENALTY_OPEN_NETWORK = 40
INVESTIGATION_ALERTS_QUERY_LIMIT = 50
```

## JavaScript Conventions

### Component files
PascalCase matching the exported component name. One primary component per file.

```
DeviceTable.jsx      → export function DeviceTable()
SeverityBadge.jsx    → export function SeverityBadge()
```

### Store files
camelCase with `Store` suffix. Export a Zustand `create()` store and a `use{Name}Store` hook.

```javascript
// deviceStore.js
export const useDeviceStore = create((set, get) => ({ ... }))
```

### Hook files
camelCase with `use` prefix (standard React convention).

```
useApi.js       → export function apiFetch()
useKeyboard.js  → export function useKeyboard()
```

### Enums
`Object.freeze()` with SCREAMING_SNAKE keys:

```javascript
export const MODES = Object.freeze({
  MONITOR: 'monitor',
  INVESTIGATE: 'investigate',
  HUNT: 'hunt',
  DASHBOARD: 'dashboard',
})
```

## API Conventions

### URL paths
Lowercase with hyphens for multi-word segments: `/api/infrastructure/needs-setup`, `/api/setup/ingest-mode`.

Exception: legacy endpoints use underscores: `/api/ble_devices`, `/api/p2p_sessions`. These are kept for backward compatibility.

### JSON response keys
snake_case to match Python field names: `anomaly_type`, `first_seen`, `write_queue_depth`.

### Request body keys
snake_case: `investigation_id`, `gather_correlations`, `item_type`.

## CSS Conventions

### Custom properties
All prefixed with `--aegis-`: `--aegis-bg`, `--aegis-text`, `--aegis-accent`, `--aegis-danger`.

### Utility classes
Tailwind core utilities only (no custom Tailwind config). Component-specific styles use inline `style={{ }}` with CSS variables.

## File Organization

```
web/frontend/src/
  components/
    shared/          # Reusable across modes
    Dashboard/       # Dashboard mode components
    DevicePanel/     # Device table, detail, map, mesh
    Hunt/            # Hunt mode components
    Investigate/     # Investigate mode components
    Monitor/         # Monitor mode components
    Settings/        # System settings components
    Timeline/        # Events, notes, analytics
  hooks/             # Custom React hooks
  stores/            # Zustand state stores
  lib/               # Non-React utilities
  test/              # Test files (*.test.js)
```
