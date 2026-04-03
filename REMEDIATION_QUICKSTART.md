# Tech Debt Remediation: Quick-Start Implementation Guide

> **TL;DR:** 40 days of work across 16 items, split into 4 phases. Start with error handling & code deduplication (5 days, high ROI).

---

## Phase 1: Foundation (Sprint 1 - 5 days)

### Goal
Create observability and eliminate obvious code duplication.

### 1.1 Silent Error Swallowing Fix (4 days)
**Files to create:** `/src/lib/errorHandling.js`
**Files to modify:** 30 files across stores/, lib/, components/

**Step 1: Create error handler (1 hour)**
```javascript
// /src/lib/errorHandling.js
export function safeStorageOperation(fn, operation = 'storage') {
  try {
    return fn()
  } catch (err) {
    if (err.name === 'SecurityError' || err.code === 18) {
      // Private browsing mode - silent
      console.debug(`[${operation}] Private browsing mode, operation skipped`)
      return null
    }
    if (err.name === 'QuotaExceededError') {
      console.warn(`[${operation}] Storage quota exceeded`)
      return null
    }
    console.error(`[${operation}] Unexpected error:`, err.message)
    // TODO: Report to monitoring service
    return null
  }
}

export function safeJsonParse(jsonString, fallback = null, context = 'parse') {
  try {
    return JSON.parse(jsonString)
  } catch (err) {
    console.warn(`[${context}] Invalid JSON:`, err.message)
    return fallback
  }
}

export function safeMapCleanup(fn, mapRef, context = 'map') {
  try {
    fn()
  } catch (err) {
    if (err.message.includes('not on map')) {
      // Expected - layer already removed
      return
    }
    console.warn(`[${context}] Cleanup failed:`, err.message)
  }
}
```

**Step 2: Categorize instances (1 day)**
Go through error-handling.md file, categorize by error type:
- A. localStorage/sessionStorage (13 instances)
- B. JSON parsing (2 instances)
- C. Map layer cleanup (5 instances)
- D. API/Network (2 instances)
- E. Audio context (2 instances)
- F. Other (6 instances)

**Step 3: Replace in order (1.5 days)**

Category A - Storage Operations:
```javascript
// BEFORE
try { localStorage.setItem('aegis-theme', t) } catch { /* private browsing */ }

// AFTER
import { safeStorageOperation } from '../lib/errorHandling'
safeStorageOperation(() => localStorage.setItem('aegis-theme', t), 'theme-persist')
```

Files to update:
- `/src/App.jsx:39,48,53,55`
- `/src/stores/systemStore.js:8,10,45,57,63,77,82`
- `/src/stores/uiStore.js:23,171`
- `/src/components/StatusBar/CommandPalette.jsx:19,115`

Category B - JSON Parsing:
```javascript
// BEFORE
try { return JSON.parse(sessionStorage.getItem('aegis-recent-searches') || '[]') } catch { return [] }

// AFTER
const raw = sessionStorage.getItem('aegis-recent-searches') || '[]'
return safeJsonParse(raw, [], 'command-palette-history')
```

Files to update:
- `/src/components/StatusBar/CommandPalette.jsx:19`
- `/src/utils/formatTime.js:27`

Category C - Map Cleanup:
```javascript
// BEFORE
try { mapRef.current.removeLayer(trackLayerRef.current) } catch {}

// AFTER
import { safeMapCleanup } from '../lib/errorHandling'
safeMapCleanup(() => mapRef.current.removeLayer(trackLayerRef.current), mapRef, 'track-layer')
```

Files to update:
- `/src/components/DevicePanel/MapView.jsx:206,227,262,295` (4 instances)
- Plus others

**Step 4: Test (1 day)**
- Write `/src/__tests__/errorHandling.test.js` verifying:
  - Private browsing errors silenced
  - Real errors logged
  - Invalid JSON returns fallback
  - Map cleanup handles missing layers
- Manual test: Open DevTools, set `localStorage.setItem = () => { throw new SecurityError() }`, trigger theme save, verify no console errors

**Success Criteria:**
- [ ] 30 instances replaced
- [ ] No `catch {}` remaining (except maybe audio context)
- [ ] Tests passing
- [ ] Dev tools shows categorized error logs where expected

---

### 1.2 Duplicate Badge Components (1 day)

**Files to create:** `/src/components/shared/DeviceBadges.jsx`

**Step 1: Create badge component library (2 hours)**
```javascript
// /src/components/shared/DeviceBadges.jsx

export const AuthorizedBadge = ({ className = '', style = {} }) => (
  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${className}`}
        style={{ background: 'var(--aegis-success)', color: '#fff', ...style }}>
    AUTHORIZED
  </span>
)

export const MutedBadge = ({ className = '', style = {} }) => (
  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${className}`}
        style={{ background: 'var(--aegis-muted)', color: '#fff', ...style }}>
    MUTED
  </span>
)

export const WiFi6Badge = ({ className = '', style = {} }) => (
  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${className}`}
        style={{ background: 'var(--aegis-cyan)', color: '#fff', ...style }}>
    WiFi 6
  </span>
)

export const BleBadge = ({ className = '', style = {} }) => (
  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${className}`}
        style={{ background: 'var(--aegis-info)', color: '#fff', ...style }}>
    BLE
  </span>
)

export const TargetedBadge = ({ className = '', style = {} }) => (
  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${className}`}
        style={{ background: 'var(--aegis-danger)', color: '#fff', ...style }}>
    TARGETED
  </span>
)

export const BroadcastBadge = ({ className = '', style = {} }) => (
  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${className}`}
        style={{ background: 'var(--aegis-warning)', color: '#fff', ...style }}>
    BROADCAST
  </span>
)
```

**Step 2: Find & replace (2 hours)**

DeviceTable.jsx (3 instances):
```javascript
// BEFORE
<span className="px-1.5 py-0.5 rounded text-[10px] font-bold text-center"
      style={{
        background: 'var(--aegis-cyan)',
        color: '#fff',
        minWidth: '28px',
      }}>6</span>

// AFTER
<WiFi6Badge />
```

DeviceHistoryTable.jsx, DeviceDetail.jsx, DetailWidgets.jsx - similar replacements

**Step 3: Test (2 hours)**
- Verify badges render identically
- Test on both light and dark themes
- Check responsive behavior

**Success Criteria:**
- [ ] `/src/components/shared/DeviceBadges.jsx` created
- [ ] All badge rendering uses reusable components
- [ ] Tests pass
- [ ] Visual appearance unchanged

---

## Phase 2: Quality (Sprint 2 - 8 days)

### Goal
Improve code quality through testing, type safety, and architectural fixes.

### 2.1 Hardcoded Colors Consolidation (3 days)

**Files to create:** `/src/styles/colors.js`

**Step 1: Audit colors (1 day)**
- Run: `grep -r "color: '#" src/components/ | grep -o "'#[^']*'" | sort | uniq`
- Document all 65 instances
- Identify which are intentionally hardcoded (Recharts) vs mistakes

**Step 2: Create color system (1 day)**
```javascript
// /src/styles/colors.js

// CSS Variable equivalents (for use in JS when needed)
export const COLORS = {
  // Semantic colors
  white: '#fff',
  text: 'var(--aegis-text)',
  muted: 'var(--aegis-muted)',

  // Status colors
  success: 'var(--aegis-success)',  // #10b981
  warning: 'var(--aegis-warning)',  // #f59e0b
  danger: 'var(--aegis-danger)',    // #ef4444
  info: 'var(--aegis-info)',        // #3b82f6

  // Risk levels (CSS var only - use for non-SVG)
  riskLow: 'var(--aegis-risk-low)',
  riskMedLow: 'var(--aegis-risk-med-low)',
  riskMed: 'var(--aegis-risk-med)',

  // Recharts special (hardcoded hex for SVG rendering)
  chart: {
    riskLow: '#22c55e',
    riskMedLow: '#84cc16',
    riskMed: '#f59e0b',
  }
}

// Export color mapping function for UI badges
export function getRiskColor(score) {
  if (score >= 90) return 'var(--aegis-risk-critical)'
  if (score >= 70) return 'var(--aegis-risk-high)'
  // ... etc
}
```

**Step 3: Replace instances (1 day)**
- Replace all `color: '#fff'` with `color: COLORS.white` or Tailwind class
- Use CSS variables elsewhere

**Success Criteria:**
- [ ] 65 hardcoded colors documented
- [ ] Central `/src/styles/colors.js` source of truth
- [ ] No new hardcoded colors introduced

---

### 2.2 Component Test Coverage - Critical Path (3 days)

**Files to create:** `/src/__tests__/components/SetupWizard.test.jsx`, `DeviceTable.test.jsx`, `EventCard.test.jsx`

**SetupWizard tests (1.5 days):**
```javascript
// /src/__tests__/components/SetupWizard.test.jsx
describe('SetupWizard', () => {
  it('shows hardware phase on start', () => { /* ... */ })
  it('progresses to next phase on continue', () => { /* ... */ })
  it('validates required fields before advancing', () => { /* ... */ })
  it('calls onComplete on finish', () => { /* ... */ })
  it('calls onClose when dismissed', () => { /* ... */ })
})
```

**DeviceTable tests (1 day):**
```javascript
describe('DeviceTable', () => {
  it('renders devices from store', () => { /* ... */ })
  it('applies risk score color coding', () => { /* ... */ })
  it('filters hidden SSIDs when filter active', () => { /* ... */ })
  it('sorts by risk descending by default', () => { /* ... */ })
})
```

**EventCard tests (0.5 days):**
```javascript
describe('EventCard', () => {
  it('renders alert with correct severity color', () => { /* ... */ })
  it('allows toggling review status', () => { /* ... */ })
  it('deletes and restores notes', () => { /* ... */ })
})
```

**Success Criteria:**
- [ ] 3 test files with 10+ tests each
- [ ] Store interactions mocked correctly
- [ ] Component rendering tested
- [ ] Integration with actions tested

---

### 2.3 JSDoc + Prop Validation (2 days)

**Files to modify:** 20 largest components

**Step 1: Add JSDoc to largest components (1 day)**
```javascript
/**
 * Device discovery table with live filtering, sorting, and history view.
 *
 * @component
 * @example
 * return <DeviceTable />
 *
 * @returns {React.ReactElement}
 *
 * Store Dependencies:
 * - deviceStore: wifiDevices, bleDevices, riskScores, selectedBssid
 * - eventStore: crossProtocol links for badge display
 *
 * Event Handlers:
 * - selectDevice(bssid): Updates selected device detail
 * - toggleAuthorize(bssid): Toggles authorization status
 * - toggleMuteSsid(ssid): Toggles SSID mute status
 */
export function DeviceTable() { ... }
```

**Step 2: Configure ESLint (0.5 day)**
Add to `.eslintrc.json`:
```json
{
  "rules": {
    "valid-jsdoc": "warn",
    "require-jsdoc": ["warn", {
      "require": { "FunctionDeclaration": true, "ArrowFunctionExpression": false }
    }]
  }
}
```

**Step 3: Verify via tests (0.5 day)**
- Ensure JSDoc aligns with actual component API
- Test that store dependencies are satisfied

**Success Criteria:**
- [ ] 20 largest components have JSDoc
- [ ] ESLint enforces valid JSDoc on new components
- [ ] No JSDoc/implementation mismatches

---

### 2.4 Store Coupling Refactor (2 days)

**Problem:** 122 calls to `getState()` create tight coupling

**Step 1: Audit getState() calls (0.5 day)**
- Map out all 122 instances
- Prioritize those in action creators (toggleMuteSsid, toggleAuthorize, etc.)

**Step 2: Refactor action creators (1 day)**
```javascript
// BEFORE - getState inside action
toggleMuteSsid: async (ssid) => {
  const { mutedSsids } = get()  // ← getState call
  const isMuted = mutedSsids.has(ssid)
  // ...
}

// AFTER - Return computed state
toggleMuteSsid: async (ssid) => {
  // Don't call getState inside action
  // Instead, return action function that can be tested without store
}
```

**Step 3: Add selector pattern (0.5 day)**
```javascript
// Use selectors instead of getState()
const isMuted = useMutedSsids(ssid)  // Returns from selector
```

**Success Criteria:**
- [ ] getState() calls reduced to < 50 (from 122)
- [ ] Action creators testable without full store
- [ ] Selector pattern documented

---

## Phase 3: Performance (Sprint 3 - 8 days)

### 3.1 Bundle Code Splitting (2 days)

**Files to modify:** vite.config.js, Dashboard/*, DevicePanel/*

**Step 1: Identify split points (0.5 day)**
- Analytics (Recharts) - 200-300KB
- MapView (Leaflet) - 100-150KB
- MeshGraph - 50KB
- SignalCharts - 30KB

**Step 2: Lazy-load Analytics tab (0.5 day)**
```javascript
// BEFORE - eager load
import { AnalyticsCharts } from './Timeline/AnalyticsCharts'

// AFTER - lazy load
const AnalyticsCharts = lazy(() =>
  import(/* webpackChunkName: "analytics" */ './Timeline/AnalyticsCharts').then(
    m => ({ default: m.AnalyticsCharts })
  )
)

// Add Suspense boundary
<Suspense fallback={<LoadingPlaceholder />}>
  <AnalyticsCharts />
</Suspense>
```

**Step 3: Lazy-load MapView (0.5 day)**
```javascript
const MapView = lazy(() =>
  import(/* webpackChunkName: "map" */ './DevicePanel/MapView').then(
    m => ({ default: m.MapView })
  )
)
```

**Step 4: Test performance (0.5 day)**
- Build and measure: `npm run build`
- Verify chunk sizes: `dist/` should have named chunks
- Test loading states visible to user

**Success Criteria:**
- [ ] Main chunk < 500KB (down from 864KB)
- [ ] Analytics chunk lazy-loads
- [ ] MapView chunk lazy-loads
- [ ] No visible loading delays to user

---

### 3.2 Mega-Component Breakup (5 days)

**SetupWizard (809 lines → 7 components) - 3 days**

**Step 1: Extract phase renderer (1 day)**
```javascript
// /src/components/SetupWizard/SetupPhaseRenderer.jsx
export function SetupPhaseRenderer({ phase, ...props }) {
  switch (phase) {
    case 'hardware': return <HardwarePhase {...props} />
    case 'channels': return <ChannelsPhase {...props} />
    // ...
  }
}
```

**Step 2: Extract phase components if not already (1 day)**
- HardwarePhase, ChannelsPhase, etc. should be separate files (already are)

**Step 3: Refactor SetupWizard parent (1 day)**
```javascript
// /src/components/SetupWizard/SetupWizard.jsx - reduced from 809 to ~150 lines
export function SetupWizard({ onClose, onComplete }) {
  const [phase, setPhase] = useState('hardware')

  return (
    <div>
      <SetupPhaseRenderer phase={phase} onNext={setPhase} onComplete={onComplete} />
    </div>
  )
}
```

**DeviceTable (486 lines → 4 components) - 1.5 days**

**Extract:**
1. DeviceTableHeader (sticky header with columns)
2. DeviceTableRow (single row rendering)
3. DeviceTableToolbar (filters, search, view mode)
4. DeviceTable (coordinator)

**MeshGraph (481 lines) - 0.5 days**
- Already complex, may require specialized knowledge
- Defer to Phase 4 or pair with author

**Success Criteria:**
- [ ] SetupWizard broken into 7 components, each < 200 lines
- [ ] DeviceTable broken into 4 components
- [ ] All tests passing
- [ ] Functionality identical

---

## Phase 4: Documentation (Sprint 4 - 5 days)

### 4.1 Component API Documentation (2 days)

**Files to create:** `/docs/COMPONENTS.md`

```markdown
# Component API Reference

## DeviceTable
- **Location:** `src/components/DevicePanel/DeviceTable.jsx`
- **Size:** 486 lines (planned: 4 sub-components)
- **Stores:** deviceStore, eventStore, systemStore
- **Props:** None (uses store hooks directly)

### Example
```javascript
<DeviceTable />
```

## SetupWizard
- **Location:** `src/components/SetupWizard/SetupWizard.jsx`
- **Props:**
  - `onClose: () => void` - Called when user dismisses wizard
  - `onComplete: () => void` - Called when setup completes
```

---

### 4.2 Error Handling Guide (2 days)

**Files to create:** `/docs/ERROR_HANDLING.md`

```markdown
# Error Handling Patterns

## Private Browsing Errors
Use `safeStorageOperation()` for localStorage/sessionStorage:
```javascript
import { safeStorageOperation } from '../lib/errorHandling'

safeStorageOperation(
  () => localStorage.setItem('key', value),
  'context-name'
)
```

## API Errors
The `apiFetch()` wrapper returns null on error:
```javascript
const data = await apiFetch('/api/endpoint')
if (data === null) {
  // Handle error - already logged
  return
}
```

## User-Facing Errors
Show via toast:
```javascript
import { showToast } from '../components/ActionToast'
showToast('Failed to save setting', 'error')
```
```

---

### 4.3 Naming Conventions Guide (1 day)

**Files to create:** `/docs/CONVENTIONS.md`

```markdown
# Code Conventions

## Store Properties (Plural)
- `wifiDevices` ✓
- `bleDevices` ✓
- `selectedBssid` (singular - OK for "currently selected")

## Event Handlers
- `on*`: Props receiving callbacks (e.g., `onClose`, `onClick`)
- `handle*`: Internal functions (e.g., `handleMuteOui`)
- `set*`: Store setters (e.g., `setViewMode`)

## File Naming
- Components: PascalCase (DeviceTable.jsx)
- Utilities: camelCase (formatTime.js)
- Stores: camelCase (deviceStore.js)
- Tests: `*.test.jsx` or `*.test.js`
```

---

## Success Metrics

### By Sprint

| Sprint | Goal | Metric | Target |
|--------|------|--------|--------|
| 1 | Observability | Error logging coverage | 30/30 catch blocks → categorized |
| 1 | Code Dedup | Component reuse | 8+ badge instances → 1 component |
| 2 | Quality | Test coverage | 7% → 60% |
| 2 | Code | Color centralization | 65 hardcoded → 1 source |
| 3 | Performance | Bundle size | 864KB → 464KB (46% reduction) |
| 3 | Maintainability | Component size | 809 → <200 line max |
| 4 | Documentation | API coverage | 20 largest components documented |

---

## Risk Mitigation Checklist

Before starting each phase:

- [ ] Create feature branch for isolation
- [ ] Ensure tests pass before refactoring
- [ ] Refactor incrementally, commit often
- [ ] Run full test suite after each change
- [ ] Performance test bundle size changes
- [ ] Peer review before merging

---

## Key Files Changed Summary

### Phase 1 (5 days)
- Create: `/src/lib/errorHandling.js`, `/src/components/shared/DeviceBadges.jsx`
- Modify: 30 files for error handling, 8 files for badges

### Phase 2 (8 days)
- Create: `/src/styles/colors.js`, 3 test files
- Modify: 20 components for JSDoc, stores for coupling

### Phase 3 (8 days)
- Modify: vite.config.js, Dashboard/*, DevicePanel/*, SetupWizard/*

### Phase 4 (5 days)
- Create: `/docs/COMPONENTS.md`, `/docs/ERROR_HANDLING.md`, `/docs/CONVENTIONS.md`

---

## Questions & Answers

**Q: Should we do all 40 days at once?**
A: No. Do Phase 1 + 2 (13 days) first to build confidence and validate approach. Then Phase 3 + 4.

**Q: Can we skip Phase 3 (performance)?**
A: Not recommended. 864KB → 464KB is significant for mobile users. Takes only 2 days.

**Q: Should we do TypeScript now?**
A: No. JSDoc (Phase 2) gives 80% of value with 20% of effort. Plan TypeScript for Q2/Q3.

**Q: How do we maintain momentum?**
A: Assign one person per phase, review daily, unblock immediately. Celebrate small wins.

---

**Start Date:** [Planning meeting]
**Phase 1 Target:** [3 weeks from start]
**Full Completion Target:** [8-10 weeks from start]
