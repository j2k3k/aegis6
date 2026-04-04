# Aegis-6 Frontend Component API Reference

## Shared Components

### MacAddress
Universal MAC address display — every MAC in the UI renders through this component.

```jsx
<MacAddress mac="AA:BB:CC:DD:EE:FF" compact clickable onNavigate={handleNav} />
```

| Prop | Type | Default | Description |
|------|------|---------|-------------|
| `mac` | string | required | MAC address to display |
| `compact` | boolean | `false` | Short MAC + label inline vs. full MAC + sublabel block |
| `clickable` | boolean | `false` | Renders as navigable link |
| `onNavigate` | function | - | Callback(type, id) to push onto investigate stack |

### SeverityBadge
Color-coded severity pill. Single source of truth for severity/risk colors.

```jsx
<SeverityBadge severity="CRITICAL" size="sm" />
```

| Prop | Type | Default | Description |
|------|------|---------|-------------|
| `severity` | string | required | CRITICAL, HIGH, MEDIUM, LOW |
| `size` | string | `'sm'` | `'xs'` or `'sm'` |
| `className` | string | `''` | Additional CSS classes |

Exported utilities: `riskColor(score)` maps 0-100 to CSS color variable, `severityColor(severity)` maps severity string to CSS color.

### ErrorBoundary
React error boundary wrapping major views.

```jsx
<ErrorBoundary name="Monitor"><MonitorView /></ErrorBoundary>
```

| Prop | Type | Description |
|------|------|-------------|
| `name` | string | Component name for error log |
| `children` | ReactNode | Wrapped content |

Shows error message with Retry button. Logs via `componentDidCatch()`.

### ContextMenu
Positioned right-click context menu.

```jsx
<ContextMenu x={200} y={100} items={menuItems} onClose={close} />
```

| Prop | Type | Description |
|------|------|-------------|
| `x`, `y` | number | Viewport coordinates |
| `items` | array | `{ label, icon, onClick, divider, disabled, danger, active, shortcut }` |
| `onClose` | function | Close callback |

### ResizableSection
Collapsible + resizable + maximizable panel section.

| Prop | Type | Description |
|------|------|-------------|
| `title` | string | Section header |
| `open` | boolean | Collapse state |
| `onToggle` | function | Collapse toggle |
| `defaultHeight` | number | Initial height in px |
| `minHeight`, `maxHeight` | number | Size constraints |

### AlertTicker
Bottom-of-screen single-line ticker for latest critical/high alert. No props — reads stores directly.

### ActionToast / AlertToast
Global toast notifications. Use `showToast(msg, type)` anywhere.

Types: `success` (green), `error` (red), `warning` (yellow), `info` (blue). Auto-dismiss 3s, max 4 visible.

---

## Custom Hooks

### useApi — `apiFetch(url, options, opts)`
Async fetch wrapper with timeout, retry, and error logging.

| Option | Default | Description |
|--------|---------|-------------|
| `retries` | 2 | Max retry attempts |
| `timeout` | 10000 | Timeout in ms |
| `confirm` | false | Add X-Confirm header |
| `allowHttpError` | false | Return error response instead of null |

### useSSE
Real-time data sync via Server-Sent Events. Exponential backoff reconnection (1s → 30s), 45s keepalive timeout. Updates deviceStore, eventStore, systemStore.

### useKeyboard
Centralized shortcuts: `Cmd+K` search, `1-4` modes, `Escape` close layers, `Ctrl+,` settings. Skips when typing in inputs.

### useDeviceActions
`muteOui(bssid)`, `setDeviceName(bssid, name)`, `copyMac(mac, e)`, `useDeviceRowClick()`.

### useInvestigationActions
`createInvestigation(data)`, `updateInvestigation(id, updates)`, `deleteInvestigation(id)`, `fetchInvestigationDetail(id, opts)`, `addItemToInvestigation(invId, data)`, `removeItemFromInvestigation(invId, itemId)`, `generateInvestigationReport(invId)`.

### useNoteActions
`createNote(data)`, `updateNote(id, text)`, `deleteNote(id)`, `restoreNote(id)`.

### useMacLabel
Returns `resolve(mac)` → `{ mac, short, label, vendor, ssid, name }`.

---

## Zustand Stores

### deviceStore
WiFi/BLE device state, selection, filtering, history.

Key state: `wifiDevices`, `bleDevices`, `riskScores`, `selectedBssid`, `searchQuery`, `activeFilters`, `deviceHistory` (accumulated, max 5000).

Key computed: `getUnifiedDevices()` (filtered+sorted), `getHistoryDevices()`.

### eventStore
Alerts, signals, probes, chains, notes, investigations, timeline.

Key state: `alerts`, `investigations`, `timelineFilter`, `severityFilters`, `paused`, `reviewedAlerts`.

Key computed: `getTimeline()` (max 200), `getDeduplicatedTimeline()`, `getUnreviewedCount()`.

### uiStore
Mode navigation, investigate stack, panel states.

Key state: `mode` (MONITOR|INVESTIGATE|HUNT|DASHBOARD), `investigateStack`, `dashboardTab`, `eventDrawerOpen`.

Modes: `enterMonitor()`, `enterInvestigate(type, id, tab)`, `enterHunt(mac)`, `enterDashboard(tab)`, `goBack()`.

### huntStore
Hunt mode targeting, bearing, RSSI history.

Key state: `targetMac`, `targetChannel`, `targetType`, `bearingAngle`, `rssiHistory`.

Key actions: `start()`, `stop()`, `startBearingScan()`, `validate()`.

### systemStore
Connection, services, theme, operator, replay.

Key state: `connected`, `status`, `theme`, `operator`, `replayStatus`.

Persists: `aegis-theme`, `aegis-operator`, `aegis-signal-display` in localStorage.
