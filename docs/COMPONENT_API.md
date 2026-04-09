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

### useLivePolling
Real-time data sync via polling `/api/live/all` every 2.5s. Supports manual refresh via `aegis-refresh` custom DOM event. On refresh, clears the poll timer and immediately fetches. Updates deviceStore, eventStore, systemStore on each poll cycle. Cleanup removes the event listener on unmount.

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

---

## Dashboard View Features

### Events Tab
- Event log with severity filters (All, Alerts, AI, Notes, P2P, CRIT, HIGH, MED, LOW)
- **Refresh** button dispatches `aegis-refresh` custom event to trigger immediate poll (replaces previous Pause/Resume)

### Health Tab
- **Environment Health** cards: Uptime, WiFi/BLE device counts, Attack Chains (shows "None" in green when 0), Active Alerts, Rules Triggered
- **Subsystem Status**: SSE, Monitor, BLE, GPS, PCAP (gray dot with "(idle)" when inactive, not red), Countermeasures
- **Performance Metrics**: Fetches from `/api/system/metrics` — shows rules engine cycle times (avg, p99, n), lock contention (read/write wait). Has Refresh button.
- **Detection Rules (24h)**: Fetches from `/api/analytics/detection_stats` — horizontal bar chart of top 10 rules by hit count, colored by severity. Has Refresh button.
- **Services**: Grid of all running engine services with status indicators

### Inventory Tab
- Device table with columns: Risk, Device, Type, **Class** (`device_class_label`), Name/SSID, Signal dBm, Ch, Age, Status
- **Sort buttons** in toolbar: Risk (default), Type, Class, Signal
- Multi-level sorting (e.g., by type then class then risk within type)

### Rules Tab
- All 53 detection rules with expandable detail
- Rules show ON/OFF toggle; **FEATURE_DRIFT** and **GRADIENT_MASKING** are disabled by default
