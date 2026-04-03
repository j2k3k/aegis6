# Aegis-6 UI Overhaul Plan v2

**Date:** April 2, 2026
**Target:** KERNELCON Demo
**Goal:** Professional WIDS — simple, deep, analyst-driven

---

## Self-Critique of v1 Plan

### First Impression
The v1 plan correctly identified the problems but proposed a half-measure. It said "one view at a time" then immediately drew a Monitor layout with FOUR zones (summary cards + device table + event log + tabbed panel). That's still too busy. It moved deck chairs — Map from the left panel to a tab in the right panel — but didn't rethink the hierarchy.

### Usability Failures in v1

| Finding | Severity | Problem |
|---------|----------|---------|
| Analytics crammed into a tab | Critical | Analytics deserves its own view. Recharts in a 50% width tab is unreadable. Signal charts, risk distributions, channel activity — these need room. |
| Bottom split still forced 50/50 | Critical | Said "no more split-panel" then designed a split-panel at the bottom. Contradicts the core principle. |
| Map only in Hunt mode | Moderate | Map is useful in Monitor too — seeing WHERE devices are during passive monitoring. Removing it entirely from Monitor was wrong. But it shouldn't be crammed into a collapsible either. |
| No "Admin" view concept | Moderate | Settings drawer has 6 tabs of admin content. Services, Debug, Hardware — these are operational, not analytical. They don't belong in a drawer at all. They belong in a dedicated Admin/System view. |
| Mesh layout problem ignored | Critical | The plan said "keep MeshGraph as-is" but the force simulation is broken. 50 iterations with weak repulsion = nodes pile up. This is a core data visualization, not a nice-to-have. |
| Resizable panels not addressed | Moderate | User explicitly wants resizable panels. v1 said "no split panel" but analysts need to control their workspace. The solution isn't to remove resizing — it's to make it contextual to each mode. |

### What v1 Got Right
- Three modes following the analyst workflow (Monitor → Investigate → Hunt)
- Search bar as hero element
- Full-width device table
- Breadcrumb investigation stack (keep existing)
- Settings as wider modal

### The Core Mistake
v1 tried to fit everything visible at once in Monitor mode. The real insight is: **Monitor mode should be the device table and nothing else, with ways to open other views alongside it.** An analyst stares at the table. When they see something, they investigate. Everything else (events, map, mesh, analytics) are supporting tools that an analyst pulls up when they need them — not permanent fixtures competing for screen real estate.

---

## Revised Architecture: Four Modes

### The Analyst Workflow (Revised)

```
MONITOR ──click device──→ INVESTIGATE ──hunt button──→ HUNT
   │                          │
   └──────── DASHBOARD ◄──────┘
             (Analytics, Services, System Health, Map, Mesh)
```

**Four modes, not three:**

1. **MONITOR** — The device table. Full screen. This is home base. The analyst lives here.
2. **INVESTIGATE** — Deep dive on a device or alert. Full screen. Triggered by clicking a device.
3. **HUNT** — Signal pursuit. Full screen with map + radar. Triggered from investigation.
4. **DASHBOARD** — Analytics, system health, services, map overview, mesh topology. The "big picture" view. Always accessible but not forced on you.

### Why Four Modes

A junior analyst only needs MONITOR. They watch the table, see risk scores, maybe click a device. Simple.

A mid-level analyst uses MONITOR + INVESTIGATE. They drill into devices, check attack chains, correlate alerts.

A senior analyst uses all four. They use DASHBOARD for situational awareness (analytics, mesh, map), INVESTIGATE for correlation, HUNT for physical pursuit.

The DASHBOARD is where all the "nice to have" visualizations live — not crammed into collapsibles or tabs. They get their own full-screen mode with room to breathe.

---

## Mode Layouts (Revised)

### MONITOR — Clean Device Table

```
┌───────────────────────────────────────────────────────┐
│  AEGIS-6 ● | status |  [ Search... (Cmd+K) ]  | ⚙ 📊 │
├───────────────────────────────────────────────────────┤
│ [All] [High Risk 3] [WiFi6] [Unauth] [Hidden] [BLE]  │
├───────────────────────────────────────────────────────┤
│ Risk ▼ │ Device     │ Name/SSID  │ Signal │ Ch │ Age  │
│────────┼────────────┼────────────┼────────┼────┼──────│
│ ██ 9.2 │ AA:BB:CC.. │ EvilTwin   │ ████   │  6 │ 3m   │
│ ██ 7.8 │ DD:EE:FF.. │ Hidden     │ ███    │  1 │ 12m  │
│ ██ 5.1 │ 11:22:33.. │ HomeNet    │ █████  │ 11 │ 45m  │
│    ...  │            │            │        │    │      │
│         │            │            │        │    │      │
│         │  (full height, full width table)  │    │      │
│         │            │            │        │    │      │
├───────────────────────────────────────────────────────┤
│ ▲ 3 CRIT alerts │ 47 devices │ Risk: MEDIUM │ 12:34  │
└───────────────────────────────────────────────────────┘
```

**Key decisions:**
- Device table gets 100% of the viewport height (minus status bar + filter bar + context bar)
- No event log competing for space — alerts surface through the context bar at bottom + alert ticker
- Quick filters as pills above the table (existing pattern, keep it)
- The 📊 icon in the status bar opens DASHBOARD mode
- Context bar at bottom: alert summary, device count, aggregate risk, clock
- Click any device → INVESTIGATE mode
- Right-click → context menu (existing, keep it)

**The event log is NOT gone** — it's accessible via:
1. A slide-out panel (click the alert count in the context bar)
2. Full event timeline in INVESTIGATE mode (filtered to selected device)
3. Full event timeline in DASHBOARD mode (unfiltered)

### INVESTIGATE — Full Device Deep Dive

```
┌───────────────────────────────────────────────────────┐
│  ← Monitor  │  AA:BB:CC:DD:EE:FF  │  Alfa Network    │
│  Risk: 9.2 CRITICAL  │  WiFi 6  │  Ch 6  │  [Hunt →] │
├───────────────────────────────────────────────────────┤
│ [Overview]  [Threats]  [Signal]  [Network]  [Events]  │
├───────────────────────────────────────────────────────┤
│                                                       │
│  ┌─────────────────────┐  ┌─────────────────────────┐│
│  │  IDENTITY CARD      │  │  THREAT SUMMARY         ││
│  │  MAC: AA:BB:CC...   │  │  Attack Chains: 2       ││
│  │  Vendor: Alfa       │  │  Deauth Events: 147     ││
│  │  SSID: EvilTwin     │  │  Cross-Protocol: Yes    ││
│  │  Security: WPA3     │  │  AI Confidence: 92%     ││
│  │  First: 12:01       │  │  Matching Rules: 3      ││
│  │  Last: 12:34        │  │                         ││
│  └─────────────────────┘  └─────────────────────────┘│
│                                                       │
│  ┌─────────────────────┐  ┌─────────────────────────┐│
│  │  SIGNAL PROFILE     │  │  CORRELATED DEVICES     ││
│  │  ┌────────────┐     │  │  WiFi↔BLE Links: 2     ││
│  │  │ RSSI spark │     │  │  BLE Cluster: 3 devs   ││
│  │  └────────────┘     │  │  MAC Rotations: 1       ││
│  │  Zone: NEAR (-42)   │  │                         ││
│  │  Jitter: 3.2 dBm    │  │  → Click to investigate ││
│  └─────────────────────┘  └─────────────────────────┘│
│                                                       │
│  ┌──────────────────────────────────────────────────┐│
│  │  DEVICE EVENT TIMELINE (filtered to this MAC)    ││
│  │  12:34 CRIT Evil Twin detected on Ch 6           ││
│  │  12:30 HIGH Deauth flood from AA:BB:CC           ││
│  │  12:28 MED  Probe request anomaly                ││
│  └──────────────────────────────────────────────────┘│
└───────────────────────────────────────────────────────┘
```

**Key decisions:**
- Full width, no competing panels
- Tabbed sub-views (Overview, Threats, Signal, Network, Events)
- "Events" tab shows the full event log filtered to this device's MAC
- Correlated devices are clickable → pushes onto breadcrumb stack
- [Hunt →] button is prominent for workflow transition
- Back button returns to Monitor (or previous investigate target via breadcrumb)

### HUNT — Signal Pursuit with Map

```
┌───────────────────────────────────────────────────────┐
│  ← Investigate  │  HUNTING: AA:BB:CC  │ ■ TRACKING ■  │
├───────────────────────────────────────────────────────┤
│                                                       │
│  ┌────────────────────────────┐ ┌───────────────────┐│
│  │                            │ │  TARGET INFO      ││
│  │     RADAR / SIGNAL         │ │  MAC: AA:BB:CC    ││
│  │                            │ │  SSID: EvilTwin   ││
│  │         ╔══════╗           │ │  Vendor: Alfa     ││
│  │         ║ -42  ║           │ │                   ││
│  │         ║ dBm  ║           │ │  RSSI HISTORY     ││
│  │         ╚══════╝           │ │  ┌─────────────┐  ││
│  │      ████████████░░        │ │  │  sparkline  │  ││
│  │      Zone: NEAR            │ │  └─────────────┘  ││
│  │                            │ │                   ││
│  │   Bearing: 247° ±15°      │ │  BEARING CONTROLS ││
│  │   Confidence: HIGH         │ │  [Start Scan]     ││
│  │                            │ │  [Feed Sample]    ││
│  └────────────────────────────┘ │  [Lock Bearing]   ││
│                                 │                   ││
│  ┌────────────────────────────┐ │  Audio: ON 🔊     ││
│  │     MAP WITH BEARING LINE  │ │                   ││
│  │     + estimated position   │ │  [Stop Hunt]      ││
│  │     + sensor positions     │ │  [View Device]    ││
│  └────────────────────────────┘ └───────────────────┘│
└───────────────────────────────────────────────────────┘
```

**Key decisions:**
- Radar and map are side-by-side primary visualizations
- Map shows bearing line overlay + trilaterated position + sensor markers
- Info panel on the right with controls
- Large readable elements (analyst is walking around with a laptop)
- Audio controls prominent
- "View Device" goes back to Investigate

### DASHBOARD — Analytics, Mesh, Map, System

```
┌───────────────────────────────────────────────────────┐
│  AEGIS-6 ● | status |  [ Search... (Cmd+K) ]  | ⚙ 📊 │
├───────────────────────────────────────────────────────┤
│ [Analytics]  [Map]  [Mesh]  [Events]  [System]        │
├───────────────────────────────────────────────────────┤
│                                                       │
│  ANALYTICS TAB:                                       │
│  ┌────────────────────────┐  ┌──────────────────────┐│
│  │  SIGNAL STRENGTH       │  │  RISK DISTRIBUTION   ││
│  │  (full-width chart)    │  │  (full-width chart)  ││
│  │                        │  │                      ││
│  └────────────────────────┘  └──────────────────────┘│
│  ┌────────────────────────┐  ┌──────────────────────┐│
│  │  CHANNEL ACTIVITY      │  │  DETECTION TIMELINE  ││
│  │  (full-width chart)    │  │  (full-width chart)  ││
│  └────────────────────────┘  └──────────────────────┘│
│                                                       │
│  SYSTEM TAB:                                          │
│  Services | Hardware | Rules | Thresholds | Debug     │
│  (the old Settings content, now with room to breathe) │
│                                                       │
│  MESH TAB:                                            │
│  (full-screen mesh graph with proper force layout)    │
│                                                       │
│  MAP TAB:                                             │
│  (full-screen map with all overlays)                  │
│                                                       │
│  EVENTS TAB:                                          │
│  (full event log + notes + AI analyst)                │
└───────────────────────────────────────────────────────┘
```

**Key decisions:**
- Analytics gets a FULL SCREEN with 2x2 chart grid — no more 250px collapsible
- Mesh gets a full screen — the force layout can use the full viewport, no more cramming into 320px
- Map gets a full screen — useful for passive monitoring situational awareness
- Events gets a full screen — the full timeline with note compose, AI analyst, all filters
- System tab absorbs all Settings content — Hardware, Rules, Thresholds, Services, Discovery, Debug
- Settings gear (⚙) now navigates to Dashboard > System tab instead of opening a drawer

---

## Tech Debt Audit

### Critical (Fix during overhaul)

| Item | Impact | Risk | Effort | Location |
|------|--------|------|--------|----------|
| Mesh force layout: 50 iterations, weak repulsion (3000/dist²), no min-distance enforcement | 5 | 5 | 3 | meshGraphUtils.js |
| Settings drawer clips tabs at 400px | 5 | 4 | 1 | SettingsDrawer.jsx (deleted in overhaul) |
| No setup wizard re-entry | 4 | 5 | 1 | Will be a button in System tab |
| SEVERITY_COLORS defined in 3+ places | 3 | 3 | 1 | Partially fixed, finish during overhaul |

### Mesh Layout Fix

The current layout algorithm has these problems:
- Repulsion force `3000/(dist²)` is too weak — nodes within 50px barely push apart
- Only 50 iterations — not enough for convergence with many nodes
- No minimum distance enforcement — nodes can sit on top of each other
- Initial placement is a spiral (`cos(i*2.399)`) that stacks nodes in a ring — bad for clusters
- Centering force (`0.008`) fights against spreading

**Fix:**
- Increase repulsion to `8000/(dist²)` or use a Barnes-Hut approximation
- Add minimum distance: if `dist < NODE_RADIUS * 3`, apply extra repulsion
- Increase iterations to 100+ (or use convergence check)
- Group-aware initial placement: place nodes in their SSID group clusters first, then simulate
- Reduce centering force to `0.003`
- Add collision detection: after simulation, enforce `min_dist = NODE_RADIUS * 2.5` between all pairs

### Architecture Debt

| Item | Resolution |
|------|------------|
| DevicePanel.jsx is a god component (163 lines, manages tabs + filters + table + mesh + map + detail drawer) | Split: MonitorView owns table only. Map/Mesh/Analytics move to Dashboard. Detail drawer stays. |
| Timeline.jsx is a god component (300 lines, manages filters + feed + agent chat + analytics) | Split: EventLog is a standalone component usable in Dashboard > Events tab and Investigate > Events tab. AgentChat and Analytics move to Dashboard. |
| App.jsx hardcodes split-panel logic | Remove. Each mode is full-width. No ResizeHandle needed at the mode level. |
| ResizableSection used for 5 different things | Keep for intra-mode panels (e.g., Hunt radar vs map split), delete the monitor-mode stacking usage. |

### Code Quality

| Item | Resolution |
|------|------------|
| AnalyticsConstants.js hardcodes hex colors (#ef4444 etc.) | Replace with CSS variable references where possible; for SVG/Recharts, define a `CHART_COLORS` constant that reads from computed styles |
| Inline styles (~200+ instances) | Acceptable for CSS-variable-based theming. Don't refactor during overhaul — it works. |
| No TypeScript | Out of scope for KERNELCON. Document as future work. |

---

## Implementation Plan (Revised)

### Phase 1: New Mode Router + Monitor View (1-2 hours)

**New files:**
- `src/components/Monitor/MonitorView.jsx` — Full-width device table with context bar
- `src/components/Monitor/ContextBar.jsx` — Bottom bar: alert count, device count, risk summary, clock
- `src/components/Monitor/EventDrawer.jsx` — Slide-out event panel (triggered by clicking alert count)

**Modified files:**
- `src/App.jsx` — Four-mode router (MONITOR, INVESTIGATE, HUNT, DASHBOARD), remove split-panel logic
- `src/stores/uiStore.js` — Add DASHBOARD mode, add `eventDrawerOpen` state

**Deleted files:**
- `src/components/DevicePanel/DevicePanel.jsx` — Replaced by MonitorView
- `src/components/ResizeHandle.jsx` — No longer needed at app level

### Phase 2: Dashboard Mode (1-2 hours)

**New files:**
- `src/components/Dashboard/DashboardView.jsx` — Tabbed container (Analytics, Map, Mesh, Events, System)
- `src/components/Dashboard/AnalyticsTab.jsx` — Full-screen 2x2 chart grid (wraps existing AnalyticsCharts)
- `src/components/Dashboard/SystemTab.jsx` — Wraps all old Settings content (Hardware, Rules, Thresholds, Services, Discovery, Debug) as sub-tabs
- `src/components/Dashboard/EventsTab.jsx` — Full event log with notes, AI analyst, all filters
- `src/components/Dashboard/MeshTab.jsx` — Full-screen mesh (wraps MeshGraph with better layout params)
- `src/components/Dashboard/MapTab.jsx` — Full-screen map (wraps MapView)

**Modified files:**
- `src/components/StatusBar/StatusBar.jsx` — Add 📊 Dashboard button, expand search bar width
- `src/components/StatusBar/CommandPalette.jsx` — Add Dashboard action, Setup Wizard action

**Deleted files:**
- `src/components/Settings/SettingsDrawer.jsx` — Content moves to Dashboard > System tab
- `src/components/Timeline/Timeline.jsx` — Content distributes to EventDrawer and EventsTab

### Phase 3: Fix Mesh Layout (30-60 min)

**Modified files:**
- `src/components/DevicePanel/meshGraphUtils.js`:
  - Increase repulsion constant: `8000/(dist²)`
  - Add minimum distance enforcement: `if (dist < NODE_RADIUS * 3) force *= 5`
  - Increase iterations to 120
  - Add group-aware initial placement
  - Reduce centering force to `0.003`
  - Post-simulation collision pass

### Phase 4: Hunt Mode Map Integration (30 min)

**Modified files:**
- `src/components/Hunt/HuntView.jsx` — Add MapView below radar, side-by-side with info panel
- `src/components/Hunt/HuntInfoPanel.jsx` — Restructure to share column with map

### Phase 5: Polish + Build (30 min)

1. Wire keyboard shortcuts: Cmd+1=Monitor, Cmd+2=Investigate, Cmd+3=Hunt, Cmd+4=Dashboard
2. Add mode transition animations (simple fade or slide)
3. Consolidate remaining color constants
4. Test all mode transitions
5. `npm run build` + `ruff check` + `pytest`
6. Restart server, hard refresh, screenshot all modes

---

## File Change Summary (Revised)

### New Files (8)
```
src/components/Monitor/MonitorView.jsx
src/components/Monitor/ContextBar.jsx
src/components/Monitor/EventDrawer.jsx
src/components/Dashboard/DashboardView.jsx
src/components/Dashboard/AnalyticsTab.jsx
src/components/Dashboard/SystemTab.jsx
src/components/Dashboard/EventsTab.jsx
src/components/Dashboard/MeshTab.jsx
src/components/Dashboard/MapTab.jsx
```

### Major Modifications (7)
```
src/App.jsx                              — Four-mode router
src/stores/uiStore.js                    — DASHBOARD mode + eventDrawer state
src/components/StatusBar/StatusBar.jsx   — Dashboard button + search width
src/components/StatusBar/CommandPalette.jsx — New actions
src/components/DevicePanel/meshGraphUtils.js — Better force layout
src/components/Hunt/HuntView.jsx         — Map integration
src/hooks/useKeyboard.js                 — Mode shortcuts
```

### Files to Delete (4)
```
src/components/DevicePanel/DevicePanel.jsx   — Replaced by MonitorView
src/components/Timeline/Timeline.jsx         — Distributed to EventDrawer + EventsTab
src/components/Settings/SettingsDrawer.jsx   — Replaced by Dashboard > System
src/components/ResizeHandle.jsx              — No longer used at app level
```

### Files Kept As-Is (~40+)
All stores, all Investigate components, DeviceTable, DeviceHistoryTable, MapView, MeshGraph, EventCard, EventFeed, NoteCompose, AgentChat, AnalyticsCharts, HuntSetup, HuntRadar, all hooks, all utils, all Settings tab panels.

---

## Design Principles (Final)

1. **One primary view per mode.** Each mode owns the full viewport. No forced splits.

2. **Monitor is the table.** An analyst's eyes are on the device list 90% of the time. Give it everything.

3. **Progressive disclosure through modes.** Monitor → Investigate → Hunt follows the workflow. Dashboard is the overview you pull up when you need the big picture.

4. **Analytics, Mesh, Map deserve room.** They're full-screen tabs in Dashboard, not 250px collapsibles.

5. **Settings become System.** Hardware, Rules, Thresholds, Services, Discovery, Debug — these are system administration, not "settings." They live in Dashboard > System.

6. **The event log is pull, not push.** In Monitor mode, alerts surface through the context bar and alert ticker. The full event log is available on demand (drawer or Dashboard > Events). In Investigate mode, events are filtered to the selected device.

7. **Mesh nodes must not overlap.** Fix the force simulation. Increase repulsion, add collision detection, increase iterations. A mesh graph where you can't tell what connects to what is worse than no mesh graph.

8. **Demo-ready means large and clear.** Minimum 11px text. High contrast. Works on a projector at 1920x1080.
