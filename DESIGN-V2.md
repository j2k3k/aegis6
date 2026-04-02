# AEGIS-6 Frontend v2: Mode-Based UI Redesign

Architecture Decision Record and Implementation Specification

Author: Claude (design session with Jake)
Date: 2026-04-02
Status: PROPOSED


## 1. Problem Statement

The current UI presents ~30 features at equal priority. Hunt mode, attack chain
analysis, cross-protocol correlation, probe intelligence, and BLE clustering are
buried in a 14-tab SystemTray alongside hardware config and debug tools. The user
must already know what exists and where it lives. There is no workflow -- just a
grid of options.

The natural operator workflow is:

    Monitor (passive) --> Investigate (something caught my eye) --> Hunt (track it down)

The UI should mirror this funnel.


## 2. Design Principles

1. THE DEFAULT IS BORING. A clean monitoring view with a threat feed. Nothing to
   learn, nothing to configure. It just works.

2. DEPTH REVEALS ON DEMAND. Analysis tools appear in context -- when you click an
   alert or device, not when you navigate to a tab.

3. EVERY COMPONENT HAS ONE JOB. No component should render more than one concern.
   If it does, split it.

4. DATA FLOWS DOWN, EVENTS FLOW UP. Props for data, callbacks for mutations.
   Stores are read-only selectors in components. Mutations go through explicit
   action functions.

5. NO DEAD CODE. If a function, component, or endpoint is not reachable from the
   UI, it does not exist in the codebase.

6. ZERO MAGIC. No dynamic attribute access, no hasattr checks, no runtime string
   construction for keys. Everything is explicit.


## 3. Information Architecture

### 3.1 Three Modes

```
+------------------------------------------------------------------+
|  AEGIS-6          [status bar]       [search]   [gear]   [mode]  |
+------------------------------------------------------------------+
|                                                                   |
|                     MODE CONTENT AREA                             |
|                                                                   |
|                                                                   |
+------------------------------------------------------------------+
|  [alert ticker - always visible, 1 line]                         |
+------------------------------------------------------------------+
```

MODE 1: MONITOR (default)
  - Left: Device list (WiFi + BLE, filterable)
  - Right: Alert timeline (severity-filtered, searchable)
  - Bottom: Collapsible map + mesh topology
  - Purpose: Passive observation. "What is happening right now?"

MODE 2: INVESTIGATE (triggered by clicking alert or device)
  - Left: Entity profile (device detail OR alert detail)
  - Right: Context panels -- attack chains, cross-protocol links, probe intel,
    BLE clusters, signal analysis -- shown as tabs WITHIN the investigation view,
    not as standalone tools.
  - Purpose: Deep analysis. "What does this mean?"

MODE 3: HUNT (triggered by clicking Hunt on a device, or via command palette)
  - Full-screen tactical overlay
  - Bearing display, RSSI history, geiger audio, channel controls
  - Purpose: Physical tracking. "Where is this device?"


### 3.2 What Goes Where

MONITOR MODE contains:
  - DeviceList (WiFi + BLE, unified)
  - AlertTimeline
  - MapView (collapsible)
  - MeshTopology (collapsible)
  - PostureSummary (compact card, not a full overlay)
  - QuickFilters

INVESTIGATE MODE (scrollable overview + 2 deep-dive tabs):

  The overview is a single scrollable page with 4 dense cards. Most
  investigations never need a tab click -- everything is in the scroll.

  OVERVIEW (default, scrollable):
    IdentityCard
      - MAC, vendor, SSID, security type, custom name, risk score
      - Authorized/muted status, bandit badge (pwnagotchi/flipper/pineapple)
      - Channel, band, WiFi generation
    ThreatCard
      - Attack chain progress bars (from AttackChainPanel)
      - Top 5 related alerts (from timeline, filtered by this entity)
      - Deauth rates (1m/5m/15m bars)
      - Combined view: "this device is 60% through an Evil Twin chain,
        has 12 alerts, and is deauthing at 45/min"
    IdentityGraphCard
      - Cross-protocol links (from CrossProtocolPanel): WiFi <-> BLE pairs
      - BLE cluster membership (from BLEClusterPanel): grouped MACs
      - Probe rotations (from ProbeIntelPanel): old MAC -> new MAC transitions
      - Combined view: "we think this is 1 physical device appearing as
        3 WiFi MACs, 2 BLE MACs, probing for 7 SSIDs"
    SignalCard
      - Signal sparkline (last 60 samples)
      - Zone indicator (near/medium/far)
      - Channel + band
      - "Hunt this device" prominent button

  DEEP DIVE TABS (for operators who need the full picture):
    Threat Detail
      - Full attack chain step visualization with step dots
      - Complete alert timeline for this entity (all severities)
      - Deauth deep stats with targeted/broadcast breakdown
      - P2P relay chain involvement
    Signal Detail
      - Full signal history chart (larger, interactive)
      - Signal track histogram
      - Jitter sparkline + analysis
      - Airsnitch sequence anomaly data
      - Bearing display (if hunt data available)

HUNT MODE contains:
  - TargetInfo (MAC, vendor, last seen)
  - BearingDisplay
  - RSSIHistory (chart)
  - GeigerAudio
  - ChannelControls
  - BTRPA controls (was SystemTray/BtrpaControls)
  - ZoneIndicator

SETTINGS (gear icon, separate panel -- NOT a mode):
  - Hardware (adapters, GPS, antennas)
  - Rules (enable/disable detection rules)
  - Thresholds (alert threshold config)
  - Services (health status)
  - Discovery (band selection, scan controls)
  - Debug (diagnostics)

COMMAND PALETTE (Cmd+K):
  - Search devices, alerts, notes
  - Quick actions: "hunt [MAC]", "authorize [MAC]", "mute [SSID]"
  - Mode switching: "go to monitor", "investigate [device]"
  - Settings access: "open hardware", "open thresholds"


### 3.3 What Gets Deleted

These components are REMOVED (not relocated):

  - SystemTray/SystemTray.jsx -- the entire tab orchestrator. Gone.
  - SystemTray/HuntMode.jsx -- redundant with HuntOverlay. Gone.
  - SystemTray/HuntSetup.jsx -- merged into Hunt mode. Gone.
  - SystemTray/SettingsPanel.jsx -- settings move to dedicated panel. Gone.
  - SystemTray/OuiPanel.jsx -- OUI management moves to Settings. Gone.

The analysis panels (CrossProtocol, AttackChain, ProbeIntel, BLECluster) are
RELOCATED from SystemTray into Investigate mode as tabs. Their rendering code
stays largely intact; only their container changes.


## 4. Component Architecture

### 4.1 New Component Tree

```
App
  StatusBar
    ConnectionIndicator
    SensorStatus (MON/BLE/GPS/CH)
    AlertCounter
    CommandPalette (Cmd+K)
    ModeSwitch
    SettingsButton
  AlertTicker (always visible, 1-line)
  ModeRouter
    MonitorView
      DeviceList
        QuickFilters
        DeviceRow
      AlertTimeline
        TimelineHeader
        SeverityFilter
        EventFeed
          EventCard
        NoteCompose
      MapView
      MeshTopology
      PostureSummary
    InvestigateView
      Breadcrumbs (navigate stack: Monitor / A / B / C)
      EntityHeader (MAC, vendor, risk badge)
      EntityActions (authorize, mute, hunt, copy MAC, name)
      InvestigateBody
        OverviewPane (default scroll view)
          IdentityCard
          ThreatCard
            ChainProgress (reuses AttackChainPanel ChainCard)
            CompactAlert (top 5 filtered alerts, clickable MACs)
            DeauthBars (reuses DeauthStats widget)
          IdentityGraphCard (every MAC is a clickable link)
            CrossProtocolRow (click to push BLE/WiFi counterpart)
            BLEClusterRow (click any MAC to push onto stack)
            ProbeRotationRow (click old/new MAC to investigate)
          SignalCard
            SignalSparkline
            ZoneBadge
        ThreatDetailPane (tab)
          ChainStepViz (full chain step dots + progress)
          FullAlertTimeline (all alerts for this entity)
          DeauthDeepStats
        SignalDetailPane (tab)
          SignalHistoryChart (large, interactive)
          SignalTrackHistogram
          JitterSparkline
          AirsnitchSection
    HuntView
      TargetHeader
      BearingDisplay
      RSSIChart
      GeigerAudio
      ChannelControl
      BtrpaPanel
      ZoneIndicator
      HuntActions (stop, lock bearing, scan)
  SettingsDrawer (slides in from right)
    HardwareSettings
    RulesSettings
    ThresholdSettings
    ServiceHealth
    DiscoverySettings
    DebugPanel
  SetupWizard (overlay, shown once)
  Toasts (action + alert)
  ErrorBoundary
```


### 4.2 New File Structure

```
src/
  App.jsx
  main.jsx
  index.css

  stores/
    deviceStore.js        (devices, selection, filters)
    eventStore.js         (alerts, notes, timeline)
    systemStore.js        (connection, status, theme)
    huntStore.js          (hunt state -- extracted from hook)
    uiStore.js            (mode, settings drawer, overlays)

  hooks/
    useSSE.js             (SSE connection + hydration)
    useApi.js             (fetch wrapper)
    useNoteActions.js     (note CRUD)
    useDeviceActions.js   (authorize, mute, name)
    useKeyboard.js        (centralized keyboard shortcut registry)

  components/
    StatusBar/
      StatusBar.jsx
      ConnectionIndicator.jsx
      SensorStatus.jsx
      AlertCounter.jsx
      CommandPalette.jsx
      ModeSwitch.jsx

    Monitor/
      MonitorView.jsx
      DeviceList.jsx
      DeviceRow.jsx
      QuickFilters.jsx
      AlertTimeline.jsx
      TimelineHeader.jsx
      SeverityFilter.jsx
      EventFeed.jsx
      EventCard.jsx
      NoteCompose.jsx
      MapView.jsx
      MeshTopology.jsx
      PostureSummary.jsx

    Investigate/
      InvestigateView.jsx
      EntityHeader.jsx
      EntityActions.jsx
      OverviewPane.jsx
      IdentityCard.jsx
      ThreatCard.jsx
      IdentityGraphCard.jsx
      SignalCard.jsx
      ThreatDetailPane.jsx
      SignalDetailPane.jsx

    utils/
      investigateFilters.js   (pure filter functions for entity data)

    Hunt/
      HuntView.jsx
      TargetHeader.jsx
      BearingDisplay.jsx
      RSSIChart.jsx
      GeigerAudio.jsx
      ChannelControl.jsx
      BtrpaPanel.jsx
      ZoneIndicator.jsx
      HuntActions.jsx

    Settings/
      SettingsDrawer.jsx
      HardwareSettings.jsx
      RulesSettings.jsx
      ThresholdSettings.jsx
      ServiceHealth.jsx
      DiscoverySettings.jsx
      DebugPanel.jsx

    SetupWizard/
      (keep existing structure, it works)

    shared/
      ErrorBoundary.jsx
      ResizableSection.jsx
      ActionToast.jsx
      AlertToast.jsx
      AlertTicker.jsx
      ContextMenu.jsx
      Icons.jsx

  assets/
    (SVG icons only, no PNGs)
```


## 5. State Management

### 5.1 Store Design

The current 3 stores (device, event, system) work well. We ADD two small stores
and refactor one.

NEW: uiStore.js -- UI navigation state, currently scattered across 11 booleans
in App.jsx.

Key design decision: investigations are a STACK, not a single target. An
operator investigating a relay chain needs to hop between 3-4 devices without
losing context. Clicking a cross-protocol link from device A to BLE device B
pushes B onto the stack. Back pops to A with scroll position preserved.

The stack also enables breadcrumb navigation: "Monitor > AA:BB:CC > 11:22:33"
so the operator always knows how they got here and can jump back to any point.

```javascript
// uiStore.js
import { create } from 'zustand'

const MODES = { MONITOR: 'monitor', INVESTIGATE: 'investigate', HUNT: 'hunt' }

const useUIStore = create((set, get) => ({
  // Mode
  mode: MODES.MONITOR,

  // Investigate navigation stack
  // Each entry: { type: 'device'|'alert', id: string, tab: string, scrollY: number }
  investigateStack: [],
  investigateTab: 'overview',

  // Settings
  settingsOpen: false,
  settingsTab: 'hardware',

  // Setup
  setupWizardOpen: false,

  // Computed: current investigate target (top of stack)
  get currentTarget() {
    const stack = get().investigateStack
    return stack.length > 0 ? stack[stack.length - 1] : null
  },

  // Enter monitor mode. Clears the investigate stack.
  enterMonitor: () => set({
    mode: MODES.MONITOR,
    investigateStack: [],
    investigateTab: 'overview',
  }),

  // Push a new entity onto the investigate stack. If already in investigate
  // mode, saves the current scroll position before pushing.
  enterInvestigate: (targetType, targetId, tab) => set(s => {
    const stack = [...s.investigateStack]

    // Save scroll position of current target before pushing
    if (stack.length > 0) {
      const current = stack[stack.length - 1]
      current.scrollY = document.querySelector('.investigate-content')?.scrollTop ?? 0
    }

    // Don't push duplicates -- if the same entity is already on top, just switch tab
    const top = stack[stack.length - 1]
    if (top && top.type === targetType && top.id === targetId) {
      return {
        mode: MODES.INVESTIGATE,
        investigateTab: tab || 'overview',
      }
    }

    // No stack depth cap. A real investigation may chain across many devices
    // (relay chains, mesh networks, Evil Twin + victims). Dropping entries
    // silently loses context. Stack size is bounded by session length and
    // each entry is ~100 bytes, so even 100 entries is trivial memory.

    stack.push({ type: targetType, id: targetId, tab: tab || 'overview', scrollY: 0 })
    return {
      mode: MODES.INVESTIGATE,
      investigateStack: stack,
      investigateTab: tab || 'overview',
    }
  }),

  // Pop the investigate stack. If stack is empty, return to monitor.
  goBack: () => set(s => {
    const stack = [...s.investigateStack]
    stack.pop()
    if (stack.length === 0) {
      return { mode: MODES.MONITOR, investigateStack: [], investigateTab: 'overview' }
    }
    const restored = stack[stack.length - 1]
    // Restore scroll position after render via requestAnimationFrame
    requestAnimationFrame(() => {
      const el = document.querySelector('.investigate-content')
      if (el) el.scrollTop = restored.scrollY ?? 0
    })
    return {
      investigateStack: stack,
      investigateTab: restored.tab || 'overview',
    }
  }),

  // Jump to a specific entry in the stack (for breadcrumb clicks).
  // Truncates everything above that index.
  jumpTo: (index) => set(s => {
    if (index < 0 || index >= s.investigateStack.length) return {}
    const stack = s.investigateStack.slice(0, index + 1)
    const target = stack[stack.length - 1]
    return {
      investigateStack: stack,
      investigateTab: target.tab || 'overview',
    }
  }),

  enterHunt: (mac) => set({
    mode: MODES.HUNT,
    // Keep the investigate stack intact -- after hunt, Back returns to investigate
  }),

  // Return from hunt to the investigate stack (or monitor if stack is empty)
  exitHunt: () => set(s => ({
    mode: s.investigateStack.length > 0 ? MODES.INVESTIGATE : MODES.MONITOR,
  })),

  openSettings: (tab) => set({
    settingsOpen: true,
    settingsTab: tab || 'hardware',
  }),

  closeSettings: () => set({ settingsOpen: false }),

  setInvestigateTab: (tab) => set(s => {
    // Also update the current stack entry so it's preserved on Back
    const stack = [...s.investigateStack]
    if (stack.length > 0) {
      stack[stack.length - 1].tab = tab
    }
    return { investigateTab: tab, investigateStack: stack }
  }),
}))
```

This gives operators three navigation patterns:

1. DRILL DOWN: Click device A -> see cross-protocol link to B -> click B.
   Stack: [A, B]. Breadcrumb: "Monitor > A > B"

2. BACK UP: Press Escape or click Back. Pops B, returns to A with scroll
   position restored. Breadcrumb: "Monitor > A"

3. JUMP: Click any breadcrumb to skip back multiple levels.
   Breadcrumb: "Monitor > A > B > C" -- click A to go directly there.
```

NEW: huntStore.js -- extracted from useHuntController hook. The hook had too much
state for a hook; it belongs in a store so multiple components can read it.

```javascript
// huntStore.js
import { create } from 'zustand'

const useHuntStore = create((set, get) => ({
  targetMac: '',
  targetChannel: '',
  targetType: 'wifi',
  antennaMode: 'omni',
  audioOn: true,
  isActive: false,
  telemetry: {},
  rssiHistory: [],
  bearingAngle: null,
  bearingLock: false,

  setTarget: (mac, channel) => set({ targetMac: mac, targetChannel: channel }),
  setAntennaMode: (mode) => set({ antennaMode: mode }),
  setAudioOn: (on) => set({ audioOn: on }),

  start: async () => {
    const { targetMac, targetChannel, targetType, antennaMode } = get()
    const resp = await apiFetch('/api/hunt/start', {
      method: 'POST',
      body: JSON.stringify({
        mac: targetMac,
        channel: targetChannel,
        target_type: targetType,
        antenna_mode: antennaMode,
      }),
    })
    if (resp) set({ isActive: true })
  },

  stop: async () => {
    await apiFetch('/api/hunt/stop', { method: 'POST' })
    set({ isActive: false, telemetry: {}, rssiHistory: [], bearingAngle: null })
  },

  updateTelemetry: (data) => set(s => ({
    telemetry: data,
    rssiHistory: [...s.rssiHistory.slice(-59), data.rssi_filtered ?? data.rssi],
  })),
}))
```

REFACTORED: systemStore.js -- remove systemTrayOpen, systemTrayTab (no more
SystemTray). Add nothing. It becomes cleaner.

REFACTORED: deviceStore.js -- remove panelCollapsed (panels no longer collapse
independently). The mode handles layout.

REFACTORED: eventStore.js -- remove panelCollapsed. Otherwise unchanged.


### 5.2 Data Flow

```
SSE Stream
  |
  v
useSSE hook --> deviceStore.setDevices()
            --> eventStore.setAlerts()
            --> systemStore.setStatus()
            --> huntStore.updateTelemetry()
            --> eventStore.setCrossProtocol()
            --> eventStore.setAttackChains()
            --> eventStore.setProbeIntel()
            --> eventStore.setBleClusters()
  |
  v
Components subscribe to specific store slices via selectors
  |
  v
User actions --> store action functions --> apiFetch --> backend
                                                          |
                                                          v
                                                   SSE pushes update
                                                          |
                                                          v
                                                   Store updated
                                                          |
                                                          v
                                                   Component re-renders
```


## 6. Component Specifications

### 6.1 App.jsx (simplified from 377 lines to ~80)

```javascript
export default function App() {
  const mode = useUIStore(s => s.mode)
  const connected = useSystemStore(s => s.connected)
  const settingsOpen = useUIStore(s => s.settingsOpen)
  const setupWizardOpen = useUIStore(s => s.setupWizardOpen)

  useSSE()
  useKeyboard()

  return (
    <div className="app" data-theme={useSystemStore(s => s.theme)}>
      <StatusBar />
      <main className="app-content">
        {mode === 'monitor' && <MonitorView />}
        {mode === 'investigate' && <InvestigateView />}
        {mode === 'hunt' && <HuntView />}
      </main>
      <AlertTicker />
      {settingsOpen && <SettingsDrawer />}
      {setupWizardOpen && <SetupWizard />}
      {!connected && <ConnectionBanner />}
      <ActionToast />
      <AlertToast />
    </div>
  )
}
```

What changed: 11 boolean overlay states --> 1 mode enum + 1 settings boolean.
No more prop drilling of 11 onOpen/onClose handlers through CommandBar.


### 6.2 StatusBar (replaces CommandBar)

The CommandBar currently has 11 feature buttons, capture controls, status dots,
search, and display toggles. That is too many concerns.

StatusBar has exactly 5 zones:

```
[AEGIS-6 logo] [sensor status] [alert counter] [--- search ---] [gear] [mode]
```

- Logo: brand + connection indicator (dot color).
- Sensor status: MON / BLE / GPS / CH badges. Same as current, unchanged.
- Alert counter: unreviewed count badge. Click opens investigate for top alert.
- Search: CommandPalette. Cmd+K to focus. Searches devices, alerts, notes.
  Selecting a result enters Investigate mode for that entity.
- Gear: opens SettingsDrawer.
- Mode: visual indicator of current mode. Click cycles. Keyboard shortcut: 1/2/3.

REMOVED from StatusBar (vs current CommandBar):
- PCAP record button --> moves to Settings > Hardware
- Setup button --> setup wizard auto-opens when needed, or via command palette
- Posture button --> PostureSummary is now inline in Monitor mode
- Channels button --> moves to Settings > Discovery
- Networks button --> moves to Settings > Discovery
- Deauth Stats button --> available in Investigate mode for any device
- OUI button --> moves to Settings > Hardware
- Assets button --> device list IS the asset inventory (remove separate overlay)
- Baseline button --> moves to Settings > Hardware
- Export button --> available via command palette
- Mission button --> available via command palette
- Sound toggle --> moves to Settings
- Theme toggle --> moves to Settings
- Panel collapse toggles --> no longer needed (mode handles layout)

This removes 15 buttons from the top bar.


### 6.3 MonitorView

```javascript
function MonitorView() {
  return (
    <div className="monitor-view">
      <div className="monitor-main">
        <div className="monitor-left">
          <DeviceList />
        </div>
        <div className="monitor-right">
          <AlertTimeline />
        </div>
      </div>
      <div className="monitor-bottom">
        <MapView />
        <MeshTopology />
        <PostureSummary />
      </div>
    </div>
  )
}
```

Layout: CSS grid. Left/right split at 55/45. Bottom row is a collapsible
strip with 3 compact panels side by side. The bottom row can be toggled
by a single chevron, not per-panel.


### 6.4 DeviceList

Replaces DevicePanel + DeviceTable + DeviceHistoryTable + QuickFilters.

```javascript
function DeviceList() {
  const devices = useDeviceStore(s => s.getUnifiedDevices())
  const viewMode = useDeviceStore(s => s.viewMode)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  return (
    <div className="device-list">
      <div className="device-list-header">
        <ViewModeTabs mode={viewMode} />
        <QuickFilters />
      </div>
      <div className="device-list-body">
        {devices.map(d => (
          <DeviceRow
            key={d.bssid}
            device={d}
            onClick={() => enterInvestigate('device', d.bssid)}
          />
        ))}
      </div>
    </div>
  )
}
```

Key change: clicking a device now ENTERS INVESTIGATE MODE instead of opening a
drawer. This is the core UX shift. The device detail is no longer a sidebar
overlay -- it is the full right panel in Investigate mode.


### 6.5 AlertTimeline

Replaces Timeline + EventFeed + filter bar. Simplified.

```javascript
function AlertTimeline() {
  const timeline = useEventStore(s => s.getDeduplicatedTimeline())
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  return (
    <div className="alert-timeline">
      <TimelineHeader />
      <SeverityFilter />
      <NoteCompose />
      <div className="event-feed">
        {timeline.map(event => (
          <EventCard
            key={event.key}
            event={event}
            onClickDevice={(bssid) => enterInvestigate('device', bssid)}
            onClickAlert={(alertKey) => enterInvestigate('alert', alertKey)}
          />
        ))}
      </div>
    </div>
  )
}
```

Key change: clicking a device MAC in an alert enters Investigate for that device.
Clicking the alert itself enters Investigate for that alert (showing the attack
chain context).


### 6.6 InvestigateView

This is the NEW central feature. It replaces:
- DeviceDetail drawer
- DisconnectStatsPanel overlay
- SystemTray/CrossProtocolPanel
- SystemTray/AttackChainPanel
- SystemTray/ProbeIntelPanel
- SystemTray/BLEClusterPanel

The key insight: 7 tabs fragment related data. An operator investigating a
device is asking 3 questions: "who is it?", "is it a threat?", "where is it?"
The UI should answer all three on one scrollable page, with deep-dive tabs
only for operators who need the full dataset.

```
+----------------------------------------------------------+
| [<- Back]  AA:BB:CC:DD:EE:FF  Vendor  [RISK: 78]       |
| [Authorize] [Mute] [Name] [Copy] [Hunt >>]              |
+----------------------------------------------------------+
| [Overview]  [Threat Detail]  [Signal Detail]             |
+----------------------------------------------------------+
|                                                          |
|  IDENTITY                                                |
|  +----------------------------------------------------+ |
|  | MAC: AA:BB:CC:DD:EE:FF    Vendor: Intel Corp       | |
|  | SSID: CorpNet-5G           Security: WPA3-SAE      | |
|  | Channel: 36 (5 GHz)        WiFi 6: Yes             | |
|  | Risk: 78/100  [====------]  BANDIT: FLIPPER         | |
|  +----------------------------------------------------+ |
|                                                          |
|  THREAT ASSESSMENT                                       |
|  +----------------------------------------------------+ |
|  | Evil Twin [=====>----] 3/5 steps  CRITICAL          | |
|  | PMKID Sweep [==>------] 2/6 steps  HIGH             | |
|  |                                                      | |
|  | Recent Alerts (12 total)                             | |
|  | [CRIT] EVIL_TWIN_DETECTED  2m ago                   | |
|  | [HIGH] PMKID_ATTEMPT       5m ago                   | |
|  | [MED]  DEAUTH_FLOOD        8m ago                   | |
|  |                                                      | |
|  | Deauth: 45/min [========] 12/5min 3/15min            | |
|  +----------------------------------------------------+ |
|                                                          |
|  IDENTITY GRAPH                                          |
|  +----------------------------------------------------+ |
|  | Cross-Protocol:                                      | |
|  |   WiFi AA:BB:CC <--87%--> BLE 11:22:33              | |
|  |                                                      | |
|  | BLE Cluster "clust_07":                              | |
|  |   [11:22:33] [44:55:66] [77:88:99]  3 rot           | |
|  |                                                      | |
|  | Probe Rotation:                                      | |
|  |   AA:BB:CC -> DD:EE:FF  92% conf                    | |
|  +----------------------------------------------------+ |
|                                                          |
|  SIGNAL                                                  |
|  +----------------------------------------------------+ |
|  | [--- signal sparkline ---]  -42 dBm  Zone: NEAR     | |
|  | Channel 36 / 5 GHz                                   | |
|  |                       [>> Hunt This Device]          | |
|  +----------------------------------------------------+ |
|                                                          |
+----------------------------------------------------------+
```

```javascript
function InvestigateView() {
  const stack = useUIStore(s => s.investigateStack)
  const target = stack.length > 0 ? stack[stack.length - 1] : null
  const activeTab = useUIStore(s => s.investigateTab)
  const setTab = useUIStore(s => s.setInvestigateTab)
  const goBack = useUIStore(s => s.goBack)
  const jumpTo = useUIStore(s => s.jumpTo)
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  if (!target) return <EmptyInvestigate />

  return (
    <div className="investigate-view">
      <Breadcrumbs stack={stack} onJump={jumpTo} />
      <EntityHeader target={target} onBack={goBack} />
      <EntityActions target={target} />
      <div className="investigate-tabs">
        {['overview', 'threat', 'signal'].map(t => (
          <button
            key={t}
            className={activeTab === t ? 'active' : ''}
            onClick={() => setTab(t)}
          >
            {t === 'overview' ? 'Overview' :
             t === 'threat' ? 'Threat Detail' : 'Signal Detail'}
          </button>
        ))}
      </div>
      <div className="investigate-content">
        {activeTab === 'overview' && (
          <OverviewPane
            target={target}
            onNavigate={(type, id) => enterInvestigate(type, id)}
          />
        )}
        {activeTab === 'threat' && <ThreatDetailPane target={target} />}
        {activeTab === 'signal' && <SignalDetailPane target={target} />}
      </div>
    </div>
  )
}
```

3 tabs instead of 7. The Overview shows everything at once. Most
investigations never leave it. The onNavigate callback is threaded through
to any clickable entity (cross-protocol links, BLE cluster MACs, related
alert devices) so clicking them pushes onto the investigate stack.


### 6.6a Breadcrumbs

Shows the investigation path. Every entity in the stack is a clickable link.

```javascript
function Breadcrumbs({ stack, onJump }) {
  const enterMonitor = useUIStore(s => s.enterMonitor)

  return (
    <nav className="breadcrumbs">
      <button className="breadcrumb-item" onClick={enterMonitor}>
        Monitor
      </button>
      {stack.map((entry, i) => (
        <span key={i}>
          <span className="breadcrumb-sep">/</span>
          <button
            className={`breadcrumb-item ${i === stack.length - 1 ? 'current' : ''}`}
            onClick={() => i < stack.length - 1 ? onJump(i) : null}
          >
            {formatEntityLabel(entry)}
          </button>
        </span>
      ))}
    </nav>
  )
}

function formatEntityLabel(entry) {
  // Show short MAC (last 8 chars) + vendor if available
  const mac = entry.id
  const short = mac.length > 8 ? mac.slice(-8) : mac
  return short
}
```

Visual example of breadcrumb during a multi-device investigation:

```
Monitor / CC:DD:EE / 11:22:33 / AA:BB:CC
  ^         ^           ^          ^
  |         |           |          current (not clickable)
  |         |           click to pop back to 11:22:33
  |         click to pop back to CC:DD:EE
  click to exit investigate entirely
```

Breadcrumbs use the same mono font as MAC addresses. Current item is
bold, previous items are muted. Short enough to fit 4-5 levels in the
header without wrapping.


### 6.7 OverviewPane (the main investigation surface)

This is the default view. Four cards stacked vertically, each dense but
readable. No collapsible accordions -- just scroll.

```javascript
function OverviewPane({ target }) {
  const detail = useDeviceStore(s => s.selectedDetail)
  const attackChains = useEventStore(s => s.attackChains)
  const alerts = useEventStore(s => s.alerts)
  const crossProtocol = useEventStore(s => s.crossProtocol)
  const bleClusters = useEventStore(s => s.bleClusters)
  const probeIntel = useEventStore(s => s.probeIntel)

  if (!detail) return <OverviewSkeleton />

  // Filter all data to this entity
  const mac = target.id
  const entityChains = filterChainsByMac(attackChains, mac)
  const entityAlerts = alerts.filter(a => a.bssid === mac).slice(0, 5)
  const entityLinks = filterLinksByMac(crossProtocol, mac)
  const entityClusters = filterClustersByMac(bleClusters, mac)
  const entityRotations = filterRotationsByMac(probeIntel, mac)

  return (
    <div className="overview-pane">
      <IdentityCard detail={detail} />
      <ThreatCard
        chains={entityChains}
        alerts={entityAlerts}
        deauth={detail.deauth_stats}
        totalAlertCount={alerts.filter(a => a.bssid === mac).length}
        onNavigate={onNavigate}
      />
      <IdentityGraphCard
        links={entityLinks}
        clusters={entityClusters}
        rotations={entityRotations}
        onNavigate={onNavigate}
      />
      <SignalCard
        detail={detail}
        onHunt={() => useUIStore.getState().enterHunt(mac)}
      />
    </div>
  )
}
```

### MAC Label Resolution

RULE: A raw MAC address must NEVER appear in the UI without a human-readable
label next to it. Every MAC display uses the resolveLabel() utility, which
returns { mac, short, vendor, name, ssid, label } -- where label is the
best available human-readable string.

```javascript
// utils/macLabel.js

/**
 * Resolve a MAC address to a human-readable label using the device history.
 * Called by every component that renders a MAC address.
 *
 * Returns: {
 *   mac:    'AA:BB:CC:DD:EE:FF',    // full MAC, always present
 *   short:  'DD:EE:FF',              // last 3 octets for compact display
 *   vendor: 'Intel Corporate',       // OUI vendor or null
 *   name:   'Jake Laptop',           // custom name or null
 *   ssid:   'CorpNet-5G',            // SSID or null
 *   label:  'Jake Laptop',           // best human string: name > ssid > vendor > short MAC
 * }
 */
export function resolveLabel(mac, deviceHistory) {
  if (!mac) return { mac: '', short: '', vendor: null, name: null, ssid: null, label: '?' }

  const upper = mac.toUpperCase()
  const short = upper.length >= 8 ? upper.slice(-8) : upper
  const device = deviceHistory[upper]

  if (!device) {
    return { mac: upper, short, vendor: null, name: null, ssid: null, label: short }
  }

  const vendor = device.vendor && device.vendor !== 'Unknown' ? device.vendor : null
  const name = device.custom_name || null
  const ssid = device.ssid && device.ssid !== '<hidden>' ? device.ssid : null
  const label = name || ssid || vendor || short

  return { mac: upper, short, vendor, name, ssid, label }
}
```

Usage in components -- a shared hook that wraps the resolver:

```javascript
// hooks/useMacLabel.js

import { useDeviceStore } from '../stores/deviceStore'
import { resolveLabel } from '../utils/macLabel'

/**
 * Hook that returns a resolver function bound to the current device history.
 * Components call: const resolve = useMacLabel()
 * Then:            const info = resolve('AA:BB:CC:DD:EE:FF')
 */
export function useMacLabel() {
  const history = useDeviceStore(s => s.deviceHistory)
  return (mac) => resolveLabel(mac, history)
}
```

This replaces the ad-hoc useVendorLookup() functions that currently exist
in CrossProtocolPanel and AttackChainPanel (duplicated code, both doing
the same device lookup with slightly different logic).

Every MAC display in the UI uses one of two patterns:

COMPACT (breadcrumbs, inline references):
  "DD:EE:FF (Intel)"  or  "DD:EE:FF (CorpNet-5G)"  or  "DD:EE:FF"

FULL (card rows, entity headers):
  AA:BB:CC:DD:EE:FF
  Intel Corporate / CorpNet-5G

```javascript
// shared/MacAddress.jsx

/**
 * Renders a MAC address with its human-readable label.
 * Clickable variant pushes the device onto the investigate stack.
 *
 * Props:
 *   mac       - the MAC address string
 *   compact   - if true, show short MAC + label inline. Default: false.
 *   clickable - if true, render as a link that calls onNavigate. Default: false.
 *   onNavigate - callback(type, id) to push onto investigate stack
 */
export function MacAddress({ mac, compact, clickable, onNavigate }) {
  const resolve = useMacLabel()
  const info = resolve(mac)

  const handleClick = clickable
    ? (e) => { e.stopPropagation(); onNavigate('device', info.mac) }
    : undefined

  if (compact) {
    return (
      <span
        className={clickable ? 'mac-link' : 'mac-static'}
        style={{ color: clickable ? 'var(--aegis-clickable)' : 'var(--aegis-text)' }}
        onClick={handleClick}
        title={`${info.mac}${info.vendor ? ' / ' + info.vendor : ''}`}
      >
        <span className="mac-hex">{info.short}</span>
        {info.label !== info.short && (
          <span className="mac-label"> ({info.label})</span>
        )}
      </span>
    )
  }

  return (
    <div
      className={clickable ? 'mac-block-link' : 'mac-block'}
      onClick={handleClick}
      style={{ cursor: clickable ? 'pointer' : 'default' }}
    >
      <div className="mac-hex-full" style={{ color: 'var(--aegis-text)' }}>
        {info.mac}
      </div>
      {(info.vendor || info.ssid || info.name) && (
        <div className="mac-sublabel" style={{ color: 'var(--aegis-muted)' }}>
          {[info.name, info.ssid, info.vendor].filter(Boolean).join(' / ')}
        </div>
      )}
    </div>
  )
}
```

CSS for clickable MACs:

```css
.mac-link {
  cursor: pointer;
  font-family: 'JetBrains Mono', 'Fira Code', monospace;
  font-size: var(--aegis-font-xs);
  transition: color 0.1s;
}
.mac-link:hover {
  color: var(--aegis-clickable-hover);
  text-decoration: underline;
}
.mac-label {
  font-family: inherit;
  font-size: var(--aegis-font-xs);
}
```

This component is used EVERYWHERE a MAC appears:

- Breadcrumbs: <MacAddress mac={entry.id} compact clickable={false} />
- EntityHeader: <MacAddress mac={target.id} />
- CrossProtocolRow: <MacAddress mac={link.wifi_mac} compact clickable onNavigate={onNavigate} />
- BLEClusterRow: <MacAddress mac={m} compact clickable onNavigate={onNavigate} />
- ProbeRotationRow: <MacAddress mac={rot.old_mac} compact clickable onNavigate={onNavigate} />
- CompactAlert: <MacAddress mac={alert.bssid} compact clickable onNavigate={onNavigate} />
- EventCard: <MacAddress mac={event.bssid} compact clickable onNavigate={onNavigate} />
- DeviceRow: <MacAddress mac={device.bssid} compact />

No component ever renders a raw MAC string directly. The MacAddress component
is the single source of truth for how MACs look.


### Filter Functions

The filter functions (filterChainsByMac, etc.) are pure functions -- they take
the global dataset and the target MAC, return only matching records. No store
mutation. Defined in a shared utils file.

```javascript
// utils/investigateFilters.js

export function filterChainsByMac(chainsData, mac) {
  const chains = chainsData?.chains ?? []
  return chains.filter(c =>
    c.target_bssid === mac || c.bssid === mac
  )
}

export function filterLinksByMac(xprotoData, mac) {
  const links = xprotoData?.links ?? []
  const upper = mac.toUpperCase()
  const lower = mac.toLowerCase()
  return links.filter(l =>
    l.wifi_mac === upper || l.wifi_mac === lower ||
    l.ble_mac === upper || l.ble_mac === lower
  )
}

export function filterClustersByMac(bleData, mac) {
  const clusters = bleData?.clusters ?? []
  const upper = mac.toUpperCase()
  const lower = mac.toLowerCase()
  return clusters.filter(c =>
    (c.macs ?? []).some(m => m === upper || m === lower)
  )
}

export function filterRotationsByMac(probeData, mac) {
  const rotations = probeData?.rotations ?? []
  const upper = mac.toUpperCase()
  const lower = mac.toLowerCase()
  return rotations.filter(r =>
    r.old_mac === upper || r.old_mac === lower ||
    r.new_mac === upper || r.new_mac === lower
  )
}
```


### 6.8 IdentityCard

The top card. Who is this device?

```javascript
function IdentityCard({ detail }) {
  return (
    <div className="card identity-card">
      <h3 className="card-title">Identity</h3>
      <div className="identity-grid">
        <Field label="MAC" value={detail.bssid} mono />
        <Field label="Vendor" value={detail.vendor || 'Unknown'} />
        <Field label="SSID" value={detail.ssid || detail.last_ssid || 'Hidden'} />
        <Field label="Security" value={detail.security || 'Open'} />
        <Field label="Channel" value={`${detail.channel} (${bandLabel(detail.channel)})`} />
        <Field label="WiFi Gen" value={detail.wifi6 ? 'WiFi 6' : 'Legacy'} />
      </div>
      <div className="identity-badges">
        {detail.bandit && (
          <BanditBadge type={detail.bandit.type} confidence={detail.bandit.confidence} />
        )}
        <RiskBadge score={detail.risk?.score} />
      </div>
    </div>
  )
}
```


### 6.9 ThreatCard

The second card. Combines attack chains + alerts + deauth. Answers: "Is this
device a threat, and how bad?"

```javascript
function ThreatCard({ chains, alerts, deauth, totalAlertCount }) {
  const hasThreats = chains.length > 0 || alerts.length > 0 ||
    (deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0))

  if (!hasThreats) {
    return (
      <div className="card threat-card quiet">
        <h3 className="card-title">Threat Assessment</h3>
        <p className="empty-state">No threat indicators detected</p>
      </div>
    )
  }

  return (
    <div className="card threat-card">
      <h3 className="card-title">Threat Assessment</h3>

      {/* Attack chains in progress */}
      {chains.length > 0 && (
        <div className="threat-section">
          <h4>Active Attack Chains</h4>
          {chains.map(chain => (
            <ChainProgressBar key={chain.chain_id} chain={chain} />
          ))}
        </div>
      )}

      {/* Recent alerts for this device */}
      {alerts.length > 0 && (
        <div className="threat-section">
          <h4>Recent Alerts ({totalAlertCount} total)</h4>
          {alerts.map(alert => (
            <CompactAlert key={alert.key} alert={alert} />
          ))}
        </div>
      )}

      {/* Deauth activity */}
      {deauth && (deauth.rate_1m > 0 || deauth.rate_5m > 0) && (
        <div className="threat-section">
          <DeauthBars stats={deauth} />
        </div>
      )}
    </div>
  )
}
```


### 6.10 IdentityGraphCard

The third card. Combines cross-protocol + BLE clusters + probe rotations.
Answers: "Is this device hiding behind multiple identities?"

CRITICAL: Every MAC address in this card is a clickable link. Clicking it
pushes that device onto the investigate stack. This is how operators chain
across devices -- they see a cross-protocol link from WiFi MAC to BLE MAC,
click the BLE MAC, and now they're investigating the BLE device with full
context. Back returns them to the WiFi device.

```javascript
function IdentityGraphCard({ links, clusters, rotations, onNavigate }) {
  const hasData = links.length > 0 || clusters.length > 0 || rotations.length > 0

  if (!hasData) {
    return (
      <div className="card identity-graph-card quiet">
        <h3 className="card-title">Identity Graph</h3>
        <p className="empty-state">No multi-identity signals detected</p>
      </div>
    )
  }

  return (
    <div className="card identity-graph-card">
      <h3 className="card-title">Identity Graph</h3>

      {/* Cross-protocol WiFi <-> BLE links */}
      {links.length > 0 && (
        <div className="identity-section">
          <h4>Cross-Protocol Links</h4>
          {links.map((link, i) => (
            <CrossProtocolRow
              key={i}
              link={link}
              onClickMac={(mac) => onNavigate('device', mac)}
            />
          ))}
        </div>
      )}

      {/* BLE cluster membership */}
      {clusters.length > 0 && (
        <div className="identity-section">
          <h4>BLE Clusters</h4>
          {clusters.map((cluster, i) => (
            <BLEClusterRow
              key={i}
              cluster={cluster}
              onClickMac={(mac) => onNavigate('device', mac)}
            />
          ))}
        </div>
      )}

      {/* Probe rotation detections */}
      {rotations.length > 0 && (
        <div className="identity-section">
          <h4>MAC Rotations</h4>
          {rotations.map((rot, i) => (
            <ProbeRotationRow
              key={i}
              rotation={rot}
              onClickMac={(mac) => onNavigate('device', mac)}
            />
          ))}
        </div>
      )}
    </div>
  )
}
```

The onNavigate prop is threaded from InvestigateView through OverviewPane
into every card that displays a clickable MAC. The same pattern applies to
ThreatCard -- clicking a device MAC in an alert pushes that device onto
the stack.

Navigation pattern for a multi-device investigation:

```
1. Operator sees alert: "EVIL_TWIN_DETECTED for AA:BB:CC"
2. Clicks alert -> enters Investigate for AA:BB:CC
3. IdentityGraphCard shows: "WiFi AA:BB:CC <--87%--> BLE 11:22:33"
4. Clicks 11:22:33 -> pushes onto stack, now investigating BLE device
5. ThreatCard shows: "EVIL_TWIN chain involves AA:BB:CC and DD:EE:FF"
6. Clicks DD:EE:FF -> pushes onto stack, now investigating the victim AP
7. Breadcrumb: "Monitor / AA:BB:CC / 11:22:33 / DD:EE:FF"
8. Clicks AA:BB:CC in breadcrumb -> jumps back to step 2
```

This is fast because all data is already in the stores from SSE. Pushing a
new entity onto the stack triggers a device detail fetch via selectDevice(),
which takes ~50ms. The overview cards filter from global store data with
pure functions -- no additional API calls needed.
```


### 6.11 SignalCard

The bottom card. RF at a glance + the Hunt button.

```javascript
function SignalCard({ detail, onHunt }) {
  const signals = detail.signal_history ?? []
  const latestRssi = signals.length > 0 ? signals[signals.length - 1] : null

  return (
    <div className="card signal-card">
      <div className="signal-card-header">
        <h3 className="card-title">Signal</h3>
        <button className="hunt-button" onClick={onHunt}>
          Hunt This Device
        </button>
      </div>
      <div className="signal-card-body">
        <SignalSparkline data={signals} />
        <div className="signal-stats">
          <Stat label="RSSI" value={latestRssi != null ? `${latestRssi} dBm` : '--'} />
          <Stat label="Zone" value={zoneLabel(latestRssi)} />
          <Stat label="Channel" value={detail.channel ?? '--'} />
          <Stat label="Band" value={bandLabel(detail.channel)} />
        </div>
      </div>
    </div>
  )
}
```


### 6.8 HuntView

Replaces HuntOverlay. Same functionality, cleaner structure.

```javascript
function HuntView() {
  const goBack = useUIStore(s => s.goBack)
  const hunt = useHuntStore()

  return (
    <div className="hunt-view">
      <div className="hunt-header">
        <button onClick={goBack} className="back-button">Back</button>
        <TargetHeader mac={hunt.targetMac} />
        <HuntActions
          isActive={hunt.isActive}
          onStart={hunt.start}
          onStop={hunt.stop}
        />
      </div>
      <div className="hunt-body">
        <div className="hunt-primary">
          <BearingDisplay
            angle={hunt.bearingAngle}
            locked={hunt.bearingLock}
          />
        </div>
        <div className="hunt-secondary">
          <RSSIChart history={hunt.rssiHistory} />
          <ZoneIndicator telemetry={hunt.telemetry} />
          <ChannelControl
            channel={hunt.targetChannel}
            onChange={hunt.setTarget}
          />
          <BtrpaPanel />
        </div>
      </div>
      <GeigerAudio
        enabled={hunt.audioOn}
        rssi={hunt.telemetry.rssi_filtered}
      />
    </div>
  )
}
```

Layout: BearingDisplay takes 60% width (the primary visual). Secondary panel
on the right has RSSI chart, zone, channel, and BTRPA stacked vertically.


### 6.9 SettingsDrawer

Replaces SystemTray entirely. Slides in from the right edge. Not a mode -- an
overlay. 400px wide.

```javascript
function SettingsDrawer() {
  const tab = useUIStore(s => s.settingsTab)
  const setTab = useUIStore(s => s.openSettings)
  const close = useUIStore(s => s.closeSettings)

  const TABS = [
    { id: 'hardware', label: 'Hardware' },
    { id: 'rules', label: 'Rules' },
    { id: 'thresholds', label: 'Thresholds' },
    { id: 'services', label: 'Services' },
    { id: 'discovery', label: 'Discovery' },
    { id: 'debug', label: 'Debug' },
  ]

  return (
    <div className="settings-overlay">
      <div className="settings-backdrop" onClick={close} />
      <div className="settings-drawer">
        <div className="settings-header">
          <h2>Settings</h2>
          <button onClick={close}>Close</button>
        </div>
        <div className="settings-tabs">
          {TABS.map(t => (
            <button
              key={t.id}
              className={tab === t.id ? 'active' : ''}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="settings-content">
          {tab === 'hardware' && <HardwareSettings />}
          {tab === 'rules' && <RulesSettings />}
          {tab === 'thresholds' && <ThresholdSettings />}
          {tab === 'services' && <ServiceHealth />}
          {tab === 'discovery' && <DiscoverySettings />}
          {tab === 'debug' && <DebugPanel />}
        </div>
      </div>
    </div>
  )
}
```

6 tabs instead of 14. Clean separation: settings are things you configure,
not things you look at during an investigation.


### 6.10 CommandPalette

The existing omni-search is good. Extend it to be a full command palette.

```javascript
function CommandPalette() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState([])
  const [open, setOpen] = useState(false)

  // Result types:
  // { type: 'device', id, label, sublabel }
  // { type: 'alert', id, label, sublabel }
  // { type: 'note', id, label, sublabel }
  // { type: 'action', id, label, handler }

  const ACTIONS = [
    { id: 'settings-hardware', label: 'Open Hardware Settings', handler: () => openSettings('hardware') },
    { id: 'settings-rules', label: 'Open Rules', handler: () => openSettings('rules') },
    { id: 'export', label: 'Export Report', handler: () => ... },
    { id: 'mission-save', label: 'Save Mission', handler: () => ... },
    { id: 'mission-load', label: 'Load Mission', handler: () => ... },
    { id: 'baseline', label: 'Capture Baseline', handler: () => ... },
    { id: 'monitor', label: 'Go to Monitor', handler: () => enterMonitor() },
  ]

  // Search logic: match query against devices, alerts, notes, and actions.
  // Devices: match on BSSID, SSID, vendor name.
  // Alerts: match on anomaly_type, details.
  // Notes: match on text content.
  // Actions: match on label.

  return (...)
}
```

This is how features like Export, Mission, and Baseline remain accessible
without buttons in the status bar. Power users type "export" and hit Enter.


### 6.11 AlertTicker

A single-line bar at the bottom of the screen. Always visible regardless of mode.
Shows the most recent critical/high alert as a scrolling ticker. Clicking it
enters Investigate for that alert.

```javascript
function AlertTicker() {
  const latest = useEventStore(s => {
    const alerts = s.alerts.filter(a =>
      a.severity === 'CRITICAL' || a.severity === 'HIGH'
    )
    return alerts.length > 0 ? alerts[alerts.length - 1] : null
  })
  const enterInvestigate = useUIStore(s => s.enterInvestigate)

  if (!latest) return <div className="alert-ticker empty" />

  return (
    <div
      className={`alert-ticker ${latest.severity.toLowerCase()}`}
      onClick={() => enterInvestigate('alert', latest.key)}
    >
      <span className="ticker-severity">{latest.severity}</span>
      <span className="ticker-type">{latest.anomaly_type}</span>
      <span className="ticker-detail">{latest.details}</span>
      <span className="ticker-time">{formatTime(latest.timestamp)}</span>
    </div>
  )
}
```


### 6.12 useKeyboard Hook

Centralized keyboard shortcut registry. Replaces scattered event listeners.

```javascript
function useKeyboard() {
  const mode = useUIStore(s => s.mode)
  const enterMonitor = useUIStore(s => s.enterMonitor)
  const goBack = useUIStore(s => s.goBack)
  const settingsOpen = useUIStore(s => s.settingsOpen)
  const closeSettings = useUIStore(s => s.closeSettings)

  useEffect(() => {
    function handleKey(e) {
      // Never intercept when user is typing in an input
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') {
        if (e.key === 'Escape') e.target.blur()
        return
      }

      const ctrl = e.ctrlKey || e.metaKey

      // Global shortcuts
      if (ctrl && e.key === 'k') { e.preventDefault(); focusSearch() }
      if (e.key === 'Escape') {
        if (settingsOpen) { closeSettings(); return }
        if (mode !== 'monitor') { goBack(); return }
      }

      // Mode shortcuts (only when not in input)
      if (e.key === '1') enterMonitor()
      if (e.key === '2' && mode === 'monitor') { /* no-op, need a target */ }
      if (e.key === '3' && mode === 'investigate') {
        /* enter hunt for current target */
      }
    }

    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [mode, settingsOpen])
}
```


## 7. Mode Transitions

```
                    click device or alert
  MONITOR  -------------------------------->  INVESTIGATE
     ^                                            |
     |           Escape / Back button             |
     <--------------------------------------------+
                                                  |
                                    click Hunt    |
                                                  v
                                              HUNT
                                                  |
                                   Escape / Stop  |
                                                  v
                                    return to INVESTIGATE
                                    (or MONITOR if no target)
```

Transitions are instant. No loading screens. All data is already in stores from
SSE. The mode just changes which components render.


## 8. Migration Plan

### Phase 1: Foundation (do first)
1. Create uiStore.js and huntStore.js
2. Create useKeyboard.js hook
3. Create AlertTicker component
4. Create bare ModeRouter in App.jsx (render current UI in monitor mode)
5. All tests pass. Commit.

### Phase 2: Monitor Mode
1. Create MonitorView wrapping existing DeviceList + AlertTimeline
2. Move DevicePanel content into Monitor/DeviceList
3. Move Timeline content into Monitor/AlertTimeline
4. Simplify App.jsx -- remove overlay booleans, use uiStore
5. All tests pass. Commit.

### Phase 3: Investigate Mode
1. Create InvestigateView with tab structure
2. Move DeviceDetail content into ProfileTab
3. Move CrossProtocolPanel into CrossProtocolTab
4. Move AttackChainPanel into ChainsTab
5. Move ProbeIntelPanel into ProbeIntelTab
6. Move BLEClusterPanel into BLEClusterTab
7. Create SignalTab from signal chart components
8. Create RelatedAlertsTab
9. Wire device click / alert click to enter Investigate
10. All tests pass. Commit.

### Phase 4: Hunt Mode
1. Create HuntView from HuntOverlay content
2. Extract hunt state into huntStore
3. Move BtrpaControls into Hunt/BtrpaPanel
4. Wire "Hunt" action from Investigate to enter Hunt mode
5. Delete old HuntOverlay
6. All tests pass. Commit.

### Phase 5: Settings + StatusBar
1. Create SettingsDrawer with 6 tabs
2. Move HardwarePanel, RulesEngine, ThresholdsPanel, ServiceHealth,
   DiscoveryScan, DebugPanel into Settings/
3. Create StatusBar replacing CommandBar
4. Create CommandPalette extending existing search
5. Delete CommandBar
6. Delete SystemTray and all 14 tab components
7. All tests pass. Commit.

### Phase 6: Cleanup
1. Delete all files that are no longer imported
2. Run tree-shaking to verify no dead imports
3. Delete overlay components that were replaced:
   - PostureDashboard (now PostureSummary inline)
   - DisconnectStatsPanel (now in ProfileTab)
   - OuiStatsPanel (now in Settings)
   - AssetInventoryPanel (now the device list IS the inventory)
   - ChannelStatePanel (now in Settings > Discovery)
   - MonitoredNetworksPanel (now in Settings > Discovery)
4. Run ruff + ESLint. Zero warnings.
5. Full test suite green.
6. Rebuild frontend.


## 9. CSS Architecture

Currently: Tailwind utility classes inline.
Keep: Tailwind utility classes for spacing, flex, grid.
Add: CSS custom properties for all theme colors (already partially done via
--aegis-* variables).

Layout is CSS grid, not flexbox nesting:

```css
/* Monitor mode layout */
.monitor-view {
  display: grid;
  grid-template-rows: 1fr auto;
  height: 100%;
}

.monitor-main {
  display: grid;
  grid-template-columns: 55fr 45fr;
  gap: 1px;
  min-height: 0;
}

.monitor-bottom {
  display: grid;
  grid-template-columns: 1fr 1fr 1fr;
  gap: 1px;
  max-height: 240px;
  overflow: hidden;
  transition: max-height 0.2s;
}

.monitor-bottom.collapsed {
  max-height: 0;
}

/* Investigate mode layout */
.investigate-view {
  display: grid;
  grid-template-rows: auto auto 1fr;
  height: 100%;
}

/* Hunt mode layout */
.hunt-view {
  display: grid;
  grid-template-rows: auto 1fr;
  height: 100%;
}

.hunt-body {
  display: grid;
  grid-template-columns: 3fr 2fr;
  gap: 16px;
  padding: 16px;
}
```


## 10. Theme System: Dark + Light

Dark is default. Light is available via Settings or Cmd+K "toggle theme".

### 10.1 Design Tokens

The existing CSS custom property system (--aegis-*) is the right approach.
Every color in the UI references a token. Theme switching sets data-theme
on the root element. No component ever uses a hardcoded color.

Current tokens are already well-structured. Additions needed for v2:

```css
:root {
  /* Existing tokens (dark default) */
  --aegis-bg: #0b0b12;
  --aegis-bg2: #131320;
  --aegis-bg3: #1c1c2e;
  --aegis-border: #2e2e42;
  --aegis-text: #e4e4ec;
  --aegis-muted: #8888a0;
  --aegis-accent: #6366f1;
  --aegis-accent-text: #818cf8;
  --aegis-accent-bg: #4f46e5;
  --aegis-danger: #ef4444;
  --aegis-warning: #f59e0b;
  --aegis-success: #10b981;
  --aegis-info: #3b82f6;
  --aegis-purple: #8b5cf6;
  --aegis-cyan: #06b6d4;

  /* NEW: Card surfaces (for investigate cards) */
  --aegis-card: #16162a;
  --aegis-card-hover: #1e1e36;

  /* NEW: Interactive element states */
  --aegis-clickable: var(--aegis-accent-text);
  --aegis-clickable-hover: #a5b4fc;

  /* NEW: Breadcrumb colors */
  --aegis-breadcrumb: var(--aegis-muted);
  --aegis-breadcrumb-current: var(--aegis-text);
  --aegis-breadcrumb-sep: var(--aegis-border);

  /* NEW: Alert ticker backgrounds */
  --aegis-ticker-critical: #1a0505;
  --aegis-ticker-high: #1a0d02;

  /* NEW: Tab active indicator */
  --aegis-tab-active: var(--aegis-accent);
  --aegis-tab-inactive: transparent;
  --aegis-tab-text: var(--aegis-muted);
  --aegis-tab-text-active: var(--aegis-text);
}

[data-theme="light"] {
  /* Existing light overrides */
  --aegis-bg: #f8f9fa;
  --aegis-bg2: #ffffff;
  --aegis-bg3: #f0f0f5;
  --aegis-border: #d0d0da;
  --aegis-text: #1a1a2e;
  --aegis-muted: #606070;
  --aegis-accent-text: #4f46e5;
  --aegis-accent-bg: #4338ca;

  /* NEW: Light mode card surfaces */
  --aegis-card: #ffffff;
  --aegis-card-hover: #f5f5ff;
  --aegis-clickable: #4f46e5;
  --aegis-clickable-hover: #3730a3;
  --aegis-breadcrumb: #909090;
  --aegis-breadcrumb-current: #1a1a2e;
  --aegis-breadcrumb-sep: #d0d0da;
  --aegis-ticker-critical: #fef2f2;
  --aegis-ticker-high: #fffbeb;
  --aegis-tab-active: #4f46e5;
}
```

### 10.2 Rules for Theme Compliance

1. NEVER use a hex color directly in JSX style props. Use var(--aegis-*).
   Bad:  style={{ color: '#ef4444' }}
   Good: style={{ color: 'var(--aegis-danger)' }}

2. NEVER use Tailwind color classes (text-red-500, bg-slate-800).
   These don't respond to theme switching. Use aegis tokens via style prop.
   Exception: Tailwind layout utilities (flex, grid, p-*, m-*, gap-*) are fine.

3. Opacity variants use CSS color-mix or append alpha to the token:
   style={{ background: `color-mix(in srgb, var(--aegis-accent) 20%, transparent)` }}
   Or for wider compat: use a dedicated token (--aegis-accent-10, etc.)

4. SVG strokes and fills use currentColor or var(--aegis-*) tokens.

5. Charts and sparklines read theme tokens at render time. No cached colors.

6. The theme toggle is in Settings (not the status bar). Keyboard shortcut
   is available via command palette: "toggle theme" or "dark mode" / "light mode".

### 10.3 Contrast Requirements (WCAG AA)

All text must meet 4.5:1 contrast ratio against its background. The existing
dark theme tokens were designed for this. The light theme tokens need careful
attention for the muted text color (#606070 on #f8f9fa = 5.74:1, passes).

Interactive elements (clickable MACs, breadcrumbs, tab labels) must be
visually distinct from static text. In dark mode: accent-text (#818cf8) on
bg3 (#1c1c2e) = 6.2:1. In light mode: accent-text (#4f46e5) on bg3
(#f0f0f5) = 6.1:1. Both pass.

Severity colors (danger, warning) on card backgrounds must also pass.
danger (#ef4444) on card (#16162a) dark = 5.8:1. Passes.
danger (#ef4444) on card (#ffffff) light = 4.0:1. Needs adjustment --
use #dc2626 in light mode (already done in risk-critical).


## 11. Backend Changes Required

NONE for Phase 1-4. The backend API surface does not change. All endpoints
remain the same. The frontend just reorganizes how it presents the data.

The only backend change worth making (Phase 5+):

1. Combine /api/cross_protocol, /api/attack_chains, /api/probe_intel,
   /api/ble_clusters into a single /api/investigate/{bssid} endpoint that
   returns all investigation context for a device in one request. This reduces
   the number of SSE event types and simplifies the data flow.

   But this is OPTIONAL and can be done later. The current SSE stream already
   pushes all this data. The frontend just needs to filter it by the
   investigated entity.


## 11. What We Are NOT Changing

- Zustand as state management library (it works, it is simple)
- SSE for real-time data (it works, it is simple)
- Vite as build tool
- TailwindCSS for utility styles
- React 18 (no upgrade needed)
- Backend API surface (no breaking changes)
- SetupWizard flow (it works independently)
- Detection engine, handler pipeline, correlation engine (backend is solid)
- apiFetch utility (good retry/timeout logic)


## 12. SVG Icons

All icons are inline SVGs. No icon font, no PNG sprites, no external library
beyond what is already imported (lucide-react). New icons for mode switching:

```
Monitor icon:  eye symbol (passive observation)
Investigate icon:  magnifying glass (deep analysis)
Hunt icon:  crosshair (physical tracking)
Settings icon:  gear (configuration)
Back icon:  left arrow (return to previous mode)
```

These are simple SVG paths, not imported from a library. Defined once in
shared/Icons.jsx, exported as named components.


## 14. Risk Assessment

HIGH RISK: Phase 3 (Investigate) is the biggest change. The overview pane
combines data from 5 different store slices into 4 cards, with cross-entity
navigation via a stack. Mitigate by: (a) reusing existing sub-components
(ChainCard, LinkRow, ClusterRow, RotationRow, DeauthStats) with only a
wrapper change, (b) keeping filter functions pure and testable,
(c) building the stack navigation and breadcrumbs first in isolation before
wiring them to the cards.

MEDIUM RISK: Phase 5 (delete SystemTray + CommandBar) removes the most code.
Mitigate by doing it last, after all replacement components are proven.

LOW RISK: Phases 1, 2, 4 are additive (new code alongside old) or simple
moves. Theme tokens are additive (new tokens, existing ones unchanged).


## 15. Success Criteria

1. A new user can understand the UI in 30 seconds without documentation.
2. An experienced operator can reach any feature in 2 actions or fewer.
3. The top bar has 5 or fewer interactive elements.
4. No feature is more than 2 clicks from the monitor view.
5. Total component count drops from 86 to ~50.
6. Zero dead code -- every file is imported, every function is called.
7. All 2679 tests pass after migration.
8. An operator can chain across 4+ related devices without losing context.
9. Every MAC address in the investigate view is clickable.
10. Both dark and light themes pass WCAG AA contrast requirements.
11. Theme switching is instant (no flash, no reload).
