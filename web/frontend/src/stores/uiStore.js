import { create } from 'zustand'
import { firstMac } from '../utils/formatTime'

export const MODES = Object.freeze({
  MONITOR: 'monitor',
  INVESTIGATE: 'investigate',
  HUNT: 'hunt',
  DASHBOARD: 'dashboard',
  SYSTEM: 'system',
})

export const DASHBOARD_TABS = Object.freeze({
  EVENTS: 'events',
  INVESTIGATIONS: 'investigations',
  ANALYTICS: 'analytics',
  MAP: 'map',
  MESH: 'mesh',
})

// Persist time prefs in localStorage
function loadTimePrefs() {
  try {
    const raw = localStorage.getItem('aegis-time-prefs')
    if (raw) return JSON.parse(raw)
  } catch {}
  return { timezone: 'local', hour12: false, showUTC: false }
}

export const useUIStore = create((set, get) => ({
  // Mode
  mode: MODES.MONITOR,

  // Investigate navigation stack
  // Each entry: { type: 'device'|'alert', id: string, tab: string, scrollY: number }
  investigateStack: [],
  investigateTab: 'overview',

  // Dashboard
  dashboardTab: DASHBOARD_TABS.EVENTS,

  // Event drawer (slide-out in Monitor mode)
  eventDrawerOpen: false,

  // Settings tab (used by Dashboard > System)
  settingsTab: 'hardware',

  // Setup wizard
  setupWizardOpen: false,

  // Overlay panels (accessible via CommandPalette actions)
  baselineOpen: false,
  exportOpen: false,
  missionOpen: false,

  // Side panels (available on every page)
  notesPanelOpen: false,
  agentPanelOpen: false,

  // Time display preferences
  timePrefs: loadTimePrefs(),

  // Computed: current investigate target (top of stack)
  getCurrentTarget: () => {
    const stack = get().investigateStack
    return stack.length > 0 ? stack[stack.length - 1] : null
  },

  // Enter monitor mode. Clears the investigate stack.
  enterMonitor: () => set({
    mode: MODES.MONITOR,
    investigateStack: [],
    investigateTab: 'overview',
  }),

  // Save the current scroll position into the top stack entry.
  saveScrollPosition: (scrollY) => set(s => {
    const stack = [...s.investigateStack]
    if (stack.length > 0) {
      stack[stack.length - 1].scrollY = scrollY
    }
    return { investigateStack: stack }
  }),

  // Push a new entity onto the investigate stack.
  enterInvestigate: (targetType, rawId, tab) => set(s => {
    // Sanitize compound MACs like "AA:BB:CC + 11:22:33"
    const targetId = targetType === 'device' ? firstMac(rawId) : rawId
    const stack = [...s.investigateStack]

    // Don't push duplicates
    const top = stack[stack.length - 1]
    if (top && top.type === targetType && top.id === targetId) {
      return {
        mode: MODES.INVESTIGATE,
        investigateTab: tab || 'overview',
      }
    }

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
    return {
      investigateStack: stack,
      investigateTab: restored.tab || 'overview',
    }
  }),

  // Jump to a specific entry in the stack (for breadcrumb clicks).
  jumpTo: (index) => set(s => {
    if (index < 0 || index >= s.investigateStack.length) return {}
    const stack = s.investigateStack.slice(0, index + 1)
    const target = stack[stack.length - 1]
    return {
      investigateStack: stack,
      investigateTab: target.tab || 'overview',
    }
  }),

  enterHunt: (_mac) => set({
    mode: MODES.HUNT,
  }),

  exitHunt: () => set(s => ({
    mode: s.investigateStack.length > 0 ? MODES.INVESTIGATE : MODES.MONITOR,
  })),

  // Dashboard
  enterDashboard: (tab) => set({
    mode: MODES.DASHBOARD,
    dashboardTab: tab || DASHBOARD_TABS.EVENTS,
  }),

  setDashboardTab: (tab) => set({ dashboardTab: tab }),

  // Event drawer
  toggleEventDrawer: () => set(s => ({ eventDrawerOpen: !s.eventDrawerOpen })),
  setEventDrawerOpen: (v) => set({ eventDrawerOpen: v }),

  // System panel
  enterSystem: (tab) => set({
    mode: MODES.SYSTEM,
    settingsTab: tab || 'hardware',
  }),

  // Settings (alias for enterSystem)
  openSettings: (tab) => set({
    mode: MODES.SYSTEM,
    settingsTab: tab || 'hardware',
  }),

  setSettingsTab: (tab) => set({ settingsTab: tab }),

  setInvestigateTab: (tab) => set(s => {
    const stack = [...s.investigateStack]
    if (stack.length > 0) {
      stack[stack.length - 1].tab = tab
    }
    return { investigateTab: tab, investigateStack: stack }
  }),

  setSetupWizardOpen: (v) => set({ setupWizardOpen: v }),

  // Overlay toggles
  setBaselineOpen: (v) => set({ baselineOpen: v }),
  setExportOpen: (v) => set({ exportOpen: v }),
  setMissionOpen: (v) => set({ missionOpen: v }),

  // Side panel toggles
  toggleNotesPanel: () => set(s => ({ notesPanelOpen: !s.notesPanelOpen, agentPanelOpen: false })),
  toggleAgentPanel: () => set(s => ({ agentPanelOpen: !s.agentPanelOpen, notesPanelOpen: false })),
  setNotesPanelOpen: (v) => set({ notesPanelOpen: v }),
  setAgentPanelOpen: (v) => set({ agentPanelOpen: v }),

  // Time preferences
  setTimePrefs: (patch) => set(s => {
    const next = { ...s.timePrefs, ...patch }
    try { localStorage.setItem('aegis-time-prefs', JSON.stringify(next)) } catch {}
    return { timePrefs: next }
  }),
}))
