import { create } from 'zustand'
import { firstMac } from '../utils/formatTime'

export const MODES = Object.freeze({
  MONITOR: 'monitor',
  INVESTIGATE: 'investigate',
  HUNT: 'hunt',
  DASHBOARD: 'dashboard',
})

export const DASHBOARD_TABS = Object.freeze({
  EVENTS: 'events',
  INVESTIGATIONS: 'investigations',
  ANALYTICS: 'analytics',
  MAP: 'map',
  MESH: 'mesh',
  HEALTH: 'health',
  INVENTORY: 'inventory',
  SYSTEM: 'system',
})

// Persist time prefs in localStorage
/**
 * Load time preferences from localStorage.
 * @returns {{timezone: string, hour12: boolean, showUTC: boolean}} Time preference settings.
 */
function loadTimePrefs() {
  try {
    const raw = localStorage.getItem('aegis-time-prefs')
    if (raw) return JSON.parse(raw)
  } catch (err) { if (import.meta.env.DEV) console.warn('[uiStore] Failed to load time prefs:', err) }
  return { timezone: 'local', hour12: false, showUTC: false }
}

/**
 * @typedef {Object} StackEntry
 * @property {'device'|'alert'} type - Entity type.
 * @property {string} id - Entity ID.
 * @property {string} [tab] - Active tab name.
 * @property {number} [scrollY] - Scroll position.
 */

/**
 * @typedef {Object} UIState
 * @property {string} mode - Current app mode (MODES enum).
 * @property {StackEntry[]} investigateStack - Navigation stack for investigate mode.
 * @property {string} investigateTab - Current tab in investigate view.
 * @property {string} dashboardTab - Current dashboard tab (DASHBOARD_TABS enum).
 * @property {boolean} eventDrawerOpen - Event drawer visibility.
 * @property {string} settingsTab - Current settings tab.
 * @property {boolean} setupWizardOpen - Setup wizard visibility.
 * @property {boolean} baselineOpen - Baseline overlay visibility.
 * @property {boolean} exportOpen - Export overlay visibility.
 * @property {boolean} missionOpen - Mission overlay visibility.
 * @property {boolean} notesPanelOpen - Notes side panel visibility.
 * @property {boolean} agentPanelOpen - Agent side panel visibility.
 * @property {{timezone: string, hour12: boolean, showUTC: boolean}} timePrefs - Time display settings.
 */

export const useUIStore = create((set, get) => ({
  // Mode
  mode: MODES.MONITOR,

  // Investigate navigation stack
  // Each entry: { type: 'device'|'alert', id: string, tab: string, scrollY: number }
  investigateStack: [],
  investigateTab: 'overview',

  // Mode to return to when investigate stack empties (set by enterInvestigate)
  investigateReturnMode: MODES.MONITOR,
  investigateReturnDashboardTab: DASHBOARD_TABS.EVENTS,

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

  /**
   * Get current investigate target (top of stack).
   * @returns {StackEntry|null} Top stack entry or null if stack is empty.
   */
  getCurrentTarget: () => {
    const stack = get().investigateStack
    return stack.length > 0 ? stack[stack.length - 1] : null
  },

  /**
   * Enter monitor mode and clear investigate stack.
   * @returns {void}
   */
  enterMonitor: () => set({
    mode: MODES.MONITOR,
    investigateStack: [],
    investigateTab: 'overview',
  }),

  /**
   * Save scroll position to the top stack entry.
   * @param {number} scrollY - Scroll offset.
   * @returns {void}
   */
  saveScrollPosition: (scrollY) => set(s => {
    const stack = [...s.investigateStack]
    if (stack.length > 0) {
      stack[stack.length - 1].scrollY = scrollY
    }
    return { investigateStack: stack }
  }),

  /**
   * Push a new entity onto the investigate stack.
   * @param {'device'|'alert'} targetType - Entity type.
   * @param {string} rawId - Entity ID (sanitized if device MAC).
   * @param {string} [tab] - Initial tab name.
   * @returns {void}
   */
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

    // Remember where we came from (only on first push, not subsequent drilldowns)
    const returnState = stack.length === 0
      ? { investigateReturnMode: s.mode, investigateReturnDashboardTab: s.dashboardTab }
      : {}

    stack.push({ type: targetType, id: targetId, tab: tab || 'overview', scrollY: 0 })
    return {
      mode: MODES.INVESTIGATE,
      investigateStack: stack,
      investigateTab: tab || 'overview',
      ...returnState,
    }
  }),

  /**
   * Pop the investigate stack; if empty, return to monitor mode.
   * @returns {void}
   */
  goBack: () => set(s => {
    const stack = [...s.investigateStack]
    stack.pop()
    if (stack.length === 0) {
      // Return to the mode we came from (Dashboard, Monitor, etc.)
      const returnMode = s.investigateReturnMode || MODES.MONITOR
      return {
        mode: returnMode,
        investigateStack: [],
        investigateTab: 'overview',
        ...(returnMode === MODES.DASHBOARD ? { dashboardTab: s.investigateReturnDashboardTab } : {}),
      }
    }
    const restored = stack[stack.length - 1]
    return {
      investigateStack: stack,
      investigateTab: restored.tab || 'overview',
    }
  }),

  /**
   * Jump to a specific stack index (for breadcrumb navigation).
   * @param {number} index - Stack entry index.
   * @returns {void}
   */
  jumpTo: (index) => set(s => {
    if (index < 0 || index >= s.investigateStack.length) return {}
    const stack = s.investigateStack.slice(0, index + 1)
    const target = stack[stack.length - 1]
    return {
      investigateStack: stack,
      investigateTab: target.tab || 'overview',
    }
  }),

  /**
   * Enter hunt mode for a target MAC.
   * @param {string} _mac - Target MAC address.
   * @returns {void}
   */
  enterHunt: (_mac) => set({
    mode: MODES.HUNT,
  }),

  /**
   * Exit hunt mode; return to investigate or monitor based on stack state.
   * @returns {void}
   */
  exitHunt: () => set(s => ({
    mode: s.investigateStack.length > 0 ? MODES.INVESTIGATE : MODES.MONITOR,
  })),

  /**
   * Enter dashboard mode at an optional tab.
   * @param {string} [tab] - Dashboard tab (DASHBOARD_TABS enum).
   * @returns {void}
   */
  enterDashboard: (tab) => set({
    mode: MODES.DASHBOARD,
    dashboardTab: tab || DASHBOARD_TABS.EVENTS,
  }),

  /**
   * Set the current dashboard tab.
   * @param {string} tab - Dashboard tab (DASHBOARD_TABS enum).
   * @returns {void}
   */
  setDashboardTab: (tab) => set({ dashboardTab: tab }),

  /**
   * Toggle event drawer visibility.
   * @returns {void}
   */
  toggleEventDrawer: () => set(s => ({ eventDrawerOpen: !s.eventDrawerOpen })),

  /**
   * Set event drawer visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setEventDrawerOpen: (v) => set({ eventDrawerOpen: v }),

  /**
   * Enter system settings (Dashboard > System).
   * @param {string} [tab] - Settings tab.
   * @returns {void}
   */
  enterSystem: (tab) => set({
    mode: MODES.DASHBOARD,
    dashboardTab: DASHBOARD_TABS.SYSTEM,
    settingsTab: tab || 'hardware',
  }),

  /**
   * Open settings panel (alias for enterSystem).
   * @param {string} [tab] - Settings tab.
   * @returns {void}
   */
  openSettings: (tab) => set({
    mode: MODES.DASHBOARD,
    dashboardTab: DASHBOARD_TABS.SYSTEM,
    settingsTab: tab || 'hardware',
  }),

  /**
   * Set the current settings tab.
   * @param {string} tab - Settings tab name.
   * @returns {void}
   */
  setSettingsTab: (tab) => set({ settingsTab: tab }),

  /**
   * Set the current investigate tab and save to stack.
   * @param {string} tab - Tab name.
   * @returns {void}
   */
  setInvestigateTab: (tab) => set(s => {
    const stack = [...s.investigateStack]
    if (stack.length > 0) {
      stack[stack.length - 1].tab = tab
    }
    return { investigateTab: tab, investigateStack: stack }
  }),

  /**
   * Set setup wizard visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setSetupWizardOpen: (v) => set({ setupWizardOpen: v }),

  /**
   * Set baseline overlay visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setBaselineOpen: (v) => set({ baselineOpen: v }),

  /**
   * Set export overlay visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setExportOpen: (v) => set({ exportOpen: v }),

  /**
   * Set mission overlay visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setMissionOpen: (v) => set({ missionOpen: v }),

  /**
   * Toggle notes side panel (closes agent panel).
   * @returns {void}
   */
  toggleNotesPanel: () => set(s => ({ notesPanelOpen: !s.notesPanelOpen, agentPanelOpen: false })),

  /**
   * Toggle agent side panel (closes notes panel).
   * @returns {void}
   */
  toggleAgentPanel: () => set(s => ({ agentPanelOpen: !s.agentPanelOpen, notesPanelOpen: false })),

  /**
   * Set notes panel visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setNotesPanelOpen: (v) => set({ notesPanelOpen: v }),

  /**
   * Set agent panel visibility.
   * @param {boolean} v - Open state.
   * @returns {void}
   */
  setAgentPanelOpen: (v) => set({ agentPanelOpen: v }),

  /**
   * Update time preferences and persist to localStorage.
   * @param {{timezone?: string, hour12?: boolean, showUTC?: boolean}} patch - Partial time prefs.
   * @returns {void}
   */
  setTimePrefs: (patch) => set(s => {
    const next = { ...s.timePrefs, ...patch }
    try { localStorage.setItem('aegis-time-prefs', JSON.stringify(next)) } catch { /* private browsing */ }
    return { timePrefs: next }
  }),
}))
