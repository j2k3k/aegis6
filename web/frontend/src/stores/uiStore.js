import { create } from 'zustand'

export const MODES = Object.freeze({
  MONITOR: 'monitor',
  INVESTIGATE: 'investigate',
  HUNT: 'hunt',
})

export const useUIStore = create((set, get) => ({
  // Mode
  mode: MODES.MONITOR,

  // Investigate navigation stack
  // Each entry: { type: 'device'|'alert', id: string, tab: string, scrollY: number }
  investigateStack: [],
  investigateTab: 'overview',

  // Settings drawer
  settingsOpen: false,
  settingsTab: 'hardware',

  // Setup wizard
  setupWizardOpen: false,

  // Overlay panels (accessible via CommandPalette actions)
  baselineOpen: false,
  exportOpen: false,
  missionOpen: false,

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
  // Called by InvestigateView before navigating away.
  saveScrollPosition: (scrollY) => set(s => {
    const stack = [...s.investigateStack]
    if (stack.length > 0) {
      stack[stack.length - 1].scrollY = scrollY
    }
    return { investigateStack: stack }
  }),

  // Push a new entity onto the investigate stack.
  enterInvestigate: (targetType, targetId, tab) => set(s => {
    const stack = [...s.investigateStack]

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

  // mac param is unused here (huntStore owns the target MAC) but kept in the
  // signature so call sites read naturally: enterHunt(mac).
  enterHunt: (_mac) => set({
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

  setSetupWizardOpen: (v) => set({ setupWizardOpen: v }),

  // Overlay toggles
  setBaselineOpen: (v) => set({ baselineOpen: v }),
  setExportOpen: (v) => set({ exportOpen: v }),
  setMissionOpen: (v) => set({ missionOpen: v }),
}))
