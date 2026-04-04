import { describe, it, expect, beforeEach, vi } from 'vitest'
import { useUIStore, MODES, DASHBOARD_TABS } from '../stores/uiStore'

describe('uiStore', () => {
  beforeEach(() => {
    useUIStore.setState({
      mode: MODES.MONITOR,
      investigateStack: [],
      investigateTab: 'overview',
      dashboardTab: DASHBOARD_TABS.EVENTS,
      eventDrawerOpen: false,
      settingsTab: 'hardware',
      setupWizardOpen: false,
      baselineOpen: false,
      exportOpen: false,
      missionOpen: false,
      notesPanelOpen: false,
      agentPanelOpen: false,
      timePrefs: { timezone: 'local', hour12: false, showUTC: false },
    })
  })

  describe('enterMonitor', () => {
    it('sets mode to monitor and clears investigate stack', () => {
      useUIStore.setState({ mode: MODES.INVESTIGATE, investigateStack: [{ type: 'device', id: 'test' }] })
      useUIStore.getState().enterMonitor()
      expect(useUIStore.getState().mode).toBe(MODES.MONITOR)
      expect(useUIStore.getState().investigateStack).toEqual([])
      expect(useUIStore.getState().investigateTab).toBe('overview')
    })
  })

  describe('enterInvestigate', () => {
    it('pushes to stack and sets mode to investigate', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'details')
      expect(useUIStore.getState().mode).toBe(MODES.INVESTIGATE)
      expect(useUIStore.getState().investigateStack.length).toBe(1)
      expect(useUIStore.getState().investigateStack[0]).toEqual({
        type: 'device',
        id: 'AA:BB:CC:DD:EE:FF',
        tab: 'details',
        scrollY: 0,
      })
      expect(useUIStore.getState().investigateTab).toBe('details')
    })

    it('does not push duplicate when same target is already on top', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      const stackLength = useUIStore.getState().investigateStack.length
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'details')
      expect(useUIStore.getState().investigateStack.length).toBe(stackLength)
      expect(useUIStore.getState().mode).toBe(MODES.INVESTIGATE)
      expect(useUIStore.getState().investigateTab).toBe('details')
    })
  })

  describe('goBack', () => {
    it('pops the stack and restores previous tab', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().enterInvestigate('alert', 'alert-1', 'details')
      expect(useUIStore.getState().investigateStack.length).toBe(2)
      useUIStore.getState().goBack()
      expect(useUIStore.getState().investigateStack.length).toBe(1)
      expect(useUIStore.getState().investigateTab).toBe('overview')
    })

    it('returns to monitor mode when stack is empty (entered from monitor)', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().goBack()
      expect(useUIStore.getState().mode).toBe(MODES.MONITOR)
      expect(useUIStore.getState().investigateStack).toEqual([])
      expect(useUIStore.getState().investigateTab).toBe('overview')
    })

    it('returns to dashboard when investigate was entered from dashboard', () => {
      useUIStore.getState().enterDashboard(DASHBOARD_TABS.EVENTS)
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().goBack()
      expect(useUIStore.getState().mode).toBe(MODES.DASHBOARD)
      expect(useUIStore.getState().dashboardTab).toBe(DASHBOARD_TABS.EVENTS)
      expect(useUIStore.getState().investigateStack).toEqual([])
    })
  })

  describe('jumpTo', () => {
    it('truncates stack to the given index', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().enterInvestigate('alert', 'alert-1', 'details')
      useUIStore.getState().enterInvestigate('device', '11:22:33:44:55:66', 'info')
      useUIStore.getState().jumpTo(1)
      expect(useUIStore.getState().investigateStack.length).toBe(2)
      expect(useUIStore.getState().investigateStack[1].id).toBe('alert-1')
      expect(useUIStore.getState().investigateTab).toBe('details')
    })
  })

  describe('enterHunt', () => {
    it('sets mode to hunt', () => {
      useUIStore.getState().enterHunt('AA:BB:CC:DD:EE:FF')
      expect(useUIStore.getState().mode).toBe(MODES.HUNT)
    })
  })

  describe('exitHunt', () => {
    it('returns to investigate if stack exists', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().enterHunt('AA:BB:CC:DD:EE:FF')
      useUIStore.getState().exitHunt()
      expect(useUIStore.getState().mode).toBe(MODES.INVESTIGATE)
    })

    it('returns to monitor when stack is empty', () => {
      useUIStore.getState().enterHunt('AA:BB:CC:DD:EE:FF')
      useUIStore.getState().exitHunt()
      expect(useUIStore.getState().mode).toBe(MODES.MONITOR)
    })
  })

  describe('enterDashboard', () => {
    it('sets mode and dashboard tab', () => {
      useUIStore.getState().enterDashboard(DASHBOARD_TABS.SYSTEM)
      expect(useUIStore.getState().mode).toBe(MODES.DASHBOARD)
      expect(useUIStore.getState().dashboardTab).toBe(DASHBOARD_TABS.SYSTEM)
    })
  })

  describe('toggleEventDrawer', () => {
    it('toggles eventDrawerOpen', () => {
      expect(useUIStore.getState().eventDrawerOpen).toBe(false)
      useUIStore.getState().toggleEventDrawer()
      expect(useUIStore.getState().eventDrawerOpen).toBe(true)
      useUIStore.getState().toggleEventDrawer()
      expect(useUIStore.getState().eventDrawerOpen).toBe(false)
    })
  })

  describe('enterSystem', () => {
    it('navigates to dashboard system tab', () => {
      useUIStore.getState().enterSystem('firmware')
      expect(useUIStore.getState().mode).toBe(MODES.DASHBOARD)
      expect(useUIStore.getState().dashboardTab).toBe(DASHBOARD_TABS.SYSTEM)
      expect(useUIStore.getState().settingsTab).toBe('firmware')
    })
  })

  describe('side panels', () => {
    it('toggleNotesPanel opens notes and closes agent panel (mutual exclusion)', () => {
      useUIStore.setState({ agentPanelOpen: true })
      useUIStore.getState().toggleNotesPanel()
      expect(useUIStore.getState().notesPanelOpen).toBe(true)
      expect(useUIStore.getState().agentPanelOpen).toBe(false)
    })

    it('toggleAgentPanel opens agent and closes notes panel', () => {
      useUIStore.setState({ notesPanelOpen: true })
      useUIStore.getState().toggleAgentPanel()
      expect(useUIStore.getState().agentPanelOpen).toBe(true)
      expect(useUIStore.getState().notesPanelOpen).toBe(false)
    })
  })

  describe('setTimePrefs', () => {
    it('merges prefs and persists to localStorage', () => {
      useUIStore.getState().setTimePrefs({ timezone: 'UTC', hour12: true })
      const prefs = useUIStore.getState().timePrefs
      expect(prefs.timezone).toBe('UTC')
      expect(prefs.hour12).toBe(true)
      expect(prefs.showUTC).toBe(false)
      // Verify it was persisted to localStorage
      const stored = JSON.parse(localStorage.getItem('aegis-time-prefs'))
      expect(stored.timezone).toBe('UTC')
      expect(stored.hour12).toBe(true)
    })
  })

  describe('saveScrollPosition', () => {
    it('saves scrollY on top stack entry', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().saveScrollPosition(150)
      const topEntry = useUIStore.getState().investigateStack[0]
      expect(topEntry.scrollY).toBe(150)
    })
  })

  describe('setInvestigateTab', () => {
    it('updates both investigateTab and the top stack entry tab', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().setInvestigateTab('details')
      expect(useUIStore.getState().investigateTab).toBe('details')
      expect(useUIStore.getState().investigateStack[0].tab).toBe('details')
    })
  })

  describe('getCurrentTarget', () => {
    it('returns null when stack is empty', () => {
      expect(useUIStore.getState().getCurrentTarget()).toBeNull()
    })

    it('returns the top of the stack', () => {
      useUIStore.getState().enterInvestigate('device', 'AA:BB:CC:DD:EE:FF', 'overview')
      useUIStore.getState().enterInvestigate('alert', 'alert-1', 'details')
      const current = useUIStore.getState().getCurrentTarget()
      expect(current.type).toBe('alert')
      expect(current.id).toBe('alert-1')
    })
  })
})
