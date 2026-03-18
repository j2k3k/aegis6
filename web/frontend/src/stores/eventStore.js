import { create } from 'zustand'

export const useEventStore = create((set, get) => ({
  alerts: [],
  signals: [],
  probes: [],
  chains: [],
  notes: [],
  agentFindings: [],
  p2pSessions: [],
  timelineFilter: 'all',
  selectedMacFilter: null,
  panelCollapsed: false,

  setAlerts: (data) => set({ alerts: data }),
  setSignals: (data) => set({ signals: data }),
  setProbes: (data) => set({ probes: data }),
  setChains: (data) => set({ chains: data }),
  setNotes: (data) => set({ notes: data }),
  setAgentFindings: (data) => set({ agentFindings: data }),
  setP2pSessions: (data) => set({ p2pSessions: data }),
  setTimelineFilter: (f) => set({ timelineFilter: f }),
  setSelectedMacFilter: (mac) => set({ selectedMacFilter: mac }),
  setPanelCollapsed: (v) => set({ panelCollapsed: v }),

  getTimeline: () => {
    const { alerts, notes, agentFindings, p2pSessions, timelineFilter, selectedMacFilter } = get()

    let items = []

    alerts.forEach(a => items.push({
      ...a, eventType: 'alert', sortTime: a.timestamp,
    }))

    notes.forEach(n => items.push({
      ...n, eventType: 'note', sortTime: n.timestamp,
    }))

    agentFindings.forEach(f => items.push({
      ...f, eventType: 'ai', sortTime: f.timestamp,
    }))

    p2pSessions.forEach(s => items.push({
      ...s, eventType: 'p2p', sortTime: s.timestamp,
    }))

    // Filter by type
    if (timelineFilter !== 'all') {
      items = items.filter(i => {
        if (timelineFilter === 'alerts') return i.eventType === 'alert'
        if (timelineFilter === 'ai') return i.eventType === 'ai'
        if (timelineFilter === 'notes') return i.eventType === 'note'
        if (timelineFilter === 'p2p') return i.eventType === 'p2p'
        return true
      })
    }

    // Cross-filter by MAC
    if (selectedMacFilter) {
      const mac = selectedMacFilter.toUpperCase()
      items = items.filter(i =>
        (i.bssid || '').toUpperCase().includes(mac) ||
        (i.device_a || '').toUpperCase().includes(mac) ||
        (i.device_b || '').toUpperCase().includes(mac)
      )
    }

    // Sort newest first
    items.sort((a, b) => (b.sortTime > a.sortTime ? 1 : -1))

    return items.slice(0, 200)
  },
}))
