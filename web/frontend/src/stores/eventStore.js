import { create } from 'zustand'

export const useEventStore = create((set, get) => ({
  alerts: [],
  signals: [],
  channelStats: {},
  huntTelemetry: null,
  probes: [],
  chains: [],
  notes: [],
  agentFindings: [],
  p2pSessions: [],
  crossProtocol: null,
  attackChains: null,
  probeIntel: null,
  bleClusters: null,
  investigations: [],
  timelineFilter: 'all',
  selectedMacFilter: null,
  reviewedAlerts: new Set(), // Set of alert IDs/keys that have been acknowledged
  notesSearchQuery: '',
  notesTagFilter: '',
  panelCollapsed: false,

  // --- Sprint 2: Pause, severity, dedup ---
  paused: false,
  pausedSnapshot: null,   // frozen copy of items when paused
  severityFilters: new Set(), // empty = show all; otherwise only show matching
  autoScroll: true,
  newEventCount: 0, // events arrived while paused

  setPaused: (v) => {
    if (v) {
      // Freeze current timeline
      const items = get().getTimeline()
      set({ paused: true, pausedSnapshot: items, newEventCount: 0 })
    } else {
      set({ paused: false, pausedSnapshot: null, newEventCount: 0 })
    }
  },
  setAutoScroll: (v) => set({ autoScroll: v }),
  toggleSeverityFilter: (sev) => set((s) => {
    const next = new Set(s.severityFilters)
    next.has(sev) ? next.delete(sev) : next.add(sev)
    return { severityFilters: next }
  }),
  clearSeverityFilters: () => set({ severityFilters: new Set() }),

  setAlerts: (data) => {
    const { paused, newEventCount, alerts: prev } = get()
    if (paused) {
      const newCount = Math.max(0, data.length - prev.length)
      set({ alerts: data, newEventCount: newEventCount + newCount })
    } else {
      set({ alerts: data })
    }
  },
  setSignals: (data) => set({ signals: data }),
  setChannelStats: (data) => set({ channelStats: data }),
  setHuntTelemetry: (data) => set({ huntTelemetry: data }),
  setProbes: (data) => set({ probes: data }),
  setChains: (data) => set({ chains: data }),
  setNotes: (data) => {
    const { paused, newEventCount, notes: prev } = get()
    if (paused) {
      const newCount = Math.max(0, data.length - prev.length)
      set({ notes: data, newEventCount: newEventCount + newCount })
    } else {
      set({ notes: data })
    }
  },
  setAgentFindings: (data) => set({ agentFindings: data }),
  setP2pSessions: (data) => set({ p2pSessions: data }),
  setCrossProtocol: (data) => set({ crossProtocol: data }),
  setAttackChains: (data) => set({ attackChains: data }),
  setProbeIntel: (data) => set({ probeIntel: data }),
  setBleClusters: (data) => set({ bleClusters: data }),
  setInvestigations: (data) => set({ investigations: data }),
  setTimelineFilter: (f) => set({ timelineFilter: f }),
  setSelectedMacFilter: (mac) => set({ selectedMacFilter: mac }),
  setNotesSearchQuery: (q) => set({ notesSearchQuery: q }),
  setNotesTagFilter: (t) => set({ notesTagFilter: t }),
  setPanelCollapsed: (v) => set({ panelCollapsed: v }),

  // Alert acknowledge/review workflow
  toggleReviewAlert: (alertKey) => set((s) => {
    const next = new Set(s.reviewedAlerts)
    next.has(alertKey) ? next.delete(alertKey) : next.add(alertKey)
    return { reviewedAlerts: next }
  }),
  markAllReviewed: () => {
    const alerts = get().alerts
    const keys = new Set(get().reviewedAlerts)
    alerts.forEach(a => {
      const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
      keys.add(key)
    })
    set({ reviewedAlerts: keys })
  },
  getUnreviewedCount: () => {
    const { alerts, reviewedAlerts } = get()
    return alerts.filter(a => {
      const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
      return !reviewedAlerts.has(key)
    }).length
  },

  clearAll: () => set({
    alerts: [], signals: [], channelStats: {}, probes: [], chains: [],
    notes: [], agentFindings: [], p2pSessions: [],
    crossProtocol: null, attackChains: null, probeIntel: null, bleClusters: null, investigations: [],
    huntTelemetry: null, paused: false, pausedSnapshot: null, newEventCount: 0,
  }),

  getTimeline: () => {
    const { alerts, notes, agentFindings, p2pSessions, timelineFilter, selectedMacFilter, severityFilters, notesSearchQuery, notesTagFilter } = get()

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

    // Filter by severity (only applies to alerts)
    if (severityFilters.size > 0) {
      items = items.filter(i => {
        if (i.eventType !== 'alert') return true // non-alerts pass through
        const sev = (typeof i.severity === 'string' ? i.severity : '').toUpperCase()
        return severityFilters.has(sev)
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

    // Notes text search (only when Notes tab active)
    if (notesSearchQuery && timelineFilter === 'notes') {
      const q = notesSearchQuery.toLowerCase()
      items = items.filter(i =>
        (i.note || '').toLowerCase().includes(q) ||
        (i.operator || '').toLowerCase().includes(q) ||
        (i.mission || '').toLowerCase().includes(q)
      )
    }

    // Notes tag filter (only when Notes tab active)
    if (notesTagFilter && timelineFilter === 'notes') {
      items = items.filter(i => i.tag === notesTagFilter)
    }

    // Sort newest first
    items.sort((a, b) => (b.sortTime > a.sortTime ? 1 : -1))

    return items.slice(0, 200)
  },

  // Get deduplicated timeline for rendering
  getDeduplicatedTimeline: () => {
    const { paused, pausedSnapshot } = get()
    const raw = paused && pausedSnapshot ? pausedSnapshot : get().getTimeline()

    // Group ALL same (anomaly_type, bssid) alerts — not just consecutive ones
    // This significantly reduces visual noise when many alerts of the same type fire
    const alertGroups = new Map() // key → { leader, members }
    const deduped = []

    for (let i = 0; i < raw.length; i++) {
      const item = raw[i]
      if (item.eventType === 'alert') {
        const key = `${item.anomaly_type}::${item.bssid}`
        if (alertGroups.has(key)) {
          // Absorb into existing group
          const group = alertGroups.get(key)
          group.members.push(item)
          // Update the leader entry in deduped
          const idx = group.dedupedIdx
          deduped[idx] = {
            ...deduped[idx],
            _grouped: [...(deduped[idx]._grouped || [deduped[idx]]), item],
            _groupCount: (deduped[idx]._groupCount || 1) + 1,
          }
          continue
        }
        // First occurrence — track it
        const dedupedIdx = deduped.length
        alertGroups.set(key, { dedupedIdx, members: [item] })
      }
      deduped.push({ ...item })
    }
    return deduped
  },
}))
