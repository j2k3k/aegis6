import { create } from 'zustand'

/**
 * @typedef {Object} EventState
 * @property {Object[]} alerts - Alert events.
 * @property {Object[]} signals - Signal detections.
 * @property {Object} channelStats - WiFi channel statistics.
 * @property {Object|null} huntTelemetry - Hunt session telemetry.
 * @property {Object[]} probes - Probe frames.
 * @property {Object[]} chains - Protocol chains.
 * @property {Object[]} notes - User notes.
 * @property {Object[]} agentFindings - AI agent findings.
 * @property {Object[]} p2pSessions - P2P sessions.
 * @property {Object|null} crossProtocol - Cross-protocol analysis.
 * @property {Object|null} attackChains - Attack chain analysis.
 * @property {Object|null} probeIntel - Probe intelligence.
 * @property {Object|null} bleClusters - BLE cluster data.
 * @property {Object[]} investigations - Investigation records.
 * @property {string} timelineFilter - Active filter ('all', 'alerts', 'ai', 'notes', 'p2p').
 * @property {string|null} selectedMacFilter - MAC filter for cross-filtering.
 * @property {Set<string>} reviewedAlerts - Acknowledged alert keys.
 * @property {string} notesSearchQuery - Notes search text.
 * @property {string} notesTagFilter - Notes tag filter.
 * @property {boolean} panelCollapsed - Panel collapsed state.
 * @property {boolean} paused - Timeline paused state.
 * @property {Object[]|null} pausedSnapshot - Frozen timeline snapshot.
 * @property {Set<string>} severityFilters - Severity filters (empty = show all).
 * @property {boolean} autoScroll - Auto-scroll enabled.
 * @property {number} newEventCount - Events arrived while paused.
 */

export const useEventStore = create((set, get) => ({
  alerts: [],
  severityCounts: {},   // {CRITICAL: n, HIGH: n, ...} from backend COUNT(*)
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
  selectedAlertKeys: new Set(), // multi-select for bulk actions
  notesSearchQuery: '',
  notesTagFilter: '',
  panelCollapsed: false,

  // --- Sprint 2: Pause, severity, dedup ---
  paused: false,
  pausedSnapshot: null,   // frozen copy of items when paused
  severityFilters: new Set(), // empty = show all; otherwise only show matching
  autoScroll: true,
  newEventCount: 0, // events arrived while paused

  /**
   * Set paused state and freeze/unfreeze timeline.
   * @param {boolean} v - Paused state.
   * @returns {void}
   */
  setPaused: (v) => {
    if (v) {
      // Freeze current timeline
      const items = get().getTimeline()
      set({ paused: true, pausedSnapshot: items, newEventCount: 0 })
    } else {
      set({ paused: false, pausedSnapshot: null, newEventCount: 0 })
    }
  },

  /**
   * Set auto-scroll enabled.
   * @param {boolean} v - Auto-scroll state.
   * @returns {void}
   */
  setAutoScroll: (v) => set({ autoScroll: v }),

  /**
   * Toggle severity filter.
   * @param {string} sev - Severity level.
   * @returns {void}
   */
  toggleSeverityFilter: (sev) => set((s) => {
    const next = new Set(s.severityFilters)
    next.has(sev) ? next.delete(sev) : next.add(sev)
    return { severityFilters: next }
  }),

  /**
   * Clear all severity filters.
   * @returns {void}
   */
  clearSeverityFilters: () => set({ severityFilters: new Set() }),

  /**
   * Set alerts array (respects paused state).
   * Accepts either a flat array (initial fetch / legacy) or
   * {items: [...], severity_counts: {...}} from SSE.
   * @param {Object[]|Object} data - Alert objects or wrapped payload.
   * @returns {void}
   */
  setAlerts: (data) => {
    const { paused, newEventCount, alerts: prev } = get()
    // Unwrap new SSE format: {items, severity_counts}
    const items = Array.isArray(data) ? data : (data.items ?? data.data ?? [])
    const counts = Array.isArray(data) ? null : (data.severity_counts ?? null)
    const patch = { alerts: items }
    if (counts) patch.severityCounts = counts
    if (paused) {
      const newCount = Math.max(0, items.length - prev.length)
      patch.newEventCount = newEventCount + newCount
      set(patch)
    } else {
      set(patch)
    }
  },

  /**
   * Set signals array.
   * @param {Object[]} data - Signal objects.
   * @returns {void}
   */
  setSignals: (data) => set({ signals: data }),

  /**
   * Set channel statistics.
   * @param {Object} data - Channel stats object.
   * @returns {void}
   */
  setChannelStats: (data) => set({ channelStats: data }),

  /**
   * Set hunt telemetry.
   * @param {Object|null} data - Telemetry object.
   * @returns {void}
   */
  setHuntTelemetry: (data) => set({ huntTelemetry: data }),

  /**
   * Set probes array.
   * @param {Object[]} data - Probe objects.
   * @returns {void}
   */
  setProbes: (data) => set({ probes: data }),

  /**
   * Set chains array.
   * @param {Object[]} data - Chain objects.
   * @returns {void}
   */
  setChains: (data) => set({ chains: data }),

  /**
   * Set notes array (respects paused state).
   * @param {Object[]} data - Note objects.
   * @returns {void}
   */
  setNotes: (data) => {
    const { paused, newEventCount, notes: prev } = get()
    if (paused) {
      const newCount = Math.max(0, data.length - prev.length)
      set({ notes: data, newEventCount: newEventCount + newCount })
    } else {
      set({ notes: data })
    }
  },

  /**
   * Set agent findings array.
   * @param {Object[]} data - Finding objects.
   * @returns {void}
   */
  setAgentFindings: (data) => set({ agentFindings: data }),

  /**
   * Set P2P sessions array.
   * @param {Object[]} data - Session objects.
   * @returns {void}
   */
  setP2pSessions: (data) => set({ p2pSessions: data }),

  /**
   * Set cross-protocol analysis.
   * @param {Object|null} data - Analysis object.
   * @returns {void}
   */
  setCrossProtocol: (data) => set({ crossProtocol: data }),

  /**
   * Set attack chains analysis.
   * @param {Object|null} data - Attack chain object.
   * @returns {void}
   */
  setAttackChains: (data) => set({ attackChains: data }),

  /**
   * Set probe intelligence.
   * @param {Object|null} data - Intel object.
   * @returns {void}
   */
  setProbeIntel: (data) => set({ probeIntel: data }),

  /**
   * Set BLE clusters.
   * @param {Object|null} data - Cluster data.
   * @returns {void}
   */
  setBleClusters: (data) => set({ bleClusters: data }),

  /**
   * Set investigations array.
   * @param {Object[]} data - Investigation objects.
   * @returns {void}
   */
  setInvestigations: (data) => set({ investigations: data }),

  /**
   * Set timeline event type filter.
   * @param {string} f - Filter ('all'|'alerts'|'ai'|'notes'|'p2p').
   * @returns {void}
   */
  setTimelineFilter: (f) => set({ timelineFilter: f }),

  /**
   * Set MAC cross-filter.
   * @param {string|null} mac - MAC address.
   * @returns {void}
   */
  setSelectedMacFilter: (mac) => set({ selectedMacFilter: mac }),

  /**
   * Set notes search query.
   * @param {string} q - Search text.
   * @returns {void}
   */
  setNotesSearchQuery: (q) => set({ notesSearchQuery: q }),

  /**
   * Set notes tag filter.
   * @param {string} t - Tag name.
   * @returns {void}
   */
  setNotesTagFilter: (t) => set({ notesTagFilter: t }),

  /**
   * Set panel collapsed state.
   * @param {boolean} v - Collapsed state.
   * @returns {void}
   */
  setPanelCollapsed: (v) => set({ panelCollapsed: v }),

  /**
   * Toggle alert review status.
   * @param {string} alertKey - Alert key (timestamp::bssid::anomaly_type).
   * @returns {void}
   */
  toggleReviewAlert: (alertKey) => set((s) => {
    const next = new Set(s.reviewedAlerts)
    next.has(alertKey) ? next.delete(alertKey) : next.add(alertKey)
    return { reviewedAlerts: next }
  }),

  /**
   * Mark all alerts as reviewed.
   * @returns {void}
   */
  markAllReviewed: () => {
    const alerts = get().alerts
    const keys = new Set(get().reviewedAlerts)
    alerts.forEach(a => {
      const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
      keys.add(key)
    })
    set({ reviewedAlerts: keys })
  },

  // Multi-select actions
  toggleSelectAlert: (key) => set((s) => {
    const next = new Set(s.selectedAlertKeys)
    next.has(key) ? next.delete(key) : next.add(key)
    return { selectedAlertKeys: next }
  }),
  selectAllAlerts: () => {
    const { alerts } = get()
    const keys = new Set()
    alerts.forEach(a => keys.add(`${a.timestamp}::${a.bssid}::${a.anomaly_type}`))
    set({ selectedAlertKeys: keys })
  },
  selectNoneAlerts: () => set({ selectedAlertKeys: new Set() }),
  markSelectedReviewed: () => {
    const { selectedAlertKeys, reviewedAlerts } = get()
    const keys = new Set(reviewedAlerts)
    selectedAlertKeys.forEach(k => keys.add(k))
    set({ reviewedAlerts: keys, selectedAlertKeys: new Set() })
  },
  markSelectedUnreviewed: () => {
    const { selectedAlertKeys, reviewedAlerts } = get()
    const keys = new Set(reviewedAlerts)
    selectedAlertKeys.forEach(k => keys.delete(k))
    set({ reviewedAlerts: keys, selectedAlertKeys: new Set() })
  },

  /**
   * Get count of unreviewed alerts.
   * @returns {number} Unreviewed alert count.
   */
  getUnreviewedCount: () => {
    const { alerts, reviewedAlerts } = get()
    return alerts.filter(a => {
      const key = `${a.timestamp}::${a.bssid}::${a.anomaly_type}`
      return !reviewedAlerts.has(key)
    }).length
  },

  /**
   * Clear all event data.
   * @returns {void}
   */
  clearAll: () => set({
    alerts: [], signals: [], channelStats: {}, probes: [], chains: [],
    notes: [], agentFindings: [], p2pSessions: [],
    crossProtocol: null, attackChains: null, probeIntel: null, bleClusters: null, investigations: [],
    huntTelemetry: null, paused: false, pausedSnapshot: null, newEventCount: 0,
  }),

  /**
   * Get filtered and sorted timeline of all events.
   * @returns {Object[]} Timeline items with filters applied.
   */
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
        const sev = (typeof i.severity === 'string' ? i.severity : '').toLowerCase()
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

  /**
   * Get deduplicated timeline (groups duplicate alerts by type+bssid).
   * @returns {Object[]} Deduplicated timeline items.
   */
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
