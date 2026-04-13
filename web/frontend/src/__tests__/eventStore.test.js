import { describe, it, expect, beforeEach } from 'vitest'
import { useEventStore } from '../stores/eventStore'

describe('eventStore', () => {
  beforeEach(() => {
    useEventStore.setState({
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
      timelineFilter: 'all',
      selectedMacFilter: null,
      notesSearchQuery: '',
      notesTagFilter: '',
      panelCollapsed: false,
      paused: false,
      pausedSnapshot: null,
      severityFilters: new Set(),
      autoScroll: true,
      newEventCount: 0,
    })
  })

  describe('setAlerts', () => {
    it('stores alert data', () => {
      const alerts = [{ anomaly_type: 'EVIL_TWIN', timestamp: '2025-01-01T00:00:00', bssid: 'AA:BB:CC:DD:EE:FF' }]
      useEventStore.getState().setAlerts(alerts)
      expect(useEventStore.getState().alerts).toEqual(alerts)
    })

    it('tracks new event count when paused', () => {
      useEventStore.setState({ paused: true, alerts: [{ id: 1 }] })
      useEventStore.getState().setAlerts([{ id: 1 }, { id: 2 }, { id: 3 }])
      expect(useEventStore.getState().newEventCount).toBe(2)
    })
  })

  describe('setNotes', () => {
    it('tracks new event count when paused', () => {
      useEventStore.setState({ paused: true, notes: [] })
      useEventStore.getState().setNotes([{ id: 1 }])
      expect(useEventStore.getState().newEventCount).toBe(1)
    })
  })

  describe('setPaused', () => {
    it('freezes timeline on pause', () => {
      useEventStore.setState({
        alerts: [{ anomaly_type: 'TEST', timestamp: '2025-01-01T00:00:00' }],
      })
      useEventStore.getState().setPaused(true)
      expect(useEventStore.getState().paused).toBe(true)
      expect(useEventStore.getState().pausedSnapshot).toBeDefined()
      expect(useEventStore.getState().pausedSnapshot.length).toBeGreaterThan(0)
    })

    it('clears snapshot on unpause', () => {
      useEventStore.setState({ paused: true, pausedSnapshot: [{ id: 1 }] })
      useEventStore.getState().setPaused(false)
      expect(useEventStore.getState().paused).toBe(false)
      expect(useEventStore.getState().pausedSnapshot).toBeNull()
    })
  })

  describe('severity filters', () => {
    it('toggleSeverityFilter adds and removes', () => {
      useEventStore.getState().toggleSeverityFilter('CRITICAL')
      expect(useEventStore.getState().severityFilters.has('CRITICAL')).toBe(true)
      useEventStore.getState().toggleSeverityFilter('CRITICAL')
      expect(useEventStore.getState().severityFilters.has('CRITICAL')).toBe(false)
    })

    it('clearSeverityFilters empties the set', () => {
      useEventStore.setState({ severityFilters: new Set(['HIGH', 'LOW']) })
      useEventStore.getState().clearSeverityFilters()
      expect(useEventStore.getState().severityFilters.size).toBe(0)
    })
  })

  describe('getTimeline', () => {
    it('combines alerts, notes, findings, p2p sorted newest first', () => {
      useEventStore.setState({
        alerts: [{ anomaly_type: 'EVIL_TWIN', timestamp: '2025-01-01T00:00:01' }],
        notes: [{ note: 'test', timestamp: '2025-01-01T00:00:03' }],
        agentFindings: [{ finding: 'AI', timestamp: '2025-01-01T00:00:02' }],
        p2pSessions: [],
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(3)
      expect(timeline[0].eventType).toBe('note')     // newest
      expect(timeline[1].eventType).toBe('ai')
      expect(timeline[2].eventType).toBe('alert')    // oldest
    })

    it('filters by timeline type', () => {
      useEventStore.setState({
        alerts: [{ anomaly_type: 'TEST', timestamp: '2025-01-01' }],
        notes: [{ note: 'hi', timestamp: '2025-01-01' }],
        timelineFilter: 'alerts',
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(1)
      expect(timeline[0].eventType).toBe('alert')
    })

    it('filters alerts by severity', () => {
      useEventStore.setState({
        alerts: [
          { anomaly_type: 'A', severity: 'CRITICAL', timestamp: '2025-01-01' },
          { anomaly_type: 'B', severity: 'LOW', timestamp: '2025-01-01' },
        ],
        severityFilters: new Set(['critical']),
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(1)
      expect(timeline[0].anomaly_type).toBe('A')
    })

    it('non-alerts pass through severity filter', () => {
      useEventStore.setState({
        notes: [{ note: 'hi', timestamp: '2025-01-01' }],
        severityFilters: new Set(['CRITICAL']),
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(1)
    })

    it('filters by selected MAC', () => {
      useEventStore.setState({
        alerts: [
          { anomaly_type: 'A', bssid: 'AA:BB:CC:DD:EE:01', timestamp: '2025-01-01' },
          { anomaly_type: 'B', bssid: 'FF:FF:FF:FF:FF:FF', timestamp: '2025-01-01' },
        ],
        selectedMacFilter: 'AA:BB:CC:DD:EE:01',
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(1)
    })

    it('limits to 200 items', () => {
      const alerts = Array.from({ length: 300 }, (_, i) => ({
        anomaly_type: 'TEST', timestamp: `2025-01-01T00:${String(i).padStart(2, '0')}:00`,
      }))
      useEventStore.setState({ alerts })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(200)
    })

    it('filters notes by search query', () => {
      useEventStore.setState({
        notes: [
          { note: 'suspicious device found', timestamp: '2025-01-01' },
          { note: 'all clear', timestamp: '2025-01-01' },
        ],
        timelineFilter: 'notes',
        notesSearchQuery: 'suspicious',
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(1)
      expect(timeline[0].note).toContain('suspicious')
    })

    it('filters notes by tag', () => {
      useEventStore.setState({
        notes: [
          { note: 'a', tag: 'recon', timestamp: '2025-01-01' },
          { note: 'b', tag: 'other', timestamp: '2025-01-01' },
        ],
        timelineFilter: 'notes',
        notesTagFilter: 'recon',
      })
      const timeline = useEventStore.getState().getTimeline()
      expect(timeline.length).toBe(1)
    })
  })

  describe('getDeduplicatedTimeline', () => {
    it('groups consecutive identical alerts', () => {
      useEventStore.setState({
        alerts: [
          { anomaly_type: 'DEAUTH', bssid: 'AA:BB:CC:DD:EE:FF', timestamp: '2025-01-01T00:00:03' },
          { anomaly_type: 'DEAUTH', bssid: 'AA:BB:CC:DD:EE:FF', timestamp: '2025-01-01T00:00:02' },
          { anomaly_type: 'DEAUTH', bssid: 'AA:BB:CC:DD:EE:FF', timestamp: '2025-01-01T00:00:01' },
        ],
      })
      const deduped = useEventStore.getState().getDeduplicatedTimeline()
      expect(deduped.length).toBe(1)
      expect(deduped[0]._groupCount).toBe(3)
    })

    it('does not group different anomaly types', () => {
      useEventStore.setState({
        alerts: [
          { anomaly_type: 'DEAUTH', bssid: 'AA:BB:CC:DD:EE:FF', timestamp: '2025-01-01T00:00:02' },
          { anomaly_type: 'EVIL_TWIN', bssid: 'AA:BB:CC:DD:EE:FF', timestamp: '2025-01-01T00:00:01' },
        ],
      })
      const deduped = useEventStore.getState().getDeduplicatedTimeline()
      expect(deduped.length).toBe(2)
    })

    it('uses paused snapshot when paused', () => {
      const snapshot = [{ eventType: 'alert', anomaly_type: 'TEST', bssid: 'X', sortTime: '2025-01-01' }]
      useEventStore.setState({ paused: true, pausedSnapshot: snapshot })
      const deduped = useEventStore.getState().getDeduplicatedTimeline()
      expect(deduped.length).toBe(1)
      expect(deduped[0].anomaly_type).toBe('TEST')
    })
  })
})
